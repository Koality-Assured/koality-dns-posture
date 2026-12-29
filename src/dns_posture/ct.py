"""Safe offline Certificate Transparency (CT) snapshot ingestion.

Supports two offline JSON snapshot formats (never performs live CT crawling):
1. crt.sh JSON export: top-level JSON array of certificate entry objects with
   `name_value` (newline-separated SANs) and/or `common_name`.
2. RFC 9162-shaped JSON snapshot: top-level JSON object with an `entries` array
   where each entry carries `dns_names` (list of strings), `san` (list of strings),
   `name_value` (newline-separated string), and/or `common_name`.

Hardening invariants:
- Strict RFC 8259 JSON parsing (no NaN/Infinity/-Infinity, no float overflow,
  no duplicate object keys, no lone UTF-16 surrogates, iterative depth guard,
  catches RecursionError and Python 3.11 4300-digit integer ValueError).
- Rejects Unicode Cc (C0/DEL/C1), Cf (BiDi/zero-width/BOM), Cs, and U+2028/U+2029
  before stripping.
- Bounds file bytes, entry count, names per entry, and total collected names.
- Explicit wildcard stripping rule: single leftmost `*.` is stripped to its parent
  domain (`*.example.com` -> `example.com`) and counted.
- IDNA/punycode normalization for internationalized labels; malformed hostnames
  and IP literals are flagged safely in `rejected_names` (never crashing).
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dns_posture.capture import MAX_JSON_DEPTH, CaptureError, normalize_domain
from dns_posture.envelope import (
    _check_str_surrogates,
    _reject_lone_surrogates,
    _reject_non_finite_float,
    normalize_rfc3339_utc,
)
from dns_posture.safe_io import (
    DEFAULT_MAX_CT_BYTES,
    SafeIOError,
    reject_unsafe_unicode,
    safe_read_utf8_text,
)

MAX_CT_ENTRIES = 50_000
MAX_CT_NAMES_PER_ENTRY = 1_000
MAX_CT_TOTAL_NAMES = 100_000
MAX_STORED_REJECTED_NAMES = 1_000

_RFC9162_TOP_KEYS = frozenset(
    {
        "schema_version",
        "format",
        "source",
        "snapshot_timestamp",
        "captured_at",
        "domain",
        "log_id",
        "log_url",
        "notes",
        "entries",
    }
)


class CtSnapshotError(ValueError):
    """Raised when a CT snapshot file or JSON envelope is invalid or exceeds bounds."""


@dataclass(frozen=True)
class CtRejectedName:
    """Safely flagged invalid hostname entry discarded during CT normalization."""

    value: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {"reason": self.reason, "value": self.value}


@dataclass(frozen=True)
class CtSnapshotData:
    """Normalized offline CT-log snapshot data."""

    source_format: str  # "crtsh" | "rfc9162-snapshot"
    entry_count: int
    names: tuple[str, ...]
    wildcard_names_stripped: int
    rejected_count: int
    rejected_names: tuple[CtRejectedName, ...]
    snapshot_timestamp: str | None = None
    source: str | None = None
    domain: str | None = None

    def summary(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "entry_count": self.entry_count,
            "name_count": len(self.names),
            "rejected_count": self.rejected_count,
            "rejected_names": [item.to_dict() for item in self.rejected_names],
            "snapshot_timestamp": self.snapshot_timestamp,
            "source": self.source,
            "source_format": self.source_format,
            "wildcard_names_stripped": self.wildcard_names_stripped,
        }


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_string = False
    escaped = False

    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise CtSnapshotError(
                    f"CT JSON nesting depth exceeds maximum allowed ({max_depth})"
                )
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def _reject_json_constant(token: str) -> Any:
    raise CtSnapshotError(f"Non-RFC-8259 JSON constant not allowed: {token!r}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        try:
            _check_str_surrogates(key)
        except ValueError as exc:
            raise CtSnapshotError(str(exc)) from exc
        if key in obj:
            raise CtSnapshotError(f"Duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def _reject_overflow_float(token: str) -> float:
    try:
        return _reject_non_finite_float(token)
    except ValueError as exc:
        raise CtSnapshotError(str(exc)) from exc


def strict_parse_ct_json(text: str, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Strictly parse CT snapshot JSON per RFC 8259 with full Wave 1 guards."""
    if not isinstance(text, str):
        raise CtSnapshotError("CT snapshot input must be UTF-8 text")
    try:
        reject_unsafe_unicode(
            text, label="CT snapshot JSON", allow_newlines_and_tab=True
        )
    except SafeIOError as exc:
        raise CtSnapshotError(str(exc)) from exc
    _check_json_depth(text, max_depth=max_depth)
    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_json_constant,
            parse_float=_reject_overflow_float,
            object_pairs_hook=_reject_duplicate_keys,
        )
        _reject_lone_surrogates(parsed)
        return parsed
    except CtSnapshotError:
        raise
    except RecursionError as exc:
        raise CtSnapshotError(
            f"CT JSON nesting depth caused recursion error (max {max_depth})"
        ) from exc
    except (json.JSONDecodeError, ValueError, TypeError, OverflowError) as exc:
        raise CtSnapshotError(f"Invalid CT JSON snapshot: {exc}") from exc


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_ct_hostname(raw_name: str) -> tuple[str | None, bool, str | None]:
    """Normalize a single CT SAN / CN hostname.

    Returns `(normalized_hostname_or_none, was_wildcard, rejection_reason_or_none)`.

    Wildcard rule:
    - Exact single leftmost wildcard label (`*.example.com` or `*.sub.example.com`)
      is stripped to its parent domain (`example.com`, `sub.example.com`).
    - Multi-wildcards, partial-label wildcards, and non-leftmost wildcards are rejected.

    IDNA rule:
    - Non-ASCII labels are encoded to punycode via Python's `idna` codec, then validated
      against strict ASCII DNS label rules (`<=63` chars/label, `<=253` chars FQDN).
    """
    if not isinstance(raw_name, str):
        return None, False, "non-string hostname"

    try:
        reject_unsafe_unicode(
            raw_name, label="CT hostname", allow_newlines_and_tab=False
        )
    except SafeIOError:
        return None, False, "forbidden control or invisible Unicode character"

    trimmed = raw_name.strip(" ")
    if not trimmed:
        return None, False, "empty hostname"

    if any(ord(ch) < 33 or ord(ch) == 127 for ch in trimmed):
        return None, False, "contains internal whitespace or control character"

    was_wildcard = False
    candidate = trimmed
    if candidate.startswith("*."):
        was_wildcard = True
        candidate = candidate[2:]
        if not candidate:
            return None, True, "bare wildcard without base domain"

    if "*" in candidate:
        return None, was_wildcard, "unsupported wildcard pattern"

    if candidate.endswith(".."):
        return None, was_wildcard, "multiple trailing dots"
    if candidate.endswith("."):
        candidate = candidate[:-1]
    if not candidate:
        return None, was_wildcard, "empty hostname after stripping trailing dot"
    if candidate.startswith(".") or ".." in candidate:
        return None, was_wildcard, "leading dot or empty label"

    if _is_ip_literal(candidate):
        return None, was_wildcard, "IP literal is not a DNS hostname"

    # Encode non-ASCII labels to punycode ASCII before strict DNS label validation.
    if not candidate.isascii():
        encoded_labels: list[str] = []
        for label in candidate.split("."):
            if not label:
                return None, was_wildcard, "empty label"
            if label.isascii():
                encoded_labels.append(label.lower())
                continue
            try:
                puny = label.encode("idna").decode("ascii").lower()
            except (UnicodeError, ValueError):
                return None, was_wildcard, "invalid IDNA/punycode label"
            if not puny or "." in puny:
                return None, was_wildcard, "invalid IDNA label expansion"
            encoded_labels.append(puny)
        candidate = ".".join(encoded_labels)
    else:
        candidate = candidate.lower()

    try:
        normalized = normalize_domain(candidate)
    except CaptureError as exc:
        return None, was_wildcard, str(exc)

    return normalized, was_wildcard, None


def _extract_entry_raw_names(
    entry: dict[str, Any],
    *,
    idx: int,
    allow_rfc9162_fields: bool,
) -> list[str]:
    names: list[str] = []

    if "name_value" in entry and entry["name_value"] is not None:
        nv = entry["name_value"]
        if not isinstance(nv, str):
            raise CtSnapshotError(
                f"CT entries[{idx}].name_value must be a string, got {type(nv).__name__}"
            )
        normalized_nv = nv.replace("\r\n", "\n").replace("\r", "\n")
        names.extend(normalized_nv.split("\n"))

    if "common_name" in entry and entry["common_name"] is not None:
        cn = entry["common_name"]
        if not isinstance(cn, str):
            raise CtSnapshotError(
                f"CT entries[{idx}].common_name must be a string, got {type(cn).__name__}"
            )
        if cn.strip(" "):
            names.append(cn)

    if allow_rfc9162_fields:
        for field in ("dns_names", "san"):
            if field in entry and entry[field] is not None:
                val = entry[field]
                if not isinstance(val, list):
                    raise CtSnapshotError(
                        f"CT entries[{idx}].{field} must be a list of strings"
                    )
                for item in val:
                    if not isinstance(item, str):
                        raise CtSnapshotError(
                            f"CT entries[{idx}].{field} items must be strings"
                        )
                    names.append(item)

    if len(names) > MAX_CT_NAMES_PER_ENTRY:
        raise CtSnapshotError(
            f"CT entries[{idx}] contains {len(names)} names, exceeding limit ({MAX_CT_NAMES_PER_ENTRY})"
        )
    return names


def _safe_display_value(raw: str) -> str:
    """Escape control/invisible chars and truncate so rejected samples remain clean JSON."""
    cleaned = raw[:256]
    try:
        reject_unsafe_unicode(
            cleaned, label="rejected value", allow_newlines_and_tab=False
        )
    except SafeIOError:
        return ascii(cleaned)
    return cleaned


def _process_entries(
    entries: list[Any],
    *,
    source_format: str,
    allow_rfc9162_fields: bool,
    snapshot_timestamp: str | None = None,
    source: str | None = None,
    domain: str | None = None,
    max_entries: int = MAX_CT_ENTRIES,
    max_total_names: int = MAX_CT_TOTAL_NAMES,
) -> CtSnapshotData:
    if len(entries) > max_entries:
        raise CtSnapshotError(
            f"CT snapshot entry count ({len(entries)}) exceeds maximum allowed ({max_entries})"
        )

    valid_names: set[str] = set()
    rejected_map: dict[tuple[str, str], CtRejectedName] = {}
    rejected_count = 0
    wildcard_stripped = 0
    total_raw_names = 0

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise CtSnapshotError(
                f"CT entries[{idx}] must be a JSON object, got {type(entry).__name__}"
            )
        raw_names = _extract_entry_raw_names(
            entry, idx=idx, allow_rfc9162_fields=allow_rfc9162_fields
        )
        total_raw_names += len(raw_names)
        if total_raw_names > max_total_names:
            raise CtSnapshotError(
                f"CT snapshot total name count exceeds maximum allowed ({max_total_names})"
            )

        for raw_name in raw_names:
            if raw_name == "":
                continue
            normalized, was_wildcard, reason = normalize_ct_hostname(raw_name)
            if was_wildcard and normalized is not None:
                wildcard_stripped += 1
            if normalized is not None:
                valid_names.add(normalized)
            else:
                rejected_count += 1
                if len(rejected_map) < MAX_STORED_REJECTED_NAMES:
                    display_val = _safe_display_value(raw_name)
                    key = (display_val, reason or "invalid hostname")
                    rejected_map.setdefault(
                        key,
                        CtRejectedName(
                            value=display_val,
                            reason=reason or "invalid hostname",
                        ),
                    )

    sorted_rejected = tuple(rejected_map[k] for k in sorted(rejected_map))
    return CtSnapshotData(
        source_format=source_format,
        entry_count=len(entries),
        names=tuple(sorted(valid_names)),
        wildcard_names_stripped=wildcard_stripped,
        rejected_count=rejected_count,
        rejected_names=sorted_rejected,
        snapshot_timestamp=snapshot_timestamp,
        source=source,
        domain=domain,
    )


def load_ct_snapshot_text(
    text: str,
    *,
    max_entries: int = MAX_CT_ENTRIES,
    max_total_names: int = MAX_CT_TOTAL_NAMES,
) -> CtSnapshotData:
    """Parse and normalize a crt.sh JSON array or RFC 9162-shaped JSON snapshot."""
    parsed = strict_parse_ct_json(text)

    if isinstance(parsed, list):
        return _process_entries(
            parsed,
            source_format="crtsh",
            allow_rfc9162_fields=False,
            source="crtsh",
            max_entries=max_entries,
            max_total_names=max_total_names,
        )

    if isinstance(parsed, dict):
        unknown_top = set(parsed.keys()) - _RFC9162_TOP_KEYS
        if unknown_top:
            raise CtSnapshotError(
                f"Unknown top-level CT snapshot keys: {', '.join(sorted(unknown_top))}"
            )
        entries = parsed.get("entries")
        if not isinstance(entries, list):
            raise CtSnapshotError(
                "RFC 9162 CT snapshot object must contain an 'entries' array"
            )

        raw_ts_a = parsed.get("snapshot_timestamp")
        raw_ts_b = parsed.get("captured_at")
        if raw_ts_a is not None and raw_ts_b is not None:
            raise CtSnapshotError(
                "CT snapshot must specify only one of 'snapshot_timestamp' or 'captured_at'"
            )
        raw_ts = raw_ts_a if raw_ts_a is not None else raw_ts_b
        snapshot_timestamp: str | None = None
        if raw_ts is not None:
            if not isinstance(raw_ts, str):
                raise CtSnapshotError("CT snapshot timestamp must be a string")
            try:
                snapshot_timestamp = normalize_rfc3339_utc(raw_ts)
            except ValueError as exc:
                raise CtSnapshotError(
                    f"Invalid CT snapshot timestamp {raw_ts!r}: {exc}"
                ) from exc

        raw_source = parsed.get("source")
        source_str: str | None = None
        if raw_source is not None:
            if not isinstance(raw_source, str):
                raise CtSnapshotError("CT snapshot 'source' must be a string")
            try:
                reject_unsafe_unicode(
                    raw_source,
                    label="CT snapshot 'source'",
                    allow_newlines_and_tab=False,
                )
            except SafeIOError as exc:
                raise CtSnapshotError(str(exc)) from exc
            source_str = raw_source.strip(" ") or None

        raw_domain = parsed.get("domain")
        norm_domain: str | None = None
        if raw_domain is not None:
            try:
                norm_domain = normalize_domain(raw_domain)
            except CaptureError as exc:
                raise CtSnapshotError(
                    f"Invalid CT snapshot 'domain' {raw_domain!r}: {exc}"
                ) from exc

        return _process_entries(
            entries,
            source_format="rfc9162-snapshot",
            allow_rfc9162_fields=True,
            snapshot_timestamp=snapshot_timestamp,
            source=source_str or "rfc9162-snapshot",
            domain=norm_domain,
            max_entries=max_entries,
            max_total_names=max_total_names,
        )

    raise CtSnapshotError(
        f"CT snapshot root must be a JSON array (crt.sh) or object (RFC 9162 snapshot), got {type(parsed).__name__}"
    )


def load_ct_snapshot_file(
    path: str | Path,
    *,
    max_bytes: int = DEFAULT_MAX_CT_BYTES,
    max_entries: int = MAX_CT_ENTRIES,
    max_total_names: int = MAX_CT_TOTAL_NAMES,
) -> CtSnapshotData:
    """Safely read and parse an offline CT-log snapshot JSON file."""
    try:
        text = safe_read_utf8_text(
            path,
            max_bytes=max_bytes,
            label="CT snapshot file",
            reject_controls=True,
        )
    except SafeIOError as exc:
        raise CtSnapshotError(str(exc)) from exc
    return load_ct_snapshot_text(
        text,
        max_entries=max_entries,
        max_total_names=max_total_names,
    )
