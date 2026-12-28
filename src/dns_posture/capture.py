"""Strict RFC 8259 JSON capture loader and deterministic DNS capture normalizer."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import dns.rcode

from dns_posture.envelope import (
    _check_str_surrogates,
    _reject_lone_surrogates,
    _reject_non_finite_float,
)
from dns_posture.records import (
    ParsedRecord,
    RecordParseError,
    normalize_rdtype,
    parse_rdata_text,
)

CAPTURE_SCHEMA_VERSION = "1"
MAX_JSON_DEPTH = 64

_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_FORBIDDEN_DOMAIN_CHARS = set(":/?#\\@")
_TOP_LEVEL_KEYS = frozenset({"schema_version", "responses", "domain", "notes"})
_RESPONSE_KEYS = frozenset({"name", "rdtype", "rcode", "records", "ttl"})
_RECORD_ENTRY_KEYS = frozenset({"rdata", "ttl"})


class CaptureError(ValueError):
    """Raised on invalid domain names, malformed JSON captures, or bad DNS entries."""


def normalize_domain(domain: str) -> str:
    """Validate and normalize a DNS domain/owner name to lowercase without trailing dot.

    Allows underscore-prefixed owner labels (RFC 8552) for DMARC, DKIM, and TLSA.
    Rejects URLs, paths, ports, wildcards, internal whitespace, control characters,
    multiple trailing dots, and labels exceeding RFC 1035 limits.
    """
    if not isinstance(domain, str):
        raise CaptureError(f"Domain must be a string, got {type(domain).__name__}")

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in domain):
        raise CaptureError(f"Domain contains control characters: {domain!r}")
    raw = domain.strip(" ")
    if not raw:
        raise CaptureError("Domain must not be empty")
    if any(ord(ch) < 33 or ord(ch) == 127 for ch in raw):
        raise CaptureError(
            f"Domain contains whitespace or control characters: {domain!r}"
        )
    if any(ch in _FORBIDDEN_DOMAIN_CHARS for ch in raw):
        raise CaptureError(
            f"Domain must be a bare DNS name, not a URL or path: {domain!r}"
        )
    if "*" in raw:
        raise CaptureError(f"Wildcard domains are not supported: {domain!r}")
    if raw.endswith(".."):
        raise CaptureError(f"Invalid trailing dots in domain: {domain!r}")

    normalized = raw[:-1].lower() if raw.endswith(".") else raw.lower()
    if not normalized:
        raise CaptureError(f"Invalid empty domain after stripping dot: {domain!r}")
    if normalized.startswith("."):
        raise CaptureError(f"Domain must not start with a dot: {domain!r}")
    if ".." in normalized:
        raise CaptureError(f"Domain contains empty label: {domain!r}")
    if len(normalized) > 253:
        raise CaptureError(f"Domain exceeds 253-character DNS limit: {domain!r}")

    labels = normalized.split(".")
    for label in labels:
        if len(label) > 63:
            raise CaptureError(f"DNS label exceeds 63 characters: {label!r}")
        if not _LABEL_RE.match(label):
            raise CaptureError(f"Invalid DNS label: {label!r}")

    return normalized


def _normalize_rcode(rcode: Any) -> str:
    if rcode is None:
        return "NOERROR"
    if not isinstance(rcode, str):
        raise CaptureError(f"RCODE must be a non-empty string, got {rcode!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in rcode):
        raise CaptureError(f"RCODE contains control characters: {rcode!r}")
    if rcode != rcode.strip() or not rcode:
        raise CaptureError(
            f"RCODE must be a non-empty string without surrounding whitespace: {rcode!r}"
        )
    text = rcode.upper()
    try:
        code = dns.rcode.from_text(text)
    except (dns.rcode.UnknownRcode, ValueError) as exc:
        raise CaptureError(f"Unknown DNS RCODE: {rcode!r}") from exc
    return dns.rcode.to_text(code).upper()


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Pre-scan JSON nesting depth outside string literals to bound recursion."""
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
                raise CaptureError(
                    f"JSON nesting depth exceeds maximum allowed ({max_depth})"
                )
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def _reject_json_constant(token: str) -> Any:
    raise CaptureError(f"Non-RFC-8259 JSON constant not allowed: {token!r}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        try:
            _check_str_surrogates(key)
        except ValueError as exc:
            raise CaptureError(str(exc)) from exc
        if key in obj:
            raise CaptureError(f"Duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def _reject_overflow_float(token: str) -> float:
    try:
        return _reject_non_finite_float(token)
    except ValueError as exc:
        raise CaptureError(str(exc)) from exc


def strict_parse_capture_json(text: str, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Strictly parse capture JSON per RFC 8259 with depth and duplicate-key guards."""
    if not isinstance(text, str):
        raise CaptureError("Capture input must be UTF-8 text")
    try:
        _check_str_surrogates(text)
    except ValueError as exc:
        raise CaptureError(str(exc)) from exc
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
    except CaptureError:
        raise
    except RecursionError as exc:
        raise CaptureError(
            f"JSON nesting depth caused recursion error (max {max_depth})"
        ) from exc
    except (json.JSONDecodeError, ValueError) as exc:
        raise CaptureError(f"Invalid JSON capture: {exc}") from exc


@dataclass(frozen=True)
class CaptureResponse:
    """Normalized, TTL-stripped, sorted DNS response entry from a capture file."""

    name: str
    rdtype: str
    rcode: str
    records: tuple[ParsedRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "rcode": self.rcode,
            "rdtype": self.rdtype,
            "records": [rec.rdata for rec in self.records],
        }


@dataclass(frozen=True)
class CaptureData:
    """Normalized offline DNS capture dataset."""

    schema_version: str
    responses: dict[tuple[str, str], CaptureResponse]
    domain: str | None = None

    def to_dict(self) -> dict[str, Any]:
        ordered = [self.responses[key].to_dict() for key in sorted(self.responses)]
        payload: dict[str, Any] = {
            "responses": ordered,
            "schema_version": self.schema_version,
        }
        if self.domain is not None:
            payload["domain"] = self.domain
        return payload


def _parse_record_list(rdtype: str, raw_records: Any) -> tuple[ParsedRecord, ...]:
    if not isinstance(raw_records, list):
        raise CaptureError(
            f"Response 'records' must be a list for {rdtype}, got {type(raw_records).__name__}"
        )
    by_rdata: dict[str, ParsedRecord] = {}
    for entry in raw_records:
        if isinstance(entry, str):
            rdata_text = entry
        elif isinstance(entry, dict):
            unknown = set(entry.keys()) - _RECORD_ENTRY_KEYS
            if unknown:
                raise CaptureError(
                    f"Unknown keys in record entry: {', '.join(sorted(unknown))}"
                )
            if "rdata" not in entry or not isinstance(entry["rdata"], str):
                raise CaptureError("Record entry object must contain string 'rdata'")
            # TTL field (if present) is intentionally stripped for determinism.
            rdata_text = entry["rdata"]
        else:
            raise CaptureError(
                f"Record entry must be a string or object with 'rdata', got {type(entry).__name__}"
            )
        try:
            parsed = parse_rdata_text(rdtype, rdata_text)
        except RecordParseError as exc:
            raise CaptureError(str(exc)) from exc
        by_rdata[parsed.rdata] = parsed

    return tuple(by_rdata[key] for key in sorted(by_rdata))


def load_capture_text(text: str) -> CaptureData:
    """Parse and normalize a capture JSON string (TTLs stripped, RRsets sorted)."""
    data = strict_parse_capture_json(text)
    if not isinstance(data, dict):
        raise CaptureError("Capture root must be a JSON object")

    unknown_top = set(data.keys()) - _TOP_LEVEL_KEYS
    if unknown_top:
        raise CaptureError(
            f"Unknown top-level capture keys: {', '.join(sorted(unknown_top))}"
        )

    version = data.get("schema_version")
    if version != CAPTURE_SCHEMA_VERSION:
        raise CaptureError(
            f"Unsupported capture schema_version {version!r}; expected {CAPTURE_SCHEMA_VERSION!r}"
        )

    domain_val = data.get("domain")
    normalized_domain = normalize_domain(domain_val) if domain_val is not None else None

    raw_responses = data.get("responses")
    if not isinstance(raw_responses, list):
        raise CaptureError("Capture 'responses' must be a JSON array")

    responses: dict[tuple[str, str], CaptureResponse] = {}
    for idx, item in enumerate(raw_responses):
        if not isinstance(item, dict):
            raise CaptureError(f"Capture responses[{idx}] must be a JSON object")
        unknown_resp = set(item.keys()) - _RESPONSE_KEYS
        if unknown_resp:
            raise CaptureError(
                f"Unknown keys in responses[{idx}]: {', '.join(sorted(unknown_resp))}"
            )
        if "name" not in item:
            raise CaptureError(f"Missing 'name' in responses[{idx}]")
        if "rdtype" not in item:
            raise CaptureError(f"Missing 'rdtype' in responses[{idx}]")

        name = normalize_domain(item["name"])
        try:
            rdtype = normalize_rdtype(item["rdtype"])
        except RecordParseError as exc:
            raise CaptureError(f"Invalid rdtype in responses[{idx}]: {exc}") from exc

        rcode = _normalize_rcode(item.get("rcode"))
        # Response-level 'ttl' (if present) is intentionally stripped for determinism.
        records = _parse_record_list(rdtype, item.get("records", []))

        key = (name, rdtype)
        if key in responses:
            raise CaptureError(
                f"Duplicate capture response entry for ({name}, {rdtype})"
            )
        responses[key] = CaptureResponse(
            name=name,
            rdtype=rdtype,
            rcode=rcode,
            records=records,
        )

    return CaptureData(
        schema_version=CAPTURE_SCHEMA_VERSION,
        responses=responses,
        domain=normalized_domain,
    )


def load_capture_file(path: str | Path) -> CaptureData:
    """Read a UTF-8 JSON capture file strictly and return normalized CaptureData."""
    file_path = Path(path)
    if not file_path.exists() or not file_path.is_file():
        raise CaptureError(f"Capture file not found: {path}")
    try:
        raw_bytes = file_path.read_bytes()
        text = raw_bytes.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CaptureError(f"Failed to read capture file {path}: {exc}") from exc
    return load_capture_text(text)
