"""Safe offline BIND master zone-file and AXFR artifact parser.

Security invariants:
- NEVER executes `$INCLUDE` (prevents arbitrary local file read).
- NEVER executes `$GENERATE` (prevents CPU/memory expansion bombs).
- Fails closed on any unsupported `$DIRECTIVE`.
- Enforces hard bounds on file bytes, line length, logical record length, and total RRs.
- Zero live AXFR or DNS network calls.
- Rejects Unicode Cc (except LF/CR/TAB), Cf (BiDi/zero-width/BOM), Cs, U+2028/U+2029.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import dns.exception
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype

from dns_posture.capture import (
    CAPTURE_SCHEMA_VERSION,
    CaptureData,
    CaptureError,
    CaptureResponse,
    normalize_domain,
)
from dns_posture.records import (
    PARSABLE_RECORD_TYPE_SET,
    ParsedRecord,
    RecordParseError,
    parse_rdata_object,
)
from dns_posture.safe_io import (
    DEFAULT_MAX_ZONE_BYTES,
    SafeIOError,
    reject_unsafe_unicode,
    safe_read_utf8_text,
)

MAX_ZONE_RECORDS = 100_000
MAX_ZONE_LINE_LENGTH = 65_536
MAX_ZONE_LOGICAL_RECORD_LENGTH = 65_536
MAX_TTL_SECONDS = 2_147_483_647  # RFC 2181 §8

_TTL_RE = re.compile(r"\A([0-9]+)([smhdwSMHDW]?)\Z")
_TTL_UNIT_MULT: dict[str, int] = {
    "": 1,
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86400,
    "w": 604800,
}
_FORBIDDEN_DIRECTIVES: dict[str, str] = {
    "$INCLUDE": "Directive $INCLUDE is forbidden (local file read refused)",
    "$GENERATE": "Directive $GENERATE is forbidden (expansion bomb refused)",
}
_DISALLOWED_ZONE_RDTYPES = frozenset(
    {"ANY", "AXFR", "IXFR", "MAILA", "MAILB", "OPT", "TSIG", "TKEY"}
)
_KNOWN_CLASSES = frozenset({"IN", "CH", "HS", "NONE", "ANY"})
_TOKEN_WHITESPACE = frozenset({" ", "\t"})


class ZoneParseError(ValueError):
    """Raised when a BIND zone file or AXFR artifact is invalid or unsafe."""


@dataclass(frozen=True)
class ZoneRecord:
    """Single normalized DNS resource record parsed from a zone file or AXFR artifact."""

    owner: str  # lowercase, no trailing dot (or wildcard like '*.example.com')
    rdtype: str
    rdata: str
    is_wildcard: bool
    parsed: ParsedRecord | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_wildcard": self.is_wildcard,
            "owner": self.owner,
            "rdata": self.rdata,
            "rdtype": self.rdtype,
        }


@dataclass(frozen=True)
class ZoneData:
    """Normalized offline zone or AXFR dataset with TTLs stripped and RRs sorted."""

    source_format: str  # "bind-zone" | "axfr"
    origin: str | None
    records: tuple[ZoneRecord, ...]
    owner_names: tuple[str, ...]
    wildcard_owners: tuple[str, ...]
    record_type_counts: dict[str, int]

    def summary(self) -> dict[str, Any]:
        return {
            "origin": self.origin,
            "owner_count": len(self.owner_names),
            "record_count": len(self.records),
            "record_type_counts": dict(sorted(self.record_type_counts.items())),
            "source_format": self.source_format,
            "wildcard_owners": list(self.wildcard_owners),
        }

    def to_capture_data(self, domain: str | None = None) -> CaptureData:
        """Convert parsable non-wildcard zone records to normalized CaptureData."""
        grouped: dict[tuple[str, str], dict[str, ParsedRecord]] = {}
        for rec in self.records:
            if rec.is_wildcard:
                continue
            if rec.rdtype not in PARSABLE_RECORD_TYPE_SET or rec.parsed is None:
                continue
            key = (rec.owner, rec.rdtype)
            bucket = grouped.setdefault(key, {})
            bucket[rec.parsed.rdata] = rec.parsed

        responses: dict[tuple[str, str], CaptureResponse] = {}
        for (owner, rdtype), by_rdata in sorted(grouped.items()):
            responses[(owner, rdtype)] = CaptureResponse(
                name=owner,
                rdtype=rdtype,
                rcode="NOERROR",
                records=tuple(by_rdata[k] for k in sorted(by_rdata)),
            )

        target_domain = domain if domain is not None else self.origin
        return CaptureData(
            schema_version=CAPTURE_SCHEMA_VERSION,
            responses=responses,
            domain=target_domain,
        )


def merge_capture_data(
    *datasets: CaptureData, domain: str | None = None
) -> CaptureData:
    """Merge multiple offline CaptureData datasets deterministically (dedup + sort)."""
    grouped: dict[tuple[str, str], dict[str, ParsedRecord]] = {}
    rcodes: dict[tuple[str, str], str] = {}
    chosen_domain = domain

    for ds in datasets:
        if chosen_domain is None and ds.domain is not None:
            chosen_domain = ds.domain
        for key, resp in ds.responses.items():
            bucket = grouped.setdefault(key, {})
            for rec in resp.records:
                bucket[rec.rdata] = rec
            if key not in rcodes or resp.records:
                rcodes[key] = resp.rcode

    responses: dict[tuple[str, str], CaptureResponse] = {}
    for key in sorted(grouped):
        name, rdtype = key
        by_rdata = grouped[key]
        responses[key] = CaptureResponse(
            name=name,
            rdtype=rdtype,
            rcode=rcodes.get(key, "NOERROR"),
            records=tuple(by_rdata[k] for k in sorted(by_rdata)),
        )

    return CaptureData(
        schema_version=CAPTURE_SCHEMA_VERSION,
        responses=responses,
        domain=chosen_domain,
    )


def _parse_ttl_token(token: str) -> int | None:
    """Parse an RFC 1035/2308 TTL token with ASCII digits only; return None if not TTL-shaped."""
    match = _TTL_RE.match(token)
    if not match:
        return None
    value_str, unit = match.groups()
    try:
        value = int(value_str, 10) * _TTL_UNIT_MULT[unit.lower()]
    except (ValueError, OverflowError) as exc:
        raise ZoneParseError(f"Invalid TTL value {token!r}: {exc}") from exc
    if value < 0 or value > MAX_TTL_SECONDS:
        raise ZoneParseError(
            f"TTL value out of range (0..{MAX_TTL_SECONDS}): {token!r}"
        )
    return value


def _strip_comment_and_update_state(
    line: str,
    *,
    line_no: int,
    in_quotes: bool,
    escaped: bool,
    paren_depth: int,
) -> tuple[str, bool, bool, int, bool]:
    """Scan a physical line tracking quotes, escapes, parens, and unquoted ';' comments.

    Returns `(cleaned_segment, in_quotes, escaped, paren_depth, saw_directive_in_parens)`.
    """
    out: list[str] = []
    saw_paren_directive = False
    at_line_token_start = True

    for ch in line:
        if escaped:
            out.append(ch)
            escaped = False
            at_line_token_start = False
            continue

        if ch == "\\":
            out.append(ch)
            escaped = True
            at_line_token_start = False
            continue

        if ch == '"':
            out.append(ch)
            in_quotes = not in_quotes
            at_line_token_start = False
            continue

        if in_quotes:
            out.append(ch)
            continue

        if ch == ";":
            break

        if ch == "(":
            if paren_depth >= 1:
                raise ZoneParseError(
                    f"Line {line_no}: nested '(' is not allowed in zone records"
                )
            paren_depth += 1
            out.append(" ")
            at_line_token_start = False
            continue

        if ch == ")":
            if paren_depth == 0:
                raise ZoneParseError(f"Line {line_no}: unmatched ')' in zone record")
            paren_depth -= 1
            out.append(" ")
            at_line_token_start = False
            continue

        if ch in _TOKEN_WHITESPACE:
            out.append(ch)
            continue

        if at_line_token_start and paren_depth > 0 and ch == "$":
            saw_paren_directive = True
        at_line_token_start = False
        out.append(ch)

    return "".join(out), in_quotes, escaped, paren_depth, saw_paren_directive


def _iter_logical_statements(text: str) -> list[tuple[int, bool, str]]:
    """Collapse BIND master-file lines into `(start_line_no, indented, statement)` tuples."""
    statements: list[tuple[int, bool, str]] = []
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    current_parts: list[str] = []
    current_start_line = 0
    current_indented = False
    current_len = 0
    in_quotes = False
    escaped = False
    paren_depth = 0

    for line_no, raw_line in enumerate(lines, start=1):
        if len(raw_line) > MAX_ZONE_LINE_LENGTH:
            raise ZoneParseError(
                f"Line {line_no}: line length {len(raw_line)} exceeds limit ({MAX_ZONE_LINE_LENGTH})"
            )

        cleaned, in_quotes, escaped, paren_depth, saw_paren_directive = (
            _strip_comment_and_update_state(
                raw_line,
                line_no=line_no,
                in_quotes=in_quotes,
                escaped=escaped,
                paren_depth=paren_depth,
            )
        )

        if saw_paren_directive:
            stripped = cleaned.lstrip(" \t")
            directive = stripped.split(None, 1)[0].upper() if stripped else "$"
            reason = _FORBIDDEN_DIRECTIVES.get(
                directive,
                f"Directive {directive!r} is not allowed inside multi-line records",
            )
            raise ZoneParseError(f"Line {line_no}: {reason}")

        if not current_parts:
            if not cleaned.strip(" \t"):
                if paren_depth > 0:
                    current_start_line = line_no
                    current_indented = cleaned[:1] in _TOKEN_WHITESPACE
                    current_parts.append("")
                continue
            current_start_line = line_no
            current_indented = cleaned[:1] in _TOKEN_WHITESPACE
            segment = cleaned.strip(" \t")
            current_len = len(segment)
            current_parts.append(segment)
        else:
            segment = cleaned.strip(" \t")
            if segment:
                current_len += 1 + len(segment)
                if current_len > MAX_ZONE_LOGICAL_RECORD_LENGTH:
                    raise ZoneParseError(
                        f"Line {current_start_line}: logical record exceeds "
                        f"maximum length ({MAX_ZONE_LOGICAL_RECORD_LENGTH})"
                    )
                current_parts.append(segment)

        if paren_depth == 0:
            if in_quotes:
                raise ZoneParseError(
                    f"Line {line_no}: unterminated quoted string in zone record"
                )
            if escaped:
                raise ZoneParseError(
                    f"Line {line_no}: trailing backslash escape in zone record"
                )
            joined = " ".join(part for part in current_parts if part)
            if joined:
                statements.append((current_start_line, current_indented, joined))
            current_parts = []
            current_len = 0

    if paren_depth > 0:
        raise ZoneParseError(
            f"Line {current_start_line}: unterminated '(' at end of zone input"
        )
    if in_quotes:
        raise ZoneParseError("Unterminated quoted string at end of zone input")
    if escaped:
        raise ZoneParseError("Trailing backslash escape at end of zone input")

    return statements


def _tokenize_outside_quotes(statement: str) -> list[tuple[str, int, int]]:
    """Split a single-line statement into `(token, start_idx, end_idx)` respecting quotes."""
    tokens: list[tuple[str, int, int]] = []
    n = len(statement)
    idx = 0

    while idx < n:
        while idx < n and statement[idx] in _TOKEN_WHITESPACE:
            idx += 1
        if idx >= n:
            break
        start = idx
        in_quotes = False
        escaped = False
        while idx < n:
            ch = statement[idx]
            if escaped:
                escaped = False
                idx += 1
                continue
            if ch == "\\":
                escaped = True
                idx += 1
                continue
            if ch == '"':
                in_quotes = not in_quotes
                idx += 1
                continue
            if not in_quotes and ch in _TOKEN_WHITESPACE:
                break
            idx += 1
        tokens.append((statement[start:idx], start, idx))

    return tokens


def _normalize_owner_name(
    raw_owner: str,
    *,
    origin: str | None,
    line_no: int,
) -> tuple[str, bool]:
    """Resolve an owner token against `$ORIGIN` and return `(normalized_name, is_wildcard)`.

    For wildcard owners like `*.example.com.` or `*`, returns `("*.example.com", True)`.
    """
    if raw_owner == "@":
        if origin is None:
            raise ZoneParseError(
                f"Line {line_no}: '@' owner used before $ORIGIN is defined"
            )
        return origin, False

    if raw_owner == "*":
        if origin is None:
            raise ZoneParseError(
                f"Line {line_no}: wildcard '*' owner used before $ORIGIN is defined"
            )
        fqdn = f"*.{origin}"
        if len(fqdn) > 253:
            raise ZoneParseError(
                f"Line {line_no}: wildcard owner exceeds 253 characters: {fqdn!r}"
            )
        return fqdn, True

    is_fqdn = raw_owner.endswith(".")
    candidate = raw_owner
    if not is_fqdn:
        if origin is None:
            raise ZoneParseError(
                f"Line {line_no}: relative owner {raw_owner!r} used before $ORIGIN is defined"
            )
        candidate = f"{raw_owner}.{origin}."

    if candidate.startswith("*."):
        base_raw = candidate[2:]
        if "*" in base_raw:
            raise ZoneParseError(
                f"Line {line_no}: invalid multi-wildcard owner name {raw_owner!r}"
            )
        try:
            base = normalize_domain(base_raw)
        except CaptureError as exc:
            raise ZoneParseError(
                f"Line {line_no}: invalid wildcard owner {raw_owner!r}: {exc}"
            ) from exc
        fqdn = f"*.{base}"
        if len(fqdn) > 253:
            raise ZoneParseError(
                f"Line {line_no}: wildcard owner exceeds 253 characters: {fqdn!r}"
            )
        return fqdn, True

    if "*" in candidate:
        raise ZoneParseError(
            f"Line {line_no}: invalid non-leftmost wildcard owner {raw_owner!r}"
        )

    try:
        return normalize_domain(candidate), False
    except CaptureError as exc:
        raise ZoneParseError(
            f"Line {line_no}: invalid owner name {raw_owner!r}: {exc}"
        ) from exc


def _parse_origin_directive(
    tokens: list[tuple[str, int, int]],
    *,
    current_origin: str | None,
    line_no: int,
) -> str:
    if len(tokens) != 2:
        raise ZoneParseError(
            f"Line {line_no}: $ORIGIN requires exactly one domain argument"
        )
    raw = tokens[1][0]
    if raw == "@":
        if current_origin is None:
            raise ZoneParseError(
                f"Line {line_no}: $ORIGIN '@' used with no previous origin"
            )
        return current_origin
    if raw.endswith("."):
        try:
            return normalize_domain(raw)
        except CaptureError as exc:
            raise ZoneParseError(
                f"Line {line_no}: invalid $ORIGIN domain {raw!r}: {exc}"
            ) from exc
    if current_origin is None:
        raise ZoneParseError(
            f"Line {line_no}: relative $ORIGIN {raw!r} used with no previous origin"
        )
    try:
        return normalize_domain(f"{raw}.{current_origin}.")
    except CaptureError as exc:
        raise ZoneParseError(
            f"Line {line_no}: invalid relative $ORIGIN {raw!r}: {exc}"
        ) from exc


def _parse_rr_header(
    tokens: list[tuple[str, int, int]],
    *,
    indented: bool,
    last_owner: str | None,
    last_is_wildcard: bool,
    origin: str | None,
    line_no: int,
) -> tuple[str, bool, str, int]:
    """Parse owner, optional TTL/class in either order, and rdtype.

    Returns `(owner, is_wildcard, rdtype, rdata_start_offset)`.
    """
    pos = 0
    if indented:
        if last_owner is None:
            raise ZoneParseError(
                f"Line {line_no}: indented record has no preceding owner name"
            )
        owner = last_owner
        is_wildcard = last_is_wildcard
    else:
        if not tokens:
            raise ZoneParseError(f"Line {line_no}: empty record statement")
        owner, is_wildcard = _normalize_owner_name(
            tokens[0][0], origin=origin, line_no=line_no
        )
        pos = 1

    if pos >= len(tokens):
        raise ZoneParseError(f"Line {line_no}: record missing type and rdata")

    seen_ttl = False
    seen_class = False
    while pos < len(tokens):
        tok_upper = tokens[pos][0].upper()
        if not seen_class and tok_upper in _KNOWN_CLASSES:
            if tok_upper != "IN":
                raise ZoneParseError(
                    f"Line {line_no}: unsupported DNS class {tokens[pos][0]!r}; only IN is supported"
                )
            seen_class = True
            pos += 1
            continue
        if not seen_ttl:
            ttl_val = _parse_ttl_token(tokens[pos][0])
            if ttl_val is not None:
                seen_ttl = True
                pos += 1
                continue
        break

    if pos >= len(tokens):
        raise ZoneParseError(f"Line {line_no}: record missing type and rdata")

    rdtype_token = tokens[pos][0].upper()
    if rdtype_token in _DISALLOWED_ZONE_RDTYPES:
        raise ZoneParseError(
            f"Line {line_no}: pseudo-type {rdtype_token!r} is not allowed in zone records"
        )
    try:
        rdtype_enum = dns.rdatatype.from_text(rdtype_token)
    except (dns.rdatatype.UnknownRdatatype, ValueError) as exc:
        raise ZoneParseError(
            f"Line {line_no}: unknown or unsupported record type {tokens[pos][0]!r}"
        ) from exc
    rdtype = dns.rdatatype.to_text(rdtype_enum).upper()
    if rdtype in _DISALLOWED_ZONE_RDTYPES:
        raise ZoneParseError(
            f"Line {line_no}: pseudo-type {rdtype!r} is not allowed in zone records"
        )

    pos += 1
    if pos >= len(tokens):
        raise ZoneParseError(
            f"Line {line_no}: record {owner} {rdtype} is missing rdata"
        )
    rdata_start = tokens[pos][1]
    return owner, is_wildcard, rdtype, rdata_start


def _parse_zone_rdata(
    rdtype: str,
    rdata_text: str,
    *,
    origin: str | None,
    line_no: int,
) -> tuple[str, ParsedRecord | None]:
    """Parse rdata safely using dnspython with optional `$ORIGIN` resolution."""
    origin_name: dns.name.Name | None = None
    if origin is not None:
        try:
            origin_name = dns.name.from_text(origin + ".")
        except (dns.exception.DNSException, ValueError) as exc:
            raise ZoneParseError(
                f"Line {line_no}: invalid origin for rdata parsing: {exc}"
            ) from exc

    try:
        rdtype_enum = dns.rdatatype.from_text(rdtype)
        rd = dns.rdata.from_text(
            dns.rdataclass.IN,
            rdtype_enum,
            rdata_text.strip(),
            origin=origin_name,
            relativize=False,
        )
    except (dns.exception.DNSException, ValueError, TypeError, OverflowError) as exc:
        raise ZoneParseError(
            f"Line {line_no}: invalid {rdtype} rdata {rdata_text!r}: {exc}"
        ) from exc

    if rdtype in PARSABLE_RECORD_TYPE_SET:
        try:
            parsed = parse_rdata_object(rdtype, rd)
        except (RecordParseError, ValueError, TypeError) as exc:
            raise ZoneParseError(
                f"Line {line_no}: failed to normalize {rdtype} rdata: {exc}"
            ) from exc
        return parsed.rdata, parsed

    # Canonicalize domain-name fields in common zone/AXFR RR types (RFC 4034 §6.2)
    # so case variations deduplicate identically across zone files and AXFR exports.
    if rdtype in ("NS", "PTR"):
        return rd.target.to_text().lower(), None
    if rdtype == "SOA":
        return (
            f"{rd.mname.to_text().lower()} {rd.rname.to_text().lower()} "
            f"{int(rd.serial)} {int(rd.refresh)} {int(rd.retry)} "
            f"{int(rd.expire)} {int(rd.minimum)}"
        ), None
    if rdtype == "SRV":
        return (
            f"{int(rd.priority)} {int(rd.weight)} {int(rd.port)} "
            f"{rd.target.to_text().lower()}"
        ), None

    return rd.to_text(), None


def parse_zone_text(
    text: str,
    *,
    origin: str | None = None,
    source_format: str = "bind-zone",
    max_records: int = MAX_ZONE_RECORDS,
) -> ZoneData:
    """Safely parse BIND master zone-file or AXFR artifact text offline.

    Refuses `$INCLUDE`, `$GENERATE`, and unknown `$DIRECTIVE` lines (fail closed).
    """
    if not isinstance(text, str):
        raise ZoneParseError("Zone input must be UTF-8 text")
    try:
        reject_unsafe_unicode(
            text, label=f"{source_format} input", allow_newlines_and_tab=True
        )
    except SafeIOError as exc:
        raise ZoneParseError(str(exc)) from exc

    current_origin: str | None = None
    if origin is not None:
        try:
            current_origin = normalize_domain(origin)
        except CaptureError as exc:
            raise ZoneParseError(f"Invalid initial origin {origin!r}: {exc}") from exc

    try:
        statements = _iter_logical_statements(text)
    except ZoneParseError:
        raise
    except (ValueError, TypeError, OverflowError, RecursionError) as exc:
        raise ZoneParseError(f"Failed to tokenize zone input: {exc}") from exc

    dedup: dict[tuple[str, str, str], ZoneRecord] = {}
    last_owner: str | None = None
    last_is_wildcard = False
    inferred_origin: str | None = current_origin

    for line_no, indented, statement in statements:
        tokens = _tokenize_outside_quotes(statement)
        if not tokens:
            continue

        first_tok = tokens[0][0]
        if first_tok.startswith("$"):
            directive = first_tok.upper()
            if directive in _FORBIDDEN_DIRECTIVES:
                raise ZoneParseError(
                    f"Line {line_no}: {_FORBIDDEN_DIRECTIVES[directive]}"
                )
            if directive == "$ORIGIN":
                current_origin = _parse_origin_directive(
                    tokens, current_origin=current_origin, line_no=line_no
                )
                if inferred_origin is None:
                    inferred_origin = current_origin
                continue
            if directive == "$TTL":
                if len(tokens) != 2:
                    raise ZoneParseError(
                        f"Line {line_no}: $TTL requires exactly one value"
                    )
                if _parse_ttl_token(tokens[1][0]) is None:
                    raise ZoneParseError(
                        f"Line {line_no}: invalid $TTL value {tokens[1][0]!r}"
                    )
                continue
            raise ZoneParseError(
                f"Line {line_no}: unsupported zone directive {first_tok!r}"
            )

        owner, is_wildcard, rdtype, rdata_start = _parse_rr_header(
            tokens,
            indented=indented,
            last_owner=last_owner,
            last_is_wildcard=last_is_wildcard,
            origin=current_origin,
            line_no=line_no,
        )
        last_owner = owner
        last_is_wildcard = is_wildcard

        rdata_raw = statement[rdata_start:].strip()
        canonical_rdata, parsed = _parse_zone_rdata(
            rdtype,
            rdata_raw,
            origin=current_origin,
            line_no=line_no,
        )

        if rdtype == "SOA" and not is_wildcard and inferred_origin is None:
            inferred_origin = owner

        key = (owner, rdtype, canonical_rdata)
        if key not in dedup:
            if len(dedup) >= max_records:
                raise ZoneParseError(
                    f"Zone record count exceeds maximum allowed ({max_records})"
                )
            dedup[key] = ZoneRecord(
                owner=owner,
                rdtype=rdtype,
                rdata=canonical_rdata,
                is_wildcard=is_wildcard,
                parsed=parsed,
            )

    sorted_records = tuple(dedup[k] for k in sorted(dedup))
    owner_set: set[str] = set()
    wildcard_set: set[str] = set()
    type_counts: Counter[str] = Counter()

    for rec in sorted_records:
        type_counts[rec.rdtype] += 1
        if rec.is_wildcard:
            wildcard_set.add(rec.owner[2:])
        else:
            owner_set.add(rec.owner)

    return ZoneData(
        source_format=source_format,
        origin=inferred_origin,
        records=sorted_records,
        owner_names=tuple(sorted(owner_set)),
        wildcard_owners=tuple(sorted(wildcard_set)),
        record_type_counts=dict(sorted(type_counts.items())),
    )


def parse_axfr_text(
    text: str,
    *,
    origin: str | None = None,
    max_records: int = MAX_ZONE_RECORDS,
) -> ZoneData:
    """Safely parse operator-supplied AXFR/zone-transfer artifact text offline."""
    return parse_zone_text(
        text,
        origin=origin,
        source_format="axfr",
        max_records=max_records,
    )


def load_zone_file(
    path: str | Path,
    *,
    origin: str | None = None,
    max_bytes: int = DEFAULT_MAX_ZONE_BYTES,
    max_records: int = MAX_ZONE_RECORDS,
) -> ZoneData:
    """Safely read and parse a BIND master zone file offline."""
    try:
        text = safe_read_utf8_text(
            path,
            max_bytes=max_bytes,
            label="zone file",
            reject_controls=True,
        )
    except SafeIOError as exc:
        raise ZoneParseError(str(exc)) from exc
    return parse_zone_text(
        text,
        origin=origin,
        source_format="bind-zone",
        max_records=max_records,
    )


def load_axfr_file(
    path: str | Path,
    *,
    origin: str | None = None,
    max_bytes: int = DEFAULT_MAX_ZONE_BYTES,
    max_records: int = MAX_ZONE_RECORDS,
) -> ZoneData:
    """Safely read and parse an operator-supplied AXFR artifact file offline."""
    try:
        text = safe_read_utf8_text(
            path,
            max_bytes=max_bytes,
            label="AXFR artifact file",
            reject_controls=True,
        )
    except SafeIOError as exc:
        raise ZoneParseError(str(exc)) from exc
    return parse_axfr_text(
        text,
        origin=origin,
        max_records=max_records,
    )
