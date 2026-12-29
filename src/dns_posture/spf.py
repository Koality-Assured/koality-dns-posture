"""Deterministic RFC 7208 SPF validator using the Resolver abstraction.

Implements:
- TXT-only record selection (`v=spf1` case-insensitive followed by SP or EOS)
- Multi-string TXT concatenation without injected spaces (RFC 7208 §3.3)
- Multiple SPF record detection (`permerror` -> `dns-spf-multiple-records`)
- Mechanism and modifier ABNF parsing (RFC 7208 §4.6, §5, §6)
- Static macro syntax validation (RFC 7208 §7) and safe `%{d}` expansion
- Recursive static DNS lookup counter (10-lookup limit, 10-MX/10-PTR sub-limits,
  void lookups > 2, include/redirect cycle detection, dangling include/redirect)
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from dns_posture.capture import CaptureError, normalize_domain
from dns_posture.envelope import build_finding
from dns_posture.records import MxRecord, RecordParseError, TxtRecord
from dns_posture.resolver import ResolutionResult, Resolver

RULE_VERSION = "rfc7208"
MAX_DNS_LOOKUPS = 10
MAX_MX_LOOKUPS = 10
MAX_PTR_LOOKUPS = 10
MAX_VOID_LOOKUPS = 2
MAX_EXPANSION_STEPS = 256

# Rule IDs (kebab-case dns-spf-*)
RULE_MISSING = "dns-spf-missing"
RULE_MULTIPLE_RECORDS = "dns-spf-multiple-records"
RULE_SYNTAX_ERROR = "dns-spf-syntax-error"
RULE_MACRO_SYNTAX_ERROR = "dns-spf-macro-syntax-error"
RULE_MACRO_MESSAGE_CONTEXT = "dns-spf-macro-message-context"
RULE_LOOKUP_LIMIT_EXCEEDED = "dns-spf-lookup-limit-exceeded"
RULE_MX_SUBLIMIT_EXCEEDED = "dns-spf-mx-sublimit-exceeded"
RULE_PTR_SUBLIMIT_EXCEEDED = "dns-spf-ptr-sublimit-exceeded"
RULE_VOID_LOOKUP_LIMIT = "dns-spf-void-lookup-limit"
RULE_INCLUDE_CYCLE = "dns-spf-include-cycle"
RULE_DANGLING_INCLUDE = "dns-spf-dangling-include"
RULE_LOOKUP_ERROR = "dns-spf-lookup-error"
RULE_PERMISSIVE_ALL = "dns-spf-permissive-all"
RULE_DEPRECATED_PTR = "dns-spf-deprecated-ptr"
RULE_REDIRECT_WITH_ALL = "dns-spf-redirect-with-all"
RULE_NON_ASCII = "dns-spf-non-ascii"
RULE_NO_TERMINATING_ALL = "dns-spf-no-terminating-all"

_VALID_QUALIFIERS = frozenset({"+", "-", "?", "~"})
_KNOWN_MECHANISMS = frozenset(
    {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
)
_LOOKUP_MECHANISMS = frozenset({"include", "a", "mx", "ptr", "exists"})
_DOMAIN_SPEC_MACRO_LETTERS = frozenset({"s", "l", "o", "d", "i", "p", "h", "v"})
_EXPLANATION_ONLY_MACRO_LETTERS = frozenset({"c", "r", "t"})
_MESSAGE_CONTEXT_MACRO_LETTERS = frozenset({"s", "l", "o", "i", "p", "h", "v"})
_MACRO_DELIMITERS = frozenset({".", "-", "+", ",", "/", "_", "="})

_QNUM_PATTERN = r"(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])"
_IP4_NETWORK_RE = re.compile(
    rf"\A{_QNUM_PATTERN}\.{_QNUM_PATTERN}\.{_QNUM_PATTERN}\.{_QNUM_PATTERN}\Z"
)
_IP4_CIDR_RE = re.compile(r"\A(?:0|[1-9][0-9]?)\Z")
_IP6_CIDR_RE = re.compile(r"\A(?:0|[1-9][0-9]{0,2})\Z")
_MODIFIER_NAME_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9._-]*\Z")
_MECHANISM_NAME_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9]*\Z")
_TOPLABEL_RE = re.compile(
    r"\A(?:[A-Za-z0-9]*[A-Za-z][A-Za-z0-9]*|[A-Za-z0-9]+-[A-Za-z0-9-]*[A-Za-z0-9])\Z"
)
_MACRO_BODY_RE = re.compile(r"\A([A-Za-z])([0-9]*)([Rr]?)([.\-+,/_=]*)\Z")
_IPV6_ALLOWED_CHARS_RE = re.compile(r"\A[0-9A-Fa-f:.]+\Z")


@dataclass(frozen=True)
class SpfTerm:
    """Single parsed SPF directive (mechanism) or modifier."""

    kind: str  # "mechanism" | "modifier"
    name: str
    qualifier: str | None
    raw: str
    argument: str | None = None
    ip4_cidr: int | None = None
    ip6_cidr: int | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "kind": self.kind,
            "name": self.name,
            "raw": self.raw,
        }
        if self.qualifier is not None:
            data["qualifier"] = self.qualifier
        if self.argument is not None:
            data["argument"] = self.argument
        if self.ip4_cidr is not None:
            data["ip4_cidr"] = self.ip4_cidr
        if self.ip6_cidr is not None:
            data["ip6_cidr"] = self.ip6_cidr
        return data


@dataclass(frozen=True)
class _MacroValidationResult:
    """Static validation output for a macro-string or domain-spec."""

    errors: tuple[str, ...]
    message_context_macros: tuple[str, ...]
    has_macro: bool
    ends_with_macro_expand: bool
    tokens: tuple[tuple[str, str], ...]  # ("lit", s) | ("esc", s) | ("macro", body)
    domain_errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class SpfValidationResult:
    """Deterministic result of static RFC 7208 validation for a domain."""

    domain: str
    status: str  # "valid" | "none" | "permerror" | "temperror"
    record: str | None
    records: tuple[str, ...]
    terms: tuple[SpfTerm, ...]
    dns_lookups: int
    void_lookups: int
    max_mx_count: int
    max_ptr_count: int
    visited_domains: tuple[str, ...]
    findings: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "dns_lookups": self.dns_lookups,
            "domain": self.domain,
            "max_mx_count": self.max_mx_count,
            "max_ptr_count": self.max_ptr_count,
            "record": self.record,
            "records": list(self.records),
            "status": self.status,
            "visited_domains": list(self.visited_domains),
            "void_lookups": self.void_lookups,
        }


def _is_spf_record(text: str) -> bool:
    """Return True if concatenated TXT string begins with `v=spf1` + (SP | EOS)."""
    if len(text) < 6:
        return False
    if text[:6].lower() != "v=spf1":
        return False
    return len(text) == 6 or text[6] == " "


def _select_spf_records(result: ResolutionResult) -> list[str]:
    """Select RFC 7208 SPF TXT records using exact character-string concatenation."""
    selected: list[str] = []
    for rec in result.records:
        if not isinstance(rec, TxtRecord):
            continue
        concatenated = "".join(rec.strings)
        if _is_spf_record(concatenated):
            selected.append(concatenated)
    return selected


def _validate_macro_string(
    value: str,
    *,
    allow_explanation_letters: bool = False,
) -> _MacroValidationResult:
    """Validate an RFC 7208 §7.1 macro-string without guessing message data."""
    errors: list[str] = []
    msg_macros: list[str] = []
    tokens: list[tuple[str, str]] = []
    has_macro = False
    ends_with_macro_expand = False

    i = 0
    length = len(value)
    while i < length:
        ch = value[i]
        code = ord(ch)
        if ch == "%":
            has_macro = True
            if i + 1 >= length:
                errors.append("trailing '%' macro introducer")
                break
            nxt = value[i + 1]
            if nxt in ("%", "_", "-"):
                tokens.append(("esc", nxt))
                ends_with_macro_expand = True
                i += 2
                continue
            if nxt == "{":
                close_idx = value.find("}", i + 2)
                if close_idx == -1:
                    errors.append(f"unclosed macro expansion starting at index {i}")
                    break
                body = value[i + 2 : close_idx]
                match = _MACRO_BODY_RE.match(body)
                if not match:
                    errors.append(f"invalid macro syntax '%{{{body}}}'")
                else:
                    letter_raw, digits, _rev, delimiters = match.groups()
                    letter = letter_raw.lower()
                    if letter in _EXPLANATION_ONLY_MACRO_LETTERS:
                        if not allow_explanation_letters:
                            errors.append(
                                f"macro '%{{{body}}}' uses letter '{letter}' "
                                "which is only valid in exp TXT explanation text"
                            )
                    elif letter not in _DOMAIN_SPEC_MACRO_LETTERS:
                        errors.append(
                            f"unknown macro letter '{letter_raw}' in '%{{{body}}}'"
                        )
                    if digits and int(digits) == 0:
                        errors.append(
                            f"macro '%{{{body}}}' has invalid zero digit transformer"
                        )
                    for delim in delimiters:
                        if delim not in _MACRO_DELIMITERS:
                            errors.append(
                                f"macro '%{{{body}}}' has invalid delimiter {delim!r}"
                            )
                    if letter in _MESSAGE_CONTEXT_MACRO_LETTERS:
                        msg_macros.append(f"%{{{body}}}")
                    tokens.append(("macro", body))
                ends_with_macro_expand = True
                i = close_idx + 1
                continue
            errors.append(f"invalid macro escape '%{nxt}'")
            ends_with_macro_expand = False
            i += 2
            continue

        if 0x21 <= code <= 0x7E:
            tokens.append(("lit", ch))
            ends_with_macro_expand = False
            i += 1
            continue

        errors.append(f"invalid character {ch!r} (0x{code:02x}) in macro-string")
        ends_with_macro_expand = False
        i += 1

    return _MacroValidationResult(
        errors=tuple(errors),
        message_context_macros=tuple(msg_macros),
        has_macro=has_macro,
        ends_with_macro_expand=ends_with_macro_expand,
        tokens=tuple(tokens),
    )


def _validate_domain_spec(value: str) -> _MacroValidationResult:
    """Validate an RFC 7208 §7.1 domain-spec."""
    if not value:
        return _MacroValidationResult(
            errors=(),
            message_context_macros=(),
            has_macro=False,
            ends_with_macro_expand=False,
            tokens=(),
            domain_errors=("empty domain-spec",),
        )

    macro_res = _validate_macro_string(value, allow_explanation_letters=False)
    macro_errors = macro_res.errors
    domain_errors: list[str] = []

    if not macro_res.ends_with_macro_expand:
        # Must end with "." toplabel [ "." ] per RFC 7208 §7.1.
        trimmed = value[:-1] if value.endswith(".") else value
        dot_idx = trimmed.rfind(".")
        if dot_idx == -1:
            domain_errors.append(
                f"domain-spec {value!r} must end with '.<toplabel>' or a macro expansion"
            )
        else:
            toplabel = trimmed[dot_idx + 1 :]
            if not _TOPLABEL_RE.match(toplabel):
                domain_errors.append(
                    f"domain-spec {value!r} has invalid top-level label {toplabel!r}"
                )

    if not macro_res.has_macro and not macro_errors and not domain_errors:
        try:
            normalize_domain(value)
        except CaptureError as exc:
            domain_errors.append(f"invalid domain-spec {value!r}: {exc}")

    return _MacroValidationResult(
        errors=macro_errors,
        message_context_macros=macro_res.message_context_macros,
        has_macro=macro_res.has_macro,
        ends_with_macro_expand=macro_res.ends_with_macro_expand,
        tokens=macro_res.tokens,
        domain_errors=tuple(domain_errors),
    )


def _expand_domain_macro(body: str, current_domain: str) -> str | None:
    """Deterministically expand a `%{d...}` macro against current_domain."""
    match = _MACRO_BODY_RE.match(body)
    if not match:
        return None
    letter_raw, digits, rev, delimiters = match.groups()
    if letter_raw.lower() != "d":
        return None
    if digits and int(digits) == 0:
        return None

    delim_set = set(delimiters) if delimiters else {"."}
    split_pattern = "[" + "".join(re.escape(d) for d in sorted(delim_set)) + "]"
    parts = re.split(split_pattern, current_domain)
    if rev:
        parts.reverse()
    if digits:
        count = int(digits)
        parts = parts[-count:]
    expanded = ".".join(parts)
    if letter_raw.isupper():
        expanded = quote(expanded, safe="-._~")
    return expanded


def _try_resolve_static_domain_spec(
    macro_res: _MacroValidationResult,
    current_domain: str,
) -> str | None:
    """Expand a validated domain-spec if it depends only on literal text and `%{d}`."""
    if macro_res.errors or macro_res.domain_errors or macro_res.message_context_macros:
        return None
    pieces: list[str] = []
    for kind, content in macro_res.tokens:
        if kind == "lit":
            pieces.append(content)
        elif kind == "esc":
            if content == "%":
                pieces.append("%")
            elif content == "-":
                pieces.append("%20")
            elif content == "_":
                return None  # Space cannot appear in a valid DNS name.
        elif kind == "macro":
            expanded = _expand_domain_macro(content, current_domain)
            if expanded is None:
                return None
            pieces.append(expanded)
    candidate = "".join(pieces)
    try:
        return normalize_domain(candidate)
    except CaptureError:
        return None


def _parse_dual_cidr(cidr_part: str) -> tuple[int | None, int | None, str | None]:
    """Parse RFC 7208 §5.6 dual-cidr-length: [ '/' ip4-len ] [ '//' ip6-len ]."""
    if not cidr_part:
        return None, None, None
    if not cidr_part.startswith("/"):
        return None, None, f"invalid CIDR syntax {cidr_part!r}"

    ip4_cidr: int | None = None
    ip6_cidr: int | None = None
    if cidr_part.startswith("//"):
        ip6_text = cidr_part[2:]
        if not _IP6_CIDR_RE.match(ip6_text):
            return None, None, f"invalid IPv6 CIDR length {cidr_part!r}"
        ip6_cidr = int(ip6_text)
        if ip6_cidr > 128:
            return None, None, f"IPv6 CIDR length out of range (0-128): {ip6_cidr}"
        return None, ip6_cidr, None

    if "//" in cidr_part:
        left, right = cidr_part.split("//", 1)
        ip4_text = left[1:]
        if not _IP4_CIDR_RE.match(ip4_text):
            return None, None, f"invalid IPv4 CIDR length '/{ip4_text}'"
        ip4_cidr = int(ip4_text)
        if ip4_cidr > 32:
            return None, None, f"IPv4 CIDR length out of range (0-32): {ip4_cidr}"
        if not _IP6_CIDR_RE.match(right):
            return None, None, f"invalid IPv6 CIDR length '//{right}'"
        ip6_cidr = int(right)
        if ip6_cidr > 128:
            return None, None, f"IPv6 CIDR length out of range (0-128): {ip6_cidr}"
        return ip4_cidr, ip6_cidr, None

    ip4_text = cidr_part[1:]
    if not _IP4_CIDR_RE.match(ip4_text):
        return None, None, f"invalid IPv4 CIDR length {cidr_part!r}"
    ip4_cidr = int(ip4_text)
    if ip4_cidr > 32:
        return None, None, f"IPv4 CIDR length out of range (0-32): {ip4_cidr}"
    return ip4_cidr, None, None


def _split_domain_and_dual_cidr(raw_arg: str) -> tuple[str, str]:
    """Split optional `:domain-spec` and trailing `dual-cidr-length` safely.

    Macros may legally contain `/` delimiters inside `%{...}`, so scanning only
    outside brace expansions prevents mis-splitting macro arguments.
    """
    depth = 0
    for idx, ch in enumerate(raw_arg):
        if ch == "%" and idx + 1 < len(raw_arg) and raw_arg[idx + 1] == "{":
            depth += 1
        elif ch == "}" and depth > 0:
            depth -= 1
        elif ch == "/" and depth == 0:
            return raw_arg[:idx], raw_arg[idx:]
    return raw_arg, ""


def _parse_ip4_argument(raw_arg: str) -> tuple[str | None, int | None, str | None]:
    if not raw_arg:
        return None, None, "ip4 mechanism requires an IPv4 address argument"
    if "//" in raw_arg:
        return (
            None,
            None,
            f"ip4 mechanism does not accept dual CIDR syntax: {raw_arg!r}",
        )
    if "/" in raw_arg:
        net_part, cidr_text = raw_arg.split("/", 1)
        if not _IP4_CIDR_RE.match(cidr_text):
            return None, None, f"invalid ip4 CIDR length '/{cidr_text}'"
        cidr_val = int(cidr_text)
        if cidr_val > 32:
            return None, None, f"ip4 CIDR length out of range (0-32): {cidr_val}"
    else:
        net_part = raw_arg
        cidr_val = None

    if not _IP4_NETWORK_RE.match(net_part):
        return None, None, f"invalid IPv4 network address {net_part!r}"
    return net_part, cidr_val, None


def _parse_ip6_argument(raw_arg: str) -> tuple[str | None, int | None, str | None]:
    if not raw_arg:
        return None, None, "ip6 mechanism requires an IPv6 address argument"
    if "//" in raw_arg:
        return (
            None,
            None,
            f"ip6 mechanism does not accept dual CIDR syntax: {raw_arg!r}",
        )
    if "/" in raw_arg:
        net_part, cidr_text = raw_arg.split("/", 1)
        if not _IP6_CIDR_RE.match(cidr_text):
            return None, None, f"invalid ip6 CIDR length '/{cidr_text}'"
        cidr_val = int(cidr_text)
        if cidr_val > 128:
            return None, None, f"ip6 CIDR length out of range (0-128): {cidr_val}"
    else:
        net_part = raw_arg
        cidr_val = None

    if not net_part or not _IPV6_ALLOWED_CHARS_RE.match(net_part):
        return None, None, f"invalid IPv6 network address {net_part!r}"
    try:
        ipaddress.IPv6Address(net_part)
    except ValueError:
        return None, None, f"invalid IPv6 network address {net_part!r}"
    return net_part, cidr_val, None


def _find_unbraced_char(text: str, target: str) -> int:
    """Return index of first `target` outside `%{...}` macro braces, or -1."""
    depth = 0
    for idx, ch in enumerate(text):
        if ch == "%" and idx + 1 < len(text) and text[idx + 1] == "{":
            depth += 1
        elif ch == "}" and depth > 0:
            depth -= 1
        elif ch == target and depth == 0:
            return idx
    return -1


class _SpfValidatorState:
    """Mutable per-validation accumulator for recursive RFC 7208 static analysis."""

    def __init__(
        self,
        *,
        root_domain: str,
        resolver: Resolver,
        ingested_at: str | None,
    ) -> None:
        self.root_domain = root_domain
        self.resolver = resolver
        self.ingested_at = ingested_at
        self.findings: list[dict[str, Any]] = []
        self.dns_lookups = 0
        self.void_lookups = 0
        self.max_mx_count = 0
        self.max_ptr_count = 0
        self.expansion_steps = 0
        self.visited_domains: set[str] = set()
        self.has_permerror = False
        self.has_temperror = False
        self._lookup_limit_reported = False
        self._void_limit_reported = False
        self._expansion_cap_reported = False

    def emit(
        self,
        *,
        domain: str,
        rule_id: str,
        severity: str,
        message: str,
        evidence: str,
        confidence: str = "high",
        is_permerror: bool = False,
        is_temperror: bool = False,
        extensions: dict[str, Any] | None = None,
    ) -> None:
        if is_permerror:
            self.has_permerror = True
        if is_temperror:
            self.has_temperror = True
        ext: dict[str, Any] = {"ext_dns_rfc": "RFC 7208"}
        if extensions:
            ext.update(extensions)
        self.findings.append(
            build_finding(
                domain=domain,
                rule_id=rule_id,
                rule_version=RULE_VERSION,
                severity=severity,
                confidence=confidence,
                message=message,
                evidence=evidence,
                ingested_at=self.ingested_at,
                extensions=ext,
            )
        )

    def count_dns_lookup(self, domain: str, term: str) -> None:
        self.dns_lookups += 1
        if self.dns_lookups > MAX_DNS_LOOKUPS and not self._lookup_limit_reported:
            self._lookup_limit_reported = True
            self.emit(
                domain=self.root_domain,
                rule_id=RULE_LOOKUP_LIMIT_EXCEEDED,
                severity="high",
                message=(
                    f"SPF record exceeds RFC 7208 §4.6.4 limit of {MAX_DNS_LOOKUPS} "
                    f"DNS-querying mechanisms/modifiers (first exceeded at {term!r} on {domain})."
                ),
                evidence=f"dns_lookups>{MAX_DNS_LOOKUPS};trigger={domain}:{term}",
                is_permerror=True,
            )

    def count_void_lookup(self, domain: str, term: str, detail: str) -> None:
        self.void_lookups += 1
        if self.void_lookups > MAX_VOID_LOOKUPS and not self._void_limit_reported:
            self._void_limit_reported = True
            self.emit(
                domain=self.root_domain,
                rule_id=RULE_VOID_LOOKUP_LIMIT,
                severity="medium",
                message=(
                    f"SPF record performs more than {MAX_VOID_LOOKUPS} void DNS lookups "
                    f"(NXDOMAIN or empty NOERROR; RFC 7208 §4.6.4). First exceeded at {term!r} "
                    f"on {domain} ({detail})."
                ),
                evidence=f"void_lookups>{MAX_VOID_LOOKUPS};trigger={domain}:{term}",
            )

    def _emit_macro_findings(
        self,
        *,
        domain: str,
        raw_term: str,
        macro_res: _MacroValidationResult,
    ) -> bool:
        """Emit syntax or message-context findings for a macro/domain-spec validation result.

        Returns True if macro or domain-spec syntax error(s) were emitted.
        """
        has_err = False
        if macro_res.errors:
            has_err = True
            for err in macro_res.errors:
                self.emit(
                    domain=domain,
                    rule_id=RULE_MACRO_SYNTAX_ERROR,
                    severity="high",
                    message=f"Invalid SPF macro syntax in {raw_term!r}: {err}.",
                    evidence=f"{raw_term}:{err}",
                    is_permerror=True,
                )
        if macro_res.domain_errors:
            has_err = True
            for err in macro_res.domain_errors:
                self.emit(
                    domain=domain,
                    rule_id=RULE_SYNTAX_ERROR,
                    severity="high",
                    message=f"Invalid SPF domain-spec in {raw_term!r}: {err}.",
                    evidence=f"{raw_term}:{err}",
                    is_permerror=True,
                )
        if has_err:
            return True

        for macro_token in sorted(set(macro_res.message_context_macros)):
            self.emit(
                domain=domain,
                rule_id=RULE_MACRO_MESSAGE_CONTEXT,
                severity="info",
                message=(
                    f"SPF macro {macro_token!r} in {raw_term!r} depends on per-message "
                    "SMTP session data and cannot be statically resolved without a session "
                    "(RFC 7208 §7)."
                ),
                evidence=f"{raw_term}:{macro_token}",
            )
        return False

    def _check_a_mechanism(
        self,
        *,
        domain: str,
        raw_term: str,
        target: str,
    ) -> None:
        a_res = self.resolver.query(target, "A")
        aaaa_res = self.resolver.query(target, "AAAA")
        for res in (a_res, aaaa_res):
            if res.rcode not in ("NOERROR", "NXDOMAIN"):
                self.emit(
                    domain=domain,
                    rule_id=RULE_LOOKUP_ERROR,
                    severity="medium",
                    message=(
                        f"DNS {res.rdtype} lookup for {target} (from {raw_term!r}) "
                        f"returned RCODE {res.rcode} (RFC 7208 §4.5)."
                    ),
                    evidence=f"{target}:{res.rdtype}:{res.rcode}",
                    is_temperror=True,
                )
                return
        if not a_res.records and not aaaa_res.records:
            detail = (
                "NXDOMAIN"
                if a_res.rcode == "NXDOMAIN" and aaaa_res.rcode == "NXDOMAIN"
                else "empty A/AAAA answer"
            )
            self.count_void_lookup(domain, raw_term, detail)

    def _check_mx_mechanism(
        self,
        *,
        domain: str,
        raw_term: str,
        target: str,
    ) -> None:
        mx_res = self.resolver.query(target, "MX")
        if mx_res.rcode not in ("NOERROR", "NXDOMAIN"):
            self.emit(
                domain=domain,
                rule_id=RULE_LOOKUP_ERROR,
                severity="medium",
                message=(
                    f"DNS MX lookup for {target} (from {raw_term!r}) "
                    f"returned RCODE {mx_res.rcode} (RFC 7208 §4.5)."
                ),
                evidence=f"{target}:MX:{mx_res.rcode}",
                is_temperror=True,
            )
            return
        mx_records = [rec for rec in mx_res.records if isinstance(rec, MxRecord)]
        if not mx_records:
            detail = "NXDOMAIN" if mx_res.rcode == "NXDOMAIN" else "empty MX answer"
            self.count_void_lookup(domain, raw_term, detail)
            return
        if len(mx_records) > self.max_mx_count:
            self.max_mx_count = len(mx_records)
        if len(mx_records) > MAX_MX_LOOKUPS:
            self.emit(
                domain=domain,
                rule_id=RULE_MX_SUBLIMIT_EXCEEDED,
                severity="high",
                message=(
                    f"SPF mechanism {raw_term!r} resolves to {len(mx_records)} MX records, "
                    f"exceeding the RFC 7208 §4.6.4 per-mechanism limit of {MAX_MX_LOOKUPS}."
                ),
                evidence=f"{target}:MX_COUNT={len(mx_records)}",
                is_permerror=True,
            )

    def _check_ptr_mechanism(
        self,
        *,
        domain: str,
        raw_term: str,
        target: str | None,
    ) -> None:
        self.emit(
            domain=domain,
            rule_id=RULE_DEPRECATED_PTR,
            severity="low",
            message=(
                f"SPF mechanism {raw_term!r} uses 'ptr', which is deprecated and "
                "strongly discouraged by RFC 7208 §5.5."
            ),
            evidence=raw_term,
        )
        if target is None:
            return
        try:
            ptr_res = self.resolver.query(target, "PTR")
        except RecordParseError:
            # Slice 0's 11-type capture schema does not include PTR records.
            return
        if ptr_res.rcode not in ("NOERROR", "NXDOMAIN"):
            self.emit(
                domain=domain,
                rule_id=RULE_LOOKUP_ERROR,
                severity="medium",
                message=(
                    f"DNS PTR lookup for {target} (from {raw_term!r}) "
                    f"returned RCODE {ptr_res.rcode} (RFC 7208 §4.5)."
                ),
                evidence=f"{target}:PTR:{ptr_res.rcode}",
                is_temperror=True,
            )
            return
        ptr_count = len(ptr_res.records)
        if ptr_count > self.max_ptr_count:
            self.max_ptr_count = ptr_count
        if ptr_count > MAX_PTR_LOOKUPS:
            self.emit(
                domain=domain,
                rule_id=RULE_PTR_SUBLIMIT_EXCEEDED,
                severity="high",
                message=(
                    f"SPF mechanism {raw_term!r} observes {ptr_count} PTR records, "
                    f"exceeding the RFC 7208 §4.6.4 per-mechanism limit of {MAX_PTR_LOOKUPS}."
                ),
                evidence=f"{target}:PTR_COUNT={ptr_count}",
                is_permerror=True,
            )
        elif ptr_count == 0:
            detail = "NXDOMAIN" if ptr_res.rcode == "NXDOMAIN" else "empty PTR answer"
            self.count_void_lookup(domain, raw_term, detail)

    def _check_exists_mechanism(
        self,
        *,
        domain: str,
        raw_term: str,
        target: str,
    ) -> None:
        a_res = self.resolver.query(target, "A")
        if a_res.rcode not in ("NOERROR", "NXDOMAIN"):
            self.emit(
                domain=domain,
                rule_id=RULE_LOOKUP_ERROR,
                severity="medium",
                message=(
                    f"DNS A lookup for {target} (from {raw_term!r}) "
                    f"returned RCODE {a_res.rcode} (RFC 7208 §4.5)."
                ),
                evidence=f"{target}:A:{a_res.rcode}",
                is_temperror=True,
            )
            return
        if not a_res.records:
            detail = "NXDOMAIN" if a_res.rcode == "NXDOMAIN" else "empty A answer"
            self.count_void_lookup(domain, raw_term, detail)

    def _parse_and_analyze_record(
        self,
        *,
        domain: str,
        record: str,
        stack: list[str],
        is_effective_policy: bool,
    ) -> tuple[SpfTerm, ...]:
        if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in record):
            self.emit(
                domain=domain,
                rule_id=RULE_NON_ASCII,
                severity="medium",
                message=(
                    "SPF TXT record contains non-printable or non-ASCII characters "
                    "outside RFC 7208 §3.3 guidance."
                ),
                evidence=record,
            )

        rest = record[6:]
        # Split strictly on RFC 7208 SP (0x20); tabs/CR/LF remain inside tokens and fail syntax.
        raw_terms = [tok for tok in rest.split(" ") if tok != ""]

        parsed_terms: list[SpfTerm] = []
        seen_all = False
        seen_redirect_count = 0
        seen_exp_count = 0
        redirect_target: tuple[str, str, str | None] | None = None
        # (raw_term, original_arg, resolved_target_or_none)

        for raw_term in raw_terms:
            if any(ch in ("\t", "\r", "\n") for ch in raw_term):
                self.emit(
                    domain=domain,
                    rule_id=RULE_SYNTAX_ERROR,
                    severity="high",
                    message=(
                        f"SPF term {raw_term!r} contains disallowed non-SP whitespace "
                        "(RFC 7208 §4.6.1 allows only ASCII space 0x20)."
                    ),
                    evidence=raw_term,
                    is_permerror=True,
                )
                continue

            eq_idx = _find_unbraced_char(raw_term, "=")
            colon_idx = _find_unbraced_char(raw_term, ":")
            is_modifier = eq_idx != -1 and (colon_idx == -1 or eq_idx < colon_idx)

            if is_modifier:
                if raw_term[0] in _VALID_QUALIFIERS:
                    self.emit(
                        domain=domain,
                        rule_id=RULE_SYNTAX_ERROR,
                        severity="high",
                        message=(
                            f"SPF modifier {raw_term!r} must not have a qualifier "
                            "(RFC 7208 §4.6.1)."
                        ),
                        evidence=raw_term,
                        is_permerror=True,
                    )
                    continue
                mod_name_raw = raw_term[:eq_idx]
                mod_value = raw_term[eq_idx + 1 :]
                if not _MODIFIER_NAME_RE.match(mod_name_raw):
                    self.emit(
                        domain=domain,
                        rule_id=RULE_SYNTAX_ERROR,
                        severity="high",
                        message=(
                            f"Invalid SPF modifier name {mod_name_raw!r} in {raw_term!r} "
                            "(RFC 7208 §4.6.1)."
                        ),
                        evidence=raw_term,
                        is_permerror=True,
                    )
                    continue
                mod_name = mod_name_raw.lower()
                if mod_name == "redirect":
                    seen_redirect_count += 1
                    if seen_redirect_count > 1:
                        self.emit(
                            domain=domain,
                            rule_id=RULE_SYNTAX_ERROR,
                            severity="high",
                            message="Duplicate 'redirect=' modifier in SPF record (RFC 7208 §6).",
                            evidence=raw_term,
                            is_permerror=True,
                        )
                        continue
                    domain_spec_res = _validate_domain_spec(mod_value)
                    has_err = self._emit_macro_findings(
                        domain=domain,
                        raw_term=raw_term,
                        macro_res=domain_spec_res,
                    )
                    resolved = (
                        None
                        if has_err
                        else _try_resolve_static_domain_spec(domain_spec_res, domain)
                    )
                    redirect_target = (raw_term, mod_value, resolved)
                    parsed_terms.append(
                        SpfTerm(
                            kind="modifier",
                            name="redirect",
                            qualifier=None,
                            raw=raw_term,
                            argument=mod_value,
                        )
                    )
                    continue

                if mod_name == "exp":
                    seen_exp_count += 1
                    if seen_exp_count > 1:
                        self.emit(
                            domain=domain,
                            rule_id=RULE_SYNTAX_ERROR,
                            severity="high",
                            message="Duplicate 'exp=' modifier in SPF record (RFC 7208 §6).",
                            evidence=raw_term,
                            is_permerror=True,
                        )
                        continue
                    domain_spec_res = _validate_domain_spec(mod_value)
                    self._emit_macro_findings(
                        domain=domain,
                        raw_term=raw_term,
                        macro_res=domain_spec_res,
                    )
                    parsed_terms.append(
                        SpfTerm(
                            kind="modifier",
                            name="exp",
                            qualifier=None,
                            raw=raw_term,
                            argument=mod_value,
                        )
                    )
                    continue

                # Unknown modifier: allowed by RFC 7208 §6.2; validate macro-string syntax.
                macro_res = _validate_macro_string(
                    mod_value, allow_explanation_letters=False
                )
                self._emit_macro_findings(
                    domain=domain,
                    raw_term=raw_term,
                    macro_res=macro_res,
                )
                parsed_terms.append(
                    SpfTerm(
                        kind="modifier",
                        name=mod_name,
                        qualifier=None,
                        raw=raw_term,
                        argument=mod_value,
                    )
                )
                continue

            # Directive (mechanism)
            if raw_term[0] in _VALID_QUALIFIERS:
                qualifier = raw_term[0]
                body = raw_term[1:]
            else:
                qualifier = "+"
                body = raw_term

            if not body:
                self.emit(
                    domain=domain,
                    rule_id=RULE_SYNTAX_ERROR,
                    severity="high",
                    message=f"SPF qualifier {qualifier!r} has no mechanism.",
                    evidence=raw_term,
                    is_permerror=True,
                )
                continue

            colon_in_body = _find_unbraced_char(body, ":")
            slash_in_body = _find_unbraced_char(body, "/")
            split_positions = [p for p in (colon_in_body, slash_in_body) if p != -1]
            if split_positions:
                name_end = min(split_positions)
                mech_name_raw = body[:name_end]
                delimiter = body[name_end]
                arg_text = body[name_end + 1 :] if delimiter == ":" else body[name_end:]
            else:
                mech_name_raw = body
                delimiter = ""
                arg_text = ""

            if not _MECHANISM_NAME_RE.match(mech_name_raw):
                self.emit(
                    domain=domain,
                    rule_id=RULE_SYNTAX_ERROR,
                    severity="high",
                    message=f"Invalid SPF mechanism syntax in {raw_term!r} (RFC 7208 §4.6.1).",
                    evidence=raw_term,
                    is_permerror=True,
                )
                continue

            mech_name = mech_name_raw.lower()
            if mech_name not in _KNOWN_MECHANISMS:
                self.emit(
                    domain=domain,
                    rule_id=RULE_SYNTAX_ERROR,
                    severity="high",
                    message=f"Unknown SPF mechanism {mech_name!r} in {raw_term!r} (RFC 7208 §4.6.1).",
                    evidence=raw_term,
                    is_permerror=True,
                )
                continue

            if mech_name == "all":
                if delimiter:
                    self.emit(
                        domain=domain,
                        rule_id=RULE_SYNTAX_ERROR,
                        severity="high",
                        message=f"SPF 'all' mechanism must not take arguments: {raw_term!r}.",
                        evidence=raw_term,
                        is_permerror=True,
                    )
                    continue
                seen_all = True
                if is_effective_policy:
                    if qualifier == "+":
                        self.emit(
                            domain=domain,
                            rule_id=RULE_PERMISSIVE_ALL,
                            severity="high",
                            message=(
                                f"SPF record uses overly permissive {raw_term!r}, "
                                "authorizing any sender IP (RFC 7208 §5.1)."
                            ),
                            evidence=raw_term,
                        )
                    elif qualifier == "?":
                        self.emit(
                            domain=domain,
                            rule_id=RULE_PERMISSIVE_ALL,
                            severity="medium",
                            message=(
                                f"SPF record ends with neutral {raw_term!r}, "
                                "providing weak spoofing protection (RFC 7208 §5.1)."
                            ),
                            evidence=raw_term,
                        )
                parsed_terms.append(
                    SpfTerm(
                        kind="mechanism",
                        name="all",
                        qualifier=qualifier,
                        raw=raw_term,
                    )
                )
                continue

            if mech_name in ("include", "exists"):
                if delimiter != ":" or not arg_text:
                    self.emit(
                        domain=domain,
                        rule_id=RULE_SYNTAX_ERROR,
                        severity="high",
                        message=(
                            f"SPF '{mech_name}' mechanism requires ':<domain-spec>': {raw_term!r}."
                        ),
                        evidence=raw_term,
                        is_permerror=True,
                    )
                    continue
                domain_spec_res = _validate_domain_spec(arg_text)
                has_macro_err = self._emit_macro_findings(
                    domain=domain,
                    raw_term=raw_term,
                    macro_res=domain_spec_res,
                )
                self.count_dns_lookup(domain, raw_term)
                resolved = (
                    None
                    if has_macro_err
                    else _try_resolve_static_domain_spec(domain_spec_res, domain)
                )
                if mech_name == "include" and resolved is not None:
                    self._recurse_include_or_redirect(
                        caller_domain=domain,
                        raw_term=raw_term,
                        target=resolved,
                        stack=stack,
                        is_effective_policy=False,
                    )
                elif mech_name == "exists" and resolved is not None:
                    self._check_exists_mechanism(
                        domain=domain,
                        raw_term=raw_term,
                        target=resolved,
                    )
                parsed_terms.append(
                    SpfTerm(
                        kind="mechanism",
                        name=mech_name,
                        qualifier=qualifier,
                        raw=raw_term,
                        argument=arg_text,
                    )
                )
                continue

            if mech_name in ("a", "mx"):
                if delimiter == ":":
                    if not arg_text:
                        self.emit(
                            domain=domain,
                            rule_id=RULE_SYNTAX_ERROR,
                            severity="high",
                            message=(
                                f"SPF '{mech_name}' mechanism has empty domain-spec: {raw_term!r}."
                            ),
                            evidence=raw_term,
                            is_permerror=True,
                        )
                        continue
                    domain_part, cidr_part = _split_domain_and_dual_cidr(arg_text)
                    if not domain_part:
                        self.emit(
                            domain=domain,
                            rule_id=RULE_SYNTAX_ERROR,
                            severity="high",
                            message=(
                                f"SPF '{mech_name}' mechanism has empty domain-spec: {raw_term!r}."
                            ),
                            evidence=raw_term,
                            is_permerror=True,
                        )
                        continue
                    domain_spec_res = _validate_domain_spec(domain_part)
                    has_macro_err = self._emit_macro_findings(
                        domain=domain,
                        raw_term=raw_term,
                        macro_res=domain_spec_res,
                    )
                    resolved_target = (
                        None
                        if has_macro_err
                        else _try_resolve_static_domain_spec(domain_spec_res, domain)
                    )
                    arg_value: str | None = domain_part
                elif delimiter == "/":
                    domain_part = ""
                    cidr_part = arg_text
                    resolved_target = domain
                    arg_value = None
                else:
                    domain_part = ""
                    cidr_part = ""
                    resolved_target = domain
                    arg_value = None

                ip4_cidr, ip6_cidr, cidr_err = _parse_dual_cidr(cidr_part)
                if cidr_err is not None:
                    self.emit(
                        domain=domain,
                        rule_id=RULE_SYNTAX_ERROR,
                        severity="high",
                        message=f"Invalid CIDR in {raw_term!r}: {cidr_err}.",
                        evidence=raw_term,
                        is_permerror=True,
                    )
                    continue

                self.count_dns_lookup(domain, raw_term)
                if resolved_target is not None:
                    if mech_name == "a":
                        self._check_a_mechanism(
                            domain=domain,
                            raw_term=raw_term,
                            target=resolved_target,
                        )
                    else:
                        self._check_mx_mechanism(
                            domain=domain,
                            raw_term=raw_term,
                            target=resolved_target,
                        )
                parsed_terms.append(
                    SpfTerm(
                        kind="mechanism",
                        name=mech_name,
                        qualifier=qualifier,
                        raw=raw_term,
                        argument=arg_value,
                        ip4_cidr=ip4_cidr,
                        ip6_cidr=ip6_cidr,
                    )
                )
                continue

            if mech_name == "ptr":
                if delimiter == "/":
                    self.emit(
                        domain=domain,
                        rule_id=RULE_SYNTAX_ERROR,
                        severity="high",
                        message=f"SPF 'ptr' mechanism does not accept CIDR lengths: {raw_term!r}.",
                        evidence=raw_term,
                        is_permerror=True,
                    )
                    continue
                if delimiter == ":":
                    if not arg_text:
                        self.emit(
                            domain=domain,
                            rule_id=RULE_SYNTAX_ERROR,
                            severity="high",
                            message=f"SPF 'ptr' mechanism has empty domain-spec: {raw_term!r}.",
                            evidence=raw_term,
                            is_permerror=True,
                        )
                        continue
                    domain_spec_res = _validate_domain_spec(arg_text)
                    has_macro_err = self._emit_macro_findings(
                        domain=domain,
                        raw_term=raw_term,
                        macro_res=domain_spec_res,
                    )
                    resolved_target = (
                        None
                        if has_macro_err
                        else _try_resolve_static_domain_spec(domain_spec_res, domain)
                    )
                    arg_value = arg_text
                else:
                    resolved_target = domain
                    arg_value = None
                self.count_dns_lookup(domain, raw_term)
                self._check_ptr_mechanism(
                    domain=domain,
                    raw_term=raw_term,
                    target=resolved_target,
                )
                parsed_terms.append(
                    SpfTerm(
                        kind="mechanism",
                        name="ptr",
                        qualifier=qualifier,
                        raw=raw_term,
                        argument=arg_value,
                    )
                )
                continue

            if mech_name == "ip4":
                if delimiter != ":":
                    self.emit(
                        domain=domain,
                        rule_id=RULE_SYNTAX_ERROR,
                        severity="high",
                        message=f"SPF 'ip4' mechanism requires ':<ip4-network>': {raw_term!r}.",
                        evidence=raw_term,
                        is_permerror=True,
                    )
                    continue
                net_part, ip4_cidr, ip_err = _parse_ip4_argument(arg_text)
                if ip_err is not None:
                    self.emit(
                        domain=domain,
                        rule_id=RULE_SYNTAX_ERROR,
                        severity="high",
                        message=f"Invalid SPF ip4 mechanism {raw_term!r}: {ip_err}.",
                        evidence=raw_term,
                        is_permerror=True,
                    )
                    continue
                parsed_terms.append(
                    SpfTerm(
                        kind="mechanism",
                        name="ip4",
                        qualifier=qualifier,
                        raw=raw_term,
                        argument=net_part,
                        ip4_cidr=ip4_cidr,
                    )
                )
                continue

            if mech_name == "ip6":
                if delimiter != ":":
                    self.emit(
                        domain=domain,
                        rule_id=RULE_SYNTAX_ERROR,
                        severity="high",
                        message=f"SPF 'ip6' mechanism requires ':<ip6-network>': {raw_term!r}.",
                        evidence=raw_term,
                        is_permerror=True,
                    )
                    continue
                net_part, ip6_cidr, ip_err = _parse_ip6_argument(arg_text)
                if ip_err is not None:
                    self.emit(
                        domain=domain,
                        rule_id=RULE_SYNTAX_ERROR,
                        severity="high",
                        message=f"Invalid SPF ip6 mechanism {raw_term!r}: {ip_err}.",
                        evidence=raw_term,
                        is_permerror=True,
                    )
                    continue
                parsed_terms.append(
                    SpfTerm(
                        kind="mechanism",
                        name="ip6",
                        qualifier=qualifier,
                        raw=raw_term,
                        argument=net_part,
                        ip6_cidr=ip6_cidr,
                    )
                )

        # RFC 7208 §6.1: redirect is evaluated only if no `all` mechanism is present.
        if redirect_target is not None:
            raw_redirect, _raw_arg, resolved_redirect = redirect_target
            if seen_all:
                self.emit(
                    domain=domain,
                    rule_id=RULE_REDIRECT_WITH_ALL,
                    severity="info",
                    message=(
                        f"SPF modifier {raw_redirect!r} is ignored when an 'all' "
                        "mechanism is present (RFC 7208 §6.1)."
                    ),
                    evidence=raw_redirect,
                )
            else:
                self.count_dns_lookup(domain, raw_redirect)
                if resolved_redirect is not None:
                    self._recurse_include_or_redirect(
                        caller_domain=domain,
                        raw_term=raw_redirect,
                        target=resolved_redirect,
                        stack=stack,
                        is_effective_policy=is_effective_policy,
                    )
        elif is_effective_policy and not seen_all:
            self.emit(
                domain=domain,
                rule_id=RULE_NO_TERMINATING_ALL,
                severity="low",
                message=(
                    "SPF record has neither an 'all' mechanism nor a 'redirect=' "
                    "modifier; unmatched senders default to 'neutral' (RFC 7208 §4.7)."
                ),
                evidence=record,
            )

        return tuple(parsed_terms)

    def _recurse_include_or_redirect(
        self,
        *,
        caller_domain: str,
        raw_term: str,
        target: str,
        stack: list[str],
        is_effective_policy: bool,
    ) -> None:
        if target in stack:
            cycle_path = " -> ".join([*stack[stack.index(target) :], target])
            self.emit(
                domain=caller_domain,
                rule_id=RULE_INCLUDE_CYCLE,
                severity="high",
                message=(
                    f"Recursive SPF include/redirect cycle detected: {cycle_path} "
                    "(RFC 7208 §4.6.4)."
                ),
                evidence=cycle_path,
                is_permerror=True,
            )
            return

        self.expansion_steps += 1
        if self.expansion_steps > MAX_EXPANSION_STEPS:
            if not self._expansion_cap_reported:
                self._expansion_cap_reported = True
                self.emit(
                    domain=self.root_domain,
                    rule_id=RULE_LOOKUP_LIMIT_EXCEEDED,
                    severity="high",
                    message=(
                        f"SPF expansion exceeded safety cap of {MAX_EXPANSION_STEPS} "
                        "include/redirect traversals (RFC 7208 §4.6.4)."
                    ),
                    evidence=f"expansion_steps>{MAX_EXPANSION_STEPS}",
                    is_permerror=True,
                )
            return

        self.walk_domain(
            domain=target,
            stack=stack,
            is_root=False,
            is_effective_policy=is_effective_policy,
            caller_domain=caller_domain,
            caller_term=raw_term,
        )

    def walk_domain(
        self,
        *,
        domain: str,
        stack: list[str],
        is_root: bool,
        is_effective_policy: bool,
        caller_domain: str | None = None,
        caller_term: str | None = None,
    ) -> tuple[str | None, tuple[str, ...], tuple[SpfTerm, ...]]:
        self.visited_domains.add(domain)
        txt_res = self.resolver.query(domain, "TXT")
        if txt_res.rcode not in ("NOERROR", "NXDOMAIN"):
            self.emit(
                domain=domain,
                rule_id=RULE_LOOKUP_ERROR,
                severity="medium",
                message=(
                    f"DNS TXT lookup for {domain} returned RCODE {txt_res.rcode} "
                    "(RFC 7208 §4.5)."
                ),
                evidence=f"{domain}:TXT:{txt_res.rcode}",
                is_temperror=True,
            )
            return None, (), ()

        spf_records = _select_spf_records(txt_res)
        if not spf_records:
            if is_root:
                self.emit(
                    domain=domain,
                    rule_id=RULE_MISSING,
                    severity="medium",
                    message=(
                        f"No SPF TXT record (v=spf1) found for {domain} "
                        "(RFC 7208 result: none)."
                    ),
                    evidence=f"{domain}:TXT:{txt_res.rcode}:spf_count=0",
                )
            else:
                detail = "NXDOMAIN" if txt_res.rcode == "NXDOMAIN" else "no v=spf1 TXT"
                self.count_void_lookup(
                    caller_domain or self.root_domain,
                    caller_term or domain,
                    detail,
                )
                self.emit(
                    domain=caller_domain or self.root_domain,
                    rule_id=RULE_DANGLING_INCLUDE,
                    severity="high",
                    message=(
                        f"SPF target {domain!r} referenced by {caller_term!r} "
                        f"has no SPF record ({detail}; RFC 7208 §5.2/§6.1)."
                    ),
                    evidence=f"{caller_term}->{domain}:{detail}",
                    is_permerror=True,
                )
            return None, (), ()

        if len(spf_records) > 1:
            self.emit(
                domain=domain,
                rule_id=RULE_MULTIPLE_RECORDS,
                severity="high",
                message=(
                    f"Multiple ({len(spf_records)}) SPF TXT records published at "
                    f"{domain}; RFC 7208 §3.2/§4.5 requires permerror."
                ),
                evidence=" | ".join(sorted(spf_records)),
                is_permerror=True,
            )
            return None, tuple(sorted(spf_records)), ()

        record = spf_records[0]
        stack.append(domain)
        try:
            terms = self._parse_and_analyze_record(
                domain=domain,
                record=record,
                stack=stack,
                is_effective_policy=is_effective_policy,
            )
        finally:
            stack.pop()
        return record, (record,), terms


def validate(
    domain: str,
    resolver: Resolver,
    *,
    ingested_at: str | None = None,
) -> SpfValidationResult:
    """Validate SPF posture for `domain` deterministically via `resolver`."""
    norm_domain = normalize_domain(domain)
    state = _SpfValidatorState(
        root_domain=norm_domain,
        resolver=resolver,
        ingested_at=ingested_at,
    )
    record, records, terms = state.walk_domain(
        domain=norm_domain,
        stack=[],
        is_root=True,
        is_effective_policy=True,
    )

    if state.has_permerror:
        status = "permerror"
    elif state.has_temperror:
        status = "temperror"
    elif record is None:
        status = "none"
    else:
        status = "valid"

    return SpfValidationResult(
        domain=norm_domain,
        status=status,
        record=record,
        records=records,
        terms=terms,
        dns_lookups=state.dns_lookups,
        void_lookups=state.void_lookups,
        max_mx_count=state.max_mx_count,
        max_ptr_count=state.max_ptr_count,
        visited_domains=tuple(sorted(state.visited_domains)),
        findings=tuple(state.findings),
    )
