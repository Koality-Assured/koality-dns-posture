"""Deterministic RFC 8659 CAA evaluator using the Resolver abstraction.

Implements:
- Tree-climbing to the Relevant RRset over captured/resolved ancestors, bounded
  at the organizational domain via the pinned Public Suffix List snapshot
- Parsing of `flags`, `tag`, and `value` with non-UTF-8 / control-char safety
- Issuer critical flag semantics (RFC 8659 §4.1: unknown critical tag blocks issuance)
- Reserved flag bit checks (`flags & 0x7F`)
- `issue` / `issuewild` precedence semantics (RFC 8659 §4.2 / §4.3)
- `iodef` URI scheme checks (RFC 8659 §4.4: mailto/http/https)
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from dns_posture.capture import CaptureError, normalize_domain
from dns_posture.dmarc import get_organizational_domain
from dns_posture.envelope import build_finding
from dns_posture.records import CaaRecord
from dns_posture.resolver import Resolver

RULE_VERSION = "rfc8659"

# Rule IDs (kebab-case dns-caa-*)
RULE_MISSING = "dns-caa-missing"
RULE_LOOKUP_ERROR = "dns-caa-lookup-error"
RULE_UNKNOWN_CRITICAL_TAG = "dns-caa-unknown-critical-tag"
RULE_RESERVED_FLAGS = "dns-caa-reserved-flags"
RULE_MALFORMED_RECORD = "dns-caa-malformed-record"
RULE_ISSUEWILD_ONLY = "dns-caa-issuewild-only"

_KNOWN_TAGS: frozenset[str] = frozenset({"issue", "issuewild", "iodef"})
_TAG_RE = re.compile(r"\A[a-z0-9]+\Z")
_PARAM_TAG_RE = re.compile(r"\A[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*\Z")
_IODEF_SCHEMES: frozenset[str] = frozenset({"mailto", "http", "https"})
_ISSUER_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_OCTAL_ESCAPE_RE = re.compile(r"(?<!\\)(?:\\\\)*\\([0-9]{3})")


@dataclass(frozen=True)
class CaaEvaluationResult:
    """Deterministic RFC 8659 CAA evaluation result for a domain."""

    domain: str
    status: str  # "valid" | "missing" | "invalid" | "temperror"
    relevant_owner: str | None
    inherited: bool
    climbed_names: tuple[str, ...]
    non_wildcard_issuance: str
    non_wildcard_issuers: tuple[str, ...]
    wildcard_issuance: str
    wildcard_issuers: tuple[str, ...]
    wildcard_uses_issuewild: bool
    iodef: tuple[str, ...]
    has_unknown_critical: bool
    records: tuple[str, ...]
    findings: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "climbed_names": list(self.climbed_names),
            "domain": self.domain,
            "has_unknown_critical": self.has_unknown_critical,
            "inherited": self.inherited,
            "iodef": list(self.iodef),
            "non_wildcard_issuance": self.non_wildcard_issuance,
            "non_wildcard_issuers": list(self.non_wildcard_issuers),
            "records": list(self.records),
            "relevant_owner": self.relevant_owner,
            "status": self.status,
            "wildcard_issuance": self.wildcard_issuance,
            "wildcard_issuers": list(self.wildcard_issuers),
            "wildcard_uses_issuewild": self.wildcard_uses_issuewild,
        }


def _has_unsafe_bytes_or_controls(rec: CaaRecord) -> bool:
    """Detect non-UTF-8 replacement chars, control chars, or escaped high/ctrl octets."""
    if "\ufffd" in rec.value or "\ufffd" in rec.tag:
        return True
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in rec.tag):
        return True
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in rec.value):
        return True
    # Check dnspython decimal escape sequences (\DDD) in canonical rdata token
    for match in _OCTAL_ESCAPE_RE.finditer(rec.rdata):
        octet = int(match.group(1), 10)
        if octet < 32 or octet >= 127:
            return True
    return False


def _is_valid_issuer_domain(name: str) -> bool:
    """Validate an RFC 8659 §4.2 issuer-domain-name (LDH hostname, optional trailing dot)."""
    if not name:
        return False
    stripped = name[:-1] if name.endswith(".") else name
    if (
        not stripped
        or len(stripped) > 253
        or stripped.startswith(".")
        or ".." in stripped
    ):
        return False
    labels = stripped.lower().split(".")
    return all(_ISSUER_LABEL_RE.match(label) is not None for label in labels)


def _parse_issue_value(value: str) -> tuple[str | None, str | None]:
    """Parse RFC 8659 `issue` / `issuewild` property value.

    Returns `(issuer_domain_or_empty_str, error_message_or_none)`.
    An empty string `""` indicates explicit denial (`""` or `";"`).
    """
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return None, "value contains control characters"
    if not value.strip(" \t"):
        return "", None

    parts = value.split(";")
    issuer_raw = parts[0].strip(" \t")
    params = parts[1:]

    if issuer_raw == "":
        issuer_norm = ""
    else:
        if not _is_valid_issuer_domain(issuer_raw):
            return None, f"invalid issuer-domain-name {issuer_raw!r}"
        issuer_norm = issuer_raw.rstrip(".").lower()

    # Pure ";" denial or single trailing ";" (RFC 8659 §4.2) has one empty segment.
    if len(params) == 1 and params[0].strip(" \t") == "":
        return issuer_norm, None

    for param in params:
        stripped = param.strip(" \t")
        if stripped == "":
            return None, "empty parameter segment after ';'"
        if "=" not in stripped:
            return None, f"parameter {stripped!r} is missing '='"
        param_tag, param_val = stripped.split("=", 1)
        if not _PARAM_TAG_RE.match(param_tag):
            return None, f"invalid parameter tag {param_tag!r}"
        if not param_val or any(
            ord(ch) < 0x21 or ord(ch) > 0x7E or ch == ";" for ch in param_val
        ):
            return None, f"invalid parameter value for {param_tag!r}"

    return issuer_norm, None


def _validate_iodef_uri(value: str) -> str | None:
    """Validate RFC 8659 §4.4 `iodef` URI (mailto, http, https)."""
    if not value or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in value):
        return "iodef value must be a non-empty printable ASCII URI"
    parsed = urlsplit(value)
    scheme = parsed.scheme.lower()
    if scheme not in _IODEF_SCHEMES:
        return f"iodef URI scheme {scheme!r} must be mailto, http, or https"
    if scheme in ("http", "https") and not parsed.netloc:
        return f"iodef {scheme} URI is missing host"
    if scheme == "mailto":
        local, sep, domain = parsed.path.partition("@")
        if not sep or not local or not domain or "@" in domain:
            return "iodef mailto URI must contain non-empty local and domain parts"
    return None


def _climb_candidates(domain: str) -> tuple[str, ...]:
    """Return bounded tree-climbing search list from domain up to organizational domain."""
    try:
        org_domain = get_organizational_domain(domain)
    except CaptureError:
        org_domain = domain

    candidates: list[str] = []
    current = domain
    while True:
        candidates.append(current)
        if current == org_domain:
            break
        labels = current.split(".")
        if len(labels) <= 1:
            break
        parent = ".".join(labels[1:])
        if not parent:
            break
        current = parent
    return tuple(candidates)


def evaluate(
    domain: str,
    resolver: Resolver,
    *,
    ingested_at: str | None = None,
) -> CaaEvaluationResult:
    """Evaluate CAA records per RFC 8659 with ancestor tree-climbing."""
    norm_domain = normalize_domain(domain)
    candidates = _climb_candidates(norm_domain)
    findings: list[dict[str, Any]] = []
    climbed: list[str] = []

    relevant_owner: str | None = None
    relevant_records: list[CaaRecord] = []
    lookup_error = False

    for name in candidates:
        climbed.append(name)
        res = resolver.query(name, "CAA")
        if res.rcode not in ("NOERROR", "NXDOMAIN"):
            lookup_error = True
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_LOOKUP_ERROR,
                    rule_version=RULE_VERSION,
                    severity="medium",
                    confidence="high",
                    message=f"CAA query for {name} returned {res.rcode}.",
                    evidence=f"{name} CAA RCODE={res.rcode}",
                    ingested_at=ingested_at,
                )
            )
            break
        caa_records = [r for r in res.records if isinstance(r, CaaRecord)]
        if caa_records:
            relevant_owner = name
            relevant_records = caa_records
            break

    if relevant_owner is None:
        if not lookup_error:
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_MISSING,
                    rule_version=RULE_VERSION,
                    severity="info",
                    confidence="high",
                    message=(
                        f"No CAA records found for {norm_domain} "
                        f"(checked: {', '.join(climbed)})."
                    ),
                    evidence=f"{norm_domain} CAA missing",
                    ingested_at=ingested_at,
                )
            )
        return CaaEvaluationResult(
            domain=norm_domain,
            status="temperror" if lookup_error else "missing",
            relevant_owner=None,
            inherited=False,
            climbed_names=tuple(climbed),
            non_wildcard_issuance="unrestricted",
            non_wildcard_issuers=(),
            wildcard_issuance="unrestricted",
            wildcard_issuers=(),
            wildcard_uses_issuewild=False,
            iodef=(),
            has_unknown_critical=False,
            records=(),
            findings=tuple(findings),
        )

    issue_seen = False
    issue_issuers: set[str] = set()
    issuewild_seen = False
    issuewild_issuers: set[str] = set()
    iodef_uris: set[str] = set()
    has_unknown_critical = False
    has_malformed = False

    for rec in relevant_records:
        if rec.flags & 0x7F:
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_RESERVED_FLAGS,
                    rule_version=RULE_VERSION,
                    severity="low",
                    confidence="high",
                    message=(
                        f"CAA record on {relevant_owner} sets reserved flag bits "
                        f"(flags={rec.flags}); RFC 8659 §4.1 reserves bits 1-7."
                    ),
                    evidence=rec.rdata,
                    ingested_at=ingested_at,
                )
            )

        unsafe = _has_unsafe_bytes_or_controls(rec)
        if not _TAG_RE.match(rec.tag) or unsafe:
            has_malformed = True
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_MALFORMED_RECORD,
                    rule_version=RULE_VERSION,
                    severity="medium",
                    confidence="high",
                    message=(
                        f"CAA record on {relevant_owner} contains an invalid tag, "
                        "non-UTF-8 octet, or control character."
                    ),
                    evidence=rec.rdata,
                    ingested_at=ingested_at,
                )
            )
            if rec.critical and rec.tag not in _KNOWN_TAGS:
                has_unknown_critical = True
                findings.append(
                    build_finding(
                        domain=norm_domain,
                        rule_id=RULE_UNKNOWN_CRITICAL_TAG,
                        rule_version=RULE_VERSION,
                        severity="high",
                        confidence="high",
                        message=(
                            f"CAA record on {relevant_owner} sets the critical flag "
                            f"(0x80) on unknown tag {rec.tag!r}; compliant CAs MUST "
                            "refuse issuance per RFC 8659 §4.1."
                        ),
                        evidence=rec.rdata,
                        ingested_at=ingested_at,
                    )
                )
            continue

        if rec.tag not in _KNOWN_TAGS:
            if rec.critical:
                has_unknown_critical = True
                findings.append(
                    build_finding(
                        domain=norm_domain,
                        rule_id=RULE_UNKNOWN_CRITICAL_TAG,
                        rule_version=RULE_VERSION,
                        severity="high",
                        confidence="high",
                        message=(
                            f"CAA record on {relevant_owner} sets the critical flag "
                            f"(0x80) on unknown tag {rec.tag!r}; compliant CAs MUST "
                            "refuse issuance per RFC 8659 §4.1."
                        ),
                        evidence=rec.rdata,
                        ingested_at=ingested_at,
                    )
                )
            continue

        if rec.tag in ("issue", "issuewild"):
            issuer, err = _parse_issue_value(rec.value)
            if err is not None:
                has_malformed = True
                findings.append(
                    build_finding(
                        domain=norm_domain,
                        rule_id=RULE_MALFORMED_RECORD,
                        rule_version=RULE_VERSION,
                        severity="medium",
                        confidence="high",
                        message=(
                            f"Malformed CAA {rec.tag} record on {relevant_owner}: {err}."
                        ),
                        evidence=rec.rdata,
                        ingested_at=ingested_at,
                    )
                )
                continue
            if rec.tag == "issue":
                issue_seen = True
                if issuer:
                    issue_issuers.add(issuer)
            else:
                issuewild_seen = True
                if issuer:
                    issuewild_issuers.add(issuer)
        elif rec.tag == "iodef":
            err = _validate_iodef_uri(rec.value)
            if err is not None:
                has_malformed = True
                findings.append(
                    build_finding(
                        domain=norm_domain,
                        rule_id=RULE_MALFORMED_RECORD,
                        rule_version=RULE_VERSION,
                        severity="medium",
                        confidence="high",
                        message=(
                            f"Malformed CAA iodef record on {relevant_owner}: {err}."
                        ),
                        evidence=rec.rdata,
                        ingested_at=ingested_at,
                    )
                )
                continue
            iodef_uris.add(rec.value)

    # RFC 8659 §4.2 / §4.3 precedence evaluation
    if has_unknown_critical:
        non_wildcard_issuance = "blocked_unknown_critical"
        wildcard_issuance = "blocked_unknown_critical"
        non_wildcard_list: tuple[str, ...] = ()
        wildcard_list: tuple[str, ...] = ()
    else:
        if issue_seen:
            non_wildcard_list = tuple(sorted(issue_issuers))
            non_wildcard_issuance = "restricted" if non_wildcard_list else "denied"
        else:
            non_wildcard_list = ()
            non_wildcard_issuance = "unrestricted"

        if issuewild_seen:
            wildcard_list = tuple(sorted(issuewild_issuers))
            wildcard_issuance = "restricted" if wildcard_list else "denied"
        elif issue_seen:
            wildcard_list = non_wildcard_list
            wildcard_issuance = non_wildcard_issuance
        else:
            wildcard_list = ()
            wildcard_issuance = "unrestricted"

    if issuewild_seen and not issue_seen:
        findings.append(
            build_finding(
                domain=norm_domain,
                rule_id=RULE_ISSUEWILD_ONLY,
                rule_version=RULE_VERSION,
                severity="info",
                confidence="high",
                message=(
                    f"CAA RRset on {relevant_owner} specifies issuewild without any "
                    "issue property; per RFC 8659 §4.3, non-wildcard certificate "
                    "issuance remains unrestricted."
                ),
                evidence=f"{relevant_owner} CAA issuewild-only",
                ingested_at=ingested_at,
            )
        )

    status = "invalid" if (has_unknown_critical or has_malformed) else "valid"
    return CaaEvaluationResult(
        domain=norm_domain,
        status=status,
        relevant_owner=relevant_owner,
        inherited=(relevant_owner != norm_domain),
        climbed_names=tuple(climbed),
        non_wildcard_issuance=non_wildcard_issuance,
        non_wildcard_issuers=non_wildcard_list,
        wildcard_issuance=wildcard_issuance,
        wildcard_issuers=wildcard_list,
        wildcard_uses_issuewild=issuewild_seen,
        iodef=tuple(sorted(iodef_uris)),
        has_unknown_critical=has_unknown_critical,
        records=tuple(r.rdata for r in relevant_records),
        findings=tuple(findings),
    )
