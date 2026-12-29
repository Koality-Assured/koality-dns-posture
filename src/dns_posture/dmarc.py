"""Deterministic RFC 9989 DMARC evaluator using the Resolver abstraction.

Implements:
- `_dmarc.<domain>` TXT selection with exact multi-string concatenation
- Multiple DMARC record detection (invalid)
- RFC 9989 tag-value parsing (`v`, `p`, `sp`, `np`, `adkim`, `aspf`, `psd`, `rua`,
  `ruf`, `fo`, `t`), duplicate-tag rejection, and unknown-tag observations
- Explicit observation for legacy `pct` (and `rf`/`ri`) removed by RFC 9989 (May 2026)
- Policy strictness grading (none/quarantine/reject, subdomain `sp`/`np` coverage,
  RFC 9989 `t=y` test-mode step-down, alignment strict vs relaxed, `mailto:` URI checks)
- Organizational-domain fallback discovery (`_dmarc.<org_domain>`) backed by a
  pinned Public Suffix List snapshot with SHA-256 recorded in `ext_dns_psl_version`
"""

from __future__ import annotations

import hashlib
import importlib.resources
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from dns_posture.capture import CaptureError, normalize_domain
from dns_posture.envelope import build_finding
from dns_posture.records import TxtRecord
from dns_posture.resolver import ResolutionResult, Resolver

RULE_VERSION = "rfc9989"
PSL_FILENAME = "public_suffix_list.dat"
PSL_SNAPSHOT_LABEL = "data/public_suffix_list.dat"

# Rule IDs (kebab-case dns-dmarc-*)
RULE_MISSING = "dns-dmarc-missing"
RULE_MULTIPLE_RECORDS = "dns-dmarc-multiple-records"
RULE_SYNTAX_ERROR = "dns-dmarc-syntax-error"
RULE_LEGACY_PCT = "dns-dmarc-legacy-pct-tag"
RULE_LEGACY_TAG = "dns-dmarc-legacy-tag"
RULE_UNKNOWN_TAG = "dns-dmarc-unknown-tag"
RULE_POLICY_NONE = "dns-dmarc-policy-none"
RULE_POLICY_QUARANTINE = "dns-dmarc-policy-quarantine"
RULE_SUBDOMAIN_POLICY_WEAK = "dns-dmarc-subdomain-policy-weak"
RULE_TEST_MODE = "dns-dmarc-test-mode"
RULE_ALIGNMENT_RELAXED = "dns-dmarc-alignment-relaxed"
RULE_MISSING_RUA = "dns-dmarc-missing-rua"
RULE_INVALID_URI = "dns-dmarc-invalid-uri"
RULE_ORG_DOMAIN_FALLBACK = "dns-dmarc-org-domain-fallback"
RULE_PSD_FLAG = "dns-dmarc-psd-flag"
RULE_LOOKUP_ERROR = "dns-dmarc-lookup-error"

_POLICY_VALUES = frozenset({"none", "quarantine", "reject"})
_POLICY_RANK = {"none": 0, "quarantine": 1, "reject": 2}
_ALIGNMENT_VALUES = frozenset({"r", "s"})
_PSD_VALUES = frozenset({"y", "n", "u"})
_YES_NO_VALUES = frozenset({"y", "n"})
_FO_VALUES = frozenset({"0", "1", "d", "s"})
_LEGACY_OTHER_TAGS = frozenset({"rf", "ri"})
_KNOWN_TAGS = frozenset(
    {
        "v",
        "p",
        "sp",
        "np",
        "adkim",
        "aspf",
        "psd",
        "rua",
        "ruf",
        "fo",
        "t",
        "pct",
        "rf",
        "ri",
    }
)

_DMARC_EXACT_PREFIX_RE = re.compile(r"\Av=DMARC1(?:[ \t]*;|\s|\Z)")
_DMARC_CASE_INSENSITIVE_RE = re.compile(
    r"\Av=dmarc1(?:[ \t]*;|\s|\Z)", flags=re.IGNORECASE
)
_TAG_NAME_RE = re.compile(r"\A[a-z][a-z0-9_]*\Z")
_PCT_VALUE_RE = re.compile(r"\A[0-9]{1,3}\Z")
_URI_SIZE_SUFFIX_RE = re.compile(r"![0-9]+[kmgtKMGT]?\Z")
_PSL_VERSION_RE = re.compile(r"\A(?://|#)\s*Version:\s*(.+?)\s*\Z")


@dataclass(frozen=True)
class PslSnapshot:
    """Pinned Public Suffix List snapshot with provenance metadata."""

    version: str
    sha256: str
    exact_rules: frozenset[str]
    wildcard_rules: frozenset[str]
    exception_rules: frozenset[str]

    @property
    def rule_count(self) -> int:
        return (
            len(self.exact_rules) + len(self.wildcard_rules) + len(self.exception_rules)
        )

    def metadata(self) -> dict[str, Any]:
        return {
            "rule_count": self.rule_count,
            "sha256": self.sha256,
            "snapshot": PSL_SNAPSHOT_LABEL,
            "version": self.version,
        }


@dataclass(frozen=True)
class DmarcEvaluationResult:
    """Deterministic RFC 9989 DMARC evaluation result for a domain."""

    domain: str
    organizational_domain: str
    status: str  # "valid" | "none" | "invalid" | "temperror"
    policy_source: str | None
    used_org_fallback: bool
    record: str | None
    records: tuple[str, ...]
    tags: dict[str, str]
    effective_policy: str | None
    policy_grade: str  # "reject" | "quarantine" | "none" | "invalid" | "missing"
    psl_version: dict[str, Any]
    findings: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "effective_policy": self.effective_policy,
            "organizational_domain": self.organizational_domain,
            "policy_grade": self.policy_grade,
            "policy_source": self.policy_source,
            "record": self.record,
            "records": list(self.records),
            "status": self.status,
            "tags": dict(sorted(self.tags.items())),
            "used_org_fallback": self.used_org_fallback,
        }


def _psl_path() -> Path:
    """Locate the pinned PSL snapshot in installed wheel or source checkout."""
    try:
        pkg_psl = importlib.resources.files("dns_posture") / "data" / PSL_FILENAME
        if pkg_psl.is_file():
            return Path(str(pkg_psl))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_psl = Path(__file__).resolve().parents[2] / "data" / PSL_FILENAME
    if repo_psl.is_file():
        return repo_psl

    raise FileNotFoundError(f"Could not locate pinned PSL snapshot {PSL_FILENAME}")


@lru_cache(maxsize=1)
def load_psl_snapshot() -> PslSnapshot:
    """Load and hash the pinned Public Suffix List snapshot (LF-normalized)."""
    raw_text = _psl_path().read_text(encoding="utf-8").replace("\r\n", "\n")
    digest = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
    version = "unknown"
    exact: set[str] = set()
    wildcards: set[str] = set()
    exceptions: set[str] = set()

    for line in raw_text.split("\n"):
        stripped = line.strip()
        if not stripped:
            continue
        ver_match = _PSL_VERSION_RE.match(stripped)
        if ver_match:
            version = ver_match.group(1)
            continue
        if stripped.startswith("//") or stripped.startswith("#"):
            continue
        rule = stripped.lower().rstrip(".")
        if rule.startswith("!"):
            exceptions.add(rule[1:])
        elif rule.startswith("*."):
            wildcards.add(rule[2:])
        else:
            exact.add(rule)

    return PslSnapshot(
        version=version,
        sha256=digest,
        exact_rules=frozenset(exact),
        wildcard_rules=frozenset(wildcards),
        exception_rules=frozenset(exceptions),
    )


def get_organizational_domain(domain: str, psl: PslSnapshot | None = None) -> str:
    """Compute the organizational domain using pinned PSL rules (exact/wildcard/exception)."""
    norm_domain = normalize_domain(domain)
    snapshot = psl if psl is not None else load_psl_snapshot()
    labels = norm_domain.split(".")
    if len(labels) <= 1:
        return norm_domain

    best_suffix_len = 1  # Implicit prevailing `*` rule per PSL specification.
    best_is_exception = False

    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        cand_len = len(labels) - i

        if candidate in snapshot.exception_rules:
            # Exception rule removes its leftmost label from the public suffix.
            if (
                not best_is_exception
                or cand_len >= best_suffix_len
                or (cand_len - 1) > best_suffix_len
            ):
                best_suffix_len = max(1, cand_len - 1)
                best_is_exception = True
            continue

        if best_is_exception:
            continue

        if candidate in snapshot.exact_rules and cand_len > best_suffix_len:
            best_suffix_len = cand_len

        if i + 1 < len(labels):
            parent = ".".join(labels[i + 1 :])
            if parent in snapshot.wildcard_rules and cand_len > best_suffix_len:
                best_suffix_len = cand_len

    if len(labels) <= best_suffix_len:
        return norm_domain
    return ".".join(labels[-(best_suffix_len + 1) :])


def _extract_dmarc_candidates(result: ResolutionResult) -> tuple[list[str], list[str]]:
    """Return `(exact_v_dmarc1_records, case_mismatch_records)` from a TXT response."""
    exact: list[str] = []
    case_mismatch: list[str] = []
    for rec in result.records:
        if not isinstance(rec, TxtRecord):
            continue
        concatenated = "".join(rec.strings)
        stripped = concatenated.lstrip(" \t")
        if _DMARC_EXACT_PREFIX_RE.match(stripped):
            exact.append(concatenated)
        elif _DMARC_CASE_INSENSITIVE_RE.match(stripped):
            case_mismatch.append(concatenated)
    return exact, case_mismatch


def _emit(
    findings: list[dict[str, Any]],
    *,
    domain: str,
    rule_id: str,
    severity: str,
    message: str,
    evidence: str,
    ingested_at: str | None,
    confidence: str = "high",
    extensions: dict[str, Any] | None = None,
) -> None:
    ext: dict[str, Any] = {"ext_dns_rfc": "RFC 9989"}
    if extensions:
        ext.update(extensions)
    findings.append(
        build_finding(
            domain=domain,
            rule_id=rule_id,
            rule_version=RULE_VERSION,
            severity=severity,
            confidence=confidence,
            message=message,
            evidence=evidence,
            ingested_at=ingested_at,
            extensions=ext,
        )
    )


def _validate_mailto_uris(
    *,
    tag: str,
    value: str,
    domain: str,
    ingested_at: str | None,
    findings: list[dict[str, Any]],
) -> list[str]:
    """Validate comma-separated RFC 9989 `mailto:` URIs for `rua`/`ruf`."""
    valid_uris: list[str] = []
    parts = [p.strip() for p in value.split(",")]
    for raw_uri in parts:
        if not raw_uri:
            _emit(
                findings,
                domain=domain,
                rule_id=RULE_INVALID_URI,
                severity="medium",
                message=(f"DMARC '{tag}=' tag contains an empty URI entry (RFC 9989)."),
                evidence=f"{tag}={value}",
                ingested_at=ingested_at,
            )
            continue
        if not raw_uri.lower().startswith("mailto:"):
            _emit(
                findings,
                domain=domain,
                rule_id=RULE_INVALID_URI,
                severity="medium",
                message=(
                    f"DMARC '{tag}=' URI {raw_uri!r} must use the 'mailto:' scheme "
                    "(RFC 9989)."
                ),
                evidence=f"{tag}:{raw_uri}",
                ingested_at=ingested_at,
            )
            continue
        target = raw_uri[7:]
        target = _URI_SIZE_SUFFIX_RE.sub("", target)
        if target.count("@") != 1:
            _emit(
                findings,
                domain=domain,
                rule_id=RULE_INVALID_URI,
                severity="medium",
                message=(
                    f"DMARC '{tag}=' mailto URI {raw_uri!r} is missing a valid "
                    "single-address 'local@domain' target (RFC 9989)."
                ),
                evidence=f"{tag}:{raw_uri}",
                ingested_at=ingested_at,
            )
            continue
        local_part, uri_domain = target.split("@", 1)
        if not local_part or not uri_domain:
            _emit(
                findings,
                domain=domain,
                rule_id=RULE_INVALID_URI,
                severity="medium",
                message=(
                    f"DMARC '{tag}=' mailto URI {raw_uri!r} has an empty local-part "
                    "or domain (RFC 9989)."
                ),
                evidence=f"{tag}:{raw_uri}",
                ingested_at=ingested_at,
            )
            continue
        try:
            normalize_domain(uri_domain)
        except CaptureError:
            _emit(
                findings,
                domain=domain,
                rule_id=RULE_INVALID_URI,
                severity="medium",
                message=(
                    f"DMARC '{tag}=' mailto URI {raw_uri!r} contains an invalid "
                    f"destination domain {uri_domain!r} (RFC 9989)."
                ),
                evidence=f"{tag}:{raw_uri}",
                ingested_at=ingested_at,
            )
            continue
        valid_uris.append(raw_uri)
    return valid_uris


def _parse_tag_value_record(
    *,
    record: str,
    domain: str,
    ingested_at: str | None,
    findings: list[dict[str, Any]],
) -> tuple[dict[str, str], bool]:
    """Parse an RFC 9989 DMARC tag-value record. Returns `(tags, is_invalid)`."""
    tags: dict[str, str] = {}
    is_invalid = False
    raw_pairs = record.split(";")

    # Allow a single optional trailing semicolon.
    if raw_pairs and raw_pairs[-1].strip() == "":
        raw_pairs = raw_pairs[:-1]

    if not raw_pairs:
        _emit(
            findings,
            domain=domain,
            rule_id=RULE_SYNTAX_ERROR,
            severity="high",
            message="DMARC TXT record is empty after stripping delimiters (RFC 9989).",
            evidence=record,
            ingested_at=ingested_at,
        )
        return tags, True

    for idx, raw_pair in enumerate(raw_pairs):
        pair = raw_pair.strip(" \t")
        if not pair:
            is_invalid = True
            _emit(
                findings,
                domain=domain,
                rule_id=RULE_SYNTAX_ERROR,
                severity="high",
                message="DMARC record contains an empty tag-value segment (RFC 9989).",
                evidence=record,
                ingested_at=ingested_at,
            )
            continue
        if "=" not in pair:
            is_invalid = True
            _emit(
                findings,
                domain=domain,
                rule_id=RULE_SYNTAX_ERROR,
                severity="high",
                message=(f"DMARC token {pair!r} is missing '=' separator (RFC 9989)."),
                evidence=pair,
                ingested_at=ingested_at,
            )
            continue
        raw_name, raw_val = pair.split("=", 1)
        name = raw_name.strip(" \t")
        value = raw_val.strip(" \t")

        if not _TAG_NAME_RE.match(name):
            is_invalid = True
            _emit(
                findings,
                domain=domain,
                rule_id=RULE_SYNTAX_ERROR,
                severity="high",
                message=(
                    f"DMARC tag name {name!r} is invalid or not lowercase (RFC 9989)."
                ),
                evidence=pair,
                ingested_at=ingested_at,
            )
            continue

        if idx == 0 and (name != "v" or value != "DMARC1"):
            is_invalid = True
            _emit(
                findings,
                domain=domain,
                rule_id=RULE_SYNTAX_ERROR,
                severity="high",
                message=(
                    f"DMARC record must start with exact 'v=DMARC1', got {pair!r} "
                    "(RFC 9989)."
                ),
                evidence=pair,
                ingested_at=ingested_at,
            )
            continue

        if name in tags:
            is_invalid = True
            _emit(
                findings,
                domain=domain,
                rule_id=RULE_SYNTAX_ERROR,
                severity="high",
                message=f"Duplicate DMARC tag {name!r} in record (RFC 9989).",
                evidence=f"duplicate:{name}",
                ingested_at=ingested_at,
            )
            continue

        tags[name] = value

    if "v" not in tags or tags.get("v") != "DMARC1":
        is_invalid = True
        if "v" in tags and tags["v"] != "DMARC1":
            _emit(
                findings,
                domain=domain,
                rule_id=RULE_SYNTAX_ERROR,
                severity="high",
                message=(
                    f"Invalid DMARC version 'v={tags['v']}'; expected exact 'v=DMARC1' "
                    "(RFC 9989)."
                ),
                evidence=f"v={tags['v']}",
                ingested_at=ingested_at,
            )

    return tags, is_invalid


def _query_dmarc_owner(
    *,
    owner: str,
    domain: str,
    resolver: Resolver,
    ingested_at: str | None,
    findings: list[dict[str, Any]],
) -> tuple[str, list[str], str | None]:
    """Query `_dmarc.<owner>` TXT and return `(status, records, error_detail)`."""
    res = resolver.query(owner, "TXT")
    if res.rcode not in ("NOERROR", "NXDOMAIN"):
        _emit(
            findings,
            domain=domain,
            rule_id=RULE_LOOKUP_ERROR,
            severity="medium",
            message=(
                f"DNS TXT lookup for {owner} returned RCODE {res.rcode} (RFC 9989)."
            ),
            evidence=f"{owner}:TXT:{res.rcode}",
            ingested_at=ingested_at,
        )
        return "temperror", [], res.rcode

    exact_records, case_mismatch = _extract_dmarc_candidates(res)
    if exact_records:
        return "found", sorted(exact_records), None

    if case_mismatch:
        _emit(
            findings,
            domain=domain,
            rule_id=RULE_SYNTAX_ERROR,
            severity="high",
            message=(
                f"DMARC record at {owner} uses wrong case for 'v=DMARC1'; "
                "RFC 9989 requires exact case 'v=DMARC1'."
            ),
            evidence=sorted(case_mismatch)[0],
            ingested_at=ingested_at,
        )
        return "invalid", sorted(case_mismatch), None

    return "none", [], None


def evaluate(
    domain: str,
    resolver: Resolver,
    *,
    ingested_at: str | None = None,
    psl: PslSnapshot | None = None,
) -> DmarcEvaluationResult:
    """Evaluate DMARC posture for `domain` against RFC 9989 using `resolver`."""
    norm_domain = normalize_domain(domain)
    snapshot = psl if psl is not None else load_psl_snapshot()
    psl_meta = snapshot.metadata()
    org_domain = get_organizational_domain(norm_domain, snapshot)
    findings: list[dict[str, Any]] = []

    direct_owner = f"_dmarc.{norm_domain}"
    policy_source: str | None = None
    used_org_fallback = False

    q_status, records, _err = _query_dmarc_owner(
        owner=direct_owner,
        domain=norm_domain,
        resolver=resolver,
        ingested_at=ingested_at,
        findings=findings,
    )
    if q_status == "found":
        policy_source = direct_owner
    elif q_status == "temperror":
        return DmarcEvaluationResult(
            domain=norm_domain,
            organizational_domain=org_domain,
            status="temperror",
            policy_source=None,
            used_org_fallback=False,
            record=None,
            records=(),
            tags={},
            effective_policy=None,
            policy_grade="missing",
            psl_version=psl_meta,
            findings=tuple(findings),
        )
    elif q_status == "invalid":
        return DmarcEvaluationResult(
            domain=norm_domain,
            organizational_domain=org_domain,
            status="invalid",
            policy_source=direct_owner,
            used_org_fallback=False,
            record=records[0] if records else None,
            records=tuple(records),
            tags={},
            effective_policy=None,
            policy_grade="invalid",
            psl_version=psl_meta,
            findings=tuple(findings),
        )
    elif org_domain != norm_domain:
        fallback_owner = f"_dmarc.{org_domain}"
        fb_status, fb_records, _fb_err = _query_dmarc_owner(
            owner=fallback_owner,
            domain=norm_domain,
            resolver=resolver,
            ingested_at=ingested_at,
            findings=findings,
        )
        if fb_status == "found":
            records = fb_records
            policy_source = fallback_owner
            used_org_fallback = True
            _emit(
                findings,
                domain=norm_domain,
                rule_id=RULE_ORG_DOMAIN_FALLBACK,
                severity="info",
                message=(
                    f"No direct DMARC record at {direct_owner}; policy inherited via "
                    f"organizational-domain fallback from {fallback_owner} "
                    f"(PSL {snapshot.version})."
                ),
                evidence=f"{direct_owner}->{fallback_owner}",
                ingested_at=ingested_at,
            )
        elif fb_status == "temperror":
            return DmarcEvaluationResult(
                domain=norm_domain,
                organizational_domain=org_domain,
                status="temperror",
                policy_source=None,
                used_org_fallback=True,
                record=None,
                records=(),
                tags={},
                effective_policy=None,
                policy_grade="missing",
                psl_version=psl_meta,
                findings=tuple(findings),
            )
        elif fb_status == "invalid":
            return DmarcEvaluationResult(
                domain=norm_domain,
                organizational_domain=org_domain,
                status="invalid",
                policy_source=fallback_owner,
                used_org_fallback=True,
                record=fb_records[0] if fb_records else None,
                records=tuple(fb_records),
                tags={},
                effective_policy=None,
                policy_grade="invalid",
                psl_version=psl_meta,
                findings=tuple(findings),
            )

    if policy_source is None:
        _emit(
            findings,
            domain=norm_domain,
            rule_id=RULE_MISSING,
            severity="high",
            message=(
                f"No DMARC TXT record found at {direct_owner}"
                + (
                    f" or organizational fallback _dmarc.{org_domain}"
                    if org_domain != norm_domain
                    else ""
                )
                + " (RFC 9989)."
            ),
            evidence=f"{direct_owner}:dmarc_count=0",
            ingested_at=ingested_at,
        )
        return DmarcEvaluationResult(
            domain=norm_domain,
            organizational_domain=org_domain,
            status="none",
            policy_source=None,
            used_org_fallback=False,
            record=None,
            records=(),
            tags={},
            effective_policy=None,
            policy_grade="missing",
            psl_version=psl_meta,
            findings=tuple(findings),
        )

    if len(records) > 1:
        _emit(
            findings,
            domain=norm_domain,
            rule_id=RULE_MULTIPLE_RECORDS,
            severity="high",
            message=(
                f"Multiple ({len(records)}) DMARC TXT records published at "
                f"{policy_source}; RFC 9989 treats multiple records as invalid."
            ),
            evidence=" | ".join(records),
            ingested_at=ingested_at,
        )
        return DmarcEvaluationResult(
            domain=norm_domain,
            organizational_domain=org_domain,
            status="invalid",
            policy_source=policy_source,
            used_org_fallback=used_org_fallback,
            record=None,
            records=tuple(records),
            tags={},
            effective_policy=None,
            policy_grade="invalid",
            psl_version=psl_meta,
            findings=tuple(findings),
        )

    record = records[0]
    tags, is_invalid = _parse_tag_value_record(
        record=record,
        domain=norm_domain,
        ingested_at=ingested_at,
        findings=findings,
    )

    # Required `p` tag validation
    raw_p = tags.get("p")
    p_val: str | None = None
    if raw_p is None:
        is_invalid = True
        _emit(
            findings,
            domain=norm_domain,
            rule_id=RULE_SYNTAX_ERROR,
            severity="high",
            message="DMARC record is missing required 'p=' policy tag (RFC 9989).",
            evidence=record,
            ingested_at=ingested_at,
        )
    elif raw_p.lower() not in _POLICY_VALUES:
        is_invalid = True
        _emit(
            findings,
            domain=norm_domain,
            rule_id=RULE_SYNTAX_ERROR,
            severity="high",
            message=(
                f"Invalid DMARC 'p=' policy value {raw_p!r}; expected one of "
                "none, quarantine, reject (RFC 9989)."
            ),
            evidence=f"p={raw_p}",
            ingested_at=ingested_at,
        )
    else:
        p_val = raw_p.lower()

    # Optional `sp` (existing subdomain policy)
    sp_val: str | None = None
    if "sp" in tags:
        cand = tags["sp"].lower()
        if cand not in _POLICY_VALUES:
            is_invalid = True
            _emit(
                findings,
                domain=norm_domain,
                rule_id=RULE_SYNTAX_ERROR,
                severity="high",
                message=(
                    f"Invalid DMARC 'sp=' policy value {tags['sp']!r}; expected one of "
                    "none, quarantine, reject (RFC 9989)."
                ),
                evidence=f"sp={tags['sp']}",
                ingested_at=ingested_at,
            )
        else:
            sp_val = cand

    # Optional `np` (non-existent subdomain policy, RFC 9989)
    np_val: str | None = None
    if "np" in tags:
        cand = tags["np"].lower()
        if cand not in _POLICY_VALUES:
            is_invalid = True
            _emit(
                findings,
                domain=norm_domain,
                rule_id=RULE_SYNTAX_ERROR,
                severity="high",
                message=(
                    f"Invalid DMARC 'np=' policy value {tags['np']!r}; expected one of "
                    "none, quarantine, reject (RFC 9989)."
                ),
                evidence=f"np={tags['np']}",
                ingested_at=ingested_at,
            )
        else:
            np_val = cand

    # Alignment modes (`adkim`, `aspf`; RFC 9989 defaults to relaxed 'r')
    for align_tag in ("adkim", "aspf"):
        if align_tag in tags:
            cand = tags[align_tag].lower()
            if cand not in _ALIGNMENT_VALUES:
                is_invalid = True
                _emit(
                    findings,
                    domain=norm_domain,
                    rule_id=RULE_SYNTAX_ERROR,
                    severity="high",
                    message=(
                        f"Invalid DMARC '{align_tag}=' value {tags[align_tag]!r}; "
                        "expected 'r' (relaxed) or 's' (strict) (RFC 9989)."
                    ),
                    evidence=f"{align_tag}={tags[align_tag]}",
                    ingested_at=ingested_at,
                )
            elif cand == "r":
                _emit(
                    findings,
                    domain=norm_domain,
                    rule_id=RULE_ALIGNMENT_RELAXED,
                    severity="info",
                    message=(
                        f"DMARC '{align_tag}=r' uses relaxed organizational-domain "
                        "alignment (RFC 9989 default)."
                    ),
                    evidence=f"{align_tag}=r",
                    ingested_at=ingested_at,
                )
        else:
            _emit(
                findings,
                domain=norm_domain,
                rule_id=RULE_ALIGNMENT_RELAXED,
                severity="info",
                message=(
                    f"DMARC '{align_tag}' tag is omitted; defaults to relaxed "
                    "alignment ('r') per RFC 9989."
                ),
                evidence=f"{align_tag}=r(default)",
                ingested_at=ingested_at,
            )

    # Optional `psd` (Public Suffix Domain flag, RFC 9989)
    if "psd" in tags:
        cand = tags["psd"].lower()
        if cand not in _PSD_VALUES:
            is_invalid = True
            _emit(
                findings,
                domain=norm_domain,
                rule_id=RULE_SYNTAX_ERROR,
                severity="high",
                message=(
                    f"Invalid DMARC 'psd=' value {tags['psd']!r}; expected 'y', 'n', "
                    "or 'u' (RFC 9989)."
                ),
                evidence=f"psd={tags['psd']}",
                ingested_at=ingested_at,
            )
        else:
            _emit(
                findings,
                domain=norm_domain,
                rule_id=RULE_PSD_FLAG,
                severity="info",
                message=f"DMARC record declares Public Suffix Domain flag 'psd={cand}' (RFC 9989).",
                evidence=f"psd={cand}",
                ingested_at=ingested_at,
            )

    # Optional `t` (testing mode flag introduced in RFC 9989 replacing `pct`)
    test_mode = False
    if "t" in tags:
        cand = tags["t"].lower()
        if cand not in _YES_NO_VALUES:
            is_invalid = True
            _emit(
                findings,
                domain=norm_domain,
                rule_id=RULE_SYNTAX_ERROR,
                severity="high",
                message=(
                    f"Invalid DMARC 't=' testing flag value {tags['t']!r}; expected "
                    "'y' or 'n' (RFC 9989)."
                ),
                evidence=f"t={tags['t']}",
                ingested_at=ingested_at,
            )
        elif cand == "y":
            test_mode = True
            _emit(
                findings,
                domain=norm_domain,
                rule_id=RULE_TEST_MODE,
                severity="medium",
                message=(
                    "DMARC testing mode ('t=y') is active; RFC 9989 receivers step "
                    "down policy enforcement by one level (reject->quarantine, "
                    "quarantine->none)."
                ),
                evidence="t=y",
                ingested_at=ingested_at,
            )

    # Optional `fo` (failure reporting options)
    if "fo" in tags:
        fo_tokens = [tok.strip().lower() for tok in tags["fo"].split(":")]
        if not fo_tokens or any(tok not in _FO_VALUES for tok in fo_tokens):
            is_invalid = True
            _emit(
                findings,
                domain=norm_domain,
                rule_id=RULE_SYNTAX_ERROR,
                severity="high",
                message=(
                    f"Invalid DMARC 'fo=' failure reporting option(s) {tags['fo']!r}; "
                    "expected colon-separated subset of 0, 1, d, s (RFC 9989)."
                ),
                evidence=f"fo={tags['fo']}",
                ingested_at=ingested_at,
            )

    # Reporting URIs (`rua`, `ruf`)
    if "rua" in tags:
        _validate_mailto_uris(
            tag="rua",
            value=tags["rua"],
            domain=norm_domain,
            ingested_at=ingested_at,
            findings=findings,
        )
    else:
        _emit(
            findings,
            domain=norm_domain,
            rule_id=RULE_MISSING_RUA,
            severity="low",
            message=(
                "DMARC record omits 'rua=' aggregate reporting URI; "
                "authentication failures will lack aggregate visibility (RFC 9989)."
            ),
            evidence=f"{policy_source}:no_rua",
            ingested_at=ingested_at,
        )

    if "ruf" in tags:
        _validate_mailto_uris(
            tag="ruf",
            value=tags["ruf"],
            domain=norm_domain,
            ingested_at=ingested_at,
            findings=findings,
        )

    # Legacy RFC 7489 tags removed by RFC 9989 (May 2026)
    if "pct" in tags:
        pct_val = tags["pct"]
        range_note = ""
        if not _PCT_VALUE_RE.match(pct_val) or int(pct_val) > 100:
            range_note = " (and its value is outside legacy 0-100 integer range)"
        _emit(
            findings,
            domain=norm_domain,
            rule_id=RULE_LEGACY_PCT,
            severity="low",
            message=(
                f"DMARC record includes legacy 'pct={pct_val}' tag{range_note}; "
                "RFC 9989 (May 2026, obsoleting RFC 7489) removed 'pct' in favor "
                "of the binary 't=y' testing flag."
            ),
            evidence=f"pct={pct_val}",
            ingested_at=ingested_at,
        )

    for legacy_tag in sorted(_LEGACY_OTHER_TAGS):
        if legacy_tag in tags:
            _emit(
                findings,
                domain=norm_domain,
                rule_id=RULE_LEGACY_TAG,
                severity="info",
                message=(
                    f"DMARC record includes legacy '{legacy_tag}={tags[legacy_tag]}' tag, "
                    "which was removed by RFC 9989 (May 2026, obsoleting RFC 7489)."
                ),
                evidence=f"{legacy_tag}={tags[legacy_tag]}",
                ingested_at=ingested_at,
            )

    # Unknown tags
    for tag_name in sorted(tags):
        if tag_name not in _KNOWN_TAGS:
            _emit(
                findings,
                domain=norm_domain,
                rule_id=RULE_UNKNOWN_TAG,
                severity="info",
                message=(
                    f"DMARC record contains unrecognized tag '{tag_name}={tags[tag_name]}' "
                    "(ignored by RFC 9989 receivers)."
                ),
                evidence=f"{tag_name}={tags[tag_name]}",
                ingested_at=ingested_at,
            )

    # Policy strictness grading
    effective_policy: str | None = None
    if p_val is not None:
        effective_policy = (
            sp_val if (used_org_fallback and sp_val is not None) else p_val
        )
        if effective_policy == "none":
            _emit(
                findings,
                domain=norm_domain,
                rule_id=RULE_POLICY_NONE,
                severity="medium",
                message=(
                    f"Effective DMARC policy for {norm_domain} is 'none' "
                    f"(from {policy_source}), which monitors without enforcing "
                    "quarantine or reject against spoofing (RFC 9989)."
                ),
                evidence=f"{policy_source}:effective_policy=none",
                ingested_at=ingested_at,
            )
        elif effective_policy == "quarantine":
            _emit(
                findings,
                domain=norm_domain,
                rule_id=RULE_POLICY_QUARANTINE,
                severity="info",
                message=(
                    f"Effective DMARC policy for {norm_domain} is 'quarantine' "
                    f"(from {policy_source}); stricter enforcement uses 'reject' "
                    "(RFC 9989)."
                ),
                evidence=f"{policy_source}:effective_policy=quarantine",
                ingested_at=ingested_at,
            )

        if not used_org_fallback and sp_val is not None:
            if _POLICY_RANK[sp_val] < _POLICY_RANK[p_val]:
                _emit(
                    findings,
                    domain=norm_domain,
                    rule_id=RULE_SUBDOMAIN_POLICY_WEAK,
                    severity="medium",
                    message=(
                        f"DMARC subdomain policy 'sp={sp_val}' is weaker than apex "
                        f"policy 'p={p_val}' (RFC 9989)."
                    ),
                    evidence=f"p={p_val};sp={sp_val}",
                    ingested_at=ingested_at,
                )

        effective_sub = sp_val if sp_val is not None else p_val
        if np_val is not None and _POLICY_RANK[np_val] < _POLICY_RANK[effective_sub]:
            _emit(
                findings,
                domain=norm_domain,
                rule_id=RULE_SUBDOMAIN_POLICY_WEAK,
                severity="medium",
                message=(
                    f"DMARC non-existent subdomain policy 'np={np_val}' is weaker "
                    f"than existing-subdomain policy '{effective_sub}' (RFC 9989)."
                ),
                evidence=f"effective_sub={effective_sub};np={np_val}",
                ingested_at=ingested_at,
            )

    if is_invalid:
        status = "invalid"
        policy_grade = "invalid"
    else:
        status = "valid"
        policy_grade = effective_policy if effective_policy is not None else "missing"
        if test_mode and policy_grade == "reject":
            policy_grade = "quarantine"
        elif test_mode and policy_grade == "quarantine":
            policy_grade = "none"

    return DmarcEvaluationResult(
        domain=norm_domain,
        organizational_domain=org_domain,
        status=status,
        policy_source=policy_source,
        used_org_fallback=used_org_fallback,
        record=record,
        records=tuple(records),
        tags=tags,
        effective_policy=effective_policy,
        policy_grade=policy_grade,
        psl_version=psl_meta,
        findings=tuple(findings),
    )
