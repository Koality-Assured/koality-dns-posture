"""Deterministic MX hygiene evaluator (RFC 7505, RFC 5321, RFC 2181).

Per Open Question #5, this module reports mechanical facts only; thresholds and
severity mappings belong in versioned policy packs.

Checks:
- RFC 7505 null MX (`0 .`) and violation when combined with other MX records
- Duplicate MX target hostnames and duplicate preference metadata
- Self-pointing MX targets and invalid targets (IP literals, localhost, bad labels)
- MX targets pointing to CNAME records (RFC 2181 §10.3) and CNAME loops
- Looping MX chains across captured/resolved MX targets
- SPF-authorizes-senders vs missing/null MX mechanical contradictions
"""

from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import dataclass
from typing import Any

from dns_posture.capture import CaptureError, normalize_domain
from dns_posture.envelope import build_finding
from dns_posture.records import CnameRecord, MxRecord
from dns_posture.resolver import CaptureResolver, ResolutionResult, Resolver
from dns_posture.spf import SpfValidationResult
from dns_posture.spf import validate as validate_spf

RULE_VERSION = "rfc7505"
MAX_CNAME_HOPS = 10
MAX_MX_CHAIN_DEPTH = 8
MAX_MX_GRAPH_VISITS = 64
MAX_SPF_CHECK_STEPS = 16

# Rule IDs (kebab-case dns-mx-*)
RULE_MISSING = "dns-mx-missing"
RULE_LOOKUP_ERROR = "dns-mx-lookup-error"
RULE_NULL_WITH_OTHER_MX = "dns-mx-null-with-other-mx"
RULE_INVALID_TARGET = "dns-mx-invalid-target"
RULE_SELF_POINTING = "dns-mx-self-pointing"
RULE_DUPLICATE_TARGET = "dns-mx-duplicate-target"
RULE_LOOP = "dns-mx-loop"
RULE_CNAME_TARGET = "dns-mx-cname-target"
RULE_CNAME_LOOP = "dns-mx-cname-loop"
RULE_SPF_WITHOUT_MX = "dns-mx-spf-without-mx"
RULE_NULL_WITH_SPF_SENDERS = "dns-mx-null-with-spf-senders"


@dataclass(frozen=True)
class MxEvaluationResult:
    """Deterministic mechanical MX posture result."""

    domain: str
    status: str  # "valid" | "null_mx" | "missing" | "invalid" | "temperror"
    record_count: int
    is_null_mx: bool
    targets: tuple[tuple[int, str], ...]
    duplicate_targets: tuple[str, ...]
    duplicate_preferences: tuple[int, ...]
    self_pointing_targets: tuple[str, ...]
    invalid_targets: tuple[str, ...]
    cname_targets: tuple[str, ...]
    loop_paths: tuple[str, ...]
    spf_allows_senders: bool
    findings: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "cname_targets": list(self.cname_targets),
            "domain": self.domain,
            "duplicate_preferences": list(self.duplicate_preferences),
            "duplicate_targets": list(self.duplicate_targets),
            "invalid_targets": list(self.invalid_targets),
            "is_null_mx": self.is_null_mx,
            "loop_paths": list(self.loop_paths),
            "record_count": self.record_count,
            "self_pointing_targets": list(self.self_pointing_targets),
            "spf_allows_senders": self.spf_allows_senders,
            "status": self.status,
            "targets": [
                {"exchange": exch, "preference": pref} for pref, exch in self.targets
            ],
        }


def _is_ip_literal(value: str) -> bool:
    candidate = value.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _validate_mx_target(exchange: str) -> str | None:
    """Return error reason if a non-null MX exchange is syntactically invalid."""
    if not exchange or exchange == ".":
        return "empty or root target with non-zero preference"
    if _is_ip_literal(exchange):
        return f"IP literal target {exchange!r} is forbidden by RFC 5321/2181"
    if exchange == "localhost" or exchange.endswith(".localhost"):
        return f"localhost target {exchange!r} is not a routable mail exchanger"
    try:
        normalize_domain(exchange)
    except CaptureError as exc:
        return f"invalid domain target {exchange!r}: {exc}"
    if "_" in exchange:
        return (
            f"underscore label in target {exchange!r} is not valid LDH "
            "per RFC 5321 §2.3.5"
        )
    return None


def _spf_allows_senders(
    spf_result: SpfValidationResult | None,
    resolver: Resolver,
    *,
    ingested_at: str | None = None,
    _visited: set[str] | None = None,
    _steps: list[int] | None = None,
) -> bool:
    """Return True if an SPF record explicitly authorizes senders (Pass qualifier `+`).

    Recursively evaluates `include:` and `redirect=` targets (bounded and cycle-safe)
    before treating them as authorizing. Bare `~all`, `?all`, and `-all` with no
    authorizing mechanism return False.
    """
    if spf_result is None or spf_result.status != "valid":
        return False
    visited = _visited if _visited is not None else {spf_result.domain}
    steps = _steps if _steps is not None else [0]
    if steps[0] >= MAX_SPF_CHECK_STEPS:
        return False
    steps[0] += 1

    for term in spf_result.terms:
        if term.kind == "mechanism":
            qualifier = term.qualifier or "+"
            if qualifier != "+":
                continue
            if term.name == "include":
                target = term.argument or ""
                if not target or "%" in target:
                    continue
                try:
                    norm_target = normalize_domain(target)
                except CaptureError:
                    continue
                if norm_target in visited:
                    continue
                visited.add(norm_target)
                nested = validate_spf(norm_target, resolver, ingested_at=ingested_at)
                if _spf_allows_senders(
                    nested,
                    resolver,
                    ingested_at=ingested_at,
                    _visited=visited,
                    _steps=steps,
                ):
                    return True
            else:
                return True
        elif term.kind == "modifier" and term.name == "redirect":
            target = term.argument or ""
            if not target or "%" in target:
                continue
            try:
                norm_target = normalize_domain(target)
            except CaptureError:
                continue
            if norm_target in visited:
                continue
            visited.add(norm_target)
            nested = validate_spf(norm_target, resolver, ingested_at=ingested_at)
            if _spf_allows_senders(
                nested,
                resolver,
                ingested_at=ingested_at,
                _visited=visited,
                _steps=steps,
            ):
                return True
    return False


def _query_optional(
    resolver: Resolver, name: str, rdtype: str
) -> ResolutionResult | None:
    """Query optional follow-up record without probing uncaptured offline names."""
    if isinstance(resolver, CaptureResolver) and not resolver.has_response(
        name, rdtype
    ):
        return None
    return resolver.query(name, rdtype)


def _check_cname_chain(
    start_target: str,
    resolver: Resolver,
) -> tuple[str | None, bool]:
    """Return `(immediate_cname_target, has_loop)` for an MX exchange."""
    first_res = _query_optional(resolver, start_target, "CNAME")
    if first_res is None or first_res.rcode not in ("NOERROR", "NXDOMAIN"):
        return None, False
    cnames = [r for r in first_res.records if isinstance(r, CnameRecord)]
    if not cnames:
        return None, False

    immediate = cnames[0].target
    visited: set[str] = {start_target}
    current = immediate
    for _ in range(MAX_CNAME_HOPS):
        if current in visited:
            return immediate, True
        if current == ".":
            return immediate, False
        visited.add(current)
        next_res = _query_optional(resolver, current, "CNAME")
        if next_res is None or next_res.rcode not in ("NOERROR", "NXDOMAIN"):
            return immediate, False
        next_cnames = [r for r in next_res.records if isinstance(r, CnameRecord)]
        if not next_cnames:
            return immediate, False
        current = next_cnames[0].target
    return immediate, False


def _find_mx_loops(
    domain: str,
    initial_targets: list[str],
    resolver: Resolver,
) -> list[str]:
    """Detect MX delegation loops (e.g. `example.com -> mail.example.com -> example.com`)."""
    loops: set[str] = set()
    visits = [0]
    for target in sorted(set(initial_targets)):
        if target == domain:
            continue
        _walk_mx_graph(target, [domain, target], resolver, loops, visits)
    return sorted(loops)


def _walk_mx_graph(
    current: str,
    path: list[str],
    resolver: Resolver,
    loops: set[str],
    visits: list[int],
) -> None:
    if len(path) >= MAX_MX_CHAIN_DEPTH or visits[0] >= MAX_MX_GRAPH_VISITS:
        return
    visits[0] += 1
    next_res = _query_optional(resolver, current, "MX")
    if next_res is None or next_res.rcode not in ("NOERROR", "NXDOMAIN"):
        return
    next_mx = [
        r for r in next_res.records if isinstance(r, MxRecord) and not r.is_null_mx
    ]
    for rec in sorted(next_mx, key=lambda r: (r.preference, r.exchange)):
        if rec.exchange in path:
            loops.add(" -> ".join(path + [rec.exchange]))
        else:
            _walk_mx_graph(rec.exchange, path + [rec.exchange], resolver, loops, visits)


def evaluate(
    domain: str,
    resolver: Resolver,
    *,
    spf_result: SpfValidationResult | None = None,
    ingested_at: str | None = None,
) -> MxEvaluationResult:
    """Evaluate mechanical MX hygiene facts for a domain."""
    norm_domain = normalize_domain(domain)
    if spf_result is None:
        spf_result = validate_spf(norm_domain, resolver, ingested_at=ingested_at)
    allows_senders = _spf_allows_senders(spf_result, resolver, ingested_at=ingested_at)

    findings: list[dict[str, Any]] = []
    mx_res = resolver.query(norm_domain, "MX")
    if mx_res.rcode not in ("NOERROR", "NXDOMAIN"):
        findings.append(
            build_finding(
                domain=norm_domain,
                rule_id=RULE_LOOKUP_ERROR,
                rule_version=RULE_VERSION,
                severity="medium",
                confidence="high",
                message=f"MX query for {norm_domain} returned {mx_res.rcode}.",
                evidence=f"{norm_domain} MX RCODE={mx_res.rcode}",
                ingested_at=ingested_at,
            )
        )
        return MxEvaluationResult(
            domain=norm_domain,
            status="temperror",
            record_count=0,
            is_null_mx=False,
            targets=(),
            duplicate_targets=(),
            duplicate_preferences=(),
            self_pointing_targets=(),
            invalid_targets=(),
            cname_targets=(),
            loop_paths=(),
            spf_allows_senders=allows_senders,
            findings=tuple(findings),
        )

    mx_records = sorted(
        (r for r in mx_res.records if isinstance(r, MxRecord)),
        key=lambda r: (r.preference, r.exchange),
    )
    if not mx_records:
        if allows_senders:
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_SPF_WITHOUT_MX,
                    rule_version=RULE_VERSION,
                    severity="info",
                    confidence="high",
                    message=(
                        f"Domain {norm_domain} publishes an SPF record that authorizes "
                        "senders, but has no MX records."
                    ),
                    evidence=f"{norm_domain} no MX; SPF={spf_result.record or ''}",
                    ingested_at=ingested_at,
                )
            )
        else:
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_MISSING,
                    rule_version=RULE_VERSION,
                    severity="info",
                    confidence="high",
                    message=f"No MX records found for {norm_domain}.",
                    evidence=f"{norm_domain} MX missing",
                    ingested_at=ingested_at,
                )
            )
        return MxEvaluationResult(
            domain=norm_domain,
            status="missing",
            record_count=0,
            is_null_mx=False,
            targets=(),
            duplicate_targets=(),
            duplicate_preferences=(),
            self_pointing_targets=(),
            invalid_targets=(),
            cname_targets=(),
            loop_paths=(),
            spf_allows_senders=allows_senders,
            findings=tuple(findings),
        )

    null_mx_records = [r for r in mx_records if r.is_null_mx]
    targets_list = tuple((r.preference, r.exchange) for r in mx_records)
    has_invalid = False

    # Pure RFC 7505 null MX
    if len(null_mx_records) == 1 and len(mx_records) == 1:
        if allows_senders:
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_NULL_WITH_SPF_SENDERS,
                    rule_version=RULE_VERSION,
                    severity="info",
                    confidence="high",
                    message=(
                        f"Domain {norm_domain} declares RFC 7505 null MX ('0 .') while "
                        "its SPF record authorizes senders."
                    ),
                    evidence=f"0 . | SPF={spf_result.record or ''}",
                    ingested_at=ingested_at,
                )
            )
        return MxEvaluationResult(
            domain=norm_domain,
            status="null_mx",
            record_count=1,
            is_null_mx=True,
            targets=targets_list,
            duplicate_targets=(),
            duplicate_preferences=(),
            self_pointing_targets=(),
            invalid_targets=(),
            cname_targets=(),
            loop_paths=(),
            spf_allows_senders=allows_senders,
            findings=tuple(findings),
        )

    if null_mx_records and len(mx_records) > 1:
        has_invalid = True
        findings.append(
            build_finding(
                domain=norm_domain,
                rule_id=RULE_NULL_WITH_OTHER_MX,
                rule_version=RULE_VERSION,
                severity="medium",
                confidence="high",
                message=(
                    f"RFC 7505 §3 violation: null MX ('0 .') on {norm_domain} is "
                    "combined with other MX records."
                ),
                evidence=", ".join(r.rdata for r in mx_records),
                ingested_at=ingested_at,
            )
        )

    # Duplicate targets and preference counts
    target_counts = Counter(r.exchange for r in mx_records if not r.is_null_mx)
    pref_counts = Counter(r.preference for r in mx_records)
    dup_targets = tuple(sorted(t for t, count in target_counts.items() if count > 1))
    dup_prefs = tuple(sorted(p for p, count in pref_counts.items() if count > 1))

    for dup in dup_targets:
        findings.append(
            build_finding(
                domain=norm_domain,
                rule_id=RULE_DUPLICATE_TARGET,
                rule_version=RULE_VERSION,
                severity="info",
                confidence="high",
                message=(
                    f"MX target {dup} appears {target_counts[dup]} times on {norm_domain}."
                ),
                evidence=f"{norm_domain} duplicate MX target {dup}",
                ingested_at=ingested_at,
            )
        )

    # Validate non-null targets
    invalid_targets: list[str] = []
    self_pointing: list[str] = []
    valid_targets: list[str] = []
    seen_targets: set[str] = set()
    for rec in mx_records:
        if rec.is_null_mx or rec.exchange in seen_targets:
            continue
        seen_targets.add(rec.exchange)
        err = _validate_mx_target(rec.exchange)
        if err is not None:
            has_invalid = True
            invalid_targets.append(rec.exchange)
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_INVALID_TARGET,
                    rule_version=RULE_VERSION,
                    severity="high",
                    confidence="high",
                    message=f"MX record {rec.rdata!r} has an invalid target: {err}.",
                    evidence=rec.rdata,
                    ingested_at=ingested_at,
                )
            )
            continue
        if rec.exchange == norm_domain:
            self_pointing.append(rec.exchange)
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_SELF_POINTING,
                    rule_version=RULE_VERSION,
                    severity="info",
                    confidence="high",
                    message=f"MX record on {norm_domain} points directly to itself.",
                    evidence=rec.rdata,
                    ingested_at=ingested_at,
                )
            )
        valid_targets.append(rec.exchange)

    # Check CNAME targets (RFC 2181 §10.3)
    cname_targets: list[str] = []
    for target in sorted(valid_targets):
        cname_dest, cname_loop = _check_cname_chain(target, resolver)
        if cname_dest is not None:
            has_invalid = True
            cname_targets.append(target)
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_CNAME_TARGET,
                    rule_version=RULE_VERSION,
                    severity="medium",
                    confidence="high",
                    message=(
                        f"MX target {target} resolves to CNAME {cname_dest}; "
                        "RFC 2181 §10.3 forbids MX records pointing to aliases."
                    ),
                    evidence=f"{target} CNAME {cname_dest}",
                    ingested_at=ingested_at,
                )
            )
            if cname_loop:
                findings.append(
                    build_finding(
                        domain=norm_domain,
                        rule_id=RULE_CNAME_LOOP,
                        rule_version=RULE_VERSION,
                        severity="high",
                        confidence="high",
                        message=(
                            f"CNAME chain starting at MX target {target} contains a loop."
                        ),
                        evidence=f"{target} CNAME loop",
                        ingested_at=ingested_at,
                    )
                )

    # Detect MX loops
    loop_paths = _find_mx_loops(norm_domain, valid_targets, resolver)
    for loop_path in loop_paths:
        has_invalid = True
        findings.append(
            build_finding(
                domain=norm_domain,
                rule_id=RULE_LOOP,
                rule_version=RULE_VERSION,
                severity="medium",
                confidence="high",
                message=f"MX target delegation forms a loop: {loop_path}.",
                evidence=loop_path,
                ingested_at=ingested_at,
            )
        )

    status = "invalid" if has_invalid else "valid"
    return MxEvaluationResult(
        domain=norm_domain,
        status=status,
        record_count=len(mx_records),
        is_null_mx=False,
        targets=targets_list,
        duplicate_targets=dup_targets,
        duplicate_preferences=dup_prefs,
        self_pointing_targets=tuple(sorted(self_pointing)),
        invalid_targets=tuple(sorted(invalid_targets)),
        cname_targets=tuple(sorted(cname_targets)),
        loop_paths=tuple(loop_paths),
        spf_allows_senders=allows_senders,
        findings=tuple(findings),
    )
