"""Deterministic RFC 4033-4035 / RFC 5155 / RFC 8301 / RFC 9276 DNSSEC evaluator.

Implements:
- DS -> DNSKEY chain checks using dnspython (`key_id`, `make_ds`)
- RRSIG cryptographic verification using `dnspython[dnssec]` (`validate_rrsig`)
  with deterministic evaluation timestamps (no wall-clock `time.time()` calls)
- Weak/deprecated algorithm and DS digest flagging (RSAMD5, DSA, RSASHA1,
  RSASHA1-NSEC3-SHA1, ECC-GOST, SHA-1 DS digest, GOST DS digest) per RFC 8301/8624
- NSEC3 hygiene checks per RFC 5155 and RFC 9276 (opt-out flag, iterations, salt,
  unknown hash algorithm)
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import dns._features
import dns.dnssec
import dns.exception
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdataset
import dns.rdatatype

from dns_posture.capture import normalize_domain
from dns_posture.envelope import build_finding, normalize_rfc3339_utc
from dns_posture.records import (
    PARSABLE_RECORD_TYPE_SET,
    DnskeyRecord,
    DsRecord,
    Nsec3Record,
    NsecRecord,
    RrsigRecord,
)
from dns_posture.resolver import ResolutionResult, Resolver

RULE_VERSION = "rfc4035"
RULE_VERSION_NSEC3 = "rfc5155"

# Rule IDs (kebab-case dns-dnssec-*)
RULE_UNSIGNED = "dns-dnssec-unsigned"
RULE_LOOKUP_ERROR = "dns-dnssec-lookup-error"
RULE_MISSING_DS = "dns-dnssec-missing-ds"
RULE_MISSING_DNSKEY = "dns-dnssec-missing-dnskey"
RULE_MISSING_RRSIG = "dns-dnssec-missing-rrsig"
RULE_DS_MISMATCH = "dns-dnssec-ds-mismatch"
RULE_DNSKEY_BAD_PROTOCOL = "dns-dnssec-dnskey-bad-protocol"
RULE_DNSKEY_ZONE_FLAG_MISSING = "dns-dnssec-dnskey-zone-flag-missing"
RULE_WEAK_ALGORITHM = "dns-dnssec-weak-algorithm"
RULE_WEAK_DS_DIGEST = "dns-dnssec-weak-ds-digest"
RULE_RRSIG_INVALID = "dns-dnssec-rrsig-invalid"
RULE_RRSIG_EXPIRED = "dns-dnssec-rrsig-expired"
RULE_RRSIG_NOT_YET_VALID = "dns-dnssec-rrsig-not-yet-valid"
RULE_RRSIG_INVALID_WINDOW = "dns-dnssec-rrsig-invalid-window"
RULE_RRSIG_UNVERIFIABLE = "dns-dnssec-rrsig-unverifiable"
RULE_NSEC3_OPT_OUT = "dns-dnssec-nsec3-opt-out"
RULE_NSEC3_HIGH_ITERATIONS = "dns-dnssec-nsec3-high-iterations"
RULE_NSEC3_NONEMPTY_SALT = "dns-dnssec-nsec3-nonempty-salt"
RULE_NSEC3_UNKNOWN_ALGORITHM = "dns-dnssec-nsec3-unknown-algorithm"
RULE_NSEC3_RESERVED_FLAGS = "dns-dnssec-nsec3-reserved-flags"

# RFC 4034 §2.1.1 / §2.1.2
_DNSKEY_PROTOCOL = 3
_DNSKEY_FLAG_ZONE = 0x0100

# RFC 5155 §6
_NSEC3_HASH_SHA1 = 1
_NSEC3_FLAG_OPTOUT = 0x01
_NSEC3_HIGH_ITERATIONS_THRESHOLD = 150

# RFC 8624 / RFC 8301 algorithm classifications
_ALGORITHM_NAMES: dict[int, str] = {
    1: "RSAMD5",
    2: "DH",
    3: "DSA",
    5: "RSASHA1",
    6: "DSA-NSEC3-SHA1",
    7: "RSASHA1-NSEC3-SHA1",
    8: "RSASHA256",
    10: "RSASHA512",
    12: "ECC-GOST",
    13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384",
    15: "ED25519",
    16: "ED448",
}

_DEPRECATED_HIGH_ALGORITHMS: frozenset[int] = frozenset({1, 3, 6, 12})
_WEAK_MEDIUM_ALGORITHMS: frozenset[int] = frozenset({5, 7})

# IANA DS digest types (RFC 4034, RFC 4509, RFC 6605, RFC 8624)
_DS_DIGEST_NAMES: dict[int, str] = {
    1: "SHA-1",
    2: "SHA-256",
    3: "GOST-R-34.11-94",
    4: "SHA-384",
}
_WEAK_DS_DIGESTS: frozenset[int] = frozenset({1, 3})


@dataclass(frozen=True)
class DnssecEvaluationResult:
    """Deterministic DNSSEC chain and NSEC3 evaluation result."""

    domain: str
    status: str  # "valid" | "unsigned" | "incomplete" | "invalid" | "temperror"
    crypto_backend_available: bool
    validity_checked: bool
    ds_count: int
    dnskey_count: int
    rrsig_count: int
    nsec_count: int
    nsec3_count: int
    ds_matched: int
    rrsig_verified: int
    rrsig_failed: int
    rrsig_unverifiable: int
    algorithms: tuple[int, ...]
    digest_types: tuple[int, ...]
    nsec3_opt_out: bool
    nsec3_max_iterations: int | None
    nsec3_has_salt: bool
    findings: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithms": list(self.algorithms),
            "crypto_backend_available": self.crypto_backend_available,
            "digest_types": list(self.digest_types),
            "dnskey_count": self.dnskey_count,
            "domain": self.domain,
            "ds_count": self.ds_count,
            "ds_matched": self.ds_matched,
            "nsec3_count": self.nsec3_count,
            "nsec3_has_salt": self.nsec3_has_salt,
            "nsec3_max_iterations": self.nsec3_max_iterations,
            "nsec3_opt_out": self.nsec3_opt_out,
            "nsec_count": self.nsec_count,
            "rrsig_count": self.rrsig_count,
            "rrsig_failed": self.rrsig_failed,
            "rrsig_unverifiable": self.rrsig_unverifiable,
            "rrsig_verified": self.rrsig_verified,
            "status": self.status,
            "validity_checked": self.validity_checked,
        }


def _algorithm_label(alg: int) -> str:
    return _ALGORITHM_NAMES.get(alg, f"ALG-{alg}")


def _digest_label(digest_type: int) -> str:
    return _DS_DIGEST_NAMES.get(digest_type, f"DIGEST-{digest_type}")


def _has_crypto_backend() -> bool:
    return bool(dns._features.have("dnssec"))


def _ingested_at_to_epoch(ingested_at: str | None) -> int | None:
    if ingested_at is None:
        return None
    canonical = normalize_rfc3339_utc(ingested_at)
    parsed = datetime.fromisoformat(canonical[:-1] + "+00:00").astimezone(timezone.utc)
    return int(parsed.timestamp())


def _is_acceptable_rcode(rcode: str) -> bool:
    return rcode in ("NOERROR", "NXDOMAIN")


def _weak_algorithm_severity(alg: int) -> str | None:
    if alg in _DEPRECATED_HIGH_ALGORITHMS:
        return "high"
    if alg in _WEAK_MEDIUM_ALGORITHMS:
        return "medium"
    return None


def _build_rdataset(
    rdtype_text: str, rdata_texts: list[str], ttl: int
) -> dns.rdataset.Rdataset:
    rdtype_enum = dns.rdatatype.from_text(rdtype_text)
    rdataset = dns.rdataset.Rdataset(dns.rdataclass.IN, rdtype_enum)
    rdataset.ttl = ttl
    for text in rdata_texts:
        rd = dns.rdata.from_text(dns.rdataclass.IN, rdtype_enum, text)
        rdataset.add(rd, ttl)
    return rdataset


def _record_weak_algorithm(
    findings: list[dict[str, Any]],
    *,
    seen_weak_algs: set[tuple[str, int]],
    domain: str,
    rrtype: str,
    alg: int,
    evidence: str,
    ingested_at: str | None,
) -> None:
    severity = _weak_algorithm_severity(alg)
    if severity is None:
        return
    key = (rrtype, alg)
    if key in seen_weak_algs:
        return
    seen_weak_algs.add(key)
    findings.append(
        build_finding(
            domain=domain,
            rule_id=RULE_WEAK_ALGORITHM,
            rule_version=RULE_VERSION,
            severity=severity,
            confidence="high",
            message=(
                f"{rrtype} uses weak or deprecated DNSSEC algorithm "
                f"{alg} ({_algorithm_label(alg)}) per RFC 8301 / RFC 8624."
            ),
            evidence=evidence,
            ingested_at=ingested_at,
        )
    )


def _match_ds_to_dnskeys(
    owner_name: dns.name.Name,
    ds_rec: DsRecord,
    dnskey_objs: list[tuple[DnskeyRecord, dns.rdata.Rdata, int]],
) -> tuple[tuple[int, int] | None, str | None]:
    """Check whether a DS record matches any DNSKEY via `key_id` and `make_ds`.

    Returns `((key_tag, algorithm), None)` on match, or `(None, reason)` on failure.
    """
    candidates = [
        item
        for item in dnskey_objs
        if item[2] == ds_rec.key_tag and item[0].algorithm == ds_rec.algorithm
    ]
    if not candidates:
        return (
            None,
            f"no DNSKEY with key_tag={ds_rec.key_tag} and algorithm={ds_rec.algorithm}",
        )

    for dk_rec, dk_rd, tag in candidates:
        try:
            computed = dns.dnssec.make_ds(
                owner_name,
                dk_rd,
                ds_rec.digest_type,
                policy=dns.dnssec.allow_all_policy,
            )
        except (dns.exception.UnsupportedAlgorithm, ValueError, TypeError):
            return None, f"unsupported DS digest type {ds_rec.digest_type}"
        if computed.digest.hex().lower() == ds_rec.digest.lower():
            return (tag, dk_rec.algorithm), None
    return None, f"digest mismatch for key_tag={ds_rec.key_tag}"


def _query_optional(
    resolver: Resolver, name: str, rdtype: str
) -> ResolutionResult | None:
    """Query parent/optional record without probing uncaptured offline names."""
    from dns_posture.resolver import CaptureResolver

    if isinstance(resolver, CaptureResolver) and not resolver.has_response(
        name, rdtype
    ):
        return None
    return resolver.query(name, rdtype)


def evaluate(
    domain: str,
    resolver: Resolver,
    *,
    ingested_at: str | None = None,
) -> DnssecEvaluationResult:
    """Evaluate DNSSEC chain, algorithm/digest hygiene, and NSEC3 settings."""
    norm_domain = normalize_domain(domain)
    owner_name = dns.name.from_text(f"{norm_domain}.")
    eval_epoch = _ingested_at_to_epoch(ingested_at)
    crypto_available = _has_crypto_backend()

    findings: list[dict[str, Any]] = []
    lookup_error = False

    def _safe_query(rdtype: str) -> ResolutionResult | None:
        nonlocal lookup_error
        res = resolver.query(norm_domain, rdtype)
        if not _is_acceptable_rcode(res.rcode):
            lookup_error = True
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_LOOKUP_ERROR,
                    rule_version=RULE_VERSION,
                    severity="medium",
                    confidence="high",
                    message=(
                        f"DNSSEC query for {norm_domain} {rdtype} returned {res.rcode}."
                    ),
                    evidence=f"{norm_domain} {rdtype} RCODE={res.rcode}",
                    ingested_at=ingested_at,
                )
            )
            return None
        return res

    ds_res = _safe_query("DS")
    dnskey_res = _safe_query("DNSKEY")
    rrsig_res = _safe_query("RRSIG")
    nsec_res = _safe_query("NSEC")
    nsec3_res = _safe_query("NSEC3")

    ds_records = (
        [r for r in ds_res.records if isinstance(r, DsRecord)] if ds_res else []
    )
    dnskey_records = (
        [r for r in dnskey_res.records if isinstance(r, DnskeyRecord)]
        if dnskey_res
        else []
    )
    rrsig_records = (
        [r for r in rrsig_res.records if isinstance(r, RrsigRecord)]
        if rrsig_res
        else []
    )
    nsec_records = (
        [r for r in nsec_res.records if isinstance(r, NsecRecord)] if nsec_res else []
    )
    nsec3_records = (
        [r for r in nsec3_res.records if isinstance(r, Nsec3Record)]
        if nsec3_res
        else []
    )

    algorithms: set[int] = set()
    digest_types: set[int] = set()
    seen_weak_algs: set[tuple[str, int]] = set()
    has_chain_failure = False

    has_any_dnssec = bool(
        ds_records or dnskey_records or rrsig_records or nsec_records or nsec3_records
    )
    if not has_any_dnssec:
        if not lookup_error:
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_UNSIGNED,
                    rule_version=RULE_VERSION,
                    severity="info",
                    confidence="high",
                    message=(
                        f"No DS, DNSKEY, RRSIG, NSEC, or NSEC3 records found for {norm_domain}."
                    ),
                    evidence=f"{norm_domain} unsigned",
                    ingested_at=ingested_at,
                )
            )
        return DnssecEvaluationResult(
            domain=norm_domain,
            status="temperror" if lookup_error else "unsigned",
            crypto_backend_available=crypto_available,
            validity_checked=eval_epoch is not None,
            ds_count=0,
            dnskey_count=0,
            rrsig_count=0,
            nsec_count=0,
            nsec3_count=0,
            ds_matched=0,
            rrsig_verified=0,
            rrsig_failed=0,
            rrsig_unverifiable=0,
            algorithms=(),
            digest_types=(),
            nsec3_opt_out=False,
            nsec3_max_iterations=None,
            nsec3_has_salt=False,
            findings=tuple(findings),
        )

    # Parse dnspython DNSKEY objects and precompute key tags
    dnskey_objs: list[tuple[DnskeyRecord, dns.rdata.Rdata, int]] = []
    dnskey_rdataset = dns.rdataset.Rdataset(dns.rdataclass.IN, dns.rdatatype.DNSKEY)
    dnskey_rdataset.ttl = 0
    for dk_rec in dnskey_records:
        algorithms.add(dk_rec.algorithm)
        _record_weak_algorithm(
            findings,
            seen_weak_algs=seen_weak_algs,
            domain=norm_domain,
            rrtype="DNSKEY",
            alg=dk_rec.algorithm,
            evidence=dk_rec.rdata,
            ingested_at=ingested_at,
        )
        if dk_rec.protocol != _DNSKEY_PROTOCOL:
            has_chain_failure = True
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_DNSKEY_BAD_PROTOCOL,
                    rule_version=RULE_VERSION,
                    severity="medium",
                    confidence="high",
                    message=(
                        f"DNSKEY protocol is {dk_rec.protocol}; RFC 4034 §2.1.2 requires 3."
                    ),
                    evidence=dk_rec.rdata,
                    ingested_at=ingested_at,
                )
            )
            # RFC 4034 §2.1.2: keys with protocol != 3 MUST be ignored for validation.
            continue
        if not (dk_rec.flags & _DNSKEY_FLAG_ZONE):
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_DNSKEY_ZONE_FLAG_MISSING,
                    rule_version=RULE_VERSION,
                    severity="medium",
                    confidence="high",
                    message=(
                        f"DNSKEY flags={dk_rec.flags} does not have the ZONE bit (0x0100) set per RFC 4034 §2.1.1."
                    ),
                    evidence=dk_rec.rdata,
                    ingested_at=ingested_at,
                )
            )
        dk_rd = dns.rdata.from_text(
            dns.rdataclass.IN, dns.rdatatype.DNSKEY, dk_rec.rdata
        )
        tag = int(dns.dnssec.key_id(dk_rd))
        dnskey_objs.append((dk_rec, dk_rd, tag))
        dnskey_rdataset.add(dk_rd, 0)

    # Check chain completeness (missing DS / DNSKEY / RRSIG)
    if (dnskey_records or rrsig_records) and not ds_records:
        findings.append(
            build_finding(
                domain=norm_domain,
                rule_id=RULE_MISSING_DS,
                rule_version=RULE_VERSION,
                severity="medium",
                confidence="high",
                message=(
                    f"DNSKEY/RRSIG records exist for {norm_domain} without a parent DS record."
                ),
                evidence=f"{norm_domain} missing DS",
                ingested_at=ingested_at,
            )
        )
    if (ds_records or rrsig_records) and not dnskey_records:
        has_chain_failure = True
        findings.append(
            build_finding(
                domain=norm_domain,
                rule_id=RULE_MISSING_DNSKEY,
                rule_version=RULE_VERSION,
                severity="high",
                confidence="high",
                message=(
                    f"DS/RRSIG records exist for {norm_domain} without a DNSKEY RRset."
                ),
                evidence=f"{norm_domain} missing DNSKEY",
                ingested_at=ingested_at,
            )
        )
    if (ds_records or dnskey_records) and not rrsig_records:
        findings.append(
            build_finding(
                domain=norm_domain,
                rule_id=RULE_MISSING_RRSIG,
                rule_version=RULE_VERSION,
                severity="medium",
                confidence="high",
                message=(
                    f"DS/DNSKEY records exist for {norm_domain} without any RRSIG records captured."
                ),
                evidence=f"{norm_domain} missing RRSIG",
                ingested_at=ingested_at,
            )
        )

    # Validate DS records and match against DNSKEY
    ds_matched = 0
    ds_matched_keys: set[tuple[int, int]] = set()
    for ds_rec in ds_records:
        algorithms.add(ds_rec.algorithm)
        digest_types.add(ds_rec.digest_type)
        _record_weak_algorithm(
            findings,
            seen_weak_algs=seen_weak_algs,
            domain=norm_domain,
            rrtype="DS",
            alg=ds_rec.algorithm,
            evidence=ds_rec.rdata,
            ingested_at=ingested_at,
        )
        if ds_rec.digest_type in _WEAK_DS_DIGESTS:
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_WEAK_DS_DIGEST,
                    rule_version=RULE_VERSION,
                    severity="medium",
                    confidence="high",
                    message=(
                        f"DS record uses weak or deprecated digest type "
                        f"{ds_rec.digest_type} ({_digest_label(ds_rec.digest_type)}) per RFC 8624."
                    ),
                    evidence=ds_rec.rdata,
                    ingested_at=ingested_at,
                )
            )
        if dnskey_objs:
            matched_key, reason = _match_ds_to_dnskeys(owner_name, ds_rec, dnskey_objs)
            if matched_key is not None:
                ds_matched += 1
                ds_matched_keys.add(matched_key)
            else:
                has_chain_failure = True
                findings.append(
                    build_finding(
                        domain=norm_domain,
                        rule_id=RULE_DS_MISMATCH,
                        rule_version=RULE_VERSION,
                        severity="high",
                        confidence="high",
                        message=(
                            f"DS record {ds_rec.key_tag} does not match any captured DNSKEY ({reason})."
                        ),
                        evidence=ds_rec.rdata,
                        ingested_at=ingested_at,
                    )
                )

    # Validate RRSIG records (DNSKEY RRset signatures first so KSK->ZSK chain is established)
    rrsig_verified = 0
    rrsig_failed = 0
    rrsig_unverifiable = 0
    dnskey_rrset_verified_by_ds = False
    covered_cache: dict[str, ResolutionResult | None] = {}
    parent_keys_cache: dict[
        str,
        tuple[list[tuple[DnskeyRecord, dns.rdata.Rdata, int]], dns.rdataset.Rdataset]
        | None,
    ] = {}

    ordered_rrsigs = sorted(
        rrsig_records,
        key=lambda r: (
            0 if r.type_covered == "DNSKEY" else 1,
            r.type_covered,
            r.key_tag,
            r.rdata,
        ),
    )

    def _get_parent_dnskeys(
        signer: str,
    ) -> (
        tuple[list[tuple[DnskeyRecord, dns.rdata.Rdata, int]], dns.rdataset.Rdataset]
        | None
    ):
        nonlocal lookup_error
        if signer in parent_keys_cache:
            return parent_keys_cache[signer]
        p_res = _query_optional(resolver, signer, "DNSKEY")
        if p_res is None:
            parent_keys_cache[signer] = None
            return None
        if not _is_acceptable_rcode(p_res.rcode):
            lookup_error = True
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_LOOKUP_ERROR,
                    rule_version=RULE_VERSION,
                    severity="medium",
                    confidence="high",
                    message=(
                        f"DNSSEC parent query for {signer} DNSKEY returned {p_res.rcode}."
                    ),
                    evidence=f"{signer} DNSKEY RCODE={p_res.rcode}",
                    ingested_at=ingested_at,
                )
            )
            parent_keys_cache[signer] = None
            return None
        p_objs: list[tuple[DnskeyRecord, dns.rdata.Rdata, int]] = []
        p_rdataset = dns.rdataset.Rdataset(dns.rdataclass.IN, dns.rdatatype.DNSKEY)
        p_rdataset.ttl = 0
        for p_rec in p_res.records:
            if not isinstance(p_rec, DnskeyRecord):
                continue
            if p_rec.protocol != _DNSKEY_PROTOCOL:
                continue
            p_rd = dns.rdata.from_text(
                dns.rdataclass.IN, dns.rdatatype.DNSKEY, p_rec.rdata
            )
            p_objs.append((p_rec, p_rd, int(dns.dnssec.key_id(p_rd))))
            p_rdataset.add(p_rd, 0)
        if not p_objs:
            parent_keys_cache[signer] = None
            return None
        parent_keys_cache[signer] = (p_objs, p_rdataset)
        return parent_keys_cache[signer]

    for sig_rec in ordered_rrsigs:
        algorithms.add(sig_rec.algorithm)
        _record_weak_algorithm(
            findings,
            seen_weak_algs=seen_weak_algs,
            domain=norm_domain,
            rrtype="RRSIG",
            alg=sig_rec.algorithm,
            evidence=sig_rec.rdata,
            ingested_at=ingested_at,
        )

        # Structural window check (clock-independent)
        if sig_rec.expiration <= sig_rec.inception:
            rrsig_failed += 1
            has_chain_failure = True
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_RRSIG_INVALID_WINDOW,
                    rule_version=RULE_VERSION,
                    severity="high",
                    confidence="high",
                    message=(
                        f"RRSIG covering {sig_rec.type_covered} has expiration "
                        f"({sig_rec.expiration}) <= inception ({sig_rec.inception})."
                    ),
                    evidence=sig_rec.rdata,
                    ingested_at=ingested_at,
                )
            )
            continue

        # Deterministic timestamp checks only when --ingested-at was explicitly supplied
        if eval_epoch is not None:
            if sig_rec.expiration < eval_epoch:
                rrsig_failed += 1
                has_chain_failure = True
                findings.append(
                    build_finding(
                        domain=norm_domain,
                        rule_id=RULE_RRSIG_EXPIRED,
                        rule_version=RULE_VERSION,
                        severity="high",
                        confidence="high",
                        message=(
                            f"RRSIG covering {sig_rec.type_covered} expired at epoch "
                            f"{sig_rec.expiration} relative to {normalize_rfc3339_utc(ingested_at or '')}."
                        ),
                        evidence=sig_rec.rdata,
                        ingested_at=ingested_at,
                    )
                )
                continue
            if sig_rec.inception > eval_epoch:
                rrsig_failed += 1
                has_chain_failure = True
                findings.append(
                    build_finding(
                        domain=norm_domain,
                        rule_id=RULE_RRSIG_NOT_YET_VALID,
                        rule_version=RULE_VERSION,
                        severity="medium",
                        confidence="high",
                        message=(
                            f"RRSIG covering {sig_rec.type_covered} is not yet valid until epoch "
                            f"{sig_rec.inception} relative to {normalize_rfc3339_utc(ingested_at or '')}."
                        ),
                        evidence=sig_rec.rdata,
                        ingested_at=ingested_at,
                    )
                )
                continue

        # Signer must match domain or an ancestor zone
        is_parent_signed = False
        if sig_rec.signer == norm_domain:
            active_key_objs = dnskey_objs
            active_keys_map = {owner_name: dnskey_rdataset}
        elif norm_domain.endswith(f".{sig_rec.signer}"):
            is_parent_signed = True
            parent_bundle = _get_parent_dnskeys(sig_rec.signer)
            if parent_bundle is None:
                rrsig_unverifiable += 1
                findings.append(
                    build_finding(
                        domain=norm_domain,
                        rule_id=RULE_RRSIG_UNVERIFIABLE,
                        rule_version=RULE_VERSION,
                        severity="info",
                        confidence="high",
                        message=(
                            f"RRSIG covering {sig_rec.type_covered} is signed by ancestor zone "
                            f"{sig_rec.signer!r}, whose DNSKEY RRset is not available in capture."
                        ),
                        evidence=sig_rec.rdata,
                        ingested_at=ingested_at,
                    )
                )
                continue
            active_key_objs, parent_rdataset = parent_bundle
            active_keys_map = {
                dns.name.from_text(f"{sig_rec.signer}."): parent_rdataset
            }
        else:
            rrsig_failed += 1
            has_chain_failure = True
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_RRSIG_INVALID,
                    rule_version=RULE_VERSION,
                    severity="high",
                    confidence="high",
                    message=(
                        f"RRSIG covering {sig_rec.type_covered} has unexpected signer "
                        f"{sig_rec.signer!r} for owner {norm_domain!r}."
                    ),
                    evidence=sig_rec.rdata,
                    ingested_at=ingested_at,
                )
            )
            continue

        # Skip cryptographic check if zone DNSKEY missing (already flagged)
        if not is_parent_signed and not active_key_objs:
            rrsig_unverifiable += 1
            continue

        # Ensure matching key_tag + algorithm exists
        matching_keys = [
            item
            for item in active_key_objs
            if item[2] == sig_rec.key_tag and item[0].algorithm == sig_rec.algorithm
        ]
        if not matching_keys:
            rrsig_failed += 1
            has_chain_failure = True
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_RRSIG_INVALID,
                    rule_version=RULE_VERSION,
                    severity="high",
                    confidence="high",
                    message=(
                        f"RRSIG covering {sig_rec.type_covered} references unknown DNSKEY "
                        f"key_tag={sig_rec.key_tag} algorithm={sig_rec.algorithm}."
                    ),
                    evidence=sig_rec.rdata,
                    ingested_at=ingested_at,
                )
            )
            continue

        if sig_rec.type_covered not in PARSABLE_RECORD_TYPE_SET:
            rrsig_unverifiable += 1
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_RRSIG_UNVERIFIABLE,
                    rule_version=RULE_VERSION,
                    severity="info",
                    confidence="high",
                    message=(
                        f"RRSIG covers unsupported record type {sig_rec.type_covered}; "
                        f"cryptographic verification was skipped."
                    ),
                    evidence=sig_rec.rdata,
                    ingested_at=ingested_at,
                )
            )
            continue

        if sig_rec.type_covered not in covered_cache:
            covered_cache[sig_rec.type_covered] = resolver.query(
                norm_domain, sig_rec.type_covered
            )
        covered_res = covered_cache[sig_rec.type_covered]
        if covered_res is not None and not _is_acceptable_rcode(covered_res.rcode):
            lookup_error = True
            rrsig_unverifiable += 1
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_LOOKUP_ERROR,
                    rule_version=RULE_VERSION,
                    severity="medium",
                    confidence="high",
                    message=(
                        f"DNSSEC query for covered RRset {norm_domain} "
                        f"{sig_rec.type_covered} returned {covered_res.rcode}."
                    ),
                    evidence=f"{norm_domain} {sig_rec.type_covered} RCODE={covered_res.rcode}",
                    ingested_at=ingested_at,
                )
            )
            continue
        if covered_res is None or not covered_res.records:
            rrsig_unverifiable += 1
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_RRSIG_UNVERIFIABLE,
                    rule_version=RULE_VERSION,
                    severity="info",
                    confidence="high",
                    message=(
                        f"Covered {sig_rec.type_covered} RRset is not present in capture; "
                        f"RRSIG cryptographic verification was skipped."
                    ),
                    evidence=sig_rec.rdata,
                    ingested_at=ingested_at,
                )
            )
            continue

        if not crypto_available:
            rrsig_unverifiable += 1
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_RRSIG_UNVERIFIABLE,
                    rule_version=RULE_VERSION,
                    severity="info",
                    confidence="high",
                    message=(
                        "dnspython[dnssec] cryptography backend is unavailable; "
                        f"RRSIG for {sig_rec.type_covered} was not cryptographically verified."
                    ),
                    evidence=sig_rec.rdata,
                    ingested_at=ingested_at,
                )
            )
            continue

        verify_time = (
            eval_epoch
            if eval_epoch is not None
            else (sig_rec.inception + sig_rec.expiration) // 2
        )
        rrset_data = _build_rdataset(
            sig_rec.type_covered,
            [r.rdata for r in covered_res.records],
            sig_rec.original_ttl,
        )
        rrsig_rd = dns.rdata.from_text(
            dns.rdataclass.IN, dns.rdatatype.RRSIG, sig_rec.rdata
        )
        try:
            dns.dnssec.validate_rrsig(
                (owner_name, rrset_data),
                rrsig_rd,
                active_keys_map,
                origin=owner_name,
                now=verify_time,
                policy=dns.dnssec.allow_all_policy,
            )
            signing_key = (sig_rec.key_tag, sig_rec.algorithm)
            if not is_parent_signed and ds_matched_keys:
                key_is_ds_matched = signing_key in ds_matched_keys
                if sig_rec.type_covered == "DNSKEY" and key_is_ds_matched:
                    dnskey_rrset_verified_by_ds = True
                    rrsig_verified += 1
                elif key_is_ds_matched or dnskey_rrset_verified_by_ds:
                    rrsig_verified += 1
                else:
                    rrsig_unverifiable += 1
                    findings.append(
                        build_finding(
                            domain=norm_domain,
                            rule_id=RULE_RRSIG_UNVERIFIABLE,
                            rule_version=RULE_VERSION,
                            severity="info",
                            confidence="high",
                            message=(
                                f"RRSIG covering {sig_rec.type_covered} is signed by DNSKEY "
                                f"key_tag={sig_rec.key_tag} algorithm={sig_rec.algorithm}, "
                                "which is not DS-matched and lacks a verified DS-signed "
                                "RRSIG covering DNSKEY."
                            ),
                            evidence=sig_rec.rdata,
                            ingested_at=ingested_at,
                        )
                    )
            else:
                rrsig_verified += 1
        except (
            dns.exception.ValidationFailure,
            dns.exception.UnsupportedAlgorithm,
            dns.exception.DNSException,
            ValueError,
        ) as exc:
            rrsig_failed += 1
            has_chain_failure = True
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_RRSIG_INVALID,
                    rule_version=RULE_VERSION,
                    severity="high",
                    confidence="high",
                    message=(
                        f"RRSIG covering {sig_rec.type_covered} failed cryptographic "
                        f"verification: {exc}."
                    ),
                    evidence=sig_rec.rdata,
                    ingested_at=ingested_at,
                )
            )
        except ImportError:
            rrsig_unverifiable += 1
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_RRSIG_UNVERIFIABLE,
                    rule_version=RULE_VERSION,
                    severity="info",
                    confidence="high",
                    message=(
                        "dnspython[dnssec] cryptography backend is unavailable; "
                        f"RRSIG for {sig_rec.type_covered} was not cryptographically verified."
                    ),
                    evidence=sig_rec.rdata,
                    ingested_at=ingested_at,
                )
            )

    # NSEC3 hygiene checks (RFC 5155 & RFC 9276)
    nsec3_opt_out = False
    nsec3_max_iterations: int | None = None
    nsec3_has_salt = False
    for n3 in nsec3_records:
        if n3.algorithm != _NSEC3_HASH_SHA1:
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_NSEC3_UNKNOWN_ALGORITHM,
                    rule_version=RULE_VERSION_NSEC3,
                    severity="medium",
                    confidence="high",
                    message=(
                        f"NSEC3 uses unknown hash algorithm {n3.algorithm}; "
                        "RFC 5155 defines only algorithm 1 (SHA-1)."
                    ),
                    evidence=n3.rdata,
                    ingested_at=ingested_at,
                )
            )
        if n3.flags & 0xFE:
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_NSEC3_RESERVED_FLAGS,
                    rule_version=RULE_VERSION_NSEC3,
                    severity="low",
                    confidence="high",
                    message=(
                        f"NSEC3 record sets reserved flag bits (flags={n3.flags}); "
                        "RFC 5155 §3.1.2 reserves bits 0-6."
                    ),
                    evidence=n3.rdata,
                    ingested_at=ingested_at,
                )
            )
        if n3.flags & _NSEC3_FLAG_OPTOUT:
            nsec3_opt_out = True
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_NSEC3_OPT_OUT,
                    rule_version=RULE_VERSION_NSEC3,
                    severity="info",
                    confidence="high",
                    message=(
                        "NSEC3 Opt-Out flag (0x01) is set per RFC 5155 §6; unsigned "
                        "delegations are covered without individual NSEC3 records."
                    ),
                    evidence=n3.rdata,
                    ingested_at=ingested_at,
                )
            )
        if nsec3_max_iterations is None or n3.iterations > nsec3_max_iterations:
            nsec3_max_iterations = n3.iterations
        if n3.iterations > 0:
            severity = (
                "medium" if n3.iterations > _NSEC3_HIGH_ITERATIONS_THRESHOLD else "low"
            )
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_NSEC3_HIGH_ITERATIONS,
                    rule_version=RULE_VERSION_NSEC3,
                    severity=severity,
                    confidence="high",
                    message=(
                        f"NSEC3 iterations={n3.iterations}; RFC 9276 §3.1 recommends 0 "
                        "additional iterations to reduce resolver hashing cost."
                    ),
                    evidence=n3.rdata,
                    ingested_at=ingested_at,
                )
            )
        if n3.salt != "-":
            nsec3_has_salt = True
            findings.append(
                build_finding(
                    domain=norm_domain,
                    rule_id=RULE_NSEC3_NONEMPTY_SALT,
                    rule_version=RULE_VERSION_NSEC3,
                    severity="info",
                    confidence="high",
                    message=(
                        f"NSEC3 specifies a non-empty salt ({n3.salt}); RFC 9276 §3.1 "
                        "recommends an empty salt ('-')."
                    ),
                    evidence=n3.rdata,
                    ingested_at=ingested_at,
                )
            )

    if lookup_error:
        status = "temperror"
    elif has_chain_failure:
        status = "invalid"
    elif ds_records and dnskey_records and rrsig_records and rrsig_unverifiable == 0:
        status = "valid"
    else:
        status = "incomplete"

    return DnssecEvaluationResult(
        domain=norm_domain,
        status=status,
        crypto_backend_available=crypto_available,
        validity_checked=eval_epoch is not None,
        ds_count=len(ds_records),
        dnskey_count=len(dnskey_records),
        rrsig_count=len(rrsig_records),
        nsec_count=len(nsec_records),
        nsec3_count=len(nsec3_records),
        ds_matched=ds_matched,
        rrsig_verified=rrsig_verified,
        rrsig_failed=rrsig_failed,
        rrsig_unverifiable=rrsig_unverifiable,
        algorithms=tuple(sorted(algorithms)),
        digest_types=tuple(sorted(digest_types)),
        nsec3_opt_out=nsec3_opt_out,
        nsec3_max_iterations=nsec3_max_iterations,
        nsec3_has_salt=nsec3_has_salt,
        findings=tuple(findings),
    )
