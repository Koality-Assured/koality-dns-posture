"""Deterministic RFC 6376 DKIM key-record evaluator with bounded selector discovery.

Implements:
- Bounded discovery over a small pinned default seed set plus optional caller-supplied
  selectors (`--dkim-selectors`), explicitly marking coverage as bounded/unverified
- Multi-string TXT concatenation without injected spaces
- RFC 6376 §3.6.1 tag-value parsing (`v`, `k`, `p`, `h`, `s`, `t`, `g`, `n`)
- Revoked key detection (empty `p=`)
- Strict base64 public key validation and pure-stdlib DER ASN.1 RSA bit-length check
- Ed25519 32-byte raw public key validation (RFC 8463)
- Weak hash (`sha1`) and weak RSA key (< 1024 / < 2048 bits, RFC 8301) findings
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from dns_posture.capture import normalize_domain
from dns_posture.envelope import build_finding
from dns_posture.records import TxtRecord
from dns_posture.resolver import Resolver

RULE_VERSION = "rfc6376"

DEFAULT_SEED_SELECTORS: tuple[str, ...] = (
    "default",
    "google",
    "k1",
    "s1",
    "s2",
    "selector1",
    "selector2",
)

# Rule IDs (kebab-case dns-dkim-*)
RULE_NO_ACTIVE_SELECTOR = "dns-dkim-no-active-selector"
RULE_MULTIPLE_RECORDS = "dns-dkim-multiple-records"
RULE_SYNTAX_ERROR = "dns-dkim-syntax-error"
RULE_UNSUPPORTED_KEY_TYPE = "dns-dkim-unsupported-key-type"
RULE_INVALID_KEY = "dns-dkim-invalid-key"
RULE_UNPARSEABLE_KEY = "dns-dkim-unparseable-key"
RULE_REVOKED_KEY = "dns-dkim-revoked-key"
RULE_WEAK_KEY = "dns-dkim-weak-key"
RULE_WEAK_HASH = "dns-dkim-weak-hash"
RULE_TEST_MODE = "dns-dkim-test-mode"
RULE_UNKNOWN_TAG = "dns-dkim-unknown-tag"
RULE_LOOKUP_ERROR = "dns-dkim-lookup-error"

_SELECTOR_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_TAG_NAME_RE = re.compile(r"\A[a-z][a-z0-9_]*\Z")
_KNOWN_TAGS = frozenset({"v", "k", "p", "h", "s", "t", "g", "n"})
_SUPPORTED_KEY_TYPES = frozenset({"rsa", "ed25519"})
_KNOWN_SERVICES = frozenset({"*", "email"})
_KNOWN_FLAGS = frozenset({"y", "s"})
# DER encoding of OID 1.2.840.113549.1.1.1 (rsaEncryption)
_RSA_OID_DER = bytes.fromhex("06092a864886f70d010101")


class SelectorError(ValueError):
    """Raised when a caller-supplied DKIM selector label is invalid."""


@dataclass(frozen=True)
class DkimSelectorResult:
    """Evaluation summary for a single `<selector>._domainkey.<domain>` owner."""

    selector: str
    owner: str
    status: str  # "active" | "revoked" | "invalid" | "missing" | "temperror"
    key_type: str | None
    key_bits: int | None
    record: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_bits": self.key_bits,
            "key_type": self.key_type,
            "owner": self.owner,
            "record": self.record,
            "selector": self.selector,
            "status": self.status,
        }


@dataclass(frozen=True)
class DkimEvaluationResult:
    """Deterministic RFC 6376 DKIM evaluation result with bounded coverage tracking."""

    domain: str
    discovery_mode: str  # always "bounded"
    coverage_status: str  # always "unverified" (gaps cannot be proven clean)
    seed_selectors: tuple[str, ...]
    caller_selectors: tuple[str, ...]
    selectors_checked: tuple[str, ...]
    found_selectors: tuple[str, ...]
    active_selectors: tuple[str, ...]
    revoked_selectors: tuple[str, ...]
    invalid_selectors: tuple[str, ...]
    missing_selectors: tuple[str, ...]
    selector_results: tuple[DkimSelectorResult, ...]
    findings: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "active_selectors": list(self.active_selectors),
            "caller_selectors": list(self.caller_selectors),
            "coverage_status": self.coverage_status,
            "discovery_mode": self.discovery_mode,
            "domain": self.domain,
            "found_selectors": list(self.found_selectors),
            "invalid_selectors": list(self.invalid_selectors),
            "missing_selectors": list(self.missing_selectors),
            "revoked_selectors": list(self.revoked_selectors),
            "seed_selectors": list(self.seed_selectors),
            "selector_details": [item.to_dict() for item in self.selector_results],
            "selectors_checked": list(self.selectors_checked),
        }


def normalize_selector(raw: str) -> str:
    """Normalize and validate a single DKIM selector DNS label."""
    if not isinstance(raw, str):
        raise SelectorError("DKIM selector must be a string")
    label = raw.strip().lower()
    if not label or not _SELECTOR_LABEL_RE.match(label):
        raise SelectorError(
            f"Invalid DKIM selector label {raw!r}; expected lowercase LDH DNS label"
        )
    return label


def parse_selector_arg(raw_arg: str) -> tuple[str, ...]:
    """Parse a comma-separated `--dkim-selectors` CLI argument."""
    if not isinstance(raw_arg, str) or not raw_arg.strip():
        raise SelectorError("DKIM selector list must be non-empty")
    selectors = {normalize_selector(part) for part in raw_arg.split(",")}
    return tuple(sorted(selectors))


def _read_der_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read one DER TLV element starting at `offset`."""
    if offset + 2 > len(data):
        raise ValueError("Truncated DER header")
    tag = data[offset]
    length_byte = data[offset + 1]
    pos = offset + 2
    if length_byte < 0x80:
        length = length_byte
    else:
        num_bytes = length_byte & 0x7F
        if num_bytes == 0 or num_bytes > 4 or pos + num_bytes > len(data):
            raise ValueError("Invalid DER length encoding")
        length = int.from_bytes(data[pos : pos + num_bytes], "big")
        pos += num_bytes
    end = pos + length
    if end > len(data):
        raise ValueError("Truncated DER value")
    return tag, data[pos:end], end


def _decode_rsa_modulus_bits_from_pkcs1(pkcs1_der: bytes) -> int | None:
    """Decode RSA modulus bit length from a PKCS#1 RSAPublicKey DER sequence."""
    try:
        seq_tag, seq_val, seq_end = _read_der_tlv(pkcs1_der, 0)
        if seq_tag != 0x30 or seq_end != len(pkcs1_der):
            return None
        mod_tag, mod_val, next_off = _read_der_tlv(seq_val, 0)
        exp_tag, exp_val, final_off = _read_der_tlv(seq_val, next_off)
        if mod_tag != 0x02 or exp_tag != 0x02 or final_off != len(seq_val):
            return None
        if not mod_val or not exp_val:
            return None
        modulus = int.from_bytes(mod_val, "big", signed=False)
        if modulus <= 0:
            return None
        return modulus.bit_length()
    except ValueError:
        return None


def decode_rsa_modulus_bits(key_der: bytes) -> int | None:
    """Extract RSA modulus bit length from X.509 SPKI (or PKCS#1) DER bytes."""
    try:
        outer_tag, outer_val, outer_end = _read_der_tlv(key_der, 0)
        if outer_tag == 0x30 and outer_end == len(key_der):
            alg_tag, alg_val, next_off = _read_der_tlv(outer_val, 0)
            bit_tag, bit_val, final_off = _read_der_tlv(outer_val, next_off)
            if (
                alg_tag == 0x30
                and bit_tag == 0x03
                and final_off == len(outer_val)
                and alg_val.startswith(_RSA_OID_DER)
                and len(bit_val) > 1
                and bit_val[0] == 0
            ):
                return _decode_rsa_modulus_bits_from_pkcs1(bit_val[1:])
    except ValueError:
        pass
    return _decode_rsa_modulus_bits_from_pkcs1(key_der)


def _emit(
    findings: list[dict[str, Any]],
    *,
    domain: str,
    owner: str,
    rule_id: str,
    severity: str,
    message: str,
    evidence: str,
    ingested_at: str | None,
    confidence: str = "high",
) -> None:
    findings.append(
        build_finding(
            domain=domain,
            endpoint=owner,
            rule_id=rule_id,
            rule_version=RULE_VERSION,
            severity=severity,
            confidence=confidence,
            message=message,
            evidence=evidence,
            ingested_at=ingested_at,
            extensions={"ext_dns_rfc": "RFC 6376"},
        )
    )


def _parse_dkim_tags(
    *,
    record: str,
    domain: str,
    owner: str,
    ingested_at: str | None,
    findings: list[dict[str, Any]],
) -> tuple[dict[str, str], bool]:
    """Parse an RFC 6376 §3.6.1 DKIM TXT record into `(tags, is_invalid)`."""
    tags: dict[str, str] = {}
    is_invalid = False
    raw_pairs = record.split(";")
    if raw_pairs and raw_pairs[-1].strip() == "":
        raw_pairs = raw_pairs[:-1]

    if not raw_pairs:
        _emit(
            findings,
            domain=domain,
            owner=owner,
            rule_id=RULE_SYNTAX_ERROR,
            severity="high",
            message=f"DKIM TXT record at {owner} is empty (RFC 6376 §3.6.1).",
            evidence=f"{owner}:{record}",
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
                owner=owner,
                rule_id=RULE_SYNTAX_ERROR,
                severity="high",
                message=(
                    f"DKIM TXT record at {owner} contains an empty tag-value "
                    "segment (RFC 6376 §3.6.1)."
                ),
                evidence=f"{owner}:{record}",
                ingested_at=ingested_at,
            )
            continue
        if "=" not in pair:
            is_invalid = True
            _emit(
                findings,
                domain=domain,
                owner=owner,
                rule_id=RULE_SYNTAX_ERROR,
                severity="high",
                message=(
                    f"DKIM token {pair!r} at {owner} is missing '=' separator "
                    "(RFC 6376 §3.6.1)."
                ),
                evidence=f"{owner}:{pair}",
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
                owner=owner,
                rule_id=RULE_SYNTAX_ERROR,
                severity="high",
                message=(
                    f"Invalid DKIM tag name {name!r} at {owner} (RFC 6376 §3.6.1)."
                ),
                evidence=f"{owner}:{pair}",
                ingested_at=ingested_at,
            )
            continue
        if name == "v" and (idx != 0 or value != "DKIM1"):
            is_invalid = True
            _emit(
                findings,
                domain=domain,
                owner=owner,
                rule_id=RULE_SYNTAX_ERROR,
                severity="high",
                message=(
                    f"DKIM 'v=' tag at {owner} must be first and equal exact "
                    f"'DKIM1', got {pair!r} (RFC 6376 §3.6.1)."
                ),
                evidence=f"{owner}:{pair}",
                ingested_at=ingested_at,
            )
            continue
        if name in tags:
            is_invalid = True
            _emit(
                findings,
                domain=domain,
                owner=owner,
                rule_id=RULE_SYNTAX_ERROR,
                severity="high",
                message=(f"Duplicate DKIM tag {name!r} at {owner} (RFC 6376 §3.6.1)."),
                evidence=f"{owner}:duplicate:{name}",
                ingested_at=ingested_at,
            )
            continue
        tags[name] = value

    return tags, is_invalid


def _evaluate_selector(
    *,
    domain: str,
    selector: str,
    resolver: Resolver,
    ingested_at: str | None,
    findings: list[dict[str, Any]],
) -> DkimSelectorResult:
    owner = f"{selector}._domainkey.{domain}"
    res = resolver.query(owner, "TXT")
    if res.rcode not in ("NOERROR", "NXDOMAIN"):
        _emit(
            findings,
            domain=domain,
            owner=owner,
            rule_id=RULE_LOOKUP_ERROR,
            severity="medium",
            message=(
                f"DNS TXT lookup for DKIM selector {owner} returned RCODE "
                f"{res.rcode} (RFC 6376)."
            ),
            evidence=f"{owner}:TXT:{res.rcode}",
            ingested_at=ingested_at,
        )
        return DkimSelectorResult(
            selector=selector,
            owner=owner,
            status="temperror",
            key_type=None,
            key_bits=None,
            record=None,
        )

    txt_records = [
        "".join(rec.strings) for rec in res.records if isinstance(rec, TxtRecord)
    ]
    if not txt_records:
        return DkimSelectorResult(
            selector=selector,
            owner=owner,
            status="missing",
            key_type=None,
            key_bits=None,
            record=None,
        )

    if len(txt_records) > 1:
        _emit(
            findings,
            domain=domain,
            owner=owner,
            rule_id=RULE_MULTIPLE_RECORDS,
            severity="high",
            message=(
                f"Multiple ({len(txt_records)}) TXT records found at DKIM selector "
                f"{owner} (RFC 6376 §3.6.2.2)."
            ),
            evidence=" | ".join(sorted(txt_records)),
            ingested_at=ingested_at,
        )
        return DkimSelectorResult(
            selector=selector,
            owner=owner,
            status="invalid",
            key_type=None,
            key_bits=None,
            record=None,
        )

    record = txt_records[0]
    tags, is_invalid = _parse_dkim_tags(
        record=record,
        domain=domain,
        owner=owner,
        ingested_at=ingested_at,
        findings=findings,
    )

    key_type = tags.get("k", "rsa").lower()
    if key_type not in _SUPPORTED_KEY_TYPES:
        is_invalid = True
        _emit(
            findings,
            domain=domain,
            owner=owner,
            rule_id=RULE_UNSUPPORTED_KEY_TYPE,
            severity="medium",
            message=(
                f"DKIM selector {owner} specifies unsupported key type "
                f"'k={key_type}' (expected rsa or ed25519; RFC 6376 / RFC 8463)."
            ),
            evidence=f"{owner}:k={key_type}",
            ingested_at=ingested_at,
        )

    # Optional `h=` acceptable hash algorithms
    if "h" in tags and tags["h"]:
        hashes = [h.strip().lower() for h in tags["h"].split(":") if h.strip()]
        if "sha1" in hashes:
            _emit(
                findings,
                domain=domain,
                owner=owner,
                rule_id=RULE_WEAK_HASH,
                severity="medium",
                message=(
                    f"DKIM selector {owner} permits deprecated 'sha1' hash algorithm "
                    "in 'h=' (RFC 8301 §3.1)."
                ),
                evidence=f"{owner}:h={tags['h']}",
                ingested_at=ingested_at,
            )

    # Optional `s=` service types
    if "s" in tags and tags["s"]:
        services = [s.strip().lower() for s in tags["s"].split(":") if s.strip()]
        for svc in services:
            if svc not in _KNOWN_SERVICES:
                _emit(
                    findings,
                    domain=domain,
                    owner=owner,
                    rule_id=RULE_UNKNOWN_TAG,
                    severity="info",
                    message=(
                        f"DKIM selector {owner} specifies unrecognized service type "
                        f"{svc!r} in 's=' (RFC 6376 §3.6.1)."
                    ),
                    evidence=f"{owner}:s={tags['s']}",
                    ingested_at=ingested_at,
                )

    # Optional `t=` flags
    if "t" in tags and tags["t"]:
        flags = [fl.strip().lower() for fl in tags["t"].split(":") if fl.strip()]
        if "y" in flags:
            _emit(
                findings,
                domain=domain,
                owner=owner,
                rule_id=RULE_TEST_MODE,
                severity="info",
                message=(
                    f"DKIM selector {owner} is in testing mode ('t=y'; RFC 6376 §3.6.1)."
                ),
                evidence=f"{owner}:t={tags['t']}",
                ingested_at=ingested_at,
            )
        for fl in flags:
            if fl not in _KNOWN_FLAGS:
                _emit(
                    findings,
                    domain=domain,
                    owner=owner,
                    rule_id=RULE_UNKNOWN_TAG,
                    severity="info",
                    message=(
                        f"DKIM selector {owner} specifies unrecognized flag {fl!r} "
                        "in 't=' (RFC 6376 §3.6.1)."
                    ),
                    evidence=f"{owner}:t={tags['t']}",
                    ingested_at=ingested_at,
                )

    # Unknown tags
    for tag_name in sorted(tags):
        if tag_name not in _KNOWN_TAGS:
            _emit(
                findings,
                domain=domain,
                owner=owner,
                rule_id=RULE_UNKNOWN_TAG,
                severity="info",
                message=(
                    f"DKIM selector {owner} contains unrecognized tag "
                    f"'{tag_name}={tags[tag_name]}' (RFC 6376 §3.6.1)."
                ),
                evidence=f"{owner}:{tag_name}={tags[tag_name]}",
                ingested_at=ingested_at,
            )

    # Required `p=` public key data
    key_bits: int | None = None
    if "p" not in tags:
        is_invalid = True
        _emit(
            findings,
            domain=domain,
            owner=owner,
            rule_id=RULE_SYNTAX_ERROR,
            severity="high",
            message=(
                f"DKIM selector {owner} is missing required 'p=' public key tag "
                "(RFC 6376 §3.6.1)."
            ),
            evidence=f"{owner}:{record}",
            ingested_at=ingested_at,
        )
        return DkimSelectorResult(
            selector=selector,
            owner=owner,
            status="invalid",
            key_type=key_type,
            key_bits=None,
            record=record,
        )

    compact_p = re.sub(r"\s+", "", tags["p"])
    if compact_p == "":
        _emit(
            findings,
            domain=domain,
            owner=owner,
            rule_id=RULE_REVOKED_KEY,
            severity="info",
            message=(
                f"DKIM selector {owner} has an empty 'p=' tag, indicating a revoked "
                "public key (RFC 6376 §3.6.1)."
            ),
            evidence=f"{owner}:p=",
            ingested_at=ingested_at,
        )
        return DkimSelectorResult(
            selector=selector,
            owner=owner,
            status="revoked",
            key_type=key_type,
            key_bits=None,
            record=record,
        )

    try:
        key_bytes = base64.b64decode(compact_p, validate=True)
    except (binascii.Error, ValueError):
        is_invalid = True
        _emit(
            findings,
            domain=domain,
            owner=owner,
            rule_id=RULE_INVALID_KEY,
            severity="high",
            message=(
                f"DKIM selector {owner} contains invalid base64 in 'p=' "
                "(RFC 6376 §3.6.1)."
            ),
            evidence=f"{owner}:p={compact_p[:64]}",
            ingested_at=ingested_at,
        )
        return DkimSelectorResult(
            selector=selector,
            owner=owner,
            status="invalid",
            key_type=key_type,
            key_bits=None,
            record=record,
        )

    if key_type == "rsa":
        key_bits = decode_rsa_modulus_bits(key_bytes)
        if key_bits is None:
            _emit(
                findings,
                domain=domain,
                owner=owner,
                rule_id=RULE_UNPARSEABLE_KEY,
                severity="info",
                message=(
                    f"DKIM RSA public key at {owner} is valid base64 ({len(key_bytes)} "
                    "bytes) but could not be decoded as ASN.1 SPKI/PKCS#1 to measure "
                    "modulus bit length."
                ),
                evidence=f"{owner}:rsa_bytes={len(key_bytes)}",
                ingested_at=ingested_at,
            )
        elif key_bits < 1024:
            _emit(
                findings,
                domain=domain,
                owner=owner,
                rule_id=RULE_WEAK_KEY,
                severity="high",
                message=(
                    f"DKIM RSA key at {owner} is {key_bits} bits, below the 1024-bit "
                    "minimum required by RFC 8301 §3.2."
                ),
                evidence=f"{owner}:rsa_bits={key_bits}",
                ingested_at=ingested_at,
            )
        elif key_bits < 2048:
            _emit(
                findings,
                domain=domain,
                owner=owner,
                rule_id=RULE_WEAK_KEY,
                severity="medium",
                message=(
                    f"DKIM RSA key at {owner} is {key_bits} bits; RFC 8301 §3.2 "
                    "recommends at least 2048-bit RSA keys."
                ),
                evidence=f"{owner}:rsa_bits={key_bits}",
                ingested_at=ingested_at,
            )
    elif key_type == "ed25519":
        if len(key_bytes) != 32:
            is_invalid = True
            _emit(
                findings,
                domain=domain,
                owner=owner,
                rule_id=RULE_INVALID_KEY,
                severity="high",
                message=(
                    f"DKIM Ed25519 key at {owner} decoded to {len(key_bytes)} bytes; "
                    "RFC 8463 requires a 32-byte raw public key."
                ),
                evidence=f"{owner}:ed25519_bytes={len(key_bytes)}",
                ingested_at=ingested_at,
            )
        else:
            key_bits = 256

    return DkimSelectorResult(
        selector=selector,
        owner=owner,
        status="invalid" if is_invalid else "active",
        key_type=key_type,
        key_bits=key_bits,
        record=record,
    )


def evaluate(
    domain: str,
    resolver: Resolver,
    *,
    selectors: Sequence[str] | None = None,
    ingested_at: str | None = None,
) -> DkimEvaluationResult:
    """Evaluate DKIM selector records over a bounded candidate set (RFC 6376)."""
    norm_domain = normalize_domain(domain)
    caller_selectors = (
        tuple(sorted({normalize_selector(s) for s in selectors})) if selectors else ()
    )
    checked = tuple(sorted(set(DEFAULT_SEED_SELECTORS) | set(caller_selectors)))

    findings: list[dict[str, Any]] = []
    results: list[DkimSelectorResult] = []
    for selector in checked:
        results.append(
            _evaluate_selector(
                domain=norm_domain,
                selector=selector,
                resolver=resolver,
                ingested_at=ingested_at,
                findings=findings,
            )
        )

    found = tuple(
        r.selector for r in results if r.status in ("active", "revoked", "invalid")
    )
    active = tuple(r.selector for r in results if r.status == "active")
    revoked = tuple(r.selector for r in results if r.status == "revoked")
    invalid = tuple(r.selector for r in results if r.status == "invalid")
    missing = tuple(r.selector for r in results if r.status == "missing")

    if not active:
        _emit(
            findings,
            domain=norm_domain,
            owner=f"_domainkey.{norm_domain}",
            rule_id=RULE_NO_ACTIVE_SELECTOR,
            severity="info",
            message=(
                f"No active DKIM selector was found for {norm_domain} across the "
                f"bounded candidate list ({', '.join(checked)}). Selector discovery "
                "is bounded; unverified gaps are NOT claimed clean (RFC 6376)."
            ),
            evidence=f"{norm_domain}:checked={','.join(checked)}",
            ingested_at=ingested_at,
        )

    return DkimEvaluationResult(
        domain=norm_domain,
        discovery_mode="bounded",
        coverage_status="unverified",
        seed_selectors=DEFAULT_SEED_SELECTORS,
        caller_selectors=caller_selectors,
        selectors_checked=checked,
        found_selectors=found,
        active_selectors=active,
        revoked_selectors=revoked,
        invalid_selectors=invalid,
        missing_selectors=missing,
        selector_results=tuple(results),
        findings=tuple(findings),
    )
