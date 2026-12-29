"""Typed dnspython-backed parsers for DNS resource records.

Covers all 11 record types specified for Slice 0:
TXT, MX, A, AAAA, CAA, DS, DNSKEY, RRSIG, NSEC, NSEC3, TLSA.
"""

from __future__ import annotations

import base64
import ipaddress
from dataclasses import dataclass
from typing import Any

import dns.exception
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
from dns.rdtypes.util import Bitmap

SUPPORTED_RECORD_TYPES: tuple[str, ...] = (
    "TXT",
    "MX",
    "A",
    "AAAA",
    "CAA",
    "DS",
    "DNSKEY",
    "RRSIG",
    "NSEC",
    "NSEC3",
    "TLSA",
)
SUPPORTED_RECORD_TYPE_SET: frozenset[str] = frozenset(SUPPORTED_RECORD_TYPES)
EXTRA_RECORD_TYPES: tuple[str, ...] = ("CNAME",)
PARSABLE_RECORD_TYPES: tuple[str, ...] = SUPPORTED_RECORD_TYPES + EXTRA_RECORD_TYPES
PARSABLE_RECORD_TYPE_SET: frozenset[str] = frozenset(PARSABLE_RECORD_TYPES)


class RecordParseError(ValueError):
    """Raised when a DNS record type or rdata cannot be parsed."""


def _canonical_domain_text(name: dns.name.Name) -> str:
    """Return lowercased presentation text for a dns.name.Name."""
    text = name.to_text().lower()
    return text


def _canonical_domain_no_dot(name: dns.name.Name) -> str:
    """Return lowercased domain text without trailing dot (preserving root '.')."""
    text = _canonical_domain_text(name)
    if text == ".":
        return "."
    return text.rstrip(".")


def _format_windows(windows: Any) -> tuple[str, ...]:
    """Return sorted tuple of type mnemonics from an NSEC/NSEC3 Bitmap."""
    text = Bitmap(windows).to_text().strip()
    if not text:
        return ()
    return tuple(text.split())


def _b32hex_no_pad(raw: bytes) -> str:
    """Encode bytes as RFC 4648 base32hex lowercase without trailing '=' padding."""
    return base64.b32hexencode(raw).decode("ascii").rstrip("=").lower()


def _decode_bytes(raw: bytes) -> str:
    """Decode ASCII/UTF-8 DNS bytes deterministically with replacement fallback."""
    return raw.decode("utf-8", errors="replace")


@dataclass(frozen=True)
class TxtRecord:
    """Parsed TXT record (RFC 1035 / RFC 7208)."""

    strings: tuple[str, ...]
    value: str
    rdata: str
    rdtype: str = "TXT"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rdata": self.rdata,
            "rdtype": self.rdtype,
            "strings": list(self.strings),
            "value": self.value,
        }


@dataclass(frozen=True)
class MxRecord:
    """Parsed MX record (RFC 1035 / RFC 7505 null MX)."""

    preference: int
    exchange: str
    rdata: str
    rdtype: str = "MX"

    @property
    def is_null_mx(self) -> bool:
        return self.preference == 0 and self.exchange == "."

    def to_dict(self) -> dict[str, Any]:
        return {
            "exchange": self.exchange,
            "preference": self.preference,
            "rdata": self.rdata,
            "rdtype": self.rdtype,
        }


@dataclass(frozen=True)
class ARecord:
    """Parsed IPv4 A record (RFC 1035)."""

    address: str
    rdata: str
    rdtype: str = "A"

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "rdata": self.rdata,
            "rdtype": self.rdtype,
        }


@dataclass(frozen=True)
class AaaaRecord:
    """Parsed IPv6 AAAA record (RFC 3596), RFC 5952 compressed."""

    address: str
    rdata: str
    rdtype: str = "AAAA"

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "rdata": self.rdata,
            "rdtype": self.rdtype,
        }


@dataclass(frozen=True)
class CaaRecord:
    """Parsed CAA record (RFC 8659)."""

    flags: int
    tag: str
    value: str
    rdata: str
    rdtype: str = "CAA"

    @property
    def critical(self) -> bool:
        return bool(self.flags & 0x80)

    def to_dict(self) -> dict[str, Any]:
        return {
            "critical": self.critical,
            "flags": self.flags,
            "rdata": self.rdata,
            "rdtype": self.rdtype,
            "tag": self.tag,
            "value": self.value,
        }


@dataclass(frozen=True)
class DsRecord:
    """Parsed DS record (RFC 4034)."""

    key_tag: int
    algorithm: int
    digest_type: int
    digest: str
    rdata: str
    rdtype: str = "DS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "digest": self.digest,
            "digest_type": self.digest_type,
            "key_tag": self.key_tag,
            "rdata": self.rdata,
            "rdtype": self.rdtype,
        }


@dataclass(frozen=True)
class DnskeyRecord:
    """Parsed DNSKEY record (RFC 4034)."""

    flags: int
    protocol: int
    algorithm: int
    key: str
    rdata: str
    rdtype: str = "DNSKEY"

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "flags": self.flags,
            "key": self.key,
            "protocol": self.protocol,
            "rdata": self.rdata,
            "rdtype": self.rdtype,
        }


@dataclass(frozen=True)
class RrsigRecord:
    """Parsed RRSIG record (RFC 4034)."""

    type_covered: str
    algorithm: int
    labels: int
    original_ttl: int
    expiration: int
    inception: int
    key_tag: int
    signer: str
    signature: str
    rdata: str
    rdtype: str = "RRSIG"

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "expiration": self.expiration,
            "inception": self.inception,
            "key_tag": self.key_tag,
            "labels": self.labels,
            "original_ttl": self.original_ttl,
            "rdata": self.rdata,
            "rdtype": self.rdtype,
            "signature": self.signature,
            "signer": self.signer,
            "type_covered": self.type_covered,
        }


@dataclass(frozen=True)
class NsecRecord:
    """Parsed NSEC record (RFC 4034)."""

    next_name: str
    windows: tuple[str, ...]
    rdata: str
    rdtype: str = "NSEC"

    def to_dict(self) -> dict[str, Any]:
        return {
            "next_name": self.next_name,
            "rdata": self.rdata,
            "rdtype": self.rdtype,
            "windows": list(self.windows),
        }


@dataclass(frozen=True)
class Nsec3Record:
    """Parsed NSEC3 record (RFC 5155)."""

    algorithm: int
    flags: int
    iterations: int
    salt: str
    next_hashed: str
    windows: tuple[str, ...]
    rdata: str
    rdtype: str = "NSEC3"

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "flags": self.flags,
            "iterations": self.iterations,
            "next_hashed": self.next_hashed,
            "rdata": self.rdata,
            "rdtype": self.rdtype,
            "salt": self.salt,
            "windows": list(self.windows),
        }


@dataclass(frozen=True)
class TlsaRecord:
    """Parsed TLSA record (RFC 6698)."""

    usage: int
    selector: int
    mtype: int
    cert: str
    rdata: str
    rdtype: str = "TLSA"

    def to_dict(self) -> dict[str, Any]:
        return {
            "cert": self.cert,
            "mtype": self.mtype,
            "rdata": self.rdata,
            "rdtype": self.rdtype,
            "selector": self.selector,
            "usage": self.usage,
        }


@dataclass(frozen=True)
class CnameRecord:
    """Parsed CNAME record (RFC 1035)."""

    target: str
    rdata: str
    rdtype: str = "CNAME"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rdata": self.rdata,
            "rdtype": self.rdtype,
            "target": self.target,
        }


ParsedRecord = (
    TxtRecord
    | MxRecord
    | ARecord
    | AaaaRecord
    | CaaRecord
    | DsRecord
    | DnskeyRecord
    | RrsigRecord
    | NsecRecord
    | Nsec3Record
    | TlsaRecord
    | CnameRecord
)


def normalize_rdtype(rdtype: str) -> str:
    """Validate and uppercase a supported DNS record type mnemonic."""
    if not isinstance(rdtype, str):
        raise RecordParseError(
            f"Record type must be a string, got {type(rdtype).__name__}"
        )
    normalized = rdtype.strip().upper()
    if normalized not in PARSABLE_RECORD_TYPE_SET:
        raise RecordParseError(
            f"Unsupported record type {rdtype!r}; expected one of {', '.join(PARSABLE_RECORD_TYPES)}"
        )
    return normalized


def parse_rdata_object(rdtype: str, rd: dns.rdata.Rdata) -> ParsedRecord:
    """Convert a dnspython Rdata object into a normalized, immutable record."""
    norm_type = normalize_rdtype(rdtype)

    if norm_type == "TXT":
        strings = tuple(_decode_bytes(chunk) for chunk in rd.strings)
        return TxtRecord(
            strings=strings,
            value="".join(strings),
            rdata=rd.to_text(),
        )

    if norm_type == "MX":
        exchange = _canonical_domain_no_dot(rd.exchange)
        canonical_exchange_wire = "." if exchange == "." else f"{exchange}."
        return MxRecord(
            preference=int(rd.preference),
            exchange=exchange,
            rdata=f"{int(rd.preference)} {canonical_exchange_wire}",
        )

    if norm_type == "A":
        address = str(ipaddress.IPv4Address(rd.address))
        return ARecord(address=address, rdata=address)

    if norm_type == "AAAA":
        address = ipaddress.IPv6Address(rd.address).compressed
        return AaaaRecord(address=address, rdata=address)

    if norm_type == "CAA":
        tag = _decode_bytes(rd.tag).lower()
        value = _decode_bytes(rd.value)
        # Use dnspython's rd.to_text() presentation escaping so non-UTF-8 octets
        # (\DDD) and control characters remain lossless and distinct during dedup.
        canonical_value_token = rd.to_text().split(" ", 2)[2]
        return CaaRecord(
            flags=int(rd.flags),
            tag=tag,
            value=value,
            rdata=f"{int(rd.flags)} {tag} {canonical_value_token}",
        )

    if norm_type == "DS":
        digest = rd.digest.hex().lower()
        return DsRecord(
            key_tag=int(rd.key_tag),
            algorithm=int(rd.algorithm),
            digest_type=int(rd.digest_type),
            digest=digest,
            rdata=f"{int(rd.key_tag)} {int(rd.algorithm)} {int(rd.digest_type)} {digest}",
        )

    if norm_type == "DNSKEY":
        key = base64.b64encode(rd.key).decode("ascii")
        return DnskeyRecord(
            flags=int(rd.flags),
            protocol=int(rd.protocol),
            algorithm=int(rd.algorithm),
            key=key,
            rdata=f"{int(rd.flags)} {int(rd.protocol)} {int(rd.algorithm)} {key}",
        )

    if norm_type == "RRSIG":
        type_covered = dns.rdatatype.to_text(rd.type_covered).upper()
        signer = _canonical_domain_no_dot(rd.signer)
        signer_wire = "." if signer == "." else f"{signer}."
        signature = base64.b64encode(rd.signature).decode("ascii")
        canonical_rdata = (
            f"{type_covered} {int(rd.algorithm)} {int(rd.labels)} "
            f"{int(rd.original_ttl)} {int(rd.expiration)} {int(rd.inception)} "
            f"{int(rd.key_tag)} {signer_wire} {signature}"
        )
        return RrsigRecord(
            type_covered=type_covered,
            algorithm=int(rd.algorithm),
            labels=int(rd.labels),
            original_ttl=int(rd.original_ttl),
            expiration=int(rd.expiration),
            inception=int(rd.inception),
            key_tag=int(rd.key_tag),
            signer=signer,
            signature=signature,
            rdata=canonical_rdata,
        )

    if norm_type == "NSEC":
        next_name = _canonical_domain_no_dot(rd.next)
        next_wire = "." if next_name == "." else f"{next_name}."
        windows = _format_windows(rd.windows)
        suffix = f" {' '.join(windows)}" if windows else ""
        return NsecRecord(
            next_name=next_name,
            windows=windows,
            rdata=f"{next_wire}{suffix}",
        )

    if norm_type == "NSEC3":
        salt = rd.salt.hex().lower() if rd.salt else "-"
        next_hashed = _b32hex_no_pad(rd.next)
        windows = _format_windows(rd.windows)
        suffix = f" {' '.join(windows)}" if windows else ""
        return Nsec3Record(
            algorithm=int(rd.algorithm),
            flags=int(rd.flags),
            iterations=int(rd.iterations),
            salt=salt,
            next_hashed=next_hashed,
            windows=windows,
            rdata=(
                f"{int(rd.algorithm)} {int(rd.flags)} {int(rd.iterations)} "
                f"{salt} {next_hashed}{suffix}"
            ),
        )

    if norm_type == "TLSA":
        cert = rd.cert.hex().lower()
        return TlsaRecord(
            usage=int(rd.usage),
            selector=int(rd.selector),
            mtype=int(rd.mtype),
            cert=cert,
            rdata=f"{int(rd.usage)} {int(rd.selector)} {int(rd.mtype)} {cert}",
        )

    if norm_type == "CNAME":
        target = _canonical_domain_no_dot(rd.target)
        target_wire = "." if target == "." else f"{target}."
        return CnameRecord(
            target=target,
            rdata=target_wire,
        )

    raise RecordParseError(f"Unsupported record type {rdtype!r}")


def _reject_multiline_or_comment(norm_type: str, text: str) -> None:
    """Reject unescaped newlines and unquoted ';' comments before dnspython parsing."""
    in_quotes = False
    escaped = False
    for ch in text:
        if ch in ("\n", "\r"):
            raise RecordParseError(
                f"Invalid {norm_type} rdata {text!r}: newlines are not allowed"
            )
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            continue
        if ch == ";" and not in_quotes:
            raise RecordParseError(
                f"Invalid {norm_type} rdata {text!r}: unquoted ';' comments are not allowed"
            )


def parse_rdata_text(rdtype: str, text: str) -> ParsedRecord:
    """Parse presentation-format DNS rdata using dnspython."""
    norm_type = normalize_rdtype(rdtype)
    if not isinstance(text, str) or not text.strip():
        raise RecordParseError(f"Empty rdata text for {norm_type}")
    _reject_multiline_or_comment(norm_type, text)
    try:
        rdtype_enum = dns.rdatatype.from_text(norm_type)
        rd = dns.rdata.from_text(dns.rdataclass.IN, rdtype_enum, text.strip())
    except (dns.exception.DNSException, ValueError, TypeError) as exc:
        raise RecordParseError(f"Invalid {norm_type} rdata {text!r}: {exc}") from exc
    return parse_rdata_object(norm_type, rd)
