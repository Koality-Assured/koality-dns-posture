"""Resolver abstraction with offline CaptureResolver and gated LiveResolver."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import dns.exception
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver

from dns_posture.capture import CaptureData, normalize_domain
from dns_posture.records import ParsedRecord, normalize_rdtype, parse_rdata_object


class ResolverError(RuntimeError):
    """Base error raised by resolver backends."""


class LiveQueryRefusedError(ResolverError):
    """Raised when live DNS resolution is attempted without explicit --allow-live."""


@dataclass(frozen=True)
class ResolutionResult:
    """Deterministic, TTL-free DNS answer set for a single (name, rdtype) query."""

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


class Resolver(ABC):
    """Abstract DNS resolver interface shared by capture replay and live backends."""

    @abstractmethod
    def query(self, name: str, rdtype: str) -> ResolutionResult:
        """Resolve (name, rdtype) and return a TTL-free, deterministically sorted result."""


class CaptureResolver(Resolver):
    """Offline resolver replaying answers from a normalized CaptureData object."""

    def __init__(self, capture: CaptureData) -> None:
        self._capture = capture

    def has_response(self, name: str, rdtype: str) -> bool:
        """Return True if (name, rdtype) is explicitly present in the capture."""
        norm_name = normalize_domain(name)
        norm_type = normalize_rdtype(rdtype)
        return (norm_name, norm_type) in self._capture.responses

    def query(self, name: str, rdtype: str) -> ResolutionResult:
        norm_name = normalize_domain(name)
        norm_type = normalize_rdtype(rdtype)
        entry = self._capture.responses.get((norm_name, norm_type))
        if entry is None:
            return ResolutionResult(
                name=norm_name,
                rdtype=norm_type,
                rcode="NOERROR",
                records=(),
            )
        return ResolutionResult(
            name=entry.name,
            rdtype=entry.rdtype,
            rcode=entry.rcode,
            records=entry.records,
        )


class LiveResolver(Resolver):
    """Live dnspython resolver strictly gated behind allow_live=True."""

    def __init__(
        self,
        *,
        allow_live: bool = False,
        nameservers: Sequence[str] | None = None,
        timeout: float = 5.0,
        lifetime: float = 10.0,
    ) -> None:
        if not allow_live:
            raise LiveQueryRefusedError(
                "Live DNS queries are disabled by default; pass --allow-live to enable."
            )
        self._allow_live = True
        self._timeout = timeout
        self._lifetime = lifetime
        if nameservers is not None:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = list(nameservers)
        else:
            resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout = timeout
        resolver.lifetime = lifetime
        self._resolver = resolver

    def query(self, name: str, rdtype: str) -> ResolutionResult:
        if not self._allow_live:
            raise LiveQueryRefusedError(
                "Live DNS queries are disabled by default; pass --allow-live to enable."
            )
        norm_name = normalize_domain(name)
        norm_type = normalize_rdtype(rdtype)
        rdtype_enum = dns.rdatatype.from_text(norm_type)

        try:
            answer = self._resolver.resolve(
                norm_name,
                rdtype_enum,
                rdclass=dns.rdataclass.IN,
                raise_on_no_answer=False,
            )
        except dns.resolver.NXDOMAIN:
            return ResolutionResult(
                name=norm_name,
                rdtype=norm_type,
                rcode="NXDOMAIN",
                records=(),
            )
        except dns.resolver.NoAnswer:
            return ResolutionResult(
                name=norm_name,
                rdtype=norm_type,
                rcode="NOERROR",
                records=(),
            )
        except dns.resolver.YXDOMAIN:
            return ResolutionResult(
                name=norm_name,
                rdtype=norm_type,
                rcode="YXDOMAIN",
                records=(),
            )
        except (
            dns.resolver.NoNameservers,
            dns.resolver.LifetimeTimeout,
            dns.exception.DNSException,
        ) as exc:
            raise ResolverError(
                f"Live query failed for {norm_name} {norm_type}: {exc}"
            ) from exc

        rcode_text = (
            dns.rcode.to_text(answer.response.rcode()).upper()
            if getattr(answer, "response", None) is not None
            else "NOERROR"
        )
        rrset = getattr(answer, "rrset", None)
        by_rdata: dict[str, ParsedRecord] = {}
        if rrset is not None:
            for rd in rrset:
                parsed = parse_rdata_object(norm_type, rd)
                by_rdata[parsed.rdata] = parsed

        return ResolutionResult(
            name=norm_name,
            rdtype=norm_type,
            rcode=rcode_text,
            records=tuple(by_rdata[key] for key in sorted(by_rdata)),
        )
