"""Unit tests for CaptureResolver and LiveResolver gating."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest

from dns_posture.capture import load_capture_file
from dns_posture.resolver import (
    CaptureResolver,
    LiveQueryRefusedError,
    LiveResolver,
    ResolverError,
)

FIXTURES = Path(__file__).parent / "fixtures"


class TestCaptureResolver:
    def test_replays_normalized_ttl_free_sorted_answers(self) -> None:
        capture = load_capture_file(FIXTURES / "example_com_unordered.json")
        resolver = CaptureResolver(capture)

        assert resolver.has_response("EXAMPLE.COM.", "a") is True
        res = resolver.query("example.com", "A")
        assert res.name == "example.com"
        assert res.rdtype == "A"
        assert res.rcode == "NOERROR"
        assert [rec.rdata for rec in res.records] == ["192.0.2.1", "198.51.100.10"]

    def test_preserves_nxdomain_and_handles_missing_response(self) -> None:
        capture = load_capture_file(FIXTURES / "minimal_capture.json")
        resolver = CaptureResolver(capture)

        mx = resolver.query("example.com", "MX")
        assert mx.rcode == "NXDOMAIN"
        assert mx.records == ()

        assert resolver.has_response("example.com", "CAA") is False
        caa = resolver.query("example.com", "CAA")
        assert caa.rcode == "NOERROR"
        assert caa.records == ()


class TestLiveResolver:
    def test_refuses_without_allow_live(self) -> None:
        with pytest.raises(LiveQueryRefusedError, match="--allow-live"):
            LiveResolver()

    def test_refuses_when_allow_live_false(self) -> None:
        with pytest.raises(LiveQueryRefusedError, match="--allow-live"):
            LiveResolver(allow_live=False)

    def test_refuses_query_if_gate_mutated_off(self) -> None:
        resolver = LiveResolver(allow_live=True, nameservers=["192.0.2.53"])
        resolver._allow_live = False
        with pytest.raises(LiveQueryRefusedError):
            resolver.query("example.com", "A")

    def test_mocked_live_query_sorts_and_strips_ttl(self) -> None:
        resolver = LiveResolver(allow_live=True, nameservers=["192.0.2.53"])
        rd1 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "198.51.100.10")
        rd2 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "192.0.2.1")
        mock_response = SimpleNamespace(rcode=lambda: dns.rcode.NOERROR)
        mock_answer = SimpleNamespace(rrset=[rd1, rd2], response=mock_response)
        resolver._resolver = MagicMock()
        resolver._resolver.resolve.return_value = mock_answer

        result = resolver.query("EXAMPLE.COM.", "a")
        assert result.name == "example.com"
        assert result.rdtype == "A"
        assert result.rcode == "NOERROR"
        assert [rec.rdata for rec in result.records] == ["192.0.2.1", "198.51.100.10"]
        assert "ttl" not in result.to_dict()

    def test_mocked_live_query_handles_nxdomain_noanswer_errors(self) -> None:
        resolver = LiveResolver(allow_live=True, nameservers=["192.0.2.53"])
        resolver._resolver = MagicMock()

        resolver._resolver.resolve.side_effect = dns.resolver.NXDOMAIN()
        assert resolver.query("example.com", "A").rcode == "NXDOMAIN"

        resolver._resolver.resolve.side_effect = dns.resolver.NoAnswer()
        assert resolver.query("example.com", "A").rcode == "NOERROR"

        resolver._resolver.resolve.side_effect = dns.resolver.YXDOMAIN()
        assert resolver.query("example.com", "A").rcode == "YXDOMAIN"

        resolver._resolver.resolve.side_effect = dns.resolver.NoNameservers()
        with pytest.raises(ResolverError, match="Live query failed"):
            resolver.query("example.com", "A")
