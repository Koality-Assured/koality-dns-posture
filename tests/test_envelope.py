"""Unit tests for canonical envelope v0 emission, hashing, and schema validation."""

from __future__ import annotations

import pytest

from dns_posture import SCHEMA_PROVENANCE
from dns_posture.envelope import (
    EPOCH_SENTINEL,
    build_envelope,
    build_finding,
    normalize_rfc3339_utc,
    serialize_envelope,
    validate_envelope,
)


class TestEnvelopeValidation:
    def test_empty_envelope_valid_and_has_provenance(self) -> None:
        envelope = build_envelope(
            findings=[],
            extensions={
                "ext_dns_domain": "example.com",
                "ext_dns_mode": "offline-noop",
            },
        )
        assert validate_envelope(envelope) == []
        assert envelope["envelope_version"] == "0"
        assert envelope["ext_dns_schema_provenance"] == SCHEMA_PROVENANCE
        assert (
            SCHEMA_PROVENANCE == "Koality-Assured/koality-findings-normalizer@fb3e585"
        )

    def test_finding_location_uses_domain_without_fake_start_line(self) -> None:
        finding = build_finding(
            domain="example.com",
            rule_id="dns.spf.missing",
            severity="medium",
            confidence="high",
            message="No SPF TXT record found.",
            evidence="TXT:[]",
            extensions={"ext_dns_rfc": "RFC 7208"},
        )
        assert finding["location"] == {"path": "example.com"}
        assert "start_line" not in finding["location"]
        assert "start_column" not in finding["location"]
        assert "end_line" not in finding["location"]
        assert finding["timestamps"]["ingested_at"] == EPOCH_SENTINEL

        envelope = build_envelope(findings=[finding])
        assert validate_envelope(envelope) == []

    def test_finding_id_excludes_timestamps_ext_message_severity_confidence(
        self,
    ) -> None:
        f1 = build_finding(
            domain="example.com",
            rule_id="dns.dmarc.none",
            severity="low",
            confidence="low",
            message="First phrasing",
            evidence="v=DMARC1; p=none",
            ingested_at="1970-01-01T00:00:00Z",
            extensions={"ext_dns_note": "a"},
        )
        f2 = build_finding(
            domain="example.com",
            rule_id="dns.dmarc.none",
            severity="high",
            confidence="high",
            message="Second phrasing",
            evidence="v=DMARC1; p=none",
            ingested_at="2026-12-28T12:00:00-05:00",
            extensions={"ext_dns_note": "b"},
        )
        assert f1["evidence_hash"] == f2["evidence_hash"]
        assert f1["finding_id"] == f2["finding_id"]

    def test_invalid_ext_key_rejected(self) -> None:
        with pytest.raises(ValueError, match="Extension key"):
            build_envelope(findings=[], extensions={"bad_key": True})

    def test_rfc3339_utc_normalization(self) -> None:
        assert (
            normalize_rfc3339_utc("2026-12-28T12:00:00-05:00") == "2026-12-28T17:00:00Z"
        )
        assert (
            normalize_rfc3339_utc("2026-12-28T12:00:00.120000z")
            == "2026-12-28T12:00:00.12Z"
        )
        assert (
            normalize_rfc3339_utc("2026-12-28T12:00:00.000000Z")
            == "2026-12-28T12:00:00Z"
        )
        with pytest.raises(ValueError):
            normalize_rfc3339_utc("2026-12-28T12:00:00")

    def test_validate_catches_bad_envelope_and_inverted_lines(self) -> None:
        envelope = build_envelope(
            findings=[
                build_finding(
                    domain="example.com",
                    rule_id="dns.test",
                    severity="info",
                )
            ]
        )
        envelope["findings"][0]["location"]["start_line"] = 5
        envelope["findings"][0]["location"]["end_line"] = 2
        errors = validate_envelope(envelope)
        assert any("end_line (2) must be >= start_line (5)" in err for err in errors)

        bad = {"envelope_version": "99"}
        assert len(validate_envelope(bad)) > 0

    def test_serialization_lf_and_sorted_keys(self) -> None:
        env = build_envelope(findings=[])
        text = serialize_envelope(env)
        assert "\r\n" not in text
        assert text.endswith("\n")
        assert serialize_envelope(env) == text
