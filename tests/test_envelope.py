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
    strict_json_loads,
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

    def test_ext_key_trailing_newline_rejected(self) -> None:
        with pytest.raises(ValueError, match="Extension key"):
            build_envelope(findings=[], extensions={"ext_dns_ok\n": True})

        env = build_envelope(findings=[])
        env["ext_dns_ok\n"] = True
        assert any("ext_dns_ok" in err for err in validate_envelope(env))

        finding = build_finding(
            domain="example.com",
            rule_id="dns.test",
            severity="info",
        )
        finding["ext_dns_bad\n"] = "x"
        env2 = build_envelope(findings=[finding])
        assert any("ext_dns_bad" in err for err in validate_envelope(env2))

    def test_finding_trailing_newline_post_checks(self) -> None:
        finding = build_finding(
            domain="example.com",
            rule_id="dns.test",
            severity="info",
        )
        finding["finding_id"] = ("a" * 64) + "\n"
        finding["evidence_hash"] = ("b" * 64) + "\n"
        finding["timestamps"]["ingested_at"] = "2026-12-28T12:00:00Z\n"
        finding["timestamps"]["scan_time"] = "2026-12-28T12:00:00Z\n"
        env = build_envelope(findings=[finding])
        errors = validate_envelope(env)
        assert any("finding_id" in err for err in errors)
        assert any("evidence_hash" in err for err in errors)
        assert any("timestamps.ingested_at" in err for err in errors)
        assert any("timestamps.scan_time" in err for err in errors)

    @pytest.mark.parametrize(
        "bad_ts",
        [
            "2026-12-28T12:00:00Z\n",
            "2026-12-28T12:00:00Z\r",
            " 2026-12-28T12:00:00Z",
            "2026-12-28T12:00:00Z ",
        ],
    )
    def test_normalize_rfc3339_rejects_surrounding_ws_and_control(
        self, bad_ts: str
    ) -> None:
        with pytest.raises(ValueError):
            normalize_rfc3339_utc(bad_ts)

    def test_strict_json_loads_rejects_overflow_dups_and_surrogates(self) -> None:
        with pytest.raises(ValueError, match="Non-finite JSON number"):
            strict_json_loads('{"x": 1e999}')
        with pytest.raises(ValueError, match="Non-finite JSON number"):
            strict_json_loads('{"x": -1e999}')
        with pytest.raises(ValueError, match="Duplicate JSON object key"):
            strict_json_loads('{"a": 1, "a": 2}')
        with pytest.raises(ValueError, match="surrogate"):
            strict_json_loads('{"a": "\\uD800"}')
        with pytest.raises(ValueError, match="surrogate"):
            strict_json_loads('{"\\uDFFF": 1}')
        with pytest.raises(ValueError, match="surrogate"):
            strict_json_loads('{"a": "\ud800"}')
