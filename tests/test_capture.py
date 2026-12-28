"""Unit tests for strict RFC 8259 JSON capture loading and domain normalization."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dns_posture import capture as capture_mod
from dns_posture.capture import (
    MAX_JSON_DEPTH,
    CaptureError,
    load_capture_file,
    load_capture_text,
    normalize_domain,
    strict_parse_capture_json,
)

FIXTURES = Path(__file__).parent / "fixtures"


class TestDomainNormalization:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("example.com", "example.com"),
            ("EXAMPLE.COM.", "example.com"),
            ("  Sub.Example.COM.  ", "sub.example.com"),
            ("_dmarc.example.com", "_dmarc.example.com"),
            ("selector1._domainkey.example.com.", "selector1._domainkey.example.com"),
            ("_443._tcp.example.com", "_443._tcp.example.com"),
            ("a.example.com", "a.example.com"),
        ],
    )
    def test_valid_domains(self, raw: str, expected: str) -> None:
        assert normalize_domain(raw) == expected

    @pytest.mark.parametrize(
        "raw",
        [
            "",
            "   ",
            ".",
            ".example.com",
            "example.com..",
            "example..com",
            "https://example.com",
            "example.com/path",
            "example.com:443",
            "*.example.com",
            "ex ample.com",
            "example.com\n",
            "example\x00.com",
            "-bad.example.com",
            "bad-.example.com",
            ("a" * 64) + ".example.com",
            ".".join(["a" * 50] * 6),
        ],
    )
    def test_invalid_domains_rejected(self, raw: str) -> None:
        with pytest.raises(CaptureError):
            normalize_domain(raw)


class TestStrictJsonLoader:
    @pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
    def test_rejects_non_rfc8259_constants(self, constant: str) -> None:
        raw = f'{{"schema_version": "1", "responses": [{constant}]}}'
        with pytest.raises(CaptureError, match="Non-RFC-8259"):
            strict_parse_capture_json(raw)

    def test_rejects_duplicate_keys_top_level(self) -> None:
        raw = '{"schema_version": "1", "schema_version": "1", "responses": []}'
        with pytest.raises(CaptureError, match="Duplicate JSON object key"):
            strict_parse_capture_json(raw)

    def test_rejects_duplicate_keys_nested(self) -> None:
        raw = (
            '{"schema_version": "1", "responses": ['
            '{"name": "example.com", "rdtype": "A", "rdtype": "AAAA", "records": []}]}'
        )
        with pytest.raises(CaptureError, match="Duplicate JSON object key"):
            strict_parse_capture_json(raw)

    def test_rejects_excessive_object_nesting_prescan(self) -> None:
        depth = MAX_JSON_DEPTH + 1
        raw = '{"a":' * depth + "1" + "}" * depth
        with pytest.raises(CaptureError, match="nesting depth exceeds"):
            strict_parse_capture_json(raw)

    def test_rejects_excessive_array_nesting_prescan(self) -> None:
        depth = MAX_JSON_DEPTH + 1
        raw = "[" * depth + "1" + "]" * depth
        with pytest.raises(CaptureError, match="nesting depth exceeds"):
            strict_parse_capture_json(raw)

    def test_brackets_inside_strings_do_not_trip_depth_guard(self) -> None:
        braces = "{" * (MAX_JSON_DEPTH + 20) + "}" * (MAX_JSON_DEPTH + 20)
        raw = json.dumps(
            {"schema_version": "1", "notes": f'"{braces}"', "responses": []}
        )
        parsed = strict_parse_capture_json(raw)
        assert parsed["schema_version"] == "1"

    def test_recursion_error_handler_converts_to_capture_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _boom(*args: object, **kwargs: object) -> None:
            raise RecursionError("simulated stack overflow")

        monkeypatch.setattr(capture_mod.json, "loads", _boom)
        with pytest.raises(CaptureError, match="recursion error"):
            strict_parse_capture_json('{"schema_version": "1", "responses": []}')

    def test_rejects_non_utf8_file(self, tmp_path: Path) -> None:
        bad = tmp_path / "bad.json"
        bad.write_bytes(b"\xff\xfe\x00")
        with pytest.raises(CaptureError, match="Failed to read capture file"):
            load_capture_file(bad)

    def test_missing_file_raises_capture_error(self, tmp_path: Path) -> None:
        with pytest.raises(CaptureError, match="not found"):
            load_capture_file(tmp_path / "does_not_exist.json")


class TestCaptureNormalization:
    def test_ttl_stripped_rrsets_sorted_and_deduped(self) -> None:
        canonical = load_capture_file(FIXTURES / "example_com_capture.json")
        unordered = load_capture_file(FIXTURES / "example_com_unordered.json")
        assert canonical.to_dict() == unordered.to_dict()

    def test_rcode_preserved(self) -> None:
        cap = load_capture_file(FIXTURES / "minimal_capture.json")
        assert cap.responses[("example.com", "A")].rcode == "NOERROR"
        assert cap.responses[("example.com", "MX")].rcode == "NXDOMAIN"
        assert cap.responses[("example.com", "MX")].records == ()

    def test_rejects_duplicate_name_rdtype_entries(self) -> None:
        raw = json.dumps(
            {
                "schema_version": "1",
                "responses": [
                    {"name": "example.com", "rdtype": "A", "records": ["192.0.2.1"]},
                    {
                        "name": "EXAMPLE.COM.",
                        "rdtype": "a",
                        "records": ["198.51.100.10"],
                    },
                ],
            }
        )
        with pytest.raises(CaptureError, match="Duplicate capture response"):
            load_capture_text(raw)

    def test_rejects_unknown_schema_version(self) -> None:
        raw = json.dumps({"schema_version": "99", "responses": []})
        with pytest.raises(CaptureError, match="Unsupported capture schema_version"):
            load_capture_text(raw)

    def test_rejects_unknown_top_level_key(self) -> None:
        raw = json.dumps({"schema_version": "1", "responses": [], "extra": 1})
        with pytest.raises(CaptureError, match="Unknown top-level capture keys"):
            load_capture_text(raw)

    def test_rejects_unknown_rcode(self) -> None:
        raw = json.dumps(
            {
                "schema_version": "1",
                "responses": [
                    {
                        "name": "example.com",
                        "rdtype": "A",
                        "rcode": "MADEUP",
                        "records": [],
                    }
                ],
            }
        )
        with pytest.raises(CaptureError, match="Unknown DNS RCODE"):
            load_capture_text(raw)

    @pytest.mark.parametrize(
        "bad_rcode",
        ["99999", "NOERROR\n", " NXDOMAIN", "NXDOMAIN ", "NO\tERROR", ""],
    )
    def test_rejects_out_of_range_and_whitespace_rcodes(self, bad_rcode: str) -> None:
        raw = json.dumps(
            {
                "schema_version": "1",
                "responses": [
                    {
                        "name": "example.com",
                        "rdtype": "A",
                        "rcode": bad_rcode,
                        "records": [],
                    }
                ],
            }
        )
        with pytest.raises(CaptureError):
            load_capture_text(raw)

    def test_canonicalizes_numeric_rcode_strings(self) -> None:
        raw = json.dumps(
            {
                "schema_version": "1",
                "responses": [
                    {"name": "example.com", "rdtype": "A", "rcode": "0", "records": []},
                    {
                        "name": "example.com",
                        "rdtype": "MX",
                        "rcode": "3",
                        "records": [],
                    },
                ],
            }
        )
        cap = load_capture_text(raw)
        assert cap.responses[("example.com", "A")].rcode == "NOERROR"
        assert cap.responses[("example.com", "MX")].rcode == "NXDOMAIN"

    @pytest.mark.parametrize("overflow_num", ["1e999", "-1e999", "1e309"])
    def test_rejects_non_finite_float_overflow(self, overflow_num: str) -> None:
        raw = f'{{"schema_version": "1", "responses": [{overflow_num}]}}'
        with pytest.raises(CaptureError, match="Non-finite JSON number"):
            strict_parse_capture_json(raw)

    def test_rejects_lone_utf16_surrogates(self) -> None:
        with pytest.raises(CaptureError, match="surrogate"):
            strict_parse_capture_json(
                '{"schema_version": "1", "notes": "\\uD800", "responses": []}'
            )
        with pytest.raises(CaptureError, match="surrogate"):
            strict_parse_capture_json(
                '{"schema_version": "1", "\\uDFFF": 1, "responses": []}'
            )
        with pytest.raises(CaptureError, match="surrogate"):
            strict_parse_capture_json(
                '{"schema_version": "1", "notes": "\ud800", "responses": []}'
            )
