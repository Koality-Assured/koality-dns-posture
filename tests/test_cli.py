"""CLI integration tests for `dpc`."""

from __future__ import annotations

import io
import json
import socket
from pathlib import Path
from typing import Any

import pytest

from dns_posture import SCHEMA_PROVENANCE, cli
from dns_posture.envelope import build_finding, validate_envelope

FIXTURES = Path(__file__).parent / "fixtures"


class _BytesStdout(io.TextIOWrapper):
    """Capture raw bytes written through sys.stdout.buffer."""

    def __init__(self) -> None:
        self._raw = io.BytesIO()
        super().__init__(self._raw, encoding="utf-8", newline="\n")

    def get_bytes(self) -> bytes:
        self.flush()
        return self._raw.getvalue()


def _run_cli(argv: list[str], monkeypatch: pytest.MonkeyPatch) -> tuple[int, bytes]:
    fake_out = _BytesStdout()
    monkeypatch.setattr(cli.sys, "stdout", fake_out)
    code = cli.main(argv)
    return code, fake_out.get_bytes()


class TestCliCheck:
    def test_default_offline_noop_no_network_and_lf_stdout(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _deny_socket(*args: object, **kwargs: object) -> None:
            raise AssertionError("Network socket MUST NOT be opened in default mode")

        monkeypatch.setattr(socket, "socket", _deny_socket)
        code, raw = _run_cli(["check", "EXAMPLE.COM.", "--json"], monkeypatch)
        assert code == 0
        assert b"\r\n" not in raw
        assert raw.endswith(b"\n")

        data = json.loads(raw.decode("utf-8"))
        assert validate_envelope(data) == []
        assert data["findings"] == []
        assert data["ext_dns_domain"] == "example.com"
        assert data["ext_dns_mode"] == "offline-noop"
        assert data["ext_dns_schema_provenance"] == SCHEMA_PROVENANCE

    def test_capture_replay_is_byte_identical_across_ttl_and_order(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        code1, out1 = _run_cli(
            [
                "check",
                "example.com",
                "--capture",
                str(FIXTURES / "example_com_capture.json"),
                "--json",
            ],
            monkeypatch,
        )
        code2, out2 = _run_cli(
            [
                "check",
                "EXAMPLE.COM.",
                "--capture",
                str(FIXTURES / "example_com_unordered.json"),
                "--json",
            ],
            monkeypatch,
        )
        assert code1 == 0
        assert code2 == 0
        assert out1 == out2
        data = json.loads(out1.decode("utf-8"))
        assert validate_envelope(data) == []
        assert data["ext_dns_mode"] == "capture"
        assert len(data["ext_dns_responses"]) == 11

    def test_out_file_and_ingested_at(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        out_file = tmp_path / "out" / "envelope.json"
        code, stdout_bytes = _run_cli(
            [
                "check",
                "example.com",
                "--json",
                "--out",
                str(out_file),
                "--ingested-at",
                "2026-12-28T12:00:00-05:00",
            ],
            monkeypatch,
        )
        assert code == 0
        assert stdout_bytes == b""
        file_bytes = out_file.read_bytes()
        assert b"\r\n" not in file_bytes
        parsed = json.loads(file_bytes.decode("utf-8"))
        assert parsed["ext_dns_ingested_at"] == "2026-12-28T17:00:00Z"
        assert validate_envelope(parsed) == []

    def test_exit_code_1_when_findings_present(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        original_build = cli.build_envelope

        def _with_finding(
            *, findings: list[dict[str, Any]], extensions: dict[str, Any] | None = None
        ) -> dict[str, Any]:
            synthetic = [
                build_finding(
                    domain="example.com",
                    rule_id="dns.synthetic.test",
                    severity="info",
                    message="Synthetic finding for exit code verification.",
                )
            ]
            return original_build(findings=synthetic, extensions=extensions)

        monkeypatch.setattr(cli, "build_envelope", _with_finding)
        code, raw = _run_cli(["check", "example.com", "--json"], monkeypatch)
        assert code == 1
        data = json.loads(raw.decode("utf-8"))
        assert validate_envelope(data) == []
        assert len(data["findings"]) == 1

    def test_text_summary_output(self, monkeypatch: pytest.MonkeyPatch) -> None:
        code, raw = _run_cli(["check", "example.com"], monkeypatch)
        assert code == 0
        assert raw == b"domain=example.com mode=offline-noop findings=0\n"

    @pytest.mark.parametrize(
        "argv",
        [
            ["check", "https://example.com"],
            ["check", "example.com", "--ingested-at", "not-a-timestamp"],
            ["check", "example.com", "--capture", "missing-capture.json"],
            [
                "check",
                "example.com",
                "--capture",
                str(FIXTURES / "minimal_capture.json"),
                "--allow-live",
            ],
            ["unknown-cmd"],
        ],
    )
    def test_exit_code_2_on_usage_or_input_errors(
        self, argv: list[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        code, _ = _run_cli(argv, monkeypatch)
        assert code == 2

    def test_exit_code_2_on_malformed_json_capture(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bad = tmp_path / "nan.json"
        bad.write_text('{"schema_version": "1", "responses": [NaN]}', encoding="utf-8")
        code, _ = _run_cli(["check", "example.com", "--capture", str(bad)], monkeypatch)
        assert code == 2

        dup = tmp_path / "dup.json"
        dup.write_text(
            '{"schema_version": "1", "schema_version": "1", "responses": []}',
            encoding="utf-8",
        )
        code2, _ = _run_cli(
            ["check", "example.com", "--capture", str(dup)], monkeypatch
        )
        assert code2 == 2

        deep = tmp_path / "deep.json"
        deep.write_text('{"a":' * 70 + "1" + "}" * 70, encoding="utf-8")
        code3, _ = _run_cli(
            ["check", "example.com", "--capture", str(deep)], monkeypatch
        )
        assert code3 == 2

        bad_rcode = tmp_path / "bad_rcode.json"
        bad_rcode.write_text(
            '{"schema_version": "1", "responses": [{"name": "example.com", "rdtype": "A", "rcode": "99999", "records": []}]}',
            encoding="utf-8",
        )
        code4, _ = _run_cli(
            ["check", "example.com", "--capture", str(bad_rcode)], monkeypatch
        )
        assert code4 == 2

        overflow = tmp_path / "overflow.json"
        overflow.write_text(
            '{"schema_version": "1", "responses": [1e999]}', encoding="utf-8"
        )
        code5, _ = _run_cli(
            ["check", "example.com", "--capture", str(overflow)], monkeypatch
        )
        assert code5 == 2

        surrogate = tmp_path / "surrogate.json"
        surrogate.write_text(
            '{"schema_version": "1", "notes": "\\uD800", "responses": []}',
            encoding="utf-8",
        )
        code6, _ = _run_cli(
            ["check", "example.com", "--capture", str(surrogate)], monkeypatch
        )
        assert code6 == 2

    def test_default_mode_never_instantiates_live_resolver(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _FailLive:
            def __init__(self, *args: object, **kwargs: object) -> None:
                raise AssertionError(
                    "LiveResolver must not be called without --allow-live"
                )

        monkeypatch.setattr(cli, "LiveResolver", _FailLive)
        code, _ = _run_cli(["check", "example.com", "--json"], monkeypatch)
        assert code == 0
