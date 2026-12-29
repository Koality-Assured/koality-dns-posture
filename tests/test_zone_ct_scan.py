"""Comprehensive tests for Slice 4: zone/AXFR parsing, CT ingestion, enumeration, safe I/O, and `dpc scan`."""

from __future__ import annotations

import io
import json
import os
import socket
import stat
import subprocess
from pathlib import Path

import pytest

from dns_posture import cli
from dns_posture import ct as ct_mod
from dns_posture.ct import (
    MAX_CT_NAMES_PER_ENTRY,
    CtSnapshotError,
    load_ct_snapshot_file,
    load_ct_snapshot_text,
    normalize_ct_hostname,
)
from dns_posture.enumeration import (
    PINNED_CANDIDATE_LABELS,
    EnumerationError,
    assemble_candidates,
    parse_candidate_labels_arg,
)
from dns_posture.envelope import validate_envelope
from dns_posture.safe_io import (
    SafeIOError,
    reject_unsafe_unicode,
    safe_read_bytes,
    safe_write_bytes,
    validate_safe_path,
)
from dns_posture.zone import (
    ZoneParseError,
    load_axfr_file,
    load_zone_file,
    parse_axfr_text,
    parse_zone_text,
)

FIXTURES = Path(__file__).parent / "fixtures"


class _BytesStdout(io.TextIOWrapper):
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


def _create_dir_link(link_path: Path, target_dir: Path) -> bool:
    """Create a directory junction on Windows or symlink on POSIX.

    Returns False if the OS denies creating the link.
    """
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode == 0
    try:
        os.symlink(target_dir, link_path, target_is_directory=True)
        return True
    except OSError:
        return False


def _remove_dir_link(link_path: Path) -> None:
    if not link_path.exists() and not link_path.is_symlink():
        return
    if os.name == "nt":
        subprocess.run(
            ["cmd", "/c", "rmdir", str(link_path)],
            capture_output=True,
            check=False,
        )
    else:
        os.unlink(link_path)


class TestZoneParser:
    def test_golden_zone_parses_common_types_and_deduplicates(self) -> None:
        zone = load_zone_file(FIXTURES / "example_com.zone")
        assert zone.source_format == "bind-zone"
        assert zone.origin == "example.com"
        owners = set(zone.owner_names)
        assert {
            "example.com",
            "www.example.com",
            "api.example.com",
            "_dmarc.example.com",
            "_https._tcp.example.com",
            "ptrhost.example.com",
        } <= owners
        assert zone.wildcard_owners == ("example.com",)

        for expected_type in (
            "A",
            "AAAA",
            "CAA",
            "CNAME",
            "DNSKEY",
            "DS",
            "MX",
            "NS",
            "PTR",
            "SOA",
            "SRV",
            "TXT",
        ):
            assert expected_type in zone.record_type_counts

        # Duplicate api.example.com A record must be deduplicated
        api_a = [
            r for r in zone.records if r.owner == "api.example.com" and r.rdtype == "A"
        ]
        assert len(api_a) == 1

        # Multi-line quoted TXT concatenated faithfully
        cap = zone.to_capture_data()
        apex_txt = cap.responses[("example.com", "TXT")]
        assert any(
            rec.value == "v=spf1 include:_spf.example.com -all"
            for rec in apex_txt.records
        )

        # Wildcard excluded from CaptureData
        assert all(not name.startswith("*.") for name, _ in cap.responses)

    def test_reordered_zone_produces_identical_normalized_output(self) -> None:
        z1 = load_zone_file(FIXTURES / "example_com.zone")
        z2 = load_zone_file(FIXTURES / "example_com_reordered.zone")
        assert z1.origin == z2.origin
        assert z1.owner_names == z2.owner_names
        assert z1.wildcard_owners == z2.wildcard_owners
        assert z1.record_type_counts == z2.record_type_counts
        assert z1.records == z2.records
        assert z1.to_capture_data().to_dict() == z2.to_capture_data().to_dict()

    def test_golden_axfr_artifact_offline(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _deny_socket(*args: object, **kwargs: object) -> None:
            raise AssertionError("AXFR parsing MUST NOT open network sockets")

        monkeypatch.setattr(socket, "socket", _deny_socket)
        axfr = load_axfr_file(FIXTURES / "example_com_axfr.txt")
        assert axfr.source_format == "axfr"
        assert axfr.origin == "example.com"
        assert {"axfr-host.example.com"} <= set(axfr.owner_names)
        # Duplicate closing SOA in dig AXFR output is deduplicated
        assert axfr.record_type_counts["SOA"] == 1

    @pytest.mark.parametrize(
        "directive_line",
        [
            "$INCLUDE /etc/passwd",
            "$include secret.zone",
            "   $Include C:\\Windows\\win.ini",
            "$GENERATE 1-1000000 host-$ A 192.0.2.1",
            "$generate 0-255 $.example.com. IN PTR 192.0.2.$.",
            "$UNKNOWN foo",
        ],
    )
    def test_refuses_include_generate_and_unknown_directives(
        self, directive_line: str
    ) -> None:
        text = f"$ORIGIN example.com.\n{directive_line}\n"
        with pytest.raises(ZoneParseError):
            parse_zone_text(text)

    def test_refuses_include_and_generate_inside_parens(self) -> None:
        text = "$ORIGIN example.com.\n@ IN TXT (\n$INCLUDE /etc/passwd\n)\n"
        with pytest.raises(ZoneParseError, match="INCLUDE"):
            parse_zone_text(text)

        text_gen = (
            "$ORIGIN example.com.\n@ IN TXT (\n$GENERATE 1-10 a-$ A 192.0.2.1\n)\n"
        )
        with pytest.raises(ZoneParseError, match="GENERATE"):
            parse_zone_text(text_gen)

    def test_handles_escaped_quotes_and_semicolons_in_txt(self) -> None:
        text = (
            "$ORIGIN example.com.\n"
            '@ 1h IN TXT "v=DMARC1; p=reject; note=\\"quoted;text\\"" ; trailing comment\n'
        )
        zone = parse_zone_text(text)
        assert len(zone.records) == 1
        assert zone.records[0].rdtype == "TXT"
        assert "p=reject" in zone.records[0].rdata

    def test_bounds_and_malformed_zone_syntax(self) -> None:
        with pytest.raises(ZoneParseError, match="exceeds maximum"):
            parse_zone_text(
                "$ORIGIN example.com.\n"
                "a IN A 192.0.2.1\n"
                "b IN A 192.0.2.2\n"
                "c IN A 192.0.2.3\n",
                max_records=2,
            )
        with pytest.raises(ZoneParseError):
            parse_zone_text('$ORIGIN example.com.\n@ IN TXT (\n"unterminated"\n')
        with pytest.raises(ZoneParseError):
            parse_zone_text('$ORIGIN example.com.\n@ IN TXT ( ( "nested" ) )\n')
        with pytest.raises(ZoneParseError):
            parse_zone_text("$ORIGIN example.com.\n@ 9999999999 IN A 192.0.2.1\n")
        with pytest.raises(ZoneParseError):
            parse_zone_text('$ORIGIN example.com.\n@ IN CH TXT "chaos"\n')
        with pytest.raises(ZoneParseError):
            parse_zone_text("$ORIGIN example.com.\n@ IN AXFR example.com.\n")
        with pytest.raises(ZoneParseError):
            parse_zone_text("$ORIGIN example.com.\n@ IN A 192.0.2.1\u202e\n")
        with pytest.raises(ZoneParseError):
            parse_zone_text("$ORIGIN example.com.\n@ IN A 192.0.2.1\ufeff\n")
        with pytest.raises(ZoneParseError):
            parse_axfr_text("Transfer failed.\n")

    def test_relative_owner_without_origin_rejected(self) -> None:
        with pytest.raises(ZoneParseError, match="ORIGIN"):
            parse_zone_text("www IN A 192.0.2.1\n")

    def test_ttl_and_class_in_either_order(self) -> None:
        z1 = parse_zone_text("$ORIGIN example.com.\nwww 300 IN A 192.0.2.1\n")
        z2 = parse_zone_text("$ORIGIN example.com.\nwww IN 1d A 192.0.2.1\n")
        assert z1.records == z2.records

    def test_axfr_refuses_include(self) -> None:
        with pytest.raises(ZoneParseError, match="INCLUDE"):
            parse_axfr_text("$INCLUDE /etc/hosts\n")


class TestCtSnapshotIngestion:
    def test_golden_crtsh_snapshot_normalization(self) -> None:
        ct = load_ct_snapshot_file(FIXTURES / "ct_crtsh_example_com.json")
        assert ct.source_format == "crtsh"
        assert ct.entry_count == 2
        assert ct.wildcard_names_stripped == 1
        assert ct.names == (
            "api.example.com",
            "ct-shadow.example.com",
            "example.com",
            "partner.example.org",
            "www.example.com",
            "xn--bcher-kva.example.com",
        )
        # 192.0.2.1, "bad host.example.com", "*.*.example.com"
        assert ct.rejected_count == 3
        rejected_vals = {r.value for r in ct.rejected_names}
        assert "192.0.2.1" in rejected_vals
        assert "bad host.example.com" in rejected_vals
        assert "*.*.example.com" in rejected_vals

    def test_golden_rfc9162_snapshot_normalization(self) -> None:
        ct = load_ct_snapshot_file(FIXTURES / "ct_rfc9162_example_com.json")
        assert ct.source_format == "rfc9162-snapshot"
        assert ct.snapshot_timestamp == "2026-12-29T17:00:00Z"
        assert ct.source == "synthetic-ct-log.example"
        assert ct.domain == "example.com"
        assert ct.wildcard_names_stripped == 1
        assert ct.names == (
            "api.example.com",
            "ct-shadow.example.com",
            "example.com",
            "partner.example.org",
            "www.example.com",
            "xn--bcher-kva.example.com",
        )
        assert ct.rejected_count == 3

    @pytest.mark.parametrize(
        ("raw", "expected_name", "expected_wild"),
        [
            ("*.EXAMPLE.COM.", "example.com", True),
            ("  *.Sub.Example.COM  ", "sub.example.com", True),
            ("bücher.example.com", "xn--bcher-kva.example.com", False),
            ("API.Example.COM.", "api.example.com", False),
        ],
    )
    def test_valid_ct_hostnames(
        self, raw: str, expected_name: str, expected_wild: bool
    ) -> None:
        name, wild, reason = normalize_ct_hostname(raw)
        assert name == expected_name
        assert wild is expected_wild
        assert reason is None

    @pytest.mark.parametrize(
        "bad_name",
        [
            "",
            "   ",
            "*.",
            "*.*.example.com",
            "foo.*.example.com",
            "*bar.example.com",
            "192.0.2.1",
            "2001:db8::1",
            "https://example.com",
            "bad label.example.com",
            "example.com\n",
            "www.\u202eexample.com",
            "www.\u200bexample.com",
            "\ufeffexample.com",
            "www.\u2028example.com",
            ("a" * 64) + ".example.com",
            ".".join(["a" * 50] * 6),
        ],
    )
    def test_invalid_ct_hostnames_rejected_safely(self, bad_name: str) -> None:
        name, _wild, reason = normalize_ct_hostname(bad_name)
        assert name is None
        assert reason is not None

    @pytest.mark.parametrize(
        "bad_json",
        [
            '[{"name_value": NaN}]',
            '[{"name_value": Infinity}]',
            '[{"name_value": -Infinity}]',
            '[{"id": 1e999, "name_value": "example.com"}]',
            '[{"name_value": "a.example.com", "name_value": "b.example.com"}]',
            '{"entries": [], "entries": []}',
            '[{"name_value": "\\uD800"}]',
            '{"a":' * 70 + "1" + "}" * 70,
            '[{"id": ' + ("9" * 5000) + ', "name_value": "example.com"}]',
            '{"unknown_key": 1, "entries": []}',
            "[123]",
            '[{"name_value": 123}]',
            '"not-an-array-or-object"',
        ],
    )
    def test_strict_rfc8259_and_schema_rejections(self, bad_json: str) -> None:
        with pytest.raises(CtSnapshotError):
            load_ct_snapshot_text(bad_json)

    def test_recursion_error_converted_to_ct_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _boom(*args: object, **kwargs: object) -> None:
            raise RecursionError("simulated")

        monkeypatch.setattr(ct_mod.json, "loads", _boom)
        with pytest.raises(CtSnapshotError, match="recursion error"):
            load_ct_snapshot_text("[]")

    def test_huge_snapshot_bounds_enforced(self) -> None:
        with pytest.raises(CtSnapshotError, match="entry count"):
            load_ct_snapshot_text(
                json.dumps([{"name_value": "a.example.com"}] * 5),
                max_entries=3,
            )
        with pytest.raises(CtSnapshotError, match="total name count"):
            load_ct_snapshot_text(
                json.dumps(
                    [{"name_value": "\n".join(f"h{i}.example.com" for i in range(10))}]
                ),
                max_total_names=5,
            )
        too_many_per_entry = "\n".join(
            f"h{i}.example.com" for i in range(MAX_CT_NAMES_PER_ENTRY + 1)
        )
        with pytest.raises(CtSnapshotError, match="exceeding limit"):
            load_ct_snapshot_text(json.dumps([{"name_value": too_many_per_entry}]))

    def test_json_escaped_bidi_flagged_without_crashing(self) -> None:
        raw = '[{"name_value": "www.example.com\\nevil\\u202e.example.com"}]'
        ct = load_ct_snapshot_text(raw)
        assert ct.names == ("www.example.com",)
        assert ct.rejected_count == 1
        assert "\\u202e" in ct.rejected_names[0].value


class TestDeterministicEnumeration:
    def test_union_dedup_sort_and_scope(self) -> None:
        zone = load_zone_file(FIXTURES / "example_com.zone")
        axfr = load_axfr_file(FIXTURES / "example_com_axfr.txt")
        ct = load_ct_snapshot_file(FIXTURES / "ct_crtsh_example_com.json")

        enum1 = assemble_candidates(
            zone=zone,
            axfr=axfr,
            ct=ct,
            include_pinned_labels=True,
            caller_labels=("Staging", "beta"),
        )
        enum2 = assemble_candidates(
            zone=load_zone_file(FIXTURES / "example_com_reordered.zone"),
            axfr=axfr,
            ct=load_ct_snapshot_file(FIXTURES / "ct_rfc9162_example_com.json"),
            include_pinned_labels=True,
            caller_labels=("beta", "STAGING"),
        )
        assert enum1.to_dict() == enum2.to_dict()
        assert enum1.base_domain == "example.com"
        assert list(enum1.candidates) == sorted(set(enum1.candidates))
        out_of_scope = set(enum1.out_of_scope_names)
        candidates = set(enum1.candidates)
        ct_only = set(enum1.ct_only_names)
        assert {"partner.example.org"} <= out_of_scope
        assert "partner.example.org" not in candidates
        assert {"ct-shadow.example.com"} <= ct_only
        assert {
            "axfr-host.example.com",
            "staging.example.com",
            "beta.example.com",
        } <= candidates
        for lbl in PINNED_CANDIDATE_LABELS:
            assert f"{lbl}.example.com" in candidates

    @pytest.mark.parametrize(
        "bad_labels",
        ["", "a.b", "*.sub", "a" * 64, "bad label", "ok\u202e"],
    )
    def test_invalid_candidate_labels_rejected(self, bad_labels: str) -> None:
        with pytest.raises(EnumerationError):
            parse_candidate_labels_arg(bad_labels)


class TestSafeIoHardening:
    @pytest.mark.parametrize(
        "bad_path",
        [
            "",
            "D:relative.zone",
            "file.zone:ads_stream",
            "dir/file.zone/",
            "dir\\file.zone\\",
            "\\\\server\\share\\file.zone",
            "\\\\.\\NUL",
            "NUL",
            "con.zone",
            "sub/COM1.txt",
            "sub/lpt9",
            "CONIN$",
            "CONOUT$",
            "CLOCK$",
            "aux .zone",
            "con .txt",
            "bad\x00file.zone",
            "bad\u202efile.zone",
            "bad\u200bfile.zone",
            "\ufefffile.zone",
            "bad\u2028file.zone",
            "bad\u2029file.zone",
        ],
    )
    def test_rejects_unsafe_paths(self, bad_path: str) -> None:
        with pytest.raises(SafeIOError):
            validate_safe_path(bad_path, check_symlinks=False)

    @pytest.mark.skipif(os.name != "nt", reason="Windows rooted-without-drive check")
    def test_windows_rooted_without_drive_rejected(self) -> None:
        with pytest.raises(SafeIOError):
            validate_safe_path(
                "\\Windows\\System32\\drivers\\etc\\hosts", check_symlinks=False
            )
        with pytest.raises(SafeIOError):
            validate_safe_path("/etc/passwd", check_symlinks=False)

    @pytest.mark.skipif(os.name != "nt", reason="Windows trailing dot/space check")
    def test_windows_trailing_dot_and_space_components_rejected(
        self, tmp_path: Path
    ) -> None:
        absent = str(tmp_path / "absent.zone")
        with pytest.raises(SafeIOError, match="space or dot"):
            safe_write_bytes(absent + ".", b"x", forbidden_inputs=[absent])
        with pytest.raises(SafeIOError, match="space or dot"):
            safe_write_bytes(absent + " ", b"x", forbidden_inputs=[absent])
        with pytest.raises(SafeIOError, match="space or dot"):
            validate_safe_path("dir./file.zone", check_symlinks=False)
        with pytest.raises(SafeIOError, match="space or dot"):
            validate_safe_path("dir /file.zone", check_symlinks=False)
        assert not (tmp_path / "absent.zone").exists()

    def test_collision_normalization_strips_trailing_dots_and_spaces(
        self, tmp_path: Path
    ) -> None:
        from dns_posture.safe_io import _check_output_collision

        absent = str(tmp_path / "absent.zone")
        with pytest.raises(SafeIOError, match="collides"):
            _check_output_collision(absent + ".", None, [absent])
        with pytest.raises(SafeIOError, match="collides"):
            _check_output_collision(absent + " ", None, [absent])

    def test_rejects_unicode_controls_and_invisible(self) -> None:
        for ch in (
            "\x00",
            "\x07",
            "\x7f",
            "\x85",
            "\u200b",
            "\u202e",
            "\ufeff",
            "\ud800",
            "\u2028",
            "\u2029",
        ):
            with pytest.raises(SafeIOError):
                reject_unsafe_unicode(f"abc{ch}def", allow_newlines_and_tab=True)

    def test_symlink_or_junction_and_win32_lexical_collapse_blocked(
        self, tmp_path: Path
    ) -> None:
        real_dir = tmp_path / "real_dir"
        outside_dir = tmp_path / "outside"
        real_dir.mkdir()
        outside_dir.mkdir()
        target_file = real_dir / "secret.zone"
        outside_file = outside_dir / "escape.zone"
        target_file.write_text("$ORIGIN example.com.\n", encoding="utf-8")
        outside_file.write_text("$ORIGIN example.com.\n", encoding="utf-8")

        link_dir = tmp_path / "junc_dir"
        if not _create_dir_link(link_dir, real_dir):
            pytest.skip("OS refused creating directory junction/symlink")
        try:
            # 1. Direct traversal through junction/symlink
            with pytest.raises(SafeIOError, match="symlink or reparse point"):
                safe_read_bytes(link_dir / "secret.zone", max_bytes=1024)

            # 2. Non-collapsed traversal: junc_dir/../outside/escape.zone
            non_collapsed = (
                str(link_dir)
                + os.sep
                + ".."
                + os.sep
                + "outside"
                + os.sep
                + "escape.zone"
            )
            with pytest.raises(SafeIOError, match="symlink or reparse point"):
                safe_read_bytes(non_collapsed, max_bytes=1024)

            # 3. Win32 lexical-collapse traversal: no_such_dir/../junc_dir/secret.zone
            lexical_collapse = (
                str(tmp_path)
                + os.sep
                + "no_such_dir"
                + os.sep
                + ".."
                + os.sep
                + "junc_dir"
                + os.sep
                + "secret.zone"
            )
            with pytest.raises(SafeIOError, match="symlink or reparse point"):
                safe_read_bytes(lexical_collapse, max_bytes=1024)
        finally:
            _remove_dir_link(link_dir)

    def test_size_cap_enforced(self, tmp_path: Path) -> None:
        big = tmp_path / "big.zone"
        big.write_bytes(b"A" * 2048)
        with pytest.raises(SafeIOError, match="exceeds maximum size"):
            safe_read_bytes(big, max_bytes=1024)

    def test_atomic_write_collision_and_mode_preservation(self, tmp_path: Path) -> None:
        inp = tmp_path / "input.zone"
        inp.write_bytes(b"$ORIGIN example.com.\n")

        # Direct collision
        with pytest.raises(SafeIOError, match="collides"):
            safe_write_bytes(inp, b"overwrite", forbidden_inputs=[inp])

        # Case-insensitive collision on Windows
        if os.name == "nt":
            with pytest.raises(SafeIOError, match="collides"):
                safe_write_bytes(
                    tmp_path / "INPUT.ZONE", b"overwrite", forbidden_inputs=[inp]
                )

        # Hardlink collision via samestat
        hard = tmp_path / "alias.zone"
        try:
            os.link(inp, hard)
        except OSError:
            hard = None  # type: ignore[assignment]
        if hard is not None:
            with pytest.raises(SafeIOError, match="same file"):
                safe_write_bytes(hard, b"overwrite", forbidden_inputs=[inp])

        # Atomic write succeeds and preserves POSIX mode
        out = tmp_path / "nested" / "result.json"
        safe_write_bytes(out, b'{"ok":true}\n', forbidden_inputs=[inp])
        assert out.read_bytes() == b'{"ok":true}\n'

        if os.name != "nt":
            os.chmod(out, 0o1640)
            safe_write_bytes(out, b'{"ok":2}\n', forbidden_inputs=[inp])
            assert stat.S_IMODE(os.lstat(out).st_mode) == 0o640

    def test_r1_regression_checks_zone_ct_and_enumeration(self) -> None:
        # Bare wildcard '*' must enforce 253-char FQDN limit against $ORIGIN
        # 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 chars
        origin_253 = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])
        assert len(origin_253) == 253
        with pytest.raises(ZoneParseError, match="253"):
            parse_zone_text(f"$ORIGIN {origin_253}.\n* IN A 192.0.2.1\n")

        # Falsy CT timestamps and duplicate timestamp fields must fail closed
        for bad_ts in ('""', "false", "0", "[]"):
            with pytest.raises(CtSnapshotError):
                load_ct_snapshot_text(
                    f'{{"snapshot_timestamp": {bad_ts}, "entries": []}}'
                )
            with pytest.raises(CtSnapshotError):
                load_ct_snapshot_text(f'{{"captured_at": {bad_ts}, "entries": []}}')
        with pytest.raises(CtSnapshotError, match="only one"):
            load_ct_snapshot_text(
                '{"snapshot_timestamp": "2026-12-29T00:00:00Z", '
                '"captured_at": "2026-12-29T00:00:00Z", "entries": []}'
            )

        # Unsafe Unicode inside CT 'source' must fail closed
        for bad_source in ('"ct\\u202elog"', '"ct\\u200blog"', '"ct\\u0000log"'):
            with pytest.raises(CtSnapshotError):
                load_ct_snapshot_text(f'{{"source": {bad_source}, "entries": []}}')

        # caller_labels must be validated/rejected even without base_domain
        with pytest.raises(EnumerationError):
            assemble_candidates(caller_labels=("bad.label",))
        with pytest.raises(EnumerationError, match="base domain"):
            assemble_candidates(caller_labels=("staging",))


class TestCliScan:
    def test_scan_zone_and_ct_byte_identical_offline(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _deny_socket(*args: object, **kwargs: object) -> None:
            raise AssertionError("dpc scan MUST NOT open network sockets")

        monkeypatch.setattr(socket, "socket", _deny_socket)

        class _FailLive:
            def __init__(self, *args: object, **kwargs: object) -> None:
                raise AssertionError("dpc scan MUST NOT instantiate LiveResolver")

        monkeypatch.setattr(cli, "LiveResolver", _FailLive)

        code1, out1 = _run_cli(
            [
                "scan",
                "--zone",
                str(FIXTURES / "example_com.zone"),
                "--ct",
                str(FIXTURES / "ct_crtsh_example_com.json"),
                "--json",
                "--ingested-at",
                "2026-12-29T12:00:00Z",
            ],
            monkeypatch,
        )
        code2, out2 = _run_cli(
            [
                "scan",
                "--zone",
                str(FIXTURES / "example_com_reordered.zone"),
                "--ct",
                str(FIXTURES / "ct_rfc9162_example_com.json"),
                "--json",
                "--ingested-at",
                "2026-12-29T12:00:00Z",
            ],
            monkeypatch,
        )
        assert code1 == code2
        assert code1 in (0, 1)
        assert b"\r\n" not in out1
        assert out1.endswith(b"\n")

        data1 = json.loads(out1.decode("utf-8"))
        data2 = json.loads(out2.decode("utf-8"))
        assert validate_envelope(data1) == []
        assert validate_envelope(data2) == []
        assert data1["ext_dns_mode"] == "scan-offline"
        assert data1["ext_dns_enumeration"] == data2["ext_dns_enumeration"]
        assert data1["ext_dns_zone"] == data2["ext_dns_zone"]
        assert data1["ext_dns_evaluations"] == data2["ext_dns_evaluations"]
        assert data1["findings"] == data2["findings"]

        # Same zone + same CT input gives strictly byte-identical output
        code3, out3 = _run_cli(
            [
                "scan",
                "--zone",
                str(FIXTURES / "example_com.zone"),
                "--ct",
                str(FIXTURES / "ct_crtsh_example_com.json"),
                "--json",
                "--ingested-at",
                "2026-12-29T12:00:00Z",
            ],
            monkeypatch,
        )
        assert code3 == code1
        assert out3 == out1

    def test_scan_ct_only_exits_0_and_lists_candidates(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        code, raw = _run_cli(
            [
                "scan",
                "--ct",
                str(FIXTURES / "ct_rfc9162_example_com.json"),
                "--no-pinned-labels",
                "--json",
            ],
            monkeypatch,
        )
        assert code == 0
        data = json.loads(raw.decode("utf-8"))
        assert validate_envelope(data) == []
        assert data["ext_dns_enumeration"]["candidates"] == [
            "api.example.com",
            "ct-shadow.example.com",
            "example.com",
            "www.example.com",
            "xn--bcher-kva.example.com",
        ]
        assert data["ext_dns_enumeration"]["out_of_scope_names"] == [
            "partner.example.org"
        ]
        assert all(ev["status"] == "not_in_zone" for ev in data["ext_dns_evaluations"])

    def test_scan_axfr_text_summary_and_out_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        code, raw = _run_cli(
            [
                "scan",
                "--axfr",
                str(FIXTURES / "example_com_axfr.txt"),
                "--no-pinned-labels",
            ],
            monkeypatch,
        )
        assert code in (0, 1)
        assert b"mode=scan-offline" in raw
        assert b"candidates=3" in raw

        out_file = tmp_path / "scan.json"
        code2, stdout2 = _run_cli(
            [
                "scan",
                "--axfr",
                str(FIXTURES / "example_com_axfr.txt"),
                "--no-pinned-labels",
                "--json",
                "--out",
                str(out_file),
            ],
            monkeypatch,
        )
        assert code2 == code
        assert stdout2 == b""
        assert b"\r\n" not in out_file.read_bytes()

    def test_scan_exit_2_on_unsafe_or_invalid_inputs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Missing all inputs
        code, _ = _run_cli(["scan", "--json"], monkeypatch)
        assert code == 2

        # $INCLUDE bomb
        inc = tmp_path / "inc.zone"
        inc.write_text("$ORIGIN example.com.\n$INCLUDE /etc/passwd\n", encoding="utf-8")
        code, _ = _run_cli(["scan", "--zone", str(inc), "--json"], monkeypatch)
        assert code == 2

        # $GENERATE bomb
        gen = tmp_path / "gen.zone"
        gen.write_text(
            "$ORIGIN example.com.\n$GENERATE 1-10000 h-$ A 192.0.2.1\n",
            encoding="utf-8",
        )
        code, _ = _run_cli(["scan", "--zone", str(gen), "--json"], monkeypatch)
        assert code == 2

        # 5000-digit integer JSON bomb (must exit 2, never 1)
        huge_int = tmp_path / "huge_int.json"
        huge_int.write_text(
            '[{"id": ' + ("9" * 5000) + ', "name_value": "example.com"}]',
            encoding="utf-8",
        )
        code, _ = _run_cli(["scan", "--ct", str(huge_int), "--json"], monkeypatch)
        assert code == 2

        # Output collides with input
        zone_file = tmp_path / "ok.zone"
        zone_file.write_text(
            "$ORIGIN example.com.\n@ IN A 192.0.2.1\n", encoding="utf-8"
        )
        code, _ = _run_cli(
            ["scan", "--zone", str(zone_file), "--json", "--out", str(zone_file)],
            monkeypatch,
        )
        assert code == 2

        # Invalid --domain and --candidate-labels
        code, _ = _run_cli(
            ["scan", "--zone", str(zone_file), "--domain", "https://example.com"],
            monkeypatch,
        )
        assert code == 2
        code, _ = _run_cli(
            ["scan", "--zone", str(zone_file), "--candidate-labels", "*.bad"],
            monkeypatch,
        )
        assert code == 2
