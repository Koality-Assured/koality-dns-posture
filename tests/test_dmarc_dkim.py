"""Unit, fixture, PSL determinism, and CLI integration tests for DMARC (RFC 9989) and DKIM (RFC 6376)."""

from __future__ import annotations

import hashlib
import io
import json
import socket
from pathlib import Path

import pytest

from dns_posture import cli, dkim, dmarc, spf
from dns_posture.capture import load_capture_file, load_capture_text
from dns_posture.envelope import build_envelope, validate_envelope
from dns_posture.resolver import CaptureResolver

FIXTURES = Path(__file__).parent / "fixtures"
REPO_ROOT = Path(__file__).resolve().parents[1]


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


def _capture_resolver(responses: list[dict[str, object]]) -> CaptureResolver:
    raw = json.dumps({"schema_version": "1", "responses": responses})
    return CaptureResolver(load_capture_text(raw))


class TestPslDeterminism:
    def test_psl_snapshot_version_and_sha256_pinned(self) -> None:
        psl = dmarc.load_psl_snapshot()
        raw_text = (
            (REPO_ROOT / "data" / "public_suffix_list.dat")
            .read_text(encoding="utf-8")
            .replace("\r\n", "\n")
        )
        expected_sha = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
        assert psl.version == "koality-psl-minimal-2026-12-28"
        assert psl.sha256 == expected_sha
        assert psl.rule_count >= 40
        meta = psl.metadata()
        assert meta["sha256"] == expected_sha
        assert meta["version"] == psl.version

    @pytest.mark.parametrize(
        ("domain", "expected_org"),
        [
            ("example.com", "example.com"),
            ("mail.example.com", "example.com"),
            ("a.b.mail.example.co.uk", "example.co.uk"),
            ("sub.org.example", "org.example"),
            ("a.b.example.ck", "b.example.ck"),  # wildcard *.ck -> 2-label suffix
            ("www.ck", "www.ck"),  # exception !www.ck -> public suffix ck
            ("sub.www.ck", "www.ck"),
            ("sub.unknown.zz", "unknown.zz"),  # implicit * fallback
        ],
    )
    def test_organizational_domain_resolution(
        self, domain: str, expected_org: str
    ) -> None:
        assert dmarc.get_organizational_domain(domain) == expected_org


class TestDmarcEvaluator:
    def test_p_none_fixture_appendix_b(self) -> None:
        cap = load_capture_file(FIXTURES / "dmarc_p_none.json")
        res = dmarc.evaluate("monitor.example", CaptureResolver(cap))
        assert res.status == "valid"
        assert res.effective_policy == "none"
        assert res.policy_grade == "none"
        rule_ids = {f["rule_id"] for f in res.findings}
        assert dmarc.RULE_POLICY_NONE in rule_ids
        assert dmarc.RULE_ALIGNMENT_RELAXED in rule_ids
        assert dmarc.RULE_MISSING_RUA not in rule_ids
        assert validate_envelope(build_envelope(findings=list(res.findings))) == []

    def test_p_reject_strict_clean(self) -> None:
        cap = load_capture_file(FIXTURES / "dmarc_p_reject.json")
        res = dmarc.evaluate("reject.example", CaptureResolver(cap))
        assert res.status == "valid"
        assert res.effective_policy == "reject"
        assert res.policy_grade == "reject"
        assert res.findings == ()

    def test_legacy_pct_rf_ri_test_mode_and_unknown_tag(self) -> None:
        cap = load_capture_file(FIXTURES / "dmarc_legacy_pct.json")
        res = dmarc.evaluate("legacy.example", CaptureResolver(cap))
        assert res.status == "valid"
        assert res.effective_policy == "quarantine"
        assert res.policy_grade == "none"  # stepped down by RFC 9989 t=y
        rule_ids = {f["rule_id"] for f in res.findings}
        assert dmarc.RULE_LEGACY_PCT in rule_ids
        assert dmarc.RULE_LEGACY_TAG in rule_ids
        assert dmarc.RULE_TEST_MODE in rule_ids
        assert dmarc.RULE_UNKNOWN_TAG in rule_ids
        assert dmarc.RULE_POLICY_QUARANTINE in rule_ids

    def test_organizational_domain_fallback_uses_sp(self) -> None:
        cap = load_capture_file(FIXTURES / "dmarc_org_fallback.json")
        res = dmarc.evaluate("mail.org.example", CaptureResolver(cap))
        assert res.status == "valid"
        assert res.used_org_fallback is True
        assert res.organizational_domain == "org.example"
        assert res.policy_source == "_dmarc.org.example"
        assert res.effective_policy == "reject"
        assert res.policy_grade == "reject"
        rule_ids = [f["rule_id"] for f in res.findings]
        assert rule_ids == [dmarc.RULE_ORG_DOMAIN_FALLBACK]

    def test_multiple_dmarc_records_invalid(self) -> None:
        cap = load_capture_file(FIXTURES / "dmarc_multiple_records.json")
        res = dmarc.evaluate("multi-dmarc.example", CaptureResolver(cap))
        assert res.status == "invalid"
        assert res.policy_grade == "invalid"
        assert [f["rule_id"] for f in res.findings] == [dmarc.RULE_MULTIPLE_RECORDS]

    def test_missing_dmarc_record(self) -> None:
        resolver = _capture_resolver([])
        res = dmarc.evaluate("missing.example", resolver)
        assert res.status == "none"
        assert res.policy_grade == "missing"
        assert [f["rule_id"] for f in res.findings] == [dmarc.RULE_MISSING]

    def test_multistring_concat_and_syntax_edge_cases(self) -> None:
        resolver = _capture_resolver(
            [
                {
                    "name": "_dmarc.concat.example",
                    "rdtype": "TXT",
                    "records": [
                        '"v=DMARC1; p=reject; " "sp=none; np=none; adkim=s; aspf=s; '
                        'psd=y; fo=0:1:bad; rua=https://bad.example; ruf=mailto:no-at"'
                    ],
                }
            ]
        )
        res = dmarc.evaluate("concat.example", resolver)
        assert res.status == "invalid"
        rule_ids = {f["rule_id"] for f in res.findings}
        assert dmarc.RULE_SUBDOMAIN_POLICY_WEAK in rule_ids
        assert dmarc.RULE_PSD_FLAG in rule_ids
        assert dmarc.RULE_SYNTAX_ERROR in rule_ids
        assert dmarc.RULE_INVALID_URI in rule_ids

    def test_duplicate_tag_and_case_mismatch_version(self) -> None:
        dup_res = dmarc.evaluate(
            "dup.example",
            _capture_resolver(
                [
                    {
                        "name": "_dmarc.dup.example",
                        "rdtype": "TXT",
                        "records": ['"v=DMARC1; p=reject; p=none; adkim=s; aspf=s"'],
                    }
                ]
            ),
        )
        assert dup_res.status == "invalid"
        assert dmarc.RULE_SYNTAX_ERROR in {f["rule_id"] for f in dup_res.findings}

        case_res = dmarc.evaluate(
            "case.example",
            _capture_resolver(
                [
                    {
                        "name": "_dmarc.case.example",
                        "rdtype": "TXT",
                        "records": ['"v=dmarc1; p=reject"'],
                    }
                ]
            ),
        )
        assert case_res.status == "invalid"
        assert dmarc.RULE_SYNTAX_ERROR in {f["rule_id"] for f in case_res.findings}

    def test_servfail_returns_temperror(self) -> None:
        res = dmarc.evaluate(
            "temp.example",
            _capture_resolver(
                [
                    {
                        "name": "_dmarc.temp.example",
                        "rdtype": "TXT",
                        "rcode": "SERVFAIL",
                        "records": [],
                    }
                ]
            ),
        )
        assert res.status == "temperror"
        assert [f["rule_id"] for f in res.findings] == [dmarc.RULE_LOOKUP_ERROR]


class TestDkimEvaluator:
    def test_dkim_selectors_fixture(self) -> None:
        cap = load_capture_file(FIXTURES / "dkim_selectors_capture.json")
        res = dkim.evaluate("dkim.example", CaptureResolver(cap))
        assert res.discovery_mode == "bounded"
        assert res.coverage_status == "unverified"
        assert set(dkim.DEFAULT_SEED_SELECTORS).issubset(set(res.selectors_checked))
        assert "selector1" in res.active_selectors
        assert "k1" in res.active_selectors
        assert "google" in res.active_selectors  # multi-string TXT concat
        assert "default" in res.revoked_selectors
        assert "s1" in res.invalid_selectors

        by_sel = {item.selector: item for item in res.selector_results}
        assert by_sel["selector1"].key_bits == 2048
        assert by_sel["k1"].key_type == "ed25519"
        assert by_sel["k1"].key_bits == 256
        assert by_sel["s2"].key_bits == 512

        rule_ids = {f["rule_id"] for f in res.findings}
        assert dkim.RULE_REVOKED_KEY in rule_ids
        assert dkim.RULE_INVALID_KEY in rule_ids
        assert dkim.RULE_WEAK_KEY in rule_ids
        assert dkim.RULE_WEAK_HASH in rule_ids
        assert dkim.RULE_TEST_MODE in rule_ids
        assert dkim.RULE_NO_ACTIVE_SELECTOR not in rule_ids
        assert validate_envelope(build_envelope(findings=list(res.findings))) == []

    def test_bounded_unverified_when_no_selectors_found(self) -> None:
        res = dkim.evaluate("empty.example", _capture_resolver([]))
        assert res.discovery_mode == "bounded"
        assert res.coverage_status == "unverified"
        assert res.active_selectors == ()
        assert [f["rule_id"] for f in res.findings] == [dkim.RULE_NO_ACTIVE_SELECTOR]
        assert "not claimed clean" in res.findings[0]["message"].lower()

    def test_caller_supplied_selector_checked_and_multiple_records(self) -> None:
        resolver = _capture_resolver(
            [
                {
                    "name": "custom2026._domainkey.sel.example",
                    "rdtype": "TXT",
                    "records": [
                        '"v=DKIM1; k=ed25519; p=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="'
                    ],
                },
                {
                    "name": "dup._domainkey.sel.example",
                    "rdtype": "TXT",
                    "records": ['"v=DKIM1; p="', '"v=DKIM1; k=ed25519; p="'],
                },
            ]
        )
        res = dkim.evaluate(
            "sel.example",
            resolver,
            selectors=["custom2026", "dup"],
        )
        assert "custom2026" in res.selectors_checked
        assert "dup" in res.selectors_checked
        assert res.active_selectors == ("custom2026",)
        assert res.invalid_selectors == ("dup",)
        assert dkim.RULE_MULTIPLE_RECORDS in {f["rule_id"] for f in res.findings}

    def test_invalid_selector_label_rejected(self) -> None:
        with pytest.raises(dkim.SelectorError):
            dkim.parse_selector_arg("good,-bad")


class TestSlice2CliIntegration:
    def test_demo_posture_capture_emits_spf_dmarc_dkim_and_is_byte_identical(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _deny_socket(*args: object, **kwargs: object) -> None:
            raise AssertionError("No network calls allowed in replay mode")

        monkeypatch.setattr(socket, "socket", _deny_socket)
        args = [
            "check",
            "example.com",
            "--capture",
            str(FIXTURES / "demo_posture_capture.json"),
            "--json",
        ]
        code1, out1 = _run_cli(args, monkeypatch)
        code2, out2 = _run_cli(args, monkeypatch)
        assert code1 == 1
        assert code2 == 1
        assert out1 == out2
        assert b"\r\n" not in out1
        assert out1.endswith(b"\n")

        envelope = json.loads(out1.decode("utf-8"))
        assert validate_envelope(envelope) == []

        # All three check families present in one Envelope v0 document.
        rule_ids = {f["rule_id"] for f in envelope["findings"]}
        assert spf.RULE_PERMISSIVE_ALL in rule_ids
        assert dmarc.RULE_POLICY_NONE in rule_ids
        assert dmarc.RULE_LEGACY_PCT in rule_ids
        assert dkim.RULE_REVOKED_KEY in rule_ids
        assert dkim.RULE_WEAK_KEY in rule_ids
        assert dkim.RULE_WEAK_HASH in rule_ids

        # Required extensions populated and deterministically shaped.
        assert envelope["ext_dns_spf"]["status"] == "valid"
        assert envelope["ext_dns_dmarc"]["policy_grade"] == "none"
        assert envelope["ext_dns_psl_version"]["version"] == (
            "koality-psl-minimal-2026-12-28"
        )
        assert len(envelope["ext_dns_psl_version"]["sha256"]) == 64
        assert envelope["ext_dns_dkim"]["discovery_mode"] == "bounded"
        assert envelope["ext_dns_dkim"]["coverage_status"] == "unverified"
        assert envelope["ext_dns_dkim_selectors_checked"] == list(
            dkim.DEFAULT_SEED_SELECTORS
        )

    def test_cli_invalid_dkim_selectors_exits_2(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        code, _ = _run_cli(
            [
                "check",
                "example.com",
                "--capture",
                str(FIXTURES / "demo_posture_capture.json"),
                "--dkim-selectors",
                "bad..label",
                "--json",
            ],
            monkeypatch,
        )
        assert code == 2
