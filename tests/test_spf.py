"""Unit and fixture integration tests for RFC 7208 SPF validator."""

from __future__ import annotations

import io
import json
import socket
from dataclasses import dataclass
from pathlib import Path

import pytest

from dns_posture import cli, spf
from dns_posture.capture import load_capture_file, load_capture_text
from dns_posture.envelope import build_envelope, validate_envelope
from dns_posture.resolver import CaptureResolver, ResolutionResult, Resolver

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


def _capture_resolver(responses: list[dict[str, object]]) -> CaptureResolver:
    raw = json.dumps({"schema_version": "1", "responses": responses})
    return CaptureResolver(load_capture_text(raw))


@dataclass(frozen=True)
class _SyntheticPtrRecord:
    rdata: str
    rdtype: str = "PTR"


class _PtrAwareResolver(Resolver):
    """Minimal Resolver stub returning PTR records to exercise the 10-PTR sub-limit."""

    def __init__(self, inner: Resolver, ptr_map: dict[str, tuple[str, ...]]) -> None:
        self._inner = inner
        self._ptr_map = ptr_map

    def query(self, name: str, rdtype: str) -> ResolutionResult:
        if rdtype.upper() == "PTR":
            hosts = self._ptr_map.get(name.lower(), ())
            return ResolutionResult(
                name=name.lower(),
                rdtype="PTR",
                rcode="NOERROR" if hosts else "NXDOMAIN",
                records=tuple(_SyntheticPtrRecord(rdata=h) for h in hosts),  # type: ignore[arg-type]
            )
        return self._inner.query(name, rdtype)


class TestSpfRecordSelection:
    def test_case_insensitive_version_and_ignores_non_spf_prefixes(self) -> None:
        resolver = _capture_resolver(
            [
                {
                    "name": "example.com",
                    "rdtype": "TXT",
                    "records": [
                        '"v=spf10 -all"',
                        '" v=spf1 -all"',
                        '"v=spf1-all"',
                        '"v=spf1\\t-all"',
                        '"V=SPF1 -all"',
                        '"example-verification=token"',
                    ],
                }
            ]
        )
        res = spf.validate("example.com", resolver)
        assert res.status == "valid"
        assert res.record == "V=SPF1 -all"
        assert res.findings == ()

    def test_multiple_spf_records_permerror(self) -> None:
        cap = load_capture_file(FIXTURES / "spf_multiple_records.json")
        res = spf.validate("multi.example", CaptureResolver(cap))
        assert res.status == "permerror"
        rule_ids = [f["rule_id"] for f in res.findings]
        assert rule_ids == [spf.RULE_MULTIPLE_RECORDS]
        assert res.findings[0]["severity"] == "high"
        assert validate_envelope(build_envelope(findings=list(res.findings))) == []

    def test_multistring_txt_concatenation_without_spaces(self) -> None:
        cap = load_capture_file(FIXTURES / "spf_multistring_concat.json")
        res = spf.validate("concat.example", CaptureResolver(cap))
        assert res.status == "valid"
        assert res.record == "v=spf1 include:_spf.concat.example -all"
        assert res.dns_lookups == 1
        assert res.void_lookups == 0
        assert res.findings == ()

    def test_missing_spf_record_emits_none_finding(self) -> None:
        resolver = _capture_resolver(
            [{"name": "none.example", "rdtype": "TXT", "records": ['"hello=world"']}]
        )
        res = spf.validate("none.example", resolver)
        assert res.status == "none"
        assert [f["rule_id"] for f in res.findings] == [spf.RULE_MISSING]


class TestSpfFixtures:
    @pytest.mark.parametrize(
        ("fixture", "domain"),
        [
            ("spf_valid_softfail.json", "valid-soft.example"),
            ("spf_valid_hardfail.json", "valid-hard.example"),
            ("spf_multistring_concat.json", "concat.example"),
        ],
    )
    def test_valid_fixtures_clean(self, fixture: str, domain: str) -> None:
        cap = load_capture_file(FIXTURES / fixture)
        res = spf.validate(domain, CaptureResolver(cap))
        assert res.status == "valid"
        assert res.findings == ()

    def test_syntax_error_fixture(self) -> None:
        cap = load_capture_file(FIXTURES / "spf_syntax_error.json")
        res = spf.validate("syntax.example", CaptureResolver(cap))
        assert res.status == "permerror"
        rule_ids = [f["rule_id"] for f in res.findings]
        assert spf.RULE_SYNTAX_ERROR in rule_ids
        assert len(res.findings) >= 5

    def test_lookup_limit_exceeded_fixture(self) -> None:
        cap = load_capture_file(FIXTURES / "spf_too_many_lookups.json")
        res = spf.validate("lookups.example", CaptureResolver(cap))
        assert res.status == "permerror"
        assert res.dns_lookups == 11
        assert [f["rule_id"] for f in res.findings] == [spf.RULE_LOOKUP_LIMIT_EXCEEDED]

    def test_include_cycle_fixture(self) -> None:
        cap = load_capture_file(FIXTURES / "spf_include_cycle.json")
        res = spf.validate("cycle.example", CaptureResolver(cap))
        assert res.status == "permerror"
        assert [f["rule_id"] for f in res.findings] == [spf.RULE_INCLUDE_CYCLE]
        assert (
            "cycle.example -> b.cycle.example -> cycle.example"
            in (res.findings[0]["message"])
        )

    def test_dangling_include_fixture(self) -> None:
        cap = load_capture_file(FIXTURES / "spf_dangling_include.json")
        res = spf.validate("dangling.example", CaptureResolver(cap))
        assert res.status == "permerror"
        rule_ids = [f["rule_id"] for f in res.findings]
        assert spf.RULE_DANGLING_INCLUDE in rule_ids
        assert res.void_lookups == 1

    def test_permissive_plus_all_fixture(self) -> None:
        cap = load_capture_file(FIXTURES / "spf_permissive_plus_all.json")
        res = spf.validate("permissive.example", CaptureResolver(cap))
        assert res.status == "valid"
        assert len(res.findings) == 1
        assert res.findings[0]["rule_id"] == spf.RULE_PERMISSIVE_ALL
        assert res.findings[0]["severity"] == "high"

    def test_deprecated_ptr_fixture(self) -> None:
        cap = load_capture_file(FIXTURES / "spf_deprecated_ptr.json")
        res = spf.validate("ptr.example", CaptureResolver(cap))
        assert res.status == "valid"
        assert len(res.findings) == 1
        assert res.findings[0]["rule_id"] == spf.RULE_DEPRECATED_PTR
        assert res.findings[0]["severity"] == "low"

    def test_macros_fixture_valid_invalid_and_message_context(self) -> None:
        cap = load_capture_file(FIXTURES / "spf_macros.json")
        res = spf.validate("macro.example", CaptureResolver(cap))
        assert res.status == "permerror"
        rule_ids = {f["rule_id"] for f in res.findings}
        assert spf.RULE_MACRO_SYNTAX_ERROR in rule_ids
        assert spf.RULE_MACRO_MESSAGE_CONTEXT in rule_ids
        # %{d} expanded deterministically to _spf.macro.example and was visited!
        assert "_spf.macro.example" in res.visited_domains
        # Message-context macros reported explicitly instead of guessed.
        msg_tokens = " ".join(
            f["message"]
            for f in res.findings
            if f["rule_id"] == spf.RULE_MACRO_MESSAGE_CONTEXT
        )
        assert "%{ir}" in msg_tokens
        assert "%{l1r+-}" in msg_tokens
        assert "%{s}" in msg_tokens
        # Invalid macros flagged: %{z}, %{d0}, %{c} (exp-only letter in domain-spec)
        syntax_msgs = " ".join(
            f["message"]
            for f in res.findings
            if f["rule_id"] == spf.RULE_MACRO_SYNTAX_ERROR
        )
        assert "%{z}" in syntax_msgs
        assert "%{d0}" in syntax_msgs
        assert "%{c}" in syntax_msgs


class TestSpfEdgeCases:
    def test_neutral_question_all_and_bare_all(self) -> None:
        r_q = _capture_resolver(
            [
                {
                    "name": "q.example",
                    "rdtype": "TXT",
                    "records": ['"v=spf1 ip4:192.0.2.1 ?all"'],
                }
            ]
        )
        res_q = spf.validate("q.example", r_q)
        assert len(res_q.findings) == 1
        assert res_q.findings[0]["rule_id"] == spf.RULE_PERMISSIVE_ALL
        assert res_q.findings[0]["severity"] == "medium"

        r_bare = _capture_resolver(
            [
                {
                    "name": "bare.example",
                    "rdtype": "TXT",
                    "records": ['"v=spf1 all"'],
                }
            ]
        )
        res_bare = spf.validate("bare.example", r_bare)
        assert len(res_bare.findings) == 1
        assert res_bare.findings[0]["rule_id"] == spf.RULE_PERMISSIVE_ALL
        assert res_bare.findings[0]["severity"] == "high"

    def test_mx_and_ptr_sublimits(self) -> None:
        mx_records = [f"{i * 10} mail{i}.mx.example." for i in range(1, 12)]
        resolver = _capture_resolver(
            [
                {
                    "name": "mx.example",
                    "rdtype": "TXT",
                    "records": ['"v=spf1 mx ptr:mx.example -all"'],
                },
                {
                    "name": "mx.example",
                    "rdtype": "MX",
                    "records": mx_records,
                },
            ]
        )
        ptr_hosts = tuple(f"h{i}.mx.example." for i in range(1, 12))
        res = spf.validate(
            "mx.example",
            _PtrAwareResolver(resolver, {"mx.example": ptr_hosts}),
        )
        assert res.status == "permerror"
        assert res.max_mx_count == 11
        assert res.max_ptr_count == 11
        rule_ids = {f["rule_id"] for f in res.findings}
        assert spf.RULE_MX_SUBLIMIT_EXCEEDED in rule_ids
        assert spf.RULE_PTR_SUBLIMIT_EXCEEDED in rule_ids
        assert spf.RULE_DEPRECATED_PTR in rule_ids

    def test_void_lookup_limit_warns_above_two(self) -> None:
        resolver = _capture_resolver(
            [
                {
                    "name": "void.example",
                    "rdtype": "TXT",
                    "records": [
                        '"v=spf1 a:n1.void.example exists:n2.void.example mx:n3.void.example -all"'
                    ],
                },
                {
                    "name": "n1.void.example",
                    "rdtype": "A",
                    "rcode": "NXDOMAIN",
                    "records": [],
                },
                {
                    "name": "n2.void.example",
                    "rdtype": "A",
                    "rcode": "NOERROR",
                    "records": [],
                },
                {
                    "name": "n3.void.example",
                    "rdtype": "MX",
                    "rcode": "NXDOMAIN",
                    "records": [],
                },
            ]
        )
        res = spf.validate("void.example", resolver)
        assert res.dns_lookups == 3
        assert res.void_lookups == 3
        assert [f["rule_id"] for f in res.findings] == [spf.RULE_VOID_LOOKUP_LIMIT]

    def test_valid_macro_escapes_and_domain_transforms(self) -> None:
        resolver = _capture_resolver(
            [
                {
                    "name": "sub.example.com",
                    "rdtype": "TXT",
                    "records": ['"v=spf1 include:_spf.%{d2} custom=a%%b%_c%-d -all"'],
                },
                {
                    "name": "_spf.example.com",
                    "rdtype": "TXT",
                    "records": ['"v=spf1 ip4:192.0.2.0/24 ~all"'],
                },
            ]
        )
        res = spf.validate("sub.example.com", resolver)
        assert res.status == "valid"
        assert res.findings == ()
        assert "_spf.example.com" in res.visited_domains

    def test_redirect_with_all_and_duplicate_exp(self) -> None:
        resolver = _capture_resolver(
            [
                {
                    "name": "redir.example",
                    "rdtype": "TXT",
                    "records": [
                        '"v=spf1 redirect=other.example exp=e1.example exp=e2.example -all"'
                    ],
                }
            ]
        )
        res = spf.validate("redir.example", resolver)
        rule_ids = {f["rule_id"] for f in res.findings}
        assert spf.RULE_REDIRECT_WITH_ALL in rule_ids
        assert spf.RULE_SYNTAX_ERROR in rule_ids
        # redirect is ignored when `all` is present, so other.example is NOT visited.
        assert "other.example" not in res.visited_domains

    def test_exp_does_not_count_toward_lookup_limit(self) -> None:
        left = " ".join(f"include:i{i}.exp.example" for i in range(1, 6))
        right = " ".join(f"include:i{i}.exp.example" for i in range(6, 11))
        responses: list[dict[str, object]] = [
            {
                "name": "exp.example",
                "rdtype": "TXT",
                "records": [f'"v=spf1 {left} " "{right} exp=explain.exp.example -all"'],
            }
        ]
        for i in range(1, 11):
            responses.append(
                {
                    "name": f"i{i}.exp.example",
                    "rdtype": "TXT",
                    "records": [f'"v=spf1 ip4:192.0.2.{i} ~all"'],
                }
            )
        res = spf.validate("exp.example", _capture_resolver(responses))
        assert res.status == "valid"
        assert res.dns_lookups == 10
        assert res.findings == ()

    def test_diamond_include_counts_each_evaluation_without_false_cycle(self) -> None:
        resolver = _capture_resolver(
            [
                {
                    "name": "diamond.example",
                    "rdtype": "TXT",
                    "records": [
                        '"v=spf1 include:left.diamond.example include:right.diamond.example -all"'
                    ],
                },
                {
                    "name": "left.diamond.example",
                    "rdtype": "TXT",
                    "records": ['"v=spf1 include:shared.diamond.example ~all"'],
                },
                {
                    "name": "right.diamond.example",
                    "rdtype": "TXT",
                    "records": ['"v=spf1 include:shared.diamond.example ~all"'],
                },
                {
                    "name": "shared.diamond.example",
                    "rdtype": "TXT",
                    "records": ['"v=spf1 ip4:192.0.2.5 ~all"'],
                },
            ]
        )
        res = spf.validate("diamond.example", resolver)
        assert res.status == "valid"
        assert res.dns_lookups == 4
        assert res.findings == ()

    def test_servfail_returns_temperror_finding(self) -> None:
        resolver = _capture_resolver(
            [
                {
                    "name": "temp.example",
                    "rdtype": "TXT",
                    "rcode": "SERVFAIL",
                    "records": [],
                }
            ]
        )
        res = spf.validate("temp.example", resolver)
        assert res.status == "temperror"
        assert [f["rule_id"] for f in res.findings] == [spf.RULE_LOOKUP_ERROR]

    @pytest.mark.parametrize(
        "bad_record",
        [
            '"v=spf1 ip4:192.000.002.1 -all"',
            '"v=spf1 ip4:192.0.2.1/08 -all"',
            '"v=spf1 ip6:2001:db8::1/08 -all"',
            '"v=spf1 ip6:2001:db8::1%eth0 -all"',
            '"v=spf1 a:example.com/08 -all"',
            '"v=spf1 a:example.com//129 -all"',
            '"v=spf1 include:192.0.2.1 -all"',
            '"v=spf1 include:localhost -all"',
            '"v=spf1 ptr/24 -all"',
            '"v=spf1 all:extra -all"',
            '"v=spf1 1badmod=val -all"',
            '"v=spf1 include:a.example%{ -all"',
            '"v=spf1 include:a.example%x -all"',
            '"v=spf1 exists:%{dr2}.example.com -all"',
            '"v=spf1 exists:%{d!}.example.com -all"',
            '"v=spf1 -all\\t"',
        ],
    )
    def test_strict_abnf_rejects_invalid_terms(self, bad_record: str) -> None:
        resolver = _capture_resolver(
            [{"name": "bad.example", "rdtype": "TXT", "records": [bad_record]}]
        )
        res = spf.validate("bad.example", resolver)
        assert res.status == "permerror"
        assert any(
            f["rule_id"] in (spf.RULE_SYNTAX_ERROR, spf.RULE_MACRO_SYNTAX_ERROR)
            for f in res.findings
        )

    @pytest.mark.parametrize(
        "bad_record",
        [
            '"v=spf1 include:localhost -all"',
            '"v=spf1 include:192.0.2.1 -all"',
            '"v=spf1 redirect=localhost"',
        ],
    )
    def test_non_macro_domain_spec_errors_emit_syntax_error_only(
        self, bad_record: str
    ) -> None:
        resolver = _capture_resolver(
            [{"name": "domerr.example", "rdtype": "TXT", "records": [bad_record]}]
        )
        res = spf.validate("domerr.example", resolver)
        assert res.status == "permerror"
        rule_ids = {f["rule_id"] for f in res.findings}
        assert spf.RULE_SYNTAX_ERROR in rule_ids
        assert spf.RULE_MACRO_SYNTAX_ERROR not in rule_ids


class TestSpfCliIntegration:
    def test_cli_emits_envelope_findings_exit_1_and_deterministic_bytes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _deny_socket(*args: object, **kwargs: object) -> None:
            raise AssertionError("No network calls allowed in capture replay mode")

        monkeypatch.setattr(socket, "socket", _deny_socket)
        args = [
            "check",
            "lookups.example",
            "--capture",
            str(FIXTURES / "spf_too_many_lookups.json"),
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
        assert envelope["ext_dns_spf"]["dns_lookups"] == 11
        assert envelope["ext_dns_spf"]["status"] == "permerror"
        assert spf.RULE_LOOKUP_LIMIT_EXCEEDED in {
            f["rule_id"] for f in envelope["findings"]
        }

    def test_cli_valid_spf_exit_0(self, monkeypatch: pytest.MonkeyPatch) -> None:
        code, raw = _run_cli(
            [
                "check",
                "valid-soft.example",
                "--capture",
                str(FIXTURES / "spf_valid_softfail.json"),
                "--json",
            ],
            monkeypatch,
        )
        assert code == 0
        envelope = json.loads(raw.decode("utf-8"))
        assert validate_envelope(envelope) == []
        assert envelope["findings"] == []
        assert envelope["ext_dns_spf"]["status"] == "valid"
        assert envelope["ext_dns_spf"]["dns_lookups"] == 3
