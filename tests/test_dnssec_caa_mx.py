"""Unit, RFC fixture, and CLI integration tests for Slice 3 (DNSSEC, CAA, MX hygiene)."""

from __future__ import annotations

import io
import json
import socket
from pathlib import Path

import pytest

from dns_posture import caa, cli, dnssec, mx
from dns_posture.capture import load_capture_file, load_capture_text
from dns_posture.envelope import build_envelope, validate_envelope
from dns_posture.records import CnameRecord, parse_rdata_text
from dns_posture.resolver import CaptureResolver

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


class TestDnssecEvaluator:
    def test_valid_signed_fixture_ecdsap256(self) -> None:
        cap = load_capture_file(FIXTURES / "dnssec_valid_signed.json")
        res = dnssec.evaluate(
            "signed.example",
            CaptureResolver(cap),
            ingested_at="2026-12-28T12:00:00Z",
        )
        assert res.status == "valid"
        assert res.crypto_backend_available is True
        assert res.validity_checked is True
        assert res.ds_matched == 1
        assert res.rrsig_verified == 1
        assert res.rrsig_failed == 0
        assert res.rrsig_unverifiable == 0
        assert res.findings == ()

    def test_weak_algorithm_and_sha1_ds_digest_still_verifies_sig(self) -> None:
        cap = load_capture_file(FIXTURES / "dnssec_weak_alg.json")
        res = dnssec.evaluate(
            "weak.example",
            CaptureResolver(cap),
            ingested_at="2026-12-28T12:00:00Z",
        )
        assert res.status == "valid"
        assert res.ds_matched == 1
        assert res.rrsig_verified == 1
        rule_ids = {f["rule_id"] for f in res.findings}
        assert dnssec.RULE_WEAK_ALGORITHM in rule_ids
        assert dnssec.RULE_WEAK_DS_DIGEST in rule_ids
        assert validate_envelope(build_envelope(findings=list(res.findings))) == []

    def test_corrupted_rrsig_signature_fails(self) -> None:
        cap = load_capture_file(FIXTURES / "dnssec_invalid_sig.json")
        res = dnssec.evaluate(
            "badsig.example",
            CaptureResolver(cap),
            ingested_at="2026-12-28T12:00:00Z",
        )
        assert res.status == "invalid"
        assert res.rrsig_failed == 1
        assert dnssec.RULE_RRSIG_INVALID in {f["rule_id"] for f in res.findings}

    def test_expired_and_not_yet_valid_rrsig_with_explicit_timestamp(self) -> None:
        cap = load_capture_file(FIXTURES / "dnssec_valid_signed.json")
        resolver = CaptureResolver(cap)

        expired = dnssec.evaluate(
            "signed.example", resolver, ingested_at="2027-06-01T00:00:00Z"
        )
        assert expired.status == "invalid"
        assert dnssec.RULE_RRSIG_EXPIRED in {f["rule_id"] for f in expired.findings}

        future = dnssec.evaluate(
            "signed.example", resolver, ingested_at="2026-01-01T00:00:00Z"
        )
        assert future.status == "invalid"
        assert dnssec.RULE_RRSIG_NOT_YET_VALID in {
            f["rule_id"] for f in future.findings
        }

        no_ts = dnssec.evaluate("signed.example", resolver)
        assert no_ts.status == "valid"
        assert no_ts.validity_checked is False
        assert no_ts.rrsig_verified == 1

    def test_missing_dnskey_and_rrsig(self) -> None:
        cap = load_capture_file(FIXTURES / "dnssec_missing_chain.json")
        res = dnssec.evaluate("brokenchain.example", CaptureResolver(cap))
        assert res.status == "invalid"
        rule_ids = {f["rule_id"] for f in res.findings}
        assert dnssec.RULE_MISSING_DNSKEY in rule_ids
        assert dnssec.RULE_MISSING_RRSIG in rule_ids

    def test_ds_mismatch_and_bad_dnskey_flags(self) -> None:
        cap = load_capture_file(FIXTURES / "dnssec_valid_signed.json")
        data = json.loads((FIXTURES / "dnssec_valid_signed.json").read_text("utf-8"))
        for resp in data["responses"]:
            if resp["rdtype"] == "DS":
                parts = resp["records"][0].split()
                parts[-1] = "00" * 32
                resp["records"] = [" ".join(parts)]
            elif resp["rdtype"] == "DNSKEY":
                parts = resp["records"][0].split()
                no_zone_key = " ".join(["0", *parts[1:]])
                bad_proto_key = " ".join(["257", "2", *parts[2:]])
                resp["records"] = [no_zone_key, bad_proto_key]
        resolver = CaptureResolver(load_capture_text(json.dumps(data)))
        res = dnssec.evaluate("signed.example", resolver)
        rule_ids = {f["rule_id"] for f in res.findings}
        assert res.status == "invalid"
        assert dnssec.RULE_DS_MISMATCH in rule_ids
        assert dnssec.RULE_DNSKEY_BAD_PROTOCOL in rule_ids
        assert dnssec.RULE_DNSKEY_ZONE_FLAG_MISSING in rule_ids
        assert cap.domain == "signed.example"

    def test_nsec3_opt_out_high_iterations_and_salt(self) -> None:
        cap = load_capture_file(FIXTURES / "dnssec_nsec3_issues.json")
        res = dnssec.evaluate("nsec3.example", CaptureResolver(cap))
        assert res.status == "valid"
        assert res.nsec3_opt_out is True
        assert res.nsec3_max_iterations == 200
        assert res.nsec3_has_salt is True
        rule_ids = {f["rule_id"] for f in res.findings}
        assert dnssec.RULE_NSEC3_OPT_OUT in rule_ids
        assert dnssec.RULE_NSEC3_HIGH_ITERATIONS in rule_ids
        assert dnssec.RULE_NSEC3_NONEMPTY_SALT in rule_ids
        iter_finding = next(
            f for f in res.findings if f["rule_id"] == dnssec.RULE_NSEC3_HIGH_ITERATIONS
        )
        assert iter_finding["severity"] == "medium"

    def test_nsec3_unknown_hash_alg_and_low_iterations(self) -> None:
        resolver = _capture_resolver(
            [
                {
                    "name": "n3.example",
                    "rdtype": "NSEC3",
                    "records": ["2 0 5 - 2v9ns5ijg1g83g6r2p0m0e3k0q6o2f3j A"],
                }
            ]
        )
        res = dnssec.evaluate("n3.example", resolver)
        rule_ids = {f["rule_id"] for f in res.findings}
        assert dnssec.RULE_NSEC3_UNKNOWN_ALGORITHM in rule_ids
        assert dnssec.RULE_NSEC3_HIGH_ITERATIONS in rule_ids
        iter_finding = next(
            f for f in res.findings if f["rule_id"] == dnssec.RULE_NSEC3_HIGH_ITERATIONS
        )
        assert iter_finding["severity"] == "low"

    def test_unsigned_and_lookup_error(self) -> None:
        empty = dnssec.evaluate("unsigned.example", _capture_resolver([]))
        assert empty.status == "unsigned"
        assert dnssec.RULE_UNSIGNED in {f["rule_id"] for f in empty.findings}

        err = dnssec.evaluate(
            "fail.example",
            _capture_resolver(
                [{"name": "fail.example", "rdtype": "DS", "rcode": "SERVFAIL"}]
            ),
        )
        assert err.status == "temperror"
        assert dnssec.RULE_LOOKUP_ERROR in {f["rule_id"] for f in err.findings}

    def test_missing_crypto_backend_degrades_gracefully(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(dnssec, "_has_crypto_backend", lambda: False)
        cap = load_capture_file(FIXTURES / "dnssec_valid_signed.json")
        res = dnssec.evaluate("signed.example", CaptureResolver(cap))
        assert res.crypto_backend_available is False
        assert res.status == "incomplete"
        assert res.rrsig_unverifiable == 1
        assert dnssec.RULE_RRSIG_UNVERIFIABLE in {f["rule_id"] for f in res.findings}

    def test_invalid_rrsig_window_and_missing_ds(self) -> None:
        resolver = _capture_resolver(
            [
                {
                    "name": "win.example",
                    "rdtype": "RRSIG",
                    "records": [
                        "A 13 2 300 20261201000000 20270101000000 1234 win.example. AQIDBA=="
                    ],
                }
            ]
        )
        res = dnssec.evaluate("win.example", resolver)
        rule_ids = {f["rule_id"] for f in res.findings}
        assert dnssec.RULE_MISSING_DS in rule_ids
        assert dnssec.RULE_MISSING_DNSKEY in rule_ids
        assert dnssec.RULE_RRSIG_INVALID_WINDOW in rule_ids

    def test_ksk_zsk_chain_requires_verified_rrsig_dnskey(self) -> None:
        from datetime import datetime, timezone

        import dns.dnssec
        import dns.name
        import dns.rdata
        import dns.rdataclass
        import dns.rdataset
        import dns.rdatatype
        from cryptography.hazmat.primitives.asymmetric import ec

        domain = "kskzsk.example"
        owner = dns.name.from_text(f"{domain}.")
        ksk_priv = ec.generate_private_key(ec.SECP256R1())
        zsk_priv = ec.generate_private_key(ec.SECP256R1())
        ksk = dns.dnssec.make_dnskey(
            ksk_priv.public_key(), "ECDSAP256SHA256", flags=257
        )
        zsk = dns.dnssec.make_dnskey(
            zsk_priv.public_key(), "ECDSAP256SHA256", flags=256
        )
        ds = dns.dnssec.make_ds(
            owner, ksk, "SHA256", policy=dns.dnssec.allow_all_policy
        )
        inc = int(datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc).timestamp())
        exp = int(datetime(2027, 1, 1, 0, 0, 0, tzinfo=timezone.utc).timestamp())

        a_rdataset = dns.rdataset.Rdataset(dns.rdataclass.IN, dns.rdatatype.A)
        a_rdataset.ttl = 300
        a_rdataset.add(
            dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "192.0.2.50"), 300
        )
        sig_a = dns.dnssec.sign(
            (owner, a_rdataset),
            zsk_priv,
            owner,
            zsk,
            inception=inc,
            expiration=exp,
            origin=owner,
            policy=dns.dnssec.allow_all_policy,
        )

        # Without RRSIG DNSKEY: ZSK is NOT chained to DS -> incomplete, never valid.
        no_dnskey_sig = dnssec.evaluate(
            domain,
            _capture_resolver(
                [
                    {"name": domain, "rdtype": "A", "records": ["192.0.2.50"]},
                    {"name": domain, "rdtype": "DS", "records": [ds.to_text()]},
                    {
                        "name": domain,
                        "rdtype": "DNSKEY",
                        "records": [ksk.to_text(), zsk.to_text()],
                    },
                    {"name": domain, "rdtype": "RRSIG", "records": [sig_a.to_text()]},
                ]
            ),
            ingested_at="2026-12-28T12:00:00Z",
        )
        assert no_dnskey_sig.status == "incomplete"
        assert no_dnskey_sig.rrsig_unverifiable == 1
        assert dnssec.RULE_RRSIG_UNVERIFIABLE in {
            f["rule_id"] for f in no_dnskey_sig.findings
        }

        # With KSK-signed RRSIG DNSKEY: full DS -> KSK -> RRSIG DNSKEY -> ZSK -> RRSIG A chain.
        dk_rdataset = dns.rdataset.Rdataset(dns.rdataclass.IN, dns.rdatatype.DNSKEY)
        dk_rdataset.ttl = 300
        dk_rdataset.add(ksk, 300)
        dk_rdataset.add(zsk, 300)
        sig_dk = dns.dnssec.sign(
            (owner, dk_rdataset),
            ksk_priv,
            owner,
            ksk,
            inception=inc,
            expiration=exp,
            origin=owner,
            policy=dns.dnssec.allow_all_policy,
        )
        chained = dnssec.evaluate(
            domain,
            _capture_resolver(
                [
                    {"name": domain, "rdtype": "A", "records": ["192.0.2.50"]},
                    {"name": domain, "rdtype": "DS", "records": [ds.to_text()]},
                    {
                        "name": domain,
                        "rdtype": "DNSKEY",
                        "records": [ksk.to_text(), zsk.to_text()],
                    },
                    {
                        "name": domain,
                        "rdtype": "RRSIG",
                        "records": [sig_a.to_text(), sig_dk.to_text()],
                    },
                ]
            ),
            ingested_at="2026-12-28T12:00:00Z",
        )
        assert chained.status == "valid"
        assert chained.rrsig_verified == 2
        assert chained.findings == ()

    def test_parent_signed_rrsig_ds_unverifiable_without_parent_dnskey(self) -> None:
        from datetime import datetime, timezone

        import dns.dnssec
        import dns.name
        import dns.rdataclass
        import dns.rdataset
        import dns.rdatatype
        from cryptography.hazmat.primitives.asymmetric import ec

        child = "child.parent.example"
        parent = "parent.example"
        child_owner = dns.name.from_text(f"{child}.")
        parent_owner = dns.name.from_text(f"{parent}.")
        inc = int(datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc).timestamp())
        exp = int(datetime(2027, 1, 1, 0, 0, 0, tzinfo=timezone.utc).timestamp())

        child_priv = ec.generate_private_key(ec.SECP256R1())
        child_dk = dns.dnssec.make_dnskey(
            child_priv.public_key(), "ECDSAP256SHA256", flags=257
        )
        child_ds = dns.dnssec.make_ds(
            child_owner, child_dk, "SHA256", policy=dns.dnssec.allow_all_policy
        )
        parent_priv = ec.generate_private_key(ec.SECP256R1())
        parent_dk = dns.dnssec.make_dnskey(
            parent_priv.public_key(), "ECDSAP256SHA256", flags=257
        )
        ds_rdataset = dns.rdataset.Rdataset(dns.rdataclass.IN, dns.rdatatype.DS)
        ds_rdataset.ttl = 300
        ds_rdataset.add(child_ds, 300)
        sig_ds = dns.dnssec.sign(
            (child_owner, ds_rdataset),
            parent_priv,
            parent_owner,
            parent_dk,
            inception=inc,
            expiration=exp,
            origin=child_owner,
            policy=dns.dnssec.allow_all_policy,
        )

        # Without parent DNSKEY: unverifiable (info), NOT invalid (high)
        without_parent = dnssec.evaluate(
            child,
            _capture_resolver(
                [
                    {"name": child, "rdtype": "DS", "records": [child_ds.to_text()]},
                    {
                        "name": child,
                        "rdtype": "DNSKEY",
                        "records": [child_dk.to_text()],
                    },
                    {"name": child, "rdtype": "RRSIG", "records": [sig_ds.to_text()]},
                ]
            ),
            ingested_at="2026-12-28T12:00:00Z",
        )
        assert without_parent.status == "incomplete"
        rule_ids = {f["rule_id"] for f in without_parent.findings}
        assert dnssec.RULE_RRSIG_INVALID not in rule_ids
        assert dnssec.RULE_RRSIG_UNVERIFIABLE in rule_ids

        # With parent DNSKEY: cryptographically verifies DS signature
        with_parent = dnssec.evaluate(
            child,
            _capture_resolver(
                [
                    {"name": child, "rdtype": "DS", "records": [child_ds.to_text()]},
                    {
                        "name": child,
                        "rdtype": "DNSKEY",
                        "records": [child_dk.to_text()],
                    },
                    {"name": child, "rdtype": "RRSIG", "records": [sig_ds.to_text()]},
                    {
                        "name": parent,
                        "rdtype": "DNSKEY",
                        "records": [parent_dk.to_text()],
                    },
                ]
            ),
            ingested_at="2026-12-28T12:00:00Z",
        )
        assert with_parent.status == "valid"
        assert with_parent.rrsig_verified == 1
        assert with_parent.findings == ()

    def test_nsec3_reserved_flags_and_covered_servfail(self) -> None:
        n3_res = dnssec.evaluate(
            "resflag.example",
            _capture_resolver(
                [
                    {
                        "name": "resflag.example",
                        "rdtype": "NSEC3",
                        "records": ["1 2 0 - 2v9ns5ijg1g83g6r2p0m0e3k0q6o2f3j A"],
                    }
                ]
            ),
        )
        assert dnssec.RULE_NSEC3_RESERVED_FLAGS in {
            f["rule_id"] for f in n3_res.findings
        }

        data = json.loads((FIXTURES / "dnssec_valid_signed.json").read_text("utf-8"))
        for resp in data["responses"]:
            if resp["rdtype"] == "A":
                resp["rcode"] = "SERVFAIL"
                resp["records"] = []
        err_res = dnssec.evaluate(
            "signed.example", CaptureResolver(load_capture_text(json.dumps(data)))
        )
        assert err_res.status == "temperror"
        assert dnssec.RULE_LOOKUP_ERROR in {f["rule_id"] for f in err_res.findings}


class TestCaaEvaluator:
    def test_rfc8659_section_4_3_issuewild_override(self) -> None:
        cap = load_capture_file(FIXTURES / "caa_issuewild_override.json")
        res = caa.evaluate("caa.example", CaptureResolver(cap))
        assert res.status == "valid"
        assert res.relevant_owner == "caa.example"
        assert res.inherited is False
        assert res.non_wildcard_issuance == "denied"
        assert res.non_wildcard_issuers == ()
        assert res.wildcard_issuance == "restricted"
        assert res.wildcard_issuers == ("ca1.example.net",)
        assert res.wildcard_uses_issuewild is True
        assert res.findings == ()

    def test_rfc8659_issuewild_only_leaves_non_wildcard_unrestricted(self) -> None:
        resolver = _capture_resolver(
            [
                {
                    "name": "wild.example",
                    "rdtype": "CAA",
                    "records": ['0 issuewild "ca1.example.net"'],
                }
            ]
        )
        res = caa.evaluate("wild.example", resolver)
        assert res.status == "valid"
        assert res.non_wildcard_issuance == "unrestricted"
        assert res.wildcard_issuance == "restricted"
        assert res.wildcard_issuers == ("ca1.example.net",)
        assert dnssec.RULE_UNSIGNED not in {f["rule_id"] for f in res.findings}
        assert caa.RULE_ISSUEWILD_ONLY in {f["rule_id"] for f in res.findings}

    def test_rfc8659_issue_only_and_issuewild_deny(self) -> None:
        issue_only = caa.evaluate(
            "io.example",
            _capture_resolver(
                [
                    {
                        "name": "io.example",
                        "rdtype": "CAA",
                        "records": ['0 issue "ca.example.net"'],
                    }
                ]
            ),
        )
        assert issue_only.non_wildcard_issuers == ("ca.example.net",)
        assert issue_only.wildcard_issuers == ("ca.example.net",)
        assert issue_only.wildcard_uses_issuewild is False

        deny_wild = caa.evaluate(
            "dw.example",
            _capture_resolver(
                [
                    {
                        "name": "dw.example",
                        "rdtype": "CAA",
                        "records": ['0 issue "ca.example.net"', '128 issuewild ";"'],
                    }
                ]
            ),
        )
        assert deny_wild.non_wildcard_issuance == "restricted"
        assert deny_wild.wildcard_issuance == "denied"
        assert deny_wild.findings == ()

    def test_tree_climbing_to_org_domain_and_stops_before_tld(self) -> None:
        cap = load_capture_file(FIXTURES / "caa_tree_climbing.json")
        res = caa.evaluate("app.team.org.example", CaptureResolver(cap))
        assert res.status == "valid"
        assert res.relevant_owner == "org.example"
        assert res.inherited is True
        assert res.climbed_names == (
            "app.team.org.example",
            "team.org.example",
            "org.example",
        )
        assert res.non_wildcard_issuers == ("letsencrypt.org",)
        assert res.iodef == ("mailto:security@org.example",)
        assert res.findings == ()

        missing = caa.evaluate("sub.missing.example", _capture_resolver([]))
        assert missing.status == "missing"
        assert missing.climbed_names == ("sub.missing.example", "missing.example")
        assert caa.RULE_MISSING in {f["rule_id"] for f in missing.findings}

    def test_unknown_critical_tag_and_reserved_flag_bits(self) -> None:
        cap = load_capture_file(FIXTURES / "caa_unknown_critical.json")
        res = caa.evaluate("crit.example", CaptureResolver(cap))
        assert res.status == "invalid"
        assert res.has_unknown_critical is True
        assert res.non_wildcard_issuance == "blocked_unknown_critical"
        assert res.wildcard_issuance == "blocked_unknown_critical"
        rule_ids = {f["rule_id"] for f in res.findings}
        assert caa.RULE_UNKNOWN_CRITICAL_TAG in rule_ids
        assert caa.RULE_RESERVED_FLAGS in rule_ids

    def test_unknown_non_critical_tag_is_ignored(self) -> None:
        resolver = _capture_resolver(
            [
                {
                    "name": "ok.example",
                    "rdtype": "CAA",
                    "records": [
                        '0 issue "letsencrypt.org"',
                        '0 futuretag "ignored-per-rfc8659"',
                    ],
                }
            ]
        )
        res = caa.evaluate("ok.example", resolver)
        assert res.status == "valid"
        assert res.has_unknown_critical is False
        assert res.findings == ()

    def test_malformed_values_and_non_utf8_rdata_safety(self) -> None:
        resolver = _capture_resolver(
            [
                {
                    "name": "bad.example",
                    "rdtype": "CAA",
                    "records": [
                        r'0 issue "\255"',
                        '0 issue "bad issuer domain"',
                        '0 iodef "ftp://invalid.example/report"',
                        r'0 issuewild "a\000b"',
                    ],
                }
            ]
        )
        res = caa.evaluate("bad.example", resolver)
        assert res.status == "invalid"
        malformed = [
            f for f in res.findings if f["rule_id"] == caa.RULE_MALFORMED_RECORD
        ]
        assert len(malformed) == 4
        assert validate_envelope(build_envelope(findings=list(res.findings))) == []

    def test_lookup_error(self) -> None:
        res = caa.evaluate(
            "err.example",
            _capture_resolver(
                [{"name": "err.example", "rdtype": "CAA", "rcode": "SERVFAIL"}]
            ),
        )
        assert res.status == "temperror"
        assert caa.RULE_LOOKUP_ERROR in {f["rule_id"] for f in res.findings}

    def test_minor_edge_cases_trailing_semi_escaped_backslash_and_empty_mailto(
        self,
    ) -> None:
        ok = caa.evaluate(
            "edge.example",
            _capture_resolver(
                [
                    {
                        "name": "edge.example",
                        "rdtype": "CAA",
                        "records": [
                            '0 issue "ca.example.net;"',
                            '0 issue "ca2.example.net; accounturi=a\\\\000b"',
                        ],
                    }
                ]
            ),
        )
        assert ok.status == "valid"
        assert ok.non_wildcard_issuers == ("ca.example.net", "ca2.example.net")
        assert ok.findings == ()

        bad_mailto = caa.evaluate(
            "mailto.example",
            _capture_resolver(
                [
                    {
                        "name": "mailto.example",
                        "rdtype": "CAA",
                        "records": ['0 iodef "mailto:@"'],
                    }
                ]
            ),
        )
        assert bad_mailto.status == "invalid"
        assert caa.RULE_MALFORMED_RECORD in {f["rule_id"] for f in bad_mailto.findings}


class TestMxHygieneEvaluator:
    def test_cname_record_parser(self) -> None:
        rec = parse_rdata_text("CNAME", "TARGET.EXAMPLE.COM.")
        assert isinstance(rec, CnameRecord)
        assert rec.target == "target.example.com"
        assert rec.rdata == "target.example.com."

    def test_null_mx_valid_and_clean(self) -> None:
        cap = load_capture_file(FIXTURES / "mx_null_valid.json")
        res = mx.evaluate("nullmx.example", CaptureResolver(cap))
        assert res.status == "null_mx"
        assert res.is_null_mx is True
        assert res.spf_allows_senders is False
        assert res.findings == ()

    def test_null_mx_combined_with_other_mx_violates_rfc7505(self) -> None:
        cap = load_capture_file(FIXTURES / "mx_null_with_other.json")
        res = mx.evaluate("nullbad.example", CaptureResolver(cap))
        assert res.status == "invalid"
        assert mx.RULE_NULL_WITH_OTHER_MX in {f["rule_id"] for f in res.findings}

    def test_duplicate_self_pointing_cname_and_loop_fixture(self) -> None:
        cap = load_capture_file(FIXTURES / "mx_hygiene_issues.json")
        res = mx.evaluate("mxbad.example", CaptureResolver(cap))
        assert res.status == "invalid"
        assert res.duplicate_targets == ("mail.mxbad.example",)
        assert res.self_pointing_targets == ("mxbad.example",)
        assert res.cname_targets == ("alias.mxbad.example",)
        assert res.loop_paths == (
            "mxbad.example -> mail.mxbad.example -> mxbad.example",
        )
        rule_ids = {f["rule_id"] for f in res.findings}
        assert mx.RULE_DUPLICATE_TARGET in rule_ids
        assert mx.RULE_SELF_POINTING in rule_ids
        assert mx.RULE_CNAME_TARGET in rule_ids
        assert mx.RULE_LOOP in rule_ids

    def test_cname_loop_detected(self) -> None:
        resolver = _capture_resolver(
            [
                {
                    "name": "cloop.example",
                    "rdtype": "MX",
                    "records": ["10 a.cloop.example."],
                },
                {
                    "name": "a.cloop.example",
                    "rdtype": "CNAME",
                    "records": ["b.cloop.example."],
                },
                {
                    "name": "b.cloop.example",
                    "rdtype": "CNAME",
                    "records": ["a.cloop.example."],
                },
            ]
        )
        res = mx.evaluate("cloop.example", resolver)
        rule_ids = {f["rule_id"] for f in res.findings}
        assert mx.RULE_CNAME_TARGET in rule_ids
        assert mx.RULE_CNAME_LOOP in rule_ids

    def test_invalid_targets_and_equal_preferences(self) -> None:
        resolver = _capture_resolver(
            [
                {
                    "name": "inv.example",
                    "rdtype": "MX",
                    "records": [
                        "10 .",
                        "10 localhost.",
                        "20 192.0.2.1.",
                        "30 mail1.inv.example.",
                        "30 mail2.inv.example.",
                    ],
                }
            ]
        )
        res = mx.evaluate("inv.example", resolver)
        assert res.status == "invalid"
        assert res.duplicate_preferences == (10, 30)
        assert len(res.invalid_targets) == 3
        invalid_findings = [
            f for f in res.findings if f["rule_id"] == mx.RULE_INVALID_TARGET
        ]
        assert len(invalid_findings) == 3

    def test_spf_without_mx_and_null_mx_with_spf_senders(self) -> None:
        cap = load_capture_file(FIXTURES / "mx_spf_without_mx.json")
        res = mx.evaluate("nomx.example", CaptureResolver(cap))
        assert res.status == "missing"
        assert res.spf_allows_senders is True
        assert mx.RULE_SPF_WITHOUT_MX in {f["rule_id"] for f in res.findings}

        null_spf = mx.evaluate(
            "sendonly.example",
            _capture_resolver(
                [
                    {"name": "sendonly.example", "rdtype": "MX", "records": ["0 ."]},
                    {
                        "name": "sendonly.example",
                        "rdtype": "TXT",
                        "records": ['"v=spf1 include:_spf.sendonly.example -all"'],
                    },
                    {
                        "name": "_spf.sendonly.example",
                        "rdtype": "TXT",
                        "records": ['"v=spf1 ip4:192.0.2.0/24 -all"'],
                    },
                ]
            ),
        )
        assert null_spf.status == "null_mx"
        assert null_spf.spf_allows_senders is True
        assert mx.RULE_NULL_WITH_SPF_SENDERS in {
            f["rule_id"] for f in null_spf.findings
        }

    def test_missing_mx_without_spf_and_lookup_error(self) -> None:
        missing = mx.evaluate("no.example", _capture_resolver([]))
        assert missing.status == "missing"
        assert mx.RULE_MISSING in {f["rule_id"] for f in missing.findings}

        err = mx.evaluate(
            "err.example",
            _capture_resolver(
                [{"name": "err.example", "rdtype": "MX", "rcode": "SERVFAIL"}]
            ),
        )
        assert err.status == "temperror"
        assert mx.RULE_LOOKUP_ERROR in {f["rule_id"] for f in err.findings}

    def test_spf_redirect_and_include_to_deny_and_underscore_mx_target(self) -> None:
        redir_deny = mx.evaluate(
            "rdeny.example",
            _capture_resolver(
                [
                    {
                        "name": "rdeny.example",
                        "rdtype": "TXT",
                        "records": ['"v=spf1 redirect=_deny.rdeny.example"'],
                    },
                    {
                        "name": "_deny.rdeny.example",
                        "rdtype": "TXT",
                        "records": ['"v=spf1 -all"'],
                    },
                ]
            ),
        )
        assert redir_deny.spf_allows_senders is False
        assert mx.RULE_SPF_WITHOUT_MX not in {f["rule_id"] for f in redir_deny.findings}

        inc_deny = mx.evaluate(
            "ideny.example",
            _capture_resolver(
                [
                    {
                        "name": "ideny.example",
                        "rdtype": "TXT",
                        "records": ['"v=spf1 include:_deny.ideny.example -all"'],
                    },
                    {
                        "name": "_deny.ideny.example",
                        "rdtype": "TXT",
                        "records": ['"v=spf1 -all"'],
                    },
                ]
            ),
        )
        assert inc_deny.spf_allows_senders is False
        assert mx.RULE_SPF_WITHOUT_MX not in {f["rule_id"] for f in inc_deny.findings}

        bare_soft = mx.evaluate(
            "soft.example",
            _capture_resolver(
                [
                    {
                        "name": "soft.example",
                        "rdtype": "TXT",
                        "records": ['"v=spf1 ~all"'],
                    }
                ]
            ),
        )
        assert bare_soft.spf_allows_senders is False

        underscore = mx.evaluate(
            "us.example",
            _capture_resolver(
                [
                    {
                        "name": "us.example",
                        "rdtype": "MX",
                        "records": ["10 _bad.us.example."],
                    }
                ]
            ),
        )
        assert underscore.status == "invalid"
        assert mx.RULE_INVALID_TARGET in {f["rule_id"] for f in underscore.findings}


class TestSlice3CliIntegration:
    def test_baseline_example_com_remains_clean_and_byte_identical(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _deny_socket(*args: object, **kwargs: object) -> None:
            raise AssertionError("No network calls allowed in replay mode")

        monkeypatch.setattr(socket, "socket", _deny_socket)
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
        envelope = json.loads(out1.decode("utf-8"))
        assert validate_envelope(envelope) == []
        assert envelope["ext_dns_dnssec"]["status"] == "valid"
        assert envelope["ext_dns_dnssec"]["rrsig_verified"] == 1
        assert envelope["ext_dns_caa"]["status"] == "valid"
        assert envelope["ext_dns_caa"]["wildcard_issuance"] == "denied"
        assert envelope["ext_dns_mx"]["status"] == "valid"

    def test_cli_emits_dnssec_caa_mx_findings_deterministically(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _deny_socket(*args: object, **kwargs: object) -> None:
            raise AssertionError("No network calls allowed in replay mode")

        monkeypatch.setattr(socket, "socket", _deny_socket)
        args = [
            "check",
            "mxbad.example",
            "--capture",
            str(FIXTURES / "mx_hygiene_issues.json"),
            "--json",
        ]
        code1, out1 = _run_cli(args, monkeypatch)
        code2, out2 = _run_cli(args, monkeypatch)
        assert code1 == 1
        assert code2 == 1
        assert out1 == out2
        assert b"\r\n" not in out1
        envelope = json.loads(out1.decode("utf-8"))
        assert validate_envelope(envelope) == []
        rule_ids = {f["rule_id"] for f in envelope["findings"]}
        assert mx.RULE_CNAME_TARGET in rule_ids
        assert mx.RULE_LOOP in rule_ids
        assert dnssec.RULE_UNSIGNED in rule_ids
        assert caa.RULE_MISSING in rule_ids
