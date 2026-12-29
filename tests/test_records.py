"""Unit tests for all 11 dnspython-backed DNS record parsers."""

from __future__ import annotations

import pytest

from dns_posture.records import (
    SUPPORTED_RECORD_TYPES,
    AaaaRecord,
    ARecord,
    CaaRecord,
    DnskeyRecord,
    DsRecord,
    MxRecord,
    Nsec3Record,
    NsecRecord,
    RecordParseError,
    RrsigRecord,
    TlsaRecord,
    TxtRecord,
    parse_rdata_text,
)


def test_supported_record_types_covers_all_eleven() -> None:
    expected = {
        "TXT",
        "MX",
        "A",
        "AAAA",
        "CAA",
        "DS",
        "DNSKEY",
        "RRSIG",
        "NSEC",
        "NSEC3",
        "TLSA",
    }
    assert set(SUPPORTED_RECORD_TYPES) == expected
    assert len(SUPPORTED_RECORD_TYPES) == 11


class TestRecordParsers:
    def test_txt_single_and_concatenated(self) -> None:
        rec = parse_rdata_text("TXT", '"v=spf1 " "include:example.com ~all"')
        assert isinstance(rec, TxtRecord)
        assert rec.strings == ("v=spf1 ", "include:example.com ~all")
        assert rec.value == "v=spf1 include:example.com ~all"
        assert rec.to_dict()["rdtype"] == "TXT"

    def test_mx_normal_and_null_mx(self) -> None:
        normal = parse_rdata_text("MX", "10 MAIL.EXAMPLE.COM.")
        assert isinstance(normal, MxRecord)
        assert normal.preference == 10
        assert normal.exchange == "mail.example.com"
        assert normal.is_null_mx is False
        assert normal.rdata == "10 mail.example.com."

        null_mx = parse_rdata_text("MX", "0 .")
        assert isinstance(null_mx, MxRecord)
        assert null_mx.is_null_mx is True
        assert null_mx.exchange == "."
        assert null_mx.rdata == "0 ."

    def test_a_record_rfc5737(self) -> None:
        rec = parse_rdata_text("A", "203.0.113.5")
        assert isinstance(rec, ARecord)
        assert rec.address == "203.0.113.5"
        assert rec.rdata == "203.0.113.5"

    def test_aaaa_record_compressed_rfc5952(self) -> None:
        rec = parse_rdata_text("AAAA", "2001:0db8:0000:0000::0001")
        assert isinstance(rec, AaaaRecord)
        assert rec.address == "2001:db8::1"
        assert rec.rdata == "2001:db8::1"

    def test_caa_non_critical_and_critical(self) -> None:
        rec = parse_rdata_text("CAA", '0 ISSUE "letsencrypt.org"')
        assert isinstance(rec, CaaRecord)
        assert rec.flags == 0
        assert rec.critical is False
        assert rec.tag == "issue"
        assert rec.value == "letsencrypt.org"
        assert rec.rdata == '0 issue "letsencrypt.org"'

        crit = parse_rdata_text("CAA", '128 issuewild ";"')
        assert isinstance(crit, CaaRecord)
        assert crit.critical is True
        assert crit.tag == "issuewild"
        assert crit.value == ";"

    def test_ds_record(self) -> None:
        digest = "1f987cc6583e92df0890718c42f25dbde21a91c3298271f72b1be5a3017d8941"
        rec = parse_rdata_text("DS", f"2371 13 2 {digest.upper()}")
        assert isinstance(rec, DsRecord)
        assert rec.key_tag == 2371
        assert rec.algorithm == 13
        assert rec.digest_type == 2
        assert rec.digest == digest
        assert rec.rdata == f"2371 13 2 {digest}"

    def test_dnskey_record(self) -> None:
        key = "mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ=="
        rec = parse_rdata_text("DNSKEY", f"257 3 13 {key}")
        assert isinstance(rec, DnskeyRecord)
        assert rec.flags == 257
        assert rec.protocol == 3
        assert rec.algorithm == 13
        assert rec.key == key

    def test_rrsig_record(self) -> None:
        rec = parse_rdata_text(
            "RRSIG",
            "a 13 2 300 20270101000000 20261201000000 2371 EXAMPLE.COM. AQIDBA==",
        )
        assert isinstance(rec, RrsigRecord)
        assert rec.type_covered == "A"
        assert rec.algorithm == 13
        assert rec.labels == 2
        assert rec.original_ttl == 300
        assert rec.key_tag == 2371
        assert rec.signer == "example.com"
        assert rec.signature == "AQIDBA=="

    def test_nsec_record(self) -> None:
        rec = parse_rdata_text("NSEC", "WWW.EXAMPLE.COM. TXT A RRSIG NSEC")
        assert isinstance(rec, NsecRecord)
        assert rec.next_name == "www.example.com"
        assert rec.windows == ("A", "TXT", "RRSIG", "NSEC")

    def test_nsec3_record_with_and_without_salt(self) -> None:
        rec = parse_rdata_text(
            "NSEC3", "1 0 10 AABBCCDD 2V9NS5IJG1G83G6R2P0M0E3K0Q6O2F3J RRSIG A"
        )
        assert isinstance(rec, Nsec3Record)
        assert rec.algorithm == 1
        assert rec.flags == 0
        assert rec.iterations == 10
        assert rec.salt == "aabbccdd"
        assert rec.next_hashed == "2v9ns5ijg1g83g6r2p0m0e3k0q6o2f3j"
        assert rec.windows == ("A", "RRSIG")

        unsalted = parse_rdata_text(
            "NSEC3", "1 0 0 - 2v9ns5ijg1g83g6r2p0m0e3k0q6o2f3j A RRSIG"
        )
        assert isinstance(unsalted, Nsec3Record)
        assert unsalted.salt == "-"

    def test_tlsa_record(self) -> None:
        cert = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        rec = parse_rdata_text("TLSA", f"3 1 1 {cert.upper()}")
        assert isinstance(rec, TlsaRecord)
        assert rec.usage == 3
        assert rec.selector == 1
        assert rec.mtype == 1
        assert rec.cert == cert

    def test_unsupported_type_rejected(self) -> None:
        with pytest.raises(RecordParseError, match="Unsupported record type"):
            parse_rdata_text("PTR", "host.example.com.")

    def test_malformed_rdata_rejected(self) -> None:
        with pytest.raises(RecordParseError, match="Invalid A rdata"):
            parse_rdata_text("A", "not-an-ip")

    def test_caa_non_utf8_and_control_chars_roundtrip_distinctly(self) -> None:
        r1 = parse_rdata_text("CAA", r'0 ISSUE "\255"')
        r2 = parse_rdata_text("CAA", r'0 issue "\254"')
        assert isinstance(r1, CaaRecord)
        assert isinstance(r2, CaaRecord)
        assert r1.rdata == r'0 issue "\255"'
        assert r2.rdata == r'0 issue "\254"'
        assert r1.rdata != r2.rdata

        ctrl = parse_rdata_text("CAA", r'0 issue "a\000b\"c\\d"')
        assert isinstance(ctrl, CaaRecord)
        assert ctrl.rdata == r'0 issue "a\000b\"c\\d"'
        reparsed = parse_rdata_text("CAA", ctrl.rdata)
        assert reparsed.rdata == ctrl.rdata

    @pytest.mark.parametrize(
        ("rdtype", "bad_text"),
        [
            ("A", "192.0.2.1 ; trailing comment"),
            ("A", "192.0.2.1\n192.0.2.2"),
            ("A", "192.0.2.1\r\n"),
            ("A", "192.0.2.1\n; comment"),
            ("TXT", '"hello" ; comment'),
            ("CAA", '128 issuewild ";" ; trailing'),
        ],
    )
    def test_rejects_multiline_and_unquoted_comment_rdata(
        self, rdtype: str, bad_text: str
    ) -> None:
        with pytest.raises(RecordParseError):
            parse_rdata_text(rdtype, bad_text)

    def test_empty_rdata_rejected(self) -> None:
        with pytest.raises(RecordParseError, match="Empty rdata text"):
            parse_rdata_text("TXT", "   ")
