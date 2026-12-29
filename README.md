<div align="center">

![Koality DNS Posture Banner](assets/koality-dns-posture-banner.svg)

# Koality DNS Posture

<p align="center">
  <img src="assets/koality-dns-posture-logo.svg" alt="Koality DNS Posture Logo" width="128" height="128" />
</p>

**Deterministic read-only DNS and email-authentication posture checker.**

[![CI](https://github.com/Koality-Assured/koality-dns-posture/actions/workflows/ci.yml/badge.svg)](https://github.com/Koality-Assured/koality-dns-posture/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](pyproject.toml)
[![Domain: Security](https://img.shields.io/badge/domain-security-blueviolet.svg)](https://github.com/Koality-Assured/koality-dns-posture)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-yellow.svg)](https://conventionalcommits.org)

</div>

---

## Status: Slices 0, 1, 2, 3 & 4 (Foundation + SPF + DMARC/DKIM + DNSSEC/CAA/MX + Zone/CT Enumeration)

This repository currently implements **Slice 0 (Foundation)**, **Slice 1 (SPF Validator — RFC 7208)**, **Slice 2 (DMARC — RFC 9989 & DKIM — RFC 6376 Evaluator)**, **Slice 3 (DNSSEC, CAA & MX Hygiene)**, and **Slice 4 (Zone-data Ingestion & Deterministic Enumeration)** of `koality-dns-posture`:

- **Resolver abstraction** (`src/dns_posture/resolver.py`) with two backends:
  - `CaptureResolver`: offline replay backed by normalized JSON captures (TTLs stripped, RRsets deduplicated and sorted, RCODE preserved).
  - `LiveResolver`: `dnspython` live query backend strictly gated behind `--allow-live`. Refuses instantiation and queries unless explicitly enabled.
- **Typed `dnspython` record parsers** (`src/dns_posture/records.py`) for all 11 record types: `TXT`, `MX`, `A`, `AAAA`, `CAA`, `DS`, `DNSKEY`, `RRSIG`, `NSEC`, `NSEC3`, and `TLSA`.
- **Strict RFC 8259 JSON capture loader** (`src/dns_posture/capture.py`): rejects non-standard constants (`NaN`, `Infinity`, `-Infinity`), rejects duplicate keys at any nesting depth, enforces a `MAX_JSON_DEPTH` pre-scan (64), catches `RecursionError`, and rejects invalid domain labels and unknown RCODEs.
- **RFC 7208 SPF validator** (`src/dns_posture/spf.py`): TXT-only `v=spf1` record selection (case-insensitive, SP/EOS-terminated), multi-string TXT concatenation (§3.3), multiple-record `permerror` (`dns-spf-multiple-records`), full mechanism/modifier ABNF parsing (§4.6/§5/§6), static macro syntax validation (§7) with safe `%{d}` expansion and explicit findings for unresolvable message-context macros (`%{l}`, `%{s}`, `%{i}`, etc.), recursive 10-lookup limit counting (§4.6.4), 10-MX/10-PTR sub-limits (where evidence is available), void-lookup warning (> 2), include/redirect cycle detection, dangling include/redirect detection, permissive `+all`/`?all` checks, and deprecated `ptr` observation (§5.5).
- **RFC 9989 DMARC evaluator** (`src/dns_posture/dmarc.py`): `_dmarc.<domain>` TXT selection with multi-string concatenation, multiple-record detection, tag-value parsing (`v`, `p`, `sp`, `np`, `adkim`, `aspf`, `psd`, `rua`, `ruf`, `fo`, `t`), duplicate-tag rejection, explicit legacy-tag observations for `pct` (`dns-dmarc-legacy-pct-tag`) and `rf`/`ri` removed by RFC 9989 (May 2026), policy strictness grading (`none`/`quarantine`/`reject`, subdomain `sp`/`np` coverage, `t=y` test-mode step-down, relaxed vs strict alignment, `mailto:` URI checks), and organizational-domain fallback discovery backed by a pinned Public Suffix List snapshot (`data/public_suffix_list.dat`, version and SHA-256 recorded in `ext_dns_psl_version`).
- **RFC 6376 DKIM evaluator** (`src/dns_posture/dkim.py`): bounded selector discovery over a pinned default seed set (`default`, `google`, `k1`, `s1`, `s2`, `selector1`, `selector2`) plus optional `--dkim-selectors`, multi-string TXT concatenation, tag-value validation (`v=DKIM1`, `k=rsa|ed25519`, `p=`, `h=`, `s=`, `t=`, `g=`, `n=`), empty `p=` revoked-key observations, pure-stdlib ASN.1 SPKI/PKCS#1 RSA bit-length checks (< 1024 / < 2048 bits, RFC 8301), Ed25519 32-byte checks (RFC 8463), deprecated `sha1` observations, and explicit bounded/unverified coverage tracking (`ext_dns_dkim_selectors_checked`).
- **RFC 4033–4035 / RFC 5155 / RFC 8301 / RFC 9276 DNSSEC evaluator** (`src/dns_posture/dnssec.py`): `DS` → `DNSKEY` matching (`key_id`, `make_ds`), cryptographic `RRSIG` verification via `dnspython[dnssec]` (`validate_rrsig`) with deterministic timestamps (no wall-clock `time.time()`), weak/deprecated algorithm and digest flagging (`RSAMD5`, `DSA`, `RSASHA1`, `RSASHA1-NSEC3-SHA1`, `ECC-GOST`, `SHA-1`/`GOST` DS digests), missing `DS`/`DNSKEY`/`RRSIG` handling, and NSEC3 hygiene checks (opt-out flag, iterations, non-empty salt, unknown hash algorithm).
- **RFC 8659 CAA evaluator** (`src/dns_posture/caa.py`): tree-climbing to the Relevant RRset over captured/resolved ancestors bounded at the organizational domain (pinned PSL snapshot), `flags`/`tag`/`value` parsing with non-UTF-8 and control-char safety, critical-flag semantics (unknown critical tag blocks issuance), reserved flag bit checks, `issue`/`issuewild` precedence (RFC 8659 §4.2–§4.3), and `iodef` URI scheme checks.
- **RFC 7505 / RFC 5321 / RFC 2181 MX hygiene evaluator** (`src/dns_posture/mx.py`): mechanical facts only (thresholds and severity mapping deferred to policy packs) — RFC 7505 null MX (`0 .`) and null-with-other-MX violations, duplicate targets/preferences, self-pointing and invalid targets (IP literals, `localhost`), MX-to-CNAME alias checks and CNAME loops, MX delegation loops, and SPF-authorizes-senders vs missing/null MX contradictions.
- **Safe offline zone/AXFR/CT ingestion & deterministic enumeration** (`src/dns_posture/safe_io.py`, `src/dns_posture/zone.py`, `src/dns_posture/ct.py`, `src/dns_posture/enumeration.py`):
  - **BIND zone-file & AXFR artifact parser**: supports `$ORIGIN`, `$TTL`, `@`, relative vs FQDN names, owner inheritance, comments (`;`), multi-line `(...)` records, quoted TXT strings, and standard RR types (`A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `SRV`, `CAA`, `DS`, `DNSKEY`, `RRSIG`, `NSEC`, `NSEC3`, `TLSA`, `SOA`, `PTR`). **Fails closed on `$INCLUDE`, `$GENERATE`, and unknown `$DIRECTIVE` lines** (no arbitrary local file read, no expansion bombs, zero live AXFR calls).
  - **CT-log snapshot ingestion**: parses offline `crt.sh` JSON arrays and RFC 9162-shaped JSON snapshots under strict RFC 8259 parsing (rejects `NaN`/`Infinity`, float overflow, duplicate keys, lone surrogates, deep nesting, and >4300-digit integers). Strips single leftmost wildcards (`*.example.com` -> `example.com`), normalizes IDNA labels to lowercase ASCII punycode, deduplicates, sorts canonically, and safely flags malformed hostnames and IP literals in `rejected_names`.
  - **Deterministic candidate assembly**: union of zone owner names, AXFR owner names, CT names, and a small pinned finite label set (`_dmarc`, `autodiscover`, `ftp`, `mail`, `mx`, `ns1`, `ns2`, `smtp`, `webmail`, `www`) plus optional `--candidate-labels`, scoped to the target domain and sorted canonically.
  - **Hardened file I/O**: single-descriptor `os.open` (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_BINARY`) with `lstat`/`fstat` regular-file and `(st_dev, st_ino)` checks, chunked size caps, symlink/NTFS junction rejection across both non-collapsed and `normpath`-collapsed prefixes, DOS device / ADS / drive-relative / rooted-without-drive rejection, Unicode `Cc`/`Cf`/`Cs`/`U+2028`/`U+2029` rejection, and atomic writes with input-collision checks and POSIX `fchmod` mode preservation.
- **Canonical findings envelope v0 emitter & validator** (`src/dns_posture/envelope.py`) validating against the vendored schema [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (`Koality-Assured/koality-findings-normalizer@fb3e585`), setting `location.path` to the normalized domain (no fake `start_line`), scoping additive fields under `ext_dns_*`, and computing deterministic SHA-256 `finding_id` / `evidence_hash` values with epoch sentinel timestamp defaults (`1970-01-01T00:00:00Z`).
- **`dpc` CLI** (`src/dns_posture/cli.py`): emits UTF-8 LF output directly through binary stdout (`sys.stdout.buffer`) with stable exit codes (`0`, `1`, `2`).
- **No LLM calls and no network calls in default mode.**

The standalone capture/replay CLI pair (Slice 5) and versioned policy packs / published image (Slice 6) are **not implemented yet** — see [Roadmap](#roadmap) below.

## Install

Requires Python 3.11+.

```bash
git clone https://github.com/Koality-Assured/koality-dns-posture.git
cd koality-dns-posture
python -m pip install -e ".[dev]"
```

## CLI Usage

```bash
# Default offline no-op foundation check (zero network calls)
dpc check example.com --json

# Headline replay demo: SPF + DMARC (RFC 9989) + DKIM (RFC 6376) in one Envelope v0 document (exits 1)
dpc check example.com --capture tests/fixtures/demo_posture_capture.json --json

# Replay an offline DNS capture file deterministically (clean baseline across Slices 0-3, exits 0)
dpc check example.com --capture tests/fixtures/example_com_capture.json --json

# Replay DNSSEC / CAA / MX hygiene fixtures (exits 1 with findings)
dpc check caa.example --capture tests/fixtures/caa_issuewild_override.json --json
dpc check crit.example --capture tests/fixtures/caa_unknown_critical.json --json
dpc check mxbad.example --capture tests/fixtures/mx_hygiene_issues.json --json
dpc check signed.example --capture tests/fixtures/dnssec_valid_signed.json --ingested-at 2026-12-28T12:00:00Z --json

# Probe additional caller-supplied DKIM selectors alongside the bounded default seed set
dpc check example.com --capture tests/fixtures/demo_posture_capture.json --dkim-selectors custom2026,alt1 --json

# Demonstrate SPF >10 DNS lookup limit finding (exits 1 with envelope v0 findings)
dpc check lookups.example --capture tests/fixtures/spf_too_many_lookups.json --json

# Write deterministic UTF-8 LF output to a file with explicit ingestion timestamp
dpc check example.com --capture tests/fixtures/example_com_capture.json --json --out envelope.json --ingested-at 2026-12-28T12:00:00Z

# Offline deterministic zone + CT snapshot scan (zero network calls)
dpc scan --zone tests/fixtures/example_com.zone --ct tests/fixtures/ct_crtsh_example_com.json --json

# Offline AXFR artifact + RFC 9162 CT snapshot with extra candidate labels
dpc scan --axfr tests/fixtures/example_com_axfr.txt --ct tests/fixtures/ct_rfc9162_example_com.json --candidate-labels staging,beta --json

# Explicitly allow read-only live DNS queries via dnspython
dpc check example.com --allow-live --json
```

`python -m dns_posture.cli` accepts the exact same arguments.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Clean (no findings emitted) |
| `1` | Findings present |
| `2` | Execution, usage, or input error (bad flags, invalid domain/timestamp, missing or malformed capture JSON, duplicate keys, excessive nesting, invalid rdata/rcode, live-query refusal, schema error) |

## Envelope v0 Contract

Canonical schema vendored at [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) from `Koality-Assured/koality-findings-normalizer@fb3e585` (Draft 2020-12).

- `location.path` is the normalized lowercase domain without trailing dot (no synthetic `start_line`).
- Additive tool fields use the reserved `ext_dns_*` namespace (`ext_dns_domain`, `ext_dns_mode`, `ext_dns_ingested_at`, `ext_dns_queried_types`, `ext_dns_responses`, `ext_dns_schema_provenance`, plus `ext_dns_spf`, `ext_dns_dmarc`, `ext_dns_psl_version`, `ext_dns_dkim`, `ext_dns_dkim_selectors_checked`, `ext_dns_dnssec`, `ext_dns_caa`, and `ext_dns_mx` when checks run) and are excluded from `finding_id` hashing.
- `timestamps.ingested_at` defaults to `1970-01-01T00:00:00Z` unless `--ingested-at` is provided.

## Capture Format (`schema_version: "1"`)

```json
{
  "schema_version": "1",
  "domain": "example.com",
  "responses": [
    {
      "name": "example.com",
      "rdtype": "A",
      "rcode": "NOERROR",
      "records": ["192.0.2.1", "198.51.100.10"]
    }
  ]
}
```

Any `ttl` fields at response or record level are stripped during normalization, and RRsets are deduplicated and sorted canonically.

## Development & Checks

```bash
ruff format --check
ruff check
pytest tests
```

## Roadmap

| Slice | Scope | Status |
| --- | --- | --- |
| Slice 0 | Resolver abstraction (`CaptureResolver` + gated `LiveResolver`), 11 `dnspython` record parsers, strict RFC 8259 capture loader, envelope v0 emitter, `dpc check` CLI | **Implemented** |
| Slice 1 | SPF validator (RFC 7208 record selection, ABNF syntax, macro validation, 10-lookup limit) | **Implemented** |
| Slice 2 | DMARC / DKIM evaluator (RFC 9989 policy grading, pinned PSL snapshot, bounded selector discovery per RFC 6376) | **Implemented** |
| Slice 3 | DNSSEC chain checks (RFC 4033–4035 / 5155 / 8301 / 9276), CAA (RFC 8659), MX hygiene (RFC 7505) | **Implemented** |
| Slice 4 | Zone-data ingestion (BIND zone files, AXFR artifacts, CT-log snapshots, deterministic enumeration, `dpc scan`) | **Implemented** |
| Slice 5 | Record/replay CLI pair (`dpc capture` / `dpc replay`) with CI determinism gate | Planned |
| Slice 6 | Versioned policy packs, published container image, full read-only release | Planned |

## Security & Authorization Boundary

This tool is strictly read-only. Default execution performs zero network calls; live DNS queries require explicit `--allow-live`. No brute-force enumeration, zone mutation, or LLM calls exist in the engine.

See [SECURITY.md](SECURITY.md) for vulnerability reporting. All test fixtures use synthetic domains (`example.com`) and documentation IP ranges (RFC 5737 / RFC 3849).

## License

MIT — see [LICENSE](LICENSE).
