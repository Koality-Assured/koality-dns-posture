"""CLI entrypoint for `dpc` (Koality DNS Posture Checker).

Exit codes:
  0 — clean (no findings emitted)
  1 — findings present
  2 — execution, usage, or input error
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from dns_posture import __version__
from dns_posture.caa import evaluate as evaluate_caa
from dns_posture.capture import CaptureError, load_capture_file, normalize_domain
from dns_posture.dkim import SelectorError, parse_selector_arg
from dns_posture.dkim import evaluate as evaluate_dkim
from dns_posture.dmarc import evaluate as evaluate_dmarc
from dns_posture.dnssec import evaluate as evaluate_dnssec
from dns_posture.envelope import (
    EPOCH_SENTINEL,
    build_envelope,
    normalize_rfc3339_utc,
    serialize_envelope,
    validate_envelope,
)
from dns_posture.mx import evaluate as evaluate_mx
from dns_posture.records import SUPPORTED_RECORD_TYPES
from dns_posture.resolver import (
    CaptureResolver,
    LiveQueryRefusedError,
    LiveResolver,
    ResolutionResult,
    Resolver,
    ResolverError,
)
from dns_posture.spf import validate as validate_spf

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def _write_stdout_utf8_lf(content: str) -> None:
    """Write UTF-8 LF bytes directly to stdout buffer to prevent CRLF translation."""
    payload = content.replace("\r\n", "\n").encode("utf-8")
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is not None:
        buffer.write(payload)
        buffer.flush()
    else:
        sys.stdout.write(payload.decode("utf-8"))


def _write_output(path_arg: str | None, content: str) -> None:
    """Write deterministic UTF-8 LF output to a file path or stdout."""
    normalized = content.replace("\r\n", "\n")
    if path_arg is None or path_arg == "-":
        _write_stdout_utf8_lf(normalized)
        return
    out_path = Path(path_arg)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(normalized.encode("utf-8"))


class _CachingResolver(Resolver):
    """Per-command in-memory cache so live mode does not repeat identical queries."""

    def __init__(self, inner: Resolver) -> None:
        self._inner = inner
        self._cache: dict[tuple[str, str], ResolutionResult] = {}

    def query(self, name: str, rdtype: str) -> ResolutionResult:
        key = (normalize_domain(name), rdtype.strip().upper())
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        result = self._inner.query(name, rdtype)
        self._cache[key] = result
        return result


def _format_text_summary(envelope: dict[str, Any]) -> str:
    domain = envelope["ext_dns_domain"]
    mode = envelope["ext_dns_mode"]
    count = len(envelope["findings"])
    return f"domain={domain} mode={mode} findings={count}\n"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dpc",
        description="Deterministic read-only DNS and email-authentication posture checker.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser(
        "check",
        help="Check DNS posture for a domain (offline no-op by default; no network calls).",
    )
    check_parser.add_argument(
        "domain",
        help="Target domain name (e.g. example.com).",
    )
    source_group = check_parser.add_mutually_exclusive_group()
    source_group.add_argument(
        "--capture",
        dest="capture_file",
        default=None,
        help="Path to offline JSON DNS capture file.",
    )
    source_group.add_argument(
        "--allow-live",
        dest="allow_live",
        action="store_true",
        default=False,
        help="Explicitly allow live read-only DNS queries via dnspython.",
    )
    check_parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        default=False,
        help="Emit canonical findings envelope v0 JSON.",
    )
    check_parser.add_argument(
        "--out",
        dest="output_file",
        default=None,
        help="Write output to file path (defaults to stdout; '-' for stdout).",
    )
    check_parser.add_argument(
        "--dkim-selectors",
        dest="dkim_selectors",
        default=None,
        help=(
            "Comma-separated additional DKIM selectors to probe alongside the "
            "bounded default seed list."
        ),
    )
    check_parser.add_argument(
        "--ingested-at",
        dest="ingested_at",
        default=None,
        help=(
            "Explicit RFC 3339 UTC timestamp for findings.timestamps.ingested_at "
            "(defaults to 1970-01-01T00:00:00Z)."
        ),
    )
    return parser


def _cmd_check(args: argparse.Namespace) -> int:
    try:
        domain = normalize_domain(args.domain)
    except CaptureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    ingested_at: str | None = None
    if args.ingested_at is not None:
        try:
            ingested_at = normalize_rfc3339_utc(args.ingested_at)
        except ValueError as exc:
            print(f"error: invalid --ingested-at timestamp: {exc}", file=sys.stderr)
            return EXIT_ERROR

    dkim_selectors: tuple[str, ...] | None = None
    if args.dkim_selectors is not None:
        try:
            dkim_selectors = parse_selector_arg(args.dkim_selectors)
        except SelectorError as exc:
            print(f"error: invalid --dkim-selectors: {exc}", file=sys.stderr)
            return EXIT_ERROR

    mode: str
    results: list[ResolutionResult] = []
    findings: list[dict[str, Any]] = []
    spf_summary: dict[str, Any] | None = None
    dmarc_summary: dict[str, Any] | None = None
    psl_version: dict[str, Any] | None = None
    dkim_summary: dict[str, Any] | None = None
    dkim_selectors_checked: list[str] | None = None
    dnssec_summary: dict[str, Any] | None = None
    caa_summary: dict[str, Any] | None = None
    mx_summary: dict[str, Any] | None = None
    if args.capture_file is not None:
        mode = "capture"
        try:
            capture = load_capture_file(args.capture_file)
            resolver = CaptureResolver(capture)
            for rdtype in SUPPORTED_RECORD_TYPES:
                if resolver.has_response(domain, rdtype):
                    results.append(resolver.query(domain, rdtype))
            spf_result = validate_spf(domain, resolver, ingested_at=ingested_at)
            dmarc_result = evaluate_dmarc(domain, resolver, ingested_at=ingested_at)
            dkim_result = evaluate_dkim(
                domain,
                resolver,
                selectors=dkim_selectors,
                ingested_at=ingested_at,
            )
            dnssec_result = evaluate_dnssec(domain, resolver, ingested_at=ingested_at)
            caa_result = evaluate_caa(domain, resolver, ingested_at=ingested_at)
            mx_result = evaluate_mx(
                domain,
                resolver,
                spf_result=spf_result,
                ingested_at=ingested_at,
            )
            findings.extend(spf_result.findings)
            findings.extend(dmarc_result.findings)
            findings.extend(dkim_result.findings)
            findings.extend(dnssec_result.findings)
            findings.extend(caa_result.findings)
            findings.extend(mx_result.findings)
            spf_summary = spf_result.to_dict()
            dmarc_summary = dmarc_result.to_dict()
            psl_version = dmarc_result.psl_version
            dkim_summary = dkim_result.to_dict()
            dkim_selectors_checked = list(dkim_result.selectors_checked)
            dnssec_summary = dnssec_result.to_dict()
            caa_summary = caa_result.to_dict()
            mx_summary = mx_result.to_dict()
        except (CaptureError, ResolverError, SelectorError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
    elif args.allow_live:
        mode = "live"
        try:
            cached_resolver = _CachingResolver(LiveResolver(allow_live=True))
            for rdtype in SUPPORTED_RECORD_TYPES:
                results.append(cached_resolver.query(domain, rdtype))
            spf_result = validate_spf(domain, cached_resolver, ingested_at=ingested_at)
            dmarc_result = evaluate_dmarc(
                domain, cached_resolver, ingested_at=ingested_at
            )
            dkim_result = evaluate_dkim(
                domain,
                cached_resolver,
                selectors=dkim_selectors,
                ingested_at=ingested_at,
            )
            dnssec_result = evaluate_dnssec(
                domain, cached_resolver, ingested_at=ingested_at
            )
            caa_result = evaluate_caa(domain, cached_resolver, ingested_at=ingested_at)
            mx_result = evaluate_mx(
                domain,
                cached_resolver,
                spf_result=spf_result,
                ingested_at=ingested_at,
            )
            findings.extend(spf_result.findings)
            findings.extend(dmarc_result.findings)
            findings.extend(dkim_result.findings)
            findings.extend(dnssec_result.findings)
            findings.extend(caa_result.findings)
            findings.extend(mx_result.findings)
            spf_summary = spf_result.to_dict()
            dmarc_summary = dmarc_result.to_dict()
            psl_version = dmarc_result.psl_version
            dkim_summary = dkim_result.to_dict()
            dkim_selectors_checked = list(dkim_result.selectors_checked)
            dnssec_summary = dnssec_result.to_dict()
            caa_summary = caa_result.to_dict()
            mx_summary = mx_result.to_dict()
        except (
            LiveQueryRefusedError,
            ResolverError,
            CaptureError,
            SelectorError,
        ) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
    else:
        mode = "offline-noop"

    sorted_results = sorted(results, key=lambda r: (r.name, r.rdtype))
    extensions: dict[str, Any] = {
        "ext_dns_domain": domain,
        "ext_dns_ingested_at": ingested_at
        if ingested_at is not None
        else EPOCH_SENTINEL,
        "ext_dns_mode": mode,
        "ext_dns_queried_types": sorted(SUPPORTED_RECORD_TYPES)
        if mode != "offline-noop"
        else [],
        "ext_dns_responses": [result.to_dict() for result in sorted_results],
    }
    if spf_summary is not None:
        extensions["ext_dns_spf"] = spf_summary
    if dmarc_summary is not None:
        extensions["ext_dns_dmarc"] = dmarc_summary
    if psl_version is not None:
        extensions["ext_dns_psl_version"] = psl_version
    if dkim_summary is not None:
        extensions["ext_dns_dkim"] = dkim_summary
    if dkim_selectors_checked is not None:
        extensions["ext_dns_dkim_selectors_checked"] = dkim_selectors_checked
    if dnssec_summary is not None:
        extensions["ext_dns_dnssec"] = dnssec_summary
    if caa_summary is not None:
        extensions["ext_dns_caa"] = caa_summary
    if mx_summary is not None:
        extensions["ext_dns_mx"] = mx_summary

    envelope = build_envelope(findings=findings, extensions=extensions)
    schema_errors = validate_envelope(envelope)
    if schema_errors:
        for err in schema_errors:
            print(f"internal schema error: {err}", file=sys.stderr)
        return EXIT_ERROR

    try:
        output_text = (
            serialize_envelope(envelope)
            if args.as_json
            else _format_text_summary(envelope)
        )
    except ValueError as exc:
        print(f"internal serialization error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    try:
        _write_output(args.output_file, output_text)
    except OSError as exc:
        print(f"error: failed to write output: {exc}", file=sys.stderr)
        return EXIT_ERROR

    return EXIT_FINDINGS if envelope["findings"] else EXIT_CLEAN


def main(argv: Sequence[str] | None = None) -> int:
    """Main CLI dispatcher."""
    parser = _build_parser()
    try:
        args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_ERROR
        return code

    if args.command == "check":
        return _cmd_check(args)

    print(f"error: unsupported command {args.command!r}", file=sys.stderr)
    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
