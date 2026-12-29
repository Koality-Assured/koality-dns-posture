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
from dns_posture.capture import (
    CaptureData,
    CaptureError,
    load_capture_file,
    normalize_domain,
)
from dns_posture.ct import CtSnapshotData, CtSnapshotError, load_ct_snapshot_file
from dns_posture.dkim import SelectorError, parse_selector_arg
from dns_posture.dkim import evaluate as evaluate_dkim
from dns_posture.dmarc import evaluate as evaluate_dmarc
from dns_posture.dnssec import evaluate as evaluate_dnssec
from dns_posture.enumeration import (
    EnumerationError,
    assemble_candidates,
    parse_candidate_labels_arg,
)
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
from dns_posture.safe_io import SafeIOError, safe_write_bytes
from dns_posture.spf import validate as validate_spf
from dns_posture.zone import (
    ZoneData,
    ZoneParseError,
    load_axfr_file,
    load_zone_file,
    merge_capture_data,
)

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


def _write_output(
    path_arg: str | None,
    content: str,
    *,
    forbidden_inputs: Sequence[str | Path] = (),
) -> None:
    """Write deterministic UTF-8 LF output atomically to a safe file path or stdout."""
    normalized = content.replace("\r\n", "\n")
    if path_arg is None or path_arg == "-":
        _write_stdout_utf8_lf(normalized)
        return
    safe_write_bytes(
        path_arg,
        normalized.encode("utf-8"),
        forbidden_inputs=forbidden_inputs,
        label="output file",
    )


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
    if mode == "scan-offline":
        enum = envelope.get("ext_dns_enumeration", {})
        candidates = enum.get("candidate_count", 0)
        return f"domain={domain} mode={mode} candidates={candidates} findings={count}\n"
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

    scan_parser = subparsers.add_parser(
        "scan",
        help=(
            "Offline deterministic enumeration and posture scan from BIND zone files, "
            "AXFR artifacts, and/or CT-log snapshots (zero live network calls)."
        ),
    )
    scan_parser.add_argument(
        "--zone",
        dest="zone_file",
        default=None,
        help="Path to offline BIND master zone file ($INCLUDE/$GENERATE refused).",
    )
    scan_parser.add_argument(
        "--axfr",
        dest="axfr_file",
        default=None,
        help="Path to operator-supplied offline AXFR/zone-transfer artifact.",
    )
    scan_parser.add_argument(
        "--ct",
        dest="ct_file",
        default=None,
        help="Path to offline CT-log snapshot JSON (crt.sh array or RFC 9162 snapshot).",
    )
    scan_parser.add_argument(
        "--domain",
        dest="domain",
        default=None,
        help=(
            "Optional base domain scope (defaults to zone/AXFR $ORIGIN or SOA owner "
            "when available)."
        ),
    )
    scan_parser.add_argument(
        "--candidate-labels",
        dest="candidate_labels",
        default=None,
        help="Comma-separated additional subdomain candidate labels to include.",
    )
    scan_parser.add_argument(
        "--no-pinned-labels",
        dest="no_pinned_labels",
        action="store_true",
        default=False,
        help="Exclude built-in pinned candidate labels from enumeration.",
    )
    scan_parser.add_argument(
        "--dkim-selectors",
        dest="dkim_selectors",
        default=None,
        help=(
            "Comma-separated additional DKIM selectors to probe alongside the "
            "bounded default seed list."
        ),
    )
    scan_parser.add_argument(
        "--ingested-at",
        dest="ingested_at",
        default=None,
        help=(
            "Explicit RFC 3339 UTC timestamp for findings.timestamps.ingested_at "
            "(defaults to 1970-01-01T00:00:00Z)."
        ),
    )
    scan_parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        default=False,
        help="Emit canonical findings envelope v0 JSON.",
    )
    scan_parser.add_argument(
        "--out",
        dest="output_file",
        default=None,
        help="Write output atomically to file path (defaults to stdout; '-' for stdout).",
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
        forbidden = [args.capture_file] if args.capture_file is not None else []
        _write_output(args.output_file, output_text, forbidden_inputs=forbidden)
    except (OSError, SafeIOError) as exc:
        print(f"error: failed to write output: {exc}", file=sys.stderr)
        return EXIT_ERROR

    return EXIT_FINDINGS if envelope["findings"] else EXIT_CLEAN


def _is_service_owner(name: str) -> bool:
    """Return True if any DNS label uses the RFC 8552 underscore prefix."""
    return any(label.startswith("_") for label in name.split("."))


def _evaluate_candidate_offline(
    candidate: str,
    *,
    resolver: CaptureResolver,
    dkim_selectors: tuple[str, ...] | None,
    ingested_at: str | None,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    spf_result = validate_spf(candidate, resolver, ingested_at=ingested_at)
    dmarc_result = evaluate_dmarc(candidate, resolver, ingested_at=ingested_at)
    dkim_result = evaluate_dkim(
        candidate,
        resolver,
        selectors=dkim_selectors,
        ingested_at=ingested_at,
    )
    dnssec_result = evaluate_dnssec(candidate, resolver, ingested_at=ingested_at)
    caa_result = evaluate_caa(candidate, resolver, ingested_at=ingested_at)
    mx_result = evaluate_mx(
        candidate,
        resolver,
        spf_result=spf_result,
        ingested_at=ingested_at,
    )
    collected: list[dict[str, Any]] = []
    collected.extend(spf_result.findings)
    collected.extend(dmarc_result.findings)
    collected.extend(dkim_result.findings)
    collected.extend(dnssec_result.findings)
    collected.extend(caa_result.findings)
    collected.extend(mx_result.findings)
    summary: dict[str, Any] = {
        "caa": caa_result.to_dict(),
        "dkim": dkim_result.to_dict(),
        "dmarc": dmarc_result.to_dict(),
        "dnssec": dnssec_result.to_dict(),
        "finding_count": len(collected),
        "mx": mx_result.to_dict(),
        "name": candidate,
        "spf": spf_result.to_dict(),
        "status": "evaluated",
    }
    return summary, collected, dmarc_result.psl_version


def _cmd_scan(args: argparse.Namespace) -> int:
    if args.zone_file is None and args.axfr_file is None and args.ct_file is None:
        print(
            "error: scan requires at least one of --zone, --axfr, or --ct",
            file=sys.stderr,
        )
        return EXIT_ERROR

    try:
        base_domain = normalize_domain(args.domain) if args.domain is not None else None
    except (CaptureError, ValueError, TypeError) as exc:
        print(f"error: invalid --domain: {exc}", file=sys.stderr)
        return EXIT_ERROR

    ingested_at: str | None = None
    if args.ingested_at is not None:
        try:
            ingested_at = normalize_rfc3339_utc(args.ingested_at)
        except (ValueError, TypeError) as exc:
            print(f"error: invalid --ingested-at timestamp: {exc}", file=sys.stderr)
            return EXIT_ERROR

    dkim_selectors: tuple[str, ...] | None = None
    if args.dkim_selectors is not None:
        try:
            dkim_selectors = parse_selector_arg(args.dkim_selectors)
        except (SelectorError, ValueError, TypeError) as exc:
            print(f"error: invalid --dkim-selectors: {exc}", file=sys.stderr)
            return EXIT_ERROR

    caller_labels: tuple[str, ...] = ()
    if args.candidate_labels is not None:
        try:
            caller_labels = parse_candidate_labels_arg(args.candidate_labels)
        except (EnumerationError, ValueError, TypeError) as exc:
            print(f"error: invalid --candidate-labels: {exc}", file=sys.stderr)
            return EXIT_ERROR

    zone_data: ZoneData | None = None
    axfr_data: ZoneData | None = None
    ct_data: CtSnapshotData | None = None

    try:
        if args.zone_file is not None:
            zone_data = load_zone_file(args.zone_file, origin=base_domain)
        if args.axfr_file is not None:
            axfr_data = load_axfr_file(args.axfr_file, origin=base_domain)
        if args.ct_file is not None:
            ct_data = load_ct_snapshot_file(args.ct_file)

        enumeration = assemble_candidates(
            base_domain=base_domain,
            zone=zone_data,
            axfr=axfr_data,
            ct=ct_data,
            include_pinned_labels=not args.no_pinned_labels,
            caller_labels=caller_labels,
        )

        capture_parts: list[CaptureData] = []
        if zone_data is not None:
            capture_parts.append(zone_data.to_capture_data(enumeration.base_domain))
        if axfr_data is not None:
            capture_parts.append(axfr_data.to_capture_data(enumeration.base_domain))

        merged_capture = merge_capture_data(
            *capture_parts, domain=enumeration.base_domain
        )
        resolver = CaptureResolver(merged_capture)
        observed_owners = {name for name, _rdtype in merged_capture.responses}

        findings: list[dict[str, Any]] = []
        evaluations: list[dict[str, Any]] = []
        psl_version: dict[str, Any] | None = None

        for candidate in enumeration.candidates:
            sources = list(enumeration.candidate_sources.get(candidate, ()))
            if _is_service_owner(candidate):
                evaluations.append(
                    {
                        "finding_count": 0,
                        "name": candidate,
                        "sources": sources,
                        "status": "service_owner",
                    }
                )
                continue
            if candidate not in observed_owners:
                evaluations.append(
                    {
                        "finding_count": 0,
                        "name": candidate,
                        "sources": sources,
                        "status": "not_in_zone",
                    }
                )
                continue

            summary, cand_findings, cand_psl_version = _evaluate_candidate_offline(
                candidate,
                resolver=resolver,
                dkim_selectors=dkim_selectors,
                ingested_at=ingested_at,
            )
            summary["sources"] = sources
            evaluations.append(summary)
            findings.extend(cand_findings)
            if psl_version is None:
                psl_version = cand_psl_version
    except (
        ZoneParseError,
        CtSnapshotError,
        EnumerationError,
        CaptureError,
        ResolverError,
        SelectorError,
        SafeIOError,
        ValueError,
        TypeError,
        OverflowError,
        RecursionError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    extensions: dict[str, Any] = {
        "ext_dns_domain": enumeration.base_domain or "multi-domain",
        "ext_dns_enumeration": enumeration.to_dict(),
        "ext_dns_evaluations": evaluations,
        "ext_dns_ingested_at": ingested_at
        if ingested_at is not None
        else EPOCH_SENTINEL,
        "ext_dns_mode": "scan-offline",
        "ext_dns_queried_types": sorted(SUPPORTED_RECORD_TYPES)
        if capture_parts
        else [],
    }
    if zone_data is not None:
        extensions["ext_dns_zone"] = zone_data.summary()
    if axfr_data is not None:
        extensions["ext_dns_axfr"] = axfr_data.summary()
    if ct_data is not None:
        extensions["ext_dns_ct"] = ct_data.summary()
    if psl_version is not None:
        extensions["ext_dns_psl_version"] = psl_version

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
        forbidden = [
            p for p in (args.zone_file, args.axfr_file, args.ct_file) if p is not None
        ]
        _write_output(args.output_file, output_text, forbidden_inputs=forbidden)
    except (OSError, SafeIOError) as exc:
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
    if args.command == "scan":
        return _cmd_scan(args)

    print(f"error: unsupported command {args.command!r}", file=sys.stderr)
    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
