"""Canonical findings envelope v0 emitter, hashing, timestamps, and validator.

Vendors the frozen Draft 2020-12 schema from:
  Koality-Assured/koality-findings-normalizer@fb3e585
"""

from __future__ import annotations

import hashlib
import importlib.resources
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from dns_posture import (
    ENGINE_NAME,
    ENVELOPE_VERSION,
    SCHEMA_PROVENANCE,
    __version__,
)

SCHEMA_FILENAME = "findings-envelope-v0.schema.json"
EPOCH_SENTINEL = "1970-01-01T00:00:00Z"
OUTPUT_DIALECT = "dns-posture"
DIALECT_VERSION = "0.1.0"
DEFAULT_PACK_NAME = "slice-0-foundation"
DEFAULT_PACK_VERSION = "0.1.0"

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
VALID_CONFIDENCES = ("high", "medium", "low")
_EXT_KEY_RE = re.compile(r"\Aext_[a-z0-9]+_[a-z0-9_]+\Z")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_RFC3339_UTC_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\Z")
_LOCATION_HASH_FIELDS = (
    "path",
    "start_line",
    "start_column",
    "end_line",
    "purl",
    "method",
    "endpoint",
)


def _reject_json_constant(token: str) -> Any:
    """Reject non-RFC-8259 JSON constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"Non-standard JSON constant not allowed: {token!r}")


def _reject_non_finite_float(token: str) -> float:
    """Parse JSON float and reject non-finite overflow values (e.g. 1e999, -1e999)."""
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"Non-finite JSON number not allowed: {token!r}")
    return value


def _check_str_surrogates(text: str) -> None:
    """Reject lone UTF-16 surrogate codepoints (U+D800..U+DFFF)."""
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError(f"Lone UTF-16 surrogate not allowed: U+{code:04X}")


def _reject_lone_surrogates(value: Any) -> None:
    """Iteratively walk parsed JSON data and reject lone UTF-16 surrogates."""
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            _check_str_surrogates(current)
        elif isinstance(current, dict):
            for key, item in current.items():
                if isinstance(key, str):
                    _check_str_surrogates(key)
                stack.append(item)
        elif isinstance(current, list):
            stack.extend(current)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate JSON object keys and lone surrogates in keys."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        _check_str_surrogates(key)
        if key in obj:
            raise ValueError(f"Duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def strict_json_loads(text: str) -> Any:
    """Parse JSON strictly per RFC 8259.

    Rejects NaN/Infinity/-Infinity, non-finite float overflow (e.g. 1e999),
    duplicate object keys at any depth, and lone UTF-16 surrogates.
    """
    if not isinstance(text, str):
        raise ValueError("JSON input must be a string")
    _check_str_surrogates(text)
    parsed = json.loads(
        text,
        parse_constant=_reject_json_constant,
        parse_float=_reject_non_finite_float,
        object_pairs_hook=_reject_duplicate_keys,
    )
    _reject_lone_surrogates(parsed)
    return parsed


def sha256_hex(text: str) -> str:
    """Return lowercase SHA-256 hex digest of UTF-8 encoded text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(obj: Any) -> str:
    """Serialize an object to compact canonical RFC 8259 JSON for hashing."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def serialize_envelope(envelope: dict[str, Any]) -> str:
    """Serialize an envelope deterministically: sorted keys, 2-space indent, LF, trailing newline."""
    return (
        json.dumps(
            envelope,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).replace("\r\n", "\n")


def normalize_rfc3339_utc(value: str) -> str:
    """Parse an RFC 3339 timestamp with timezone and return canonical UTC ending in 'Z'.

    Canonicalization:
    - Converts offsets (e.g. `-05:00`) and lowercase `z` to UTC uppercase `Z`.
    - Microsecond precision follows Python `datetime.fromisoformat` (up to 6 digits);
      trailing zeros in fractional seconds are stripped, and `.000000` is omitted.
    """
    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string")
    if value != value.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(
            f"Timestamp must not contain surrounding whitespace or control characters: {value!r}"
        )
    raw = value
    if not raw or ("T" not in raw and "t" not in raw):
        raise ValueError(f"Invalid RFC 3339 timestamp: {value!r}")

    iso_candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    parsed = datetime.fromisoformat(iso_candidate)
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp must include a timezone designator: {value!r}")

    utc_dt = parsed.astimezone(timezone.utc)
    if utc_dt.microsecond:
        frac = f"{utc_dt.microsecond:06d}".rstrip("0")
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{frac}Z"
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_evidence_hash(
    *,
    snippet: str | None = None,
    rule_id: str,
    location: dict[str, Any],
) -> str:
    """Compute SHA-256 hex hash of cited evidence snippet or deterministic signature.

    When no snippet is available, hashes canonical JSON of `(rule_id, location)` only
    (excluding `message` so prose edits never churn `finding_id`).
    """
    if snippet is not None and snippet != "":
        return sha256_hex(snippet)

    signature_payload: dict[str, Any] = {
        "location": {
            key: location[key]
            for key in _LOCATION_HASH_FIELDS
            if key in location and location[key] is not None
        },
        "rule_id": rule_id,
    }
    return sha256_hex(canonical_json(signature_payload))


def compute_finding_id(
    *,
    scanner_name: str,
    rule_id: str,
    rule_version: str | None,
    location: dict[str, Any],
    evidence_hash: str,
) -> str:
    """Compute deterministic finding_id over canonical tuple.

    Hash inputs: (scanner.name, rule_id, rule_version, normalized location, evidence_hash).
    Strictly excludes timestamps, ext_* fields, scanner.version, message, severity,
    confidence, and fingerprint.
    """
    normalized_location = {
        key: location[key]
        for key in _LOCATION_HASH_FIELDS
        if key in location and location[key] is not None
    }
    payload = {
        "evidence_hash": evidence_hash,
        "location": normalized_location,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "scanner_name": scanner_name,
    }
    return sha256_hex(canonical_json(payload))


def _validate_ext_fields(extensions: dict[str, Any] | None) -> dict[str, Any]:
    if not extensions:
        return {}
    validated: dict[str, Any] = {}
    for key, value in extensions.items():
        if not isinstance(key, str) or not _EXT_KEY_RE.match(key):
            raise ValueError(
                f"Extension key {key!r} does not match {_EXT_KEY_RE.pattern}"
            )
        validated[key] = value
    return validated


def build_finding(
    *,
    domain: str,
    rule_id: str,
    severity: str,
    confidence: str = "high",
    rule_version: str | None = None,
    message: str | None = None,
    evidence: str | None = None,
    endpoint: str | None = None,
    ingested_at: str | None = None,
    scan_time: str | None = None,
    severity_raw: str | None = None,
    fingerprint: dict[str, str] | None = None,
    extensions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a canonical v0 finding with `location.path` set to normalized domain.

    Does not emit fake `start_line` / `start_column` / `end_line` values for DNS records.
    """
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"Invalid severity {severity!r}; expected {VALID_SEVERITIES}")
    if confidence not in VALID_CONFIDENCES:
        raise ValueError(
            f"Invalid confidence {confidence!r}; expected {VALID_CONFIDENCES}"
        )
    if not domain or not isinstance(domain, str):
        raise ValueError("domain must be a non-empty normalized string")
    if rule_version is not None and (
        not isinstance(rule_version, str) or not rule_version
    ):
        raise ValueError("rule_version must be a non-empty string or None")

    location: dict[str, Any] = {"path": domain}
    if endpoint is not None and endpoint != "":
        location["endpoint"] = endpoint

    evidence_hash = compute_evidence_hash(
        snippet=evidence,
        rule_id=rule_id,
        location=location,
    )
    finding_id = compute_finding_id(
        scanner_name=ENGINE_NAME,
        rule_id=rule_id,
        rule_version=rule_version,
        location=location,
        evidence_hash=evidence_hash,
    )

    canonical_ingested_at = (
        normalize_rfc3339_utc(ingested_at)
        if ingested_at is not None
        else EPOCH_SENTINEL
    )
    timestamps: dict[str, str] = {"ingested_at": canonical_ingested_at}
    if scan_time is not None:
        timestamps["scan_time"] = normalize_rfc3339_utc(scan_time)

    finding: dict[str, Any] = {
        "confidence": confidence,
        "envelope_version": ENVELOPE_VERSION,
        "evidence_hash": evidence_hash,
        "finding_id": finding_id,
        "location": location,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "scanner": {
            "dialect_version": DIALECT_VERSION,
            "name": ENGINE_NAME,
            "output_dialect": OUTPUT_DIALECT,
            "version": __version__,
        },
        "severity": severity,
        "timestamps": timestamps,
    }
    if message is not None:
        finding["message"] = message
    if severity_raw is not None:
        finding["severity_raw"] = severity_raw
    if fingerprint is not None:
        finding["fingerprint"] = dict(fingerprint)

    for key, value in _validate_ext_fields(extensions).items():
        finding[key] = value

    return finding


def build_envelope(
    *,
    findings: list[dict[str, Any]],
    pack_name: str = DEFAULT_PACK_NAME,
    pack_version: str = DEFAULT_PACK_VERSION,
    engine_name: str = ENGINE_NAME,
    engine_version: str = __version__,
    extensions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble a top-level v0 envelope with deterministic finding order and provenance."""
    sorted_findings = sorted(
        findings,
        key=lambda f: (
            f["finding_id"],
            f["scanner"]["name"],
            f["scanner"]["version"],
            f["rule_id"],
            f["location"]["path"],
            f["location"].get("start_line") or 0,
            f["location"].get("start_column") or 0,
            f["evidence_hash"],
            f["severity"],
            f["confidence"],
            f.get("message") or "",
            f["timestamps"].get("scan_time") or "",
            canonical_json(f),
        ),
    )
    envelope: dict[str, Any] = {
        "engine": {
            "name": engine_name,
            "version": engine_version,
        },
        "envelope_version": ENVELOPE_VERSION,
        "ext_dns_schema_provenance": SCHEMA_PROVENANCE,
        "findings": sorted_findings,
        "pack": {
            "name": pack_name,
            "version": pack_version,
        },
    }
    for key, value in _validate_ext_fields(extensions).items():
        envelope[key] = value
    return envelope


def _schema_path() -> Path:
    """Locate the vendored findings-envelope-v0 JSON schema in wheel or source checkout."""
    try:
        pkg_schema = (
            importlib.resources.files("dns_posture") / "schemas" / SCHEMA_FILENAME
        )
        if pkg_schema.is_file():
            return Path(str(pkg_schema))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_schema = Path(__file__).resolve().parents[2] / "schemas" / SCHEMA_FILENAME
    if repo_schema.is_file():
        return repo_schema

    raise FileNotFoundError(f"Could not locate vendored schema {SCHEMA_FILENAME}")


def load_envelope_v0_schema() -> dict[str, Any]:
    """Load the vendored Draft 2020-12 findings envelope v0 schema."""
    return strict_json_loads(_schema_path().read_text(encoding="utf-8"))


def _build_format_checker() -> FormatChecker:
    """Build a FormatChecker that validates RFC 3339 date-time even without optional extras."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        normalize_rfc3339_utc(value)
        return True

    return checker


def validate_envelope(
    data: Any,
    schema: dict[str, Any] | None = None,
) -> list[str]:
    """Validate an envelope object against the vendored v0 schema.

    Returns a sorted list of human-readable validation error strings (empty if valid).
    """
    resolved_schema = schema if schema is not None else load_envelope_v0_schema()
    validator = Draft202012Validator(
        resolved_schema, format_checker=_build_format_checker()
    )
    errors: list[str] = []
    for err in validator.iter_errors(data):
        json_path = ".".join(str(part) for part in err.absolute_path) or "$"
        errors.append(f"{json_path}: {err.message}")
    if isinstance(data, dict):
        for key in data:
            if (
                isinstance(key, str)
                and key.startswith("ext_")
                and not _EXT_KEY_RE.match(key)
            ):
                errors.append(
                    f"{key!r}: extension key does not match {_EXT_KEY_RE.pattern}"
                )
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        for idx, finding in enumerate(data["findings"]):
            if not isinstance(finding, dict):
                continue
            for key in finding:
                if (
                    isinstance(key, str)
                    and key.startswith("ext_")
                    and not _EXT_KEY_RE.match(key)
                ):
                    errors.append(
                        f"findings.{idx}.{key!r}: extension key does not match {_EXT_KEY_RE.pattern}"
                    )
            for hex_field in ("finding_id", "evidence_hash"):
                val = finding.get(hex_field)
                if isinstance(val, str) and not _HEX64_RE.match(val):
                    errors.append(
                        f"findings.{idx}.{hex_field}: must be exactly 64 lowercase hex characters"
                    )
            timestamps = finding.get("timestamps")
            if isinstance(timestamps, dict):
                for ts_field in ("scan_time", "ingested_at"):
                    ts_val = timestamps.get(ts_field)
                    if isinstance(ts_val, str) and not _RFC3339_UTC_RE.match(ts_val):
                        errors.append(
                            f"findings.{idx}.timestamps.{ts_field}: invalid RFC 3339 UTC timestamp"
                        )
            location = finding.get("location")
            if not isinstance(location, dict):
                continue
            start_line = location.get("start_line")
            end_line = location.get("end_line")
            if (
                isinstance(start_line, int)
                and not isinstance(start_line, bool)
                and isinstance(end_line, int)
                and not isinstance(end_line, bool)
                and end_line < start_line
            ):
                errors.append(
                    f"findings.{idx}.location.end_line: "
                    f"end_line ({end_line}) must be >= start_line ({start_line})"
                )
    return sorted(set(errors))
