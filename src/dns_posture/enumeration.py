"""Deterministic subdomain candidate assembly (zero brute-force probing).

Assembles the sorted, deduplicated union of:
1. BIND zone-file owner names (and wildcard base names)
2. Operator-supplied AXFR artifact owner names (and wildcard base names)
3. CT-log snapshot hostnames (normalized, wildcard-stripped, punycode ASCII)
4. Small pinned finite candidate label set + optional caller-supplied labels
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from dns_posture.capture import CaptureError, normalize_domain
from dns_posture.ct import CtSnapshotData
from dns_posture.safe_io import SafeIOError, reject_unsafe_unicode
from dns_posture.zone import ZoneData

MAX_CANDIDATE_NAMES = 100_000
MAX_CALLER_LABELS = 500

PINNED_CANDIDATE_LABELS: tuple[str, ...] = (
    "_dmarc",
    "autodiscover",
    "ftp",
    "mail",
    "mx",
    "ns1",
    "ns2",
    "smtp",
    "webmail",
    "www",
)

_CANDIDATE_LABEL_RE = re.compile(r"\A[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\Z")


class EnumerationError(ValueError):
    """Raised when candidate labels, scope domains, or candidate bounds are invalid."""


@dataclass(frozen=True)
class EnumerationResult:
    """Deterministic, deduplicated, sorted subdomain candidate assembly result."""

    base_domain: str | None
    candidates: tuple[str, ...]
    candidate_sources: dict[str, tuple[str, ...]]
    out_of_scope_names: tuple[str, ...]
    ct_only_names: tuple[str, ...]
    zone_names_count: int
    axfr_names_count: int
    ct_names_count: int
    pinned_labels_used: tuple[str, ...]
    caller_labels_used: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "axfr_names_count": self.axfr_names_count,
            "base_domain": self.base_domain,
            "caller_labels_used": list(self.caller_labels_used),
            "candidate_count": len(self.candidates),
            "candidate_sources": {
                name: list(sources)
                for name, sources in sorted(self.candidate_sources.items())
            },
            "candidates": list(self.candidates),
            "ct_names_count": self.ct_names_count,
            "ct_only_names": list(self.ct_only_names),
            "out_of_scope_names": list(self.out_of_scope_names),
            "pinned_labels_used": list(self.pinned_labels_used),
            "zone_names_count": self.zone_names_count,
        }


def normalize_candidate_label(label: str) -> str:
    """Validate and normalize a single DNS subdomain candidate label."""
    if not isinstance(label, str):
        raise EnumerationError(
            f"Candidate label must be a string, got {type(label).__name__}"
        )
    try:
        reject_unsafe_unicode(
            label, label="candidate label", allow_newlines_and_tab=False
        )
    except SafeIOError as exc:
        raise EnumerationError(str(exc)) from exc

    norm = label.strip(" ").lower()
    if not norm:
        raise EnumerationError("Candidate label must not be empty")
    if len(norm) > 63:
        raise EnumerationError(f"Candidate label exceeds 63 characters: {norm!r}")
    if not _CANDIDATE_LABEL_RE.match(norm):
        raise EnumerationError(f"Invalid DNS candidate label: {label!r}")
    return norm


def parse_candidate_labels_arg(raw: str) -> tuple[str, ...]:
    """Parse a comma-separated `--candidate-labels` argument cleanly."""
    if not isinstance(raw, str):
        raise EnumerationError("Candidate labels argument must be a string")
    try:
        reject_unsafe_unicode(
            raw, label="--candidate-labels", allow_newlines_and_tab=False
        )
    except SafeIOError as exc:
        raise EnumerationError(str(exc)) from exc
    if not raw.strip(" "):
        raise EnumerationError("--candidate-labels must not be empty")

    labels: set[str] = set()
    parts = raw.split(",")
    if len(parts) > MAX_CALLER_LABELS:
        raise EnumerationError(
            f"--candidate-labels count ({len(parts)}) exceeds maximum ({MAX_CALLER_LABELS})"
        )
    for part in parts:
        labels.add(normalize_candidate_label(part))
    return tuple(sorted(labels))


def _in_scope(name: str, base_domain: str | None) -> bool:
    if base_domain is None:
        return True
    return name == base_domain or name.endswith(f".{base_domain}")


def _add_name(
    name_sources: dict[str, set[str]],
    out_of_scope: set[str],
    *,
    raw_name: str,
    source_tag: str,
    base_domain: str | None,
    max_candidates: int,
) -> None:
    try:
        normalized = normalize_domain(raw_name)
    except CaptureError as exc:
        raise EnumerationError(f"Invalid candidate domain {raw_name!r}: {exc}") from exc

    if not _in_scope(normalized, base_domain):
        out_of_scope.add(normalized)
        return

    if normalized not in name_sources:
        if len(name_sources) >= max_candidates:
            raise EnumerationError(
                f"Assembled candidate count exceeds maximum allowed ({max_candidates})"
            )
        name_sources[normalized] = set()
    name_sources[normalized].add(source_tag)


def assemble_candidates(
    *,
    base_domain: str | None = None,
    zone: ZoneData | None = None,
    axfr: ZoneData | None = None,
    ct: CtSnapshotData | None = None,
    include_pinned_labels: bool = True,
    caller_labels: Sequence[str] = (),
    max_candidates: int = MAX_CANDIDATE_NAMES,
) -> EnumerationResult:
    """Assemble the deterministic, deduplicated, canonically sorted candidate union."""
    resolved_base: str | None = None
    if base_domain is not None:
        try:
            resolved_base = normalize_domain(base_domain)
        except CaptureError as exc:
            raise EnumerationError(
                f"Invalid base domain {base_domain!r}: {exc}"
            ) from exc
    elif zone is not None and zone.origin is not None:
        resolved_base = zone.origin
    elif axfr is not None and axfr.origin is not None:
        resolved_base = axfr.origin
    elif ct is not None and ct.domain is not None:
        resolved_base = ct.domain

    name_sources: dict[str, set[str]] = {}
    out_of_scope: set[str] = set()

    if resolved_base is not None:
        # Ensure base domain is only added when coming from a source or labels.
        pass

    zone_names: set[str] = set()
    if zone is not None:
        zone_names.update(zone.owner_names)
        zone_names.update(zone.wildcard_owners)
        for name in sorted(zone_names):
            _add_name(
                name_sources,
                out_of_scope,
                raw_name=name,
                source_tag="zone",
                base_domain=resolved_base,
                max_candidates=max_candidates,
            )

    axfr_names: set[str] = set()
    if axfr is not None:
        axfr_names.update(axfr.owner_names)
        axfr_names.update(axfr.wildcard_owners)
        for name in sorted(axfr_names):
            _add_name(
                name_sources,
                out_of_scope,
                raw_name=name,
                source_tag="axfr",
                base_domain=resolved_base,
                max_candidates=max_candidates,
            )

    ct_names: set[str] = set()
    if ct is not None:
        ct_names.update(ct.names)
        for name in sorted(ct_names):
            _add_name(
                name_sources,
                out_of_scope,
                raw_name=name,
                source_tag="ct",
                base_domain=resolved_base,
                max_candidates=max_candidates,
            )

    normalized_caller: set[str] = set()
    for raw_label in caller_labels:
        normalized_caller.add(normalize_candidate_label(raw_label))
    if len(normalized_caller) > MAX_CALLER_LABELS:
        raise EnumerationError(
            f"Caller label count ({len(normalized_caller)}) exceeds maximum ({MAX_CALLER_LABELS})"
        )
    if normalized_caller and resolved_base is None:
        raise EnumerationError(
            "Cannot expand caller_labels without a base domain or zone origin"
        )

    pinned_used: list[str] = []
    caller_used: list[str] = []
    if resolved_base is not None:
        if include_pinned_labels:
            for label in sorted(PINNED_CANDIDATE_LABELS):
                candidate = f"{label}.{resolved_base}"
                if len(candidate) <= 253:
                    pinned_used.append(label)
                    _add_name(
                        name_sources,
                        out_of_scope,
                        raw_name=candidate,
                        source_tag="pinned_label",
                        base_domain=resolved_base,
                        max_candidates=max_candidates,
                    )

        for label in sorted(normalized_caller):
            candidate = f"{label}.{resolved_base}"
            if len(candidate) > 253:
                raise EnumerationError(
                    f"Candidate domain exceeds 253 characters: {candidate!r}"
                )
            caller_used.append(label)
            _add_name(
                name_sources,
                out_of_scope,
                raw_name=candidate,
                source_tag="caller_label",
                base_domain=resolved_base,
                max_candidates=max_candidates,
            )

    sorted_candidates = tuple(sorted(name_sources))
    candidate_sources = {
        name: tuple(sorted(name_sources[name])) for name in sorted_candidates
    }
    observed_in_zone = zone_names | axfr_names
    ct_only = tuple(
        sorted(
            name
            for name in sorted_candidates
            if "ct" in name_sources[name] and name not in observed_in_zone
        )
    )

    return EnumerationResult(
        base_domain=resolved_base,
        candidates=sorted_candidates,
        candidate_sources=candidate_sources,
        out_of_scope_names=tuple(sorted(out_of_scope)),
        ct_only_names=ct_only,
        zone_names_count=len(zone_names),
        axfr_names_count=len(axfr_names),
        ct_names_count=len(ct_names),
        pinned_labels_used=tuple(sorted(pinned_used)),
        caller_labels_used=tuple(sorted(caller_used)),
    )
