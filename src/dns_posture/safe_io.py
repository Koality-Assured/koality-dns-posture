"""Hardened cross-platform file I/O and Unicode safety helpers.

Implements Wave 1 security invariants:
- Rejects Unicode Cc (C0, DEL, C1), Cf (BiDi/zero-width/BOM), Cs (lone surrogates),
  and U+2028/U+2029 before any stripping.
- Rejects Windows drive-relative paths (`D:foo`), rooted-without-drive paths (`\\foo`),
  Alternate Data Streams (`:stream`), trailing separators, UNC/device prefixes, and
  reserved DOS device names (`NUL`, `CON`, `PRN`, `AUX`, `COM1`..`COM9`, `LPT1`..`LPT9`).
- Checks BOTH non-collapsed AND `os.path.normpath`-collapsed path prefixes for symlinks
  and NTFS reparse points/junctions (defeating both `junc\\..\\outside` and Win32 lexical
  collapse `no_such_dir\\..\\junc\\file`).
- Single-descriptor `os.open` (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_BINARY`) with
  pre-open `lstat` `S_ISREG`, post-open `fstat` `S_ISREG` + `(st_dev, st_ino)` match,
  and chunked size-capped reads.
- Atomic writes with `lstat` target probe, output-vs-input collision detection
  (`normcase(realpath)` + `os.path.samestat`), and POSIX `os.fchmod` mode preservation.
"""

from __future__ import annotations

import os
import re
import stat
import tempfile
import unicodedata
from collections.abc import Sequence
from pathlib import Path

DEFAULT_MAX_ZONE_BYTES = 16 * 1024 * 1024  # 16 MiB
DEFAULT_MAX_CT_BYTES = 32 * 1024 * 1024  # 32 MiB
DEFAULT_MAX_OUTPUT_BYTES = 64 * 1024 * 1024  # 64 MiB
_READ_CHUNK_BYTES = 65_536

_REPARSE_ATTR = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))
_DRIVE_ABS_RE = re.compile(r"\A[A-Za-z]:[\\/]")
_DRIVE_REL_RE = re.compile(r"\A[A-Za-z]:(?![\\/])")
_DOS_DEVICE_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        "CLOCK$",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
    }
)
_ALLOWED_TEXT_CC = frozenset({"\n", "\r", "\t"})


class SafeIOError(ValueError):
    """Raised when a path or file violates safe I/O or Unicode invariants."""


def reject_unsafe_unicode(
    text: str,
    *,
    label: str = "input",
    allow_newlines_and_tab: bool = False,
) -> None:
    """Reject Unicode Cc, Cf, Cs, and U+2028/U+2029 characters before stripping.

    When `allow_newlines_and_tab=True`, ASCII LF/CR/TAB are permitted for
    multi-line text files while all other C0, DEL, C1, Cf, Cs, and line/paragraph
    separators remain rejected.
    """
    if not isinstance(text, str):
        raise SafeIOError(f"{label} must be a string, got {type(text).__name__}")
    for idx, ch in enumerate(text):
        if allow_newlines_and_tab and ch in _ALLOWED_TEXT_CC:
            continue
        if ch in ("\u2028", "\u2029"):
            raise SafeIOError(
                f"{label} contains forbidden Unicode line/paragraph separator "
                f"U+{ord(ch):04X} at offset {idx}"
            )
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs"):
            raise SafeIOError(
                f"{label} contains forbidden Unicode {cat} character "
                f"U+{ord(ch):04X} at offset {idx}"
            )


def _is_symlink_or_reparse(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = int(getattr(st, "st_file_attributes", 0))
    return bool(attrs & _REPARSE_ATTR)


def _is_dos_device_name(component: str) -> bool:
    # DOS device names match case-insensitively with optional trailing dots/spaces
    # and optional extension (e.g. "NUL", "nul.txt", "aux .zone", "CON ", "CONIN$").
    stripped = component.rstrip(" .")
    if not stripped:
        return False
    base = stripped.split(".", 1)[0].rstrip(" ").upper()
    return base in _DOS_DEVICE_NAMES


def _split_components(path_str: str) -> tuple[str, list[str]]:
    """Split a path into (prefix_root, raw_segments) without collapsing '..'."""
    if _DRIVE_ABS_RE.match(path_str):
        root = path_str[:3]  # e.g. "C:\\" or "C:/"
        rest = path_str[3:]
        parts = [seg for seg in re.split(r"[\\/]+", rest) if seg != ""]
        return root, parts
    if path_str.startswith(("/", "\\")):
        root = path_str[0]
        rest = path_str[1:]
        parts = [seg for seg in re.split(r"[\\/]+", rest) if seg != ""]
        return root, parts
    parts = [seg for seg in re.split(r"[\\/]+", path_str) if seg != ""]
    return "", parts


def _check_dos_devices(path_str: str, label: str) -> None:
    _, parts = _split_components(path_str)
    for seg in parts:
        if seg in (".", ".."):
            continue
        if _is_dos_device_name(seg):
            raise SafeIOError(f"{label} contains reserved DOS device name {seg!r}")


def _check_prefixes_for_links(
    path_str: str,
    *,
    label: str,
    stop_on_missing: bool,
) -> None:
    """Inspect every path prefix via `os.lstat` for symlinks or NTFS reparse points."""
    root, parts = _split_components(path_str)
    if not parts:
        return

    if root:
        current = root
        base_is_rel = False
    else:
        current = os.getcwd()
        base_is_rel = True

    if base_is_rel:
        # Also verify the segments will be joined cleanly from cwd without trusting
        # symlinked cwd ancestors? Only validate the supplied path segments directly,
        # matching caller-provided relative paths cleanly.
        pass

    for seg in parts:
        candidate = os.path.join(current, seg)
        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            if stop_on_missing:
                return
            current = candidate
            continue
        except OSError as exc:
            raise SafeIOError(
                f"{label} prefix inspection failed for {candidate!r}: {exc}"
            ) from exc

        if _is_symlink_or_reparse(st):
            raise SafeIOError(
                f"{label} traverses a symlink or reparse point at {candidate!r}"
            )
        current = candidate


def validate_safe_path(
    path: str | Path,
    *,
    label: str = "path",
    check_symlinks: bool = True,
) -> str:
    """Validate path syntax and reject symlink/junction traversal on both forms.

    Checks both the non-collapsed path (catches `junc\\..\\outside`) and the
    `os.path.normpath`-collapsed path (catches Win32 `no_such_dir\\..\\junc\\file`).
    """
    if path is None:
        raise SafeIOError(f"{label} must not be None")
    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise SafeIOError(f"{label} must be a path-like string") from exc

    if not isinstance(raw, str):
        raise SafeIOError(f"{label} must be a text path, got {type(raw).__name__}")

    reject_unsafe_unicode(raw, label=label, allow_newlines_and_tab=False)

    if not raw:
        raise SafeIOError(f"{label} must not be empty")

    if raw.endswith(("/", "\\")):
        raise SafeIOError(f"{label} must not end with a path separator: {raw!r}")

    if raw.startswith(("\\\\", "//")):
        raise SafeIOError(f"{label} must not use UNC or device path prefix: {raw!r}")

    if _DRIVE_REL_RE.match(raw):
        raise SafeIOError(f"{label} must not be a Windows drive-relative path: {raw!r}")

    if os.name == "nt" and raw.startswith(("/", "\\")):
        raise SafeIOError(
            f"{label} must not be a rooted path without drive letter: {raw!r}"
        )

    # Check Alternate Data Streams (any ':' other than an absolute Windows drive prefix)
    tail = raw[2:] if _DRIVE_ABS_RE.match(raw) else raw
    if ":" in tail:
        raise SafeIOError(
            f"{label} must not contain ':' (Alternate Data Stream rejected): {raw!r}"
        )

    collapsed = os.path.normpath(raw)
    if collapsed in ("", ".") or collapsed.endswith(("/", "\\")):
        # Note: reject degenerate paths like "a/.." or "a/." resolving to "." or root.
        if raw.endswith(("/", "\\")) or collapsed in ("", "."):
            raise SafeIOError(f"{label} does not refer to a regular file: {raw!r}")

    if os.name == "nt":
        for _check_str in (raw, collapsed):
            _, _segs = _split_components(_check_str)
            for _seg in _segs:
                if _seg in (".", ".."):
                    continue
                if _seg.endswith((" ", ".")):
                    raise SafeIOError(
                        f"{label} component must not end with space or dot on Windows: {_seg!r}"
                    )

    _check_dos_devices(raw, label)
    _check_dos_devices(collapsed, label)

    if check_symlinks:
        # 1. Non-collapsed prefix walk catches `junc_dir\..\outside`
        _check_prefixes_for_links(raw, label=label, stop_on_missing=True)
        # 2. Collapsed prefix walk catches Win32 lexical collapse `no_such_dir\..\junc_dir\file`
        if collapsed != raw:
            _check_prefixes_for_links(collapsed, label=label, stop_on_missing=True)

    return raw


def _open_readonly_flags() -> int:
    flags = os.O_RDONLY
    flags |= int(getattr(os, "O_NOFOLLOW", 0))
    flags |= int(getattr(os, "O_NONBLOCK", 0))
    flags |= int(getattr(os, "O_BINARY", 0))
    return flags


def safe_read_bytes(
    path: str | Path,
    *,
    max_bytes: int,
    label: str = "input file",
) -> bytes:
    """Safely read a regular file with single-descriptor fd checks and size cap."""
    if max_bytes <= 0:
        raise SafeIOError(f"max_bytes must be positive, got {max_bytes}")

    raw = validate_safe_path(path, label=label, check_symlinks=True)

    try:
        pre_st = os.lstat(raw)
    except OSError as exc:
        raise SafeIOError(f"Failed to stat {label} {raw!r}: {exc}") from exc

    if _is_symlink_or_reparse(pre_st):
        raise SafeIOError(f"{label} must not be a symlink or reparse point: {raw!r}")
    if not stat.S_ISREG(pre_st.st_mode):
        raise SafeIOError(f"{label} is not a regular file: {raw!r}")
    if pre_st.st_size > max_bytes:
        raise SafeIOError(
            f"{label} exceeds maximum size of {max_bytes} bytes ({pre_st.st_size} bytes)"
        )

    flags = _open_readonly_flags()
    try:
        fd = os.open(raw, flags)
    except OSError as exc:
        raise SafeIOError(f"Failed to open {label} {raw!r}: {exc}") from exc

    try:
        post_st = os.fstat(fd)
        if not stat.S_ISREG(post_st.st_mode):
            raise SafeIOError(f"{label} descriptor is not a regular file: {raw!r}")
        if (pre_st.st_dev, pre_st.st_ino) != (post_st.st_dev, post_st.st_ino):
            raise SafeIOError(
                f"{label} changed between lstat and open (possible race): {raw!r}"
            )
        if post_st.st_size > max_bytes:
            raise SafeIOError(
                f"{label} exceeds maximum size of {max_bytes} bytes ({post_st.st_size} bytes)"
            )

        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = (max_bytes + 1) - total
            to_read = _READ_CHUNK_BYTES if remaining > _READ_CHUNK_BYTES else remaining
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise SafeIOError(
                    f"{label} exceeded maximum size of {max_bytes} bytes while reading"
                )
            chunks.append(chunk)
        return b"".join(chunks)
    except SafeIOError:
        raise
    except OSError as exc:
        raise SafeIOError(f"Failed to read {label} {raw!r}: {exc}") from exc
    finally:
        os.close(fd)


def safe_read_utf8_text(
    path: str | Path,
    *,
    max_bytes: int,
    label: str = "input file",
    reject_controls: bool = True,
) -> str:
    """Safely read a regular UTF-8 text file and optionally reject control/invisible chars."""
    raw_bytes = safe_read_bytes(path, max_bytes=max_bytes, label=label)
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SafeIOError(f"{label} is not valid UTF-8: {exc}") from exc
    if reject_controls:
        reject_unsafe_unicode(text, label=label, allow_newlines_and_tab=True)
    return text


def _normalize_collision_path(path_str: str) -> str:
    real = os.path.realpath(path_str)
    root, segs = _split_components(real)
    cleaned_segs = [seg if seg in (".", "..") else seg.rstrip(" .") for seg in segs]
    joined = (
        os.path.join(root, *cleaned_segs)
        if root
        else os.path.join(*cleaned_segs)
        if cleaned_segs
        else real
    )
    return os.path.normcase(os.path.normpath(joined))


def _check_output_collision(
    target_raw: str,
    target_st: os.stat_result | None,
    forbidden_inputs: Sequence[str | Path],
) -> None:
    if not forbidden_inputs:
        return
    target_norm = _normalize_collision_path(target_raw)
    for inp in forbidden_inputs:
        if inp is None:
            continue
        inp_str = os.fspath(inp)
        if not inp_str:
            continue
        inp_norm = _normalize_collision_path(inp_str)
        if target_norm == inp_norm:
            raise SafeIOError(
                f"Output path {target_raw!r} collides with input path {inp_str!r}"
            )
        if target_st is not None:
            try:
                inp_st = os.lstat(inp_str)
            except OSError:
                continue
            if os.path.samestat(target_st, inp_st):
                raise SafeIOError(
                    f"Output path {target_raw!r} refers to the same file as input {inp_str!r}"
                )


def safe_write_bytes(
    path: str | Path,
    data: bytes,
    *,
    forbidden_inputs: Sequence[str | Path] = (),
    max_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    label: str = "output file",
) -> None:
    """Atomically write bytes to `path` with symlink, collision, and mode safeguards."""
    if len(data) > max_bytes:
        raise SafeIOError(
            f"{label} payload exceeds maximum size of {max_bytes} bytes ({len(data)} bytes)"
        )

    raw = validate_safe_path(path, label=label, check_symlinks=True)

    target_st: os.stat_result | None = None
    existing_mode: int | None = None
    try:
        target_st = os.lstat(raw)
    except FileNotFoundError:
        target_st = None
    except OSError as exc:
        raise SafeIOError(f"Failed to probe {label} {raw!r}: {exc}") from exc

    if target_st is not None:
        if _is_symlink_or_reparse(target_st):
            raise SafeIOError(
                f"{label} must not be a symlink or reparse point: {raw!r}"
            )
        if not stat.S_ISREG(target_st.st_mode):
            raise SafeIOError(f"{label} target is not a regular file: {raw!r}")
        existing_mode = stat.S_IMODE(target_st.st_mode) & 0o777

    _check_output_collision(raw, target_st, forbidden_inputs)

    parent = os.path.dirname(raw) or "."
    if parent != ".":
        # Validate parent directory prefixes before creating missing parents.
        _check_prefixes_for_links(parent, label=label, stop_on_missing=True)
        collapsed_parent = os.path.normpath(parent)
        if collapsed_parent != parent:
            _check_prefixes_for_links(
                collapsed_parent, label=label, stop_on_missing=True
            )
        try:
            os.makedirs(parent, exist_ok=True)
        except OSError as exc:
            raise SafeIOError(
                f"Failed to create parent directory for {label} {raw!r}: {exc}"
            ) from exc

    # Re-check target directory itself after creation.
    try:
        parent_st = os.lstat(parent)
    except OSError as exc:
        raise SafeIOError(
            f"Failed to stat parent directory for {label} {raw!r}: {exc}"
        ) from exc
    if _is_symlink_or_reparse(parent_st):
        raise SafeIOError(
            f"{label} parent directory must not be a symlink or reparse point: {parent!r}"
        )

    fd, tmp_path = tempfile.mkstemp(prefix=".dpc-tmp-", dir=parent)
    try:
        view = memoryview(data)
        written = 0
        total = len(data)
        while written < total:
            n = os.write(fd, view[written:])
            if n <= 0:
                raise SafeIOError(f"Short write while writing {label} {raw!r}")
            written += n

        if existing_mode is not None and hasattr(os, "fchmod"):
            os.fchmod(fd, existing_mode & 0o777)

        os.fsync(fd)
        os.close(fd)
        fd = -1

        # Re-verify target wasn't replaced with a symlink/reparse point before replace.
        try:
            post_target = os.lstat(raw)
        except FileNotFoundError:
            post_target = None
        if post_target is not None:
            if _is_symlink_or_reparse(post_target) or not stat.S_ISREG(
                post_target.st_mode
            ):
                raise SafeIOError(
                    f"{label} target became unsafe before atomic replace: {raw!r}"
                )

        os.replace(tmp_path, raw)
        tmp_path = ""
    except SafeIOError:
        raise
    except OSError as exc:
        raise SafeIOError(f"Failed to write {label} {raw!r}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
