"""Torrent path/.utf-8 security validation and deterministic flat ASCII sanitizer."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any

from torrent_quarantine.domain.errors import PathSecurityError

MAX_SEGMENT_LENGTH = 200
MAX_PATH_DEPTH = 16
MAX_TOTAL_PATH_LENGTH = 512
MAX_PROMOTED_FILENAME_LENGTH = 180

_NON_SAFE_ASCII_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MULTI_UNDERSCORE_RE = re.compile(r"_+")


def contains_bidi_control(text: str) -> bool:
    """Return True if text contains Unicode BiDi override or isolate code points."""
    for ch in text:
        code = ord(ch)
        if (0x202A <= code <= 0x202E) or (0x2066 <= code <= 0x2069):
            return True
    return False


def contains_control_chars(text: str) -> bool:
    """Return True if text contains NUL, C0, DEL, or C1 control characters."""
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            return True
    return False


def decode_utf8_bytes(raw: Any, *, field_name: str) -> str:
    """Strictly decode a bencoded bytes field as UTF-8."""
    if not isinstance(raw, bytes):
        raise PathSecurityError(
            f"torrent field '{field_name}' must be bytes",
            code="path_invalid_type",
            details={"field": field_name},
        )
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise PathSecurityError(
            f"torrent field '{field_name}' is not valid UTF-8",
            code="path_invalid_utf8",
            details={"field": field_name},
        ) from exc


def validate_path_segment(segment: str, *, max_length: int = MAX_SEGMENT_LENGTH) -> str:
    """Validate a single path segment against traversal, control, BiDi, and length attacks."""
    if not isinstance(segment, str) or not segment:
        raise PathSecurityError("path segment must not be empty", code="path_empty_segment")
    if segment in {".", ".."}:
        raise PathSecurityError(
            f"path traversal segment '{segment}' is forbidden",
            code="path_traversal",
        )
    if "/" in segment or "\\" in segment:
        raise PathSecurityError(
            "path segment must not contain path separators",
            code="path_separator_forbidden",
        )
    if len(segment) >= 2 and segment[0].isascii() and segment[0].isalpha() and segment[1] == ":":
        raise PathSecurityError(
            "drive-letter prefix in path segment is forbidden",
            code="path_drive_prefix",
        )
    if contains_control_chars(segment):
        raise PathSecurityError(
            "path segment contains forbidden control characters",
            code="path_control_chars",
        )
    if contains_bidi_control(segment):
        raise PathSecurityError(
            "path segment contains forbidden Unicode BiDi control characters",
            code="path_bidi_spoofing",
        )
    if len(segment) > max_length:
        raise PathSecurityError(
            f"path segment length {len(segment)} exceeds limit {max_length}",
            code="path_segment_too_long",
            details={"length": len(segment), "max_length": max_length},
        )
    return segment


def validate_relative_path_segments(
    segments: Sequence[str],
    *,
    max_depth: int = MAX_PATH_DEPTH,
    max_total_length: int = MAX_TOTAL_PATH_LENGTH,
    max_segment_length: int = MAX_SEGMENT_LENGTH,
) -> str:
    """Validate a sequence of relative path segments and return '/'-joined path."""
    if not segments:
        raise PathSecurityError("relative path must have at least one segment", code="path_empty")
    if len(segments) > max_depth:
        raise PathSecurityError(
            f"path depth {len(segments)} exceeds limit {max_depth}",
            code="path_depth_exceeded",
            details={"depth": len(segments), "max_depth": max_depth},
        )
    validated = [validate_path_segment(seg, max_length=max_segment_length) for seg in segments]
    joined = "/".join(validated)
    if len(joined) > max_total_length:
        raise PathSecurityError(
            f"total path length {len(joined)} exceeds limit {max_total_length}",
            code="path_length_exceeded",
            details={"length": len(joined), "max_total_length": max_total_length},
        )
    return joined


def validate_torrent_name(info: Mapping[bytes, Any]) -> str:
    """Validate info.name and optional info.name.utf-8 (rejecting mismatches)."""
    if b"name" not in info:
        raise PathSecurityError("torrent info dict is missing 'name'", code="path_missing_name")
    name = decode_utf8_bytes(info[b"name"], field_name="info.name")
    if b"name.utf-8" in info:
        name_utf8 = decode_utf8_bytes(info[b"name.utf-8"], field_name="info.name.utf-8")
        if name_utf8 != name:
            raise PathSecurityError(
                "info.name and info.name.utf-8 do not match",
                code="path_utf8_mismatch",
                details={"field": "info.name"},
            )
    return validate_path_segment(name)


def validate_file_path_segments(file_entry: Mapping[bytes, Any]) -> tuple[str, ...]:
    """Validate a multi-file entry's path and optional path.utf-8 (rejecting mismatches)."""
    raw_path = file_entry.get(b"path")
    if not isinstance(raw_path, list) or not raw_path:
        raise PathSecurityError(
            "torrent file entry must have a non-empty 'path' list",
            code="path_missing_file_path",
        )
    decoded_path = [decode_utf8_bytes(part, field_name="file.path") for part in raw_path]
    if b"path.utf-8" in file_entry:
        raw_utf8 = file_entry[b"path.utf-8"]
        if not isinstance(raw_utf8, list) or not raw_utf8:
            raise PathSecurityError(
                "torrent file entry 'path.utf-8' must be a non-empty list",
                code="path_invalid_type",
                details={"field": "file.path.utf-8"},
            )
        decoded_utf8 = [decode_utf8_bytes(part, field_name="file.path.utf-8") for part in raw_utf8]
        if decoded_utf8 != decoded_path:
            raise PathSecurityError(
                "file path and path.utf-8 do not match",
                code="path_utf8_mismatch",
                details={"field": "file.path"},
            )
    validate_relative_path_segments(decoded_path)
    return tuple(decoded_path)


def normalize_path_key(rel_path: str) -> str:
    """Return Unicode NFC + case-folded key for duplicate path detection."""
    return unicodedata.normalize("NFC", rel_path).casefold()


def extract_extension(path_or_name: str) -> str:
    """Return lowercased final extension including leading dot, or '' if none."""
    basename = path_or_name.rsplit("/", 1)[-1]
    dot = basename.rfind(".")
    if dot <= 0 or dot == len(basename) - 1:
        return ""
    return basename[dot:].lower()


def _split_stem_and_ext(basename: str) -> tuple[str, str]:
    dot = basename.rfind(".")
    if dot <= 0 or dot == len(basename) - 1:
        return basename, ""
    raw_ext = basename[dot + 1 :]
    clean_ext_chars = "".join(ch.lower() for ch in raw_ext if ch.isascii() and ch.isalnum())
    if not clean_ext_chars:
        return basename, ""
    return basename[:dot], "." + clean_ext_chars


def sanitize_flat_filename(
    name: str,
    *,
    max_length: int = MAX_PROMOTED_FILENAME_LENGTH,
) -> str:
    """Produce a flat, safe ASCII filename ([A-Za-z0-9._-], no leading '.'/'-', <= max_length)."""
    if max_length < 8:
        raise PathSecurityError("max_length must be at least 8", code="path_invalid_limit")
    basename = name.rsplit("/", 1)[-1]
    raw_stem, ext = _split_stem_and_ext(basename)
    if len(ext) >= max_length:
        ext = ext[: max_length - 4]
    cleaned = _NON_SAFE_ASCII_RE.sub("_", raw_stem)
    cleaned = _MULTI_UNDERSCORE_RE.sub("_", cleaned)
    cleaned = cleaned.lstrip(".-_").rstrip("_")
    if not cleaned:
        cleaned = "file"
    budget = max_length - len(ext)
    if len(cleaned) > budget:
        cleaned = cleaned[:budget].rstrip("_") or "file"
    return f"{cleaned}{ext}"


def disambiguate_flat_filenames(
    names: Sequence[str],
    *,
    max_length: int = MAX_PROMOTED_FILENAME_LENGTH,
) -> tuple[str, ...]:
    """Sanitize a sequence of filenames and deterministically disambiguate collisions (<stem>__02<ext>)."""
    used: set[str] = set()
    results: list[str] = []
    for raw_name in names:
        base = sanitize_flat_filename(raw_name, max_length=max_length)
        if base.casefold() not in used:
            used.add(base.casefold())
            results.append(base)
            continue
        stem, ext = _split_stem_and_ext(base)
        counter = 2
        while True:
            suffix = f"__{counter:02d}"
            budget = max_length - len(suffix) - len(ext)
            if budget < 1:
                raise PathSecurityError(
                    "cannot fit disambiguation suffix within max_length",
                    code="path_disambiguation_overflow",
                )
            trimmed = stem[:budget].rstrip("_") or "f"
            candidate = f"{trimmed}{suffix}{ext}"
            if candidate.casefold() not in used:
                used.add(candidate.casefold())
                results.append(candidate)
                break
            counter += 1
    return tuple(results)


def sanitize_output_dirname(
    name: str,
    *,
    strip_media_ext: bool = False,
    strict: bool = False,
    max_length: int = MAX_PROMOTED_FILENAME_LENGTH,
) -> str:
    """Sanitize a release/input/custom name into a safe single-segment output directory name."""
    if max_length < 4:
        raise PathSecurityError("max_length must be at least 4", code="path_invalid_limit")
    if not isinstance(name, str) or not name.strip():
        raise PathSecurityError("output folder name must not be empty", code="path_invalid_output_name")
    raw = validate_path_segment(name.strip(), max_length=max_length if strict else max(max_length, MAX_SEGMENT_LENGTH))
    if strip_media_ext and extract_extension(raw) in {".mkv", ".srt"}:
        stem = raw.rsplit(".", 1)[0]
        if stem:
            raw = stem
    cleaned = _NON_SAFE_ASCII_RE.sub("_", raw)
    cleaned = _MULTI_UNDERSCORE_RE.sub("_", cleaned).lstrip(".-_").rstrip("_")
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length].rstrip("_")
    if not cleaned:
        if strict:
            raise PathSecurityError("output folder name has no valid characters", code="path_invalid_output_name")
        return "release"
    return cleaned
