"""Fail-closed torrent preflight policy gate, suspicious sibling blocklist, and allowlist."""

from __future__ import annotations

from collections.abc import Sequence

from torrent_quarantine.domain.errors import PathSecurityError, PreflightPolicyError
from torrent_quarantine.domain.magnet import validate_tracker_url
from torrent_quarantine.domain.models import (
    ParsedTorrent,
    PolicyConfig,
    PreflightDecision,
    TorrentFileEntry,
    TorrentFileKind,
)
from torrent_quarantine.domain.paths import (
    disambiguate_flat_filenames,
    extract_extension,
    normalize_path_key,
    validate_file_path_segments,
    validate_relative_path_segments,
    validate_torrent_name,
)

ALLOWED_EXTENSIONS: frozenset[str] = frozenset({".mkv", ".srt"})

# All suspicious executable/script/package sibling extensions from SPEC.md I4.2.
SUSPICIOUS_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".scr",
        ".bat",
        ".cmd",
        ".com",
        ".msi",
        ".ps1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".hta",
        ".lnk",
        ".pif",
        ".sh",
        ".bash",
        ".zsh",
        ".bin",
        ".run",
        ".appimage",
        ".elf",
        ".dll",
        ".so",
        ".dylib",
        ".dmg",
        ".pkg",
        ".iso",
        ".img",
        ".jar",
        ".apk",
        ".deb",
        ".rpm",
        ".py",
        ".pl",
        ".rb",
    }
)


def _validate_non_negative_int(value: object, *, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PreflightPolicyError(
            f"torrent field '{field_name}' must be a non-negative integer",
            code="preflight_invalid_file_length",
            details={"field": field_name},
        )
    return value


def _classify_extension(extension: str) -> tuple[TorrentFileKind, bool]:
    if extension == ".mkv":
        return "mkv", True
    if extension == ".srt":
        return "srt", True
    return "other", False


def _extract_v1_files(
    torrent: ParsedTorrent,
    torrent_name: str,
) -> tuple[bool, list[tuple[int, str, int]]]:
    info = torrent.info
    has_files = b"files" in info
    has_length = b"length" in info

    if has_files and has_length:
        raise PreflightPolicyError(
            "torrent info dict cannot contain both 'files' and 'length'",
            code="preflight_ambiguous_torrent_structure",
        )
    if not has_files and not has_length:
        if b"file tree" in info or info.get(b"meta version") == 2:
            raise PreflightPolicyError(
                "BitTorrent v2-only torrents without a v1 file list are not supported",
                code="preflight_v2_only_unsupported",
            )
        raise PreflightPolicyError(
            "torrent info dict is missing v1 'files' or 'length'",
            code="preflight_missing_v1_files",
        )

    if has_length:
        size_bytes = _validate_non_negative_int(info[b"length"], field_name="info.length")
        return False, [(1, torrent_name, size_bytes)]

    raw_files = info[b"files"]
    if not isinstance(raw_files, list) or not raw_files:
        raise PreflightPolicyError(
            "multi-file torrent 'files' list must be non-empty",
            code="preflight_empty_files",
        )

    seen_keys: set[str] = set()
    extracted: list[tuple[int, str, int]] = []
    for idx, entry in enumerate(raw_files, start=1):
        if not isinstance(entry, dict):
            raise PreflightPolicyError(
                f"torrent file entry {idx} must be a dict",
                code="preflight_invalid_file_entry",
                details={"index": idx},
            )
        size_bytes = _validate_non_negative_int(entry.get(b"length"), field_name="file.length")
        file_segments = validate_file_path_segments(entry)
        rel_path = validate_relative_path_segments((torrent_name, *file_segments))
        norm_key = normalize_path_key(rel_path)
        if norm_key in seen_keys:
            raise PathSecurityError(
                f"duplicate torrent file path after normalization: '{rel_path}'",
                code="path_duplicate",
                details={"rel_path": rel_path},
            )
        seen_keys.add(norm_key)
        extracted.append((idx, rel_path, size_bytes))
    return True, extracted


def evaluate_preflight(
    torrent: ParsedTorrent,
    policy: PolicyConfig | None = None,
    *,
    expected_infohash_hex: str | None = None,
) -> PreflightDecision:
    """Evaluate a parsed .torrent against all fail-closed preflight policy invariants."""
    cfg = policy if policy is not None else PolicyConfig()

    if expected_infohash_hex is not None:
        expected_norm = expected_infohash_hex.lower()
        actual_norm = torrent.infohash_hex.lower()
        if actual_norm != expected_norm:
            raise PreflightPolicyError(
                "torrent SHA-1(info) does not match expected magnet btih",
                code="preflight_infohash_mismatch",
                details={"expected": expected_norm, "actual": actual_norm},
            )

    torrent_name = validate_torrent_name(torrent.info)
    is_multi_file, raw_entries = _extract_v1_files(torrent, torrent_name)

    suspicious_files: list[str] = []
    provisional_selected: list[tuple[int, str, int, str, TorrentFileKind]] = []
    provisional_all: list[tuple[int, str, int, str, TorrentFileKind, bool]] = []

    for idx, rel_path, size_bytes in raw_entries:
        ext = extract_extension(rel_path)
        if ext in SUSPICIOUS_EXTENSIONS:
            suspicious_files.append(rel_path)
        kind, selected = _classify_extension(ext)
        provisional_all.append((idx, rel_path, size_bytes, ext, kind, selected))
        if selected:
            provisional_selected.append((idx, rel_path, size_bytes, ext, kind))

    if suspicious_files and not cfg.allow_suspicious_siblings:
        raise PreflightPolicyError(
            f"torrent contains {len(suspicious_files)} suspicious executable/script sibling(s)",
            code="preflight_suspicious_siblings",
            details={"suspicious_files": list(suspicious_files)},
        )

    promoted_names = disambiguate_flat_filenames([item[1] for item in provisional_selected])
    promoted_by_index = {
        provisional_selected[pos][0]: promoted_names[pos]
        for pos in range(len(provisional_selected))
    }

    all_entries: list[TorrentFileEntry] = []
    selected_entries: list[TorrentFileEntry] = []
    skipped_entries: list[TorrentFileEntry] = []

    for idx, rel_path, size_bytes, ext, kind, selected in provisional_all:
        entry = TorrentFileEntry(
            index=idx,
            rel_path=rel_path,
            size_bytes=size_bytes,
            extension=ext,
            kind=kind,
            selected=selected,
            promoted_name=promoted_by_index.get(idx),
        )
        all_entries.append(entry)
        if selected:
            selected_entries.append(entry)
        else:
            skipped_entries.append(entry)

    mkv_count = sum(1 for entry in selected_entries if entry.kind == "mkv")
    srt_count = sum(1 for entry in selected_entries if entry.kind == "srt")
    if mkv_count == 0:
        raise PreflightPolicyError(
            "torrent contains no .mkv files eligible for download",
            code="preflight_no_mkv_files",
            details={"total_files": len(all_entries), "srt_count": srt_count},
        )

    if len(selected_entries) > cfg.max_files:
        raise PreflightPolicyError(
            f"selected file count {len(selected_entries)} exceeds max_files {cfg.max_files}",
            code="preflight_max_files_exceeded",
            details={"selected_count": len(selected_entries), "max_files": cfg.max_files},
        )

    selected_total_bytes = 0
    for entry in selected_entries:
        if entry.size_bytes > cfg.max_file_bytes:
            raise PreflightPolicyError(
                f"selected file '{entry.rel_path}' size {entry.size_bytes} exceeds max_file_bytes {cfg.max_file_bytes}",
                code="preflight_max_file_bytes_exceeded",
                details={
                    "rel_path": entry.rel_path,
                    "size_bytes": entry.size_bytes,
                    "max_file_bytes": cfg.max_file_bytes,
                },
            )
        selected_total_bytes += entry.size_bytes

    if selected_total_bytes > cfg.max_total_bytes:
        raise PreflightPolicyError(
            f"selected total size {selected_total_bytes} exceeds max_total_bytes {cfg.max_total_bytes}",
            code="preflight_max_total_bytes_exceeded",
            details={
                "selected_total_bytes": selected_total_bytes,
                "max_total_bytes": cfg.max_total_bytes,
            },
        )

    return PreflightDecision(
        infohash_hex=torrent.infohash_hex.lower(),
        torrent_name=torrent_name,
        is_multi_file=is_multi_file,
        files=tuple(all_entries),
        selected_files=tuple(selected_entries),
        selected_indices=tuple(entry.index for entry in selected_entries),
        skipped_files=tuple(skipped_entries),
        suspicious_files=tuple(suspicious_files),
        mkv_count=mkv_count,
        srt_count=srt_count,
        selected_total_bytes=selected_total_bytes,
    )


def collect_torrent_trackers(
    magnet_trackers: Sequence[str],
    torrent: ParsedTorrent,
) -> tuple[str, ...]:
    """Collect and validate deduplicated http/https/udp trackers from magnet and outer torrent."""
    candidates: list[str] = list(magnet_trackers)
    if torrent.raw_announce is not None:
        try:
            candidates.append(torrent.raw_announce.decode("utf-8", errors="strict"))
        except UnicodeDecodeError:
            pass
    for tier in torrent.raw_announce_list:
        for raw_url in tier:
            try:
                candidates.append(raw_url.decode("utf-8", errors="strict"))
            except UnicodeDecodeError:
                continue

    validated: list[str] = []
    seen: set[str] = set()
    for url in candidates:
        clean = validate_tracker_url(url)
        if clean is not None and clean not in seen:
            seen.add(clean)
            validated.append(clean)
    return tuple(validated)
