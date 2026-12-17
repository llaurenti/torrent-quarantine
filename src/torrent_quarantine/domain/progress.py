"""Pure-Python aria2c progress line parser and single-line stage formatters."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Literal

from torrent_quarantine.domain.job_state import JobStage, sanitize_terminal_text
from torrent_quarantine.domain.models import PreflightDecision

_UNIT_MULTIPLIERS: dict[str, int] = {
    "B": 1, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3, "TiB": 1024**4, "PiB": 1024**5,
    "KB": 1000, "MB": 1000**2, "GB": 1000**3, "TB": 1000**4,
}
_BINARY_UNITS: tuple[tuple[str, int], ...] = (
    ("PiB", 1024**5), ("TiB", 1024**4), ("GiB", 1024**3), ("MiB", 1024**2), ("KiB", 1024), ("B", 1),
)
_SIZE_RE = re.compile(r"^(\d+(?:\.\d+)?)(B|KiB|MiB|GiB|TiB|PiB|KB|MB|GB|TB)$")
_ETA_PART_RE = re.compile(r"(\d+)([dhms])")
_ETA_UNIT_SECONDS: dict[str, int] = {"d": 86400, "h": 3600, "m": 60, "s": 1}
_BRACKET_RE = re.compile(r"\[#([^\]]+)\]")
_HEADER_RE = re.compile(r"^([0-9a-fA-F]{6,16})\s+(\S+?)/(\S+?)(?:\((\d+(?:\.\d+)?)%\))?$")
_LINE_SPLIT_RE = re.compile(r"[\r\n]+")


@dataclass(frozen=True)
class Aria2Progress:
    """Numeric-only progress snapshot parsed from an aria2c status line."""

    gid: str
    downloaded_bytes: int
    total_bytes: int
    percent: float
    connections: int | None = None
    seeders: int | None = None
    download_speed_bps: int | None = None
    upload_speed_bps: int | None = None
    eta_seconds: int | None = None


@dataclass(frozen=True)
class DownloadProgressSample:
    """Host-level Stage 1b progress sample from aria2c or disk-byte fallback."""

    downloaded_bytes: int
    total_bytes: int | None
    percent: float | None
    speed_bps: int | None = None
    eta_seconds: int | None = None
    peers: int | None = None
    seeders: int | None = None
    source: Literal["aria2", "disk"] = "aria2"


@dataclass(frozen=True)
class ProgressEvent:
    """Structured progress event emitted across all pipeline stages."""

    stage: JobStage
    job_id: str
    downloaded_bytes: int | None = None
    total_bytes: int | None = None
    percent: float | None = None
    speed_bps: int | None = None
    eta_seconds: int | None = None
    peers: int | None = None
    seeders: int | None = None
    mkv_count: int | None = None
    srt_count: int | None = None
    file_count: int | None = None
    output_dir: str | None = None
    error_code: str | None = None
    message: str | None = None


def parse_size_bytes(token: str) -> int | None:
    """Parse an aria2c byte size token (B..PiB, KB..TB) into non-negative bytes."""
    match = _SIZE_RE.fullmatch(token.strip())
    if match is None:
        return None
    value = float(match.group(1))
    if not math.isfinite(value) or value < 0.0:
        return None
    return int(round(value * _UNIT_MULTIPLIERS[match.group(2)]))


def parse_eta_seconds(token: str) -> int | None:
    """Parse a compound aria2c ETA duration (e.g. 2d3h4m5s, 21m20s, 45s) into seconds."""
    raw = token.strip()
    if not raw:
        return None
    pos, total, seen = 0, 0, set()
    for match in _ETA_PART_RE.finditer(raw):
        if match.start() != pos or match.group(2) in seen:
            return None
        seen.add(match.group(2))
        total += int(match.group(1)) * _ETA_UNIT_SECONDS[match.group(2)]
        pos = match.end()
    return total if pos == len(raw) and seen else None


def _parse_bracket_body(body: str) -> Aria2Progress | None:
    tokens = body.strip().split()
    if len(tokens) < 2:
        return None
    header = _HEADER_RE.fullmatch(f"{tokens[0]} {tokens[1]}")
    if header is None:
        return None
    done_bytes = parse_size_bytes(header.group(2))
    total_bytes = parse_size_bytes(header.group(3))
    if done_bytes is None or total_bytes is None:
        return None
    pct_str = header.group(4)
    raw_pct = float(pct_str) if pct_str is not None else (100.0 * done_bytes / total_bytes if total_bytes > 0 else 0.0)
    percent = min(100.0, max(0.0, raw_pct)) if math.isfinite(raw_pct) else 0.0
    connections = seeders = dl_bps = ul_bps = eta_sec = None
    for tok in tokens[2:]:
        if tok.startswith("CN:") and tok[3:].isdigit():
            connections = int(tok[3:])
        elif tok.startswith("SD:") and tok[3:].isdigit():
            seeders = int(tok[3:])
        elif tok.startswith("DL:"):
            dl_bps = parse_size_bytes(tok[3:].removesuffix("/s"))
        elif tok.startswith("UL:"):
            ul_bps = parse_size_bytes(tok[3:].split("(", 1)[0].removesuffix("/s"))
        elif tok.startswith("ETA:"):
            eta_sec = parse_eta_seconds(tok[4:])
    return Aria2Progress(
        gid=header.group(1).lower(),
        downloaded_bytes=done_bytes,
        total_bytes=total_bytes,
        percent=percent,
        connections=connections,
        seeders=seeders,
        download_speed_bps=dl_bps,
        upload_speed_bps=ul_bps,
        eta_seconds=eta_sec,
    )


def parse_aria2_progress_line(line: str) -> Aria2Progress | None:
    """Parse the latest valid [#hex done/total(pct%) ...] block from a single line."""
    for match in reversed(list(_BRACKET_RE.finditer(line))):
        parsed = _parse_bracket_body(match.group(1))
        if parsed is not None:
            return parsed
    return None


def parse_aria2_progress_tail(tail: str) -> Aria2Progress | None:
    """Scan backward over an aria2c stdout tail and return the newest valid progress."""
    if not tail:
        return None
    for segment in reversed(_LINE_SPLIT_RE.split(tail)):
        if "[#" in segment and (parsed := parse_aria2_progress_line(segment)) is not None:
            return parsed
    return None


def sample_from_aria2(progress: Aria2Progress, *, host_total_bytes: int | None = None) -> DownloadProgressSample:
    """Convert an Aria2Progress into a DownloadProgressSample."""
    total = (
        host_total_bytes
        if (host_total_bytes is not None and host_total_bytes > 0)
        else (progress.total_bytes if progress.total_bytes > 0 else None)
    )
    percent = (
        min(100.0, max(0.0, 100.0 * progress.downloaded_bytes / total))
        if (total is not None and progress.total_bytes == 0)
        else progress.percent
    )
    return DownloadProgressSample(
        downloaded_bytes=progress.downloaded_bytes,
        total_bytes=total,
        percent=percent,
        speed_bps=progress.download_speed_bps,
        eta_seconds=progress.eta_seconds,
        peers=progress.connections,
        seeders=progress.seeders,
        source="aria2",
    )


def sample_from_disk_bytes(disk_bytes: int, total_bytes: int | None) -> DownloadProgressSample:
    """Synthesize a fallback progress sample from host-measured dl/ bytes."""
    clamped = max(0, disk_bytes)
    pct = min(99.9, max(0.0, 100.0 * clamped / total_bytes)) if (total_bytes is not None and total_bytes > 0) else None
    return DownloadProgressSample(downloaded_bytes=clamped, total_bytes=total_bytes, percent=pct, source="disk")


def format_bytes(num_bytes: int) -> str:
    """Format a non-negative byte count using binary IEC units (B..PiB)."""
    val = max(0, num_bytes)
    for unit, scale in _BINARY_UNITS:
        if val >= scale or unit == "B":
            return f"{val} B" if unit == "B" else f"{val / scale:.1f} {unit}"
    return f"{val} B"


def format_byte_pair(downloaded: int, total: int | None) -> str:
    """Format downloaded/total using total's unit (e.g. '1.5/10.0 GiB')."""
    dl = max(0, downloaded)
    if total is None or total <= 0:
        return format_bytes(dl)
    for unit, scale in _BINARY_UNITS:
        if total >= scale or unit == "B":
            return f"{dl}/{total} B" if unit == "B" else f"{dl / scale:.1f}/{total / scale:.1f} {unit}"
    return f"{dl}/{total} B"


def format_eta(seconds: int) -> str:
    """Format non-negative seconds as compact duration (e.g. '21m20s', '1d2h')."""
    rem = max(0, seconds)
    if rem == 0:
        return "0s"
    parts: list[str] = []
    for unit, scale in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        qty, rem = divmod(rem, scale)
        if qty:
            parts.append(f"{qty}{unit}")
    return "".join(parts)


def format_progress_event(event: ProgressEvent) -> str:
    """Render a sanitized single-line stage progress message, omitting None segments."""
    stage = event.stage
    job_id = sanitize_terminal_text(event.job_id)
    out_dir = sanitize_terminal_text(event.output_dir) if event.output_dir else None
    if stage is JobStage.FETCHING_METADATA:
        return f"[1a metadata] {sanitize_terminal_text(event.message) if event.message else 'fetching .torrent...'}"
    if stage is JobStage.PREFLIGHT:
        counts = [f"{c} {k}" for c, k in ((event.mkv_count, "mkv"), (event.srt_count, "srt")) if c is not None]
        size = f" ({format_bytes(event.total_bytes)})" if event.total_bytes is not None else ""
        return f"[preflight]   {', '.join(counts) if counts else 'evaluating torrent...'}{size}"
    if stage is JobStage.DOWNLOADING:
        segs: list[str] = []
        if event.downloaded_bytes is not None:
            pair = format_byte_pair(event.downloaded_bytes, event.total_bytes)
            segs.append(f"{pair} ({event.percent:.1f}%)" if event.percent is not None else pair)
        elif event.percent is not None:
            segs.append(f"{event.percent:.1f}%")
        if event.speed_bps is not None:
            segs.append(f"{format_bytes(event.speed_bps)}/s")
        if event.peers is not None and event.seeders is not None:
            segs.append(f"peers {event.peers} ({event.seeders} seeds)")
        elif event.peers is not None:
            segs.append(f"peers {event.peers}")
        elif event.seeders is not None:
            segs.append(f"{event.seeders} seeds")
        if event.eta_seconds is not None:
            segs.append(f"ETA {format_eta(event.eta_seconds)}")
        return f"[1b download] {' | '.join(segs) if segs else 'downloading...'}"
    if stage is JobStage.PAUSED:
        stats = [
            *([] if event.downloaded_bytes is None else [format_byte_pair(event.downloaded_bytes, event.total_bytes)]),
            *([] if event.percent is None else [f"{event.percent:.1f}%"]),
        ]
        detail = f" ({', '.join(stats)})" if stats else ""
        return f"[paused]      {job_id}{detail} — resume: torrent-quarantine resume {job_id}"
    if stage is JobStage.STAGE2A_REMUX:
        return f"[2a remux]    {f'remuxing {event.file_count} file(s)...' if event.file_count is not None else 'remuxing...'}"
    if stage is JobStage.STAGE2B_AUDIT:
        return f"[2b audit]    {f'auditing {event.file_count} file(s)...' if event.file_count is not None else 'auditing...'}"
    if stage is JobStage.PROMOTING:
        if event.file_count is not None and out_dir:
            return f"[promote]     {event.file_count} file(s) -> {out_dir}"
        if event.file_count is not None:
            return f"[promote]     {event.file_count} file(s)..."
        return f"[promote]     promoting -> {out_dir}" if out_dir else "[promote]     promoting..."
    if stage is JobStage.COMPLETED:
        parts = [job_id, f"promoted {event.file_count} file(s)" if event.file_count is not None else "completed"]
        if out_dir:
            parts.append(f"-> {out_dir}")
        return f"[done]        {' '.join(parts)}"
    parts = [job_id]
    if event.error_code:
        parts.append(f"[{sanitize_terminal_text(event.error_code)}]")
    if event.message:
        parts.append(sanitize_terminal_text(event.message))
    return f"[failed]      {' '.join(parts)}"


def format_preflight_summary(decision: PreflightDecision, *, target_output_dir: str | None = None) -> str:
    """Render a sanitized human-readable Stage 1a preflight file list for confirmation."""
    lines: list[str] = [
        f"Torrent:  {sanitize_terminal_text(decision.torrent_name)}",
        f"Infohash: {sanitize_terminal_text(decision.infohash_hex)}",
    ]
    if target_output_dir is not None:
        lines.append(f"Output:   {sanitize_terminal_text(target_output_dir)}")
    lines.append(
        f"Selected ({len(decision.selected_files)} file(s), "
        f"{decision.mkv_count} mkv, {decision.srt_count} srt, "
        f"{format_bytes(decision.selected_total_bytes)}):"
    )
    for entry in decision.selected_files:
        rel = sanitize_terminal_text(entry.rel_path)
        promoted = sanitize_terminal_text(entry.promoted_name) if entry.promoted_name else None
        rename = f" -> {promoted}" if promoted and promoted != rel else ""
        lines.append(f"  [{entry.index}] ({entry.kind}, {format_bytes(entry.size_bytes)}) {rel}{rename}")
    if decision.skipped_files:
        lines.append(f"Skipped ({len(decision.skipped_files)} file(s)):")
        for entry in decision.skipped_files:
            lines.append(f"  [{entry.index}] ({entry.kind}, {format_bytes(entry.size_bytes)}) {sanitize_terminal_text(entry.rel_path)}")
    if decision.suspicious_files:
        lines.append(f"WARNING suspicious siblings ({len(decision.suspicious_files)}):")
        for name in decision.suspicious_files:
            lines.append(f"  ! {sanitize_terminal_text(name)}")
    return "\n".join(lines) + "\n"
