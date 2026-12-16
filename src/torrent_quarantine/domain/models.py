"""Core domain constants and immutable value models."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

SCHEMA_VERSION = 1

DEFAULT_MAX_TORRENT_BYTES = 16 * 1024 * 1024  # 16 MiB
DEFAULT_MAX_BENCODE_DEPTH = 32
DEFAULT_MAX_BENCODE_ITEMS = 200_000

DEFAULT_MAX_FILES = 32
DEFAULT_MAX_TOTAL_BYTES = 20 * 1024 * 1024 * 1024  # 20 GiB
DEFAULT_MAX_FILE_BYTES = 20 * 1024 * 1024 * 1024  # 20 GiB
DEFAULT_DISK_WATCHDOG_SLACK_BYTES = 128 * 1024 * 1024  # 128 MiB

DEFAULT_MAX_DURATION_SECONDS = 43_200  # 12 hours
DEFAULT_MAX_SRT_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_MAX_WIDTH = 7680
DEFAULT_MAX_HEIGHT = 4320

DEFAULT_TIMEOUT_SECONDS = 3600
DEFAULT_METADATA_TIMEOUT_SECONDS = 120
DEFAULT_BT_STOP_TIMEOUT_SECONDS = 120

DEFAULT_NETGUARD_IMAGE = "torrent-quarantine-netguard:v0.1"
DEFAULT_DOWNLOADER_IMAGE = "torrent-quarantine-downloader:v0.1"
DEFAULT_VERIFIER_IMAGE = "torrent-quarantine-verifier:v0.1"

TorrentFileKind = Literal["mkv", "srt", "other"]
PromotedFileKind = Literal["mkv", "srt"]
JobMode = Literal["fetch", "verify-local"]


@dataclass(frozen=True)
class PolicyConfig:
    """Immutable policy configuration governing Stage 1, Stage 2, and promotion."""

    allow_suspicious_siblings: bool = False
    allow_bitmap_subs: bool = False
    max_files: int = DEFAULT_MAX_FILES
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_torrent_bytes: int = DEFAULT_MAX_TORRENT_BYTES
    max_bencode_depth: int = DEFAULT_MAX_BENCODE_DEPTH
    max_bencode_items: int = DEFAULT_MAX_BENCODE_ITEMS
    max_duration_seconds: int = DEFAULT_MAX_DURATION_SECONDS
    max_srt_bytes: int = DEFAULT_MAX_SRT_BYTES
    disk_watchdog_slack_bytes: int = DEFAULT_DISK_WATCHDOG_SLACK_BYTES
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    metadata_timeout_seconds: int = DEFAULT_METADATA_TIMEOUT_SECONDS
    bt_stop_timeout_seconds: int = DEFAULT_BT_STOP_TIMEOUT_SECONDS
    keep_quarantine_on_fail: bool = False
    netguard_image: str = DEFAULT_NETGUARD_IMAGE
    downloader_image: str = DEFAULT_DOWNLOADER_IMAGE
    verifier_image: str = DEFAULT_VERIFIER_IMAGE
    downloader_memory: str = "1g"
    downloader_cpus: str = "2"
    downloader_pids_limit: int = 256
    verifier_memory: str = "2g"
    verifier_cpus: str = "2"
    verifier_pids_limit: int = 256

    def to_dict(self) -> dict[str, Any]:
        """Serialize policy configuration for reports and CLI output."""
        return {
            "allow_suspicious_siblings": self.allow_suspicious_siblings,
            "allow_bitmap_subs": self.allow_bitmap_subs,
            "max_files": self.max_files,
            "max_total_bytes": self.max_total_bytes,
            "max_file_bytes": self.max_file_bytes,
            "max_torrent_bytes": self.max_torrent_bytes,
            "max_bencode_depth": self.max_bencode_depth,
            "max_bencode_items": self.max_bencode_items,
            "max_duration_seconds": self.max_duration_seconds,
            "max_srt_bytes": self.max_srt_bytes,
            "disk_watchdog_slack_bytes": self.disk_watchdog_slack_bytes,
            "timeout_seconds": self.timeout_seconds,
            "metadata_timeout_seconds": self.metadata_timeout_seconds,
            "bt_stop_timeout_seconds": self.bt_stop_timeout_seconds,
            "keep_quarantine_on_fail": self.keep_quarantine_on_fail,
        }


@dataclass(frozen=True)
class ParsedMagnet:
    """Validated BitTorrent v1 magnet URI with canonical rebuilt string."""

    infohash_hex: str
    display_name: str | None
    trackers: tuple[str, ...]
    canonical_uri: str
    stripped_params: tuple[str, ...] = ()


@dataclass(frozen=True)
class ParsedTorrent:
    """Strictly decoded .torrent metadata with exact raw info bytes and SHA-1."""

    root: dict[bytes, Any]
    info: dict[bytes, Any]
    raw_info_bytes: bytes
    infohash_hex: str
    raw_announce: bytes | None = None
    raw_announce_list: tuple[tuple[bytes, ...], ...] = ()


@dataclass(frozen=True)
class TorrentFileEntry:
    """Single file entry extracted from a torrent's v1 info dictionary."""

    index: int
    rel_path: str
    size_bytes: int
    extension: str
    kind: TorrentFileKind
    selected: bool
    promoted_name: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "rel_path": self.rel_path,
            "size_bytes": self.size_bytes,
            "extension": self.extension,
            "kind": self.kind,
            "selected": self.selected,
            "promoted_name": self.promoted_name,
        }


@dataclass(frozen=True)
class PreflightDecision:
    """Result of the fail-closed torrent preflight policy gate."""

    infohash_hex: str
    torrent_name: str
    is_multi_file: bool
    files: tuple[TorrentFileEntry, ...]
    selected_files: tuple[TorrentFileEntry, ...]
    selected_indices: tuple[int, ...]
    skipped_files: tuple[TorrentFileEntry, ...]
    suspicious_files: tuple[str, ...]
    mkv_count: int
    srt_count: int
    selected_total_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "infohash_hex": self.infohash_hex,
            "torrent_name": self.torrent_name,
            "is_multi_file": self.is_multi_file,
            "mkv_count": self.mkv_count,
            "srt_count": self.srt_count,
            "selected_total_bytes": self.selected_total_bytes,
            "selected_indices": list(self.selected_indices),
            "suspicious_files": list(self.suspicious_files),
            "selected_files": [entry.to_dict() for entry in self.selected_files],
            "skipped_files": [entry.to_dict() for entry in self.skipped_files],
        }


@dataclass(frozen=True)
class StreamInfo:
    """Normalized ffprobe stream metadata."""

    index: int
    codec_type: str
    codec_name: str
    width: int | None = None
    height: int | None = None
    attached_pic: bool = False
    language: str | None = None
    tags: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class MkvProbeResult:
    """Normalized ffprobe format, stream, and chapter summary."""

    format_names: tuple[str, ...]
    duration_seconds: float
    streams: tuple[StreamInfo, ...]
    chapter_count: int
    format_tags: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class MkvCdrPlan:
    """Deterministic lossless MKV CDR remux and smoke-test plan."""

    input_name: str
    output_name: str
    primary_video_index: int
    smoke_timestamps: tuple[float, ...]
    ffmpeg_args: tuple[str, ...]
    kept_stream_indices: tuple[int, ...]
    stripped_streams: tuple[str, ...]
    converted_subtitles: tuple[str, ...]


@dataclass(frozen=True)
class NetguardHandle:
    """Opaque handle to an active Stage 1 net-guard container."""

    container_name: str
    job_id: str


@dataclass(frozen=True)
class ProcessResult:
    """Completed subprocess output."""

    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class FileReportEntry:
    """Per-file host-certified audit entry in the quarantine report."""

    kind: PromotedFileKind
    promoted_filename: str
    raw_sha256: str
    clean_sha256: str
    raw_size_bytes: int
    clean_size_bytes: int
    stripped_streams: tuple[str, ...] = ()
    converted_subtitles: tuple[str, ...] = ()
    decode_probes: tuple[float, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "promoted_filename": self.promoted_filename,
            "raw_sha256": self.raw_sha256,
            "clean_sha256": self.clean_sha256,
            "raw_size_bytes": self.raw_size_bytes,
            "clean_size_bytes": self.clean_size_bytes,
            "stripped_streams": list(self.stripped_streams),
            "converted_subtitles": list(self.converted_subtitles),
            "decode_probes": list(self.decode_probes),
        }


@dataclass(frozen=True)
class QuarantineReport:
    """Host-written commit marker report for a completed quarantine job."""

    schema_version: int
    job_id: str
    mode: JobMode
    created_at_utc: str
    policy: dict[str, Any]
    files: tuple[FileReportEntry, ...]
    preflight: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "job_id": self.job_id,
            "mode": self.mode,
            "created_at_utc": self.created_at_utc,
            "policy": dict(self.policy),
            "files": [entry.to_dict() for entry in self.files],
        }
        if self.preflight is not None:
            payload["preflight"] = dict(self.preflight)
        return payload
