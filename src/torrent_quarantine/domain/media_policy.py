"""Pure-domain MKV media verification, CDR remux planner, and post-CDR audit."""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Any

from torrent_quarantine import __version__
from torrent_quarantine.domain.errors import MediaVerificationError
from torrent_quarantine.domain.models import (
    DEFAULT_MAX_DURATION_SECONDS,
    DEFAULT_MAX_HEIGHT,
    DEFAULT_MAX_WIDTH,
    MkvCdrPlan,
    MkvProbeResult,
    PolicyConfig,
    StreamInfo,
)

EBML_MAGIC: bytes = b"\x1a\x45\xdf\xa3"

ALLOWED_VIDEO_CODECS: frozenset[str] = frozenset({"h264", "hevc", "av1", "vp9", "mpeg4", "mpeg2video", "vc1"})
ALLOWED_AUDIO_CODECS: frozenset[str] = frozenset({"aac", "ac3", "eac3", "opus", "flac", "dts", "mp3", "vorbis", "truehd"})
ALLOWED_AUDIO_CODEC_PREFIXES: tuple[str, ...] = ("pcm_",)

COPY_SUBTITLE_CODECS: frozenset[str] = frozenset({"subrip", "webvtt"})
CONVERT_SUBTITLE_CODECS: frozenset[str] = frozenset({"ass", "ssa"})
BITMAP_SUBTITLE_CODECS: frozenset[str] = frozenset({"hdmv_pgs_subtitle", "dvd_subtitle"})
ALLOWED_MUXER_TAGS: frozenset[str] = frozenset({"encoder", "duration"})
WATERMARK_VERIFIED_TAG: str = "TORRENT_QUARANTINE_VERIFIED"
WATERMARK_VERIFIED_VALUE: str = "1"
WATERMARK_VERSION_TAG: str = "TORRENT_QUARANTINE_VERSION"


def _resolve_watermark_version(watermark_version: str | None) -> str:
    ver = __version__ if watermark_version is None else watermark_version
    if not isinstance(ver, str) or not ver.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in ver):
        raise MediaVerificationError("invalid watermark version", code="mkv_invalid_watermark_version", details={"version": repr(ver)})
    return ver.strip()


def has_ebml_magic(header: bytes) -> bool:
    """Return True iff header begins with the 4-byte Matroska/EBML magic 1A 45 DF A3."""
    return isinstance(header, bytes) and len(header) >= 4 and header[:4] == EBML_MAGIC


def validate_ebml_header(header: bytes, *, size_bytes: int | None = None, max_file_bytes: int | None = None) -> None:
    """Validate MKV size bounds (if provided) and leading EBML magic bytes."""
    if size_bytes is not None:
        if isinstance(size_bytes, bool) or size_bytes <= 0:
            raise MediaVerificationError("MKV file must be non-empty", code="mkv_empty_file", details={"size_bytes": size_bytes})
        if max_file_bytes is not None and size_bytes > max_file_bytes:
            raise MediaVerificationError(
                f"MKV size {size_bytes} exceeds max_file_bytes {max_file_bytes}",
                code="mkv_file_too_large",
                details={"size_bytes": size_bytes, "max_file_bytes": max_file_bytes},
            )
    if not has_ebml_magic(header):
        raise MediaVerificationError(
            "MKV header does not start with EBML magic 1A45DFA3",
            code="mkv_invalid_ebml_magic",
            details={"header_hex": header[:4].hex() if isinstance(header, bytes) else None},
        )


def is_allowed_video_codec(codec_name: str) -> bool:
    """Return True if codec_name is in the allowlisted video codec set."""
    return codec_name.strip().lower() in ALLOWED_VIDEO_CODECS


def is_allowed_audio_codec(codec_name: str) -> bool:
    """Return True if codec_name is an allowlisted audio codec or pcm_* variant."""
    norm = codec_name.strip().lower()
    if norm in ALLOWED_AUDIO_CODECS:
        return True
    return any(norm.startswith(p) and len(norm) > len(p) for p in ALLOWED_AUDIO_CODEC_PREFIXES)


def _parse_tags(raw_tags: Any, *, field_name: str) -> tuple[tuple[str, str], ...]:
    if raw_tags is None:
        return ()
    if not isinstance(raw_tags, Mapping):
        raise MediaVerificationError(
            f"ffprobe field '{field_name}' must be an object",
            code="mkv_invalid_probe_payload",
            details={"field": field_name},
        )
    return tuple((str(k), str(v)) for k, v in raw_tags.items())


def _parse_optional_int(raw: Any, *, field_name: str) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise MediaVerificationError(
            f"ffprobe field '{field_name}' must be an integer",
            code="mkv_invalid_probe_payload",
            details={"field": field_name},
        )
    return raw


def _parse_duration(raw_duration: Any) -> float:
    if isinstance(raw_duration, bool) or raw_duration is None:
        raise MediaVerificationError("ffprobe format is missing a valid duration", code="mkv_invalid_duration")
    if isinstance(raw_duration, (int, float)):
        duration = float(raw_duration)
    elif isinstance(raw_duration, str):
        try:
            duration = float(raw_duration.strip())
        except ValueError as exc:
            raise MediaVerificationError(
                f"ffprobe duration '{raw_duration}' is not a valid number", code="mkv_invalid_duration"
            ) from exc
    else:
        raise MediaVerificationError("ffprobe duration has an unsupported type", code="mkv_invalid_duration")
    if not math.isfinite(duration):
        raise MediaVerificationError("ffprobe duration must be finite", code="mkv_invalid_duration")
    return duration


def _parse_stream(pos: int, raw_stream: Any, seen_indices: set[int]) -> StreamInfo:
    if not isinstance(raw_stream, Mapping):
        raise MediaVerificationError(
            f"ffprobe stream at position {pos} must be an object", code="mkv_invalid_probe_payload"
        )
    idx = _parse_optional_int(raw_stream.get("index"), field_name=f"streams[{pos}].index")
    if idx is None or idx < 0:
        raise MediaVerificationError(
            f"ffprobe stream at position {pos} has invalid index", code="mkv_invalid_probe_payload"
        )
    if idx in seen_indices:
        raise MediaVerificationError(
            f"duplicate ffprobe stream index {idx}", code="mkv_duplicate_stream_index", details={"index": idx}
        )
    seen_indices.add(idx)

    raw_type = raw_stream.get("codec_type")
    if not isinstance(raw_type, str) or not raw_type.strip():
        raise MediaVerificationError(f"ffprobe stream {idx} is missing 'codec_type'", code="mkv_invalid_probe_payload")
    raw_name = raw_stream.get("codec_name")
    if raw_name is None:
        codec_name = ""
    elif isinstance(raw_name, str):
        codec_name = raw_name.strip().lower()
    else:
        raise MediaVerificationError(f"ffprobe stream {idx} has non-string 'codec_name'", code="mkv_invalid_probe_payload")

    raw_disp = raw_stream.get("disposition")
    attached_pic = False
    if raw_disp is not None:
        if not isinstance(raw_disp, Mapping):
            raise MediaVerificationError(f"ffprobe stream {idx} 'disposition' must be an object", code="mkv_invalid_probe_payload")
        attached_pic = raw_disp.get("attached_pic", 0) in (1, True)

    tags = _parse_tags(raw_stream.get("tags"), field_name=f"streams[{pos}].tags")
    language = next((val for key, val in tags if key.lower() == "language"), None)
    return StreamInfo(
        index=idx,
        codec_type=raw_type.strip().lower(),
        codec_name=codec_name,
        width=_parse_optional_int(raw_stream.get("width"), field_name=f"streams[{pos}].width"),
        height=_parse_optional_int(raw_stream.get("height"), field_name=f"streams[{pos}].height"),
        attached_pic=attached_pic,
        language=language,
        tags=tags,
    )


def parse_ffprobe_json(payload: Mapping[str, Any]) -> MkvProbeResult:
    """Strictly parse ffprobe JSON (-show_format -show_streams -show_chapters) into MkvProbeResult."""
    if not isinstance(payload, Mapping):
        raise MediaVerificationError("ffprobe payload must be a JSON object", code="mkv_invalid_probe_payload")
    raw_format = payload.get("format")
    if not isinstance(raw_format, Mapping):
        raise MediaVerificationError("ffprobe payload is missing 'format' object", code="mkv_invalid_probe_payload")
    raw_fmt_name = raw_format.get("format_name")
    if not isinstance(raw_fmt_name, str) or not raw_fmt_name.strip():
        raise MediaVerificationError("ffprobe format is missing 'format_name'", code="mkv_invalid_format")
    format_names = tuple(tok.strip().lower() for tok in raw_fmt_name.split(",") if tok.strip())
    duration_seconds = _parse_duration(raw_format.get("duration"))
    format_tags = _parse_tags(raw_format.get("tags"), field_name="format.tags")

    raw_streams = payload.get("streams")
    if not isinstance(raw_streams, list):
        raise MediaVerificationError("ffprobe payload is missing 'streams' list", code="mkv_invalid_probe_payload")
    seen_indices: set[int] = set()
    streams = tuple(_parse_stream(pos, s, seen_indices) for pos, s in enumerate(raw_streams))

    raw_chapters = payload.get("chapters")
    if raw_chapters is None:
        chapter_count = 0
    elif isinstance(raw_chapters, list):
        chapter_count = len(raw_chapters)
    else:
        raise MediaVerificationError("ffprobe field 'chapters' must be a list", code="mkv_invalid_probe_payload")

    return MkvProbeResult(
        format_names=format_names,
        duration_seconds=duration_seconds,
        streams=streams,
        chapter_count=chapter_count,
        format_tags=format_tags,
    )


def _validate_format_and_duration(probe: MkvProbeResult, *, max_duration_seconds: int, code_prefix: str) -> None:
    if "matroska" not in probe.format_names:
        raise MediaVerificationError(
            f"container format {probe.format_names!r} does not include 'matroska'",
            code=f"{code_prefix}_invalid_format",
            details={"format_names": list(probe.format_names)},
        )
    if not math.isfinite(probe.duration_seconds) or probe.duration_seconds <= 0:
        raise MediaVerificationError(
            f"media duration {probe.duration_seconds!r} must be finite and > 0",
            code=f"{code_prefix}_invalid_duration",
            details={"duration_seconds": probe.duration_seconds},
        )
    if probe.duration_seconds > max_duration_seconds:
        raise MediaVerificationError(
            f"media duration {probe.duration_seconds}s exceeds limit {max_duration_seconds}s",
            code=f"{code_prefix}_duration_exceeded",
            details={"duration_seconds": probe.duration_seconds, "max_duration_seconds": max_duration_seconds},
        )


def _validate_video_stream(stream: StreamInfo, *, max_width: int, max_height: int, code_prefix: str) -> None:
    if not is_allowed_video_codec(stream.codec_name):
        raise MediaVerificationError(
            f"video stream {stream.index} uses disallowed codec '{stream.codec_name}'",
            code=f"{code_prefix}_disallowed_video_codec",
            details={"stream_index": stream.index, "codec_name": stream.codec_name},
        )
    if stream.width is None or stream.height is None or stream.width <= 0 or stream.height <= 0 or stream.width > max_width or stream.height > max_height:
        raise MediaVerificationError(
            f"video stream {stream.index} resolution {stream.width}x{stream.height} outside 1..{max_width}x1..{max_height}",
            code=f"{code_prefix}_invalid_resolution",
            details={"stream_index": stream.index, "width": stream.width, "height": stream.height},
        )


def validate_pre_cdr_probe(
    probe: MkvProbeResult,
    *,
    policy: PolicyConfig | None = None,
    max_duration_seconds: int | None = None,
    max_width: int = DEFAULT_MAX_WIDTH,
    max_height: int = DEFAULT_MAX_HEIGHT,
) -> None:
    """Validate pre-CDR ffprobe result against Matroska, bounds, and codec allowlists."""
    max_dur = max_duration_seconds if max_duration_seconds is not None else (policy.max_duration_seconds if policy is not None else DEFAULT_MAX_DURATION_SECONDS)
    _validate_format_and_duration(probe, max_duration_seconds=max_dur, code_prefix="mkv")
    real_video_count = 0
    for stream in probe.streams:
        if stream.codec_type == "video":
            if stream.attached_pic:
                continue
            _validate_video_stream(stream, max_width=max_width, max_height=max_height, code_prefix="mkv")
            real_video_count += 1
        elif stream.codec_type == "audio" and not is_allowed_audio_codec(stream.codec_name):
            raise MediaVerificationError(
                f"audio stream {stream.index} uses disallowed codec '{stream.codec_name}'",
                code="mkv_disallowed_audio_codec",
                details={"stream_index": stream.index, "codec_name": stream.codec_name},
            )
    if real_video_count < 1:
        raise MediaVerificationError("MKV contains no non-attached_pic video stream", code="mkv_no_video_stream")


def compute_smoke_timestamps(duration_seconds: float) -> tuple[float, ...]:
    """Compute up to 3 deduplicated decode smoke-test timestamps (0, d/2, max(0, d-5))."""
    if not math.isfinite(duration_seconds) or duration_seconds <= 0:
        raise MediaVerificationError(
            f"cannot compute smoke-test timestamps for invalid duration {duration_seconds!r}",
            code="mkv_invalid_duration",
        )
    candidates = (0.0, round(duration_seconds / 2.0, 3), round(max(0.0, duration_seconds - 5.0), 3))
    deduped: list[float] = []
    for ts in candidates:
        if ts not in deduped:
            deduped.append(ts)
    return tuple(deduped)


def build_decode_smoke_argv(input_path: str, video_stream_index: int, timestamp_seconds: float) -> tuple[str, ...]:
    """Build deterministic ffmpeg argv to decode 1 video frame at a given timestamp."""
    return (
        "ffmpeg", "-v", "error", "-nostdin", "-xerror",
        "-ss", f"{timestamp_seconds:.3f}",
        "-i", input_path,
        "-map", f"0:{video_stream_index}",
        "-frames:v", "1", "-f", "null", "-",
    )


def plan_mkv_cdr(
    probe: MkvProbeResult,
    *,
    input_name: str,
    output_name: str,
    policy: PolicyConfig | None = None,
    allow_bitmap_subs: bool | None = None,
    watermark_version: str | None = None,
) -> MkvCdrPlan:
    """Build an explicit positive-map lossless MKV CDR remux plan and smoke-test schedule."""
    validate_pre_cdr_probe(probe, policy=policy)
    ver = _resolve_watermark_version(watermark_version)
    allow_bitmap = allow_bitmap_subs if allow_bitmap_subs is not None else (policy.allow_bitmap_subs if policy is not None else False)

    primary_video_index: int | None = None
    map_args: list[str] = []
    sub_codec_args: list[str] = []
    kept_indices: list[int] = []
    stripped: list[str] = []
    converted: list[str] = []
    out_sub_idx = 0

    for stream in probe.streams:
        if stream.codec_type == "video":
            if stream.attached_pic:
                stripped.append(f"stream:{stream.index}:attached_pic:{stream.codec_name or 'unknown'}")
                continue
            if primary_video_index is None:
                primary_video_index = stream.index
            map_args.extend(("-map", f"0:{stream.index}"))
            kept_indices.append(stream.index)
        elif stream.codec_type == "audio":
            map_args.extend(("-map", f"0:{stream.index}"))
            kept_indices.append(stream.index)
        elif stream.codec_type == "subtitle":
            if stream.codec_name in COPY_SUBTITLE_CODECS:
                map_args.extend(("-map", f"0:{stream.index}"))
                sub_codec_args.extend((f"-c:s:{out_sub_idx}", "copy"))
                out_sub_idx += 1
                kept_indices.append(stream.index)
            elif stream.codec_name in CONVERT_SUBTITLE_CODECS:
                map_args.extend(("-map", f"0:{stream.index}"))
                sub_codec_args.extend((f"-c:s:{out_sub_idx}", "srt"))
                out_sub_idx += 1
                kept_indices.append(stream.index)
                converted.append(f"stream:{stream.index}:{stream.codec_name}->srt")
            elif stream.codec_name in BITMAP_SUBTITLE_CODECS and allow_bitmap:
                map_args.extend(("-map", f"0:{stream.index}"))
                sub_codec_args.extend((f"-c:s:{out_sub_idx}", "copy"))
                out_sub_idx += 1
                kept_indices.append(stream.index)
            elif stream.codec_name in BITMAP_SUBTITLE_CODECS:
                stripped.append(f"stream:{stream.index}:bitmap_subtitle:{stream.codec_name}")
            else:
                stripped.append(f"stream:{stream.index}:subtitle:{stream.codec_name or 'unknown'}")
        else:
            stripped.append(f"stream:{stream.index}:{stream.codec_type}:{stream.codec_name or 'unknown'}")

    if primary_video_index is None:
        raise MediaVerificationError("MKV contains no non-attached_pic video stream", code="mkv_no_video_stream")

    ffmpeg_args: tuple[str, ...] = (
        "ffmpeg", "-v", "error", "-nostdin", "-y", "-i", input_name,
        *map_args,
        "-map_metadata", "-1", "-map_metadata:s", "-1", "-map_chapters", "-1",
        "-metadata", f"{WATERMARK_VERIFIED_TAG}={WATERMARK_VERIFIED_VALUE}",
        "-metadata", f"{WATERMARK_VERSION_TAG}={ver}",
        "-c:v", "copy", "-c:a", "copy",
        *sub_codec_args,
        "-xerror", "-f", "matroska", output_name,
    )
    return MkvCdrPlan(
        input_name=input_name,
        output_name=output_name,
        primary_video_index=primary_video_index,
        smoke_timestamps=compute_smoke_timestamps(probe.duration_seconds),
        ffmpeg_args=ffmpeg_args,
        kept_stream_indices=tuple(kept_indices),
        stripped_streams=tuple(stripped),
        converted_subtitles=tuple(converted),
    )


def verify_post_cdr_probe(
    probe: MkvProbeResult,
    *,
    policy: PolicyConfig | None = None,
    allow_bitmap_subs: bool | None = None,
    max_duration_seconds: int | None = None,
    max_width: int = DEFAULT_MAX_WIDTH,
    max_height: int = DEFAULT_MAX_HEIGHT,
    watermark_version: str | None = None,
) -> None:
    """Strictly certify Stage 2b post-CDR ffprobe output against all structural invariants."""
    ver = _resolve_watermark_version(watermark_version)
    max_dur = max_duration_seconds if max_duration_seconds is not None else (policy.max_duration_seconds if policy is not None else DEFAULT_MAX_DURATION_SECONDS)
    allow_bitmap = allow_bitmap_subs if allow_bitmap_subs is not None else (policy.allow_bitmap_subs if policy is not None else False)
    _validate_format_and_duration(probe, max_duration_seconds=max_dur, code_prefix="post_cdr")

    if probe.chapter_count != 0:
        raise MediaVerificationError(
            f"post-CDR MKV must have 0 chapters, found {probe.chapter_count}",
            code="post_cdr_chapters_present",
            details={"chapter_count": probe.chapter_count},
        )
    expected_watermarks = {WATERMARK_VERIFIED_TAG: WATERMARK_VERIFIED_VALUE, WATERMARK_VERSION_TAG: ver}
    seen_watermarks: dict[str, str] = {}
    for key, val in probe.format_tags:
        k = key.strip()
        if k in expected_watermarks:
            if val != expected_watermarks[k]:
                raise MediaVerificationError(
                    f"post-CDR MKV watermark '{k}' has invalid value '{val}'",
                    code="post_cdr_invalid_watermark",
                    details={"tag": k, "expected": expected_watermarks[k], "actual": val},
                )
            seen_watermarks[k] = val
        elif k.lower() not in ALLOWED_MUXER_TAGS:
            raise MediaVerificationError(f"post-CDR MKV contains unexpected global tag '{key}'", code="post_cdr_unexpected_format_tag", details={"tag": key})
    missing_wm = [k for k in expected_watermarks if k not in seen_watermarks]
    if missing_wm:
        raise MediaVerificationError(
            f"post-CDR MKV missing required watermark tag(s): {', '.join(missing_wm)}",
            code="post_cdr_missing_watermark",
            details={"missing": missing_wm},
        )

    allowed_subs = COPY_SUBTITLE_CODECS | BITMAP_SUBTITLE_CODECS if allow_bitmap else COPY_SUBTITLE_CODECS
    video_count = 0
    for stream in probe.streams:
        for key, _val in stream.tags:
            if key.strip().lower() not in ALLOWED_MUXER_TAGS:
                raise MediaVerificationError(
                    f"post-CDR stream {stream.index} contains unexpected tag '{key}'",
                    code="post_cdr_unexpected_stream_tag",
                    details={"stream_index": stream.index, "tag": key},
                )
        if stream.attached_pic:
            raise MediaVerificationError(
                f"post-CDR MKV still contains attached_pic stream {stream.index}",
                code="post_cdr_attached_pic_present",
                details={"stream_index": stream.index},
            )
        if stream.codec_type == "attachment":
            raise MediaVerificationError(
                f"post-CDR MKV still contains attachment stream {stream.index}",
                code="post_cdr_attachment_present",
                details={"stream_index": stream.index},
            )
        if stream.codec_type == "data":
            raise MediaVerificationError(
                f"post-CDR MKV still contains data stream {stream.index}",
                code="post_cdr_data_stream_present",
                details={"stream_index": stream.index},
            )
        if stream.codec_type == "video":
            _validate_video_stream(stream, max_width=max_width, max_height=max_height, code_prefix="post_cdr")
            video_count += 1
        elif stream.codec_type == "audio":
            if not is_allowed_audio_codec(stream.codec_name):
                raise MediaVerificationError(
                    f"post-CDR audio stream {stream.index} uses disallowed codec '{stream.codec_name}'",
                    code="post_cdr_disallowed_audio_codec",
                    details={"stream_index": stream.index, "codec_name": stream.codec_name},
                )
        elif stream.codec_type == "subtitle":
            if stream.codec_name in CONVERT_SUBTITLE_CODECS:
                raise MediaVerificationError(
                    f"post-CDR subtitle stream {stream.index} still uses styled codec '{stream.codec_name}'",
                    code="post_cdr_styled_subtitle_present",
                    details={"stream_index": stream.index, "codec_name": stream.codec_name},
                )
            if stream.codec_name not in allowed_subs:
                raise MediaVerificationError(
                    f"post-CDR subtitle stream {stream.index} uses disallowed codec '{stream.codec_name}'",
                    code="post_cdr_disallowed_subtitle_codec",
                    details={"stream_index": stream.index, "codec_name": stream.codec_name},
                )
        else:
            raise MediaVerificationError(
                f"post-CDR MKV contains unexpected stream type '{stream.codec_type}'",
                code="post_cdr_unexpected_stream_type",
                details={"stream_index": stream.index, "codec_type": stream.codec_type},
            )

    if video_count < 1:
        raise MediaVerificationError("post-CDR MKV contains no valid video stream", code="post_cdr_no_video_stream")
