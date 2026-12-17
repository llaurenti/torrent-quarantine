"""Unit tests for Slice 3: MKV CDR media policy and host SRT sanitizer (S7..S10)."""

from __future__ import annotations

import math
import unittest
from typing import Any

from torrent_quarantine import __version__
from torrent_quarantine.domain import (
    ALLOWED_AUDIO_CODECS,
    ALLOWED_VIDEO_CODECS,
    EBML_MAGIC,
    WATERMARK_VERIFIED_TAG,
    WATERMARK_VERIFIED_VALUE,
    WATERMARK_VERSION_TAG,
    MediaVerificationError,
    MkvProbeResult,
    PolicyConfig,
    StreamInfo,
    SubtitleVerificationError,
    build_decode_smoke_argv,
    compute_smoke_timestamps,
    has_ebml_magic,
    is_allowed_audio_codec,
    is_allowed_video_codec,
    parse_ffprobe_json,
    parse_srt_bytes,
    plan_mkv_cdr,
    sanitize_srt_bytes,
    validate_ebml_header,
    validate_pre_cdr_probe,
    verify_post_cdr_probe,
)
from torrent_quarantine.domain.models import DEFAULT_MAX_SRT_BYTES


def _sample_ffprobe_payload(
    *,
    format_name: str = "matroska,webm",
    duration: Any = "120.500000",
    format_tags: dict[str, str] | None = None,
    streams: list[dict[str, Any]] | None = None,
    chapters: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    default_streams: list[dict[str, Any]] = [
        {
            "index": 0,
            "codec_type": "video",
            "codec_name": "h264",
            "width": 1920,
            "height": 1080,
            "disposition": {"default": 1, "attached_pic": 0},
        },
        {
            "index": 1,
            "codec_type": "audio",
            "codec_name": "aac",
            "disposition": {"default": 1},
        },
    ]
    fmt: dict[str, Any] = {
        "format_name": format_name,
        "duration": duration,
    }
    if format_tags is not None:
        fmt["tags"] = format_tags
    payload: dict[str, Any] = {
        "format": fmt,
        "streams": default_streams if streams is None else streams,
    }
    if chapters is not None:
        payload["chapters"] = chapters
    return payload


class TestMediaPolicyS7(unittest.TestCase):
    """S7: EBML magic, matroska format, duration/resolution bounds, codec allowlists."""

    def test_ebml_magic_and_size_validation(self) -> None:
        self.assertTrue(has_ebml_magic(EBML_MAGIC + b"\x00\x01"))
        self.assertFalse(has_ebml_magic(b"\x1a\x45\xdf"))
        self.assertFalse(has_ebml_magic(b"RIFF\x00\x00\x00\x00"))

        validate_ebml_header(EBML_MAGIC + b"\x9f", size_bytes=1024, max_file_bytes=2048)

        with self.assertRaises(MediaVerificationError) as ctx:
            validate_ebml_header(b"\x00\x00\x00\x00", size_bytes=1024)
        self.assertEqual(ctx.exception.code, "mkv_invalid_ebml_magic")

        with self.assertRaises(MediaVerificationError) as ctx:
            validate_ebml_header(EBML_MAGIC, size_bytes=0)
        self.assertEqual(ctx.exception.code, "mkv_empty_file")

        with self.assertRaises(MediaVerificationError) as ctx:
            validate_ebml_header(EBML_MAGIC, size_bytes=4096, max_file_bytes=2048)
        self.assertEqual(ctx.exception.code, "mkv_file_too_large")

    def test_format_and_duration_bounds(self) -> None:
        probe = parse_ffprobe_json(_sample_ffprobe_payload())
        validate_pre_cdr_probe(probe)

        bad_fmt = parse_ffprobe_json(_sample_ffprobe_payload(format_name="mov,mp4,m4a,3gp,3g2,mj2"))
        with self.assertRaises(MediaVerificationError) as ctx:
            validate_pre_cdr_probe(bad_fmt)
        self.assertEqual(ctx.exception.code, "mkv_invalid_format")

        for bad_dur in ("N/A", None, "nan", "inf", True):
            with self.assertRaises(MediaVerificationError) as ctx:
                parse_ffprobe_json(_sample_ffprobe_payload(duration=bad_dur))
            self.assertEqual(ctx.exception.code, "mkv_invalid_duration")

        zero_dur = parse_ffprobe_json(_sample_ffprobe_payload(duration="0.0"))
        with self.assertRaises(MediaVerificationError) as ctx:
            validate_pre_cdr_probe(zero_dur)
        self.assertEqual(ctx.exception.code, "mkv_invalid_duration")

        too_long = parse_ffprobe_json(_sample_ffprobe_payload(duration="50000"))
        with self.assertRaises(MediaVerificationError) as ctx:
            validate_pre_cdr_probe(too_long, policy=PolicyConfig(max_duration_seconds=43200))
        self.assertEqual(ctx.exception.code, "mkv_duration_exceeded")

    def test_video_and_audio_codec_allowlists_and_resolution_bounds(self) -> None:
        for vcodec in sorted(ALLOWED_VIDEO_CODECS):
            self.assertTrue(is_allowed_video_codec(vcodec))
            probe = parse_ffprobe_json(
                _sample_ffprobe_payload(
                    streams=[
                        {
                            "index": 0,
                            "codec_type": "video",
                            "codec_name": vcodec,
                            "width": 7680,
                            "height": 4320,
                        }
                    ]
                )
            )
            validate_pre_cdr_probe(probe)

        self.assertFalse(is_allowed_video_codec("rawvideo"))
        bad_video = parse_ffprobe_json(
            _sample_ffprobe_payload(
                streams=[
                    {
                        "index": 0,
                        "codec_type": "video",
                        "codec_name": "rawvideo",
                        "width": 1920,
                        "height": 1080,
                    }
                ]
            )
        )
        with self.assertRaises(MediaVerificationError) as ctx:
            validate_pre_cdr_probe(bad_video)
        self.assertEqual(ctx.exception.code, "mkv_disallowed_video_codec")

        for acodec in (*sorted(ALLOWED_AUDIO_CODECS), "pcm_s16le", "pcm_s24le", "pcm_f32le"):
            self.assertTrue(is_allowed_audio_codec(acodec))
            probe = parse_ffprobe_json(
                _sample_ffprobe_payload(
                    streams=[
                        {
                            "index": 0,
                            "codec_type": "video",
                            "codec_name": "hevc",
                            "width": 1920,
                            "height": 1080,
                        },
                        {"index": 1, "codec_type": "audio", "codec_name": acodec},
                    ]
                )
            )
            validate_pre_cdr_probe(probe)

        self.assertFalse(is_allowed_audio_codec("pcm_"))
        self.assertFalse(is_allowed_audio_codec("wmav2"))
        bad_audio = parse_ffprobe_json(
            _sample_ffprobe_payload(
                streams=[
                    {
                        "index": 0,
                        "codec_type": "video",
                        "codec_name": "h264",
                        "width": 1280,
                        "height": 720,
                    },
                    {"index": 1, "codec_type": "audio", "codec_name": "wmav2"},
                ]
            )
        )
        with self.assertRaises(MediaVerificationError) as ctx:
            validate_pre_cdr_probe(bad_audio)
        self.assertEqual(ctx.exception.code, "mkv_disallowed_audio_codec")

        for bad_w, bad_h in ((0, 1080), (1920, 0), (7681, 1080), (1920, 4321), (None, 1080)):
            bad_res = parse_ffprobe_json(
                _sample_ffprobe_payload(
                    streams=[
                        {
                            "index": 0,
                            "codec_type": "video",
                            "codec_name": "h264",
                            "width": bad_w,
                            "height": bad_h,
                        }
                    ]
                )
            )
            with self.assertRaises(MediaVerificationError) as ctx:
                validate_pre_cdr_probe(bad_res)
            self.assertEqual(ctx.exception.code, "mkv_invalid_resolution")

    def test_attached_pic_only_fails_closed_and_duplicate_index_rejected(self) -> None:
        only_cover = parse_ffprobe_json(
            _sample_ffprobe_payload(
                streams=[
                    {
                        "index": 0,
                        "codec_type": "video",
                        "codec_name": "mjpeg",
                        "width": 600,
                        "height": 600,
                        "disposition": {"attached_pic": 1},
                    },
                    {"index": 1, "codec_type": "audio", "codec_name": "flac"},
                ]
            )
        )
        with self.assertRaises(MediaVerificationError) as ctx:
            validate_pre_cdr_probe(only_cover)
        self.assertEqual(ctx.exception.code, "mkv_no_video_stream")

        with self.assertRaises(MediaVerificationError) as ctx:
            parse_ffprobe_json(
                _sample_ffprobe_payload(
                    streams=[
                        {"index": 0, "codec_type": "video", "codec_name": "h264", "width": 1280, "height": 720},
                        {"index": 0, "codec_type": "audio", "codec_name": "aac"},
                    ]
                )
            )
        self.assertEqual(ctx.exception.code, "mkv_duplicate_stream_index")


class TestMkvCdrPlannerS8(unittest.TestCase):
    """S8: Explicit positive -map CDR argv planner, attached_pic/attachment stripping, subtitle policy."""

    def _weaponized_probe(self) -> MkvProbeResult:
        return parse_ffprobe_json(
            _sample_ffprobe_payload(
                duration="120.0",
                format_tags={"title": "evil", "comment": "bad"},
                chapters=[{"id": 1, "start_time": "0.0", "end_time": "60.0"}],
                streams=[
                    {
                        "index": 0,
                        "codec_type": "video",
                        "codec_name": "mjpeg",
                        "width": 500,
                        "height": 500,
                        "disposition": {"attached_pic": 1},
                    },
                    {
                        "index": 1,
                        "codec_type": "video",
                        "codec_name": "hevc",
                        "width": 1920,
                        "height": 1080,
                        "disposition": {"default": 1, "attached_pic": 0},
                    },
                    {"index": 2, "codec_type": "audio", "codec_name": "dts"},
                    {"index": 3, "codec_type": "subtitle", "codec_name": "ass"},
                    {"index": 4, "codec_type": "subtitle", "codec_name": "hdmv_pgs_subtitle"},
                    {"index": 5, "codec_type": "subtitle", "codec_name": "subrip"},
                    {"index": 6, "codec_type": "subtitle", "codec_name": "ssa"},
                    {"index": 7, "codec_type": "attachment", "codec_name": "ttf"},
                    {"index": 8, "codec_type": "data", "codec_name": "bin_data"},
                ],
            )
        )

    def test_cdr_plan_strips_attachments_cover_data_bitmap_and_converts_ass_ssa(self) -> None:
        probe = self._weaponized_probe()
        plan = plan_mkv_cdr(
            probe,
            input_name="/workspace/raw/movie.mkv",
            output_name="/workspace/staging/movie.mkv",
        )
        self.assertEqual(plan.primary_video_index, 1)
        self.assertEqual(plan.kept_stream_indices, (1, 2, 3, 5, 6))
        self.assertEqual(plan.smoke_timestamps, (0.0, 60.0, 115.0))
        self.assertEqual(plan.converted_subtitles, ("stream:3:ass->srt", "stream:6:ssa->srt"))
        self.assertEqual(len(plan.stripped_streams), 4)
        self.assertTrue(any("attached_pic" in s for s in plan.stripped_streams))
        self.assertTrue(any("bitmap_subtitle:hdmv_pgs_subtitle" in s for s in plan.stripped_streams))
        self.assertTrue(any("attachment" in s for s in plan.stripped_streams))
        self.assertTrue(any("data" in s for s in plan.stripped_streams))

        args = list(plan.ffmpeg_args)
        # No redundant negative attachment/data flags
        self.assertNotIn("-dn", args)
        self.assertNotIn("-0:t", args)
        self.assertNotIn("-map -0:t", " ".join(args))

        # Required global/stream/chapter stripping flags + verification watermarks
        self.assertEqual(args[args.index("-map_metadata") + 1], "-1")
        self.assertEqual(args[args.index("-map_metadata:s") + 1], "-1")
        self.assertEqual(args[args.index("-map_chapters") + 1], "-1")
        metadata_vals = [args[i + 1] for i, tok in enumerate(args) if tok == "-metadata"]
        self.assertEqual(
            metadata_vals,
            [
                f"{WATERMARK_VERIFIED_TAG}={WATERMARK_VERIFIED_VALUE}",
                f"{WATERMARK_VERSION_TAG}={__version__}",
            ],
        )
        self.assertGreater(args.index("-metadata"), args.index("-map_metadata"))

        custom_plan = plan_mkv_cdr(
            probe,
            input_name="/workspace/raw/movie.mkv",
            output_name="/workspace/staging/movie.mkv",
            watermark_version="0.9.9",
        )
        self.assertIn(f"{WATERMARK_VERSION_TAG}=0.9.9", custom_plan.ffmpeg_args)
        with self.assertRaises(MediaVerificationError) as wm_ctx:
            plan_mkv_cdr(
                probe,
                input_name="/workspace/raw/movie.mkv",
                output_name="/workspace/staging/movie.mkv",
                watermark_version="0.2.0\nEvil",
            )
        self.assertEqual(wm_ctx.exception.code, "mkv_invalid_watermark_version")

        # Explicit positive -map entries only for kept streams
        mapped = [args[i + 1] for i, tok in enumerate(args) if tok == "-map"]
        self.assertEqual(mapped, ["0:1", "0:2", "0:3", "0:5", "0:6"])

        # Output subtitle codec mapping: 0=ass->srt, 1=subrip->copy, 2=ssa->srt
        self.assertEqual(args[args.index("-c:s:0") + 1], "srt")
        self.assertEqual(args[args.index("-c:s:1") + 1], "copy")
        self.assertEqual(args[args.index("-c:s:2") + 1], "srt")
        self.assertEqual(args[-3:], ["-f", "matroska", "/workspace/staging/movie.mkv"])

    def test_cdr_plan_keeps_bitmap_subtitles_when_opted_in(self) -> None:
        probe = self._weaponized_probe()
        plan = plan_mkv_cdr(
            probe,
            input_name="/workspace/raw/movie.mkv",
            output_name="/workspace/staging/movie.mkv",
            policy=PolicyConfig(allow_bitmap_subs=True),
        )
        self.assertEqual(plan.kept_stream_indices, (1, 2, 3, 4, 5, 6))
        args = list(plan.ffmpeg_args)
        mapped = [args[i + 1] for i, tok in enumerate(args) if tok == "-map"]
        self.assertEqual(mapped, ["0:1", "0:2", "0:3", "0:4", "0:5", "0:6"])
        # 0=ass->srt, 1=pgs->copy, 2=subrip->copy, 3=ssa->srt
        self.assertEqual(args[args.index("-c:s:0") + 1], "srt")
        self.assertEqual(args[args.index("-c:s:1") + 1], "copy")
        self.assertEqual(args[args.index("-c:s:2") + 1], "copy")
        self.assertEqual(args[args.index("-c:s:3") + 1], "srt")


class TestPostCdrAuditAndSmokeS9(unittest.TestCase):
    """S9: Post-CDR structural audit and 3-point decode smoke-test deduplication."""

    def _clean_post_cdr_probe(self) -> MkvProbeResult:
        return MkvProbeResult(
            format_names=("matroska", "webm"),
            duration_seconds=120.0,
            chapter_count=0,
            format_tags=(
                ("ENCODER", "Lavf61.7.100"),
                (WATERMARK_VERIFIED_TAG, WATERMARK_VERIFIED_VALUE),
                (WATERMARK_VERSION_TAG, __version__),
            ),
            streams=(
                StreamInfo(
                    index=0,
                    codec_type="video",
                    codec_name="h264",
                    width=1920,
                    height=1080,
                    tags=(("DURATION", "00:02:00.000000000"),),
                ),
                StreamInfo(index=1, codec_type="audio", codec_name="opus"),
                StreamInfo(index=2, codec_type="subtitle", codec_name="subrip"),
            ),
        )

    def test_clean_post_cdr_probe_passes(self) -> None:
        verify_post_cdr_probe(self._clean_post_cdr_probe())

    def test_post_cdr_rejects_disallowed_artifacts_and_tags(self) -> None:
        base = self._clean_post_cdr_probe()

        cases: list[tuple[str, MkvProbeResult, str]] = [
            (
                "chapters",
                MkvProbeResult(
                    format_names=base.format_names,
                    duration_seconds=base.duration_seconds,
                    format_tags=base.format_tags,
                    streams=base.streams,
                    chapter_count=2,
                ),
                "post_cdr_chapters_present",
            ),
            (
                "unexpected_format_tag",
                MkvProbeResult(
                    format_names=base.format_names,
                    duration_seconds=base.duration_seconds,
                    streams=base.streams,
                    chapter_count=0,
                    format_tags=(*base.format_tags, ("title", "leak")),
                ),
                "post_cdr_unexpected_format_tag",
            ),
            (
                "missing_watermark",
                MkvProbeResult(
                    format_names=base.format_names,
                    duration_seconds=base.duration_seconds,
                    streams=base.streams,
                    chapter_count=0,
                    format_tags=(("ENCODER", "Lavf"),),
                ),
                "post_cdr_missing_watermark",
            ),
            (
                "missing_version_watermark",
                MkvProbeResult(
                    format_names=base.format_names,
                    duration_seconds=base.duration_seconds,
                    streams=base.streams,
                    chapter_count=0,
                    format_tags=(("ENCODER", "Lavf"), (WATERMARK_VERIFIED_TAG, WATERMARK_VERIFIED_VALUE)),
                ),
                "post_cdr_missing_watermark",
            ),
            (
                "invalid_verified_watermark",
                MkvProbeResult(
                    format_names=base.format_names,
                    duration_seconds=base.duration_seconds,
                    streams=base.streams,
                    chapter_count=0,
                    format_tags=((WATERMARK_VERIFIED_TAG, "0"), (WATERMARK_VERSION_TAG, __version__)),
                ),
                "post_cdr_invalid_watermark",
            ),
            (
                "invalid_version_watermark",
                MkvProbeResult(
                    format_names=base.format_names,
                    duration_seconds=base.duration_seconds,
                    streams=base.streams,
                    chapter_count=0,
                    format_tags=((WATERMARK_VERIFIED_TAG, WATERMARK_VERIFIED_VALUE), (WATERMARK_VERSION_TAG, "0.0.0-spoof")),
                ),
                "post_cdr_invalid_watermark",
            ),
            (
                "lowercase_watermark_key",
                MkvProbeResult(
                    format_names=base.format_names,
                    duration_seconds=base.duration_seconds,
                    streams=base.streams,
                    chapter_count=0,
                    format_tags=((WATERMARK_VERIFIED_TAG.lower(), WATERMARK_VERIFIED_VALUE), (WATERMARK_VERSION_TAG, __version__)),
                ),
                "post_cdr_unexpected_format_tag",
            ),
            (
                "watermark_on_stream",
                MkvProbeResult(
                    format_names=base.format_names,
                    duration_seconds=base.duration_seconds,
                    format_tags=base.format_tags,
                    streams=(
                        StreamInfo(
                            index=0,
                            codec_type="video",
                            codec_name="h264",
                            width=1920,
                            height=1080,
                            tags=((WATERMARK_VERIFIED_TAG, WATERMARK_VERIFIED_VALUE),),
                        ),
                    ),
                    chapter_count=0,
                ),
                "post_cdr_unexpected_stream_tag",
            ),
            (
                "unexpected_stream_tag",
                MkvProbeResult(
                    format_names=base.format_names,
                    duration_seconds=base.duration_seconds,
                    format_tags=base.format_tags,
                    streams=(
                        StreamInfo(
                            index=0,
                            codec_type="video",
                            codec_name="h264",
                            width=1920,
                            height=1080,
                            tags=(("comment", "hidden"),),
                        ),
                    ),
                    chapter_count=0,
                ),
                "post_cdr_unexpected_stream_tag",
            ),
            (
                "attachment",
                MkvProbeResult(
                    format_names=base.format_names,
                    duration_seconds=base.duration_seconds,
                    format_tags=base.format_tags,
                    streams=(*base.streams, StreamInfo(index=3, codec_type="attachment", codec_name="ttf")),
                    chapter_count=0,
                ),
                "post_cdr_attachment_present",
            ),
            (
                "attached_pic",
                MkvProbeResult(
                    format_names=base.format_names,
                    duration_seconds=base.duration_seconds,
                    format_tags=base.format_tags,
                    streams=(
                        *base.streams,
                        StreamInfo(
                            index=3,
                            codec_type="video",
                            codec_name="mjpeg",
                            width=300,
                            height=300,
                            attached_pic=True,
                        ),
                    ),
                    chapter_count=0,
                ),
                "post_cdr_attached_pic_present",
            ),
            (
                "data_stream",
                MkvProbeResult(
                    format_names=base.format_names,
                    duration_seconds=base.duration_seconds,
                    format_tags=base.format_tags,
                    streams=(*base.streams, StreamInfo(index=3, codec_type="data", codec_name="bin_data")),
                    chapter_count=0,
                ),
                "post_cdr_data_stream_present",
            ),
            (
                "ass_subtitle",
                MkvProbeResult(
                    format_names=base.format_names,
                    duration_seconds=base.duration_seconds,
                    format_tags=base.format_tags,
                    streams=(*base.streams, StreamInfo(index=3, codec_type="subtitle", codec_name="ass")),
                    chapter_count=0,
                ),
                "post_cdr_styled_subtitle_present",
            ),
            (
                "ssa_subtitle",
                MkvProbeResult(
                    format_names=base.format_names,
                    duration_seconds=base.duration_seconds,
                    format_tags=base.format_tags,
                    streams=(*base.streams, StreamInfo(index=3, codec_type="subtitle", codec_name="ssa")),
                    chapter_count=0,
                ),
                "post_cdr_styled_subtitle_present",
            ),
            (
                "bitmap_subtitle_default_rejected",
                MkvProbeResult(
                    format_names=base.format_names,
                    duration_seconds=base.duration_seconds,
                    format_tags=base.format_tags,
                    streams=(
                        *base.streams,
                        StreamInfo(index=3, codec_type="subtitle", codec_name="hdmv_pgs_subtitle"),
                    ),
                    chapter_count=0,
                ),
                "post_cdr_disallowed_subtitle_codec",
            ),
            (
                "disallowed_audio",
                MkvProbeResult(
                    format_names=base.format_names,
                    duration_seconds=base.duration_seconds,
                    format_tags=base.format_tags,
                    streams=(
                        StreamInfo(index=0, codec_type="video", codec_name="h264", width=1920, height=1080),
                        StreamInfo(index=1, codec_type="audio", codec_name="wmav2"),
                    ),
                    chapter_count=0,
                ),
                "post_cdr_disallowed_audio_codec",
            ),
        ]

        for label, bad_probe, expected_code in cases:
            with self.subTest(case=label):
                with self.assertRaises(MediaVerificationError) as ctx:
                    verify_post_cdr_probe(bad_probe)
                self.assertEqual(ctx.exception.code, expected_code)

        # Bitmap subtitle passes post-CDR audit iff allow_bitmap_subs=True
        bitmap_probe = MkvProbeResult(
            format_names=base.format_names,
            duration_seconds=base.duration_seconds,
            format_tags=base.format_tags,
            streams=(
                *base.streams,
                StreamInfo(index=3, codec_type="subtitle", codec_name="hdmv_pgs_subtitle"),
            ),
            chapter_count=0,
        )
        verify_post_cdr_probe(bitmap_probe, allow_bitmap_subs=True)

    def test_smoke_timestamp_deduplication_and_argv(self) -> None:
        self.assertEqual(compute_smoke_timestamps(120.0), (0.0, 60.0, 115.0))
        self.assertEqual(compute_smoke_timestamps(10.0), (0.0, 5.0))
        self.assertEqual(compute_smoke_timestamps(4.0), (0.0, 2.0))
        self.assertEqual(compute_smoke_timestamps(0.0001), (0.0,))

        for bad in (0.0, -5.0, math.nan, math.inf):
            with self.assertRaises(MediaVerificationError):
                compute_smoke_timestamps(bad)

        argv = build_decode_smoke_argv("/workspace/raw/a.mkv", 1, 60.5)
        self.assertEqual(
            argv,
            (
                "ffmpeg",
                "-v",
                "error",
                "-nostdin",
                "-xerror",
                "-ss",
                "60.500",
                "-i",
                "/workspace/raw/a.mkv",
                "-map",
                "0:1",
                "-frames:v",
                "1",
                "-f",
                "null",
                "-",
            ),
        )


class TestHostSrtSanitizerS10(unittest.TestCase):
    """S10: Strict UTF-8 host SRT parser and canonical LF re-emitter."""

    def test_valid_utf8_with_and_without_bom_and_crlf_canonicalized(self) -> None:
        raw_crlf = (
            "\ufeff"
            "42\r\n"
            "00:00:01,500 --> 00:00:04,000\r\n"
            "Hello\tworld\r\n"
            "Line two\r\n"
            "\r\n"
            "99\r\n"
            "00:00:05,000 --> 00:00:05,000\r\n"
            "Café subtitle\r\n"
        ).encode("utf-8")

        cues = parse_srt_bytes(raw_crlf)
        self.assertEqual(len(cues), 2)
        self.assertEqual(cues[0].index, 1)
        self.assertEqual(cues[0].start_ms, 1500)
        self.assertEqual(cues[0].end_ms, 4000)
        self.assertEqual(cues[1].index, 2)

        canonical = sanitize_srt_bytes(raw_crlf)
        expected = (
            "1\n"
            "00:00:01,500 --> 00:00:04,000\n"
            "Hello\tworld\n"
            "Line two\n"
            "\n"
            "2\n"
            "00:00:05,000 --> 00:00:05,000\n"
            "Café subtitle\n"
        ).encode("utf-8")
        self.assertEqual(canonical, expected)
        self.assertFalse(canonical.startswith(b"\xef\xbb\xbf"))
        self.assertNotIn(b"\r", canonical)

    def test_rejects_size_utf8_nul_control_bidi_and_malformed_cues(self) -> None:
        valid = b"1\n00:00:01,000 --> 00:00:02,000\nHello\n"

        # Empty
        with self.assertRaises(SubtitleVerificationError) as ctx:
            sanitize_srt_bytes(b"")
        self.assertEqual(ctx.exception.code, "srt_empty")

        # Exceeds 2 MiB default
        oversized = valid + (b"a" * (DEFAULT_MAX_SRT_BYTES + 1 - len(valid)))
        with self.assertRaises(SubtitleVerificationError) as ctx:
            sanitize_srt_bytes(oversized)
        self.assertEqual(ctx.exception.code, "srt_too_large")

        # Invalid UTF-8
        with self.assertRaises(SubtitleVerificationError) as ctx:
            sanitize_srt_bytes(b"1\n00:00:01,000 --> 00:00:02,000\n\xff\xfe\n")
        self.assertEqual(ctx.exception.code, "srt_invalid_utf8")

        # NUL byte
        with self.assertRaises(SubtitleVerificationError) as ctx:
            sanitize_srt_bytes(b"1\n00:00:01,000 --> 00:00:02,000\nHi\x00there\n")
        self.assertEqual(ctx.exception.code, "srt_nul_byte")

        # C0 / DEL / C1 / bare CR control characters
        for bad_char in ("\x07", "\x1b", "\x7f", "\u0085", "\r"):
            payload = f"1\n00:00:01,000 --> 00:00:02,000\nHi{bad_char}there\n".encode("utf-8")
            with self.subTest(bad_char=repr(bad_char)):
                with self.assertRaises(SubtitleVerificationError) as ctx:
                    sanitize_srt_bytes(payload)
                self.assertEqual(ctx.exception.code, "srt_control_chars")

        # BiDi override / isolate spoofing characters
        for codepoint in (0x202A, 0x202E, 0x2066, 0x2069):
            payload = f"1\n00:00:01,000 --> 00:00:02,000\nHi{chr(codepoint)}there\n".encode("utf-8")
            with self.subTest(bidi=f"U+{codepoint:04X}"):
                with self.assertRaises(SubtitleVerificationError) as ctx:
                    sanitize_srt_bytes(payload)
                self.assertEqual(ctx.exception.code, "srt_bidi_control")

        # 0 cues (whitespace only)
        with self.assertRaises(SubtitleVerificationError) as ctx:
            sanitize_srt_bytes(b"   \n\n\t\n")
        self.assertEqual(ctx.exception.code, "srt_no_cues")

        # Incomplete cue (missing text)
        with self.assertRaises(SubtitleVerificationError) as ctx:
            sanitize_srt_bytes(b"1\n00:00:01,000 --> 00:00:02,000\n")
        self.assertEqual(ctx.exception.code, "srt_malformed_cue")

        # Non-numeric index
        with self.assertRaises(SubtitleVerificationError) as ctx:
            sanitize_srt_bytes(b"one\n00:00:01,000 --> 00:00:02,000\nHi\n")
        self.assertEqual(ctx.exception.code, "srt_invalid_index")

        # Malformed timestamps (dot instead of comma, MM=60, SS=60, WebVTT settings)
        for bad_ts in (
            "00:00:01.000 --> 00:00:02.000",
            "00:60:01,000 --> 00:60:02,000",
            "00:00:60,000 --> 00:01:02,000",
            "0:00:01,000 --> 00:00:02,000",
            "00:00:01,000 --> 00:00:02,000 align:start",
        ):
            with self.subTest(bad_ts=bad_ts):
                with self.assertRaises(SubtitleVerificationError) as ctx:
                    sanitize_srt_bytes(f"1\n{bad_ts}\nHi\n".encode("utf-8"))
                self.assertEqual(ctx.exception.code, "srt_invalid_timestamp")

        # start_ms > end_ms
        with self.assertRaises(SubtitleVerificationError) as ctx:
            sanitize_srt_bytes(b"1\n00:00:05,000 --> 00:00:04,999\nHi\n")
        self.assertEqual(ctx.exception.code, "srt_invalid_timestamp_order")


if __name__ == "__main__":
    unittest.main()
