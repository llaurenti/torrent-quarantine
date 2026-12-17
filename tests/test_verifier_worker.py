"""Deterministic unit tests for Slice 6b Stage 2 verifier worker and image contract (S19)."""

from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import unittest
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from torrent_quarantine import __version__
from torrent_quarantine.adapters import (
    WorkerManifest,
    build_ffprobe_argv,
    generate_synthetic_fixture,
    load_manifest,
    run_audit_mode,
    run_remux_mode,
)
from torrent_quarantine.adapters import verifier_worker
from torrent_quarantine.domain.errors import MediaVerificationError
from torrent_quarantine.domain.media_policy import (
    EBML_MAGIC,
    WATERMARK_VERIFIED_TAG,
    WATERMARK_VERIFIED_VALUE,
    WATERMARK_VERSION_TAG,
)
from torrent_quarantine.domain.models import PolicyConfig, ProcessResult, SCHEMA_VERSION
from torrent_quarantine.services.pipeline import verify_local

REPO_ROOT = Path(__file__).resolve().parents[1]
VALID_MKV_BYTES = EBML_MAGIC + b"\x9f\x42\x86\x81\x01FAKE_MATROSKA_PAYLOAD"


class FakeMediaRunner:
    """Fake ProcessRunnerPort simulating ffprobe and ffmpeg invocations."""

    def __init__(
        self,
        *,
        ffprobe_payloads: Mapping[str, Mapping[str, Any]] | None = None,
        default_ffprobe: Mapping[str, Any] | None = None,
        smoke_fail_at: str | None = None,
        remux_returncode: int = 0,
        remux_write_bytes: bytes | None = VALID_MKV_BYTES,
        on_call: Callable[[tuple[str, ...]], ProcessResult | None] | None = None,
    ) -> None:
        self.ffprobe_payloads = dict(ffprobe_payloads or {})
        self.default_ffprobe = default_ffprobe
        self.smoke_fail_at = smoke_fail_at
        self.remux_returncode = remux_returncode
        self.remux_write_bytes = remux_write_bytes
        self.on_call = on_call
        self.calls: list[tuple[str, ...]] = []

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout_s: float | None = None,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ProcessResult:
        cmd = tuple(str(a) for a in argv)
        self.calls.append(cmd)
        if self.on_call is not None:
            override = self.on_call(cmd)
            if override is not None:
                return override

        if cmd[0] == "ffprobe":
            target_name = Path(cmd[-1]).name
            payload = self.ffprobe_payloads.get(target_name, self.default_ffprobe)
            if payload is None:
                return ProcessResult(argv=cmd, returncode=1, stdout="", stderr="no probe payload")
            return ProcessResult(argv=cmd, returncode=0, stdout=json.dumps(payload), stderr="")

        if cmd[0] == "ffmpeg":
            # Decode smoke test: ends with "-f", "null", "-"
            if len(cmd) >= 3 and cmd[-3:] == ("-f", "null", "-"):
                ss_idx = cmd.index("-ss") + 1
                if self.smoke_fail_at is not None and cmd[ss_idx] == self.smoke_fail_at:
                    return ProcessResult(argv=cmd, returncode=1, stdout="", stderr="corrupt frame")
                return ProcessResult(argv=cmd, returncode=0, stdout="", stderr="")

            # Fixture cover or MKV output
            out_path = Path(cmd[-1])
            if self.remux_write_bytes is not None:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_bytes(self.remux_write_bytes)
            if self.remux_returncode != 0:
                return ProcessResult(argv=cmd, returncode=self.remux_returncode, stdout="", stderr="remux failed")
            return ProcessResult(argv=cmd, returncode=0, stdout="", stderr="")

        return ProcessResult(argv=cmd, returncode=1, stdout="", stderr=f"unexpected command: {cmd[0]}")

    def spawn(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> Any:
        raise NotImplementedError("verifier_worker uses synchronous runner.run only")


def _clean_probe_payload(
    *, duration: str = "120.0", include_muxer_tags: bool = False, include_watermarks: bool = False
) -> dict[str, Any]:
    fmt_tags: dict[str, str] = {"ENCODER": "Lavf61.7.100"} if include_muxer_tags else {}
    if include_watermarks:
        fmt_tags[WATERMARK_VERIFIED_TAG] = WATERMARK_VERIFIED_VALUE
        fmt_tags[WATERMARK_VERSION_TAG] = __version__
    stream_tags = {"DURATION": "00:02:00.000000000"} if include_muxer_tags else {}
    return {
        "format": {"format_name": "matroska,webm", "duration": duration, "tags": fmt_tags},
        "streams": [
            {"index": 0, "codec_type": "video", "codec_name": "h264", "width": 1920, "height": 1080, "tags": stream_tags},
            {"index": 1, "codec_type": "audio", "codec_name": "aac", "tags": stream_tags},
            {"index": 2, "codec_type": "subtitle", "codec_name": "subrip", "tags": stream_tags},
        ],
        "chapters": [],
    }


def _weaponized_probe_payload() -> dict[str, Any]:
    return {
        "format": {
            "format_name": "matroska,webm",
            "duration": "120.0",
            "tags": {"title": "EvilTitle", "comment": "EvilComment"},
        },
        "streams": [
            {"index": 0, "codec_type": "video", "codec_name": "h264", "width": 1920, "height": 1080, "tags": {"title": "vtag"}},
            {"index": 1, "codec_type": "audio", "codec_name": "opus"},
            {"index": 2, "codec_type": "subtitle", "codec_name": "ass"},
            {"index": 3, "codec_type": "subtitle", "codec_name": "hdmv_pgs_subtitle"},
            {"index": 4, "codec_type": "video", "codec_name": "mjpeg", "width": 640, "height": 480, "disposition": {"attached_pic": 1}},
            {"index": 5, "codec_type": "attachment", "codec_name": "ttf"},
            {"index": 6, "codec_type": "data", "codec_name": "bin_data"},
        ],
        "chapters": [{"id": 1, "start_time": "0.0", "end_time": "10.0"}],
    }


def _write_stage_workspace(
    root: Path,
    *,
    mode: str,
    files: list[str],
    allow_bitmap_subs: bool = False,
    max_duration_seconds: int = 43200,
    max_file_bytes: int = 10 * 1024 * 1024,
    raw_content: bytes = VALID_MKV_BYTES,
) -> Path:
    raw_dir = root / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    if mode == "remux":
        (root / "staging").mkdir(parents=True, exist_ok=True)
    for name in files:
        p = raw_dir / name
        p.write_bytes(raw_content)
        os.chmod(p, 0o444)
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "job_id": f"tq-0123456789ab-{'2a' if mode == 'remux' else '2b'}",
        "mode": mode,
        "files": files,
        "policy": {
            "allow_bitmap_subs": allow_bitmap_subs,
            "max_duration_seconds": max_duration_seconds,
            "max_file_bytes": max_file_bytes,
        },
    }
    manifest_path = root / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest_path


class TestManifestValidation(unittest.TestCase):
    """Manifest schema and path-safety checks."""

    def test_load_valid_manifest_matches_pipeline_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mpath = _write_stage_workspace(Path(tmp), mode="remux", files=["movie.mkv"])
            manifest = load_manifest(mpath, expected_mode="remux")
            self.assertEqual(manifest.schema_version, SCHEMA_VERSION)
            self.assertEqual(manifest.mode, "remux")
            self.assertEqual(manifest.files, ("movie.mkv",))
            self.assertFalse(manifest.allow_bitmap_subs)
            self.assertEqual(manifest.max_duration_seconds, 43200)

    def test_load_manifest_rejects_mode_mismatch_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mpath = _write_stage_workspace(root, mode="audit", files=["movie.mkv"])
            with self.assertRaises(MediaVerificationError) as ctx:
                load_manifest(mpath, expected_mode="remux")
            self.assertEqual(ctx.exception.code, "worker_mode_mismatch")

            bad_manifest = root / "bad.json"
            bad_manifest.write_text(
                json.dumps({"schema_version": 1, "job_id": "tq-1", "mode": "remux", "files": ["../escape.mkv"]}),
                encoding="utf-8",
            )
            with self.assertRaises(MediaVerificationError) as ctx2:
                load_manifest(bad_manifest, expected_mode="remux")
            self.assertEqual(ctx2.exception.code, "worker_invalid_manifest")


class TestVerifierWorkerRemuxS19(unittest.TestCase):
    """S19 Stage 2a (mode='remux'): clean MKV, weaponized ASS+attachment MKV, smoke failure."""

    def test_remux_clean_mkv_runs_ffprobe_3_smoke_tests_and_cdr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            mpath = _write_stage_workspace(ws, mode="remux", files=["clean.mkv"])
            runner = FakeMediaRunner(default_ffprobe=_clean_probe_payload(duration="120.0"))
            out, err = io.StringIO(), io.StringIO()

            rc = verifier_worker.main(["--mode", "remux", "--manifest", str(mpath)], runner=runner, stdout=out, stderr=err)
            self.assertEqual(rc, 0, msg=err.getvalue())
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["mode"], "remux")
            entry = payload["files"]["clean.mkv"]
            self.assertTrue(entry["ok"])
            self.assertEqual(entry["stripped_streams"], [])
            self.assertEqual(entry["converted_subtitles"], [])
            self.assertEqual(entry["decode_probes"], [0.0, 60.0, 115.0])

            # Exact command sequence: 1 ffprobe + 3 decode smoke tests + 1 lossless CDR remux.
            self.assertEqual(len(runner.calls), 5)
            self.assertEqual(runner.calls[0], build_ffprobe_argv(str(ws / "raw" / "clean.mkv")))
            for call, expected_ts in zip(runner.calls[1:4], ("0.000", "60.000", "115.000"), strict=True):
                self.assertEqual(call[0], "ffmpeg")
                self.assertIn(expected_ts, call)
                self.assertEqual(call[-3:], ("-f", "null", "-"))
            remux_cmd = runner.calls[4]
            self.assertIn("-map_metadata", remux_cmd)
            self.assertIn("-map_chapters", remux_cmd)
            self.assertIn("-c:v", remux_cmd)
            self.assertIn(f"{WATERMARK_VERIFIED_TAG}={WATERMARK_VERIFIED_VALUE}", remux_cmd)
            self.assertIn(f"{WATERMARK_VERSION_TAG}={__version__}", remux_cmd)
            self.assertEqual(remux_cmd[-1], str(ws / "staging" / "clean.mkv"))

            staged = ws / "staging" / "clean.mkv"
            self.assertTrue(staged.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(staged).st_mode), 0o644)

    def test_remux_weaponized_mkv_strips_attachments_and_converts_ass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            mpath = _write_stage_workspace(ws, mode="remux", files=["weaponized.mkv"], allow_bitmap_subs=False)
            runner = FakeMediaRunner(default_ffprobe=_weaponized_probe_payload())
            manifest = load_manifest(mpath, expected_mode="remux")

            result = run_remux_mode(ws, manifest, runner)
            self.assertTrue(result["ok"])
            entry = result["files"]["weaponized.mkv"]
            self.assertTrue(entry["ok"])
            self.assertEqual(entry["converted_subtitles"], ["stream:2:ass->srt"])
            self.assertEqual(
                entry["stripped_streams"],
                [
                    "stream:3:bitmap_subtitle:hdmv_pgs_subtitle",
                    "stream:4:attached_pic:mjpeg",
                    "stream:5:attachment:ttf",
                    "stream:6:data:bin_data",
                ],
            )
            remux_cmd = runner.calls[-1]
            self.assertIn("-c:s:0", remux_cmd)
            self.assertEqual(remux_cmd[remux_cmd.index("-c:s:0") + 1], "srt")
            # Positive mapping excludes streams 3, 4, 5, 6
            for forbidden in ("0:3", "0:4", "0:5", "0:6"):
                self.assertNotIn(forbidden, remux_cmd)

    def test_remux_decode_smoke_failure_aborts_before_remux(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            mpath = _write_stage_workspace(ws, mode="remux", files=["corrupt.mkv"])
            runner = FakeMediaRunner(default_ffprobe=_clean_probe_payload(duration="120.0"), smoke_fail_at="60.000")
            out, err = io.StringIO(), io.StringIO()

            rc = verifier_worker.main(["--mode", "remux", "--manifest", str(mpath)], runner=runner, stdout=out, stderr=err)
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["error"]["code"], "mkv_decode_smoke_failed")
            self.assertFalse(payload["files"]["corrupt.mkv"]["ok"])
            # 1 ffprobe + 2 smoke tests (stopped on 2nd); remux never ran.
            self.assertEqual(len(runner.calls), 3)
            self.assertFalse((ws / "staging" / "corrupt.mkv").exists())

    def test_remux_failure_cleans_up_partial_staged_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            mpath = _write_stage_workspace(ws, mode="remux", files=["partial.mkv"])
            runner = FakeMediaRunner(
                default_ffprobe=_clean_probe_payload(duration="20.0"),
                remux_returncode=1,
                remux_write_bytes=b"PARTIAL_BYTES",
            )
            manifest = load_manifest(mpath, expected_mode="remux")

            result = run_remux_mode(ws, manifest, runner)
            self.assertFalse(result["ok"])
            self.assertEqual(result["error"]["code"], "mkv_remux_failed")
            self.assertFalse((ws / "staging" / "partial.mkv").exists())

    def test_remux_rejects_non_ebml_input_before_ffprobe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            mpath = _write_stage_workspace(ws, mode="remux", files=["fake.mkv"], raw_content=b"NOT_AN_MKV_FILE")
            runner = FakeMediaRunner(default_ffprobe=_clean_probe_payload())
            manifest = load_manifest(mpath, expected_mode="remux")

            result = run_remux_mode(ws, manifest, runner)
            self.assertFalse(result["ok"])
            self.assertEqual(result["error"]["code"], "mkv_invalid_ebml_magic")
            self.assertEqual(runner.calls, [])


class TestVerifierWorkerAuditS19(unittest.TestCase):
    """S19 Stage 2b (mode='audit'): pass + tag/attachment/chapter/ASS rejection."""

    def test_audit_passes_clean_post_cdr_mkv_with_muxer_tags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            mpath = _write_stage_workspace(ws, mode="audit", files=["clean.mkv"])
            runner = FakeMediaRunner(default_ffprobe=_clean_probe_payload(include_muxer_tags=True, include_watermarks=True))
            out, err = io.StringIO(), io.StringIO()

            rc = verifier_worker.main(["--mode", "audit", "--manifest", str(mpath)], runner=runner, stdout=out, stderr=err)
            self.assertEqual(rc, 0, msg=err.getvalue())
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["mode"], "audit")
            self.assertTrue(payload["files"]["clean.mkv"]["ok"])
            self.assertEqual(payload["files"]["clean.mkv"]["chapter_count"], 0)
            self.assertEqual(len(runner.calls), 1)
            self.assertEqual(runner.calls[0][0], "ffprobe")

    def test_audit_rejects_unexpected_tags_and_attachments(self) -> None:
        cases = [
            (
                "unexpected_format_tag",
                {
                    **_clean_probe_payload(include_watermarks=True),
                    "format": {
                        "format_name": "matroska",
                        "duration": "10.0",
                        "tags": {
                            WATERMARK_VERIFIED_TAG: WATERMARK_VERIFIED_VALUE,
                            WATERMARK_VERSION_TAG: __version__,
                            "title": "Evil",
                        },
                    },
                },
                "post_cdr_unexpected_format_tag",
            ),
            (
                "missing_watermark",
                _clean_probe_payload(include_muxer_tags=True, include_watermarks=False),
                "post_cdr_missing_watermark",
            ),
            (
                "invalid_watermark",
                {
                    **_clean_probe_payload(),
                    "format": {
                        "format_name": "matroska",
                        "duration": "10.0",
                        "tags": {
                            WATERMARK_VERIFIED_TAG: "0",
                            WATERMARK_VERSION_TAG: __version__,
                        },
                    },
                },
                "post_cdr_invalid_watermark",
            ),
            (
                "attachment_present",
                {
                    **_clean_probe_payload(include_watermarks=True),
                    "streams": [
                        {"index": 0, "codec_type": "video", "codec_name": "h264", "width": 1280, "height": 720},
                        {"index": 1, "codec_type": "attachment", "codec_name": "ttf"},
                    ],
                },
                "post_cdr_attachment_present",
            ),
            (
                "styled_ass_present",
                {
                    **_clean_probe_payload(include_watermarks=True),
                    "streams": [
                        {"index": 0, "codec_type": "video", "codec_name": "h264", "width": 1280, "height": 720},
                        {"index": 1, "codec_type": "subtitle", "codec_name": "ass"},
                    ],
                },
                "post_cdr_styled_subtitle_present",
            ),
            (
                "chapters_present",
                {**_clean_probe_payload(include_watermarks=True), "chapters": [{"id": 1}]},
                "post_cdr_chapters_present",
            ),
        ]
        for label, probe_payload, expected_code in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                ws = Path(tmp)
                mpath = _write_stage_workspace(ws, mode="audit", files=["bad.mkv"])
                runner = FakeMediaRunner(default_ffprobe=probe_payload)
                manifest = load_manifest(mpath, expected_mode="audit")
                result = run_audit_mode(ws, manifest, runner)
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], expected_code)
                self.assertFalse(result["files"]["bad.mkv"]["ok"])


class TestPipelineWireCompatibilityAndFixtureHelper(unittest.TestCase):
    """Verify exact wire compatibility with pipeline.verify_local, fixture helper, and image contract."""

    def test_verify_local_end_to_end_with_real_verifier_worker(self) -> None:
        class _Clock:
            def now_utc(self) -> datetime:
                return datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)

            def monotonic(self) -> float:
                return 0.0

            def sleep(self, seconds: float) -> None:
                return None

        class _IdGen:
            def new_job_id(self) -> str:
                return "tq-aabbccddeeff"

        class _WorkerSandboxBridge:
            def __init__(self) -> None:
                self.modes_seen: list[str] = []

            def run_stage2(
                self, job_id: str, stage_dir: Path, policy_toml: Path, state_dir: Path, args: Sequence[str], timeout_s: float
            ) -> dict[str, Any]:
                # Translate container path /workspace/manifest.json -> host stage_dir/manifest.json
                translated = [str(stage_dir / "manifest.json") if a == "/workspace/manifest.json" else str(a) for a in args]
                mode = translated[translated.index("--mode") + 1]
                self.modes_seen.append(mode)
                probe = (
                    _weaponized_probe_payload()
                    if mode == "remux"
                    else _clean_probe_payload(include_muxer_tags=True, include_watermarks=True)
                )
                runner = FakeMediaRunner(default_ffprobe=probe)
                out, err = io.StringIO(), io.StringIO()
                rc = verifier_worker.main(translated, runner=runner, stdout=out, stderr=err)
                assert rc == 0, err.getvalue()
                return json.loads(out.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "input.mkv"
            src.write_bytes(VALID_MKV_BYTES)
            out_dir = root / "out"
            work_root = root / "work"
            bridge = _WorkerSandboxBridge()

            res = verify_local(
                src, out_dir, work_root=work_root, sandbox=bridge, clock=_Clock(), id_generator=_IdGen(), policy=PolicyConfig()
            )
            self.assertEqual(bridge.modes_seen, ["remux", "audit"])
            self.assertEqual(len(res.promotion.promoted_paths), 1)
            self.assertTrue((out_dir / "input" / "input.mkv").is_file())
            self.assertEqual(res.report.files[0].converted_subtitles, ("stream:2:ass->srt",))
            self.assertEqual(res.report.files[0].decode_probes, (0.0, 60.0, 115.0))

    def test_generate_synthetic_fixtures_clean_and_weaponized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for kind, expected_calls in (("clean", 1), ("weaponized", 2)):
                runner = FakeMediaRunner(remux_write_bytes=VALID_MKV_BYTES)
                out_file = root / f"{kind}.mkv"
                res = generate_synthetic_fixture(kind, out_file, runner)
                self.assertTrue(res["ok"])
                self.assertEqual(res["kind"], kind)
                self.assertTrue(out_file.is_file())
                self.assertEqual(len(runner.calls), expected_calls)

    def test_verifier_containerfile_and_entrypoint_contract(self) -> None:
        containerfile = (REPO_ROOT / "images" / "verifier.Containerfile").read_text(encoding="utf-8")
        for expected in (
            "FROM alpine:3.21",
            "python3",
            "ffmpeg",
            "COPY --chown=0:0 src/torrent_quarantine /opt/tq/torrent_quarantine",
            "COPY --chown=0:0 images/verifier_entrypoint.py /opt/tq/verifier_entrypoint.py",
            "chmod -R a+rX /opt/tq",
            "USER 10001:10001",
        ):
            self.assertIn(expected, containerfile)

        entrypoint = (REPO_ROOT / "images" / "verifier_entrypoint.py").read_text(encoding="utf-8")
        self.assertIn("/opt/tq", entrypoint)
        self.assertIn("torrent_quarantine.adapters.verifier_worker", entrypoint)
        self.assertIn("main()", entrypoint)


if __name__ == "__main__":
    unittest.main()
