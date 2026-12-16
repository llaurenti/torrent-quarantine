"""Deterministic unit tests for Slice 4: Ports and Host Promotion/Hygiene (S11..S12)."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import tomllib
import unittest
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest import mock

from torrent_quarantine.domain.errors import PathSecurityError, PromotionError, SandboxError
from torrent_quarantine.domain.media_policy import EBML_MAGIC
from torrent_quarantine.domain.models import (
    SCHEMA_VERSION,
    FileReportEntry,
    NetguardHandle,
    PolicyConfig,
    ProcessResult,
    QuarantineReport,
)
from torrent_quarantine.ports import (
    ClockPort,
    DownloaderRuntimePort,
    IdGeneratorPort,
    NetworkPlanePort,
    ProcessRunnerPort,
    RunningProcess,
    SandboxVerifierPort,
)
from torrent_quarantine.services import (
    PromotionItem,
    compute_file_sha256,
    lstat_regular_file,
    promote_files_atomically,
    render_sandbox_policy_toml,
    safe_rmtree,
    sanitize_worker_string,
    sanitize_worker_strings,
    snapshot_directory_hashes,
    validate_mkv_staging_dir,
    verify_directory_hashes,
    verify_file_sha256,
    verify_regular_file_no_symlinks,
    walk_regular_files_no_symlinks,
    write_sandbox_policy_toml,
)


def _sample_report(job_id: str = "tq-0123456789ab") -> QuarantineReport:
    return QuarantineReport(
        schema_version=SCHEMA_VERSION,
        job_id=job_id,
        mode="verify-local",
        created_at_utc="2026-01-01T00:00:00Z",
        policy=PolicyConfig().to_dict(),
        files=(
            FileReportEntry(
                kind="mkv",
                promoted_filename="movie.mkv",
                raw_sha256="a" * 64,
                clean_sha256="b" * 64,
                raw_size_bytes=128,
                clean_size_bytes=120,
                stripped_streams=("attachment:font.ttf",),
                converted_subtitles=("ass->srt",),
                decode_probes=(0.0, 5.0),
            ),
        ),
    )


class TestPortProtocols(unittest.TestCase):
    """Verify runtime-checkable Hexagonal port protocol contracts."""

    def test_system_and_runtime_protocols_satisfied_by_fakes(self) -> None:
        class FakeClock:
            def now_utc(self) -> datetime:
                return datetime(2026, 1, 1, tzinfo=timezone.utc)

            def monotonic(self) -> float:
                return 1.0

            def sleep(self, seconds: float) -> None:
                return None

        class FakeIds:
            def new_job_id(self) -> str:
                return "tq-abcdef012345"

        class FakeProc:
            @property
            def pid(self) -> int:
                return 42

            def poll(self) -> int | None:
                return 0

            def wait(self, timeout_s: float | None = None) -> ProcessResult:
                return ProcessResult(argv=("true",), returncode=0, stdout="", stderr="")

            def terminate(self) -> None:
                return None

            def kill(self) -> None:
                return None

        class FakeRunner:
            def run(
                self,
                argv: Sequence[str],
                *,
                timeout_s: float | None = None,
                cwd: Path | None = None,
                env: Mapping[str, str] | None = None,
            ) -> ProcessResult:
                return ProcessResult(argv=tuple(argv), returncode=0, stdout="", stderr="")

            def spawn(
                self,
                argv: Sequence[str],
                *,
                cwd: Path | None = None,
                env: Mapping[str, str] | None = None,
            ) -> RunningProcess:
                return FakeProc()

        class FakeNet:
            def start_netguard(self, job_id: str, policy: PolicyConfig) -> NetguardHandle:
                return NetguardHandle(container_name=f"ng-{job_id}", job_id=job_id)

            def verify_netguard_ready(self, handle: NetguardHandle, timeout_s: float) -> None:
                return None

            def stop_netguard(self, handle: NetguardHandle) -> None:
                return None

            def probe_netguard_isolation(
                self,
                handle: NetguardHandle,
                blocked_targets: Sequence[tuple[str, int]],
                allowed_target: tuple[str, int],
                timeout_s: float,
            ) -> dict[str, Any]:
                return {"ok": True}

        class FakeDownloader:
            def build_images(self, repo_root: Path) -> list[str]:
                return []

            def fetch_metadata(
                self,
                job_id: str,
                canonical_magnet: str,
                meta_dir: Path,
                netguard: NetguardHandle,
                policy: PolicyConfig,
            ) -> None:
                return None

            def download_selected(
                self,
                job_id: str,
                minimal_torrent: Path,
                selected_indices: tuple[int, ...],
                dl_dir: Path,
                netguard: NetguardHandle,
                policy: PolicyConfig,
            ) -> None:
                return None

        class FakeSandbox:
            def run_stage2(
                self,
                job_id: str,
                stage_dir: Path,
                policy_toml: Path,
                state_dir: Path,
                args: Sequence[str],
                timeout_s: float,
            ) -> dict[str, Any]:
                return {"ok": True}

        self.assertIsInstance(FakeClock(), ClockPort)
        self.assertIsInstance(FakeIds(), IdGeneratorPort)
        self.assertIsInstance(FakeProc(), RunningProcess)
        self.assertIsInstance(FakeRunner(), ProcessRunnerPort)
        self.assertIsInstance(FakeNet(), NetworkPlanePort)
        self.assertIsInstance(FakeDownloader(), DownloaderRuntimePort)
        self.assertIsInstance(FakeSandbox(), SandboxVerifierPort)


class TestHostHygieneS11(unittest.TestCase):
    """S11: lstat walk, streaming SHA-256 tamper detection, policy.toml writer, safe_rmtree."""

    def test_lstat_walk_accepts_regular_and_rejects_symlinks_and_fifos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nested = root / "sub" / "deep"
            nested.mkdir(parents=True)
            real_file = nested / "video.mkv"
            real_file.write_bytes(EBML_MAGIC + b"\x00" * 16)

            found_path, st = verify_regular_file_no_symlinks(root, "sub/deep/video.mkv")
            self.assertEqual(found_path, real_file)
            self.assertTrue(stat.S_ISREG(st.st_mode))
            self.assertEqual(lstat_regular_file(real_file).st_size, 20)

            # Leaf symlink rejected
            leaf_link = nested / "link.mkv"
            leaf_link.symlink_to(real_file)
            with self.assertRaises(PathSecurityError) as ctx:
                verify_regular_file_no_symlinks(root, "sub/deep/link.mkv")
            self.assertEqual(ctx.exception.code, "path_symlink_forbidden")

            # Intermediate directory symlink rejected
            dir_link = root / "dirlink"
            dir_link.symlink_to(nested)
            with self.assertRaises(PathSecurityError) as ctx:
                verify_regular_file_no_symlinks(root, "dirlink/video.mkv")
            self.assertEqual(ctx.exception.code, "path_symlink_forbidden")

            # Leaf FIFO rejected
            fifo_path = nested / "pipe.mkv"
            os.mkfifo(fifo_path)
            with self.assertRaises(PathSecurityError) as ctx:
                verify_regular_file_no_symlinks(root, "sub/deep/pipe.mkv")
            self.assertEqual(ctx.exception.code, "path_not_regular_file")

            # Recursive walk also rejects symlinks and FIFOs
            with self.assertRaises(PathSecurityError):
                walk_regular_files_no_symlinks(root)

            # Traversal rejected
            with self.assertRaises(PathSecurityError):
                verify_regular_file_no_symlinks(root, "../escape.mkv")

    def test_streaming_sha256_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_dir = Path(tmp) / "raw"
            raw_dir.mkdir()
            payload = b"quarantine-bytes-" * 100
            f1 = raw_dir / "clip.mkv"
            f1.write_bytes(payload)

            digest, size = compute_file_sha256(f1, chunk_size=17)
            self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
            self.assertEqual(size, len(payload))
            verify_file_sha256(f1, digest, size)

            snapshot = snapshot_directory_hashes(raw_dir)
            verify_directory_hashes(raw_dir, snapshot)

            # Mutate a single byte -> tamper detected
            f1.write_bytes(b"X" + payload[1:])
            with self.assertRaises(PromotionError) as ctx:
                verify_file_sha256(f1, digest, size)
            self.assertEqual(ctx.exception.code, "raw_input_tampered")
            with self.assertRaises(PromotionError) as ctx:
                verify_directory_hashes(raw_dir, snapshot)
            self.assertEqual(ctx.exception.code, "raw_input_tampered")

            # Restore file, add unexpected file -> tamper detected
            f1.write_bytes(payload)
            (raw_dir / "extra.bin").write_bytes(b"intruder")
            with self.assertRaises(PromotionError) as ctx:
                verify_directory_hashes(raw_dir, snapshot)
            self.assertEqual(ctx.exception.code, "raw_input_tampered")

    def test_policy_toml_writer_exact_body_mode_0600_and_stage_dir_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            job_dir = Path(tmp) / "job"
            stage2a = job_dir / "stage2a"
            stage2b = job_dir / "stage2b"
            stage2a.mkdir(parents=True)
            stage2b.mkdir(parents=True)
            policy = PolicyConfig()

            expected_body = (
                "schema_version = 1\n\n"
                "[runtime]\n"
                'workload_image = "torrent-quarantine-verifier:v0.1"\n'
                'proxy_image = "agent-sandbox-proxy:v0.1"\n\n'
                "[resources]\n"
                'memory = "2g"\n'
                "cpus = 2.0\n"
                "pids_limit = 256\n\n"
                "[network]\n"
                'mode = "none"\n'
                "allow_domains = []\n"
                "allow_http_port_80 = false\n\n"
                "[env]\n"
                "allow_vars = []\n\n"
                "[secrets]\n"
                "mask_env_files = true\n"
            )
            self.assertEqual(render_sandbox_policy_toml(policy), expected_body)

            policy_path = job_dir / "policy.toml"
            written = write_sandbox_policy_toml(policy_path, (stage2a, stage2b), policy)
            self.assertEqual(written, policy_path)
            self.assertEqual(policy_path.read_text(encoding="utf-8"), expected_body)
            parsed = tomllib.loads(policy_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["schema_version"], 1)
            self.assertEqual(parsed["network"]["mode"], "none")
            self.assertEqual(parsed["env"]["allow_vars"], [])
            self.assertIs(parsed["secrets"]["mask_env_files"], True)
            self.assertEqual(parsed["runtime"]["workload_image"], "torrent-quarantine-verifier:v0.1")
            self.assertEqual(parsed["resources"]["cpus"], 2.0)
            self.assertEqual(parsed["resources"]["pids_limit"], 256)

            st = os.lstat(policy_path)
            self.assertTrue(stat.S_ISREG(st.st_mode))
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)

            # Reject policy.toml inside stage_dir (direct or nested)
            with self.assertRaises(SandboxError) as ctx:
                write_sandbox_policy_toml(stage2a / "policy.toml", (stage2a, stage2b), policy)
            self.assertEqual(ctx.exception.code, "policy_inside_stage_dir")
            self.assertFalse((stage2a / "policy.toml").exists())

            with self.assertRaises(SandboxError) as ctx:
                write_sandbox_policy_toml(stage2b / "sub" / "policy.toml", stage2b, policy)
            self.assertEqual(ctx.exception.code, "policy_inside_stage_dir")

            # Reject pre-existing symlink target
            symlink_policy = job_dir / "symlink_policy.toml"
            symlink_policy.symlink_to(policy_path)
            with self.assertRaises(SandboxError) as ctx:
                write_sandbox_policy_toml(symlink_policy, (stage2a, stage2b), policy)
            self.assertEqual(ctx.exception.code, "policy_invalid_target")

    def test_safe_rmtree_recovers_from_0000_and_0555_dirs_without_following_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside_target = base / "outside.txt"
            outside_target.write_text("keep-me", encoding="utf-8")
            os.chmod(outside_target, 0o644)

            victim = base / "job_dir"
            locked_555 = victim / "readonly_dir"
            locked_000 = locked_555 / "noaccess_dir"
            locked_000.mkdir(parents=True)
            (locked_000 / "payload.bin").write_bytes(b"data")
            (locked_555 / "escape_link").symlink_to(outside_target)

            os.chmod(locked_000, 0o000)
            os.chmod(locked_555, 0o555)
            os.chmod(victim, 0o555)

            safe_rmtree(victim)
            self.assertFalse(victim.exists())
            self.assertTrue(outside_target.is_file())
            self.assertEqual(outside_target.read_text(encoding="utf-8"), "keep-me")
            self.assertEqual(stat.S_IMODE(os.lstat(outside_target).st_mode), 0o644)

            # Removing a non-existent path is a safe no-op
            safe_rmtree(victim)


class TestAtomicPromotionS12(unittest.TestCase):
    """S12: staging hygiene, worker string sanitization, atomic no-clobber promotion + rollback."""

    def test_validate_mkv_staging_dir_hygiene(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            staging = Path(tmp) / "staging"
            staging.mkdir()
            valid_mkv = staging / "movie.mkv"
            valid_mkv.write_bytes(EBML_MAGIC + b"\x01\x02\x03\x04")

            res = validate_mkv_staging_dir(staging, ["movie.mkv"], max_file_bytes=1024)
            self.assertEqual(res["movie.mkv"], (valid_mkv, 8))

            # Reject unexpected extra file
            extra = staging / "surprise.txt"
            extra.write_text("evil", encoding="utf-8")
            with self.assertRaises(PromotionError) as ctx:
                validate_mkv_staging_dir(staging, ["movie.mkv"], max_file_bytes=1024)
            self.assertEqual(ctx.exception.code, "staging_unexpected_file")
            extra.unlink()

            # Reject symlink in staging
            sym = staging / "alias.mkv"
            sym.symlink_to(valid_mkv)
            with self.assertRaises(PromotionError) as ctx:
                validate_mkv_staging_dir(staging, ["movie.mkv", "alias.mkv"], max_file_bytes=1024)
            self.assertEqual(ctx.exception.code, "staging_symlink_forbidden")
            sym.unlink()

            # Reject non-EBML bytes
            valid_mkv.write_bytes(b"NOT_EBML_HEADER")
            with self.assertRaises(PromotionError) as ctx:
                validate_mkv_staging_dir(staging, ["movie.mkv"], max_file_bytes=1024)
            self.assertEqual(ctx.exception.code, "staging_invalid_ebml")

            # Reject empty file
            valid_mkv.write_bytes(b"")
            with self.assertRaises(PromotionError) as ctx:
                validate_mkv_staging_dir(staging, ["movie.mkv"], max_file_bytes=1024)
            self.assertEqual(ctx.exception.code, "staging_invalid_size")

            # Reject missing expected file
            valid_mkv.unlink()
            with self.assertRaises(PromotionError) as ctx:
                validate_mkv_staging_dir(staging, ["movie.mkv"], max_file_bytes=1024)
            self.assertEqual(ctx.exception.code, "staging_missing_file")

    def test_worker_string_sanitization_strips_ansi_control_and_bidi(self) -> None:
        raw = "\x1b[31mattachment\x1b[0m:\x1b]0;pwn\x07font\u202e.ttf\x00\r\n\x7f"
        self.assertEqual(sanitize_worker_string(raw), "attachment:font.ttf")
        self.assertEqual(
            sanitize_worker_strings(["\x1b[1mass->srt\x1b[0m", "clean\u2066text"]),
            ("ass->srt", "cleantext"),
        )
        self.assertEqual(len(sanitize_worker_string("a" * 500, max_length=32)), 32)

    def test_atomic_promotion_sets_0644_and_writes_report_last(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src_mkv = base / "staged_movie.mkv"
            src_srt = base / "staged_subs.srt"
            src_mkv.write_bytes(EBML_MAGIC + b"clean-mkv")
            src_srt.write_text("1\n00:00:01,000 --> 00:00:02,000\nHello\n", encoding="utf-8")
            out_dir = base / "out"
            job_id = "tq-0123456789ab"
            report = _sample_report(job_id)

            link_order: list[str] = []
            real_link = os.link

            def recording_link(src: Any, dst: Any) -> None:
                link_order.append(Path(dst).name)
                real_link(src, dst)

            with mock.patch("os.link", side_effect=recording_link):
                result = promote_files_atomically(
                    [
                        PromotionItem(source_path=src_mkv, promoted_filename="movie.mkv"),
                        PromotionItem(source_path=src_srt, promoted_filename="movie.srt"),
                    ],
                    out_dir,
                    job_id,
                    report,
                )

            # Report must be linked strictly last
            self.assertEqual(link_order, ["movie.mkv", "movie.srt", f"{job_id}.quarantine-report.json"])
            self.assertEqual(result.report_path, out_dir / f"{job_id}.quarantine-report.json")
            self.assertEqual(len(result.promoted_paths), 2)

            # Exact 0644 mode and zero lingering temp files
            for p in (*result.promoted_paths, result.report_path):
                self.assertEqual(stat.S_IMODE(os.lstat(p).st_mode), 0o644)
            leftovers = [p.name for p in out_dir.iterdir() if p.name.startswith(".tq-part-")]
            self.assertEqual(leftovers, [])

            parsed_report = json.loads(result.report_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed_report["schema_version"], SCHEMA_VERSION)
            self.assertEqual(parsed_report["job_id"], job_id)

    def test_atomic_promotion_refuses_clobber_and_rolls_back_partial_batch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src1 = base / "one.mkv"
            src2 = base / "two.srt"
            src1.write_bytes(EBML_MAGIC + b"first")
            src2.write_text("1\n00:00:01,000 --> 00:00:02,000\nSecond\n", encoding="utf-8")

            out_dir = base / "out"
            out_dir.mkdir()
            existing = out_dir / "two.srt"
            existing.write_text("PRE-EXISTING-DO-NOT-CLOBBER", encoding="utf-8")

            job_id = "tq-deadbeef1234"
            with self.assertRaises(PromotionError) as ctx:
                promote_files_atomically(
                    [
                        PromotionItem(source_path=src1, promoted_filename="one.mkv"),
                        PromotionItem(source_path=src2, promoted_filename="two.srt"),
                    ],
                    out_dir,
                    job_id,
                    _sample_report(job_id),
                )
            self.assertEqual(ctx.exception.code, "promotion_target_exists")

            # First file rolled back, report never written, temp files cleaned, existing untouched
            self.assertFalse((out_dir / "one.mkv").exists())
            self.assertFalse((out_dir / f"{job_id}.quarantine-report.json").exists())
            self.assertEqual(existing.read_text(encoding="utf-8"), "PRE-EXISTING-DO-NOT-CLOBBER")
            self.assertEqual([p.name for p in out_dir.iterdir()], ["two.srt"])

    def test_atomic_promotion_rolls_back_all_files_if_report_already_exists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src1 = base / "one.mkv"
            src1.write_bytes(EBML_MAGIC + b"first")

            out_dir = base / "out"
            out_dir.mkdir()
            job_id = "tq-feedface5678"
            existing_report = out_dir / f"{job_id}.quarantine-report.json"
            existing_report.write_text('{"existing": true}\n', encoding="utf-8")

            with self.assertRaises(PromotionError) as ctx:
                promote_files_atomically(
                    [PromotionItem(source_path=src1, promoted_filename="one.mkv")],
                    out_dir,
                    job_id,
                    _sample_report(job_id),
                )
            self.assertEqual(ctx.exception.code, "promotion_target_exists")
            self.assertFalse((out_dir / "one.mkv").exists())
            self.assertEqual(existing_report.read_text(encoding="utf-8"), '{"existing": true}\n')
            self.assertEqual([p.name for p in out_dir.iterdir()], [existing_report.name])


if __name__ == "__main__":
    unittest.main()
