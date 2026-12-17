"""Tests for v0.2 adapters and CLI (S30: binary drain, observed/resumable aria2c, container control; S31: CLI E2E)."""

from __future__ import annotations

import hashlib
import io
import json
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from torrent_quarantine import cli
from torrent_quarantine.adapters import (
    DL_FETCH_CONTAINER_PREFIX,
    DL_META_CONTAINER_PREFIX,
    DOWNLOADER_TMPFS_RUN,
    DOWNLOADER_TMPFS_TMP,
    NETGUARD_CONTAINER_PREFIX,
    FileJobStateStore,
    PodmanAria2Adapter,
    PodmanContainerController,
    SubprocessProcess,
    SubprocessRunner,
    SystemClock,
    build_aria2_download_argv,
    build_aria2_resume_argv,
)
from torrent_quarantine.domain import EBML_MAGIC, SCHEMA_VERSION, bencode
from torrent_quarantine.domain.errors import ContainerRuntimeError, JobPausedError
from torrent_quarantine.domain.job_state import JobStage, JobState, PolicySnapshot
from torrent_quarantine.domain.models import DEFAULT_DOWNLOADER_IMAGE, NetguardHandle, PolicyConfig, ProcessResult
from torrent_quarantine.domain.progress import DownloadProgressSample, parse_aria2_progress_tail
from torrent_quarantine.ports.runtime import ContainerControlPort, DownloaderRuntimePort, ObservableDownloaderPort
from torrent_quarantine.ports.system import PeekableRunningProcess, RunningProcess


class TestSubprocessBinaryDrainS30Part1(unittest.TestCase):
    def test_peek_stdout_tail_immediately_observes_sub_200_bytes_while_child_runs(self) -> None:
        runner = SubprocessRunner()
        line = "[#1a2b3c 12.0MiB/100.0MiB(12%) CN:5 SD:2 DL:1.5MiB ETA:58s]"
        self.assertLess(len(line.encode("utf-8")), 200)

        child_code = (
            "import sys, time; "
            f"sys.stdout.buffer.write({(line + '\\r').encode('utf-8')!r}); "
            "sys.stdout.buffer.flush(); "
            "time.sleep(5.0)"
        )
        proc = runner.spawn([sys.executable, "-c", child_code])
        self.assertIsInstance(proc, SubprocessProcess)
        self.assertIsInstance(proc, PeekableRunningProcess)
        try:
            deadline = time.monotonic() + 2.0
            observed = ""
            while time.monotonic() < deadline:
                observed = proc.peek_stdout_tail()
                if "[#1a2b3c" in observed:
                    break
                time.sleep(0.01)

            # Child must STILL be alive when we observe the <200-byte chunk.
            self.assertIsNone(proc.poll())
            self.assertIn(line, observed)
            parsed = parse_aria2_progress_tail(observed)
            self.assertIsNotNone(parsed)
            assert parsed is not None
            self.assertEqual(parsed.gid, "1a2b3c")
            self.assertEqual(parsed.connections, 5)
            self.assertEqual(parsed.seeders, 2)
            self.assertEqual(parsed.eta_seconds, 58)
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout_s=2.0)
            except Exception:  # allow-silent-except: ensure test child is killed if terminate times out
                proc.kill()
                proc.wait(timeout_s=2.0)

    def test_drains_over_300kib_without_deadlock_and_bounds_tail_to_256kib(self) -> None:
        runner = SubprocessRunner()
        marker = "END-MARKER-300KIB-OK\n"
        child_code = (
            "import sys\n"
            "out = sys.stdout.buffer\n"
            "err = sys.stderr.buffer\n"
            "chunk = b'A' * 4096\n"
            "for _ in range(80):\n"
            "    out.write(chunk)\n"
            "for _ in range(30):\n"
            "    err.write(b'E' * 4096)\n"
            f"out.write({marker.encode('utf-8')!r})\n"
            "out.flush()\n"
            "err.flush()\n"
        )
        proc = runner.spawn([sys.executable, "-c", child_code])
        result = proc.wait(timeout_s=10.0)

        self.assertEqual(result.returncode, 0)
        self.assertLessEqual(len(result.stdout), 256 * 1024)
        self.assertEqual(len(result.stdout), 256 * 1024)
        self.assertTrue(result.stdout.endswith(marker))
        self.assertEqual(len(result.stderr), 30 * 4096)
        self.assertEqual(proc.peek_stdout_tail(len(marker)), marker)
        self.assertEqual(proc.peek_stdout_tail(0), "")

    def test_incremental_utf8_decoder_handles_multibyte_and_invalid_bytes(self) -> None:
        runner = SubprocessRunner()
        # Write a multi-byte UTF-8 sequence split across separate writes + invalid 0xff byte.
        child_code = (
            "import sys; "
            "buf = sys.stdout.buffer; "
            "raw = 'hello-✓-λ'.encode('utf-8'); "
            "buf.write(raw[:7]); buf.flush(); "
            "buf.write(raw[7:] + b'\\xff' + b'-done'); buf.flush()"
        )
        proc = runner.spawn([sys.executable, "-c", child_code])
        result = proc.wait(timeout_s=5.0)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "hello-✓-λ\ufffd-done")


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self._now = start
        self.sleeps: list[float] = []

    def now_utc(self):
        return SystemClock().now_utc()

    def monotonic(self) -> float:
        return self._now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self._now += seconds


class _FakePeekableProcess:
    def __init__(
        self,
        argv: tuple[str, ...],
        *,
        polls_before_exit: int = 0,
        returncode: int = 0,
        stderr: str = "",
        tails: Sequence[str] = (),
        on_poll: Callable[[int], None] | None = None,
    ) -> None:
        self._argv = argv
        self._polls_before_exit = polls_before_exit
        self._returncode = returncode
        self._stderr = stderr
        self._tails = list(tails)
        self._on_poll = on_poll
        self._poll_count = 0
        self._peek_count = 0
        self._exited = False
        self.killed = False

    @property
    def pid(self) -> int:
        return 5150

    def poll(self) -> int | None:
        if self._exited:
            return self._returncode
        self._poll_count += 1
        if self._on_poll is not None:
            self._on_poll(self._poll_count)
        if self._poll_count > self._polls_before_exit:
            self._exited = True
            return self._returncode
        return None

    def peek_stdout_tail(self, max_chars: int = 8192) -> str:
        if not self._tails:
            return ""
        idx = min(self._peek_count, len(self._tails) - 1)
        self._peek_count += 1
        return self._tails[idx][-max_chars:] if max_chars > 0 else ""

    def wait(self, timeout_s: float | None = None) -> ProcessResult:
        del timeout_s
        self._exited = True
        stdout = self._tails[-1] if self._tails else ""
        return ProcessResult(argv=self._argv, returncode=self._returncode, stdout=stdout, stderr=self._stderr)

    def terminate(self) -> None:
        self._exited = True

    def kill(self) -> None:
        self.killed = True
        self._exited = True


class _FakeRunner:
    def __init__(
        self,
        responses: Sequence[ProcessResult | Exception] = (),
        *,
        spawn_factory: Callable[[tuple[str, ...]], RunningProcess] | None = None,
    ) -> None:
        self._responses = list(responses)
        self._spawn_factory = spawn_factory
        self.calls: list[tuple[tuple[str, ...], float | None]] = []
        self.spawn_calls: list[tuple[str, ...]] = []
        self.spawned_procs: list[RunningProcess] = []

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout_s: float | None = None,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ProcessResult:
        del cwd, env
        cmd = tuple(argv)
        self.calls.append((cmd, timeout_s))
        if not self._responses:
            return ProcessResult(argv=cmd, returncode=0, stdout="", stderr="")
        nxt = self._responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return ProcessResult(argv=cmd, returncode=nxt.returncode, stdout=nxt.stdout, stderr=nxt.stderr)

    def spawn(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> RunningProcess:
        del cwd, env
        cmd = tuple(argv)
        self.spawn_calls.append(cmd)
        if self._spawn_factory is None:
            raise AssertionError("spawn called without spawn_factory")
        proc = self._spawn_factory(cmd)
        self.spawned_procs.append(proc)
        return proc


class TestStage1bObservedAndContainerControlS30Part2(unittest.TestCase):
    def test_build_aria2_resume_argv_adds_continue_flags_and_preserves_v01_hardening(self) -> None:
        policy = PolicyConfig(bt_stop_timeout_seconds=75)
        minimal_torrent = Path("/tmp/job/meta-clean/job.torrent")
        dl_dir = Path("/tmp/job/dl")

        base = build_aria2_download_argv(
            "tq-dl-fetch-tq-0123456789ab",
            "tq-netguard-tq-0123456789ab",
            minimal_torrent,
            (2, 4),
            dl_dir,
            policy,
            uid=1000,
            gid=1000,
        )
        resumed = build_aria2_resume_argv(
            "tq-dl-fetch-tq-0123456789ab",
            "tq-netguard-tq-0123456789ab",
            minimal_torrent,
            (2, 4),
            dl_dir,
            policy,
            uid=1000,
            gid=1000,
        )
        expected_resumed = [
            "podman",
            "run",
            "--name",
            "tq-dl-fetch-tq-0123456789ab",
            "--network",
            "container:tq-netguard-tq-0123456789ab",
            "--userns=keep-id",
            "--user",
            "1000:1000",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--read-only",
            "--tmpfs",
            DOWNLOADER_TMPFS_TMP,
            "--tmpfs",
            DOWNLOADER_TMPFS_RUN,
            "--env",
            "HOME=/tmp",
            "--memory=1g",
            "--cpus=2",
            "--pids-limit=256",
            "--init",
            "-v",
            f"{minimal_torrent}:/meta/job.torrent:ro",
            "-v",
            f"{dl_dir}:/quarantine:rw",
            DEFAULT_DOWNLOADER_IMAGE,
            "--no-conf=true",
            "--enable-dht6=false",
            "--dht-file-path=/tmp/dht.dat",
            "--select-file=2,4",
            "--seed-time=0",
            "--bt-stop-timeout=75",
            "--file-allocation=none",
            "--allow-overwrite=false",
            "--bt-save-metadata=false",
            "--enable-rpc=false",
            "--continue=true",
            "--auto-file-renaming=false",
            "--check-integrity=true",
            "-d",
            "/quarantine",
            "/meta/job.torrent",
        ]
        self.assertEqual(resumed, expected_resumed)
        self.assertNotIn("--continue=true", base)
        self.assertNotIn("--auto-file-renaming=false", base)
        self.assertNotIn("--check-integrity=true", base)

    def test_download_selected_observed_parses_aria2_progress_with_disk_fallback_and_resume(self) -> None:
        clock = _FakeClock()
        samples: list[DownloadProgressSample] = []
        handle = NetguardHandle(container_name=f"{NETGUARD_CONTAINER_PREFIX}tq-0123456789ab", job_id="tq-0123456789ab")
        policy = PolicyConfig(max_total_bytes=200 * 1024 * 1024, disk_watchdog_slack_bytes=1024)

        with tempfile.TemporaryDirectory() as tmp:
            minimal_torrent = Path(tmp) / "job.torrent"
            minimal_torrent.write_bytes(b"d4:infod4:name4:testee")
            dl_dir = Path(tmp) / "dl"
            dl_dir.mkdir()
            (dl_dir / "partial.mkv").write_bytes(b"x" * 2500)

            tails = [
                "starting aria2c...\n",
                "[#abcdef 50.0MiB/100.0MiB(50%) CN:12 SD:4 DL:2.5MiB ETA:20s]\r",
                "[#abcdef 100.0MiB/100.0MiB(100%) CN:12 SD:4 DL:2.5MiB ETA:0s]\r",
            ]
            runner = _FakeRunner(
                [ProcessResult(argv=(), returncode=0, stdout="", stderr="")],
                spawn_factory=lambda cmd: _FakePeekableProcess(cmd, polls_before_exit=2, returncode=0, tails=tails),
            )
            adapter = PodmanAria2Adapter(runner, clock=clock, poll_interval_s=0.5, uid=1000, gid=1000)
            self.assertIsInstance(adapter, DownloaderRuntimePort)
            self.assertIsInstance(adapter, ObservableDownloaderPort)

            adapter.download_selected_observed(
                "tq-0123456789ab",
                minimal_torrent,
                (1,),
                dl_dir,
                handle,
                policy,
                expected_total_bytes=10_000,
                resume=True,
                on_progress=samples.append,
            )

            self.assertEqual(len(runner.spawn_calls), 1)
            self.assertIn("--continue=true", runner.spawn_calls[0])
            self.assertIn("--auto-file-renaming=false", runner.spawn_calls[0])
            self.assertIn("--check-integrity=true", runner.spawn_calls[0])
            self.assertEqual(len(samples), 3)

            # First sample falls back to measure_directory_bytes(dl_dir).
            self.assertEqual(samples[0].source, "disk")
            self.assertEqual(samples[0].downloaded_bytes, 2500)
            self.assertEqual(samples[0].total_bytes, 10_000)
            self.assertAlmostEqual(samples[0].percent or 0.0, 25.0)

            # Subsequent samples come from aria2c stdout tail.
            self.assertEqual(samples[1].source, "aria2")
            self.assertEqual(samples[1].downloaded_bytes, 50 * 1024 * 1024)
            self.assertEqual(samples[1].total_bytes, 10_000)
            self.assertEqual(samples[1].peers, 12)
            self.assertEqual(samples[1].seeders, 4)
            self.assertEqual(samples[1].eta_seconds, 20)
            self.assertEqual(samples[2].source, "aria2")
            self.assertAlmostEqual(samples[2].percent or 0.0, 100.0)
            self.assertEqual(runner.calls[0][0], ("podman", "rm", "-f", "-t", "1", "tq-dl-fetch-tq-0123456789ab"))

    def test_download_selected_observed_honors_should_pause_with_graceful_t5_rm(self) -> None:
        clock = _FakeClock()
        handle = NetguardHandle(container_name=f"{NETGUARD_CONTAINER_PREFIX}tq-0123456789ab", job_id="tq-0123456789ab")
        policy = PolicyConfig()

        with tempfile.TemporaryDirectory() as tmp:
            minimal_torrent = Path(tmp) / "job.torrent"
            minimal_torrent.write_bytes(b"d4:infod4:name4:testee")
            dl_dir = Path(tmp) / "dl"
            dl_dir.mkdir()

            pause_checks = {"count": 0}

            def _should_pause() -> bool:
                pause_checks["count"] += 1
                # False before spawn and on first loop check, True on second loop check.
                return pause_checks["count"] >= 3

            runner = _FakeRunner(
                [ProcessResult(argv=(), returncode=0, stdout="", stderr="")],
                spawn_factory=lambda cmd: _FakePeekableProcess(cmd, polls_before_exit=10),
            )
            adapter = PodmanAria2Adapter(runner, clock=clock, poll_interval_s=0.5, uid=1000, gid=1000)

            with self.assertRaises(JobPausedError) as ctx:
                adapter.download_selected_observed(
                    "tq-0123456789ab",
                    minimal_torrent,
                    (1,),
                    dl_dir,
                    handle,
                    policy,
                    should_pause=_should_pause,
                )

            self.assertEqual(ctx.exception.code, "job_paused")
            self.assertEqual(ctx.exception.details, {"job_id": "tq-0123456789ab", "resumable": True})
            self.assertEqual(len(runner.calls), 1)
            self.assertEqual(runner.calls[0][0], ("podman", "rm", "-f", "-t", "5", "tq-dl-fetch-tq-0123456789ab"))
            proc = runner.spawned_procs[0]
            assert isinstance(proc, _FakePeekableProcess)
            self.assertTrue(proc.killed)

            # Pre-spawn pause short-circuits without spawning a container.
            runner_pre = _FakeRunner()
            adapter_pre = PodmanAria2Adapter(runner_pre, clock=_FakeClock())
            with self.assertRaises(JobPausedError):
                adapter_pre.download_selected_observed(
                    "tq-0123456789ab",
                    minimal_torrent,
                    (1,),
                    dl_dir,
                    handle,
                    policy,
                    should_pause=lambda: True,
                )
            self.assertEqual(runner_pre.spawn_calls, [])
            self.assertEqual(runner_pre.calls, [])

            # Race: external pause kills container right before proc.poll() returns nonzero.
            external_pause = {"flag": False}

            def _on_poll_killed(_poll_num: int) -> None:
                external_pause["flag"] = True

            runner_race = _FakeRunner(
                [ProcessResult(argv=(), returncode=0, stdout="", stderr="")],
                spawn_factory=lambda cmd: _FakePeekableProcess(
                    cmd, polls_before_exit=0, returncode=143, stderr="SIGTERM", on_poll=_on_poll_killed
                ),
            )
            adapter_race = PodmanAria2Adapter(runner_race, clock=_FakeClock())
            with self.assertRaises(JobPausedError) as ctx_race:
                adapter_race.download_selected_observed(
                    "tq-0123456789ab",
                    minimal_torrent,
                    (1,),
                    dl_dir,
                    handle,
                    policy,
                    should_pause=lambda: external_pause["flag"],
                )
            self.assertEqual(ctx_race.exception.code, "job_paused")
            self.assertEqual(runner_race.calls[0][0], ("podman", "rm", "-f", "-t", "5", "tq-dl-fetch-tq-0123456789ab"))

    def test_podman_container_controller_stops_all_three_job_containers(self) -> None:
        self.assertEqual(NETGUARD_CONTAINER_PREFIX, "tq-netguard-")
        self.assertEqual(DL_META_CONTAINER_PREFIX, "tq-dl-meta-")
        self.assertEqual(DL_FETCH_CONTAINER_PREFIX, "tq-dl-fetch-")

        runner = _FakeRunner(
            [
                ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
                ProcessResult(argv=(), returncode=1, stdout="", stderr="Error: no such container"),
                ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
            ]
        )
        controller = PodmanContainerController(runner)
        self.assertIsInstance(controller, ContainerControlPort)

        stopped = controller.stop_job_containers("tq-0123456789ab", timeout_s=5)
        self.assertEqual(
            stopped,
            ["tq-dl-fetch-tq-0123456789ab", "tq-netguard-tq-0123456789ab"],
        )
        self.assertEqual(
            [call[0] for call in runner.calls],
            [
                ("podman", "rm", "-f", "-t", "5", "tq-dl-fetch-tq-0123456789ab"),
                ("podman", "rm", "-f", "-t", "5", "tq-dl-meta-tq-0123456789ab"),
                ("podman", "rm", "-f", "-t", "5", "tq-netguard-tq-0123456789ab"),
            ],
        )

        # Best-effort continues past TimeoutExpired / OSError and rejects unsafe job_id.
        runner_err = _FakeRunner(
            [
                subprocess.TimeoutExpired(cmd=["podman"], timeout=20.0),
                OSError("podman missing"),
                ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
            ]
        )
        controller_err = PodmanContainerController(runner_err)
        self.assertEqual(
            controller_err.stop_job_containers("tq-0123456789ab", timeout_s=3),
            ["tq-netguard-tq-0123456789ab"],
        )
        self.assertEqual(len(runner_err.calls), 3)

        with self.assertRaises(ContainerRuntimeError) as ctx:
            controller.stop_job_containers("bad;id")
        self.assertEqual(ctx.exception.code, "downloader_invalid_identifier")


_REPO_ROOT = Path(__file__).resolve().parents[1]
_VALID_MKV_BYTES = EBML_MAGIC + b"\x9f\x42\x86\x81\x01FAKE_MATROSKA_PAYLOAD"
_CLEAN_SRT_BYTES = b"1\n00:00:00,000 --> 00:00:01,500\nHello world\n"


def _make_sample_torrent() -> tuple[bytes, str]:
    info: dict[bytes, Any] = {
        b"files": [
            {b"length": len(_VALID_MKV_BYTES), b"path": [b"movie.mkv"]},
            {b"length": len(_CLEAN_SRT_BYTES), b"path": [b"movie.srt"]},
        ],
        b"name": b"SampleRelease",
        b"piece length": 16384,
        b"pieces": b"\x00" * 20,
    }
    raw_info = bencode(info)
    btih = hashlib.sha1(raw_info).hexdigest()
    return bencode({b"announce": b"https://tracker.example/announce", b"info": info}), btih


class _StepClock:
    def __init__(self) -> None:
        self._mono = 10.0

    def now_utc(self) -> datetime:
        return datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)

    def monotonic(self) -> float:
        self._mono += 10.0
        return self._mono

    def sleep(self, seconds: float) -> None:
        self._mono += seconds


class _SeqIdGen:
    def __init__(self) -> None:
        self._n = 0

    def new_job_id(self) -> str:
        self._n += 1
        return f"tq-{self._n:012x}"


class _CliFakeNetguard:
    def __init__(self) -> None:
        self.stopped: list[str] = []

    def start_netguard(self, job_id: str, policy: PolicyConfig) -> NetguardHandle:
        del policy
        return NetguardHandle(container_name=f"{NETGUARD_CONTAINER_PREFIX}{job_id}", job_id=job_id)

    def verify_netguard_ready(self, handle: NetguardHandle, timeout_s: float) -> None:
        del handle, timeout_s

    def stop_netguard(self, handle: NetguardHandle) -> None:
        self.stopped.append(handle.container_name)

    def probe_netguard_isolation(
        self,
        handle: NetguardHandle,
        blocked_targets: Sequence[tuple[str, int]],
        allowed_target: tuple[str, int],
        timeout_s: float,
    ) -> dict[str, Any]:
        del handle, blocked_targets, allowed_target, timeout_s
        return {"ok": True}


class _CliFakeContainerControl:
    def __init__(self) -> None:
        self.stopped_jobs: list[str] = []

    def stop_job_containers(self, job_id: str, *, timeout_s: int = 5) -> list[str]:
        del timeout_s
        self.stopped_jobs.append(job_id)
        return [f"{DL_FETCH_CONTAINER_PREFIX}{job_id}", f"{NETGUARD_CONTAINER_PREFIX}{job_id}"]


class _CliFakeObservableDownloader:
    def __init__(self, torrent_bytes: bytes, *, raise_sigterm: bool = False) -> None:
        self._torrent_bytes = torrent_bytes
        self.raise_sigterm = raise_sigterm
        self.resume_flags: list[bool] = []

    def build_images(self, repo_root: Path) -> list[str]:
        del repo_root
        return []

    def fetch_metadata(
        self, job_id: str, canonical_magnet: str, meta_dir: Path, netguard: NetguardHandle, policy: PolicyConfig
    ) -> None:
        del job_id, canonical_magnet, netguard, policy
        (meta_dir / "meta.torrent").write_bytes(self._torrent_bytes)

    def download_selected(
        self,
        job_id: str,
        minimal_torrent: Path,
        selected_indices: tuple[int, ...],
        dl_dir: Path,
        netguard: NetguardHandle,
        policy: PolicyConfig,
    ) -> None:
        del job_id, minimal_torrent, selected_indices, netguard, policy
        rel = dl_dir / "SampleRelease"
        rel.mkdir(parents=True, exist_ok=True)
        (rel / "movie.mkv").write_bytes(_VALID_MKV_BYTES)
        (rel / "movie.srt").write_bytes(_CLEAN_SRT_BYTES)

    def download_selected_observed(
        self,
        job_id: str,
        minimal_torrent: Path,
        selected_indices: tuple[int, ...],
        dl_dir: Path,
        netguard: NetguardHandle,
        policy: PolicyConfig,
        *,
        expected_total_bytes: int | None = None,
        resume: bool = False,
        on_progress: Callable[[DownloadProgressSample], None] | None = None,
        should_pause: Callable[[], bool] | None = None,
    ) -> None:
        del minimal_torrent, selected_indices, netguard, policy, should_pause
        self.resume_flags.append(resume)
        if on_progress is not None:
            on_progress(
                DownloadProgressSample(
                    downloaded_bytes=16,
                    total_bytes=expected_total_bytes,
                    percent=50.0,
                    speed_bps=1024,
                    eta_seconds=1,
                    peers=3,
                    seeders=2,
                    source="aria2",
                )
            )
        if self.raise_sigterm:
            signal.raise_signal(signal.SIGTERM)
        rel = dl_dir / "SampleRelease"
        rel.mkdir(parents=True, exist_ok=True)
        (rel / "movie.mkv").write_bytes(_VALID_MKV_BYTES)
        (rel / "movie.srt").write_bytes(_CLEAN_SRT_BYTES)


class _CliFakeSandbox:
    def run_stage2(
        self,
        job_id: str,
        stage_dir: Path,
        policy_toml: Path,
        state_dir: Path,
        args: Sequence[str],
        timeout_s: float,
    ) -> dict[str, Any]:
        del policy_toml, state_dir, timeout_s
        mode = args[args.index("--mode") + 1]
        manifest = json.loads((stage_dir / "manifest.json").read_text(encoding="utf-8"))
        files_out: dict[str, Any] = {}
        if mode == "remux":
            for name in manifest["files"]:
                (stage_dir / "staging" / name).write_bytes(_VALID_MKV_BYTES)
                files_out[name] = {"ok": True, "stripped_streams": [], "converted_subtitles": [], "decode_probes": [0.0]}
            return {"schema_version": SCHEMA_VERSION, "job_id": job_id, "mode": "remux", "ok": True, "files": files_out}
        for name in manifest["files"]:
            files_out[name] = {"ok": True, "duration_seconds": 1.0, "stream_count": 2, "chapter_count": 0}
        return {"schema_version": SCHEMA_VERSION, "job_id": job_id, "mode": "audit", "ok": True, "files": files_out}


class TestCliV02EndToEndS31(unittest.TestCase):
    """S31: CLI --progress, pure stdout JSON, status/pause/resume/cancel, SIGTERM auto-pause, and README v0.2."""

    def test_fetch_and_verify_local_progress_json_pure_stdout_and_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_fetch, out_local, src_dir, work_root = root / "out-f", root / "out-l", root / "src", root / "work"
            src_dir.mkdir()
            (src_dir / "movie.mkv").write_bytes(_VALID_MKV_BYTES)
            (src_dir / "movie.srt").write_bytes(_CLEAN_SRT_BYTES)
            torrent_bytes, btih = _make_sample_torrent()
            magnet = f"magnet:?xt=urn:btih:{btih}&tr=https://tracker.example/announce"

            # Missing work_root -> status exits 0 with empty list.
            s_out, s_err = io.StringIO(), io.StringIO()
            rc_empty = cli.main(["status", "--work-root", str(work_root), "--json"], stdout=s_out, stderr=s_err)
            self.assertEqual(rc_empty, 0)
            self.assertEqual(json.loads(s_out.getvalue())["data"]["jobs"], [])

            id_gen = _SeqIdGen()
            f_out, f_err = io.StringIO(), io.StringIO()
            rc_f = cli.main(
                ["fetch", magnet, "--output-dir", str(out_fetch), "--work-root", str(work_root), "--yes", "--progress", "--json"],
                network_plane=_CliFakeNetguard(),
                downloader=_CliFakeObservableDownloader(torrent_bytes),
                sandbox=_CliFakeSandbox(),
                clock=_StepClock(),
                id_generator=id_gen,
                stdout=f_out,
                stderr=f_err,
            )
            self.assertEqual(rc_f, 0, msg=f_out.getvalue() + f_err.getvalue())
            f_payload = json.loads(f_out.getvalue())
            self.assertTrue(f_payload["ok"])
            self.assertEqual(f_payload["command"], "fetch")
            fetch_job_id = f_payload["data"]["job_id"]
            self.assertIn("[1a metadata]", f_err.getvalue())
            self.assertIn("[1b download]", f_err.getvalue())
            self.assertIn("[done]", f_err.getvalue())
            self.assertTrue((work_root / "history" / f"{fetch_job_id}.json").is_file())

            l_out, l_err = io.StringIO(), io.StringIO()
            rc_l = cli.main(
                ["verify-local", str(src_dir), "--output-dir", str(out_local), "--work-root", str(work_root), "--progress", "--json"],
                sandbox=_CliFakeSandbox(),
                clock=_StepClock(),
                id_generator=id_gen,
                stdout=l_out,
                stderr=l_err,
            )
            self.assertEqual(rc_l, 0, msg=l_out.getvalue() + l_err.getvalue())
            l_payload = json.loads(l_out.getvalue())
            self.assertTrue(l_payload["ok"])
            self.assertEqual(l_payload["command"], "verify-local")
            local_job_id = l_payload["data"]["job_id"]
            self.assertIn("[2a remux]", l_err.getvalue())
            self.assertIn("[done]", l_err.getvalue())
            self.assertTrue((work_root / "history" / f"{local_job_id}.json").is_file())

            # status lists both completed history entries and --job fetches a single entry.
            st_out, st_err = io.StringIO(), io.StringIO()
            self.assertEqual(cli.main(["status", "--all", "--work-root", str(work_root), "--json"], stdout=st_out, stderr=st_err), 0)
            st_payload = json.loads(st_out.getvalue())
            self.assertEqual({j["job_id"] for j in st_payload["data"]["jobs"]}, {fetch_job_id, local_job_id})

            one_out, one_err = io.StringIO(), io.StringIO()
            self.assertEqual(cli.main(["status", "--job", fetch_job_id, "--work-root", str(work_root), "--json"], stdout=one_out, stderr=one_err), 0)
            one_data = json.loads(one_out.getvalue())["data"]
            self.assertEqual(one_data["stage"], "completed")
            self.assertEqual(one_data["source"], "history")

            miss_out, miss_err = io.StringIO(), io.StringIO()
            self.assertEqual(cli.main(["status", "--job", "tq-missing00001", "--work-root", str(work_root), "--json"], stdout=miss_out, stderr=miss_err), 2)
            self.assertEqual(json.loads(miss_out.getvalue())["error"]["code"], "job_not_found")

    def test_sigterm_auto_pause_exits_2_job_paused_restores_handler_and_resumes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_dir, work_root = root / "out", root / "work"
            torrent_bytes, btih = _make_sample_torrent()
            magnet = f"magnet:?xt=urn:btih:{btih}&tr=https://tracker.example/announce"
            prev_handler = signal.getsignal(signal.SIGTERM)

            f_out, f_err = io.StringIO(), io.StringIO()
            rc_pause = cli.main(
                ["fetch", magnet, "--output-dir", str(out_dir), "--work-root", str(work_root), "--yes", "--progress", "--json"],
                network_plane=_CliFakeNetguard(),
                downloader=_CliFakeObservableDownloader(torrent_bytes, raise_sigterm=True),
                sandbox=_CliFakeSandbox(),
                clock=_StepClock(),
                id_generator=_SeqIdGen(),
                stdout=f_out,
                stderr=f_err,
            )
            self.assertEqual(signal.getsignal(signal.SIGTERM), prev_handler)
            self.assertEqual(rc_pause, 2)
            paused_payload = json.loads(f_out.getvalue())
            self.assertFalse(paused_payload["ok"])
            self.assertEqual(paused_payload["command"], "fetch")
            self.assertEqual(paused_payload["error"]["code"], "job_paused")
            job_id = paused_payload["error"]["details"]["job_id"]
            self.assertTrue(paused_payload["error"]["details"]["resumable"])
            self.assertIn("[paused]", f_err.getvalue())

            # status shows paused & resumable; pause is idempotent.
            st_out, st_err = io.StringIO(), io.StringIO()
            self.assertEqual(cli.main(["status", "--job", job_id, "--work-root", str(work_root), "--json"], stdout=st_out, stderr=st_err), 0)
            st_data = json.loads(st_out.getvalue())["data"]
            self.assertEqual(st_data["stage"], "paused")
            self.assertTrue(st_data["effective_resumable"])

            p_out, p_err = io.StringIO(), io.StringIO()
            cc = _CliFakeContainerControl()
            self.assertEqual(
                cli.main(["pause", job_id, "--work-root", str(work_root), "--json"], container_control=cc, clock=_StepClock(), stdout=p_out, stderr=p_err),
                0,
            )
            self.assertTrue(json.loads(p_out.getvalue())["data"]["already_paused"])

            # resume completes the paused job with --progress --json.
            r_dl = _CliFakeObservableDownloader(torrent_bytes, raise_sigterm=False)
            r_out, r_err = io.StringIO(), io.StringIO()
            rc_res = cli.main(
                ["resume", job_id, "--timeout", "1800", "--progress", "--work-root", str(work_root), "--json"],
                network_plane=_CliFakeNetguard(),
                downloader=r_dl,
                sandbox=_CliFakeSandbox(),
                container_control=cc,
                clock=_StepClock(),
                stdout=r_out,
                stderr=r_err,
            )
            self.assertEqual(signal.getsignal(signal.SIGTERM), prev_handler)
            self.assertEqual(rc_res, 0, msg=r_out.getvalue() + r_err.getvalue())
            res_payload = json.loads(r_out.getvalue())
            self.assertTrue(res_payload["ok"])
            self.assertEqual(res_payload["command"], "resume")
            self.assertEqual(r_dl.resume_flags, [True])
            self.assertIn("[1b download]", r_err.getvalue())
            self.assertIn("[done]", r_err.getvalue())
            self.assertTrue((out_dir / "SampleRelease" / "movie.mkv").is_file())
            self.assertTrue((work_root / "history" / f"{job_id}.json").is_file())

    def test_pause_and_cancel_cli_envelopes_and_error_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, out_dir = root / "work", root / "out"
            store = FileJobStateStore(work_root)
            torrent_bytes, btih = _make_sample_torrent()
            job_id = "tq-0123456789ab"
            job_dir = store.job_dir(job_id)
            (job_dir / "meta-clean").mkdir(parents=True)
            (job_dir / "meta-clean" / "job.torrent").write_bytes(torrent_bytes)
            (job_dir / "dl").mkdir()
            store.write_active_state(
                JobState(
                    schema_version=SCHEMA_VERSION,
                    job_id=job_id,
                    mode="fetch",
                    btih=btih,
                    title="SampleRelease",
                    stage=JobStage.DOWNLOADING,
                    started_at_utc="2026-12-16T12:00:00+00:00",
                    updated_at_utc="2026-12-16T12:01:00+00:00",
                    output_dir=str(out_dir),
                    policy_snapshot=PolicySnapshot.from_policy_config(PolicyConfig()),
                    resumable=True,
                )
            )
            cc = _CliFakeContainerControl()

            p_out, p_err = io.StringIO(), io.StringIO()
            self.assertEqual(
                cli.main(["pause", job_id, "--work-root", str(work_root), "--json"], container_control=cc, clock=_StepClock(), stdout=p_out, stderr=p_err),
                0,
            )
            p_data = json.loads(p_out.getvalue())["data"]
            self.assertEqual(p_data["stage"], "paused")
            self.assertFalse(p_data["already_paused"])
            self.assertEqual(len(p_data["stopped_containers"]), 2)

            c_out, c_err = io.StringIO(), io.StringIO()
            self.assertEqual(
                cli.main(["cancel", job_id, "--work-root", str(work_root), "--json"], container_control=cc, clock=_StepClock(), stdout=c_out, stderr=c_err),
                0,
            )
            c_data = json.loads(c_out.getvalue())["data"]
            self.assertEqual(c_data["stage"], "failed")
            self.assertTrue(c_data["removed_job_dir"])
            self.assertFalse(job_dir.exists())

            # Terminal job fails closed on cancel, pause, and resume with exit 2.
            for argv, expected_code in (
                (["cancel", job_id, "--work-root", str(work_root), "--json"], "job_already_failed"),
                (["pause", job_id, "--work-root", str(work_root), "--json"], "job_not_pausable"),
                (["resume", job_id, "--work-root", str(work_root), "--json"], "job_not_resumable"),
            ):
                e_out, e_err = io.StringIO(), io.StringIO()
                rc = cli.main(argv, container_control=cc, clock=_StepClock(), stdout=e_out, stderr=e_err)
                self.assertEqual(rc, 2)
                err_payload = json.loads(e_out.getvalue())
                self.assertFalse(err_payload["ok"])
                self.assertEqual(err_payload["error"]["code"], expected_code)

    def test_readme_v02_cli_examples_parse_cleanly(self) -> None:
        readme_text = (_REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"/(?:home|Users)/[A-Za-z0-9._-]+", readme_text))
        parser = cli.build_parser()
        in_bash, commands, saw_progress = False, set(), False
        for raw_line in readme_text.splitlines():
            line = raw_line.strip()
            if line.startswith("```bash"):
                in_bash = True
                continue
            if line.startswith("```"):
                in_bash = False
                continue
            if in_bash and line.startswith("bin/torrent-quarantine "):
                tokens = shlex.split(line)[1:]
                ns = parser.parse_args(tokens)
                commands.add(ns.command)
                if getattr(ns, "progress", False):
                    saw_progress = True
        self.assertTrue({"status", "pause", "resume", "cancel"}.issubset(commands))
        self.assertTrue(saw_progress)

    def test_fetch_confirmation_nontty_tty_approve_decline_and_custom_name(self) -> None:
        class _TtyStringIO(io.StringIO):
            def isatty(self) -> bool:
                return True

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_dir, work_root, src_dir = root / "out", root / "work", root / "src"
            src_dir.mkdir()
            (src_dir / "movie.mkv").write_bytes(_VALID_MKV_BYTES)
            torrent_bytes, btih = _make_sample_torrent()
            magnet = f"magnet:?xt=urn:btih:{btih}&tr=https://tracker.example/announce"

            # 1. Non-TTY without --yes fails closed with confirmation_required before Stage 1b.
            dl_nontty = _CliFakeObservableDownloader(torrent_bytes)
            nt_out, nt_err = io.StringIO(), io.StringIO()
            rc_nt = cli.main(
                ["fetch", magnet, "--output-dir", str(out_dir), "--work-root", str(work_root), "--json"],
                network_plane=_CliFakeNetguard(),
                downloader=dl_nontty,
                sandbox=_CliFakeSandbox(),
                clock=_StepClock(),
                id_generator=_SeqIdGen(),
                stdout=nt_out,
                stderr=nt_err,
                stdin=io.StringIO("y\n"),
            )
            self.assertEqual(rc_nt, 2)
            self.assertEqual(json.loads(nt_out.getvalue())["error"]["code"], "confirmation_required")
            self.assertEqual(dl_nontty.resume_flags, [])

            # 2. Fake TTY answering 'n' declines cleanly with preflight_declined and records history.
            dl_dec = _CliFakeObservableDownloader(torrent_bytes)
            dec_out, dec_err = io.StringIO(), io.StringIO()
            rc_dec = cli.main(
                ["fetch", magnet, "--output-dir", str(out_dir), "--work-root", str(work_root), "--json"],
                network_plane=_CliFakeNetguard(),
                downloader=dl_dec,
                sandbox=_CliFakeSandbox(),
                clock=_StepClock(),
                id_generator=_SeqIdGen(),
                stdout=dec_out,
                stderr=dec_err,
                stdin=_TtyStringIO("n\n"),
            )
            self.assertEqual(rc_dec, 2)
            self.assertEqual(json.loads(dec_out.getvalue())["error"]["code"], "preflight_declined")
            self.assertEqual(dl_dec.resume_flags, [])
            self.assertIn("SampleRelease", dec_err.getvalue())
            self.assertIn("Proceed with download? [y/N]:", dec_err.getvalue())

            # 3. Fake TTY answering 'y' approves, prints summary to stderr, keeps stdout pure JSON, and promotes into SampleRelease/.
            dl_yes = _CliFakeObservableDownloader(torrent_bytes)
            yes_out, yes_err = io.StringIO(), io.StringIO()
            rc_yes = cli.main(
                ["fetch", magnet, "--output-dir", str(out_dir), "--work-root", str(work_root), "--json"],
                network_plane=_CliFakeNetguard(),
                downloader=dl_yes,
                sandbox=_CliFakeSandbox(),
                clock=_StepClock(),
                id_generator=_SeqIdGen(),
                stdout=yes_out,
                stderr=yes_err,
                stdin=_TtyStringIO("y\n"),
            )
            self.assertEqual(rc_yes, 0, msg=yes_out.getvalue() + yes_err.getvalue())
            self.assertTrue(json.loads(yes_out.getvalue())["ok"])
            self.assertEqual(dl_yes.resume_flags, [False])
            self.assertIn("movie.mkv", yes_err.getvalue())
            self.assertTrue((out_dir / "SampleRelease" / "movie.mkv").is_file())

            # 4. --name CustomRun and --name LocalRun create dedicated folders and fail closed on collision.
            c_out, c_err = io.StringIO(), io.StringIO()
            self.assertEqual(
                cli.main(
                    ["fetch", magnet, "--output-dir", str(out_dir), "--name", "CustomRun", "--yes", "--work-root", str(work_root), "--json"],
                    network_plane=_CliFakeNetguard(),
                    downloader=_CliFakeObservableDownloader(torrent_bytes),
                    sandbox=_CliFakeSandbox(),
                    clock=_StepClock(),
                    id_generator=_SeqIdGen(),
                    stdout=c_out,
                    stderr=c_err,
                ),
                0,
            )
            self.assertTrue((out_dir / "CustomRun" / "movie.mkv").is_file())

            l_out, l_err = io.StringIO(), io.StringIO()
            self.assertEqual(
                cli.main(
                    ["verify-local", str(src_dir), "--output-dir", str(out_dir), "--name", "LocalRun", "--work-root", str(work_root), "--json"],
                    sandbox=_CliFakeSandbox(),
                    clock=_StepClock(),
                    id_generator=_SeqIdGen(),
                    stdout=l_out,
                    stderr=l_err,
                ),
                0,
            )
            self.assertTrue((out_dir / "LocalRun" / "movie.mkv").is_file())

            dup_out, dup_err = io.StringIO(), io.StringIO()
            rc_dup = cli.main(
                ["verify-local", str(src_dir), "--output-dir", str(out_dir), "--name", "LocalRun", "--work-root", str(work_root), "--json"],
                sandbox=_CliFakeSandbox(),
                clock=_StepClock(),
                id_generator=_SeqIdGen(),
                stdout=dup_out,
                stderr=dup_err,
            )
            self.assertEqual(rc_dup, 2)
            self.assertEqual(json.loads(dup_out.getvalue())["error"]["code"], "promotion_target_exists")


if __name__ == "__main__":
    unittest.main()
