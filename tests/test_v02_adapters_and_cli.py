"""Tests for v0.2 adapters and CLI (S30: binary drain, observed/resumable aria2c, container control)."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import time
import unittest
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from torrent_quarantine.adapters import (
    DL_FETCH_CONTAINER_PREFIX,
    DL_META_CONTAINER_PREFIX,
    DOWNLOADER_TMPFS_RUN,
    DOWNLOADER_TMPFS_TMP,
    NETGUARD_CONTAINER_PREFIX,
    PodmanAria2Adapter,
    PodmanContainerController,
    SubprocessProcess,
    SubprocessRunner,
    SystemClock,
    build_aria2_download_argv,
    build_aria2_resume_argv,
)
from torrent_quarantine.domain.errors import ContainerRuntimeError, JobPausedError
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


if __name__ == "__main__":
    unittest.main()
