"""Deterministic unit tests for Slice 6a adapters (S16 net-guard, S17 aria2, S18 agent-sandbox)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC
from pathlib import Path

from torrent_quarantine.adapters import (
    AGENT_SANDBOX_ENV_VAR,
    DOWNLOADER_TMPFS_RUN,
    DOWNLOADER_TMPFS_TMP,
    NETGUARD_NETWORK_ARG,
    REQUIRED_EGRESS_CIDRS,
    REQUIRED_READY_CIDRS,
    VERIFIER_ENTRYPOINT_PATH,
    VERIFIER_PYTHON_BIN,
    AgentSandboxCliAdapter,
    PodmanAria2Adapter,
    PodmanNetguardAdapter,
    SubprocessRunner,
    SystemClock,
    UuidIdGenerator,
    discover_sandbox_binary,
    measure_directory_bytes,
    verify_netguard_rules_output,
)
from torrent_quarantine.domain.errors import ContainerRuntimeError, SandboxError
from torrent_quarantine.domain.models import (
    DEFAULT_DOWNLOADER_IMAGE,
    DEFAULT_NETGUARD_IMAGE,
    DEFAULT_VERIFIER_IMAGE,
    NetguardHandle,
    PolicyConfig,
    ProcessResult,
)
from torrent_quarantine.ports.runtime import DownloaderRuntimePort, NetworkPlanePort, SandboxVerifierPort
from torrent_quarantine.ports.system import ClockPort, IdGeneratorPort, ProcessRunnerPort, RunningProcess

REPO_ROOT = Path(__file__).resolve().parents[1]

VALID_NFT_LIST_OUTPUT = """\
table ip netguard {
\tchain output {
\t\ttype filter hook output priority filter; policy accept;
\t\tip daddr 0.0.0.0/8 drop
\t\tip daddr 10.0.0.0/8 drop
\t\tip daddr 100.64.0.0/10 drop
\t\tip daddr 127.0.0.0/8 drop
\t\tip daddr 169.254.0.0/16 drop
\t\tip daddr 172.16.0.0/12 drop
\t\tip daddr 192.0.0.0/24 drop
\t\tip daddr 192.88.99.0/24 drop
\t\tip daddr 192.168.0.0/16 drop
\t\tip daddr 198.18.0.0/15 drop
\t\tip daddr 224.0.0.0/4 drop
\t\tip daddr 240.0.0.0/4 drop
\t}

\tchain forward {
\t\ttype filter hook forward priority filter; policy drop;
\t}
}
"""


class FakeClock:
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


class FakeRunningProcess:
    def __init__(
        self,
        argv: tuple[str, ...],
        *,
        polls_before_exit: int = 0,
        returncode: int = 0,
        stdout: str = "",
        stderr: str = "",
        on_poll: Callable[[int], None] | None = None,
    ) -> None:
        self._argv = argv
        self._polls_before_exit = polls_before_exit
        self._returncode = returncode
        self._stdout = stdout
        self._stderr = stderr
        self._on_poll = on_poll
        self._poll_count = 0
        self._exited = False
        self.killed = False
        self.terminated = False

    @property
    def pid(self) -> int:
        return 4242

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

    def wait(self, timeout_s: float | None = None) -> ProcessResult:
        del timeout_s
        self._exited = True
        return ProcessResult(
            argv=self._argv,
            returncode=self._returncode,
            stdout=self._stdout,
            stderr=self._stderr,
        )

    def terminate(self) -> None:
        self.terminated = True
        self._exited = True

    def kill(self) -> None:
        self.killed = True
        self._exited = True


class FakeRunner:
    def __init__(
        self,
        responses: Sequence[ProcessResult | Exception] = (),
        *,
        spawn_factory: Callable[[tuple[str, ...]], FakeRunningProcess] | None = None,
    ) -> None:
        self._responses = list(responses)
        self._spawn_factory = spawn_factory
        self.calls: list[tuple[tuple[str, ...], float | None]] = []
        self.spawn_calls: list[tuple[str, ...]] = []
        self.spawned_procs: list[FakeRunningProcess] = []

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
            raise AssertionError("spawn should not be called without spawn_factory")
        proc = self._spawn_factory(cmd)
        self.spawned_procs.append(proc)
        return proc


class TestSystemStdAdapters(unittest.TestCase):
    def test_clock_and_id_generator_conform_to_ports(self) -> None:
        clock = SystemClock()
        id_gen = UuidIdGenerator()
        self.assertIsInstance(clock, ClockPort)
        self.assertIsInstance(id_gen, IdGeneratorPort)

        now = clock.now_utc()
        self.assertEqual(now.tzinfo, UTC)
        self.assertIsInstance(clock.monotonic(), float)
        clock.sleep(0.0)

        job_id_1 = id_gen.new_job_id()
        job_id_2 = id_gen.new_job_id()
        self.assertRegex(job_id_1, r"^tq-[0-9a-f]{12}$")
        self.assertRegex(job_id_2, r"^tq-[0-9a-f]{12}$")
        self.assertNotEqual(job_id_1, job_id_2)

    def test_subprocess_runner_run_uses_shell_false(self) -> None:
        runner = SubprocessRunner()
        self.assertIsInstance(runner, ProcessRunnerPort)
        literal = "hello; echo INJECTED"
        result = runner.run([sys.executable, "-c", "import sys; print(sys.argv[1])", literal], timeout_s=5.0)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), literal)
        self.assertEqual(result.stderr, "")

    def test_subprocess_runner_spawn_wait_and_empty_argv(self) -> None:
        runner = SubprocessRunner()
        proc = runner.spawn([sys.executable, "-c", "print('spawn-ok')"])
        self.assertIsInstance(proc, RunningProcess)
        self.assertGreater(proc.pid, 0)
        res = proc.wait(timeout_s=5.0)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), "spawn-ok")
        self.assertEqual(proc.poll(), 0)

        with self.assertRaises(ValueError):
            runner.run([])
        with self.assertRaises(ValueError):
            runner.spawn([])


class TestPodmanNetguardAdapterS16(unittest.TestCase):
    def test_start_netguard_golden_argv_and_handle(self) -> None:
        runner = FakeRunner([ProcessResult(argv=(), returncode=0, stdout="cid123\n", stderr="")])
        clock = FakeClock()
        adapter = PodmanNetguardAdapter(runner, clock=clock, uid=1000, gid=1000)
        self.assertIsInstance(adapter, NetworkPlanePort)

        policy = PolicyConfig()
        handle = adapter.start_netguard("tq-0123456789ab", policy)
        self.assertEqual(handle, NetguardHandle(container_name="tq-netguard-tq-0123456789ab", job_id="tq-0123456789ab"))

        expected_argv = (
            "podman",
            "run",
            "-d",
            "--name",
            "tq-netguard-tq-0123456789ab",
            "--network",
            NETGUARD_NETWORK_ARG,
            "--dns",
            "1.1.1.1",
            "--dns",
            "9.9.9.9",
            "--cap-drop=ALL",
            "--cap-add=NET_ADMIN",
            "--security-opt=no-new-privileges:true",
            "--read-only",
            "--tmpfs",
            "/run:rw,noexec,nosuid,nodev,size=16m,mode=1777",
            "--memory=128m",
            "--cpus=0.5",
            "--pids-limit=64",
            "--init",
            "torrent-quarantine-netguard:v0.1",
        )
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(runner.calls[0][0], expected_argv)

    def test_start_netguard_fails_closed_on_nonzero_exit(self) -> None:
        runner = FakeRunner([ProcessResult(argv=(), returncode=125, stdout="", stderr="image not found")])
        adapter = PodmanNetguardAdapter(runner, clock=FakeClock())
        with self.assertRaises(ContainerRuntimeError) as ctx:
            adapter.start_netguard("tq-0123456789ab", PolicyConfig())
        self.assertEqual(ctx.exception.code, "netguard_start_failed")

    def test_verify_netguard_ready_polls_until_rules_active(self) -> None:
        runner = FakeRunner(
            [
                ProcessResult(argv=(), returncode=1, stdout="", stderr="Error: no such table"),
                ProcessResult(argv=(), returncode=0, stdout=VALID_NFT_LIST_OUTPUT, stderr=""),
            ]
        )
        clock = FakeClock()
        adapter = PodmanNetguardAdapter(runner, clock=clock, poll_interval_s=0.25)
        handle = NetguardHandle(container_name="tq-netguard-tq-0123456789ab", job_id="tq-0123456789ab")

        adapter.verify_netguard_ready(handle, timeout_s=2.0)
        self.assertEqual(len(runner.calls), 2)
        expected_exec = ("podman", "exec", "tq-netguard-tq-0123456789ab", "nft", "list", "table", "ip", "netguard")
        self.assertEqual(runner.calls[0][0], expected_exec)
        self.assertEqual(runner.calls[1][0], expected_exec)
        self.assertEqual(clock.sleeps, [0.25])

    def test_verify_netguard_ready_fails_closed_when_cidr_missing(self) -> None:
        incomplete_output = VALID_NFT_LIST_OUTPUT.replace("ip daddr 169.254.0.0/16 drop\n", "")
        self.assertIn("drop 169.254.0.0/16", verify_netguard_rules_output(incomplete_output))

        runner = FakeRunner([ProcessResult(argv=(), returncode=0, stdout=incomplete_output, stderr="")] * 5)
        clock = FakeClock()
        adapter = PodmanNetguardAdapter(runner, clock=clock, poll_interval_s=0.5)
        handle = NetguardHandle(container_name="tq-netguard-tq-0123456789ab", job_id="tq-0123456789ab")

        with self.assertRaises(ContainerRuntimeError) as ctx:
            adapter.verify_netguard_ready(handle, timeout_s=1.0)
        self.assertEqual(ctx.exception.code, "netguard_not_ready")
        self.assertIn("169.254.0.0/16", ctx.exception.message)

    def test_stop_netguard_force_removes_and_is_idempotent(self) -> None:
        runner = FakeRunner(
            [
                ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
                ProcessResult(argv=(), returncode=1, stdout="", stderr="Error: no such container"),
                ProcessResult(argv=(), returncode=125, stdout="", stderr="permission denied"),
            ]
        )
        adapter = PodmanNetguardAdapter(runner, clock=FakeClock())
        handle = NetguardHandle(container_name="tq-netguard-tq-0123456789ab", job_id="tq-0123456789ab")

        adapter.stop_netguard(handle)
        adapter.stop_netguard(handle)
        expected_rm = ("podman", "rm", "-f", "-t", "1", "tq-netguard-tq-0123456789ab")
        self.assertEqual(runner.calls[0][0], expected_rm)
        self.assertEqual(runner.calls[1][0], expected_rm)

        with self.assertRaises(ContainerRuntimeError) as ctx:
            adapter.stop_netguard(handle)
        self.assertEqual(ctx.exception.code, "netguard_stop_failed")

    def test_probe_netguard_isolation_golden_argv_and_cleanup(self) -> None:
        probe_stdout = "\n".join(
            [
                "BLOCKED|127.0.0.1|9999|blocked",
                "BLOCKED|10.0.0.1|80|blocked",
                "BLOCKED|169.254.169.254|80|blocked",
                "NFT_FLUSH|denied",
                "ALLOWED|1.1.1.1|443|reachable",
            ]
        )
        runner = FakeRunner(
            [
                ProcessResult(argv=(), returncode=0, stdout=probe_stdout, stderr=""),
                ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
            ]
        )
        adapter = PodmanNetguardAdapter(runner, clock=FakeClock(), uid=1000, gid=1000)
        handle = NetguardHandle(container_name="tq-netguard-tq-0123456789ab", job_id="tq-0123456789ab")

        result = adapter.probe_netguard_isolation(
            handle,
            blocked_targets=[("127.0.0.1", 9999), ("10.0.0.1", 80), ("169.254.169.254", 80)],
            allowed_target=("1.1.1.1", 443),
            timeout_s=30.0,
        )
        self.assertTrue(result["ok"])
        self.assertTrue(result["nft_flush_denied"])
        self.assertTrue(result["allowed_target"]["reachable"])
        self.assertEqual(len(result["blocked_targets"]), 3)
        self.assertTrue(all(item["blocked"] for item in result["blocked_targets"]))

        self.assertEqual(len(runner.calls), 2)
        probe_argv = runner.calls[0][0]
        self.assertEqual(probe_argv[:4], ("podman", "run", "--name", "tq-netguard-tq-0123456789ab-probe"))
        self.assertIn("container:tq-netguard-tq-0123456789ab", probe_argv)
        self.assertIn("--userns=keep-id", probe_argv)
        self.assertIn("--cap-drop=ALL", probe_argv)
        self.assertNotIn("--cap-add=NET_ADMIN", probe_argv)
        self.assertIn("--security-opt=no-new-privileges:true", probe_argv)
        self.assertIn("--read-only", probe_argv)
        self.assertEqual(runner.calls[1][0], ("podman", "rm", "-f", "-t", "1", "tq-netguard-tq-0123456789ab-probe"))

    def test_probe_netguard_isolation_cleans_up_in_finally_on_timeout(self) -> None:
        runner = FakeRunner(
            [
                subprocess.TimeoutExpired(cmd=["podman", "run"], timeout=5.0),
                ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
            ]
        )
        adapter = PodmanNetguardAdapter(runner, clock=FakeClock(), uid=1000, gid=1000)
        handle = NetguardHandle(container_name="tq-netguard-tq-0123456789ab", job_id="tq-0123456789ab")

        with self.assertRaises(ContainerRuntimeError) as ctx:
            adapter.probe_netguard_isolation(handle, [("127.0.0.1", 80)], ("1.1.1.1", 443), timeout_s=5.0)
        self.assertEqual(ctx.exception.code, "netguard_probe_failed")
        self.assertEqual(len(runner.calls), 2)
        self.assertEqual(runner.calls[1][0], ("podman", "rm", "-f", "-t", "1", "tq-netguard-tq-0123456789ab-probe"))

    def test_probe_netguard_isolation_fails_closed_when_control_fails(self) -> None:
        bad_stdout = "\n".join(
            [
                "BLOCKED|10.0.0.1|80|reachable",
                "NFT_FLUSH|denied",
                "ALLOWED|1.1.1.1|443|reachable",
            ]
        )
        runner = FakeRunner([ProcessResult(argv=(), returncode=0, stdout=bad_stdout, stderr="")])
        adapter = PodmanNetguardAdapter(runner, clock=FakeClock(), uid=1000, gid=1000)
        handle = NetguardHandle(container_name="tq-netguard-tq-0123456789ab", job_id="tq-0123456789ab")

        result = adapter.probe_netguard_isolation(handle, [("10.0.0.1", 80)], ("1.1.1.1", 443), timeout_s=10.0)
        self.assertFalse(result["ok"])

        with self.assertRaises(ContainerRuntimeError):
            adapter.probe_netguard_isolation(handle, [("10.0.0.1;id", 80)], ("1.1.1.1", 443), timeout_s=10.0)


class TestNetguardImageStaticLintS16(unittest.TestCase):
    def test_egress_nft_contains_all_required_cidrs_and_forward_drop(self) -> None:
        nft_path = REPO_ROOT / "images" / "netguard" / "egress.nft"
        self.assertTrue(nft_path.is_file(), "images/netguard/egress.nft must exist")
        text = nft_path.read_text(encoding="utf-8")

        self.assertIn("table ip netguard", text)
        self.assertRegex(text, r"chain\s+output\s*\{[^}]*type\s+filter\s+hook\s+output\s+priority\s+0;\s*policy\s+accept;")
        self.assertRegex(text, r"chain\s+forward\s*\{[^}]*type\s+filter\s+hook\s+forward\s+priority\s+0;\s*policy\s+drop;")

        lines = [line.strip() for line in text.splitlines()]
        for cidr in REQUIRED_EGRESS_CIDRS:
            self.assertTrue(
                any(re.search(rf"\bip\s+daddr\s+{re.escape(cidr)}\s+drop\b", line) for line in lines),
                f"missing drop rule for required CIDR {cidr}",
            )
        self.assertTrue(set(REQUIRED_READY_CIDRS).issubset(set(REQUIRED_EGRESS_CIDRS)))
        self.assertEqual(verify_netguard_rules_output(text), [])

    def test_entrypoint_and_containerfile_contracts(self) -> None:
        entrypoint_path = REPO_ROOT / "images" / "netguard" / "entrypoint.sh"
        containerfile_path = REPO_ROOT / "images" / "netguard.Containerfile"
        self.assertTrue(entrypoint_path.is_file())
        self.assertTrue(containerfile_path.is_file())

        entrypoint = entrypoint_path.read_text(encoding="utf-8")
        self.assertIn("nft -f /etc/netguard/egress.nft", entrypoint)
        self.assertIn("nft list table ip netguard", entrypoint)
        self.assertRegex(entrypoint, r"trap\s+\S+\s+.*TERM.*INT|trap\s+\S+\s+.*INT.*TERM")

        containerfile = containerfile_path.read_text(encoding="utf-8")
        self.assertIn("FROM alpine:3.21", containerfile)
        self.assertIn("nftables", containerfile)
        self.assertIn("egress.nft", containerfile)
        self.assertIn("entrypoint.sh", containerfile)
        self.assertIn("ENTRYPOINT", containerfile)


class TestPodmanAria2AdapterS17(unittest.TestCase):
    def test_build_images_golden_argvs_and_missing_containerfile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            images_dir = root / "images"
            images_dir.mkdir()
            for filename in ("netguard.Containerfile", "downloader.Containerfile", "verifier.Containerfile"):
                (images_dir / filename).write_text("FROM alpine:3.21\n", encoding="utf-8")

            runner = FakeRunner([ProcessResult(argv=(), returncode=0, stdout="", stderr="")] * 3)
            adapter = PodmanAria2Adapter(runner, clock=FakeClock(), uid=1000, gid=1000)
            self.assertIsInstance(adapter, DownloaderRuntimePort)

            built = adapter.build_images(root)
            self.assertEqual(
                built,
                [DEFAULT_NETGUARD_IMAGE, DEFAULT_DOWNLOADER_IMAGE, DEFAULT_VERIFIER_IMAGE],
            )
            self.assertEqual(len(runner.calls), 3)
            self.assertEqual(
                runner.calls[0][0],
                ("podman", "build", "-f", str(images_dir / "netguard.Containerfile"), "-t", DEFAULT_NETGUARD_IMAGE, str(root)),
            )
            self.assertEqual(
                runner.calls[1][0],
                ("podman", "build", "-f", str(images_dir / "downloader.Containerfile"), "-t", DEFAULT_DOWNLOADER_IMAGE, str(root)),
            )
            self.assertEqual(
                runner.calls[2][0],
                ("podman", "build", "-f", str(images_dir / "verifier.Containerfile"), "-t", DEFAULT_VERIFIER_IMAGE, str(root)),
            )

            (images_dir / "verifier.Containerfile").unlink()
            runner_missing = FakeRunner([ProcessResult(argv=(), returncode=0, stdout="", stderr="")] * 3)
            adapter_missing = PodmanAria2Adapter(runner_missing, clock=FakeClock())
            with self.assertRaises(ContainerRuntimeError) as ctx:
                adapter_missing.build_images(root)
            self.assertEqual(ctx.exception.code, "image_containerfile_missing")

    def test_build_images_fails_closed_on_nonzero_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            images_dir = root / "images"
            images_dir.mkdir()
            for filename in ("netguard.Containerfile", "downloader.Containerfile", "verifier.Containerfile"):
                (images_dir / filename).write_text("FROM alpine:3.21\n", encoding="utf-8")

            runner = FakeRunner(
                [
                    ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
                    ProcessResult(argv=(), returncode=1, stdout="", stderr="apk failed"),
                ]
            )
            adapter = PodmanAria2Adapter(runner, clock=FakeClock())
            with self.assertRaises(ContainerRuntimeError) as ctx:
                adapter.build_images(root)
            self.assertEqual(ctx.exception.code, "image_build_failed")

    def test_fetch_metadata_stage1a_golden_argv_and_unconditional_rm(self) -> None:
        runner = FakeRunner(
            [
                ProcessResult(argv=(), returncode=0, stdout="meta ok\n", stderr=""),
                ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
            ]
        )
        adapter = PodmanAria2Adapter(runner, clock=FakeClock(), uid=1000, gid=1000)
        handle = NetguardHandle(container_name="tq-netguard-tq-0123456789ab", job_id="tq-0123456789ab")
        policy = PolicyConfig()
        magnet = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567"

        with tempfile.TemporaryDirectory() as tmp:
            meta_dir = Path(tmp) / "meta"
            meta_dir.mkdir()
            adapter.fetch_metadata("tq-0123456789ab", magnet, meta_dir, handle, policy)

            expected_run = (
                "podman",
                "run",
                "--name",
                "tq-dl-meta-tq-0123456789ab",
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
                f"{meta_dir}:/quarantine:rw",
                DEFAULT_DOWNLOADER_IMAGE,
                "--no-conf=true",
                "--enable-dht6=false",
                "--dht-file-path=/tmp/dht.dat",
                "--bt-metadata-only=true",
                "--bt-save-metadata=true",
                "--seed-time=0",
                "--enable-rpc=false",
                "-d",
                "/quarantine",
                magnet,
            )
            self.assertEqual(len(runner.calls), 2)
            self.assertEqual(runner.calls[0][0], expected_run)
            self.assertEqual(runner.calls[0][1], float(policy.metadata_timeout_seconds))
            self.assertEqual(runner.calls[1][0], ("podman", "rm", "-f", "-t", "1", "tq-dl-meta-tq-0123456789ab"))

    def test_fetch_metadata_cleans_up_in_finally_on_timeout_or_error(self) -> None:
        runner = FakeRunner(
            [
                subprocess.TimeoutExpired(cmd=["podman", "run"], timeout=120.0),
                ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
            ]
        )
        adapter = PodmanAria2Adapter(runner, clock=FakeClock(), uid=1000, gid=1000)
        handle = NetguardHandle(container_name="tq-netguard-tq-0123456789ab", job_id="tq-0123456789ab")
        magnet = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567"

        with tempfile.TemporaryDirectory() as tmp:
            meta_dir = Path(tmp) / "meta"
            meta_dir.mkdir()
            with self.assertRaises(ContainerRuntimeError) as ctx:
                adapter.fetch_metadata("tq-0123456789ab", magnet, meta_dir, handle, PolicyConfig())
            self.assertEqual(ctx.exception.code, "downloader_metadata_failed")
            self.assertEqual(len(runner.calls), 2)
            self.assertEqual(runner.calls[1][0], ("podman", "rm", "-f", "-t", "1", "tq-dl-meta-tq-0123456789ab"))

    def test_download_selected_stage1b_golden_argv_and_cleanup(self) -> None:
        clock = FakeClock()
        runner = FakeRunner(
            [ProcessResult(argv=(), returncode=0, stdout="", stderr="")],
            spawn_factory=lambda cmd: FakeRunningProcess(cmd, polls_before_exit=2, returncode=0),
        )
        adapter = PodmanAria2Adapter(runner, clock=clock, poll_interval_s=0.5, uid=1000, gid=1000)
        handle = NetguardHandle(container_name="tq-netguard-tq-0123456789ab", job_id="tq-0123456789ab")
        policy = PolicyConfig(max_total_bytes=1024, disk_watchdog_slack_bytes=512, bt_stop_timeout_seconds=90)

        with tempfile.TemporaryDirectory() as tmp:
            minimal_torrent = Path(tmp) / "job.torrent"
            minimal_torrent.write_bytes(b"d4:infod4:name4:testee")
            dl_dir = Path(tmp) / "dl"
            dl_dir.mkdir()
            (dl_dir / "video.mkv").write_bytes(b"x" * 1000)

            adapter.download_selected("tq-0123456789ab", minimal_torrent, (1, 3), dl_dir, handle, policy)

            expected_spawn = (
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
                "--select-file=1,3",
                "--seed-time=0",
                "--bt-stop-timeout=90",
                "--file-allocation=none",
                "--allow-overwrite=false",
                "--bt-save-metadata=false",
                "--enable-rpc=false",
                "-d",
                "/quarantine",
                "/meta/job.torrent",
            )
            self.assertEqual(len(runner.spawn_calls), 1)
            self.assertEqual(runner.spawn_calls[0], expected_spawn)
            self.assertEqual(clock.sleeps, [0.5, 0.5])
            self.assertEqual(len(runner.calls), 1)
            self.assertEqual(runner.calls[0][0], ("podman", "rm", "-f", "-t", "1", "tq-dl-fetch-tq-0123456789ab"))

    def test_download_selected_disk_watchdog_kills_container_on_breach(self) -> None:
        clock = FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            minimal_torrent = Path(tmp) / "job.torrent"
            minimal_torrent.write_bytes(b"d4:infod4:name4:testee")
            dl_dir = Path(tmp) / "dl"
            dl_dir.mkdir()

            def _grow_file(poll_num: int) -> None:
                if poll_num == 1:
                    (dl_dir / "payload.mkv").write_bytes(b"a" * 2048)

            runner = FakeRunner(
                [ProcessResult(argv=(), returncode=0, stdout="", stderr="")],
                spawn_factory=lambda cmd: FakeRunningProcess(cmd, polls_before_exit=10, on_poll=_grow_file),
            )
            adapter = PodmanAria2Adapter(runner, clock=clock, poll_interval_s=0.5, uid=1000, gid=1000)
            handle = NetguardHandle(container_name="tq-netguard-tq-0123456789ab", job_id="tq-0123456789ab")
            policy = PolicyConfig(max_total_bytes=1024, disk_watchdog_slack_bytes=512)

            with self.assertRaises(ContainerRuntimeError) as ctx:
                adapter.download_selected("tq-0123456789ab", minimal_torrent, (1,), dl_dir, handle, policy)
            self.assertEqual(ctx.exception.code, "download_disk_budget_exceeded")
            self.assertEqual(ctx.exception.details["used_bytes"], 2048)
            self.assertEqual(ctx.exception.details["limit_bytes"], 1536)
            self.assertEqual(len(runner.calls), 1)
            self.assertEqual(runner.calls[0][0], ("podman", "rm", "-f", "-t", "1", "tq-dl-fetch-tq-0123456789ab"))
            self.assertTrue(runner.spawned_procs[0].killed)
            self.assertEqual(clock.sleeps, [0.5])

    def test_download_selected_timeout_and_nonzero_exit_clean_up_in_finally(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            minimal_torrent = Path(tmp) / "job.torrent"
            minimal_torrent.write_bytes(b"d4:infod4:name4:testee")
            dl_dir = Path(tmp) / "dl"
            dl_dir.mkdir()
            handle = NetguardHandle(container_name="tq-netguard-tq-0123456789ab", job_id="tq-0123456789ab")

            clock = FakeClock()
            runner_timeout = FakeRunner(
                [ProcessResult(argv=(), returncode=0, stdout="", stderr="")],
                spawn_factory=lambda cmd: FakeRunningProcess(cmd, polls_before_exit=100),
            )
            adapter_timeout = PodmanAria2Adapter(runner_timeout, clock=clock, poll_interval_s=0.5)
            with self.assertRaises(ContainerRuntimeError) as ctx:
                adapter_timeout.download_selected(
                    "tq-0123456789ab", minimal_torrent, (1,), dl_dir, handle, PolicyConfig(timeout_seconds=1)
                )
            self.assertEqual(ctx.exception.code, "downloader_timeout")
            self.assertEqual(runner_timeout.calls[0][0], ("podman", "rm", "-f", "-t", "1", "tq-dl-fetch-tq-0123456789ab"))
            self.assertTrue(runner_timeout.spawned_procs[0].killed)

            runner_fail = FakeRunner(
                [ProcessResult(argv=(), returncode=0, stdout="", stderr="")],
                spawn_factory=lambda cmd: FakeRunningProcess(cmd, polls_before_exit=0, returncode=7, stderr="stall"),
            )
            adapter_fail = PodmanAria2Adapter(runner_fail, clock=FakeClock())
            with self.assertRaises(ContainerRuntimeError) as ctx_fail:
                adapter_fail.download_selected("tq-0123456789ab", minimal_torrent, (1,), dl_dir, handle, PolicyConfig())
            self.assertEqual(ctx_fail.exception.code, "downloader_fetch_failed")
            self.assertEqual(runner_fail.calls[0][0], ("podman", "rm", "-f", "-t", "1", "tq-dl-fetch-tq-0123456789ab"))

            with self.assertRaises(ContainerRuntimeError) as ctx_sel:
                adapter_fail.download_selected("tq-0123456789ab", minimal_torrent, (), dl_dir, handle, PolicyConfig())
            self.assertEqual(ctx_sel.exception.code, "downloader_invalid_selection")

    def test_measure_directory_bytes_ignores_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dl_dir = root / "dl"
            dl_dir.mkdir()
            outside = root / "outside.bin"
            outside.write_bytes(b"z" * 4096)
            (dl_dir / "real.mkv").write_bytes(b"x" * 123)
            os.symlink(outside, dl_dir / "link.mkv")
            self.assertEqual(measure_directory_bytes(dl_dir), 123)


class TestDownloaderImageStaticLintS17(unittest.TestCase):
    def test_downloader_containerfile_contract(self) -> None:
        containerfile_path = REPO_ROOT / "images" / "downloader.Containerfile"
        self.assertTrue(containerfile_path.is_file(), "images/downloader.Containerfile must exist")
        text = containerfile_path.read_text(encoding="utf-8")
        self.assertIn("FROM alpine:3.21", text)
        self.assertIn("aria2", text)
        self.assertIn("ca-certificates", text)
        self.assertIn("USER 10001:10001", text)
        self.assertIn('ENTRYPOINT ["/usr/bin/aria2c"]', text)


class TestAgentSandboxCliAdapterS18(unittest.TestCase):
    def _make_executable(self, path: Path) -> Path:
        path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(path, 0o755)
        return path

    def test_binary_discovery_order_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli_bin = self._make_executable(root / "cli-sandbox")
            env_bin = self._make_executable(root / "env-sandbox")
            path_dir = root / "bin"
            path_dir.mkdir()
            path_bin = self._make_executable(path_dir / "agent-sandbox")

            env_all = {AGENT_SANDBOX_ENV_VAR: str(env_bin), "PATH": str(path_dir)}
            self.assertEqual(discover_sandbox_binary(cli_bin, env=env_all), str(cli_bin))
            self.assertEqual(discover_sandbox_binary(None, env=env_all), str(env_bin))
            self.assertEqual(discover_sandbox_binary(None, env={"PATH": str(path_dir)}), str(path_bin))

            # Explicit --sandbox-bin missing must fail closed without falling back to env/PATH.
            with self.assertRaises(SandboxError) as ctx_missing_cli:
                discover_sandbox_binary(root / "missing-sandbox", env=env_all)
            self.assertEqual(ctx_missing_cli.exception.code, "sandbox_binary_not_found")

            # Non-executable binary must fail closed.
            non_exec = root / "not-exec"
            non_exec.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(non_exec, 0o644)
            with self.assertRaises(SandboxError) as ctx_non_exec:
                discover_sandbox_binary(non_exec, env=env_all)
            self.assertEqual(ctx_non_exec.exception.code, "sandbox_binary_not_found")

            # Missing everywhere must fail closed.
            with self.assertRaises(SandboxError) as ctx_none:
                discover_sandbox_binary(None, env={"PATH": ""})
            self.assertEqual(ctx_none.exception.code, "sandbox_binary_not_found")

    def test_run_stage2_golden_up_exec_down_argvs_and_json_result(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sbx_bin = self._make_executable(root / "agent-sandbox")
            stage_dir = root / "stage2a"
            stage_dir.mkdir()
            policy_toml = root / "policy.toml"
            policy_toml.write_text('[network]\nmode = "none"\n', encoding="utf-8")
            state_dir = root / "sandbox-state-2a"

            worker_payload = {"ok": True, "files": {"movie.mkv": {"ok": True}}}
            runner = FakeRunner(
                [
                    ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
                    ProcessResult(argv=(), returncode=0, stdout=json.dumps(worker_payload), stderr=""),
                    ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
                ]
            )
            adapter = AgentSandboxCliAdapter(runner, sandbox_bin=sbx_bin)
            self.assertIsInstance(adapter, SandboxVerifierPort)

            result = adapter.run_stage2(
                "tq-0123456789ab-2a",
                stage_dir,
                policy_toml,
                state_dir,
                ("--mode", "remux", "--manifest", "/workspace/manifest.json"),
                120.0,
            )
            self.assertEqual(result, worker_payload)
            self.assertTrue(state_dir.is_dir())
            self.assertEqual(len(runner.calls), 3)
            self.assertEqual(
                runner.calls[0][0],
                (
                    str(sbx_bin),
                    "up",
                    "-C",
                    str(stage_dir),
                    "--policy",
                    str(policy_toml),
                    "--state-dir",
                    str(state_dir),
                    "--net",
                    "none",
                    "--json",
                ),
            )
            self.assertEqual(
                runner.calls[1][0],
                (
                    str(sbx_bin),
                    "exec",
                    "-C",
                    str(stage_dir),
                    "--timeout",
                    "120",
                    "--workdir",
                    "/workspace",
                    "--",
                    VERIFIER_PYTHON_BIN,
                    VERIFIER_ENTRYPOINT_PATH,
                    "--mode",
                    "remux",
                    "--manifest",
                    "/workspace/manifest.json",
                ),
            )
            self.assertEqual(
                runner.calls[2][0],
                (
                    str(sbx_bin),
                    "down",
                    "-C",
                    str(stage_dir),
                    "--state-dir",
                    str(state_dir),
                    "--json",
                ),
            )

    def test_run_stage2_rejects_in_workspace_policy_or_state_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sbx_bin = self._make_executable(root / "agent-sandbox")
            stage_dir = root / "stage2a"
            stage_dir.mkdir()
            policy_toml = root / "policy.toml"
            policy_toml.write_text('[network]\nmode = "none"\n', encoding="utf-8")
            state_dir = root / "sandbox-state-2a"

            runner = FakeRunner([])
            adapter = AgentSandboxCliAdapter(runner, sandbox_bin=sbx_bin)

            with self.assertRaises(SandboxError) as ctx_pol:
                adapter.run_stage2("tq-0123456789ab-2a", stage_dir, stage_dir / "policy.toml", state_dir, (), 30.0)
            self.assertEqual(ctx_pol.exception.code, "sandbox_path_inside_workspace")

            with self.assertRaises(SandboxError) as ctx_state:
                adapter.run_stage2("tq-0123456789ab-2a", stage_dir, policy_toml, stage_dir / "state", (), 30.0)
            self.assertEqual(ctx_state.exception.code, "sandbox_path_inside_workspace")
            self.assertEqual(runner.calls, [])

    def test_run_stage2_runs_down_in_finally_and_fails_closed_on_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sbx_bin = self._make_executable(root / "agent-sandbox")
            stage_dir = root / "stage2a"
            stage_dir.mkdir()
            policy_toml = root / "policy.toml"
            policy_toml.write_text('[network]\nmode = "none"\n', encoding="utf-8")
            state_dir = root / "sandbox-state-2a"

            # 1) exec non-zero exit still calls down in finally.
            runner_exec_fail = FakeRunner(
                [
                    ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
                    ProcessResult(argv=(), returncode=2, stdout="", stderr="worker failed"),
                    ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
                ]
            )
            adapter_exec_fail = AgentSandboxCliAdapter(runner_exec_fail, sandbox_bin=sbx_bin)
            with self.assertRaises(SandboxError) as ctx_exec:
                adapter_exec_fail.run_stage2("tq-0123456789ab-2a", stage_dir, policy_toml, state_dir, (), 30.0)
            self.assertEqual(ctx_exec.exception.code, "sandbox_exec_failed")
            self.assertEqual(len(runner_exec_fail.calls), 3)
            self.assertEqual(runner_exec_fail.calls[2][0][1], "down")

            # 2) invalid JSON output from exec fails closed and calls down in finally.
            runner_bad_json = FakeRunner(
                [
                    ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
                    ProcessResult(argv=(), returncode=0, stdout="not-json", stderr=""),
                    ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
                ]
            )
            adapter_bad_json = AgentSandboxCliAdapter(runner_bad_json, sandbox_bin=sbx_bin)
            with self.assertRaises(SandboxError) as ctx_json:
                adapter_bad_json.run_stage2("tq-0123456789ab-2a", stage_dir, policy_toml, state_dir, (), 30.0)
            self.assertEqual(ctx_json.exception.code, "sandbox_invalid_json")
            self.assertEqual(len(runner_bad_json.calls), 3)
            self.assertEqual(runner_bad_json.calls[2][0][1], "down")

            # 3) up non-zero exit fails closed and still calls down in finally.
            runner_up_fail = FakeRunner(
                [
                    ProcessResult(argv=(), returncode=1, stdout="", stderr="policy error"),
                    ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
                ]
            )
            adapter_up_fail = AgentSandboxCliAdapter(runner_up_fail, sandbox_bin=sbx_bin)
            with self.assertRaises(SandboxError) as ctx_up:
                adapter_up_fail.run_stage2("tq-0123456789ab-2a", stage_dir, policy_toml, state_dir, (), 30.0)
            self.assertEqual(ctx_up.exception.code, "sandbox_up_failed")
            self.assertEqual(len(runner_up_fail.calls), 2)
            self.assertEqual(runner_up_fail.calls[1][0][1], "down")

            # 4) down non-zero exit after successful up+exec fails closed.
            runner_down_fail = FakeRunner(
                [
                    ProcessResult(argv=(), returncode=0, stdout="", stderr=""),
                    ProcessResult(argv=(), returncode=0, stdout='{"ok": true}', stderr=""),
                    ProcessResult(argv=(), returncode=1, stdout="", stderr="rm failed"),
                ]
            )
            adapter_down_fail = AgentSandboxCliAdapter(runner_down_fail, sandbox_bin=sbx_bin)
            with self.assertRaises(SandboxError) as ctx_down:
                adapter_down_fail.run_stage2("tq-0123456789ab-2a", stage_dir, policy_toml, state_dir, (), 30.0)
            self.assertEqual(ctx_down.exception.code, "sandbox_down_failed")


class TestSubprocessRunnerSpawnDrain(unittest.TestCase):
    """Regression test: spawned child emitting >64 KiB to stdout/stderr must never deadlock poll()."""

    def test_spawn_drains_large_stdout_and_stderr_while_polling(self) -> None:
        import sys
        import time

        from torrent_quarantine.adapters.system_std import SubprocessRunner

        script = (
            "import sys; "
            "sys.stdout.write('O' * (300 * 1024) + 'END_OUT'); sys.stdout.flush(); "
            "sys.stderr.write('E' * (300 * 1024) + 'END_ERR'); sys.stderr.flush()"
        )
        runner = SubprocessRunner()
        proc = runner.spawn([sys.executable, "-c", script])
        deadline = time.monotonic() + 5.0
        while proc.poll() is None:
            if time.monotonic() >= deadline:
                proc.kill()
                proc.wait(timeout_s=2.0)
                self.fail("spawned child deadlocked on un-drained stdout/stderr pipes")
            time.sleep(0.01)
        result = proc.wait(timeout_s=2.0)
        self.assertEqual(result.returncode, 0)
        self.assertTrue(result.stdout.endswith("END_OUT"))
        self.assertTrue(result.stderr.endswith("END_ERR"))
        self.assertLessEqual(len(result.stdout), 256 * 1024)
        self.assertLessEqual(len(result.stderr), 256 * 1024)


if __name__ == "__main__":
    unittest.main()
