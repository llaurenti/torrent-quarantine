"""Deterministic unit tests for Slice 6a1 adapters and S16 net-guard invariants."""

from __future__ import annotations

import re
import subprocess
import sys
import unittest
from collections.abc import Mapping, Sequence
from datetime import UTC
from pathlib import Path

from torrent_quarantine.adapters import (
    NETGUARD_NETWORK_ARG,
    REQUIRED_EGRESS_CIDRS,
    REQUIRED_READY_CIDRS,
    PodmanNetguardAdapter,
    SubprocessRunner,
    SystemClock,
    UuidIdGenerator,
    verify_netguard_rules_output,
)
from torrent_quarantine.domain.errors import ContainerRuntimeError
from torrent_quarantine.domain.models import NetguardHandle, PolicyConfig, ProcessResult
from torrent_quarantine.ports.runtime import NetworkPlanePort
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


class FakeRunner:
    def __init__(self, responses: Sequence[ProcessResult | Exception]) -> None:
        self._responses = list(responses)
        self.calls: list[tuple[tuple[str, ...], float | None]] = []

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
        raise AssertionError("spawn should not be called by PodmanNetguardAdapter")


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


if __name__ == "__main__":
    unittest.main()
