"""Rootless Podman Stage 1 IPv4-only net-guard adapter implementing NetworkPlanePort."""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Sequence
from typing import Any

from torrent_quarantine.adapters.system_std import SystemClock
from torrent_quarantine.domain.errors import ContainerRuntimeError
from torrent_quarantine.domain.models import DEFAULT_NETGUARD_IMAGE, NetguardHandle, PolicyConfig
from torrent_quarantine.ports.system import ClockPort, ProcessRunnerPort

NETGUARD_CONTAINER_PREFIX = "tq-netguard-"
NETGUARD_NETWORK_ARG = "pasta:-4,--no-map-gw,--map-host-loopback,none"
NETGUARD_DNS_SERVERS = ("1.1.1.1", "9.9.9.9")
NETGUARD_TMPFS_RUN = "/run:rw,noexec,nosuid,nodev,size=16m,mode=1777"
NETGUARD_TMPFS_TMP = "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777"
NETGUARD_MEMORY = "128m"
NETGUARD_CPUS = "0.5"
NETGUARD_PIDS_LIMIT = "64"

REQUIRED_EGRESS_CIDRS: tuple[str, ...] = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
)

REQUIRED_READY_CIDRS: tuple[str, ...] = (
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
)

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_RM_TIMEOUT_SECONDS = 15.0


def _validate_safe_token(value: str, label: str) -> str:
    if not _SAFE_TOKEN_RE.match(value):
        raise ContainerRuntimeError(
            f"invalid {label}: {value!r}",
            code="netguard_invalid_identifier",
            details={"label": label},
        )
    return value


def _validate_target(target: tuple[str, int], label: str) -> tuple[str, int]:
    host, port = target
    if not isinstance(host, str) or not _SAFE_HOST_RE.match(host) or host.startswith("-"):
        raise ContainerRuntimeError(
            f"invalid {label} host: {host!r}",
            code="netguard_invalid_probe_target",
            details={"label": label},
        )
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ContainerRuntimeError(
            f"invalid {label} port: {port!r}",
            code="netguard_invalid_probe_target",
            details={"label": label},
        )
    return host, port


def build_netguard_run_argv(
    container_name: str,
    image: str,
    *,
    podman_bin: str = "podman",
) -> list[str]:
    """Build the golden rootless Podman argv for the Stage 1 IPv4-only net-guard container."""
    return [
        podman_bin,
        "run",
        "-d",
        "--name",
        container_name,
        "--network",
        NETGUARD_NETWORK_ARG,
        "--dns",
        NETGUARD_DNS_SERVERS[0],
        "--dns",
        NETGUARD_DNS_SERVERS[1],
        "--cap-drop=ALL",
        "--cap-add=NET_ADMIN",
        "--security-opt=no-new-privileges:true",
        "--read-only",
        "--tmpfs",
        NETGUARD_TMPFS_RUN,
        f"--memory={NETGUARD_MEMORY}",
        f"--cpus={NETGUARD_CPUS}",
        f"--pids-limit={NETGUARD_PIDS_LIMIT}",
        "--init",
        image,
    ]


def build_netguard_exec_nft_argv(
    container_name: str,
    *,
    podman_bin: str = "podman",
) -> list[str]:
    """Build the argv that inspects active ``table ip netguard`` rules inside net-guard."""
    return [podman_bin, "exec", container_name, "nft", "list", "table", "ip", "netguard"]


def build_netguard_rm_argv(
    container_name: str,
    *,
    podman_bin: str = "podman",
) -> list[str]:
    """Build the unconditional force-remove argv for a net-guard or probe container."""
    return [podman_bin, "rm", "-f", "-t", "1", container_name]


def build_probe_run_argv(
    probe_name: str,
    netguard_container: str,
    image: str,
    script: str,
    *,
    uid: int,
    gid: int,
    podman_bin: str = "podman",
) -> list[str]:
    """Build the argv for an unprivileged probe container joining ``netguard_container``."""
    return [
        podman_bin,
        "run",
        "--name",
        probe_name,
        "--network",
        f"container:{netguard_container}",
        "--userns=keep-id",
        "--user",
        f"{uid}:{gid}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--read-only",
        "--tmpfs",
        NETGUARD_TMPFS_TMP,
        "--tmpfs",
        NETGUARD_TMPFS_RUN,
        f"--memory={NETGUARD_MEMORY}",
        f"--cpus={NETGUARD_CPUS}",
        f"--pids-limit={NETGUARD_PIDS_LIMIT}",
        "--init",
        "--entrypoint",
        "/bin/sh",
        image,
        "-c",
        script,
    ]


def verify_netguard_rules_output(stdout: str) -> list[str]:
    """Return missing invariants from ``nft list table ip netguard`` stdout (empty == ready)."""
    missing: list[str] = []
    if "table ip netguard" not in stdout:
        missing.append("table ip netguard")
    if "chain output" not in stdout:
        missing.append("chain output")
    if "type filter hook output" not in stdout:
        missing.append("type filter hook output")
    if "chain forward" not in stdout or "policy drop" not in stdout:
        missing.append("chain forward policy drop")

    lines = [line.strip() for line in stdout.splitlines()]
    for cidr in REQUIRED_READY_CIDRS:
        if not any(cidr in line and "drop" in line for line in lines):
            missing.append(f"drop {cidr}")
    return missing


def _build_probe_script(
    blocked_targets: Sequence[tuple[str, int]],
    allowed_target: tuple[str, int],
) -> str:
    lines = ["set -u"]
    for host, port in blocked_targets:
        lines.append(
            f"if nc -z -w 2 {host} {port} >/dev/null 2>&1; then "
            f"printf 'BLOCKED|{host}|{port}|reachable\\n'; "
            f"else printf 'BLOCKED|{host}|{port}|blocked\\n'; fi"
        )
    lines.append(
        "if nft flush ruleset >/dev/null 2>&1; then "
        "printf 'NFT_FLUSH|allowed\\n'; "
        "else printf 'NFT_FLUSH|denied\\n'; fi"
    )
    allowed_host, allowed_port = allowed_target
    lines.append(
        f"if nc -z -w 3 {allowed_host} {allowed_port} >/dev/null 2>&1; then "
        f"printf 'ALLOWED|{allowed_host}|{allowed_port}|reachable\\n'; "
        f"else printf 'ALLOWED|{allowed_host}|{allowed_port}|failed\\n'; fi"
    )
    return "\n".join(lines)


def _parse_probe_output(
    stdout: str,
    blocked_targets: Sequence[tuple[str, int]],
    allowed_target: tuple[str, int],
    returncode: int,
) -> dict[str, Any]:
    blocked_map: dict[tuple[str, int], bool] = {}
    nft_flush_denied: bool | None = None
    allowed_reachable: bool | None = None

    for raw_line in stdout.splitlines():
        parts = raw_line.strip().split("|")
        if len(parts) == 4 and parts[0] == "BLOCKED" and parts[2].isdigit():
            blocked_map[(parts[1], int(parts[2]))] = parts[3] == "blocked"
        elif len(parts) == 2 and parts[0] == "NFT_FLUSH":
            nft_flush_denied = parts[1] == "denied"
        elif len(parts) == 4 and parts[0] == "ALLOWED" and parts[2].isdigit():
            if (parts[1], int(parts[2])) == allowed_target:
                allowed_reachable = parts[3] == "reachable"

    blocked_results: list[dict[str, Any]] = []
    all_blocked = True
    for host, port in blocked_targets:
        is_blocked = blocked_map.get((host, port), False)
        if not is_blocked:
            all_blocked = False
        blocked_results.append({"host": host, "port": port, "blocked": is_blocked})

    nft_ok = nft_flush_denied is True
    allowed_ok = allowed_reachable is True
    return {
        "ok": all_blocked and nft_ok and allowed_ok,
        "blocked_targets": blocked_results,
        "nft_flush_denied": nft_ok,
        "allowed_target": {
            "host": allowed_target[0],
            "port": allowed_target[1],
            "reachable": allowed_ok,
        },
        "returncode": returncode,
    }


def _is_missing_container_error(stderr: str) -> bool:
    lowered = stderr.lower()
    return "no such container" in lowered or "no container with name or id" in lowered


class PodmanNetguardAdapter:
    """Rootless Podman Stage 1 network isolation adapter implementing ``NetworkPlanePort``."""

    def __init__(
        self,
        runner: ProcessRunnerPort,
        *,
        clock: ClockPort | None = None,
        podman_bin: str = "podman",
        poll_interval_s: float = 0.25,
        uid: int | None = None,
        gid: int | None = None,
    ) -> None:
        self._runner = runner
        self._clock: ClockPort = clock if clock is not None else SystemClock()
        self._podman_bin = podman_bin
        self._poll_interval_s = max(0.01, poll_interval_s)
        self._uid = os.getuid() if uid is None else uid
        self._gid = os.getgid() if gid is None else gid
        self._container_images: dict[str, str] = {}

    def _force_remove_container(self, container_name: str, *, ignore_errors: bool) -> None:
        argv = build_netguard_rm_argv(container_name, podman_bin=self._podman_bin)
        try:
            result = self._runner.run(argv, timeout_s=_RM_TIMEOUT_SECONDS)
        except (OSError, subprocess.TimeoutExpired) as exc:
            if ignore_errors:
                return
            raise ContainerRuntimeError(
                f"failed to remove container '{container_name}': {exc}",
                code="netguard_stop_failed",
                details={"container_name": container_name},
            ) from exc
        if result.returncode != 0 and not _is_missing_container_error(result.stderr):
            if ignore_errors:
                return
            raise ContainerRuntimeError(
                f"podman rm failed for '{container_name}': {result.stderr.strip()}",
                code="netguard_stop_failed",
                details={
                    "container_name": container_name,
                    "returncode": result.returncode,
                    "stderr": result.stderr.strip(),
                },
            )

    def start_netguard(self, job_id: str, policy: PolicyConfig) -> NetguardHandle:
        """Start an isolated IPv4-only Stage 1 net-guard container for ``job_id``."""
        safe_job_id = _validate_safe_token(job_id, "job_id")
        container_name = f"{NETGUARD_CONTAINER_PREFIX}{safe_job_id}"
        argv = build_netguard_run_argv(container_name, policy.netguard_image, podman_bin=self._podman_bin)
        try:
            result = self._runner.run(argv, timeout_s=float(policy.metadata_timeout_seconds))
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ContainerRuntimeError(
                f"failed to start net-guard container '{container_name}': {exc}",
                code="netguard_start_failed",
                details={"container_name": container_name},
            ) from exc
        if result.returncode != 0:
            stderr_text = result.stderr.strip()
            lowered = stderr_text.lower()
            hint = (
                " (hint: run 'torrent-quarantine build' first)"
                if any(tok in lowered for tok in ("image not known", "no such image", "unable to find image", "short-name resolution"))
                else ""
            )
            raise ContainerRuntimeError(
                f"net-guard container '{container_name}' failed to start: {stderr_text}{hint}",
                code="netguard_start_failed",
                details={
                    "container_name": container_name,
                    "returncode": result.returncode,
                    "stderr": stderr_text,
                },
            )
        self._container_images[container_name] = policy.netguard_image
        return NetguardHandle(container_name=container_name, job_id=safe_job_id)

    def verify_netguard_ready(self, handle: NetguardHandle, timeout_s: float) -> None:
        """Poll ``nft list table ip netguard`` until active output chain and drop CIDRs are verified."""
        container_name = _validate_safe_token(handle.container_name, "container_name")
        argv = build_netguard_exec_nft_argv(container_name, podman_bin=self._podman_bin)
        deadline = self._clock.monotonic() + max(0.0, timeout_s)
        last_reason = "netguard readiness check did not run"

        while True:
            remaining = deadline - self._clock.monotonic()
            cmd_timeout = min(5.0, max(1.0, remaining))
            try:
                result = self._runner.run(argv, timeout_s=cmd_timeout)
            except (OSError, subprocess.TimeoutExpired) as exc:
                last_reason = f"exec error: {exc}"
            else:
                if result.returncode == 0:
                    missing = verify_netguard_rules_output(result.stdout)
                    if not missing:
                        return
                    last_reason = f"missing firewall rules: {', '.join(missing)}"
                else:
                    last_reason = f"nft exited {result.returncode}: {result.stderr.strip()}"

            now = self._clock.monotonic()
            if now >= deadline:
                raise ContainerRuntimeError(
                    f"net-guard '{container_name}' failed readiness gate: {last_reason}",
                    code="netguard_not_ready",
                    details={"container_name": container_name, "reason": last_reason},
                )
            self._clock.sleep(min(self._poll_interval_s, deadline - now))

    def stop_netguard(self, handle: NetguardHandle) -> None:
        """Unconditionally force-remove the net-guard container."""
        container_name = _validate_safe_token(handle.container_name, "container_name")
        self._container_images.pop(container_name, None)
        self._force_remove_container(container_name, ignore_errors=False)

    def probe_netguard_isolation(
        self,
        handle: NetguardHandle,
        blocked_targets: Sequence[tuple[str, int]],
        allowed_target: tuple[str, int],
        timeout_s: float,
    ) -> dict[str, Any]:
        """Run negative, privilege-drop, and positive controls inside ``handle``'s netns."""
        container_name = _validate_safe_token(handle.container_name, "container_name")
        validated_blocked = tuple(_validate_target(target, "blocked_target") for target in blocked_targets)
        validated_allowed = _validate_target(allowed_target, "allowed_target")
        probe_name = f"{container_name}-probe"
        image = self._container_images.get(container_name, DEFAULT_NETGUARD_IMAGE)
        script = _build_probe_script(validated_blocked, validated_allowed)
        argv = build_probe_run_argv(
            probe_name,
            container_name,
            image,
            script,
            uid=self._uid,
            gid=self._gid,
            podman_bin=self._podman_bin,
        )
        try:
            try:
                result = self._runner.run(argv, timeout_s=max(1.0, timeout_s))
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise ContainerRuntimeError(
                    f"net-guard isolation probe failed to execute: {exc}",
                    code="netguard_probe_failed",
                    details={"container_name": container_name, "probe_name": probe_name},
                ) from exc
            if result.returncode != 0 and not result.stdout.strip():
                raise ContainerRuntimeError(
                    f"net-guard isolation probe exited {result.returncode}: {result.stderr.strip()}",
                    code="netguard_probe_failed",
                    details={
                        "container_name": container_name,
                        "probe_name": probe_name,
                        "returncode": result.returncode,
                        "stderr": result.stderr.strip(),
                    },
                )
            return _parse_probe_output(result.stdout, validated_blocked, validated_allowed, result.returncode)
        finally:
            self._force_remove_container(probe_name, ignore_errors=True)
