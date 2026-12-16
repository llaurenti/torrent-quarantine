"""Stage 1b observed/resumable aria2c control loop and Podman container controller."""

from __future__ import annotations

import os
import re
import stat
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path

from torrent_quarantine.adapters.runtime_netguard import NETGUARD_CONTAINER_PREFIX
from torrent_quarantine.domain.errors import ContainerRuntimeError, JobPausedError
from torrent_quarantine.domain.models import NetguardHandle, PolicyConfig
from torrent_quarantine.domain.progress import (
    DownloadProgressSample,
    parse_aria2_progress_tail,
    sample_from_aria2,
    sample_from_disk_bytes,
)
from torrent_quarantine.ports.system import ClockPort, PeekableRunningProcess, ProcessRunnerPort, RunningProcess

DOWNLOADER_TMPFS_TMP = "/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777"
DOWNLOADER_TMPFS_RUN = "/run:rw,noexec,nosuid,nodev,size=32m,mode=1777"
DL_META_CONTAINER_PREFIX = "tq-dl-meta-"
DL_FETCH_CONTAINER_PREFIX = "tq-dl-fetch-"

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_RM_TIMEOUT_SECONDS = 15.0
_PROC_REAP_TIMEOUT_SECONDS = 5.0
_PAUSE_STOP_TIMEOUT_SECONDS = 5


def validate_safe_token(value: str, label: str) -> str:
    if not _SAFE_TOKEN_RE.match(value):
        raise ContainerRuntimeError(f"invalid {label}: {value!r}", code="downloader_invalid_identifier", details={"label": label})
    return value


def validate_selected_indices(selected_indices: Sequence[int]) -> tuple[int, ...]:
    if not selected_indices:
        raise ContainerRuntimeError("selected_indices must not be empty", code="downloader_invalid_selection")
    validated: list[int] = []
    for idx in selected_indices:
        if isinstance(idx, bool) or not isinstance(idx, int) or idx < 1:
            raise ContainerRuntimeError(f"invalid 1-based torrent file index: {idx!r}", code="downloader_invalid_selection", details={"index": idx})
        validated.append(idx)
    return tuple(validated)


def is_missing_container_error(stderr: str) -> bool:
    lowered = stderr.lower()
    return "no such container" in lowered or "no container with name or id" in lowered


def build_downloader_rm_argv(container_name: str, *, timeout_s: int = 1, podman_bin: str = "podman") -> list[str]:
    """Build the force-remove argv for a Stage 1 container with graceful stop timeout."""
    return [podman_bin, "rm", "-f", "-t", str(max(0, timeout_s)), container_name]


def base_downloader_run_argv(
    container_name: str, netguard_container: str, policy: PolicyConfig, *, uid: int, gid: int, podman_bin: str = "podman"
) -> list[str]:
    """Build the shared hardened rootless Podman run prefix for Stage 1 downloader containers."""
    return [
        podman_bin, "run", "--name", container_name, "--network", f"container:{netguard_container}",
        "--userns=keep-id", "--user", f"{uid}:{gid}", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
        "--read-only", "--tmpfs", DOWNLOADER_TMPFS_TMP, "--tmpfs", DOWNLOADER_TMPFS_RUN, "--env", "HOME=/tmp",
        f"--memory={policy.downloader_memory}", f"--cpus={policy.downloader_cpus}", f"--pids-limit={policy.downloader_pids_limit}", "--init",
    ]


def build_aria2_download_argv(
    container_name: str, netguard_container: str, minimal_torrent: Path, selected_indices: Sequence[int],
    dl_dir: Path, policy: PolicyConfig, *, uid: int, gid: int, podman_bin: str = "podman",
) -> list[str]:
    """Build the golden rootless Podman argv for Stage 1b selected-file download."""
    select_arg = ",".join(str(idx) for idx in selected_indices)
    argv = base_downloader_run_argv(container_name, netguard_container, policy, uid=uid, gid=gid, podman_bin=podman_bin)
    argv.extend([
        "-v", f"{minimal_torrent}:/meta/job.torrent:ro", "-v", f"{dl_dir}:/quarantine:rw", policy.downloader_image,
        "--no-conf=true", "--enable-dht6=false", "--dht-file-path=/tmp/dht.dat",
        f"--select-file={select_arg}", "--seed-time=0", f"--bt-stop-timeout={policy.bt_stop_timeout_seconds}",
        "--file-allocation=none", "--allow-overwrite=false", "--bt-save-metadata=false", "--enable-rpc=false",
        "-d", "/quarantine", "/meta/job.torrent",
    ])
    return argv


def build_aria2_resume_argv(
    container_name: str, netguard_container: str, minimal_torrent: Path, selected_indices: Sequence[int],
    dl_dir: Path, policy: PolicyConfig, *, uid: int, gid: int, podman_bin: str = "podman",
) -> list[str]:
    """Build the hardened Stage 1b resumable download argv with integrity-checked continue."""
    argv = build_aria2_download_argv(
        container_name, netguard_container, minimal_torrent, selected_indices, dl_dir, policy,
        uid=uid, gid=gid, podman_bin=podman_bin,
    )
    argv[-3:-3] = ["--continue=true", "--auto-file-renaming=false", "--check-integrity=true"]
    return argv


def measure_directory_bytes(root_dir: Path) -> int:
    """Recursively sum regular-file byte sizes under ``root_dir`` without following symlinks."""
    total = 0
    stack: list[Path] = [root_dir]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                entries = list(it)
        except (FileNotFoundError, PermissionError, NotADirectoryError):
            continue
        for entry in entries:
            child = current / entry.name
            try:
                st = os.lstat(child)
            except (FileNotFoundError, PermissionError):
                continue
            if stat.S_ISLNK(st.st_mode):
                continue
            if stat.S_ISDIR(st.st_mode):
                stack.append(child)
            elif stat.S_ISREG(st.st_mode):
                total += st.st_size
    return total


def kill_and_reap(proc: RunningProcess) -> None:
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            return
    try:
        proc.wait(timeout_s=_PROC_REAP_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired):
        return


def force_remove_container(
    runner: ProcessRunnerPort, container_name: str, *, timeout_s: int = 1, podman_bin: str = "podman", ignore_errors: bool = False
) -> None:
    argv = build_downloader_rm_argv(container_name, timeout_s=timeout_s, podman_bin=podman_bin)
    try:
        result = runner.run(argv, timeout_s=float(max(0, timeout_s)) + _RM_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as exc:
        if ignore_errors:
            return
        raise ContainerRuntimeError(f"failed to remove downloader container '{container_name}': {exc}", code="downloader_rm_failed", details={"container_name": container_name}) from exc
    if result.returncode != 0 and not is_missing_container_error(result.stderr):
        if ignore_errors:
            return
        raise ContainerRuntimeError(
            f"podman rm failed for '{container_name}': {result.stderr.strip()}",
            code="downloader_rm_failed",
            details={"container_name": container_name, "returncode": result.returncode, "stderr": result.stderr.strip()},
        )


def _sample_progress(proc: RunningProcess, used_bytes: int, expected_total_bytes: int | None) -> DownloadProgressSample:
    if isinstance(proc, PeekableRunningProcess):
        parsed = parse_aria2_progress_tail(proc.peek_stdout_tail())
        if parsed is not None:
            return sample_from_aria2(parsed, host_total_bytes=expected_total_bytes)
    return sample_from_disk_bytes(used_bytes, expected_total_bytes)


def _raise_disk_budget_exceeded(container_name: str, used_bytes: int, max_budget_bytes: int) -> None:
    raise ContainerRuntimeError(
        f"Stage 1b disk budget exceeded: {used_bytes} > {max_budget_bytes} bytes",
        code="download_disk_budget_exceeded",
        details={"container_name": container_name, "used_bytes": used_bytes, "limit_bytes": max_budget_bytes},
    )


def _raise_paused(safe_job_id: str) -> None:
    raise JobPausedError(f"Stage 1b download paused for '{safe_job_id}'", details={"job_id": safe_job_id, "resumable": True})


def run_stage1b_observed(
    runner: ProcessRunnerPort, clock: ClockPort, job_id: str, minimal_torrent: Path, selected_indices: tuple[int, ...],
    dl_dir: Path, netguard: NetguardHandle, policy: PolicyConfig, *, uid: int, gid: int,
    podman_bin: str = "podman", poll_interval_s: float = 0.5, expected_total_bytes: int | None = None,
    resume: bool = False, on_progress: Callable[[DownloadProgressSample], None] | None = None,
    should_pause: Callable[[], bool] | None = None,
) -> None:
    """Run Stage 1b aria2c download with disk watchdog, progress observation, and cooperative pause."""
    safe_job_id = validate_safe_token(job_id, "job_id")
    netguard_container = validate_safe_token(netguard.container_name, "netguard.container_name")
    validated_indices = validate_selected_indices(selected_indices)
    container_name = f"{DL_FETCH_CONTAINER_PREFIX}{safe_job_id}"
    max_budget_bytes = policy.max_total_bytes + policy.disk_watchdog_slack_bytes
    argv = (build_aria2_resume_argv if resume else build_aria2_download_argv)(
        container_name, netguard_container, minimal_torrent, validated_indices, dl_dir, policy,
        uid=uid, gid=gid, podman_bin=podman_bin,
    )
    if should_pause is not None and should_pause():
        _raise_paused(safe_job_id)

    deadline = clock.monotonic() + float(policy.timeout_seconds)
    proc: RunningProcess | None = None
    primary_ok = False
    container_removed = False
    def _stop_container(timeout_s: int, *, reap: bool = True) -> None:
        nonlocal container_removed
        force_remove_container(runner, container_name, timeout_s=timeout_s, podman_bin=podman_bin, ignore_errors=True)
        container_removed = True
        if reap and proc is not None:
            kill_and_reap(proc)

    try:
        try:
            proc = runner.spawn(argv)
        except OSError as exc:
            raise ContainerRuntimeError(f"failed to start Stage 1b downloader '{container_name}': {exc}", code="downloader_fetch_failed", details={"container_name": container_name}) from exc

        while True:
            used_bytes = measure_directory_bytes(dl_dir)
            if used_bytes > max_budget_bytes:
                _stop_container(1)
                _raise_disk_budget_exceeded(container_name, used_bytes, max_budget_bytes)

            if should_pause is not None and should_pause():
                _stop_container(_PAUSE_STOP_TIMEOUT_SECONDS)
                _raise_paused(safe_job_id)

            if on_progress is not None:
                on_progress(_sample_progress(proc, used_bytes, expected_total_bytes))

            if proc.poll() is not None:
                result = proc.wait(timeout_s=_PROC_REAP_TIMEOUT_SECONDS)
                final_bytes = measure_directory_bytes(dl_dir)
                if final_bytes > max_budget_bytes:
                    _raise_disk_budget_exceeded(container_name, final_bytes, max_budget_bytes)
                if result.returncode != 0:
                    if should_pause is not None and should_pause():
                        _stop_container(_PAUSE_STOP_TIMEOUT_SECONDS, reap=False)
                        _raise_paused(safe_job_id)
                    raise ContainerRuntimeError(
                        f"Stage 1b download exited {result.returncode}: {result.stderr.strip()}",
                        code="downloader_fetch_failed",
                        details={"container_name": container_name, "returncode": result.returncode, "stderr": result.stderr.strip()},
                    )
                primary_ok = True
                return

            now = clock.monotonic()
            if now >= deadline:
                _stop_container(1)
                raise ContainerRuntimeError(f"Stage 1b download timed out after {policy.timeout_seconds}s", code="downloader_timeout", details={"container_name": container_name, "timeout_seconds": policy.timeout_seconds})
            clock.sleep(min(poll_interval_s, deadline - now))
    finally:
        if proc is not None and proc.poll() is None:
            kill_and_reap(proc)
        if not container_removed:
            force_remove_container(runner, container_name, timeout_s=1, podman_bin=podman_bin, ignore_errors=not primary_ok)


class PodmanContainerController:
    """Best-effort Stage 1 container controller implementing ``ContainerControlPort``."""

    def __init__(self, runner: ProcessRunnerPort, *, podman_bin: str = "podman") -> None:
        self._runner = runner
        self._podman_bin = podman_bin

    def stop_job_containers(self, job_id: str, *, timeout_s: int = 5) -> list[str]:
        """Best-effort stop and remove all Stage 1 containers belonging to ``job_id``."""
        safe_job_id = validate_safe_token(job_id, "job_id")
        stop_timeout = max(0, int(timeout_s))
        names = (
            f"{DL_FETCH_CONTAINER_PREFIX}{safe_job_id}",
            f"{DL_META_CONTAINER_PREFIX}{safe_job_id}",
            f"{NETGUARD_CONTAINER_PREFIX}{safe_job_id}",
        )
        stopped: list[str] = []
        for container_name in names:
            argv = build_downloader_rm_argv(container_name, timeout_s=stop_timeout, podman_bin=self._podman_bin)
            try:
                result = self._runner.run(argv, timeout_s=float(stop_timeout) + _RM_TIMEOUT_SECONDS)
            except (OSError, subprocess.TimeoutExpired):
                continue
            if result.returncode == 0:
                stopped.append(container_name)
        return stopped
