"""Rootless Podman Stage 1 aria2c downloader adapter implementing DownloaderRuntimePort."""

from __future__ import annotations

import os
import re
import stat
import subprocess
from collections.abc import Sequence
from pathlib import Path

from torrent_quarantine.adapters.system_std import SystemClock
from torrent_quarantine.domain.errors import ContainerRuntimeError
from torrent_quarantine.domain.models import (
    DEFAULT_DOWNLOADER_IMAGE,
    DEFAULT_NETGUARD_IMAGE,
    DEFAULT_VERIFIER_IMAGE,
    NetguardHandle,
    PolicyConfig,
)
from torrent_quarantine.ports.system import ClockPort, ProcessRunnerPort, RunningProcess

DOWNLOADER_TMPFS_TMP = "/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777"
DOWNLOADER_TMPFS_RUN = "/run:rw,noexec,nosuid,nodev,size=32m,mode=1777"

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_RM_TIMEOUT_SECONDS = 15.0
_BUILD_TIMEOUT_SECONDS = 600.0
_PROC_REAP_TIMEOUT_SECONDS = 5.0


def _validate_safe_token(value: str, label: str) -> str:
    if not _SAFE_TOKEN_RE.match(value):
        raise ContainerRuntimeError(
            f"invalid {label}: {value!r}",
            code="downloader_invalid_identifier",
            details={"label": label},
        )
    return value


def _validate_canonical_magnet(canonical_magnet: str) -> str:
    if not canonical_magnet.startswith("magnet:?") or any(ord(ch) < 32 or ord(ch) == 127 for ch in canonical_magnet):
        raise ContainerRuntimeError(
            "invalid canonical magnet URI for Stage 1a",
            code="downloader_invalid_magnet",
        )
    return canonical_magnet


def _validate_selected_indices(selected_indices: Sequence[int]) -> tuple[int, ...]:
    if not selected_indices:
        raise ContainerRuntimeError(
            "selected_indices must not be empty",
            code="downloader_invalid_selection",
        )
    validated: list[int] = []
    for idx in selected_indices:
        if isinstance(idx, bool) or not isinstance(idx, int) or idx < 1:
            raise ContainerRuntimeError(
                f"invalid 1-based torrent file index: {idx!r}",
                code="downloader_invalid_selection",
                details={"index": idx},
            )
        validated.append(idx)
    return tuple(validated)


def _is_missing_container_error(stderr: str) -> bool:
    lowered = stderr.lower()
    return "no such container" in lowered or "no container with name or id" in lowered


def build_image_argv(
    containerfile: Path,
    image_tag: str,
    context_dir: Path,
    *,
    podman_bin: str = "podman",
) -> list[str]:
    """Build the ``podman build`` argv for a local quarantine container image."""
    return [
        podman_bin,
        "build",
        "-f",
        str(containerfile),
        "-t",
        image_tag,
        str(context_dir),
    ]


def build_downloader_rm_argv(
    container_name: str,
    *,
    podman_bin: str = "podman",
) -> list[str]:
    """Build the unconditional force-remove argv for a Stage 1 downloader container."""
    return [podman_bin, "rm", "-f", "-t", "1", container_name]


def _base_downloader_run_argv(
    container_name: str,
    netguard_container: str,
    policy: PolicyConfig,
    *,
    uid: int,
    gid: int,
    podman_bin: str = "podman",
) -> list[str]:
    return [
        podman_bin,
        "run",
        "--name",
        container_name,
        "--network",
        f"container:{netguard_container}",
        "--userns=keep-id",
        "--user",
        f"{uid}:{gid}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--read-only",
        "--tmpfs",
        DOWNLOADER_TMPFS_TMP,
        "--tmpfs",
        DOWNLOADER_TMPFS_RUN,
        "--env",
        "HOME=/tmp",
        f"--memory={policy.downloader_memory}",
        f"--cpus={policy.downloader_cpus}",
        f"--pids-limit={policy.downloader_pids_limit}",
        "--init",
    ]


def build_aria2_metadata_argv(
    container_name: str,
    netguard_container: str,
    meta_dir: Path,
    canonical_magnet: str,
    policy: PolicyConfig,
    *,
    uid: int,
    gid: int,
    podman_bin: str = "podman",
) -> list[str]:
    """Build the golden rootless Podman argv for Stage 1a metadata-only fetch."""
    argv = _base_downloader_run_argv(
        container_name,
        netguard_container,
        policy,
        uid=uid,
        gid=gid,
        podman_bin=podman_bin,
    )
    argv.extend(
        [
            "-v",
            f"{meta_dir}:/quarantine:rw",
            policy.downloader_image,
            "--no-conf=true", "--enable-dht6=false", "--dht-file-path=/tmp/dht.dat",
            "--bt-metadata-only=true",
            "--bt-save-metadata=true",
            "--seed-time=0",
            "--enable-rpc=false",
            "-d",
            "/quarantine",
            canonical_magnet,
        ]
    )
    return argv


def build_aria2_download_argv(
    container_name: str,
    netguard_container: str,
    minimal_torrent: Path,
    selected_indices: Sequence[int],
    dl_dir: Path,
    policy: PolicyConfig,
    *,
    uid: int,
    gid: int,
    podman_bin: str = "podman",
) -> list[str]:
    """Build the golden rootless Podman argv for Stage 1b selected-file download."""
    select_arg = ",".join(str(idx) for idx in selected_indices)
    argv = _base_downloader_run_argv(
        container_name,
        netguard_container,
        policy,
        uid=uid,
        gid=gid,
        podman_bin=podman_bin,
    )
    argv.extend(
        [
            "-v",
            f"{minimal_torrent}:/meta/job.torrent:ro",
            "-v",
            f"{dl_dir}:/quarantine:rw",
            policy.downloader_image,
            "--no-conf=true", "--enable-dht6=false", "--dht-file-path=/tmp/dht.dat",
            f"--select-file={select_arg}",
            "--seed-time=0",
            f"--bt-stop-timeout={policy.bt_stop_timeout_seconds}",
            "--file-allocation=none",
            "--allow-overwrite=false",
            "--bt-save-metadata=false",
            "--enable-rpc=false",
            "-d",
            "/quarantine",
            "/meta/job.torrent",
        ]
    )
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


def _kill_and_reap(proc: RunningProcess) -> None:
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            return
    try:
        proc.wait(timeout_s=_PROC_REAP_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired):
        return


class PodmanAria2Adapter:
    """Rootless Podman Stage 1 downloader adapter implementing ``DownloaderRuntimePort``."""

    def __init__(
        self,
        runner: ProcessRunnerPort,
        *,
        clock: ClockPort | None = None,
        podman_bin: str = "podman",
        poll_interval_s: float = 0.5,
        uid: int | None = None,
        gid: int | None = None,
        netguard_image: str = DEFAULT_NETGUARD_IMAGE,
        downloader_image: str = DEFAULT_DOWNLOADER_IMAGE,
        verifier_image: str = DEFAULT_VERIFIER_IMAGE,
    ) -> None:
        self._runner = runner
        self._clock: ClockPort = clock if clock is not None else SystemClock()
        self._podman_bin = podman_bin
        self._poll_interval_s = max(0.01, poll_interval_s)
        self._uid = os.getuid() if uid is None else uid
        self._gid = os.getgid() if gid is None else gid
        self._image_specs: tuple[tuple[str, str], ...] = (
            ("images/netguard.Containerfile", netguard_image),
            ("images/downloader.Containerfile", downloader_image),
            ("images/verifier.Containerfile", verifier_image),
        )

    def _force_remove_container(self, container_name: str, *, ignore_errors: bool) -> None:
        argv = build_downloader_rm_argv(container_name, podman_bin=self._podman_bin)
        try:
            result = self._runner.run(argv, timeout_s=_RM_TIMEOUT_SECONDS)
        except (OSError, subprocess.TimeoutExpired) as exc:
            if ignore_errors:
                return
            raise ContainerRuntimeError(
                f"failed to remove downloader container '{container_name}': {exc}",
                code="downloader_rm_failed",
                details={"container_name": container_name},
            ) from exc
        if result.returncode != 0 and not _is_missing_container_error(result.stderr):
            if ignore_errors:
                return
            raise ContainerRuntimeError(
                f"podman rm failed for '{container_name}': {result.stderr.strip()}",
                code="downloader_rm_failed",
                details={
                    "container_name": container_name,
                    "returncode": result.returncode,
                    "stderr": result.stderr.strip(),
                },
            )

    def build_images(self, repo_root: Path) -> list[str]:
        """Build local net-guard, downloader, and verifier Podman images from ``repo_root``."""
        built_tags: list[str] = []
        for rel_containerfile, image_tag in self._image_specs:
            containerfile = repo_root / rel_containerfile
            if not containerfile.is_file():
                raise ContainerRuntimeError(
                    f"missing Containerfile: {rel_containerfile}",
                    code="image_containerfile_missing",
                    details={"containerfile": rel_containerfile, "image": image_tag},
                )
            argv = build_image_argv(containerfile, image_tag, repo_root, podman_bin=self._podman_bin)
            try:
                result = self._runner.run(argv, timeout_s=_BUILD_TIMEOUT_SECONDS)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise ContainerRuntimeError(
                    f"failed to build image '{image_tag}': {exc}",
                    code="image_build_failed",
                    details={"image": image_tag, "containerfile": rel_containerfile},
                ) from exc
            if result.returncode != 0:
                raise ContainerRuntimeError(
                    f"image build failed for '{image_tag}' (exit {result.returncode}): {result.stderr.strip()}",
                    code="image_build_failed",
                    details={
                        "image": image_tag,
                        "containerfile": rel_containerfile,
                        "returncode": result.returncode,
                        "stderr": result.stderr.strip(),
                    },
                )
            built_tags.append(image_tag)
        return built_tags

    def fetch_metadata(
        self,
        job_id: str,
        canonical_magnet: str,
        meta_dir: Path,
        netguard: NetguardHandle,
        policy: PolicyConfig,
    ) -> None:
        """Run Phase 1a metadata-only fetch into ``meta_dir`` and force-remove before return."""
        safe_job_id = _validate_safe_token(job_id, "job_id")
        netguard_container = _validate_safe_token(netguard.container_name, "netguard.container_name")
        magnet = _validate_canonical_magnet(canonical_magnet)
        container_name = f"tq-dl-meta-{safe_job_id}"
        argv = build_aria2_metadata_argv(
            container_name,
            netguard_container,
            meta_dir,
            magnet,
            policy,
            uid=self._uid,
            gid=self._gid,
            podman_bin=self._podman_bin,
        )
        primary_ok = False
        try:
            try:
                result = self._runner.run(argv, timeout_s=float(policy.metadata_timeout_seconds))
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise ContainerRuntimeError(
                    f"Stage 1a metadata fetch failed for '{container_name}': {exc}",
                    code="downloader_metadata_failed",
                    details={"container_name": container_name},
                ) from exc
            if result.returncode != 0:
                raise ContainerRuntimeError(
                    f"Stage 1a metadata fetch exited {result.returncode}: {result.stderr.strip()}",
                    code="downloader_metadata_failed",
                    details={
                        "container_name": container_name,
                        "returncode": result.returncode,
                        "stderr": result.stderr.strip(),
                    },
                )
            primary_ok = True
        finally:
            self._force_remove_container(container_name, ignore_errors=not primary_ok)

    def download_selected(
        self,
        job_id: str,
        minimal_torrent: Path,
        selected_indices: tuple[int, ...],
        dl_dir: Path,
        netguard: NetguardHandle,
        policy: PolicyConfig,
    ) -> None:
        """Run Phase 1b selected-file download with host disk watchdog and unconditional cleanup."""
        safe_job_id = _validate_safe_token(job_id, "job_id")
        netguard_container = _validate_safe_token(netguard.container_name, "netguard.container_name")
        validated_indices = _validate_selected_indices(selected_indices)
        container_name = f"tq-dl-fetch-{safe_job_id}"
        max_budget_bytes = policy.max_total_bytes + policy.disk_watchdog_slack_bytes
        argv = build_aria2_download_argv(
            container_name,
            netguard_container,
            minimal_torrent,
            validated_indices,
            dl_dir,
            policy,
            uid=self._uid,
            gid=self._gid,
            podman_bin=self._podman_bin,
        )

        deadline = self._clock.monotonic() + float(policy.timeout_seconds)
        proc: RunningProcess | None = None
        primary_ok = False
        container_removed = False
        try:
            try:
                proc = self._runner.spawn(argv)
            except OSError as exc:
                raise ContainerRuntimeError(
                    f"failed to start Stage 1b downloader '{container_name}': {exc}",
                    code="downloader_fetch_failed",
                    details={"container_name": container_name},
                ) from exc

            while True:
                used_bytes = measure_directory_bytes(dl_dir)
                if used_bytes > max_budget_bytes:
                    self._force_remove_container(container_name, ignore_errors=True)
                    container_removed = True
                    _kill_and_reap(proc)
                    raise ContainerRuntimeError(
                        f"Stage 1b disk budget exceeded: {used_bytes} > {max_budget_bytes} bytes",
                        code="download_disk_budget_exceeded",
                        details={
                            "container_name": container_name,
                            "used_bytes": used_bytes,
                            "limit_bytes": max_budget_bytes,
                        },
                    )

                if proc.poll() is not None:
                    result = proc.wait(timeout_s=_PROC_REAP_TIMEOUT_SECONDS)
                    final_bytes = measure_directory_bytes(dl_dir)
                    if final_bytes > max_budget_bytes:
                        raise ContainerRuntimeError(
                            f"Stage 1b disk budget exceeded: {final_bytes} > {max_budget_bytes} bytes",
                            code="download_disk_budget_exceeded",
                            details={
                                "container_name": container_name,
                                "used_bytes": final_bytes,
                                "limit_bytes": max_budget_bytes,
                            },
                        )
                    if result.returncode != 0:
                        raise ContainerRuntimeError(
                            f"Stage 1b download exited {result.returncode}: {result.stderr.strip()}",
                            code="downloader_fetch_failed",
                            details={
                                "container_name": container_name,
                                "returncode": result.returncode,
                                "stderr": result.stderr.strip(),
                            },
                        )
                    primary_ok = True
                    return

                now = self._clock.monotonic()
                if now >= deadline:
                    self._force_remove_container(container_name, ignore_errors=True)
                    container_removed = True
                    _kill_and_reap(proc)
                    raise ContainerRuntimeError(
                        f"Stage 1b download timed out after {policy.timeout_seconds}s",
                        code="downloader_timeout",
                        details={
                            "container_name": container_name,
                            "timeout_seconds": policy.timeout_seconds,
                        },
                    )
                self._clock.sleep(min(self._poll_interval_s, deadline - now))
        finally:
            if proc is not None and proc.poll() is None:
                _kill_and_reap(proc)
            if not container_removed:
                self._force_remove_container(container_name, ignore_errors=not primary_ok)
