"""Rootless Podman Stage 1 aria2c downloader adapter implementing ObservableDownloaderPort."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from torrent_quarantine.adapters.aria2_control import (
    DL_META_CONTAINER_PREFIX,
    DOWNLOADER_TMPFS_RUN,
    DOWNLOADER_TMPFS_TMP,
    base_downloader_run_argv,
    build_aria2_download_argv,
    build_aria2_resume_argv,
    build_downloader_rm_argv,
    force_remove_container,
    measure_directory_bytes,
    run_stage1b_observed,
    validate_safe_token,
)
from torrent_quarantine.adapters.system_std import SystemClock
from torrent_quarantine.domain.errors import ContainerRuntimeError
from torrent_quarantine.domain.models import (
    DEFAULT_DOWNLOADER_IMAGE,
    DEFAULT_NETGUARD_IMAGE,
    DEFAULT_VERIFIER_IMAGE,
    NetguardHandle,
    PolicyConfig,
)
from torrent_quarantine.domain.progress import DownloadProgressSample
from torrent_quarantine.ports.system import ClockPort, ProcessRunnerPort

_BUILD_TIMEOUT_SECONDS = 600.0

__all__ = [
    "DOWNLOADER_TMPFS_RUN",
    "DOWNLOADER_TMPFS_TMP",
    "PodmanAria2Adapter",
    "build_aria2_download_argv",
    "build_aria2_metadata_argv",
    "build_aria2_resume_argv",
    "build_downloader_rm_argv",
    "build_image_argv",
    "measure_directory_bytes",
    "resolve_build_context",
]


def _validate_canonical_magnet(canonical_magnet: str) -> str:
    if not canonical_magnet.startswith("magnet:?") or any(
        ord(ch) < 32 or ord(ch) == 127 for ch in canonical_magnet
    ):
        raise ContainerRuntimeError(
            "invalid canonical magnet URI for Stage 1a",
            code="downloader_invalid_magnet",
        )
    return canonical_magnet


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


@contextmanager
def resolve_build_context(
    repo_root: Path | None = None,
    *,
    package_root: Path | None = None,
) -> Iterator[Path]:
    """Yield a Podman build context containing ``images/`` and ``src/torrent_quarantine/``."""
    if repo_root is not None:
        yield repo_root
        return

    pkg_root = Path(__file__).resolve().parents[1] if package_root is None else package_root
    checkout_root = pkg_root.parents[1]
    if (checkout_root / "images" / "netguard.Containerfile").is_file() and (
        checkout_root / "src" / "torrent_quarantine"
    ).is_dir():
        yield checkout_root
        return

    bundled_images = pkg_root / "_images"
    if (bundled_images / "netguard.Containerfile").is_file():
        with tempfile.TemporaryDirectory(prefix="tq-build-ctx-") as tmp:
            ctx_root = Path(tmp)
            shutil.copytree(
                bundled_images,
                ctx_root / "images",
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
            src_pkg_dir = ctx_root / "src" / "torrent_quarantine"
            src_pkg_dir.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(
                pkg_root,
                src_pkg_dir,
                ignore=shutil.ignore_patterns("_images", "__pycache__", "*.pyc"),
            )
            yield ctx_root
        return

    yield checkout_root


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
    argv = base_downloader_run_argv(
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
            "--no-conf=true",
            "--enable-dht6=false",
            "--dht-file-path=/tmp/dht.dat",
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


class PodmanAria2Adapter:
    """Rootless Podman Stage 1 downloader adapter implementing ``ObservableDownloaderPort``."""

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
        safe_job_id = validate_safe_token(job_id, "job_id")
        netguard_container = validate_safe_token(netguard.container_name, "netguard.container_name")
        magnet = _validate_canonical_magnet(canonical_magnet)
        container_name = f"{DL_META_CONTAINER_PREFIX}{safe_job_id}"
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
            force_remove_container(
                self._runner,
                container_name,
                timeout_s=1,
                podman_bin=self._podman_bin,
                ignore_errors=not primary_ok,
            )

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
        self.download_selected_observed(
            job_id,
            minimal_torrent,
            selected_indices,
            dl_dir,
            netguard,
            policy,
            resume=False,
        )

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
        """Run observed/resumable Phase 1b download with progress callbacks and pause checks."""
        run_stage1b_observed(
            self._runner,
            self._clock,
            job_id,
            minimal_torrent,
            selected_indices,
            dl_dir,
            netguard,
            policy,
            uid=self._uid,
            gid=self._gid,
            podman_bin=self._podman_bin,
            poll_interval_s=self._poll_interval_s,
            expected_total_bytes=expected_total_bytes,
            resume=resume,
            on_progress=on_progress,
            should_pause=should_pause,
        )
