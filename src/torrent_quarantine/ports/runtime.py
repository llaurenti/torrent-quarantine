"""Container and sandbox runtime boundary protocols (Stage 1 & Stage 2)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from torrent_quarantine.domain.models import NetguardHandle, PolicyConfig
from torrent_quarantine.domain.progress import DownloadProgressSample


@runtime_checkable
class NetworkPlanePort(Protocol):
    """Stage 1 network isolation boundary (IPv4 net-guard; future VPN/WireGuard seam)."""

    def start_netguard(self, job_id: str, policy: PolicyConfig) -> NetguardHandle:
        """Start an isolated Stage 1 network-guard container for ``job_id``."""
        ...

    def verify_netguard_ready(self, handle: NetguardHandle, timeout_s: float) -> None:
        """Verify firewall rules are active before any downloader joins the netns."""
        ...

    def stop_netguard(self, handle: NetguardHandle) -> None:
        """Unconditionally stop and remove the network-guard container."""
        ...

    def probe_netguard_isolation(
        self,
        handle: NetguardHandle,
        blocked_targets: Sequence[tuple[str, int]],
        allowed_target: tuple[str, int],
        timeout_s: float,
    ) -> dict[str, Any]:
        """Run negative, privilege-drop, and positive controls inside the net-guard netns."""
        ...


@runtime_checkable
class DownloaderRuntimePort(Protocol):
    """Stage 1 rootless downloader container runtime boundary."""

    def build_images(self, repo_root: Path) -> list[str]:
        """Build the local container images required by Stage 1 and Stage 2."""
        ...

    def fetch_metadata(
        self,
        job_id: str,
        canonical_magnet: str,
        meta_dir: Path,
        netguard: NetguardHandle,
        policy: PolicyConfig,
    ) -> None:
        """Run Phase 1a metadata-only fetch into ``meta_dir`` and tear down before return."""
        ...

    def download_selected(
        self,
        job_id: str,
        minimal_torrent: Path,
        selected_indices: tuple[int, ...],
        dl_dir: Path,
        netguard: NetguardHandle,
        policy: PolicyConfig,
    ) -> None:
        """Run Phase 1b selected-file download with disk watchdog and tear down before return."""
        ...


@runtime_checkable
class ObservableDownloaderPort(DownloaderRuntimePort, Protocol):
    """DownloaderRuntimePort extension adding Stage 1b progress observation, pause, and resume."""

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
        ...


@runtime_checkable
class ContainerControlPort(Protocol):
    """Stage 1 container lifecycle control boundary for pause, resume, and cancel."""

    def stop_job_containers(self, job_id: str, *, timeout_s: int = 5) -> list[str]:
        """Best-effort stop and remove all Stage 1 containers belonging to ``job_id``."""
        ...


@runtime_checkable
class SandboxVerifierPort(Protocol):
    """Stage 2 offline verification and CDR sandbox boundary (``agent-sandbox --net none``)."""

    def run_stage2(
        self,
        job_id: str,
        stage_dir: Path,
        policy_toml: Path,
        state_dir: Path,
        args: Sequence[str],
        timeout_s: float,
    ) -> dict[str, Any]:
        """Execute a Stage 2a or Stage 2b worker in an offline sandbox and tear it down."""
        ...
