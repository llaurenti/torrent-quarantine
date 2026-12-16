"""Container and sandbox runtime boundary protocols (Stage 1 & Stage 2)."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from torrent_quarantine.domain.models import NetguardHandle, PolicyConfig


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
