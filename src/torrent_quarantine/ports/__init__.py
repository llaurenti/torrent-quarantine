"""Hexagonal port protocols for torrent-quarantine (imports: stdlib, domain)."""

from torrent_quarantine.ports.runtime import (
    DownloaderRuntimePort,
    NetworkPlanePort,
    SandboxVerifierPort,
)
from torrent_quarantine.ports.system import (
    ClockPort,
    IdGeneratorPort,
    ProcessRunnerPort,
    RunningProcess,
)

__all__ = [
    "ClockPort",
    "DownloaderRuntimePort",
    "IdGeneratorPort",
    "NetworkPlanePort",
    "ProcessRunnerPort",
    "RunningProcess",
    "SandboxVerifierPort",
]
