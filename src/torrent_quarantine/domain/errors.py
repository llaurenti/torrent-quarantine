"""Typed domain error hierarchy for torrent-quarantine."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


class TorrentQuarantineError(Exception):
    """Base error for all fail-closed torrent-quarantine failures."""

    default_code: str = "torrent_quarantine_error"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code: str = code or self.default_code
        self.message: str = message
        self.details: dict[str, Any] = dict(details) if details is not None else {}

    def to_dict(self) -> dict[str, Any]:
        """Serialize error into the CLI structured JSON error envelope."""
        return {
            "code": self.code,
            "message": self.message,
            "details": dict(self.details),
        }


class BencodeError(TorrentQuarantineError):
    """Raised on malformed, non-canonical, or resource-capped bencode input."""

    default_code = "bencode_error"


class MagnetError(TorrentQuarantineError):
    """Raised on invalid or unsupported magnet URIs."""

    default_code = "magnet_error"


class PathSecurityError(TorrentQuarantineError):
    """Raised on unsafe, non-canonical, or desynchronized torrent/host paths."""

    default_code = "path_security_error"


class PreflightPolicyError(TorrentQuarantineError):
    """Raised when a torrent fails the fail-closed preflight policy gate."""

    default_code = "preflight_policy_error"


class MediaVerificationError(TorrentQuarantineError):
    """Raised when an MKV fails verification, decode smoke tests, or post-CDR audit."""

    default_code = "media_verification_error"


class SubtitleVerificationError(TorrentQuarantineError):
    """Raised when an SRT fails UTF-8, hygiene, size, or cue structure checks."""

    default_code = "subtitle_verification_error"


class SandboxError(TorrentQuarantineError):
    """Raised on Stage 2 agent-sandbox discovery, policy, or execution failures."""

    default_code = "sandbox_error"


class ContainerRuntimeError(TorrentQuarantineError):
    """Raised on Stage 1 rootless Podman net-guard or downloader failures."""

    default_code = "container_runtime_error"


class PromotionError(TorrentQuarantineError):
    """Raised on staging validation, hash integrity, or atomic promotion failures."""

    default_code = "promotion_error"


class JobStateError(TorrentQuarantineError):
    """Raised when job state or history metadata is missing, corrupt, or invalid."""

    default_code = "job_state_error"


class JobControlError(TorrentQuarantineError):
    """Raised when a job lifecycle control operation (status/pause/resume/cancel) fails."""

    default_code = "job_control_error"


class JobPausedError(TorrentQuarantineError):
    """Raised when an active Stage 1b download pauses cleanly for later resume."""

    default_code = "job_paused"
