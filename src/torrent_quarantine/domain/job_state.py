"""Domain job lifecycle state models, validation, and terminal text sanitization."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any, Literal

from torrent_quarantine.domain.errors import JobStateError
from torrent_quarantine.domain.models import SCHEMA_VERSION, JobMode, PolicyConfig

JOB_ID_RE = re.compile(r"^tq-[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
BTIH_RE = re.compile(r"^[0-9a-f]{40}$")
_VALID_MODES: frozenset[str] = frozenset({"fetch", "verify-local"})
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b[PX^_][^\x1b]*\x1b\\"
    r"|\x1b[@-Z\\-_]"
)
_BIDI_CODES: frozenset[int] = frozenset(
    {0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)}
)


class JobStage(StrEnum):
    """Ordered lifecycle stages for a torrent-quarantine job."""

    FETCHING_METADATA = "fetching_metadata"
    PREFLIGHT = "preflight"
    DOWNLOADING = "downloading"
    PAUSED = "paused"
    STAGE2A_REMUX = "stage2a_remux"
    STAGE2B_AUDIT = "stage2b_audit"
    PROMOTING = "promoting"
    COMPLETED = "completed"
    FAILED = "failed"


ACTIVE_STAGES: frozenset[JobStage] = frozenset(
    {
        JobStage.FETCHING_METADATA,
        JobStage.PREFLIGHT,
        JobStage.DOWNLOADING,
        JobStage.STAGE2A_REMUX,
        JobStage.STAGE2B_AUDIT,
        JobStage.PROMOTING,
    }
)
TERMINAL_STAGES: frozenset[JobStage] = frozenset({JobStage.COMPLETED, JobStage.FAILED})
RESUMABLE_STAGES: frozenset[JobStage] = frozenset({JobStage.PAUSED, JobStage.DOWNLOADING})
PAUSABLE_STAGES: frozenset[JobStage] = frozenset({JobStage.DOWNLOADING, JobStage.PAUSED})
JobStatusSource = Literal["active", "history"]


def validate_job_id(job_id: Any) -> str:
    """Validate strict job_id format (^tq-[A-Za-z0-9][A-Za-z0-9_-]{0,63}$)."""
    if not isinstance(job_id, str) or JOB_ID_RE.fullmatch(job_id) is None:
        raise JobStateError("invalid job_id format", code="invalid_job_id", details={"job_id": repr(job_id)})
    return job_id


def validate_btih(btih: Any) -> str:
    """Validate 40-char lowercase hexadecimal BitTorrent v1 infohash."""
    if not isinstance(btih, str) or BTIH_RE.fullmatch(btih) is None:
        raise JobStateError("invalid btih: expected 40 lowercase hex chars", code="invalid_btih")
    return btih


def sanitize_terminal_text(text: str, *, max_length: int | None = None) -> str:
    """Strip ANSI escape sequences, C0/DEL/C1 control chars, and Unicode BiDi controls."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    result = "".join(
        ch
        for ch in cleaned
        if not ((c := ord(ch)) < 0x20 or c == 0x7F or 0x80 <= c <= 0x9F or c in _BIDI_CODES)
    )
    return result[:max_length] if (max_length is not None and max_length >= 0) else result


def _req_bool(data: Mapping[str, Any], key: str) -> bool:
    val = data.get(key)
    if not isinstance(val, bool):
        raise JobStateError(f"field '{key}' must be a boolean", code="invalid_job_state")
    return val


def _req_int(data: Mapping[str, Any], key: str, *, minimum: int = 0) -> int:
    val = data.get(key)
    if isinstance(val, bool) or not isinstance(val, int) or val < minimum:
        raise JobStateError(f"field '{key}' must be an int >= {minimum}", code="invalid_job_state")
    return val


def _opt_int(data: Mapping[str, Any], key: str, *, minimum: int = 0) -> int | None:
    return None if data.get(key) is None else _req_int(data, key, minimum=minimum)


def _req_str(data: Mapping[str, Any], key: str) -> str:
    val = data.get(key)
    if not isinstance(val, str) or not val:
        raise JobStateError(f"field '{key}' must be a non-empty string", code="invalid_job_state")
    return val


def _opt_str(data: Mapping[str, Any], key: str) -> str | None:
    val = data.get(key)
    if val is not None and not isinstance(val, str):
        raise JobStateError(f"field '{key}' must be null or a string", code="invalid_job_state")
    return val


_POLICY_BOOL_FIELDS = ("allow_suspicious_siblings", "allow_bitmap_subs", "keep_quarantine_on_fail")
_POLICY_INT_FIELDS = (
    ("max_files", 1),
    ("max_total_bytes", 1),
    ("max_file_bytes", 1),
    ("max_duration_seconds", 1),
    ("max_srt_bytes", 1),
    ("disk_watchdog_slack_bytes", 0),
    ("timeout_seconds", 1),
    ("metadata_timeout_seconds", 1),
    ("bt_stop_timeout_seconds", 1),
)
_POLICY_ALL_FIELDS = (*_POLICY_BOOL_FIELDS, *(name for name, _ in _POLICY_INT_FIELDS))


@dataclass(frozen=True)
class PolicySnapshot:
    """Immutable subset of PolicyConfig persisted in state.json for resume fidelity."""

    allow_suspicious_siblings: bool
    allow_bitmap_subs: bool
    max_files: int
    max_total_bytes: int
    max_file_bytes: int
    max_duration_seconds: int
    max_srt_bytes: int
    disk_watchdog_slack_bytes: int
    timeout_seconds: int
    metadata_timeout_seconds: int
    bt_stop_timeout_seconds: int
    keep_quarantine_on_fail: bool

    @classmethod
    def from_policy_config(cls, cfg: PolicyConfig) -> PolicySnapshot:
        return cls(**{k: getattr(cfg, k) for k in _POLICY_ALL_FIELDS})

    def to_policy_config(
        self,
        *,
        timeout_seconds: int | None = None,
        keep_quarantine_on_fail: bool | None = None,
    ) -> PolicyConfig:
        kwargs = self.to_dict()
        if timeout_seconds is not None:
            kwargs["timeout_seconds"] = timeout_seconds
        if keep_quarantine_on_fail is not None:
            kwargs["keep_quarantine_on_fail"] = keep_quarantine_on_fail
        return PolicyConfig(**kwargs)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> PolicySnapshot:
        if not isinstance(data, Mapping):
            raise JobStateError("policy_snapshot must be a mapping", code="invalid_job_state")
        kwargs: dict[str, Any] = {k: _req_bool(data, k) for k in _POLICY_BOOL_FIELDS}
        for name, minimum in _POLICY_INT_FIELDS:
            kwargs[name] = _req_int(data, name, minimum=minimum)
        return cls(**kwargs)


def _validate_error_dict(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise JobStateError("field 'error' must be null or a mapping", code="invalid_job_state")
    code, message = raw.get("code"), raw.get("message")
    if not isinstance(code, str) or not code or not isinstance(message, str):
        raise JobStateError("error mapping requires string code and message", code="invalid_job_state")
    result: dict[str, Any] = {"code": code, "message": message}
    if raw.get("details") is not None:
        if not isinstance(raw["details"], Mapping):
            raise JobStateError("error.details must be a mapping", code="invalid_job_state")
        result["details"] = dict(raw["details"])
    return result


@dataclass(frozen=True)
class JobState:
    """Host-owned durable job state persisted in state.json and history/<job_id>.json."""

    schema_version: int
    job_id: str
    mode: JobMode
    btih: str | None
    title: str | None
    stage: JobStage
    started_at_utc: str
    updated_at_utc: str
    output_dir: str
    policy_snapshot: PolicySnapshot
    total_bytes: int | None = None
    downloaded_bytes: int = 0
    percent: float | None = None
    speed_bps: int | None = None
    eta_seconds: int | None = None
    peers: int | None = None
    seeders: int | None = None
    current_file: str | None = None
    resumable: bool = False
    pid: int | None = None
    report_path: str | None = None
    promoted_files: tuple[str, ...] = ()
    error: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["stage"] = self.stage.value
        payload["promoted_files"] = list(self.promoted_files)
        return payload

    @classmethod
    def from_dict(cls, data: Any) -> JobState:
        if not isinstance(data, Mapping):
            raise JobStateError("job state payload must be a JSON object", code="invalid_job_state")
        version = data.get("schema_version")
        if isinstance(version, bool) or version != SCHEMA_VERSION:
            raise JobStateError(f"unsupported schema_version: {version!r}", code="unsupported_schema_version")
        mode = data.get("mode")
        if not isinstance(mode, str) or mode not in _VALID_MODES:
            raise JobStateError(f"invalid job mode: {mode!r}", code="invalid_job_state")
        raw_stage = data.get("stage")
        try:
            stage = JobStage(raw_stage) if isinstance(raw_stage, str) else None
        except ValueError as exc:
            raise JobStateError(f"unknown job stage: {raw_stage!r}", code="invalid_job_stage") from exc
        if stage is None:
            raise JobStateError(f"unknown job stage: {raw_stage!r}", code="invalid_job_stage")
        raw_pct = data.get("percent")
        percent: float | None = None
        if raw_pct is not None:
            if isinstance(raw_pct, bool) or not isinstance(raw_pct, (int, float)):
                raise JobStateError("field 'percent' must be a number", code="invalid_job_state")
            percent = float(raw_pct)
            if not math.isfinite(percent) or percent < 0.0 or percent > 100.0:
                raise JobStateError("field 'percent' must be in [0.0, 100.0]", code="invalid_job_state")
        raw_promoted = data.get("promoted_files", [])
        if not isinstance(raw_promoted, (list, tuple)) or not all(isinstance(x, str) for x in raw_promoted):
            raise JobStateError("field 'promoted_files' must be a list of strings", code="invalid_job_state")
        return cls(
            schema_version=SCHEMA_VERSION,
            job_id=validate_job_id(data.get("job_id")),
            mode=mode,  # type: ignore[arg-type]
            btih=validate_btih(data["btih"]) if data.get("btih") is not None else None,
            title=_opt_str(data, "title"),
            stage=stage,
            started_at_utc=_req_str(data, "started_at_utc"),
            updated_at_utc=_req_str(data, "updated_at_utc"),
            output_dir=_req_str(data, "output_dir"),
            total_bytes=_opt_int(data, "total_bytes", minimum=0),
            downloaded_bytes=_req_int(data, "downloaded_bytes", minimum=0),
            percent=percent,
            speed_bps=_opt_int(data, "speed_bps", minimum=0),
            eta_seconds=_opt_int(data, "eta_seconds", minimum=0),
            peers=_opt_int(data, "peers", minimum=0),
            seeders=_opt_int(data, "seeders", minimum=0),
            current_file=_opt_str(data, "current_file"),
            resumable=_req_bool(data, "resumable"),
            pid=_opt_int(data, "pid", minimum=1),
            policy_snapshot=PolicySnapshot.from_dict(data.get("policy_snapshot")),
            report_path=_opt_str(data, "report_path"),
            promoted_files=tuple(raw_promoted),
            error=_validate_error_dict(data.get("error")),
        )


@dataclass(frozen=True)
class JobStatusView:
    """Read-only status view pairing persisted JobState with live flock liveness."""

    state: JobState
    source: JobStatusSource
    locked: bool
    stale: bool
    effective_resumable: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.state.to_dict(),
            "source": self.source,
            "locked": self.locked,
            "stale": self.stale,
            "effective_resumable": self.effective_resumable,
        }
