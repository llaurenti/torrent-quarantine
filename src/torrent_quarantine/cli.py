"""Composition root and argparse CLI for torrent-quarantine."""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import sys
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any, TextIO

from torrent_quarantine.adapters.aria2_control import PodmanContainerController
from torrent_quarantine.adapters.doctor import format_doctor_report, run_doctor
from torrent_quarantine.adapters.progress_stderr import NullProgressReporter, StderrProgressRenderer
from torrent_quarantine.adapters.runtime_aria2 import PodmanAria2Adapter, resolve_build_context
from torrent_quarantine.adapters.runtime_netguard import PodmanNetguardAdapter
from torrent_quarantine.adapters.sandbox_agent_cli import AgentSandboxCliAdapter
from torrent_quarantine.adapters.state_store_fs import FileJobStateStore
from torrent_quarantine.adapters.system_std import SubprocessRunner, SystemClock, UuidIdGenerator
from torrent_quarantine.domain.errors import JobControlError, TorrentQuarantineError
from torrent_quarantine.domain.models import (
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_TOTAL_BYTES,
    DEFAULT_METADATA_TIMEOUT_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    SCHEMA_VERSION,
    PolicyConfig,
    PreflightDecision,
)
from torrent_quarantine.domain.progress import format_preflight_summary
from torrent_quarantine.ports.runtime import (
    ContainerControlPort,
    DownloaderRuntimePort,
    NetworkPlanePort,
    SandboxVerifierPort,
)
from torrent_quarantine.ports.state import JobStateStorePort, ProgressReporterPort
from torrent_quarantine.ports.system import ClockPort, IdGeneratorPort, ProcessRunnerPort
from torrent_quarantine.services.job_control import cancel_job, get_job_status, list_jobs_status, pause_job, resume_job
from torrent_quarantine.services.pipeline import fetch_magnet, inspect_torrent, verify_local
from torrent_quarantine.services.verify_suite import run_verify_suite

_SIZE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]*)\s*$")
_SIZE_UNITS: dict[str, int] = {
    "": 1, "b": 1, "k": 1024, "kib": 1024, "kb": 1000, "m": 1024**2, "mib": 1024**2, "mb": 1000**2,
    "g": 1024**3, "gib": 1024**3, "gb": 1000**3, "t": 1024**4, "tib": 1024**4, "tb": 1000**4,
}


class _CliArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises TorrentQuarantineError on usage errors when needed."""

    def error(self, message: str) -> None:
        raise TorrentQuarantineError(message, code="cli_usage_error")


def parse_size_bytes(raw: str) -> int:
    """Parse a byte count or unit-suffixed size (e.g. ``20GiB``, ``512MiB``, ``1048576``)."""
    match = _SIZE_RE.match(raw)
    if not match:
        raise TorrentQuarantineError(f"invalid size value: {raw!r}", code="cli_invalid_argument", details={"field": "max_size"})
    amount = float(match.group(1))
    unit = match.group(2).lower()
    multiplier = _SIZE_UNITS.get(unit)
    if multiplier is None:
        raise TorrentQuarantineError(f"unsupported size unit: {match.group(2)!r}", code="cli_invalid_argument", details={"field": "max_size"})
    total = int(amount * multiplier)
    if total <= 0:
        raise TorrentQuarantineError("size must be positive", code="cli_invalid_argument", details={"field": "max_size"})
    return total


def _require_positive_int(value: int, field: str) -> int:
    if isinstance(value, bool) or value <= 0:
        raise TorrentQuarantineError(f"{field} must be a positive integer", code="cli_invalid_argument", details={"field": field})
    return value


def default_work_root(env: Mapping[str, str] | None = None) -> Path:
    """Return default quarantine work root under ``$XDG_STATE_HOME`` or ``~/.local/state``."""
    environ = os.environ if env is None else env
    xdg_state = environ.get("XDG_STATE_HOME", "").strip()
    base = Path(xdg_state) if xdg_state else (Path.home() / ".local" / "state")
    return base / "torrent-quarantine" / "jobs"


def default_repo_root() -> Path:
    """Resolve the repository root containing ``images/`` Containerfiles."""
    return Path(__file__).resolve().parents[2]


def build_parser() -> argparse.ArgumentParser:
    """Build the public ``torrent-quarantine`` CLI argument parser."""
    parser = _CliArgumentParser(
        prog="torrent-quarantine",
        description="Quarantined magnet downloader, MKV/SRT verifier, and lossless CDR remux pipeline.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser("build", help="Build local net-guard, downloader, and verifier Podman images.")
    p_build.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_doctor = sub.add_parser("doctor", help="Check host prerequisites (Python, rootless Podman, pasta, agent-sandbox, local images).")
    p_doctor.add_argument("--sandbox-bin", default=None, help="Explicit path or name of the agent-sandbox binary.")
    p_doctor.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_fetch = sub.add_parser("fetch", help="Download a magnet URI in Stage 1, CDR-remux in Stage 2, and promote atomically.")
    p_fetch.add_argument("magnet_uri", help="BitTorrent v1 magnet:? URI.")
    p_fetch.add_argument("--output-dir", type=Path, required=True, help="Host output directory for promoted clean files.")
    p_fetch.add_argument("--allow-suspicious-siblings", action="store_true", help="Allow torrents containing suspicious executable siblings.")
    p_fetch.add_argument("--allow-bitmap-subs", action="store_true", help="Keep PGS/VobSub bitmap subtitle streams.")
    p_fetch.add_argument("--max-size", default=None, help="Maximum total/file size in bytes or units (e.g. 20GiB).")
    p_fetch.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES, help="Maximum number of selected media files.")
    p_fetch.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Stage 1b/Stage 2 timeout in seconds.")
    p_fetch.add_argument("--metadata-timeout", type=int, default=DEFAULT_METADATA_TIMEOUT_SECONDS, help="Stage 1a metadata timeout in seconds.")
    p_fetch.add_argument("--keep-quarantine-on-fail", action="store_true", help="Retain mode-0700 job_dir on failure for inspection.")
    p_fetch.add_argument("--name", dest="output_name", default=None, help="Dedicated subfolder name inside --output-dir (defaults to sanitized torrent name).")
    p_fetch.add_argument("-y", "--yes", action="store_true", help="Skip interactive confirmation prompt after Stage 1a preflight.")
    p_fetch.add_argument("--progress", action="store_true", help="Render live progress to stderr.")
    p_fetch.add_argument("--sandbox-bin", default=None, help="Explicit path or name of the agent-sandbox binary.")
    p_fetch.add_argument("--work-root", type=Path, default=None, help="Override quarantine job working directory root.")
    p_fetch.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_local = sub.add_parser("verify-local", help="Copy local .mkv/.srt files without mutation, run CDR + audit, and promote.")
    p_local.add_argument("input_path", type=Path, help="Local .mkv/.srt file or directory.")
    p_local.add_argument("--output-dir", type=Path, required=True, help="Host output directory for promoted clean files.")
    p_local.add_argument("--allow-bitmap-subs", action="store_true", help="Keep PGS/VobSub bitmap subtitle streams.")
    p_local.add_argument("--max-size", default=None, help="Maximum total/file size in bytes or units (e.g. 20GiB).")
    p_local.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES, help="Maximum number of local media files.")
    p_local.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Stage 2 timeout in seconds.")
    p_local.add_argument("--keep-quarantine-on-fail", action="store_true", help="Retain mode-0700 job_dir on failure for inspection.")
    p_local.add_argument("--name", dest="output_name", default=None, help="Dedicated subfolder name inside --output-dir (defaults to sanitized input name).")
    p_local.add_argument("--progress", action="store_true", help="Render live progress to stderr.")
    p_local.add_argument("--sandbox-bin", default=None, help="Explicit path or name of the agent-sandbox binary.")
    p_local.add_argument("--work-root", type=Path, default=None, help="Override quarantine job working directory root.")
    p_local.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_inspect = sub.add_parser("inspect-torrent", help="Pure-stdlib bencode parse and preflight policy dry-run.")
    p_inspect.add_argument("torrent_file", type=Path, help="Path to local .torrent file.")
    p_inspect.add_argument("--allow-suspicious-siblings", action="store_true", help="Allow torrents containing suspicious executable siblings.")
    p_inspect.add_argument("--max-size", default=None, help="Maximum total/file size in bytes or units (e.g. 20GiB).")
    p_inspect.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES, help="Maximum number of selected media files.")
    p_inspect.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_verify = sub.add_parser("verify", help="Run live container security and CDR verification probes (Q1..Q5).")
    p_verify.add_argument("--sandbox-bin", default=None, help="Explicit path or name of the agent-sandbox binary.")
    p_verify.add_argument("--timeout", type=int, default=300, help="Per-probe timeout in seconds.")
    p_verify.add_argument("--live-magnet", default=None, help="Optional magnet:? URI for an additional live Stage 1 fetch probe.")
    p_verify.add_argument("--work-root", type=Path, default=None, help="Override temporary probe working directory root.")
    p_verify.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_status = sub.add_parser("status", help="Inspect active, paused, and historical quarantine jobs read-only.")
    p_status.add_argument("--job", dest="job_id", default=None, help="Show status for a single job ID.")
    p_status.add_argument("--all", dest="include_all", action="store_true", help="Include all historical jobs (default cap: 20).")
    p_status.add_argument("--work-root", type=Path, default=None, help="Override quarantine job working directory root.")
    p_status.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_pause = sub.add_parser("pause", help="Gracefully pause a Stage 1b download for later resume.")
    p_pause.add_argument("job_id", help="Target job ID to pause.")
    p_pause.add_argument("--work-root", type=Path, default=None, help="Override quarantine job working directory root.")
    p_pause.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_resume = sub.add_parser("resume", help="Re-verify and resume a paused or stale Stage 1b fetch job.")
    p_resume.add_argument("job_id", help="Target job ID to resume.")
    p_resume.add_argument("--timeout", type=int, default=None, help="Override Stage 1b/Stage 2 timeout in seconds.")
    p_resume.add_argument("--progress", action="store_true", help="Render live progress to stderr.")
    p_resume.add_argument("--keep-quarantine-on-fail", action="store_true", default=None, help="Retain mode-0700 job_dir on failure for inspection.")
    p_resume.add_argument("--sandbox-bin", default=None, help="Explicit path or name of the agent-sandbox binary.")
    p_resume.add_argument("--work-root", type=Path, default=None, help="Override quarantine job working directory root.")
    p_resume.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_cancel = sub.add_parser("cancel", help="Safely cancel a paused or stale job and remove its quarantine directory.")
    p_cancel.add_argument("job_id", help="Target job ID to cancel.")
    p_cancel.add_argument("--work-root", type=Path, default=None, help="Override quarantine job working directory root.")
    p_cancel.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    return parser


def _policy_from_args(ns: argparse.Namespace) -> PolicyConfig:
    max_bytes = parse_size_bytes(ns.max_size) if getattr(ns, "max_size", None) is not None else DEFAULT_MAX_TOTAL_BYTES
    max_files = _require_positive_int(getattr(ns, "max_files", DEFAULT_MAX_FILES), "max_files")
    timeout_s = _require_positive_int(getattr(ns, "timeout", DEFAULT_TIMEOUT_SECONDS), "timeout")
    meta_timeout_s = _require_positive_int(getattr(ns, "metadata_timeout", DEFAULT_METADATA_TIMEOUT_SECONDS), "metadata_timeout")
    return PolicyConfig(
        allow_suspicious_siblings=bool(getattr(ns, "allow_suspicious_siblings", False)),
        allow_bitmap_subs=bool(getattr(ns, "allow_bitmap_subs", False)),
        max_files=max_files,
        max_total_bytes=max_bytes,
        max_file_bytes=max_bytes,
        timeout_seconds=timeout_s,
        metadata_timeout_seconds=meta_timeout_s,
        keep_quarantine_on_fail=bool(getattr(ns, "keep_quarantine_on_fail", False)),
    )


def _emit_json(stream: TextIO, payload: Mapping[str, Any]) -> None:
    stream.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")


@contextmanager
def _sigterm_as_keyboard_interrupt() -> Iterator[None]:
    """Translate SIGTERM to KeyboardInterrupt on the main thread during fetch/resume."""
    sigterm = getattr(signal, "SIGTERM", None)
    if sigterm is None or threading.current_thread() is not threading.main_thread():
        yield
        return

    def _handle_sigterm(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    previous = signal.getsignal(sigterm)
    signal.signal(sigterm, _handle_sigterm)
    try:
        yield
    finally:
        signal.signal(sigterm, previous)


def _format_status_line(item: Mapping[str, Any]) -> str:
    stale = " (stale)" if item.get("stale") else ""
    resumable = str(bool(item.get("effective_resumable", False))).lower()
    return f"{item.get('job_id')}  {item.get('mode')}  {item.get('stage')}{stale}  resumable={resumable}\n"


def _emit_human_success(stream: TextIO, command: str, data: Mapping[str, Any]) -> None:
    if command == "build":
        stream.write(f"built {len(data.get('images', []))} images: {', '.join(data.get('images', []))}\n")
    elif command == "doctor":
        stream.write(format_doctor_report(data))
    elif command == "inspect-torrent":
        stream.write(
            f"preflight ok: infohash={data.get('infohash_hex')} mkv={data.get('mkv_count')} "
            f"srt={data.get('srt_count')} total_bytes={data.get('selected_total_bytes')}\n"
        )
    elif command in ("fetch", "verify-local", "resume"):
        promoted = data.get("promoted_paths", [])
        stream.write(f"{command} ok: job_id={data.get('job_id')} promoted={len(promoted)} report={data.get('report_path')}\n")
    elif command == "verify":
        stream.write(f"verify ok: {data.get('passed', 0)} passed, {data.get('failed', 0)} failed\n")
    elif command == "status":
        if "jobs" in data:
            jobs = data["jobs"]
            if not jobs:
                stream.write("no jobs found\n")
            else:
                for item in jobs:
                    stream.write(_format_status_line(item))
                if data.get("history_truncated"):
                    stream.write(f"... history truncated ({data.get('history_total')} total; pass --all to view all)\n")
        else:
            stream.write(_format_status_line(data))
    elif command == "pause":
        note = " (already paused)" if data.get("already_paused") else ""
        stream.write(f"pause ok: job_id={data.get('job_id')} stage={data.get('stage')}{note}\n")
    elif command == "cancel":
        removed = str(bool(data.get("removed_job_dir"))).lower()
        stream.write(f"cancel ok: job_id={data.get('job_id')} stage={data.get('stage')} removed_job_dir={removed}\n")


def _make_preflight_confirmer(inp: TextIO, err: TextIO, progress: ProgressReporterPort) -> Callable[[PreflightDecision, Path], bool]:
    try:
        is_tty = bool(inp.isatty())
    except (AttributeError, OSError, ValueError):
        is_tty = False

    def _confirm(decision: PreflightDecision, target_dir: Path) -> bool:
        if not is_tty:
            raise JobControlError(
                "interactive confirmation required (stdin is not a TTY); re-run with --yes to proceed",
                code="confirmation_required",
                details={"infohash_hex": decision.infohash_hex, "target_output_dir": str(target_dir)},
            )
        if isinstance(progress, StderrProgressRenderer):
            progress.flush_line()
        err.write(format_preflight_summary(decision, target_output_dir=str(target_dir)))
        err.write("Proceed with download? [y/N]: ")
        err.flush()
        return inp.readline().strip().lower() in {"y", "yes"}

    return _confirm


def _detect_raw_command(argv: Sequence[str]) -> str:
    known = {"build", "doctor", "fetch", "verify-local", "inspect-torrent", "verify", "status", "pause", "resume", "cancel"}
    for token in argv:
        if token in known:
            return token
    return "cli"


def main(
    argv: Sequence[str] | None = None,
    *,
    network_plane: NetworkPlanePort | None = None,
    downloader: DownloaderRuntimePort | None = None,
    sandbox: SandboxVerifierPort | None = None,
    clock: ClockPort | None = None,
    id_generator: IdGeneratorPort | None = None,
    state_store: JobStateStorePort | None = None,
    container_control: ContainerControlPort | None = None,
    progress_reporter: ProgressReporterPort | None = None,
    process_runner: ProcessRunnerPort | None = None,
    repo_root: Path | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    stdin: TextIO | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    """CLI entry point returning ``0`` on success and ``2`` on any failure."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    inp = sys.stdin if stdin is None else stdin
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    want_json = "--json" in raw_argv
    command_hint = _detect_raw_command(raw_argv)

    parser = build_parser()
    try:
        ns = parser.parse_args(raw_argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2
    except TorrentQuarantineError as exc:
        if want_json:
            _emit_json(out, {"schema_version": SCHEMA_VERSION, "ok": False, "command": command_hint, "error": exc.to_dict()})
        else:
            err.write(f"error [{exc.code}]: {exc.message}\n")
        return 2

    command = str(ns.command)
    use_json = bool(getattr(ns, "json", False))
    runner: ProcessRunnerPort = SubprocessRunner() if process_runner is None else process_runner
    eff_clock: ClockPort = SystemClock() if clock is None else clock
    eff_id_gen: IdGeneratorPort = UuidIdGenerator() if id_generator is None else id_generator
    eff_net: NetworkPlanePort = PodmanNetguardAdapter(runner, clock=eff_clock) if network_plane is None else network_plane
    eff_dl: DownloaderRuntimePort = PodmanAria2Adapter(runner, clock=eff_clock) if downloader is None else downloader
    eff_sandbox: SandboxVerifierPort = (
        AgentSandboxCliAdapter(runner, sandbox_bin=getattr(ns, "sandbox_bin", None), env=env) if sandbox is None else sandbox
    )
    eff_repo_root = default_repo_root() if repo_root is None else repo_root
    eff_work_root = getattr(ns, "work_root", None) or default_work_root(env)
    eff_state_store: JobStateStorePort = FileJobStateStore(eff_work_root) if state_store is None else state_store
    eff_container_control: ContainerControlPort = PodmanContainerController(runner) if container_control is None else container_control
    eff_progress: ProgressReporterPort = (
        progress_reporter
        if progress_reporter is not None
        else (StderrProgressRenderer(stream=err, clock=eff_clock) if bool(getattr(ns, "progress", False)) else NullProgressReporter())
    )

    try:
        if command == "build":
            with resolve_build_context(repo_root) as ctx_root:
                images = eff_dl.build_images(ctx_root)
            data: dict[str, Any] = {"images": list(images)}
        elif command == "doctor":
            report = run_doctor(runner, sandbox_bin=ns.sandbox_bin, env=env)
            if not report["ok"]:
                if use_json:
                    raise TorrentQuarantineError("environment checks failed", code="doctor_checks_failed", details=report)
                err.write(format_doctor_report(report))
                return 2
            data = report
        elif command == "inspect-torrent":
            policy = _policy_from_args(ns)
            decision = inspect_torrent(ns.torrent_file, policy=policy)
            data = decision.to_dict()
        elif command == "fetch":
            policy = _policy_from_args(ns)
            confirmer = None if bool(ns.yes) else _make_preflight_confirmer(inp, err, eff_progress)
            with _sigterm_as_keyboard_interrupt():
                result = fetch_magnet(
                    ns.magnet_uri,
                    ns.output_dir,
                    work_root=eff_work_root,
                    network_plane=eff_net,
                    downloader=eff_dl,
                    sandbox=eff_sandbox,
                    clock=eff_clock,
                    id_generator=eff_id_gen,
                    policy=policy,
                    state_store=eff_state_store,
                    progress_reporter=eff_progress,
                    output_name=ns.output_name,
                    confirm_preflight=confirmer,
                )
            data = result.to_dict()
        elif command == "verify-local":
            policy = _policy_from_args(ns)
            result = verify_local(
                ns.input_path,
                ns.output_dir,
                work_root=eff_work_root,
                sandbox=eff_sandbox,
                clock=eff_clock,
                id_generator=eff_id_gen,
                policy=policy,
                state_store=eff_state_store,
                progress_reporter=eff_progress,
                output_name=ns.output_name,
            )
            data = result.to_dict()
        elif command == "verify":
            policy = _policy_from_args(ns)
            suite = run_verify_suite(
                work_root=eff_work_root,
                network_plane=eff_net,
                downloader=eff_dl,
                sandbox=eff_sandbox,
                clock=eff_clock,
                id_generator=eff_id_gen,
                policy=policy,
                live_magnet=ns.live_magnet,
            )
            suite_dict = suite.to_dict()
            if not suite.ok:
                raise TorrentQuarantineError(
                    f"verification suite failed ({suite.passed} passed, {suite.failed} failed)",
                    code="verify_probes_failed",
                    details=suite_dict,
                )
            data = suite_dict
        elif command == "status":
            if ns.job_id is not None:
                data = get_job_status(eff_state_store, ns.job_id).to_dict()
            else:
                data = list_jobs_status(eff_state_store, include_all=bool(ns.include_all)).to_dict()
        elif command == "pause":
            data = pause_job(
                ns.job_id, state_store=eff_state_store, container_control=eff_container_control, clock=eff_clock
            ).to_dict()
        elif command == "resume":
            timeout_override = _require_positive_int(ns.timeout, "timeout") if ns.timeout is not None else None
            with _sigterm_as_keyboard_interrupt():
                result = resume_job(
                    ns.job_id,
                    state_store=eff_state_store,
                    container_control=eff_container_control,
                    network_plane=eff_net,
                    downloader=eff_dl,
                    sandbox=eff_sandbox,
                    clock=eff_clock,
                    progress_reporter=eff_progress,
                    timeout_seconds=timeout_override,
                    keep_quarantine_on_fail=ns.keep_quarantine_on_fail,
                )
            data = result.to_dict()
        elif command == "cancel":
            data = cancel_job(
                ns.job_id, state_store=eff_state_store, container_control=eff_container_control, clock=eff_clock
            ).to_dict()
        else:
            raise TorrentQuarantineError(f"unknown command: {command}", code="cli_usage_error")
    except TorrentQuarantineError as exc:
        if use_json:
            _emit_json(out, {"schema_version": SCHEMA_VERSION, "ok": False, "command": command, "error": exc.to_dict()})
        else:
            err.write(f"error [{exc.code}]: {exc.message}\n")
        return 2
    except KeyboardInterrupt:
        error_payload = {"code": "job_interrupted", "message": "job interrupted by signal", "details": {}}
        if use_json:
            _emit_json(out, {"schema_version": SCHEMA_VERSION, "ok": False, "command": command, "error": error_payload})
        else:
            err.write("error [job_interrupted]: job interrupted by signal\n")
        return 2
    except OSError as exc:
        error_payload = {"code": "io_error", "message": str(exc), "details": {}}
        if use_json:
            _emit_json(out, {"schema_version": SCHEMA_VERSION, "ok": False, "command": command, "error": error_payload})
        else:
            err.write(f"error [io_error]: {exc}\n")
        return 2

    if use_json:
        _emit_json(out, {"schema_version": SCHEMA_VERSION, "ok": True, "command": command, "data": data})
    else:
        _emit_human_success(out, command, data)
    return 0
