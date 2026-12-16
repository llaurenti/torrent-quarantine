"""In-container Stage 2a MKV CDR remuxer, Stage 2b post-CDR auditor, and fixture helper."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, TextIO

from torrent_quarantine.adapters.system_std import SubprocessRunner
from torrent_quarantine.domain.errors import MediaVerificationError
from torrent_quarantine.domain.media_policy import (
    build_decode_smoke_argv,
    parse_ffprobe_json,
    plan_mkv_cdr,
    validate_ebml_header,
    verify_post_cdr_probe,
)
from torrent_quarantine.domain.models import (
    DEFAULT_MAX_DURATION_SECONDS,
    DEFAULT_MAX_FILE_BYTES,
    SCHEMA_VERSION,
    MkvProbeResult,
    PolicyConfig,
)
from torrent_quarantine.ports.system import ProcessRunnerPort

DEFAULT_PROBE_TIMEOUT_SECONDS = 60.0
DEFAULT_SMOKE_TIMEOUT_SECONDS = 60.0
DEFAULT_REMUX_TIMEOUT_SECONDS = 1800.0
DEFAULT_FIXTURE_TIMEOUT_SECONDS = 120.0

WorkerMode = Literal["remux", "audit"]
FixtureKind = Literal["clean", "weaponized"]

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,179}$")
_SAMPLE_ASS = (
    "[Script Info]\nScriptType: v4.00+\nPlayResX: 160\nPlayResY: 120\n\n"
    "[V4+ Styles]\nFormat: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, "
    "OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, "
    "Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding\n"
    "Style: Default,Arial,12,&H00FFFFFF,&H000000FF,&H00000000,&H00000000,0,0,0,0,100,100,0,0,1,1,0,2,5,5,5,1\n\n"
    "[Events]\nFormat: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text\n"
    "Dialogue: 0,0:00:00.00,0:00:01.50,Default,,0,0,0,,Hello from ASS\n"
)
_SAMPLE_CHAPTERS = ";FFMETADATA1\n[CHAPTER]\nTIMEBASE=1/1000\nSTART=0\nEND=2000\ntitle=Intro\n"


@dataclass(frozen=True)
class WorkerManifest:
    """Validated Stage 2 worker manifest parsed from ``/workspace/manifest.json``."""

    schema_version: int
    job_id: str
    mode: WorkerMode
    files: tuple[str, ...]
    allow_bitmap_subs: bool = False
    max_duration_seconds: int = DEFAULT_MAX_DURATION_SECONDS
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES

    def to_policy_config(self) -> PolicyConfig:
        return PolicyConfig(
            allow_bitmap_subs=self.allow_bitmap_subs, max_duration_seconds=self.max_duration_seconds, max_file_bytes=self.max_file_bytes
        )


def _validate_flat_filename(name: Any) -> str:
    if not isinstance(name, str) or not _SAFE_FILENAME_RE.match(name) or name in {".", ".."}:
        raise MediaVerificationError(f"manifest contains unsafe filename: {name!r}", code="worker_invalid_manifest")
    return name


def _require_real_dir(path: Path, label: str) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise MediaVerificationError(f"{label} directory is missing or unreadable: {exc}", code="worker_workspace_invalid", details={"label": label}) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise MediaVerificationError(f"{label} must be a real non-symlink directory", code="worker_workspace_invalid", details={"label": label})


def _read_regular_prefix(path: Path, *, num_bytes: int) -> tuple[bytes, int]:
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise MediaVerificationError(f"MKV file does not exist: {path.name}", code="mkv_file_missing", details={"filename": path.name}) from exc
    except OSError as exc:
        raise MediaVerificationError(f"unable to stat MKV file '{path.name}': {exc}", code="mkv_stat_failed", details={"filename": path.name}) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise MediaVerificationError(f"MKV path must be a regular non-symlink file: {path.name}", code="mkv_not_regular_file", details={"filename": path.name})
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW)
    except OSError as exc:
        raise MediaVerificationError(f"unable to open MKV file '{path.name}': {exc}", code="mkv_open_failed", details={"filename": path.name}) from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise MediaVerificationError(f"MKV descriptor is not a regular file: {path.name}", code="mkv_not_regular_file", details={"filename": path.name})
        return os.read(fd, num_bytes), fst.st_size
    finally:
        os.close(fd)


def _unlink_if_exists(path: Path) -> None:
    try:
        os.unlink(path)
    except OSError:
        return


def _parse_positive_int(raw: Any, field: str, default: int) -> int:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
        raise MediaVerificationError(f"manifest policy.{field} must be a positive integer", code="worker_invalid_manifest", details={"field": field})
    return raw


def load_manifest(manifest_path: Path, *, expected_mode: str | None = None) -> WorkerManifest:
    """Read and strictly validate a Stage 2 ``manifest.json`` file."""
    try:
        st = os.lstat(manifest_path)
    except OSError as exc:
        raise MediaVerificationError(f"unable to stat manifest '{manifest_path.name}': {exc}", code="worker_invalid_manifest") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise MediaVerificationError("manifest must be a regular non-symlink file", code="worker_invalid_manifest")
    try:
        fd = os.open(manifest_path, os.O_RDONLY | _O_NOFOLLOW)
    except OSError as exc:
        raise MediaVerificationError(f"unable to open manifest: {exc}", code="worker_invalid_manifest") from exc
    try:
        raw_bytes = os.read(fd, 4 * 1024 * 1024)
    finally:
        os.close(fd)
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MediaVerificationError(f"manifest is not valid UTF-8 JSON: {exc}", code="worker_invalid_manifest") from exc
    if not isinstance(payload, Mapping):
        raise MediaVerificationError("manifest root must be a JSON object", code="worker_invalid_manifest")

    schema_version = payload.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != SCHEMA_VERSION:
        raise MediaVerificationError(f"unsupported manifest schema_version: {schema_version!r}", code="worker_invalid_manifest")
    job_id = payload.get("job_id")
    if not isinstance(job_id, str) or not job_id.strip():
        raise MediaVerificationError("manifest missing non-empty 'job_id'", code="worker_invalid_manifest")

    mode = payload.get("mode")
    if mode not in ("remux", "audit"):
        raise MediaVerificationError(f"unsupported manifest mode: {mode!r}", code="worker_invalid_manifest")
    if expected_mode is not None and mode != expected_mode:
        raise MediaVerificationError(
            f"manifest mode '{mode}' does not match CLI --mode '{expected_mode}'",
            code="worker_mode_mismatch",
            details={"manifest_mode": mode, "cli_mode": expected_mode},
        )

    raw_files = payload.get("files")
    if not isinstance(raw_files, list) or not raw_files:
        raise MediaVerificationError("manifest 'files' must be a non-empty list", code="worker_invalid_manifest")
    validated_files: list[str] = []
    seen: set[str] = set()
    for item in raw_files:
        safe_name = _validate_flat_filename(item)
        if safe_name in seen:
            raise MediaVerificationError(f"duplicate filename in manifest: {safe_name}", code="worker_invalid_manifest", details={"filename": safe_name})
        seen.add(safe_name)
        validated_files.append(safe_name)

    raw_policy = payload.get("policy") or {}
    if not isinstance(raw_policy, Mapping):
        raise MediaVerificationError("manifest 'policy' must be an object", code="worker_invalid_manifest")
    allow_bitmap = raw_policy.get("allow_bitmap_subs", False)
    if not isinstance(allow_bitmap, bool):
        raise MediaVerificationError("manifest policy.allow_bitmap_subs must be boolean", code="worker_invalid_manifest")

    return WorkerManifest(
        schema_version=SCHEMA_VERSION,
        job_id=job_id,
        mode=mode,
        files=tuple(validated_files),
        allow_bitmap_subs=allow_bitmap,
        max_duration_seconds=_parse_positive_int(raw_policy.get("max_duration_seconds"), "max_duration_seconds", DEFAULT_MAX_DURATION_SECONDS),
        max_file_bytes=_parse_positive_int(raw_policy.get("max_file_bytes"), "max_file_bytes", DEFAULT_MAX_FILE_BYTES),
    )


def build_ffprobe_argv(input_path: str) -> tuple[str, ...]:
    """Build deterministic ``ffprobe`` JSON probe argv."""
    return ("ffprobe", "-v", "error", "-show_format", "-show_streams", "-show_chapters", "-of", "json", input_path)


def probe_mkv_file(
    input_path: Path,
    runner: ProcessRunnerPort,
    *,
    max_file_bytes: int,
    probe_timeout_s: float = DEFAULT_PROBE_TIMEOUT_SECONDS,
) -> MkvProbeResult:
    """Validate EBML magic/size and run ``ffprobe`` to produce a parsed ``MkvProbeResult``."""
    header, size_bytes = _read_regular_prefix(input_path, num_bytes=16)
    validate_ebml_header(header, size_bytes=size_bytes, max_file_bytes=max_file_bytes)

    try:
        result = runner.run(build_ffprobe_argv(str(input_path)), timeout_s=probe_timeout_s)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise MediaVerificationError(f"ffprobe execution failed for '{input_path.name}': {exc}", code="ffprobe_exec_failed", details={"filename": input_path.name}) from exc
    if result.returncode != 0:
        raise MediaVerificationError(
            f"ffprobe exited {result.returncode} for '{input_path.name}': {result.stderr.strip()}",
            code="ffprobe_failed",
            details={"filename": input_path.name, "returncode": result.returncode, "stderr": result.stderr.strip()},
        )
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise MediaVerificationError(f"ffprobe returned invalid JSON for '{input_path.name}': {exc}", code="ffprobe_invalid_json", details={"filename": input_path.name}) from exc
    return parse_ffprobe_json(payload)


def _remux_single_mkv(
    filename: str, raw_dir: Path, staging_dir: Path, policy: PolicyConfig, runner: ProcessRunnerPort,
    *, probe_timeout_s: float, smoke_timeout_s: float, remux_timeout_s: float,
) -> dict[str, Any]:
    input_path, output_path = raw_dir / filename, staging_dir / filename
    if os.path.islink(output_path):
        raise MediaVerificationError(f"staging target must not be a symlink: {filename}", code="mkv_staging_symlink", details={"filename": filename})

    probe = probe_mkv_file(input_path, runner, max_file_bytes=policy.max_file_bytes, probe_timeout_s=probe_timeout_s)
    plan = plan_mkv_cdr(probe, input_name=str(input_path), output_name=str(output_path), policy=policy)

    for ts in plan.smoke_timestamps:
        try:
            smoke_res = runner.run(build_decode_smoke_argv(str(input_path), plan.primary_video_index, ts), timeout_s=smoke_timeout_s)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise MediaVerificationError(
                f"decode smoke test failed for '{filename}' at {ts}s: {exc}", code="mkv_decode_smoke_failed", details={"filename": filename, "timestamp": ts}
            ) from exc
        if smoke_res.returncode != 0:
            raise MediaVerificationError(
                f"decode smoke test exited {smoke_res.returncode} for '{filename}' at {ts}s: {smoke_res.stderr.strip()}",
                code="mkv_decode_smoke_failed",
                details={"filename": filename, "timestamp": ts, "returncode": smoke_res.returncode, "stderr": smoke_res.stderr.strip()},
            )

    try:
        remux_res = runner.run(plan.ffmpeg_args, timeout_s=remux_timeout_s)
    except (OSError, subprocess.TimeoutExpired) as exc:
        _unlink_if_exists(output_path)
        raise MediaVerificationError(f"CDR remux execution failed for '{filename}': {exc}", code="mkv_remux_failed", details={"filename": filename}) from exc
    if remux_res.returncode != 0:
        _unlink_if_exists(output_path)
        raise MediaVerificationError(
            f"CDR remux exited {remux_res.returncode} for '{filename}': {remux_res.stderr.strip()}",
            code="mkv_remux_failed",
            details={"filename": filename, "returncode": remux_res.returncode, "stderr": remux_res.stderr.strip()},
        )

    try:
        out_header, out_size = _read_regular_prefix(output_path, num_bytes=16)
        validate_ebml_header(out_header, size_bytes=out_size, max_file_bytes=policy.max_file_bytes)
        os.chmod(output_path, 0o644)
    except (MediaVerificationError, OSError) as exc:
        _unlink_if_exists(output_path)
        if isinstance(exc, MediaVerificationError):
            raise
        raise MediaVerificationError(f"failed to finalize staged MKV '{filename}': {exc}", code="mkv_remux_failed", details={"filename": filename}) from exc

    return {
        "ok": True,
        "stripped_streams": list(plan.stripped_streams),
        "converted_subtitles": list(plan.converted_subtitles),
        "decode_probes": list(plan.smoke_timestamps),
        "kept_stream_indices": list(plan.kept_stream_indices),
        "duration_seconds": probe.duration_seconds,
    }


def _build_worker_response(manifest: WorkerManifest, mode: WorkerMode, files_out: dict[str, Any], first_error: MediaVerificationError | None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "job_id": manifest.job_id,
        "mode": mode,
        "ok": first_error is None,
        "files": files_out,
    }
    if first_error is not None:
        result["error"] = first_error.to_dict()
    return result


def run_remux_mode(
    workspace: Path, manifest: WorkerManifest, runner: ProcessRunnerPort,
    *, probe_timeout_s: float = DEFAULT_PROBE_TIMEOUT_SECONDS, smoke_timeout_s: float = DEFAULT_SMOKE_TIMEOUT_SECONDS, remux_timeout_s: float = DEFAULT_REMUX_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Execute Stage 2a EBML check, ffprobe, 3-point decode smoke test, and lossless CDR remux."""
    raw_dir, staging_dir = workspace / "raw", workspace / "staging"
    _require_real_dir(raw_dir, "raw")
    _require_real_dir(staging_dir, "staging")

    policy = manifest.to_policy_config()
    files_out: dict[str, Any] = {}
    first_error: MediaVerificationError | None = None
    for filename in manifest.files:
        try:
            files_out[filename] = _remux_single_mkv(
                filename, raw_dir, staging_dir, policy, runner,
                probe_timeout_s=probe_timeout_s, smoke_timeout_s=smoke_timeout_s, remux_timeout_s=remux_timeout_s,
            )
        except MediaVerificationError as exc:
            if first_error is None:
                first_error = exc
            files_out[filename] = {"ok": False, "error": exc.to_dict()}
    return _build_worker_response(manifest, "remux", files_out, first_error)


def run_audit_mode(
    workspace: Path, manifest: WorkerManifest, runner: ProcessRunnerPort, *, probe_timeout_s: float = DEFAULT_PROBE_TIMEOUT_SECONDS
) -> dict[str, Any]:
    """Execute Stage 2b independent ffprobe + ``verify_post_cdr_probe`` audit."""
    raw_dir = workspace / "raw"
    _require_real_dir(raw_dir, "raw")

    policy = manifest.to_policy_config()
    files_out: dict[str, Any] = {}
    first_error: MediaVerificationError | None = None
    for filename in manifest.files:
        try:
            probe = probe_mkv_file(raw_dir / filename, runner, max_file_bytes=policy.max_file_bytes, probe_timeout_s=probe_timeout_s)
            verify_post_cdr_probe(probe, policy=policy)
            files_out[filename] = {
                "ok": True,
                "duration_seconds": probe.duration_seconds,
                "stream_count": len(probe.streams),
                "chapter_count": probe.chapter_count,
            }
        except MediaVerificationError as exc:
            if first_error is None:
                first_error = exc
            files_out[filename] = {"ok": False, "error": exc.to_dict()}
    return _build_worker_response(manifest, "audit", files_out, first_error)


def _run_fixture_ffmpeg(argv: Sequence[str], runner: ProcessRunnerPort, *, timeout_s: float, step: str) -> None:
    try:
        res = runner.run(argv, timeout_s=timeout_s)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise MediaVerificationError(f"fixture generation ({step}) failed: {exc}", code="fixture_generation_failed") from exc
    if res.returncode != 0:
        raise MediaVerificationError(
            f"fixture generation ({step}) exited {res.returncode}: {res.stderr.strip()}",
            code="fixture_generation_failed",
            details={"step": step, "returncode": res.returncode, "stderr": res.stderr.strip()},
        )


def generate_synthetic_fixture(
    kind: FixtureKind, output_path: Path, runner: ProcessRunnerPort, *, timeout_s: float = DEFAULT_FIXTURE_TIMEOUT_SECONDS
) -> dict[str, Any]:
    """Generate a synthetic ``clean`` or ``weaponized`` MKV fixture for Q3/Q4 live probes."""
    if kind not in ("clean", "weaponized"):
        raise MediaVerificationError(f"unsupported fixture kind: {kind!r}", code="fixture_invalid_kind")
    if os.path.islink(output_path):
        raise MediaVerificationError("fixture output path must not be a symlink", code="fixture_invalid_output")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    if kind == "clean":
        _run_fixture_ffmpeg(
            (
                "ffmpeg", "-v", "error", "-nostdin", "-y",
                "-f", "lavfi", "-i", "testsrc=duration=2:size=160x120:rate=10",
                "-f", "lavfi", "-i", "sine=frequency=440:duration=2",
                "-c:v", "mpeg4", "-c:a", "aac", "-f", "matroska", str(output_path),
            ),
            runner, timeout_s=timeout_s, step="clean",
        )
    else:
        with tempfile.TemporaryDirectory(prefix="tq-fixture-") as tmp:
            tmp_dir = Path(tmp)
            ass_path, font_path, chapters_path, cover_path = (
                tmp_dir / "sub.ass", tmp_dir / "font.ttf", tmp_dir / "chapters.txt", tmp_dir / "cover.jpg",
            )
            ass_path.write_text(_SAMPLE_ASS, encoding="utf-8")
            font_path.write_bytes(b"\x00\x01\x00\x00SYNTHETIC_TTF_FONT_PAYLOAD")
            chapters_path.write_text(_SAMPLE_CHAPTERS, encoding="utf-8")
            _run_fixture_ffmpeg(
                ("ffmpeg", "-v", "error", "-nostdin", "-y", "-f", "lavfi", "-i", "color=c=blue:s=64x64:d=1", "-frames:v", "1", str(cover_path)),
                runner, timeout_s=timeout_s, step="cover",
            )
            _run_fixture_ffmpeg(
                (
                    "ffmpeg", "-v", "error", "-nostdin", "-y",
                    "-f", "lavfi", "-i", "testsrc=duration=2:size=160x120:rate=10",
                    "-f", "lavfi", "-i", "sine=frequency=440:duration=2",
                    "-i", str(ass_path), "-i", str(chapters_path),
                    "-map", "0:v", "-map", "1:a", "-map", "2:s", "-map_chapters", "3",
                    "-c:v:0", "mpeg4", "-c:a", "aac", "-c:s", "ass",
                    "-attach", str(font_path),
                    "-metadata:s:t:0", "mimetype=application/x-truetype-font",
                    "-metadata:s:t:0", "filename=font.ttf",
                    "-attach", str(cover_path),
                    "-metadata:s:t:1", "mimetype=image/jpeg",
                    "-metadata:s:t:1", "filename=cover.jpg",
                    "-metadata", "title=EvilTitle", "-metadata", "comment=EvilComment", "-metadata:s:v:0", "title=EvilVideoTag",
                    "-f", "matroska", str(output_path),
                ),
                runner, timeout_s=timeout_s, step="weaponized",
            )

    header, size_bytes = _read_regular_prefix(output_path, num_bytes=16)
    validate_ebml_header(header, size_bytes=size_bytes)
    os.chmod(output_path, 0o644)
    return {"schema_version": SCHEMA_VERSION, "mode": "generate-fixture", "ok": True, "kind": kind, "output": str(output_path)}


def run_sandbox_probe(*, route_table_path: Path = Path("/proc/net/route"), readonly_probe_dir: Path = Path("/opt/tq")) -> dict[str, Any]:
    """Verify Stage 2 offline netns (no non-loopback routes) and read-only ``/opt/tq``."""
    routes: list[str] = []
    if route_table_path.is_file():
        for line in route_table_path.read_text(encoding="utf-8", errors="replace").splitlines()[1:]:
            parts = line.split()
            if parts and parts[0] != "lo":
                routes.append(parts[0])
    probe_file = readonly_probe_dir / ".tq-ro-probe"
    try:
        fd = os.open(probe_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError:
        ro = True
    else:
        os.close(fd)
        _unlink_if_exists(probe_file)
        ro = False
    return {"schema_version": SCHEMA_VERSION, "mode": "sandbox-probe", "ok": (not routes) and ro, "non_loopback_routes": routes, "opt_tq_readonly": ro}


def build_parser() -> argparse.ArgumentParser:
    """Build the Stage 2 verifier worker CLI argument parser."""
    parser = argparse.ArgumentParser(prog="verifier_worker", description="Stage 2 offline MKV CDR and audit worker")
    parser.add_argument("--mode", required=True, choices=("remux", "audit", "generate-fixture", "sandbox-probe"))
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--kind", choices=("clean", "weaponized"), default=None)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--probe-timeout", type=float, default=DEFAULT_PROBE_TIMEOUT_SECONDS)
    parser.add_argument("--smoke-timeout", type=float, default=DEFAULT_SMOKE_TIMEOUT_SECONDS)
    parser.add_argument("--remux-timeout", type=float, default=DEFAULT_REMUX_TIMEOUT_SECONDS)
    return parser


def main(
    argv: Sequence[str] | None = None, *, runner: ProcessRunnerPort | None = None, stdout: TextIO | None = None, stderr: TextIO | None = None
) -> int:
    """Run the Stage 2 worker CLI and emit structured JSON to stdout."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    proc_runner = SubprocessRunner() if runner is None else runner

    try:
        ns = build_parser().parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        if ns.mode == "sandbox-probe":
            payload = run_sandbox_probe()
        elif ns.mode == "generate-fixture":
            if ns.kind is None or ns.output is None:
                raise MediaVerificationError("--kind and --output are required for --mode generate-fixture", code="worker_invalid_args")
            payload = generate_synthetic_fixture(ns.kind, ns.output, proc_runner)
        else:
            if ns.manifest is None:
                raise MediaVerificationError("--manifest is required for --mode remux and --mode audit", code="worker_invalid_args")
            manifest = load_manifest(ns.manifest, expected_mode=ns.mode)
            if ns.mode == "remux":
                payload = run_remux_mode(
                    ns.manifest.parent, manifest, proc_runner,
                    probe_timeout_s=ns.probe_timeout, smoke_timeout_s=ns.smoke_timeout, remux_timeout_s=ns.remux_timeout,
                )
            else:
                payload = run_audit_mode(ns.manifest.parent, manifest, proc_runner, probe_timeout_s=ns.probe_timeout)
    except MediaVerificationError as exc:
        err.write(json.dumps({"ok": False, "error": exc.to_dict()}, sort_keys=True) + "\n")
        return 2

    out.write(json.dumps(payload, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
