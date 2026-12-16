"""Host-side filesystem hygiene, integrity verification, sandbox policy, and atomic promotion."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from torrent_quarantine.domain.errors import PathSecurityError, PromotionError, SandboxError
from torrent_quarantine.domain.media_policy import has_ebml_magic
from torrent_quarantine.domain.models import PolicyConfig, QuarantineReport
from torrent_quarantine.domain.paths import (
    contains_bidi_control,
    contains_control_chars,
    validate_path_segment,
    validate_relative_path_segments,
)

DEFAULT_CHUNK_BYTES = 1024 * 1024
DEFAULT_MAX_WORKER_STRING_LENGTH = 256
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_SAFE_JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_FLAT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,179}$")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


@dataclass(frozen=True)
class PromotionItem:
    """Verified clean file staged for atomic non-clobbering promotion."""

    source_path: Path
    promoted_filename: str


@dataclass(frozen=True)
class PromotionResult:
    """Paths written to the host output directory on successful promotion."""

    promoted_paths: tuple[Path, ...]
    report_path: Path


def _lstat_or_raise(path: Path) -> os.stat_result:
    try:
        return os.lstat(path)
    except FileNotFoundError as exc:
        raise PathSecurityError(f"path does not exist: {path.name}", code="path_not_found") from exc
    except OSError as exc:
        raise PathSecurityError(f"unable to stat '{path.name}': {exc}", code="path_stat_failed") from exc


def _assert_not_symlink_dir(path: Path) -> os.stat_result:
    st = _lstat_or_raise(path)
    if stat.S_ISLNK(st.st_mode):
        raise PathSecurityError(f"symlink directory is forbidden: {path.name}", code="path_symlink_forbidden")
    if not stat.S_ISDIR(st.st_mode):
        raise PathSecurityError(f"expected directory, found non-directory: {path.name}", code="path_not_directory")
    return st


def lstat_regular_file(path: Path) -> os.stat_result:
    """Verify via ``os.lstat`` that ``path`` is a regular file (not symlink, FIFO, or device)."""
    st = _lstat_or_raise(path)
    if stat.S_ISLNK(st.st_mode):
        raise PathSecurityError(f"symlink file is forbidden: {path.name}", code="path_symlink_forbidden")
    if not stat.S_ISREG(st.st_mode):
        raise PathSecurityError(f"non-regular file is forbidden: {path.name}", code="path_not_regular_file")
    return st


def verify_regular_file_no_symlinks(
    root_dir: Path,
    rel_path: str | Sequence[str],
) -> tuple[Path, os.stat_result]:
    """Walk ``rel_path`` under ``root_dir`` via segment-by-segment ``os.lstat``.

    Rejects symlinks, FIFOs, sockets, devices, or traversal segments at both
    intermediate directories and the leaf file.
    """
    _assert_not_symlink_dir(root_dir)
    if isinstance(rel_path, str):
        if rel_path.startswith(("/", "\\")):
            raise PathSecurityError("relative path must not be absolute", code="path_separator_forbidden")
        segments = rel_path.split("/")
    else:
        segments = list(rel_path)
    validate_relative_path_segments(segments)

    current = root_dir
    for seg in segments[:-1]:
        current = current / seg
        _assert_not_symlink_dir(current)
    leaf = current / segments[-1]
    return leaf, lstat_regular_file(leaf)


def walk_regular_files_no_symlinks(root_dir: Path) -> list[tuple[str, Path, os.stat_result]]:
    """Recursively walk ``root_dir`` without following symlinks; reject symlinks/FIFOs/devices."""
    _assert_not_symlink_dir(root_dir)
    found: list[tuple[str, Path, os.stat_result]] = []

    def _visit(current_dir: Path, prefix: tuple[str, ...]) -> None:
        try:
            with os.scandir(current_dir) as it:
                entries = sorted(it, key=lambda entry: entry.name)
        except OSError as exc:
            raise PathSecurityError(f"unable to list '{current_dir.name}': {exc}", code="path_list_failed") from exc
        for entry in entries:
            child = current_dir / entry.name
            st = _lstat_or_raise(child)
            if stat.S_ISLNK(st.st_mode):
                raise PathSecurityError(f"symlink forbidden during walk: {entry.name}", code="path_symlink_forbidden")
            rel_parts = (*prefix, entry.name)
            if stat.S_ISDIR(st.st_mode):
                _visit(child, rel_parts)
            elif stat.S_ISREG(st.st_mode):
                found.append(("/".join(rel_parts), child, st))
            else:
                raise PathSecurityError(f"special file forbidden during walk: {entry.name}", code="path_not_regular_file")

    _visit(root_dir, ())
    return found


def _open_regular_readonly(path: Path) -> int:
    lstat_regular_file(path)
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW)
    except OSError as exc:
        raise PathSecurityError(f"unable to open regular file '{path.name}': {exc}", code="path_open_failed") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise PathSecurityError(f"file descriptor is not a regular file: {path.name}", code="path_not_regular_file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(data):
        written += os.write(fd, view[written:])


def compute_file_sha256(path: Path, *, chunk_size: int = DEFAULT_CHUNK_BYTES) -> tuple[str, int]:
    """Stream-hash a regular file (``O_NOFOLLOW``) and return ``(sha256_hex, size_bytes)``."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    fd = _open_regular_readonly(path)
    hasher = hashlib.sha256()
    total = 0
    try:
        while chunk := os.read(fd, chunk_size):
            hasher.update(chunk)
            total += len(chunk)
    finally:
        os.close(fd)
    return hasher.hexdigest(), total


def snapshot_directory_hashes(directory: Path) -> dict[str, tuple[str, int]]:
    """Record ``{rel_path: (sha256_hex, size_bytes)}`` for every regular file in ``directory``."""
    return {rel: compute_file_sha256(path) for rel, path, _ in walk_regular_files_no_symlinks(directory)}


def verify_file_sha256(path: Path, expected_sha256: str, expected_size: int | None = None) -> None:
    """Re-hash ``path`` and fail closed if its digest or byte length changed."""
    actual_sha256, actual_size = compute_file_sha256(path)
    if actual_sha256 != expected_sha256 or (expected_size is not None and actual_size != expected_size):
        raise PromotionError(
            f"raw input integrity mismatch for '{path.name}'",
            code="raw_input_tampered",
            details={"filename": path.name, "expected_sha256": expected_sha256, "actual_sha256": actual_sha256},
        )


def verify_directory_hashes(directory: Path, expected: Mapping[str, tuple[str, int]]) -> None:
    """Re-verify every file in ``directory`` against a pre-sandbox SHA-256 snapshot."""
    actual = snapshot_directory_hashes(directory)
    expected_keys, actual_keys = set(expected), set(actual)
    if actual_keys != expected_keys:
        raise PromotionError(
            "raw input directory contents changed during sandbox execution",
            code="raw_input_tampered",
            details={"missing": sorted(expected_keys - actual_keys), "unexpected": sorted(actual_keys - expected_keys)},
        )
    for rel_path in sorted(expected_keys):
        if actual[rel_path] != expected[rel_path]:
            raise PromotionError(
                f"raw input file was mutated during sandbox execution: {rel_path}",
                code="raw_input_tampered",
                details={"rel_path": rel_path, "expected_sha256": expected[rel_path][0], "actual_sha256": actual[rel_path][0]},
            )


def _validate_toml_scalar(value: str, field_name: str) -> str:
    if not value or contains_control_chars(value) or '"' in value or "\\" in value:
        raise SandboxError(f"unsafe policy value for '{field_name}'", code="sandbox_policy_invalid")
    return value


def render_sandbox_policy_toml(policy: PolicyConfig) -> str:
    """Render the exact host-trusted ``policy.toml`` for offline Stage 2 ``agent-sandbox``."""
    image = _validate_toml_scalar(policy.verifier_image, "verifier_image")
    memory = _validate_toml_scalar(policy.verifier_memory, "verifier_memory")
    cpus_raw = _validate_toml_scalar(policy.verifier_cpus, "verifier_cpus")
    try:
        cpus_val = float(cpus_raw)
    except ValueError as exc:
        raise SandboxError(f"verifier_cpus must be a positive number: {cpus_raw!r}", code="sandbox_policy_invalid") from exc
    if not (0.0 < cpus_val <= 64.0):
        raise SandboxError("verifier_cpus out of range (0.0, 64.0]", code="sandbox_policy_invalid")
    if not isinstance(policy.verifier_pids_limit, int) or policy.verifier_pids_limit <= 0:
        raise SandboxError("verifier_pids_limit must be a positive integer", code="sandbox_policy_invalid")
    body = (
        "schema_version = 1\n\n"
        "[runtime]\n"
        f'workload_image = "{image}"\n'
        'proxy_image = "agent-sandbox-proxy:v0.1"\n\n'
        "[resources]\n"
        f'memory = "{memory}"\n'
        f"cpus = {cpus_val}\n"
        f"pids_limit = {policy.verifier_pids_limit}\n\n"
        "[network]\n"
        'mode = "none"\n'
        "allow_domains = []\n"
        "allow_http_port_80 = false\n\n"
        "[env]\n"
        "allow_vars = []\n\n"
        "[secrets]\n"
        "mask_env_files = true\n"
    )
    tomllib.loads(body)
    return body


def _is_inside_dir(candidate: Path, directory: Path) -> bool:
    for fn in (os.path.abspath, os.path.realpath):
        cand, base = Path(fn(candidate)), Path(fn(directory))
        if cand == base or cand.is_relative_to(base):
            return True
    return False


def write_sandbox_policy_toml(policy_path: Path, stage_dirs: Path | Sequence[Path], policy: PolicyConfig) -> Path:
    """Write ``policy.toml`` with mode ``0600`` strictly outside any mounted Stage 2 workspace."""
    dirs = (stage_dirs,) if isinstance(stage_dirs, Path) else tuple(stage_dirs)
    for stage_dir in dirs:
        if _is_inside_dir(policy_path, stage_dir):
            raise SandboxError("sandbox policy.toml must not reside inside a mounted stage directory", code="policy_inside_stage_dir")
    if policy_path.parent.exists():
        _assert_not_symlink_dir(policy_path.parent)
    else:
        policy_path.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(policy_path):
        st_existing = os.lstat(policy_path)
        if stat.S_ISLNK(st_existing.st_mode) or not stat.S_ISREG(st_existing.st_mode):
            raise SandboxError("policy.toml target must not be a symlink or special file", code="policy_invalid_target")

    body_bytes = render_sandbox_policy_toml(policy).encode("utf-8")
    try:
        fd = os.open(policy_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _O_NOFOLLOW, 0o600)
    except OSError as exc:
        raise SandboxError(f"failed to open policy.toml: {exc}", code="policy_write_failed") from exc
    try:
        os.fchmod(fd, 0o600)
        _write_all_fd(fd, body_bytes)
        os.fsync(fd)
    finally:
        os.close(fd)

    st = os.lstat(policy_path)
    if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600:
        raise SandboxError("policy.toml post-write mode verification failed", code="policy_mode_invalid")
    return policy_path


def _unlink_ignore_missing(path: Path) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        return


def safe_rmtree(path: Path) -> None:
    """Chmod-walking recursive removal recovering from ``0000``/``0555`` attacker directories.

    Never follows symlinks so attacker symlinks cannot chmod or delete host targets.
    """
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        _unlink_ignore_missing(path)
        return

    def _remove_dir(current: Path) -> None:
        try:
            os.chmod(current, 0o700)
            with os.scandir(current) as it:
                entries = list(it)
        except FileNotFoundError:
            return
        for entry in entries:
            child = current / entry.name
            try:
                child_st = os.lstat(child)
            except FileNotFoundError:
                continue
            if stat.S_ISDIR(child_st.st_mode) and not stat.S_ISLNK(child_st.st_mode):
                _remove_dir(child)
            else:
                _unlink_ignore_missing(child)
        try:
            os.rmdir(current)
        except FileNotFoundError:
            return

    _remove_dir(path)


def sanitize_worker_string(value: str, *, max_length: int = DEFAULT_MAX_WORKER_STRING_LENGTH) -> str:
    """Strip ANSI escape sequences, control characters, and Unicode BiDi overrides."""
    cleaned = _ANSI_ESCAPE_RE.sub("", value)
    kept = [ch for ch in cleaned if not (contains_control_chars(ch) or contains_bidi_control(ch))]
    return "".join(kept[:max_length])


def sanitize_worker_strings(values: Sequence[str], *, max_length: int = DEFAULT_MAX_WORKER_STRING_LENGTH) -> tuple[str, ...]:
    """Sanitize a sequence of untrusted worker JSON strings."""
    return tuple(sanitize_worker_string(v, max_length=max_length) for v in values)


def validate_mkv_staging_dir(staging_dir: Path, expected_filenames: Sequence[str], *, max_file_bytes: int) -> dict[str, tuple[Path, int]]:
    """Validate Stage 2a ``staging/`` contains only expected regular EBML ``.mkv`` files."""
    if max_file_bytes <= 0:
        raise PromotionError("max_file_bytes must be positive", code="staging_invalid_limit")
    try:
        _assert_not_symlink_dir(staging_dir)
    except PathSecurityError as exc:
        raise PromotionError(exc.message, code="staging_dir_invalid", details=exc.details) from exc

    expected_set = set(expected_filenames)
    for name in expected_filenames:
        try:
            validate_path_segment(name)
        except PathSecurityError as exc:
            raise PromotionError(f"invalid expected staging filename: {name}", code="staging_invalid_filename") from exc

    actual_entries: dict[str, tuple[Path, os.stat_result]] = {}
    with os.scandir(staging_dir) as it:
        for entry in sorted(it, key=lambda e: e.name):
            child = staging_dir / entry.name
            st = os.lstat(child)
            if stat.S_ISLNK(st.st_mode):
                raise PromotionError(f"symlink is forbidden in staging: {entry.name}", code="staging_symlink_forbidden")
            if not stat.S_ISREG(st.st_mode):
                raise PromotionError(f"non-regular entry in staging: {entry.name}", code="staging_unexpected_entry")
            actual_entries[entry.name] = (child, st)

    unexpected = sorted(set(actual_entries) - expected_set)
    if unexpected:
        raise PromotionError(f"unexpected file(s) in staging: {', '.join(unexpected)}", code="staging_unexpected_file", details={"unexpected": unexpected})
    missing = sorted(expected_set - set(actual_entries))
    if missing:
        raise PromotionError(f"missing expected file(s) in staging: {', '.join(missing)}", code="staging_missing_file", details={"missing": missing})

    validated: dict[str, tuple[Path, int]] = {}
    for name in expected_filenames:
        file_path, st = actual_entries[name]
        if st.st_size <= 0 or st.st_size > max_file_bytes:
            raise PromotionError(f"staged file '{name}' size {st.st_size} outside (0, {max_file_bytes}]", code="staging_invalid_size")
        fd = _open_regular_readonly(file_path)
        try:
            header = os.read(fd, 4)
        finally:
            os.close(fd)
        if not has_ebml_magic(header):
            raise PromotionError(f"staged MKV '{name}' lacks valid EBML magic", code="staging_invalid_ebml")
        validated[name] = (file_path, st.st_size)
    return validated


def _open_temp_0644(temp_path: Path) -> int:
    fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o644)
    os.fchmod(fd, 0o644)
    return fd


def _copy_to_temp_and_fsync(source_path: Path, temp_path: Path) -> None:
    src_fd = _open_regular_readonly(source_path)
    dst_fd: int | None = None
    try:
        dst_fd = _open_temp_0644(temp_path)
        while chunk := os.read(src_fd, DEFAULT_CHUNK_BYTES):
            _write_all_fd(dst_fd, chunk)
        os.fsync(dst_fd)
    finally:
        os.close(src_fd)
        if dst_fd is not None:
            os.close(dst_fd)


def _write_bytes_to_temp_and_fsync(payload: bytes, temp_path: Path) -> None:
    dst_fd = _open_temp_0644(temp_path)
    try:
        _write_all_fd(dst_fd, payload)
        os.fsync(dst_fd)
    finally:
        os.close(dst_fd)


def _rollback_paths(temps: Sequence[Path], finals: Sequence[Path]) -> None:
    for path in (*reversed(temps), *reversed(finals)):
        try:
            os.unlink(path)
        except OSError:
            continue


def _link_no_clobber(temp_path: Path, final_path: Path, filename: str) -> None:
    try:
        os.link(temp_path, final_path)
    except FileExistsError as exc:
        raise PromotionError(f"refusing to clobber existing output file: {filename}", code="promotion_target_exists", details={"filename": filename}) from exc


def _atomic_link_from_temp(
    temp_path: Path,
    final_path: Path,
    filename: str,
    active_temps: list[Path],
    linked_finals: list[Path],
) -> None:
    _link_no_clobber(temp_path, final_path, filename)
    linked_finals.append(final_path)
    os.unlink(temp_path)
    active_temps.remove(temp_path)


def promote_files_atomically(
    items: Sequence[PromotionItem],
    output_dir: Path,
    job_id: str,
    report: QuarantineReport,
) -> PromotionResult:
    """Atomically promote files (``temp + fsync + os.link``, ``0644``) and write report last."""
    if not _SAFE_JOB_ID_RE.match(job_id):
        raise PromotionError(f"invalid job_id for promotion: {job_id!r}", code="promotion_invalid_job_id")
    if not items:
        raise PromotionError("cannot promote an empty file batch", code="promotion_empty_batch")
    if output_dir.exists():
        try:
            _assert_not_symlink_dir(output_dir)
        except PathSecurityError as exc:
            raise PromotionError(exc.message, code="promotion_output_dir_invalid") from exc
    else:
        output_dir.mkdir(parents=True, exist_ok=True)

    report_filename = f"{job_id}.quarantine-report.json"
    seen_names: set[str] = {report_filename.casefold()}
    for item in items:
        if not _SAFE_FLAT_NAME_RE.match(item.promoted_filename):
            raise PromotionError(f"unsafe promoted filename: {item.promoted_filename!r}", code="promotion_invalid_filename")
        key = item.promoted_filename.casefold()
        if key in seen_names:
            raise PromotionError(f"duplicate promoted filename: {item.promoted_filename}", code="promotion_duplicate_filename")
        seen_names.add(key)

    active_temps: list[Path] = []
    linked_finals: list[Path] = []
    try:
        for idx, item in enumerate(items):
            temp_path = output_dir / f".tq-part-{job_id}-{idx}"
            active_temps.append(temp_path)
            _copy_to_temp_and_fsync(item.source_path, temp_path)
            _atomic_link_from_temp(temp_path, output_dir / item.promoted_filename, item.promoted_filename, active_temps, linked_finals)

        report_bytes = (json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n").encode("utf-8")
        report_temp = output_dir / f".tq-part-{job_id}-report"
        active_temps.append(report_temp)
        _write_bytes_to_temp_and_fsync(report_bytes, report_temp)
        _atomic_link_from_temp(report_temp, output_dir / report_filename, report_filename, active_temps, linked_finals)
    except PromotionError:
        _rollback_paths(active_temps, linked_finals)
        raise
    except (OSError, PathSecurityError) as exc:
        _rollback_paths(active_temps, linked_finals)
        raise PromotionError(f"atomic promotion failed: {exc}", code="promotion_io_failed") from exc

    return PromotionResult(promoted_paths=tuple(linked_finals[:-1]), report_path=linked_finals[-1])
