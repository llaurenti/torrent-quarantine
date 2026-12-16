"""Host filesystem adapter for atomic job state, history ledger, pause flags, and flock locks."""

from __future__ import annotations

import errno
import fcntl
import json
import os
import secrets
import stat
from pathlib import Path

from torrent_quarantine.domain.errors import JobControlError, JobStateError, PathSecurityError
from torrent_quarantine.domain.job_state import JobState, validate_job_id
from torrent_quarantine.ports.state import JobLockHandle

MAX_STATE_FILE_BYTES = 1024 * 1024
STATE_FILENAME = "state.json"
LOCK_FILENAME = ".lock"
PAUSE_FLAG_FILENAME = ".pause-requested"
HISTORY_DIRNAME = "history"
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def _lstat_checked(path: Path, *, allow_missing: bool = False) -> os.stat_result | None:
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        if allow_missing:
            return None
        raise PathSecurityError(f"path does not exist: {path.name}", code="path_not_found") from exc
    except OSError as exc:
        raise PathSecurityError(f"unable to stat '{path.name}': {exc}", code="path_stat_failed") from exc
    if stat.S_ISLNK(st.st_mode):
        raise PathSecurityError(f"symlink is forbidden: {path.name}", code="path_symlink_forbidden")
    return st


def _check_dir_no_symlink(path: Path, *, allow_missing: bool) -> bool:
    st = _lstat_checked(path, allow_missing=allow_missing)
    if st is None:
        return False
    if not stat.S_ISDIR(st.st_mode):
        raise PathSecurityError(f"expected directory, found non-directory: {path.name}", code="path_not_directory")
    return True


def _ensure_private_dir(path: Path) -> None:
    if _check_dir_no_symlink(path, allow_missing=True):
        return
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        _check_dir_no_symlink(path, allow_missing=False)
        return
    except OSError as exc:
        raise JobStateError(f"unable to create directory '{path.name}': {exc}", code="state_dir_create_failed") from exc
    os.chmod(path, 0o700)


def _lstat_regular_or_missing(path: Path) -> bool:
    st = _lstat_checked(path, allow_missing=True)
    if st is None:
        return False
    if not stat.S_ISREG(st.st_mode):
        raise PathSecurityError(f"non-regular file is forbidden: {path.name}", code="path_not_regular_file")
    return True


def _atomic_write_bytes(target: Path, payload: bytes) -> Path:
    _check_dir_no_symlink(target.parent, allow_missing=False)
    _lstat_regular_or_missing(target)
    tmp_path = target.parent / f".{target.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    fd, replaced = -1, False
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o600)
        os.fchmod(fd, 0o600)
        view, written = memoryview(payload), 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while persisting state file")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, target)
        replaced = True
        return target
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PathSecurityError(f"symlink rejected writing '{target.name}'", code="path_symlink_forbidden") from exc
        raise JobStateError(f"failed atomic write for '{target.name}': {exc}", code="state_write_failed") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        if not replaced:
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass


def _read_state_file(path: Path, *, expected_job_id: str | None = None) -> JobState:
    st = _lstat_checked(path)
    assert st is not None
    if not stat.S_ISREG(st.st_mode):
        raise PathSecurityError(f"non-regular file is forbidden: {path.name}", code="path_not_regular_file")
    if st.st_size > MAX_STATE_FILE_BYTES:
        raise JobStateError(f"state file '{path.name}' exceeds {MAX_STATE_FILE_BYTES} bytes", code="state_file_too_large")
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PathSecurityError(f"symlink rejected reading '{path.name}'", code="path_symlink_forbidden") from exc
        raise JobStateError(f"unable to open state file '{path.name}': {exc}", code="state_read_failed") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise PathSecurityError(f"non-regular file is forbidden: {path.name}", code="path_not_regular_file")
        if fst.st_size > MAX_STATE_FILE_BYTES:
            raise JobStateError(f"state file '{path.name}' exceeds {MAX_STATE_FILE_BYTES} bytes", code="state_file_too_large")
        chunks, total = [], 0
        while chunk := os.read(fd, 65536):
            total += len(chunk)
            if total > MAX_STATE_FILE_BYTES:
                raise JobStateError(f"state file '{path.name}' exceeds {MAX_STATE_FILE_BYTES} bytes", code="state_file_too_large")
            chunks.append(chunk)
    finally:
        os.close(fd)
    try:
        data = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JobStateError(f"invalid JSON in '{path.name}': {exc}", code="invalid_job_state") from exc
    state = JobState.from_dict(data)
    if expected_job_id is not None and state.job_id != expected_job_id:
        raise JobStateError(f"state file job_id '{state.job_id}' != '{expected_job_id}'", code="job_id_mismatch")
    return state


class _FlockJobLockHandle:
    """Concrete kernel flock handle returned by FileJobStateStore.acquire_job_lock."""

    def __init__(self, *, job_id: str, fd: int) -> None:
        self._job_id = job_id
        self._fd: int | None = fd

    @property
    def job_id(self) -> str:
        return self._job_id

    def release(self) -> None:
        fd = self._fd
        if fd is None:
            return
        self._fd = None
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def __enter__(self) -> JobLockHandle:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.release()


class FileJobStateStore:
    """Host-owned atomic filesystem state store implementing JobStateStorePort."""

    def __init__(self, work_root: Path) -> None:
        self._work_root = Path(work_root)

    @property
    def work_root(self) -> Path:
        return self._work_root

    def job_dir(self, job_id: str) -> Path:
        validated = validate_job_id(job_id)
        candidate = self._work_root / validated
        if candidate.parent != self._work_root:
            raise PathSecurityError("job directory escapes work_root", code="path_escape")
        return candidate

    def _existing_job_dir(self, job_id: str) -> Path | None:
        jdir = self.job_dir(job_id)
        if not _check_dir_no_symlink(self._work_root, allow_missing=True):
            return None
        return jdir if _check_dir_no_symlink(jdir, allow_missing=True) else None

    def _ensure_job_dir(self, job_id: str) -> Path:
        jdir = self.job_dir(job_id)
        _ensure_private_dir(self._work_root)
        _ensure_private_dir(jdir)
        return jdir

    def _encode_state(self, state: JobState) -> bytes:
        validate_job_id(state.job_id)
        payload = (json.dumps(state.to_dict(), indent=2) + "\n").encode("utf-8")
        if len(payload) > MAX_STATE_FILE_BYTES:
            raise JobStateError("serialized state exceeds 1 MiB limit", code="state_file_too_large")
        return payload

    def write_active_state(self, state: JobState) -> Path:
        payload = self._encode_state(state)
        return _atomic_write_bytes(self._ensure_job_dir(state.job_id) / STATE_FILENAME, payload)

    def read_active_state(self, job_id: str) -> JobState | None:
        jdir = self._existing_job_dir(job_id)
        if jdir is None or not _lstat_regular_or_missing(jdir / STATE_FILENAME):
            return None
        return _read_state_file(jdir / STATE_FILENAME, expected_job_id=job_id)

    def list_active_states(self) -> list[JobState]:
        if not _check_dir_no_symlink(self._work_root, allow_missing=True):
            return []
        states: list[JobState] = []
        with os.scandir(self._work_root) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            if not entry.name.startswith("tq-"):
                continue
            child = self._work_root / entry.name
            _check_dir_no_symlink(child, allow_missing=False)
            state_path = child / STATE_FILENAME
            if not _lstat_regular_or_missing(state_path):
                continue
            validate_job_id(entry.name)
            states.append(_read_state_file(state_path, expected_job_id=entry.name))
        states.sort(key=lambda s: (s.updated_at_utc, s.job_id), reverse=True)
        return states

    def write_history_state(self, state: JobState) -> Path:
        payload = self._encode_state(state)
        _ensure_private_dir(self._work_root)
        history_dir = self._work_root / HISTORY_DIRNAME
        _ensure_private_dir(history_dir)
        return _atomic_write_bytes(history_dir / f"{state.job_id}.json", payload)

    def read_history_state(self, job_id: str) -> JobState | None:
        validated = validate_job_id(job_id)
        if not _check_dir_no_symlink(self._work_root, allow_missing=True):
            return None
        history_dir = self._work_root / HISTORY_DIRNAME
        if not _check_dir_no_symlink(history_dir, allow_missing=True):
            return None
        hist_path = history_dir / f"{validated}.json"
        return _read_state_file(hist_path, expected_job_id=validated) if _lstat_regular_or_missing(hist_path) else None

    def list_history_states(self, *, limit: int | None = 20) -> tuple[list[JobState], int]:
        if limit is not None and (isinstance(limit, bool) or limit < 0):
            raise JobStateError("history limit must be a non-negative integer", code="invalid_limit")
        if not _check_dir_no_symlink(self._work_root, allow_missing=True):
            return [], 0
        history_dir = self._work_root / HISTORY_DIRNAME
        if not _check_dir_no_symlink(history_dir, allow_missing=True):
            return [], 0
        candidates: list[tuple[int, str, Path]] = []
        with os.scandir(history_dir) as it:
            for entry in it:
                child = history_dir / entry.name
                st = _lstat_checked(child)
                assert st is not None
                if entry.name.startswith("tq-") and entry.name.endswith(".json"):
                    if not stat.S_ISREG(st.st_mode):
                        raise PathSecurityError(f"non-regular history entry: {entry.name}", code="path_not_regular_file")
                    candidates.append((st.st_mtime_ns, entry.name, child))
        candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
        selected = candidates if limit is None else candidates[:limit]
        return [_read_state_file(path, expected_job_id=name[:-5]) for _, name, path in selected], len(candidates)

    def acquire_job_lock(self, job_id: str) -> JobLockHandle:
        validated = validate_job_id(job_id)
        lock_path = self._ensure_job_dir(validated) / LOCK_FILENAME
        _lstat_regular_or_missing(lock_path)
        try:
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | _O_NOFOLLOW, 0o600)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PathSecurityError(f"symlink lock file forbidden: {lock_path.name}", code="path_symlink_forbidden") from exc
            raise JobControlError(f"unable to open lock file for '{validated}': {exc}", code="job_lock_failed") from exc
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise PathSecurityError(f"non-regular lock file forbidden: {lock_path.name}", code="path_not_regular_file")
            os.fchmod(fd, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise JobControlError(f"job '{validated}' is already running", code="job_already_running", details={"job_id": validated}) from exc
        except BaseException:
            os.close(fd)
            raise
        return _FlockJobLockHandle(job_id=validated, fd=fd)

    def is_job_locked(self, job_id: str) -> bool:
        jdir = self._existing_job_dir(job_id)
        if jdir is None or not _lstat_regular_or_missing(jdir / LOCK_FILENAME):
            return False
        lock_path = jdir / LOCK_FILENAME
        try:
            fd = os.open(lock_path, os.O_RDONLY | _O_NOFOLLOW)
        except FileNotFoundError:
            return False
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PathSecurityError(f"symlink lock file forbidden: {lock_path.name}", code="path_symlink_forbidden") from exc
            raise JobStateError(f"unable to probe lock file: {exc}", code="job_lock_probe_failed") from exc
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise PathSecurityError(f"non-regular lock file forbidden: {lock_path.name}", code="path_not_regular_file")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            fcntl.flock(fd, fcntl.LOCK_UN)
            return False
        finally:
            os.close(fd)

    def request_pause(self, job_id: str) -> Path:
        return _atomic_write_bytes(self._ensure_job_dir(job_id) / PAUSE_FLAG_FILENAME, b"paused\n")

    def is_pause_requested(self, job_id: str) -> bool:
        jdir = self._existing_job_dir(job_id)
        return False if jdir is None else _lstat_regular_or_missing(jdir / PAUSE_FLAG_FILENAME)

    def clear_pause_request(self, job_id: str) -> None:
        jdir = self._existing_job_dir(job_id)
        if jdir is None or not _lstat_regular_or_missing(jdir / PAUSE_FLAG_FILENAME):
            return
        try:
            os.unlink(jdir / PAUSE_FLAG_FILENAME)
        except FileNotFoundError:
            return
