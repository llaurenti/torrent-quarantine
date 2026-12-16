# `torrent-quarantine` v0.2 Specification

- **Canonical Path:** `docs/02-torrent-quarantine-v0.2-spec.md` (mirrored to `SPEC.md` for worktree-local executor reads)
- **Extends:** `docs/01-torrent-quarantine-v0.1-spec.md` (`I1..I10`, `S1..S21`, `Q1..Q5`)
- **Status:** Agreed v0.2 Specification (post-`dev-planner` draft + `dev-critic` adversarial revision)
- **Governance:** `CONSTITUTION.md` Articles I–VI, enforced deterministically by `python3 scripts/check_invariants.py` with `[tool.invariants]` in `pyproject.toml`.
- **Epistemic labels:** *verified* (directly observed in repository files or live command output), *inferred* (deduced from POSIX/Linux/Python stdlib/Podman semantics), or *assumed* (to be proven live in `Q6`).

---

## 1. Purpose, Threat Model & Scope

### 1.1 Purpose
`torrent-quarantine` v0.2 extends v0.1 with the durable job-lifecycle primitives needed by both interactive CLI users and a future decoupled minimal qBittorrent-style GUI:
1. **Host-owned atomic job state** (`<work_root>/<job_id>/state.json`), **kernel-enforced `flock` job ownership** (`<work_root>/<job_id>/.lock`), and a **terminal history ledger** (`<work_root>/history/<job_id>.json`).
2. **Live single-line terminal progress** (`--progress` on `stderr`, keeping `stdout` pure for `--progress --json`) driven by a non-blocking binary stdout drainer + pure-Python `aria2c` progress parser + disk-byte fallback.
3. **Lifecycle control subcommands:** `status`, `pause`, `resume` (with zero-trust cryptographic/preflight/filesystem re-verification), and `cancel`, plus graceful `SIGINT`/`SIGTERM` auto-pause during Stage 1b.

### 1.2 New v0.2 Threat & Race Mitigations
All v0.1 threats (`docs/01-torrent-quarantine-v0.1-spec.md` §1.2) remain active. v0.2 adds five concrete defenses:
1. **Container-invisible state/history/locks:** `state.json`, `.lock`, `.pause-requested`, and `history/<job_id>.json` live strictly **outside** all Stage 1 (`meta/`, `meta-clean/`, `dl/`) and Stage 2 (`stage2a/`, `stage2b/`) mount points, written atomically (`O_CREAT | O_EXCL | O_NOFOLLOW`, `0600`, `fsync`, `os.replace`) and read via `os.lstat` + `O_NOFOLLOW` + `<= 1 MiB` cap.
2. **Kernel-enforced `flock` ownership (eliminates check-then-act, PID-reuse, and zombie races):** The running `fetch`/`resume` process holds an exclusive non-blocking `fcntl.flock(LOCK_EX | LOCK_NB)` on `<job_dir>/.lock` for the job's lifetime; the Linux kernel releases it automatically on exit or `SIGKILL`. `resume` acquires `.lock` exclusively before launching any container (preventing double-resume); `status` probes `.lock` non-destructively to detect crashed/stale jobs; `cancel` requires acquiring `.lock` exclusively so it can never delete a live job's directory out from under it.
3. **Pause-vs-cleanup race & signal masking:** `pause` atomically writes `<job_dir>/.pause-requested` (`0600`) and updates `state.json` to `paused` **before** stopping Stage 1 containers; the active Stage 1b process checks `.pause-requested` before writing `state.json` and before error cleanup. Secondary `SIGINT`/`SIGTERM` signals are masked during the pause-transition window AND deferred during atomic host promotion (`promote_files_atomically`).
4. **Zero-trust `resume` re-verification:** Before launching any container on `resume`, host re-verifies `<job_dir>/meta-clean/job.torrent` (`lstat` regular file, `<= 16 MiB`, `SHA-1(info) == state.btih`), re-runs `domain.evaluate_preflight` to derive selected indices/files (no duplicated `selected_*` state in `state.json`), walks `dl/` via `lstat` rejecting symlinks/FIFOs/devices and disk-budget overruns, and rejects pre-planted `stage2a/staging`.
5. **Terminal escape injection:** `domain/progress.py` extracts **only numeric fields** from `aria2c` stdout and strips ANSI escapes, C0/C1 control chars, and BiDi overrides from all dynamic display strings (`title`, `output_dir`, `error.message`).

### 1.3 Non-Goals & Scope Cuts (Constitution Art. V)
- Zero background daemons, RPC servers, `aria2c --enable-rpc=true`, Unix sockets, or GUI code.
- **Zero edits** to `images/*`, `services/promotion.py` (`500/500`), `adapters/verifier_worker.py` (`499/500`), `domain/media_policy.py` (`487/500`), `services/verify_suite.py` (`433/500`), or `adapters/sandbox_agent_cli.py` (`321/500`).
- **Cut per `dev-critic` Art. V review:** No `ProcessInspectorPort` / `PosixProcessInspector` (replaced by `flock`), no `fetch_metadata_observed` (Stage 1a emits stage-level event only), no `run_stage2_observed` / `ObservableSandboxVerifierPort` (Stage 2a/2b emit stage-level events only), no duplicated `selected_files`/`selected_indices` in `state.json`, no `--pause-on-interrupt` flag, and no `--purge` flag on `cancel`.

---

## 2. Verified Baseline & Line Budgets

Verified on this repo and host:
- `python3 scripts/check_invariants.py`: **112 passed, 0 failed, 0 skipped**, `max_module_lines = 500`, `driving_adapters = []`, `line_ratchet = {}`, `allowed_skips = {}`.
- **Verified live on `torrent-quarantine-downloader:v0.1` (`aria2c 1.37.0`):**
  - `A1` (*verified*): `aria2c` emits `[#<hex> <done>/<total>(<pct>%) CN:<n> SD:<n> DL:<rate> UL:<rate>(<tot>) ETA:<eta>]` lines on piped stdout under `podman run`.
  - `A2` (*verified*): `aria2c` accepts `--continue=true --auto-file-renaming=false --check-integrity=true` alongside `--allow-overwrite=false --file-allocation=none --bt-save-metadata=false --enable-rpc=false --no-conf=true --enable-dht6=false --dht-file-path=/tmp/dht.dat`.
- **Target `src/` line budgets (hard cap 500):**
  - Untouched: `services/promotion.py` (`500`), `adapters/verifier_worker.py` (`499`), `domain/media_policy.py` (`487`), `services/verify_suite.py` (`433`), `adapters/sandbox_agent_cli.py` (`321`).
  - Modified/new: `services/pipeline.py` (`<= 485`), `adapters/runtime_aria2.py` (`<= 465`, delegating to `adapters/aria2_control.py <= 260`), `adapters/system_std.py` (`<= 240`), `cli.py` (`<= 475`), `domain/job_state.py` (`<= 240`), `domain/progress.py` (`<= 240`), `ports/state.py` (`<= 110`), `adapters/state_store_fs.py` (`<= 290`), `adapters/progress_stderr.py` (`<= 160`), `services/job_lifecycle.py` (`<= 220`), `services/job_control.py` (`<= 320`).
- **Backward compatibility:** v0.1 `@runtime_checkable` Protocols (`RunningProcess`, `ProcessRunnerPort`, `NetworkPlanePort`, `DownloaderRuntimePort`, `SandboxVerifierPort`) keep their exact v0.1 members unchanged; v0.2 adds narrow sub-protocols (`PeekableRunningProcess`, `ObservableDownloaderPort`) and new ports (`JobStateStorePort`, `ProgressReporterPort`, `ContainerControlPort`).

---

## 3. Locked v0.2 System Invariants (`I11..I16`)

### `I11` — Host-Owned Atomic State (`state.json`), Kernel `flock` (`.lock`) & History Ledger (`history/<job_id>.json`)
1. **Container isolation:** `<job_dir>/state.json`, `<job_dir>/.lock`, `<job_dir>/.pause-requested`, and `<work_root>/history/<job_id>.json` live strictly outside every container mount. `FileJobStateStore` rejects paths escaping `<work_root>` or crossing symlinks.
2. **Atomic `0600` writes:** `state.json`, `history/<job_id>.json`, and `.pause-requested` are written via unique temp file (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`, `0o600`), `os.fchmod(fd, 0o600)`, `os.fsync(fd)`, and `os.replace(tmp, target)`. Temp files are unlinked in `finally` on error. `<work_root>/history` is created mode `0700`.
3. **Strict validated reads:** Reads check `os.lstat` (`S_ISREG`, non-symlink), open with `O_RDONLY | O_NOFOLLOW`, enforce `<= 1 MiB`, and validate `schema_version == 1`, strict `job_id` regex (`^tq-[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`), known `stage` enum, non-negative bounds, and `policy_snapshot` types.
4. **Kernel `flock` ownership:**
   - `acquire_job_lock(job_id)` opens `<job_dir>/.lock` (`O_RDWR | O_CREAT | O_NOFOLLOW`, `0o600`), acquires `fcntl.flock(fd, LOCK_EX | LOCK_NB)`, and returns a releasable `JobLockHandle`; raises `JobControlError(code="job_already_running")` on `BlockingIOError`.
   - `is_job_locked(job_id)` probes `<job_dir>/.lock` with `LOCK_EX | LOCK_NB` (immediately unlocking and closing if acquired; never creating `.lock` if absent) and returns `True` iff another process currently holds the exclusive lock.
5. **Write-rate floor & terminal history ordering:**
   - Periodic `downloading` `state.json` writes are throttled to at least **`>= 2.0s`** (via injected `ClockPort.monotonic()`), while stage transitions write immediately.
   - **Completed:** write `history/<job_id>.json` (`stage="completed"`, `resumable=False`, `pid=None`, `report_path`, `promoted_files`) **after** atomic host promotion and **before** `safe_rmtree(job_dir)`.
   - **Failed:** write `history/<job_id>.json` (`stage="failed"`, `resumable=False`, `pid=None`, sanitized `error`) **before** `_finalize_job_dir`. If the history write itself fails (`OSError` / `JobStateError`), swallow safely so the primary error is never masked and `<job_dir>` cleanup still executes.
   - **Paused:** do **not** write `history/`; retain `<job_dir>` (`0700`) with `state.json` (`stage="paused"`, `resumable=True`, `pid=None`).
   - **Cancelled:** write `history/<job_id>.json` (`stage="failed"`, `error.code="job_cancelled"`, `resumable=False`, `pid=None`) **before** `safe_rmtree(job_dir)`.

### `I12` — Non-Blocking Binary Pipe Drain, `aria2c` Progress Parser & Stderr-Only `--progress`
1. **Non-blocking binary pipe drain (`adapters/system_std.py`):** `SubprocessRunner.spawn()` opens `stdout`/`stderr` in **binary mode** (`text=False`) and `_StreamDrainer` reads via `os.read(stream.fileno(), 4096)` (returning immediately as soon as *any* bytes are available, never blocking until 8192 chars!) decoded with `codecs.getincrementaldecoder("utf-8")("replace")` into a bounded `256 KiB` tail ring buffer. `SubprocessProcess.peek_stdout_tail(max_chars=8192)` returns the latest tail non-blockingly under a lock.
2. **Numeric-only `aria2c` parser (`domain/progress.py`):** Parses `[#<hex> <done>/<total>(<pct>%) ...]` lines handling `B`/`KiB`/`MiB`/`GiB`/`TiB`/`PiB` (and decimal `KB`/`MB`/`GB`/`TB`), `CN:<int>`, `SD:<int>`, `DL:<rate>`, `UL:<rate>`, and compound ETAs (`\d+d`, `\d+h`, `\d+m`, `\d+s`). Extracts **only validated numeric fields**.
3. **Host disk-byte fallback:** When no `aria2c` line has been parsed yet, Stage 1b synthesizes progress from `measure_directory_bytes(dl_dir)` against host-verified `preflight.selected_total_bytes` (`percent = min(99.9, 100.0 * disk_bytes / total_bytes)`).
4. **Stderr-only rendering (`adapters/progress_stderr.py`):**
   - Writes exclusively to `stderr` so `stdout` remains 100% pure for `--progress --json`.
   - TTY (`stderr.isatty()`): redraws a single line in place via `\r\x1b[2K`, truncated to terminal width (`columns - 1`), throttled (`0.5s` via `ClockPort`, immediate on stage change), emitting one trailing `\n` on `close()`.
   - Non-TTY: emits zero ANSI escapes and zero `\r`, writing throttled (`5.0s`, immediate on stage change) newline-terminated lines.
   - All dynamic text is stripped of ANSI escapes, C0/C1 control chars, and BiDi overrides.

### `I13` — Read-Only Fail-Closed `status` Discovery & `flock`-Based Stale Detection
1. `status` is strictly **read-only** (never writes `state.json`, never creates `.lock`, never touches containers).
2. Missing `<work_root>` returns an empty list (exit `0`). Any symlink or special file at `<work_root>`, `<work_root>/history`, `tq-*`, `state.json`, or `history/<job_id>.json` fails closed (`PathSecurityError`, exit `2`).
3. **Stale detection via `flock`:** For any active-stage (`fetching_metadata`, `preflight`, `downloading`, `stage2a_remux`, `stage2b_audit`, `promoting`) `state.json`, `stale = not state_store.is_job_locked(job_id)`. Effective `resumable = True` iff `state.mode == "fetch"`, `state.stage in {"paused", "downloading"}`, `not is_locked`, `<job_dir>/meta-clean/job.torrent` is a regular file (`lstat`), and `<job_dir>/dl` is a real directory (`lstat`).
4. **O(N) history cap:** `list_history_states(limit=20 | None)` sorts `history/tq-*.json` entries by `os.lstat(p).st_mtime_ns` descending and reads only the top `limit` files (all files when `--all` is passed), also reporting `history_total` and `history_truncated`.

### `I14` — Race-Free `pause`, Signal-Masked Stage 1b Auto-Pause & Safe `cancel`
1. **External `pause <job_id>`:**
   - Loads active `state.json`, requires `mode == "fetch"` and `stage in {"downloading", "paused"}`, and verifies `meta-clean/job.torrent` + `dl/` via `lstat`.
   - Step 1: Atomically creates `<job_dir>/.pause-requested` (`0600`).
   - Step 2: Atomically updates `<job_dir>/state.json` to `stage="paused"`, `resumable=True`, `pid=None`, `speed_bps=None`, `eta_seconds=None`.
   - Step 3: Stops `tq-dl-fetch-<job_id>` (`-t 5`) and `tq-netguard-<job_id>` via `ContainerControlPort`.
   - Idempotent on already-`paused` jobs (`already_paused: true`); fails closed (`job_not_pausable`, exit `2`) on any other stage.
2. **Primary-process pause cooperation & signal masking:**
   - Active Stage 1b checks `is_pause_requested(job_id)` before every `state.json` update and on any Stage 1b exit/error.
   - During the pause-transition window (both external pause detection and `SIGINT`/`SIGTERM` auto-pause in Stage 1b), secondary `SIGINT`/`SIGTERM` signals are temporarily masked (`signal.SIG_IGN` on main thread, restored in `finally`) so cleanup & `state.json` transition finish atomically without leaving orphaned containers.
   - During atomic host promotion (`promote_files_atomically`), `SIGINT`/`SIGTERM` are deferred until the promotion call returns so files and the commit-marker report are never torn in half.
   - Stage 1b pause exits with code **`2`** and `error.code == "job_paused"`, `details = {"job_id": ..., "resumable": True}` (intentional binary exit contract: `0` = verified artifacts promoted, `2` = not completed; GUI checks `error.code == "job_paused"`).
   - Interrupts during Stage 1a, preflight, Stage 2a, or Stage 2b are non-resumable (`error.code == "job_interrupted"`, recorded in `history/`, cleaned per `keep_quarantine_on_fail`).
3. **Safe `cancel <job_id>` (never deletes a live job or ambiguous promotion!):**
   - Fails closed if job does not exist (`job_not_found`) or is already terminal (`job_already_completed` / `job_already_failed`).
   - Attempts `acquire_job_lock(job_id)`. If lock is held -> fails closed with **`job_running`** (caller must `pause <job_id>` first!).
   - If lock is free and `state.stage == "promoting"` -> fails closed with **`job_promoting_ambiguous`** (files may already have been promoted; refuse to mark cancelled).
   - Otherwise (paused or stale non-`promoting` job): marks `.pause-requested`, stops any leftover Stage 1 containers, writes `job_cancelled` terminal entry to `history/<job_id>.json`, releases `.lock`, and deletes `<job_dir>` via `safe_rmtree`. Never touches `<output_dir>`.

### `I15` — Zero-Trust `resume` Re-Verification
Before `resume <job_id>` starts any container:
1. **Exclusive lock & state check:** Acquires `acquire_job_lock(job_id)` exclusively (live owner -> `job_already_running`). Validates `state.json` (`mode == "fetch"`, valid 40-char lowercase hex `btih`, valid non-symlink `output_dir`, `stage in {"paused", "downloading"}`, `resumable == True`).
2. **Policy lock:** Reconstructs `PolicyConfig` from `state.policy_snapshot`; only `--timeout` and `--keep-quarantine-on-fail` may be overridden via CLI.
3. **Cryptographic & preflight re-verification:** `lstat_regular_file` on `<job_dir>/meta-clean/job.torrent` (`<= max_torrent_bytes`), reads via `O_RDONLY | O_NOFOLLOW`, parses via `domain.parse_torrent_bytes`, verifies `parsed.infohash_hex == state.btih`, and re-runs `domain.evaluate_preflight` to derive `selected_indices` and `selected_files` directly from the verified torrent.
4. **Quarantine `dl/` hygiene & disk budget:** Verifies `<job_dir>/dl` is a real non-symlink dir, runs `promo.walk_regular_files_no_symlinks(dl_dir)`, verifies total bytes `<= cfg.max_total_bytes + cfg.disk_watchdog_slack_bytes`, and rejects any unexpected pre-existing `<job_dir>/stage2a/staging`.
5. **Hardened resumable Stage 1b + shared tail:** Clears `.pause-requested`, stops any leftover containers, updates `state.json` (`stage="downloading"`, `pid=os.getpid()`), starts IPv4-only `net-guard`, runs `aria2c` with `--continue=true --auto-file-renaming=false --check-integrity=true` plus all v0.1 hardening flags, and on completion calls the **exact same** `_isolate_and_promote_fetched_files` path as `fetch_magnet`.

### `I16` — Zero Regression on v0.1 Invariants & Tests
All v0.1 invariants (`I1..I10`), all 112 existing tests (with version bumped to `0.2.0` in `pyproject.toml`, `__init__.py`, `test_scaffold.py`), and `Q1..Q5` continue passing with `0` errors, `0` warnings, and `0` skips.

---

## 4. Hexagonal Module Layout & `state.json` Schema

```text
src/torrent_quarantine/
├── __init__.py                    # Version "0.2.0"
├── __main__.py                    # Unchanged
├── cli.py                         # + --progress, status/pause/resume/cancel, signal wiring (<= 475)
├── domain/
│   ├── __init__.py                # + v0.2 re-exports
│   ├── errors.py                  # + JobStateError, JobControlError, JobPausedError
│   ├── job_state.py               # [NEW] JobStage, PolicySnapshot, JobState, JobStatusView, validate_job_id
│   ├── progress.py                # [NEW] Aria2Progress, DownloadProgressSample, ProgressEvent, parser & formatters
│   └── (models, bencode, magnet, paths, torrent_policy, media_policy, srt — UNCHANGED)
├── ports/
│   ├── __init__.py                # + v0.2 re-exports
│   ├── system.py                  # + PeekableRunningProcess
│   ├── runtime.py                 # + ObservableDownloaderPort, ContainerControlPort
│   └── state.py                   # [NEW] JobLockHandle, JobStateStorePort, ProgressReporterPort
├── services/
│   ├── __init__.py                # + job_control exports
│   ├── promotion.py               # UNCHANGED (500/500)
│   ├── verify_suite.py            # UNCHANGED (433/500)
│   ├── job_lifecycle.py           # [NEW] JobTracker + signal-masking context manager
│   ├── pipeline.py                # Hooks JobTracker + shared _isolate_and_promote_fetched_files (<= 485)
│   └── job_control.py             # [NEW] list_jobs_status, get_job_status, pause_job, resume_job, cancel_job
└── adapters/
    ├── __init__.py                # + v0.2 re-exports
    ├── system_std.py              # Binary os.read _StreamDrainer + peek_stdout_tail() (<= 240)
    ├── runtime_netguard.py        # + NETGUARD_CONTAINER_PREFIX constant (<= 420)
    ├── runtime_aria2.py           # Delegates Stage 1b observed/resume to aria2_control.py (<= 465)
    ├── aria2_control.py           # [NEW] download_selected_observed + PodmanContainerController (<= 260)
    ├── state_store_fs.py          # [NEW] FileJobStateStore (flock .lock, atomic 0600 state/history/pause) (<= 290)
    ├── progress_stderr.py         # [NEW] StderrProgressRenderer & NullProgressReporter (<= 160)
    ├── sandbox_agent_cli.py       # UNCHANGED (321/500)
    └── verifier_worker.py         # UNCHANGED (499/500)
```

### Example `state.json` (`schema_version = 1`, self-consistent with `policy_snapshot`)
```json
{
  "schema_version": 1,
  "job_id": "tq-0123456789ab",
  "mode": "fetch",
  "btih": "0123456789abcdef0123456789abcdef01234567",
  "title": "SampleRelease",
  "stage": "downloading",
  "started_at_utc": "2026-12-16T12:00:00+00:00",
  "updated_at_utc": "2026-12-16T12:05:12+00:00",
  "output_dir": "/path/to/clean-media",
  "total_bytes": 10737418240,
  "downloaded_bytes": 1610612736,
  "percent": 15.0,
  "speed_bps": 7130316,
  "eta_seconds": 1280,
  "peers": 14,
  "seeders": 6,
  "current_file": null,
  "resumable": true,
  "pid": 41234,
  "policy_snapshot": {
    "allow_suspicious_siblings": false,
    "allow_bitmap_subs": false,
    "max_files": 32,
    "max_total_bytes": 21474836480,
    "max_file_bytes": 21474836480,
    "max_duration_seconds": 43200,
    "max_srt_bytes": 2097152,
    "disk_watchdog_slack_bytes": 134217728,
    "timeout_seconds": 3600,
    "metadata_timeout_seconds": 120,
    "bt_stop_timeout_seconds": 120,
    "keep_quarantine_on_fail": false
  },
  "report_path": null,
  "promoted_files": [],
  "error": null
}
```

### Single-Line `--progress` Format (`stderr`)
- `fetching_metadata`: `[1a metadata] fetching .torrent...`
- `preflight`: `[preflight]   2 mkv, 1 srt (10.0 GiB)`
- `downloading`: `[1b download] 1.5/10.0 GiB (15.0%) | 6.8 MiB/s | peers 14 (6 seeds) | ETA 21m20s`
- `paused`: `[paused]      tq-0123456789ab (1.5/10.0 GiB, 15.0%) — resume: torrent-quarantine resume tq-0123456789ab`
- `stage2a_remux`: `[2a remux]    remuxing 2 file(s)...`
- `stage2b_audit`: `[2b audit]    auditing 2 file(s)...`
- `promoting`: `[promote]     3 file(s) -> <output_dir>`
- `completed`: `[done]        tq-0123456789ab promoted 3 file(s) -> <output_dir>`
- `failed`: `[failed]      tq-0123456789ab [error_code] sanitized message`

---

## 5. Claim-to-Test Matrix (`S22..S31`) & Live Gate (`Q1..Q5` + `Q6`)

| ID | Invariant(s) | Verification Claim | Test Module |
|---|---|---|---|
| `S22` | `I12` | `domain/progress.py` parses `aria2c` lines across `B`..`PiB`, `CN`/`SD`/`DL`/`UL`, compound `ETA`, scans backward over tails, rejects garbage, clamps %, and formats every stage cleanly omitting `None` segments. | `tests/test_progress_and_state.py` |
| `S23` | `I11` | `domain/job_state.py` validates `job_id`, round-trips `JobState` & `PolicySnapshot` (`schema_version=1`), strips ANSI/control/BiDi, rejects bad stages/schema/negative counts/invalid `btih`, and validates the spec's own JSON example. | `tests/test_progress_and_state.py` |
| `S24` | `I11` | `FileJobStateStore` writes `state.json`/`history/`/`.pause-requested` atomically (`0600`), enforces `flock` (`acquire_job_lock` blocks second concurrent caller with `job_already_running`; `is_job_locked` reflects live/released lock without creating `.lock`), rejects symlinks & `> 1 MiB` files, and reads only top `N` history files by `mtime`. | `tests/test_progress_and_state.py` |
| `S25` | `I12` | `StderrProgressRenderer` writes only to `stderr`, uses `\r\x1b[2K` + width truncation + final `\n` on TTY, zero ANSI/CR on non-TTY, throttles via `ClockPort`, flushes stage transitions immediately, strips ANSI/control/BiDi. | `tests/test_progress_renderer.py` |
| `S26` | `I11, I13` | `status` returns empty list on missing `work_root`, lists active/paused/history deduplicated newest-first, caps history at 20 (`--all` uncapped), uses `flock` `is_job_locked` for `stale` & `effective_resumable`, fails closed on `--job` missing or symlinks. | `tests/test_job_control.py` |
| `S27` | `I11, I14` | `pause` writes `.pause-requested` & sets `state.json` to `paused` **before** calling `stop_job_containers`, preserves `0700` `<job_dir>`, is idempotent on already-`paused`, rejects non-pausable stages; cooperative Stage 1b honors `.pause-requested` without overwriting `paused`, writing `history/`, or wiping `<job_dir>`. | `tests/test_job_control.py` |
| `S28` | `I11, I14` | `KeyboardInterrupt` in Stage 1b auto-pauses (masks secondary signals, stops containers, keeps `0700` `<job_dir>`, exits `JobPausedError`); interrupt in Stage 1a/2 writes `job_interrupted` to `history/` and cleans up; history-write failure never masks primary error or skips cleanup; `cancel` rejects live locked jobs (`job_running`), `promoting` jobs (`job_promoting_ambiguous`), and terminal jobs, and cleanly cancels paused/stale jobs. | `tests/test_job_control.py` |
| `S29` | `I11, I15` | `resume_job` happy path (acquires `.lock`, re-verifies `btih` + preflight + `dl/`, runs `download_selected_observed(resume=True)`, completes shared Stage 2a/2b/SRT/promotion, writes `history/`, wipes `<job_dir>`) AND fails closed on: locked/running job, non-resumable stage, `btih` tamper, symlink/FIFO in `dl/`, `dl/` budget overrun, pre-planted `stage2a/staging`. | `tests/test_job_control.py` |
| `S30` | `I12, I14, I15` | `SubprocessProcess.peek_stdout_tail()` immediately observes `< 200` bytes written by a still-running child (proving non-blocking binary `os.read` drain!) + drains `> 300 KiB` without deadlock; `aria2_control` emits golden resume argv (`--continue=true --auto-file-renaming=false --check-integrity=true` + v0.1 hardening flags), parses `aria2c` progress with disk fallback, honors `should_pause`, and `PodmanContainerController` stops all 3 job container names. | `tests/test_v02_adapters_and_cli.py` |
| `S31` | `I11, I12, I16` | CLI end-to-end tests: `fetch --progress --json` & `verify-local --progress --json` emit pure JSON on `stdout` + progress on `stderr` + `history/`; `status`, `pause`, `resume`, `cancel` exit codes `0`/`2` & JSON envelopes; `job_paused` exit `2`; README v0.2 CLI examples parse cleanly via `cli.build_parser()`. | `tests/test_v02_adapters_and_cli.py` |

---

## 6. Loop A Implementation Slices (`<= 2–3` Core Modules per Slice)

1. **Slice 1 — Domain Job State, Errors & `aria2c` Progress (`domain/errors.py`, `domain/job_state.py`, `domain/progress.py`, `domain/__init__.py`):**
   - Plus `tests/test_progress_and_state.py` (`S22`, `S23`).
2. **Slice 2 — v0.2 Ports & Filesystem State Store (`ports/system.py`, `ports/runtime.py`, `ports/state.py`, `ports/__init__.py`, `adapters/state_store_fs.py`):**
   - Plus `S24` in `tests/test_progress_and_state.py`.
3. **Slice 3 — Non-Blocking Binary Pipe Drain & Single-Line `stderr` Renderer (`adapters/system_std.py`, `adapters/progress_stderr.py`):**
   - Plus `tests/test_progress_renderer.py` (`S25`) and live sub-8 KiB `peek_stdout_tail()` test in `tests/test_v02_adapters_and_cli.py` (`S30` part 1).
4. **Slice 4 — Stage 1 Observed/Resumable Adapter & Container Controller (`adapters/aria2_control.py`, `adapters/runtime_aria2.py`, `adapters/runtime_netguard.py`, `adapters/__init__.py`):**
   - Plus `S30` part 2 in `tests/test_v02_adapters_and_cli.py`.
5. **Slice 5 — Pipeline Lifecycle Tracking & Shared Post-Stage-1b Tail (`services/job_lifecycle.py`, `services/pipeline.py`):**
   - Keeps `pipeline.py <= 485`; adds `JobTracker`, `state.json` 2s write throttle, signal masking during pause & promotion, `history/` writes, and shared `_isolate_and_promote_fetched_files`.
   - Plus Stage 1b/1a interrupt & history-resilience tests in `tests/test_job_control.py` (`S28` part 1).
6. **Slice 6 — Job Control Service (`services/job_control.py`, `services/__init__.py`):**
   - Implements `list_jobs_status`, `get_job_status`, `pause_job`, `resume_job`, `cancel_job`.
   - Plus `S26`, `S27`, `S28` part 2, `S29` in `tests/test_job_control.py`.
7. **Slice 7 — CLI Integration, Version `0.2.0` & Docs (`cli.py`, `README.md`, `pyproject.toml`, `src/torrent_quarantine/__init__.py`, `tests/test_scaffold.py`):**
   - Wires `--progress`, `status`, `pause`, `resume`, `cancel`, `SIGTERM` handling, and `S31` in `tests/test_v02_adapters_and_cli.py`.
8. **Post-Loop A Acceptance Gate:** `python3 scripts/check_invariants.py` (0 errors/warnings/skips), `bin/torrent-quarantine verify --json` (`Q1..Q5` 5/5 passing), and live `Q6` (`verify-local --progress --json` -> `status --json` + live `aria2c` pause/status/cancel smoke).
