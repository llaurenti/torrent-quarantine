# `torrent-quarantine` v0.1 Specification

- **Canonical Path:** `docs/01-torrent-quarantine-v0.1-spec.md` (mirrored byte-for-byte to `SPEC.md` for worktree-local executor reads)
- **Status:** Agreed v0.1 Specification (post-`dev-planner` draft + `dev-critic` adversarial revision)
- **Governance:** [CONSTITUTION.md](../CONSTITUTION.md) Articles I–VI, enforced deterministically by `python3 scripts/check_invariants.py` with `[tool.invariants]` in `pyproject.toml`.
- **Epistemic labels:** *verified* (directly observed in repo files or host command output), *inferred* (deduced from verified contracts/Linux/Podman semantics), or *assumed* (external runtime detail to be proven by live probes `Q1..Q5`).

---

## 1. Purpose, Threat Model & Scope

### 1.1 Purpose
`torrent-quarantine` v0.1 is a standalone, zero-pip-dependency Python 3.12+ CLI and library that downloads `.mkv` video files and `.srt` subtitles from untrusted `magnet:?` URIs (or ingests local untrusted `.mkv`/`.srt` files), disarms container, metadata, and subtitle attack surfaces through lossless Content Disarm & Reconstruction (CDR) inside an offline sandbox, and atomically promotes only verified, sanitized artifacts onto the host.

### 1.2 Threat Model
The system assumes the following inputs and components are actively adversarial:
1. **Remote BitTorrent peers, trackers, DHT nodes, and `.torrent` metadata** (malicious bencode recursion/memory bombs, path traversal, `.utf-8` key desynchronization, Unicode BiDi spoofing, executable/script trojans bundled alongside media, metadata substitution or webseed/`url-list` injection between fetch phases).
2. **Stage 1 downloader process (`aria2c`)** compromised via remote network/protocol parser bugs attempting lateral movement to host loopback (`127.0.0.1`), RFC1918 LAN, CGNAT, link-local/cloud metadata, IPv6 on-link LAN neighbors, host filesystem/secrets, disk exhaustion, or disabling container firewall rules.
3. **Downloaded `.mkv` and `.srt` payloads** containing container exploits, embedded executable/font attachments, cover-art `attached_pic` payloads, `ASS`/`SSA` `libass` styling exploits, data streams, chapter/segment-linking tricks, global or per-stream metadata tags, polyglots, media/duration/resolution bombs, or binary/control-character/BiDi-spoofed subtitle files.
4. **Stage 2a remuxer processes (`ffprobe`/`ffmpeg`)** compromised while inspecting or remuxing untrusted media, attempting network exfiltration, mutating raw inputs, writing unexpected files/symlinks into staging, injecting forged report strings (ANSI/control chars), or planting malicious output bytes under an expected filename.
   - *Honest residual trust boundary:* Stage 2b runs a **fresh** `agent-sandbox --net none` `ffprobe` audit over staged `.mkv` files to separate remuxing from structural certification, and `.srt` CDR runs purely in memory-safe host Python. Because v0.1 uses lossless stream copy (`-c:v copy -c:a copy`), compressed video/audio bitstreams themselves are not re-encoded; subtle mid-stream codec decoder bugs targeting a host media player remain a documented residual risk (see Section 6).

### 1.3 Non-Goals & Scope Cuts (Constitution Art. V)
v0.1 explicitly **excludes**:
- Background daemons, web UIs, RPC servers, or seeding (`--seed-time=0` always).
- Archive extraction (`.zip`, `.rar`, `.7z`, `.tar`) or media formats other than `.mkv` and `.srt`.
- Full video/audio re-encoding (lossless stream-copy CDR remux + 3-point decode smoke tests).
- WireGuard VPN CLI implementation (the `NetworkPlanePort` protocol seam is preserved with zero dead CLI flags).
- BitTorrent v2 (`btmh`-only / `file tree`-only) magnets and torrents lacking a v1 `info.files`/`info.length` list (hybrid v1+v2 torrents with a `btih` hash work via their v1 `info` bytes; `btmh`-only fails closed).
- Modifications to sibling `agent-sandbox` v0.1 (consumed strictly via CLI `--sandbox-bin` -> `AGENT_SANDBOX_BIN` -> `PATH`).

---

## 2. Verified Baseline

Verified on this workspace and host:
- Package `torrent_quarantine` v`0.1.0`, Python `>=3.12`, entry point `torrent_quarantine.cli:main` (`pyproject.toml`, `bin/torrent-quarantine`).
- Invariant gate (`pyproject.toml` `[tool.invariants]`): `max_module_lines = 500`, `driving_adapters = []`, `secret_scan_ignore = []`, `line_ratchet = {}`, `allowed_skips = {}`.
- Checker `scripts/check_invariants.py` enforces stdlib-only imports, Hexagonal `LAYER_FORBIDDEN`, `<= 500` lines per `src/`/`scripts/` module, exception hygiene, zero hardcoded `/home/<user>` or `/Users/<user>` paths, and 0-skip `unittest` suite.
- Verified live on host Podman 6.2.1 (rootless, `netavark`, `pasta`): `--network pasta:-4,--no-map-gw,--map-host-loopback,none` with `--cap-drop=ALL --cap-add=NET_ADMIN` in `net-guard` + `--network container:<net-guard> --userns=keep-id --user <uid>:<gid> --cap-drop=ALL` in the workload container succeeds cleanly.

---

## 3. Locked System Invariants (`I1..I10`)

Every invariant fails closed (Constitution Art. VI.1) and maps to deterministic tests (`S1..S21`) or live probes (`Q1..Q5`) in Section 7.

### `I1` — Stdlib-Only, Hexagonal, Deterministic Core
Zero third-party Python packages anywhere in `src/`, `tests/`, or `scripts/`. Strict Hexagonal walls (`domain -> ports -> services -> adapters -> cli`) with `driving_adapters = []`, every `src/` module `<= 500` lines, zero hardcoded user home paths, injected `ClockPort` and `IdGeneratorPort`, and `python3 scripts/check_invariants.py` passing with 0 errors, 0 warnings, and 0 skips without Podman, network, or wall-clock sleeps.

### `I2` — Ephemeral Rootless Stage 1 Isolation & IPv4-Only `net-guard` Firewall
1. **`net-guard`** (`torrent-quarantine-netguard:v0.1`) runs **IPv4-only** via `--network pasta:-4,--no-map-gw,--map-host-loopback,none` (eliminating host loopback mapping AND the entire IPv6 on-link `/64` / 6to4 / Teredo attack surface), `--dns 1.1.1.1 --dns 9.9.9.9`, `--cap-drop=ALL --cap-add=NET_ADMIN` (rootless userns only, zero host root), `--security-opt=no-new-privileges:true`, `--read-only`, `--tmpfs /run:rw,noexec,nosuid,nodev,size=16m,mode=1777`, `--memory=128m`, `--cpus=0.5`, `--pids-limit=64`, `--init`.
2. `images/netguard/egress.nft` loads `table ip netguard` with:
   - `chain output { type filter hook output priority 0; policy accept; ... }` dropping `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4`.
   - `chain forward { type filter hook forward priority 0; policy drop; }`.
3. **Readiness gate (no startup race):** Host runs `podman exec <net-guard> nft list table ip netguard` and **must** verify both `chain output` (`type filter hook output`) and the required blocked CIDRs (`10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`) are active before creating any `downloader` container.
4. **`downloader`** (`torrent-quarantine-downloader:v0.1`, `aria2c`) joins `--network container:<net-guard>` with `--userns=keep-id`, `--user <uid>:<gid>`, **`--cap-drop=ALL`**, `--security-opt=no-new-privileges:true`, `--read-only`, `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777`, `--tmpfs /run:rw,noexec,nosuid,nodev,size=32m,mode=1777`, `--memory`, `--cpus`, `--pids-limit`, `--init`, zero host `$HOME`/secrets/sockets/env. Because `downloader` lacks `CAP_NET_ADMIN`, it cannot alter or flush `net-guard`'s rules.
5. **Teardown-before-read ordering:** Phase 1a container is unconditionally force-removed (`podman rm -f`) **before** host inspects `<job_dir>/meta/`. Phase 1b and `net-guard` containers are unconditionally force-removed **before** host inspects `<job_dir>/dl/`.

### `I3` — Two-Phase Magnet Fetch, Canonical Rebuild, Infohash Binding & Disk Watchdog
1. **Canonical magnet rebuild:** Host parses the input `magnet:?` URI, requires a valid `xt=urn:btih:<40-hex | 32-base32>` (normalized to 40-char lowercase hex; `btmh`-only magnets fail closed), extracts only validated `http://`/`https://`/`udp://` `tr=` trackers (no control chars), and **rebuilds a canonical magnet** `magnet:?xt=urn:btih:<hex>[&tr=<urlencoded>...]` stripping `xs=`, `as=`, `ws=`, and untrusted parameters.
2. **Phase 1a:** Runs `aria2c --bt-metadata-only=true --bt-save-metadata=true --seed-time=0 --enable-rpc=false -d /quarantine <canonical_magnet>` mounting `<job_dir>/meta:/quarantine:rw`, then removes the Phase 1a container.
3. **Strict metadata check:** Host verifies `<job_dir>/meta/` contains **exact count 1** regular `.torrent` file (via `os.lstat`; fails closed if 0 files, >1 files, subdirectories, or symlinks/special files exist), enforces `size <= 16 MiB`, and parses with pure-stdlib `domain/bencode.py` (`max_depth=32`, `max_items=200_000`, canonical integer/length rules, zero trailing bytes).
4. **Cryptographic infohash binding & minimal `.torrent` rebuild:** Host computes `SHA-1` over the exact raw byte slice of the `info` dictionary and fails closed unless it equals the magnet's `btih`. Host then writes a **minimal sanitized `.torrent`** `<job_dir>/meta-clean/job.torrent` (`0444`) containing ONLY `{b"info": <raw verified info bytes>, b"announce-list": <validated trackers from magnet & outer torrent>}` — stripping attacker-injected `url-list`, `httpseeds`, `nodes`, and unvalidated `announce` URLs.
5. **Phase 1b + host disk watchdog:** Mounts `<job_dir>/meta-clean/job.torrent:/meta/job.torrent:ro` and `<job_dir>/dl:/quarantine:rw`, passing `--select-file=<1-based indices>`, `--seed-time=0`, `--bt-stop-timeout=<sec>`, `--file-allocation=none`, `--allow-overwrite=false`, `--bt-save-metadata=false`, `--enable-rpc=false`, `/meta/job.torrent`. While Phase 1b runs, the host polls total bytes inside `<job_dir>/dl` (via injected `ClockPort`) against `max_total_bytes + 128 MiB` slack and immediately kills (`podman rm -f`) the downloader container on breach.

### `I4` — Fail-Closed Preflight Policy Gate
1. **Path & `.utf-8` consistency validation:** Validate `info.name` (and `info.name.utf-8` if present, rejecting mismatches with `info.name`) and every file's `path` (and `path.utf-8` if present, rejecting mismatches with `path`). Reject empty segments, absolute paths, `.`/`..`, backslashes, drive prefixes (`X:`), NUL/control chars, Unicode BiDi spoofing (`U+202A`–`U+202E`, `U+2066`–`U+2069`), segment length `> 200`, depth `> 16`, total path length `> 512`, or duplicate paths after normalization and case-folding.
2. **Suspicious executable sibling hard-reject (user-locked):** If ANY file in the torrent has a case-insensitive suffix in the 35-extension blocklist (`.exe`, `.scr`, `.bat`, `.cmd`, `.com`, `.msi`, `.ps1`, `.vbs`, `.vbe`, `.js`, `.jse`, `.wsf`, `.hta`, `.lnk`, `.pif`, `.sh`, `.bash`, `.zsh`, `.bin`, `.run`, `.appimage`, `.elf`, `.dll`, `.so`, `.dylib`, `.dmg`, `.pkg`, `.iso`, `.img`, `.jar`, `.apk`, `.deb`, `.rpm`, `.py`, `.pl`, `.rb`), **reject the entire torrent** unless `--allow-suspicious-siblings` is explicitly passed.
3. **Download allowlist:** Select ONLY `.mkv` and `.srt` files (case-insensitive); benign siblings (`.nfo`, `.txt`, `.jpg`, `.png`) are skipped via `--select-file`. Fail closed if `mkv_count == 0`, `selected_count > max_files` (default `32`), or `selected_total_bytes > max_total_bytes` (default `20 GiB`).

### `I5` — Separated Stage 2a (CDR Remux) & Stage 2b (Post-CDR Audit) via `agent-sandbox --net none`
1. `agent-sandbox` binary discovery order: `--sandbox-bin` -> `AGENT_SANDBOX_BIN` -> `shutil.which("agent-sandbox")`. Fail closed (`sandbox_binary_not_found`) if unresolved or non-executable.
2. Host generates `<job_dir>/policy.toml` (`0600`, non-symlink regular file) strictly **outside** the mounted Stage 2 workspace (`<job_dir>/stage2a` or `<job_dir>/stage2b`), enforcing `mode = "none"`, `allow_vars = []`, `mask_env_files = true`, `workload_image = "torrent-quarantine-verifier:v0.1"`, and explicit `memory`/`cpus`/`pids_limit`.
3. **Separation of powers (Stage 2a vs Stage 2b):**
   - **Stage 2a** mounts `<job_dir>/stage2a` (`raw/` + `staging/` + `manifest.json`) in `agent-sandbox --net none` to probe, decode-smoke-test, and lossless-CDR-remux `.mkv` files into `staging/`. Tears down via `agent-sandbox down` in `finally`.
   - **Stage 2b** runs a **separate, fresh** `agent-sandbox --net none` container over `<job_dir>/stage2b` (containing ONLY the staged `.mkv` files from 2a, chmodded `0444`, SHA-256 verified before/after) solely to run `ffprobe` and verify post-CDR structural invariants (`I7.5`). Tears down via `agent-sandbox down` in `finally`.
   - Host sanitizes any untrusted strings returned by worker JSON (stripping ANSI escape sequences and control chars) and computes `raw_sha256`, `clean_sha256`, and file sizes strictly on the host.

### `I6` — Bit-Boundary Hygiene & Raw Input Immutability
1. After Stage 1 containers are removed, host validates ONLY preflight-approved relative paths in `<job_dir>/dl/` via segment-by-segment `os.lstat` (`S_ISREG` only, zero symlinks/FIFOs/devices), checks actual size bounds, moves approved `.mkv` files to `<job_dir>/stage2a/raw/` and approved `.srt` files to `<job_dir>/srt-raw/` under flat deterministic names, then deletes `<job_dir>/dl/` (with chmod-safe `rmtree`) before Stage 2 begins. Unselected piece-boundary files never enter Stage 2.
2. In `verify-local`, caller source files are copied (never mutated) into `<job_dir>/stage2a/raw/` (`.mkv`) and `<job_dir>/srt-raw/` (`.srt`).
3. Every file in `stage2a/raw/` and `stage2b/raw/` is chmodded `0444` and its streaming `SHA-256` is recorded before `agent-sandbox up` and re-verified (`lstat` + `SHA-256`) after `agent-sandbox down`. Any mismatch fails closed with zero promotion.

### `I7` — Mandatory Lossless MKV Verification, Decode Smoke Test & CDR Remux
Every `.mkv` must pass:
1. Regular file (`lstat`), `0 < size <= max_file_bytes`, first 4 bytes equal EBML magic `1A 45 DF A3` (checked both in Stage 2a and on host over staged output).
2. `ffprobe -v error -show_format -show_streams -show_chapters -of json` (Stage 2a):
   - `format_name` tokens include `"matroska"`.
   - Finite `duration` with `0 < duration <= max_duration_seconds` (default `43200`s / 12h).
   - `>= 1` non-`attached_pic` video stream with `codec_name` in `{"h264", "hevc", "av1", "vp9", "mpeg4", "mpeg2video", "vc1"}` and `0 < width <= 7680`, `0 < height <= 4320`. Fail closed on any non-allowlisted real video stream.
   - All audio streams have `codec_name` in `{"aac", "ac3", "eac3", "opus", "flac", "dts", "mp3", "vorbis", "truehd"}` or prefix `"pcm_"`. Fail closed on any non-allowlisted audio stream.
   - Classify all `attachment` streams, `attached_pic` video streams (`disposition.attached_pic == 1`), `data` streams, bitmap subtitles (`hdmv_pgs_subtitle`, `dvd_subtitle`), and styled text subtitles (`ass`, `ssa`).
3. **Bounded decode smoke test (Stage 2a):** Decode 1 frame from the primary video stream at up to 3 deduplicated timestamps (`0`, `duration / 2`, `max(0, duration - 5)`) via `ffmpeg -v error -nostdin -xerror -ss <t> -i <in> -map 0:<v_idx> -frames:v 1 -f null -` under per-probe timeout.
4. **Lossless CDR remux (Stage 2a):** Build a brand-new Matroska file in `/workspace/staging/<safe_name>` using explicit positive `-map 0:<idx>` mappings ONLY for verified video, audio, and allowed subtitles, plus `-map_metadata -1 -map_metadata:s -1 -map_chapters -1 -xerror -f matroska`, `-c:v copy -c:a copy`:
   - Explicit positive `-map` automatically omits all attachments, `attached_pic` cover art, and data streams; `-map_metadata -1 -map_metadata:s -1 -map_chapters -1` strips global tags, per-stream tags, and chapters.
   - Keeps `subrip`/`webvtt` (`copy`); **converts `ass`/`ssa` -> `srt`** (`-c:s:<out_sub_idx> srt`); **drops** `hdmv_pgs_subtitle`/`dvd_subtitle` unless `--allow-bitmap-subs` is set; drops any other subtitle codec.
5. **Independent post-CDR `ffprobe` audit (Stage 2b — fresh `--net none` container):** Confirms output format includes `"matroska"`, `>= 1` valid video stream, `0` attachments, `0` `attached_pic`, `0` data streams, `0` chapters, `0` `ass`/`ssa` streams, `0` global or per-stream `tags` (allowing only standard muxer-emitted keys `ENCODER`/`DURATION` if ffmpeg emits them automatically — wait: empirically checked in `Q4`, stripping all non-muxer tags and rejecting any arbitrary tags!), and only allowlisted codecs.

### `I8` — Host-Side Strict Canonical `.srt` Verification & CDR
Every external `.srt` is verified and canonically reconstructed in pure-stdlib host Python (`domain/srt.py`, zero container IPC required):
1. Regular file (`os.lstat`, zero symlinks), `0 < size <= 2 MiB` (`2_097_152` bytes).
2. Strict UTF-8 decoding; strip optional leading UTF-8 BOM (`U+FEFF`).
3. Zero NUL bytes, zero C0/C1 control chars except `\t`, `\r`, `\n`, and zero Unicode BiDi override chars (`U+202A`–`U+202E`, `U+2066`–`U+2069`).
4. Valid SRT cue structure (`>= 1` cue; numeric index line, strict `HH:MM:SS,mmm --> HH:MM:SS,mmm` with `00 <= MM,SS <= 59` and `start_ms <= end_ms`, `>= 1` non-empty text line per cue).
5. Re-emitted canonically with sequential indices (`1..N`) and `\n` line endings (`0644`).

### `I9` — Atomic Non-Clobbering Promotion & Chmod-Safe Cleanup
1. Host validates `<job_dir>/stage2a/staging/` contains **only** the exact expected `.mkv` filenames (regular files via `lstat`, non-empty, EBML magic `1A 45 DF A3`, `<= max_file_bytes`, zero unexpected files or symlinks).
2. Output filenames are flat, ASCII-sanitized (`[A-Za-z0-9._-]`, no leading `.` or `-`, length `<= 180`), deterministically disambiguated (`<stem>__02<ext>`) on intra-job collision.
3. **Atomic non-clobbering promotion:** For each clean file, copy to `<output_dir>/.tq-part-<job_id>-<idx>` (`0644`, `O_CREAT | O_EXCL`), `fsync` the file descriptor, then atomically `os.link(tmp_path, final_path)` (which fails atomically with `FileExistsError` if `final_path` exists!) and `os.unlink(tmp_path)`. If any file fails, unlink all temporary and previously linked files from this job before raising.
4. **Commit marker:** Write `<output_dir>/<job_id>.quarantine-report.json` (`schema_version = 1`) **last**, using the same temp + `fsync` + `os.link` pattern.
5. **Chmod-safe cleanup:** `<job_dir>` is removed via a chmod-walking `safe_rmtree` (recovering from attacker-created `0000`/`0555` directories without masking primary errors) unconditionally on success, and by default on failure unless `--keep-quarantine-on-fail` is passed (`0700`).

### `I10` — `NetworkPlanePort` Seam
`ports/runtime.py` isolates Stage 1 networking behind `NetworkPlanePort` so future WireGuard/VPN adapters can plug in without modifying `domain/` or `services/`. No dead CLI flags are exposed in v0.1.

---

## 4. Architecture & Hexagonal Repository Layout

```text
torrent-quarantine/
├── CONSTITUTION.md                         # Canonical governance (verified)
├── pyproject.toml                          # Package + [tool.invariants] (verified)
├── SPEC.md                                 # Byte-for-byte mirror of docs/01-...-spec.md
├── docs/
│   └── 01-torrent-quarantine-v0.1-spec.md  # Canonical specification (Art. IV.1)
├── README.md                               # Quickstart + verified CLI examples
├── bin/
│   └── torrent-quarantine                  # Wrapper -> python3 -m torrent_quarantine (verified)
├── scripts/
│   └── check_invariants.py                 # Deterministic invariant gate (verified)
├── images/
│   ├── netguard.Containerfile              # Alpine 3.21 + nftables
│   ├── netguard/
│   │   ├── egress.nft                      # IPv4-only table ip netguard drop ruleset
│   │   └── entrypoint.sh                   # Apply nft -f, verify, sleep
│   ├── downloader.Containerfile            # Alpine 3.21 + aria2 + ca-certificates (USER 10001)
│   ├── verifier.Containerfile              # Alpine 3.21 + python3 + ffmpeg + /opt/tq (USER 10001)
│   └── verifier_entrypoint.py              # Minimal /opt/tq launcher immune to env-stripping
├── src/torrent_quarantine/
│   ├── __init__.py                         # Version (verified)
│   ├── __main__.py                         # Composition root shim (~10 lines)
│   ├── cli.py                              # Composition root + argparse CLI (~270 lines)
│   ├── domain/                             # Stdlib-only pure logic (ZERO IO/subprocesses)
│   │   ├── __init__.py                     # (~15 lines)
│   │   ├── errors.py                       # Typed error hierarchy + error codes (~75 lines)
│   │   ├── models.py                       # Frozen dataclasses, PolicyConfig, reports (~240 lines)
│   │   ├── bencode.py                      # Depth/item-capped parser + infohash + minimal encoder (~220 lines)
│   │   ├── magnet.py                       # Strict btih parser + canonical magnet builder (~150 lines)
│   │   ├── paths.py                        # Torrent path/.utf-8 validation + flat sanitizer (~180 lines)
│   │   ├── torrent_policy.py               # Preflight gate + 35-ext hard-reject + allowlist (~220 lines)
│   │   ├── media_policy.py                 # EBML, ffprobe parser, CDR argv planner, post-audit (~290 lines)
│   │   └── srt.py                          # Strict UTF-8 SRT parser & canonical CDR (~160 lines)
│   ├── ports/                              # Protocol boundaries (imports: stdlib, domain)
│   │   ├── __init__.py                     # (~15 lines)
│   │   ├── system.py                       # ClockPort, IdGeneratorPort, ProcessRunnerPort (~80 lines)
│   │   └── runtime.py                      # NetworkPlanePort, DownloaderRuntimePort, SandboxVerifierPort (~150 lines)
│   ├── services/                           # Use-cases (imports: stdlib, domain, ports)
│   │   ├── __init__.py                     # (~15 lines)
│   │   ├── promotion.py                    # lstat walk, SHA-256, policy.toml, safe_rmtree, atomic link (~270 lines)
│   │   ├── pipeline.py                     # inspect_torrent, fetch_magnet, verify_local (~350 lines)
│   │   └── verify_suite.py                 # Live probe orchestrator Q1..Q5 (~290 lines)
│   └── adapters/                           # Concrete IO/CLI adapters (imports: stdlib, domain, ports)
│       ├── __init__.py                     # (~15 lines)
│       ├── system_std.py                   # SystemClock, UuidIdGenerator, SubprocessRunner (~75 lines)
│       ├── runtime_netguard.py             # Rootless Podman net-guard + readiness + probes (~220 lines)
│       ├── runtime_aria2.py                # Rootless Podman aria2c + disk watchdog + build (~260 lines)
│       ├── sandbox_agent_cli.py            # agent-sandbox CLI discovery + up/exec/down (~200 lines)
│       └── verifier_worker.py              # In-container Stage 2a remux & Stage 2b audit (~280 lines)
└── tests/
    ├── test_scaffold.py                    # Existing version test (verified)
    ├── test_bencode.py                     # S1..S2
    ├── test_preflight.py                   # S3..S6
    ├── test_media_and_srt.py               # S7..S10
    ├── test_promotion.py                   # S11..S12
    ├── test_pipeline.py                    # S13..S15
    ├── test_adapters.py                    # S16..S18
    ├── test_verifier_worker.py             # S19
    └── test_cli_and_verify.py              # S20..S21
```

### 4.1 Per-Job Directory Layout (`<job_dir>`)
Created under `<work_root>/<job_id>/` (default `$XDG_STATE_HOME/torrent-quarantine/jobs` or `~/.local/state/torrent-quarantine/jobs` via `Path.home()`, mode `0700`):
```text
<job_dir>/                          # 0700, owned by host user
├── meta/                           # Stage 1a mount (/quarantine:rw)
├── meta-clean/                     # Host-rebuilt minimal job.torrent (0444, mounted :ro in 1b)
├── dl/                             # Stage 1b mount (/quarantine:rw); wiped before Stage 2
├── srt-raw/                        # Approved .srt files for host-side pure-Python CDR
├── srt-clean/                      # Host-sanitized canonical .srt files (0644)
├── policy.toml                     # 0600, host-trusted agent-sandbox policy (OUTSIDE stage2a/stage2b)
├── sandbox-state-2a/               # agent-sandbox --state-dir for Stage 2a
├── sandbox-state-2b/               # agent-sandbox --state-dir for Stage 2b
├── stage2a/                        # Mounted as /workspace in Stage 2a (--net none)
│   ├── manifest.json               # 0444
│   ├── raw/                        # 0444 approved .mkv files (SHA-256 verified pre/post)
│   └── staging/                    # 0755; Stage 2a writes clean CDR .mkv files here
└── stage2b/                        # Mounted as /workspace in Stage 2b (--net none)
    ├── manifest.json               # 0444 (audit-only mode)
    └── raw/                        # 0444 staged .mkv files copied/linked from stage2a/staging/
```

---

## 5. Public Interfaces, Container Contracts & CLI

### 5.1 Port Protocols (`ports/`)
- **`ClockPort`**: `now_utc() -> datetime`, `monotonic() -> float`, `sleep(seconds: float) -> None`.
- **`IdGeneratorPort`**: `new_job_id() -> str` (`tq-<12-hex>`).
- **`ProcessRunnerPort`**:
  - `run(argv: Sequence[str], *, timeout_s: float | None = None, cwd: Path | None = None, env: Mapping[str, str] | None = None) -> ProcessResult`
  - `spawn(argv: Sequence[str], *, cwd: Path | None = None, env: Mapping[str, str] | None = None) -> RunningProcess` (used by `runtime_aria2.py` to poll disk budget while Phase 1b runs!).
- **`NetworkPlanePort`**:
  - `start_netguard(job_id: str, policy: PolicyConfig) -> NetguardHandle`
  - `verify_netguard_ready(handle: NetguardHandle, timeout_s: float) -> None`
  - `stop_netguard(handle: NetguardHandle) -> None`
  - `probe_netguard_isolation(handle: NetguardHandle, blocked_targets: Sequence[tuple[str, int]], allowed_target: tuple[str, int], timeout_s: float) -> dict[str, Any]`
- **`DownloaderRuntimePort`**:
  - `build_images(repo_root: Path) -> list[str]`
  - `fetch_metadata(job_id: str, canonical_magnet: str, meta_dir: Path, netguard: NetguardHandle, policy: PolicyConfig) -> None`
  - `download_selected(job_id: str, minimal_torrent: Path, selected_indices: tuple[int, ...], dl_dir: Path, netguard: NetguardHandle, policy: PolicyConfig) -> None`
- **`SandboxVerifierPort`**:
  - `run_stage2(job_id: str, stage_dir: Path, policy_toml: Path, state_dir: Path, args: Sequence[str], timeout_s: float) -> dict[str, Any]`

### 5.2 CLI Contract (`bin/torrent-quarantine`)
Exit codes: **`0`** on success, **`2`** on any CLI, policy, security, verification, or runtime failure.

| Subcommand | Arguments & Flags | Behavior |
|---|---|---|
| `build` | `[--json]` | Builds all 3 local Podman images (`netguard`, `downloader`, `verifier`). |
| `fetch` | `<magnet_uri>` `--output-dir <dir>` `[--allow-suspicious-siblings]` `[--allow-bitmap-subs]` `[--max-size <bytes_or_GiB>]` `[--max-files <int>]` `[--timeout <sec>]` `[--metadata-timeout <sec>]` `[--keep-quarantine-on-fail]` `[--sandbox-bin <path>]` `[--work-root <dir>]` `[--json]` | Full Stage 1a -> Preflight -> Minimal Torrent -> Stage 1b (+ Disk Watchdog) -> Host SRT CDR + Stage 2a MKV CDR + Stage 2b Audit -> Atomic Host Promotion + JSON report. |
| `verify-local` | `<file_or_dir>` `--output-dir <dir>` `[--allow-bitmap-subs]` `[--max-size <bytes_or_GiB>]` `[--max-files <int>]` `[--timeout <sec>]` `[--keep-quarantine-on-fail]` `[--sandbox-bin <path>]` `[--work-root <dir>]` `[--json]` | Copies local `.mkv`/`.srt` without mutating source -> Host SRT CDR + Stage 2a MKV CDR + Stage 2b Audit -> Atomic Host Promotion + JSON report. |
| `inspect-torrent` | `<torrent_file>` `[--allow-suspicious-siblings]` `[--max-size <bytes_or_GiB>]` `[--max-files <int>]` `[--json]` | Zero-daemon pure-stdlib bencode parse + Preflight Policy Gate dry-run. |
| `verify` | `[--sandbox-bin <path>]` `[--timeout <sec>]` `[--live-magnet <uri>]` `[--json]` | Runs live container probes `Q1..Q5` (plus optional live Stage 1 `fetch` probe when `--live-magnet` is provided). Exits `0` iff `failed == 0`. |

**Structured JSON Output Contract (`--json`):**
- Success: `{"schema_version": 1, "ok": true, "command": "...", "data": { ... }}`
- Error (exit `2`): `{"schema_version": 1, "ok": false, "command": "...", "error": {"code": "...", "message": "...", "details": { ... }}}`
- Report (`<output_dir>/<job_id>.quarantine-report.json`): `schema_version = 1`, `job_id`, `mode`, `created_at_utc`, `policy`, `preflight` (for `fetch`), `files[]` (host-computed `raw_sha256`, `clean_sha256`, `raw_size_bytes`, `clean_size_bytes`, `promoted_filename`, `kind`, plus ANSI/control-sanitized `stripped_streams`, `converted_subtitles`, `decode_probes`).

---

## 6. Steelmanned Trade-Offs (Constitution Art. I.3–I.4)

1. **Rootless Podman + IPv4-only `net-guard` vs. MicroVM (Firecracker/QEMU):** MicroVM adds a dedicated guest kernel against 2-bug chains (parser RCE + unprivileged Linux kernel escape), at high lifecycle/virtiofs complexity. Rootless Podman + `net-guard` + separated Stage 2a/2b `agent-sandbox --net none` closes ~99% of realistic attack surface cleanly and composes with existing host tooling.
2. **Separated Stage 2a (remux) + Stage 2b (fresh `ffprobe` audit) + host SRT CDR vs. single Stage 2 container:** Separating 2a and 2b adds ~1s per job while preventing a compromised Stage 2a remuxer from self-certifying its own output; running `.srt` CDR purely on the host eliminates container IPC for plain text.
3. **Lossless CDR remux (`-c:v copy -c:a copy`) vs. full transcode:** Lossless remux runs in seconds with zero quality loss and eliminates container/attachment/font/chapter/metadata/`libass` attack surfaces; compressed codec bitstream exploits remain a documented residual risk (optional transcode mode deferred to v0.2).
4. **Hard-reject suspicious executable siblings by default (user-locked) vs. silently skipping:** Legitimate media releases rarely bundle executables/scripts; hard-rejecting protects users from decoy/trojan torrents while `--allow-suspicious-siblings` gives an explicit escape hatch.

---

## 7. Claim-to-Test Matrix (`S1..S21`) & Live Container Probes (`Q1..Q5`)

### 7.1 Deterministic Offline Suite (`python3 scripts/check_invariants.py`, 0 skips, 0 Podman/network/wall-clock)

| ID | Invariant(s) | Verification Claim | Test Module |
|---|---|---|---|
| `S1` | `I1, I3` | Strict bencode decodes valid single/multi-file `.torrent` dicts, computes exact `SHA-1(info)` over raw bytes matching `btih`, and re-encodes minimal `{info, announce-list}` torrent deterministically preserving exact `SHA-1(info)`. | `tests/test_bencode.py` |
| `S2` | `I3` | Bencode rejects depth `> 32`, item count `> cap`, size `> cap`, leading zeros (`i01e`/`i-0e`), trailing garbage, truncated input, unsorted/non-byte dict keys. | `tests/test_bencode.py` |
| `S3` | `I3, I4` | Magnet parser accepts hex/base32 `btih`, rejects `btmh`-only magnets, allows real-world `dn=` quotes/spaces, strips `xs=`/`as=`/`ws=`, validates `http`/`https`/`udp` trackers, and rebuilds canonical `magnet:?xt=urn:btih:...`. | `tests/test_preflight.py` |
| `S4` | `I4, I9` | Path validator checks `info.name`, `name.utf-8`, `path`, and `path.utf-8` (rejecting mismatches), rejects empty/absolute/`..`/backslashes/drive prefixes/control/BiDi/depth/length/case-folded duplicates; flat sanitizer disambiguates collisions. | `tests/test_preflight.py` |
| `S5` | `I4` | Preflight hard-rejects every one of the 35 suspicious extensions (case-insensitive, incl. `.mkv.exe`) by default, and allows selection when `allow_suspicious_siblings=True`. | `tests/test_preflight.py` |
| `S6` | `I3, I4` | Preflight selects only `.mkv`/`.srt` indices (skipping `.nfo`/`.txt`/`.jpg`), fails closed on 0 `.mkv`, `> max_files`, `> max_total_bytes`, `btih` mismatch, or v2-only torrents without v1 file list. | `tests/test_preflight.py` |
| `S7` | `I7` | `media_policy` validates EBML magic `1A 45 DF A3`, `matroska` format, duration/resolution bounds, and video/audio codec allowlists (incl. `dts`, `truehd`, `pcm_*`). | `tests/test_media_and_srt.py` |
| `S8` | `I7` | `plan_mkv_cdr` builds explicit positive `-map 0:<idx>` argv with `-map_metadata -1 -map_metadata:s -1 -map_chapters -1` (no redundant `-map -0:t`/`-dn`), strips attachments & `attached_pic`, converts `ass`/`ssa` -> `srt`, drops bitmap subs by default and keeps iff `allow_bitmap_subs=True`. | `tests/test_media_and_srt.py` |
| `S9` | `I7` | `verify_post_cdr_probe` rejects any output containing attachments, `attached_pic`, data streams, chapters, `ass`/`ssa`, unexpected global/per-stream tags, or non-allowlisted codecs; deduplicates decode smoke-test timestamps. | `tests/test_media_and_srt.py` |
| `S10` | `I8` | Host `srt.py` accepts valid UTF-8 (with/without BOM, `\r\n`/`\n`), re-emits canonical `\n` SRT, and rejects `> 2 MiB`, invalid UTF-8, NUL/control/BiDi chars, malformed timestamps, `start > end`, or 0 cues. | `tests/test_media_and_srt.py` |
| `S11` | `I5, I6, I9` | Host `lstat` walk rejects symlinks/FIFOs; streaming SHA-256 detects raw mutation; `policy.toml` writer validates exact TOML body + `0600` mode and fails closed if inside `stage_dir`; `safe_rmtree` deletes `0000`/`0555` attacker dirs cleanly. | `tests/test_promotion.py` |
| `S12` | `I9` | Atomic temp + `fsync` + `os.link` promotion refuses to clobber existing targets, rolls back partial multi-file promotion on error, sets `0644`, rejects unexpected staging files/symlinks/non-EBML bytes, sanitizes worker strings, and writes report last. | `tests/test_promotion.py` |
| `S13` | `I3, I5, I6, I9` | `pipeline.fetch_magnet` (with fakes) runs canonical magnet -> 1a -> exact-1-torrent check -> preflight -> minimal `.torrent` rebuild -> 1b -> teardown-before-read -> bit-boundary isolation -> host SRT CDR + Stage 2a remux + Stage 2b audit -> raw-hash check -> atomic promotion -> `<job_dir>` wipe. | `tests/test_pipeline.py` |
| `S14` | `I2, I5, I6, I9` | `pipeline.fetch_magnet` & `verify_local` enforce teardown-before-read, abort with zero promotion on raw-hash tampering or Stage 2b audit failure, wipe `<job_dir>` on failure by default, retain `0700` iff `keep_quarantine_on_fail=True`. | `tests/test_pipeline.py` |
| `S15` | `I6, I8, I9` | `pipeline.verify_local` handles single file or directory of `.mkv`/`.srt` without mutating caller sources and fails closed on symlinks or unsupported inputs. | `tests/test_pipeline.py` |
| `S16` | `I2` | `runtime_netguard` asserts exact golden Podman argvs (`pasta:-4,--no-map-gw,--map-host-loopback,none`, `--dns`, `--cap-drop=ALL --cap-add=NET_ADMIN`, `mode=1777` tmpfs), enforces `nft list table ip netguard` readiness check, cleans up in `finally`; static lint verifies `images/netguard/egress.nft` contains every required CIDR and `policy drop` on `forward`. | `tests/test_adapters.py` |
| `S17` | `I2, I3` | `runtime_aria2` asserts exact golden Podman argvs (`--network container:<ng>`, `--userns=keep-id`, `--cap-drop=ALL`, `:ro` minimal torrent mount, no redundant flags), polls `dl/` disk budget via injected `ClockPort` and kills container on breach, cleans up in `finally`. | `tests/test_adapters.py` |
| `S18` | `I5` | `sandbox_agent_cli` enforces binary discovery (`--sandbox-bin` -> `AGENT_SANDBOX_BIN` -> `PATH`), passes `--net none` and out-of-workspace `--policy`/`--state-dir`, runs `down` in `finally`, fails closed on missing binary or non-zero exit. | `tests/test_adapters.py` |
| `S19` | `I7` | `verifier_worker` (with fake `ffprobe`/`ffmpeg`) tests both `mode="remux"` (Stage 2a: clean MKV, ASS+attachment MKV, decode smoke failure) and `mode="audit"` (Stage 2b: pass + tag/attachment rejection). | `tests/test_verifier_worker.py` |
| `S20` | `I1` | CLI (`cli.py` + `__main__.py`) tests all 5 subcommands (`build`, `fetch`, `verify-local`, `inspect-torrent`, `verify`), exit codes `0`/`2`, and `--json` envelopes via fakes. | `tests/test_cli_and_verify.py` |
| `S21` | `I1` | `verify_suite` (with fakes) passes iff `failed == 0`, fails closed on any failed probe, and README CLI examples parse cleanly against `cli.build_parser()` (Art. IV.3). | `tests/test_cli_and_verify.py` |

### 7.2 Live Container Probes (`bin/torrent-quarantine verify`, real rootless Podman + `agent-sandbox`)

| Probe | Invariant(s) | Live Runtime Verification |
|---|---|---|
| `Q1` | `I2` | Starts real IPv4-only `net-guard`, verifies `table ip netguard` active, then launches `--network container:<net-guard>` `--cap-drop=ALL` probe verifying: **(a) negative controls:** TCP to host-bound ephemeral listener on `127.0.0.1`, RFC1918 (`10.0.0.1`, `192.168.0.1`, plus host LAN IP if RFC1918), and link-local (`169.254.169.254`) fail/drop; **(b) privilege drop:** `nft flush ruleset` fails with permission error; **(c) positive control:** DNS lookup + public TCP connect (e.g. `1.1.1.1:443`) succeeds through `net-guard`. |
| `Q2` | `I5, I6` | Starts Stage 2 via real `agent-sandbox up/exec/down --net none`, confirms zero non-loopback routes, `--read-only` rootfs blocks writes to `/opt/tq`, and simulated raw-file tampering triggers host SHA-256 rejection with zero promotion. |
| `Q3` | `I7, I8, I9` | Generates synthetic clean `.mkv` (via verifier image inside `--net none`) + clean `.srt`, runs `verify-local` (exercising Stage 2a + Stage 2b + host SRT CDR), confirms promoted `.mkv`/`.srt` (`0644`), valid JSON report, and wiped `<job_dir>`. |
| `Q4` | `I7, I9` | Generates synthetic weaponized `.mkv` with `ass` subtitle + embedded font attachment + `attached_pic` cover art + chapter + global & per-stream metadata tags, runs `verify-local`, confirms promoted `.mkv` passes independent `ffprobe` with 0 attachments, 0 `attached_pic`, 0 data streams, 0 chapters, 0 `ass`/`ssa`, 1 `subrip` stream, and zero user metadata tags. |
| `Q5` | `I4, I7, I8, I9` | Feeds (a) truncated/non-EBML fake `.mkv`, (b) NUL/BiDi-polluted `.srt`, and (c) `.torrent` containing an `.exe` sibling; confirms exit code `2`, zero files promoted to `<output_dir>`, and automatic `<job_dir>` cleanup. |

---

## 8. Loop A Implementation Slices (`<= 3` Core Modules per Slice)

Every slice must pass `python3 scripts/check_invariants.py` with 0 errors, 0 warnings, and 0 skips before advancing:

1. **Slice 1 — Domain Primitives & Strict Bencode (`domain/errors.py`, `domain/models.py`, `domain/bencode.py`):**
   - Plus `domain/__init__.py` and `tests/test_bencode.py` (`S1`, `S2`).
2. **Slice 2 — Magnet Builder, Path/`.utf-8` Hygiene & Preflight Gate (`domain/magnet.py`, `domain/paths.py`, `domain/torrent_policy.py`):**
   - Plus `tests/test_preflight.py` (`S3`, `S4`, `S5`, `S6`).
3. **Slice 3 — MKV CDR Policy & Host SRT Sanitizer (`domain/media_policy.py`, `domain/srt.py`):**
   - Plus `tests/test_media_and_srt.py` (`S7`, `S8`, `S9`, `S10`).
4. **Slice 4 — Ports & Host Promotion/Hygiene (`ports/system.py`, `ports/runtime.py`, `services/promotion.py`):**
   - Plus `ports/__init__.py`, `services/__init__.py`, and `tests/test_promotion.py` (`S11`, `S12`).
5. **Slice 5 — Pipeline Orchestration Service (`services/pipeline.py`):**
   - Plus `tests/test_pipeline.py` (`S13`, `S14`, `S15`).
6. **Slice 6a — Stage 1 & Stage 2 Adapters (`adapters/system_std.py`, `adapters/runtime_netguard.py`, `adapters/runtime_aria2.py`, `adapters/sandbox_agent_cli.py`):**
   - Split cleanly: **Slice 6a1** (`adapters/__init__.py`, `adapters/system_std.py`, `adapters/runtime_netguard.py`, `images/netguard/egress.nft`, `images/netguard/entrypoint.sh`, `images/netguard.Containerfile`) + **Slice 6a2** (`adapters/runtime_aria2.py`, `adapters/sandbox_agent_cli.py`, `images/downloader.Containerfile`) with `tests/test_adapters.py` (`S16`, `S17`, `S18`).
7. **Slice 6b — Stage 2 Verifier Worker & Verifier Image (`adapters/verifier_worker.py`, `images/verifier.Containerfile`, `images/verifier_entrypoint.py`):**
   - Plus `tests/test_verifier_worker.py` (`S19`).
8. **Slice 7 — Live Verification Suite, CLI & README (`services/verify_suite.py`, `cli.py`, `__main__.py`, `README.md`):**
   - Plus `tests/test_cli_and_verify.py` (`S20`, `S21`).
9. **Post-Loop A Acceptance Gate:** Run `bin/torrent-quarantine build` and `bin/torrent-quarantine verify --json` on live rootless Podman + `agent-sandbox`, requiring `ok: true` and `0` probe failures across `Q1..Q5`.
