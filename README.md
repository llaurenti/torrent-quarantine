# torrent-quarantine

Download untrusted BitTorrent magnets in a LAN-isolated rootless Podman container, strip risky attachments/scripts/metadata from `.mkv` and `.srt` files in an offline sandbox without re-encoding video or audio, and atomically promote verified files into your output folder.

Built with Python 3.12+ standard library only, rootless Podman (`net-guard` `nftables` LAN/loopback block), and [`agent-sandbox`](https://github.com/llaurenti/agent-sandbox) (`--net none`). See [SPEC.md](SPEC.md) and [CONSTITUTION.md](CONSTITUTION.md) for the full threat model, invariants (`I1..I16`), and architecture.

## Scope & Limitations

- **Linux only:** Requires rootless Podman, `pasta` (`passt`), and kernel `nftables` support. macOS, Windows, and Docker are not supported.
- **Supported formats:** BitTorrent v1 magnet URIs (`urn:btih:...`) and `.mkv` / `.srt` media files only. Other formats (such as `.mp4` or `.avi`) are skipped or rejected, and torrents containing suspicious executable sibling files are rejected by default.
- **Not a VPN or anonymizer:** `net-guard` blocks the downloader container from reaching your host, loopback, or LAN, but BitTorrent peers and trackers still see your public IP address.

## Requirements & Installation

- Python `>= 3.12` (zero third-party pip dependencies)
- Rootless `podman` and `pasta` (`passt` package)
- [`agent-sandbox`](https://github.com/llaurenti/agent-sandbox) CLI on `PATH`, `AGENT_SANDBOX_BIN`, or `--sandbox-bin`
- Optional: host `ffprobe` (only needed if you want to inspect the verification watermark tag afterward)

Install system dependencies on Linux:

```bash
# Arch Linux
sudo pacman -S podman passt

# Fedora
sudo dnf install podman passt

# Debian / Ubuntu
sudo apt install podman passt
```

Install `agent-sandbox` (you do **not** need to run `agent-sandbox build`; `torrent-quarantine build` builds the Stage 2 `torrent-quarantine-verifier:v0.1` image and runs `agent-sandbox` with `--net none`):

```bash
# Option A: install onto PATH
pip install git+https://github.com/llaurenti/agent-sandbox.git

# Option B: clone and point torrent-quarantine at bin/agent-sandbox
git clone https://github.com/llaurenti/agent-sandbox.git /path/to/agent-sandbox
export AGENT_SANDBOX_BIN=/path/to/agent-sandbox/bin/agent-sandbox
# or pass --sandbox-bin /path/to/agent-sandbox/bin/agent-sandbox
```

Install `torrent-quarantine`:

```bash
# Option A: install via pip (bundles Containerfiles for `torrent-quarantine build`)
pip install git+https://github.com/llaurenti/torrent-quarantine.git

# Option B: run directly from a git clone
git clone https://github.com/llaurenti/torrent-quarantine.git
cd torrent-quarantine
```

## Quickstart

Run these four steps from a clone (replace `bin/torrent-quarantine` with `torrent-quarantine` if installed via `pip`):

### 1. Build Local Container Images

```bash
bin/torrent-quarantine build
```

### 2. Check Host Prerequisites

```bash
bin/torrent-quarantine doctor
```

### 3. Clean Local Media or Fetch a Magnet

```bash
# Verify and CDR-remux a local .mkv/.srt file or directory
bin/torrent-quarantine verify-local ./movie.mkv --output-dir ./clean-media --progress

# Fetch a BitTorrent v1 magnet through Stage 1 + Stage 2 quarantine (prompts [y/N] after metadata)
bin/torrent-quarantine fetch "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567" --output-dir ./clean-media --progress
```

### 4. Optional Live Container Self-Test (`Q1..Q5`)

Requires `build` first and outbound internet access to `1.1.1.1:443` for the Stage 1 positive-control probe:

```bash
bin/torrent-quarantine verify
```

## CLI Reference & Automation Examples (`--json`)

All CLI examples below are exercised against `torrent_quarantine.cli.build_parser()` in `tests/test_cli_and_verify.py` and `tests/test_v02_adapters_and_cli.py`.

### Build & Doctor

```bash
bin/torrent-quarantine build --json
bin/torrent-quarantine doctor --sandbox-bin agent-sandbox --json
```

### Inspect a `.torrent` File (Offline Preflight Dry-Run)

```bash
bin/torrent-quarantine inspect-torrent ./release.torrent --json
bin/torrent-quarantine inspect-torrent ./release.torrent --allow-suspicious-siblings --max-size 10GiB --max-files 16
```

### Verify and CDR-Remux Local `.mkv` / `.srt` Files

```bash
bin/torrent-quarantine verify-local ./untrusted-media --output-dir ./clean-media --progress --json
bin/torrent-quarantine verify-local ./movie.mkv --output-dir ./clean-media --name MovieFolder --allow-bitmap-subs --max-size 20GiB --timeout 1800
```

### Fetch a Magnet URI Through Stage 1 + Stage 2 Quarantine

```bash
bin/torrent-quarantine fetch "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567" --output-dir ./clean-media --yes --progress --json
bin/torrent-quarantine fetch "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567" --output-dir ./clean-media --name CustomRelease --max-size 15GiB --max-files 12 --timeout 3600 --metadata-timeout 120
```

### Monitor, Pause, Resume, and Cancel Jobs (v0.2)

```bash
bin/torrent-quarantine status --json
bin/torrent-quarantine status --job tq-0123456789ab --json
bin/torrent-quarantine status --all --json
bin/torrent-quarantine pause tq-0123456789ab --json
bin/torrent-quarantine resume tq-0123456789ab --progress --json
bin/torrent-quarantine resume tq-0123456789ab --timeout 3600 --keep-quarantine-on-fail --json
bin/torrent-quarantine cancel tq-0123456789ab --json
```

### Live Verification Suite (`Q1..Q5`)

```bash
bin/torrent-quarantine verify --json
bin/torrent-quarantine verify --timeout 180 --sandbox-bin agent-sandbox --json
```

### Inspect Verification Watermark on a Promoted `.mkv` (Optional Host `ffprobe`)

```bash
ffprobe -v error -show_entries format_tags -of json ./clean-media/<folder>/movie.mkv
```

## Architecture Overview

1. **Stage 1 (`net-guard` + `aria2c`, rootless Podman):**
   - IPv4-only `net-guard` container (`pasta:-4,--no-map-gw,--map-host-loopback,none`) enforces `nftables` drops for loopback, RFC1918, CGNAT, link-local, and multicast ranges.
   - Phase 1a fetches `.torrent` metadata using a host-rebuilt canonical `magnet:?xt=urn:btih:...` URI, then tears down the Stage 1a `net-guard`.
   - Host runs a fail-closed pure-stdlib bencode parser + Preflight Policy Gate (verifying `SHA-1(info) == btih`, rejecting path traversal / `.utf-8` mismatches / BiDi spoofing, hard-rejecting 35 suspicious executable sibling extensions by default, and selecting only `.mkv`/`.srt`), prints the file list, and requires interactive `[y/N]` confirmation (bypass with `-y`/`--yes`).
   - Phase 1b starts a fresh `net-guard`, downloads only selected file indices from a host-rebuilt minimal `.torrent` under a host disk-budget watchdog, and tears down Stage 1 containers before host inspection.
2. **Stage 2 (`agent-sandbox --net none` + Host SRT CDR):**
   - External `.srt` subtitles are verified and canonically reconstructed in pure-stdlib host Python.
   - **Stage 2a** runs `ffprobe`, a 3-point `ffmpeg` decode smoke test, and lossless stream-copy CDR remux (`-c:v copy -c:a copy`, stripping attachments, `attached_pic`, data streams, chapters, global/stream tags, converting `ASS`/`SSA` -> `SRT`, and stamping `TORRENT_QUARANTINE_VERIFIED=1` and `TORRENT_QUARANTINE_VERSION=<version>`).
   - **Stage 2b** runs a separate, fresh `agent-sandbox --net none` `ffprobe` audit over the staged `.mkv` files (verifying both watermark tags are present and valid) before atomic non-clobbering host promotion (`temp + fsync + os.link`, mode `0644`) into a dedicated per-run subfolder under `--output-dir` (defaulting to the sanitized torrent/input name, overridable via `--name <folder>`, failing closed if it already exists) along with `<job_id>.quarantine-report.json`.
3. **Host-Owned Job Lifecycle & Live Progress (v0.2):**
   - Active state (`<work_root>/<job_id>/state.json`), kernel `flock` ownership (`.lock`), pause flags (`.pause-requested`), and terminal history (`<work_root>/history/<job_id>.json`) stay outside all container mounts and are written atomically (`0600`).
   - `--progress` renders live status exclusively to `stderr` so `stdout` stays pure for `--progress --json`.
   - `status`, `pause`, `resume` (with zero-trust `btih`/preflight/`dl/` re-verification), and `cancel` manage jobs without background daemons or RPC servers.

## Structured JSON Envelopes (`--json`)

Every subcommand exits `0` on success and `2` on any CLI, policy, security, verification, or runtime failure:

- Success: `{"schema_version": 1, "ok": true, "command": "...", "data": { ... }}`
- Failure / Paused (exit `2`): `{"schema_version": 1, "ok": false, "command": "...", "error": {"code": "...", "message": "...", "details": { ... }}}` (a graceful Stage 1b pause returns exit `2` with `error.code == "job_paused"` and `details.resumable == true`)

## Offline Invariant & Test Gate

```bash
python3 scripts/check_invariants.py --no-tests
python3 scripts/check_invariants.py
```

## License

Licensed under the GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`). See [LICENSE](LICENSE).
