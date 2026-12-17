"""Stage 2 offline agent-sandbox CLI adapter implementing SandboxVerifierPort."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from torrent_quarantine.domain.errors import SandboxError
from torrent_quarantine.ports.system import ProcessRunnerPort

AGENT_SANDBOX_ENV_VAR = "AGENT_SANDBOX_BIN"
AGENT_SANDBOX_DEFAULT_NAME = "agent-sandbox"
AGENT_SANDBOX_REPO_URL = "https://github.com/llaurenti/agent-sandbox"
VERIFIER_PYTHON_BIN = "/usr/bin/python3"
VERIFIER_ENTRYPOINT_PATH = "/opt/tq/verifier_entrypoint.py"

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_UP_MAX_TIMEOUT_SECONDS = 60.0
_DOWN_TIMEOUT_SECONDS = 30.0


def _validate_safe_token(value: str, label: str) -> str:
    if not _SAFE_TOKEN_RE.match(value):
        raise SandboxError(
            f"invalid {label}: {value!r}",
            code="sandbox_invalid_identifier",
            details={"label": label},
        )
    return value


def _is_inside_dir(candidate: Path, directory: Path) -> bool:
    for fn in (os.path.abspath, os.path.realpath):
        cand, base = Path(fn(candidate)), Path(fn(directory))
        if cand == base or cand.is_relative_to(base):
            return True
    return False


def _resolve_explicit_candidate(
    candidate: str,
    *,
    source: str,
    env_path: str | None,
    which: Callable[[str], str | None] | None,
) -> str:
    stripped = candidate.strip()
    if not stripped:
        raise SandboxError(
            f"empty agent-sandbox binary from {source}",
            code="sandbox_binary_not_found",
            details={"source": source},
        )
    has_sep = os.sep in stripped or (os.altsep is not None and os.altsep in stripped)
    if has_sep:
        if os.path.isfile(stripped) and os.access(stripped, os.X_OK):
            return stripped
        raise SandboxError(
            f"agent-sandbox binary from {source} is missing or not executable: {stripped}",
            code="sandbox_binary_not_found",
            details={"source": source, "path": stripped},
        )
    resolved = which(stripped) if which is not None else shutil.which(stripped, path=env_path)
    if resolved and os.path.isfile(resolved) and os.access(resolved, os.X_OK):
        return resolved
    raise SandboxError(
        f"agent-sandbox binary from {source} could not be resolved on PATH: {stripped}",
        code="sandbox_binary_not_found",
        details={"source": source, "binary": stripped},
    )


def discover_sandbox_binary(
    sandbox_bin: str | Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
    which: Callable[[str], str | None] | None = None,
) -> str:
    """Discover ``agent-sandbox`` in strict order: ``--sandbox-bin`` -> ``AGENT_SANDBOX_BIN`` -> ``PATH``."""
    environ = os.environ if env is None else env
    env_path = environ.get("PATH")

    if sandbox_bin is not None:
        return _resolve_explicit_candidate(
            os.fspath(sandbox_bin),
            source="--sandbox-bin",
            env_path=env_path,
            which=which,
        )

    env_candidate = environ.get(AGENT_SANDBOX_ENV_VAR)
    if env_candidate is not None and env_candidate.strip() != "":
        return _resolve_explicit_candidate(
            env_candidate,
            source=AGENT_SANDBOX_ENV_VAR,
            env_path=env_path,
            which=which,
        )

    resolved = (
        which(AGENT_SANDBOX_DEFAULT_NAME)
        if which is not None
        else shutil.which(AGENT_SANDBOX_DEFAULT_NAME, path=env_path)
    )
    if resolved and os.path.isfile(resolved) and os.access(resolved, os.X_OK):
        return resolved

    raise SandboxError(
        f"agent-sandbox binary not found via --sandbox-bin, AGENT_SANDBOX_BIN, or PATH "
        f"(install from {AGENT_SANDBOX_REPO_URL})",
        code="sandbox_binary_not_found",
        details={"env_var": AGENT_SANDBOX_ENV_VAR, "default_name": AGENT_SANDBOX_DEFAULT_NAME},
    )


def build_sandbox_up_argv(
    binary: str,
    stage_dir: Path,
    policy_toml: Path,
    state_dir: Path,
) -> list[str]:
    """Build the golden ``agent-sandbox up --net none`` argv."""
    return [
        binary,
        "up",
        "-C",
        str(stage_dir),
        "--policy",
        str(policy_toml),
        "--state-dir",
        str(state_dir),
        "--net",
        "none",
        "--json",
    ]


def build_sandbox_exec_argv(
    binary: str,
    stage_dir: Path,
    timeout_seconds: int,
    args: Sequence[str],
) -> list[str]:
    """Build the golden ``agent-sandbox exec`` argv targeting ``/opt/tq/verifier_entrypoint.py``."""
    return [
        binary,
        "exec",
        "-C",
        str(stage_dir),
        "--timeout",
        str(max(1, int(timeout_seconds))),
        "--workdir",
        "/workspace",
        "--",
        VERIFIER_PYTHON_BIN,
        VERIFIER_ENTRYPOINT_PATH,
        *[str(arg) for arg in args],
    ]


def build_sandbox_down_argv(
    binary: str,
    stage_dir: Path,
    state_dir: Path,
) -> list[str]:
    """Build the golden ``agent-sandbox down`` argv."""
    return [
        binary,
        "down",
        "-C",
        str(stage_dir),
        "--state-dir",
        str(state_dir),
        "--json",
    ]


class AgentSandboxCliAdapter:
    """Stage 2 offline sandbox verifier adapter implementing ``SandboxVerifierPort``."""

    def __init__(
        self,
        runner: ProcessRunnerPort,
        *,
        sandbox_bin: str | Path | None = None,
        env: Mapping[str, str] | None = None,
        which: Callable[[str], str | None] | None = None,
    ) -> None:
        self._runner = runner
        self._sandbox_bin = sandbox_bin
        self._env = env
        self._which = which

    def resolve_binary(self) -> str:
        """Resolve and validate the executable ``agent-sandbox`` binary path."""
        return discover_sandbox_binary(self._sandbox_bin, env=self._env, which=self._which)

    def _run_down(self, down_argv: Sequence[str], sandbox_name: str, *, ignore_errors: bool) -> None:
        try:
            result = self._runner.run(down_argv, timeout_s=_DOWN_TIMEOUT_SECONDS)
        except (OSError, subprocess.TimeoutExpired) as exc:
            if ignore_errors:
                return
            raise SandboxError(
                f"agent-sandbox down failed for '{sandbox_name}': {exc}",
                code="sandbox_down_failed",
                details={"sandbox_name": sandbox_name},
            ) from exc
        if result.returncode != 0:
            if ignore_errors:
                return
            raise SandboxError(
                f"agent-sandbox down exited {result.returncode}: {result.stderr.strip()}",
                code="sandbox_down_failed",
                details={
                    "sandbox_name": sandbox_name,
                    "returncode": result.returncode,
                    "stderr": result.stderr.strip(),
                },
            )

    def run_stage2(
        self,
        job_id: str,
        stage_dir: Path,
        policy_toml: Path,
        state_dir: Path,
        args: Sequence[str],
        timeout_s: float,
    ) -> dict[str, Any]:
        """Run ``agent-sandbox up`` -> ``exec`` -> ``down`` (in ``finally``) and parse worker JSON."""
        sandbox_name = _validate_safe_token(job_id, "job_id")
        if _is_inside_dir(policy_toml, stage_dir):
            raise SandboxError(
                "sandbox policy.toml must reside outside the mounted stage directory",
                code="sandbox_path_inside_workspace",
                details={"field": "policy_toml"},
            )
        if _is_inside_dir(state_dir, stage_dir):
            raise SandboxError(
                "sandbox state_dir must reside outside the mounted stage directory",
                code="sandbox_path_inside_workspace",
                details={"field": "state_dir"},
            )
        if os.path.islink(policy_toml):
            raise SandboxError(
                "sandbox policy.toml must not be a symlink",
                code="sandbox_policy_invalid",
            )

        binary = self.resolve_binary()
        state_dir.mkdir(parents=True, exist_ok=True)

        effective_timeout = max(1.0, float(timeout_s))
        up_timeout = min(_UP_MAX_TIMEOUT_SECONDS, effective_timeout)
        up_argv = build_sandbox_up_argv(binary, stage_dir, policy_toml, state_dir)
        exec_argv = build_sandbox_exec_argv(binary, stage_dir, int(effective_timeout), args)
        down_argv = build_sandbox_down_argv(binary, stage_dir, state_dir)
        primary_ok = False
        try:
            try:
                up_result = self._runner.run(up_argv, timeout_s=up_timeout)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise SandboxError(
                    f"agent-sandbox up failed for '{sandbox_name}': {exc}",
                    code="sandbox_up_failed",
                    details={"sandbox_name": sandbox_name},
                ) from exc
            if up_result.returncode != 0:
                stderr_text = up_result.stderr.strip()
                lowered = stderr_text.lower()
                hint = (
                    " (hint: run 'torrent-quarantine build' first)"
                    if any(tok in lowered for tok in ("image not known", "no such image", "unable to find image", "short-name resolution"))
                    else ""
                )
                raise SandboxError(
                    f"agent-sandbox up exited {up_result.returncode}: {stderr_text}{hint}",
                    code="sandbox_up_failed",
                    details={
                        "sandbox_name": sandbox_name,
                        "returncode": up_result.returncode,
                        "stderr": stderr_text,
                    },
                )

            try:
                exec_result = self._runner.run(exec_argv, timeout_s=effective_timeout)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise SandboxError(
                    f"agent-sandbox exec failed for '{sandbox_name}': {exc}",
                    code="sandbox_exec_failed",
                    details={"sandbox_name": sandbox_name},
                ) from exc
            if exec_result.returncode != 0:
                raise SandboxError(
                    f"agent-sandbox exec exited {exec_result.returncode}: {exec_result.stderr.strip()}",
                    code="sandbox_exec_failed",
                    details={
                        "sandbox_name": sandbox_name,
                        "returncode": exec_result.returncode,
                        "stderr": exec_result.stderr.strip(),
                    },
                )

            try:
                parsed = json.loads(exec_result.stdout)
            except json.JSONDecodeError as exc:
                raise SandboxError(
                    f"Stage 2 verifier worker emitted invalid JSON: {exc}",
                    code="sandbox_invalid_json",
                    details={"sandbox_name": sandbox_name},
                ) from exc
            if not isinstance(parsed, dict):
                raise SandboxError(
                    "Stage 2 verifier worker JSON output must be an object",
                    code="sandbox_invalid_json",
                    details={"sandbox_name": sandbox_name},
                )

            primary_ok = True
            return parsed
        finally:
            self._run_down(down_argv, sandbox_name, ignore_errors=not primary_ok)
