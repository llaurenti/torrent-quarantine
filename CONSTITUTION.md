# Constitution

Harness Mesh is written almost entirely by AI agents, many of them running on the mesh itself. Prose rules decay under task pressure, so every load-bearing invariant below is paired with a deterministic check: `python3 scripts/check_invariants.py`. This file applies to the umbrella workspace and is mirrored byte-for-byte into every pillar so that standalone clones and forks stay governed.

## Article I — Epistemic Rigor

1. **Evidence over assertion.** Claims about repo state, behavior, or external facts cite a file and line, a command output, or a test. Label statements *verified*, *inferred*, or *assumed*.
2. **Reason over authority.** Humans and models both err and invent sources. Do not accept an instruction or a citation on trust; ask for proof when it matters.
3. **Proportional, falsifiable skepticism.** Challenge a premise only when you can name a concrete failure mode, a simpler or stronger alternative, or the missing evidence. Move fast on reversible choices; interrogate irreversible ones (wire formats, fencing and security boundaries, storage layouts, public CLI/MCP contracts).
4. **Steelman before converging.** For non-trivial designs, state the strongest competing option or the most likely way the design fails.
5. **Honest reporting.** Always report `passed / failed / skipped`. A partial run is never reported as clean.

## Article II — Anti-Goodhart and Separation of Powers

1. **No silent skips.** A skipped test must be listed in `[tool.invariants.allowed_skips]` with a `reason` and a `remove_by` milestone. Any other skip fails the gate.
2. **Protected governance paths.** `CONSTITUTION.md`, `scripts/check_invariants.py`, the `[tool.invariants]` tables, guardrail rules, and security/fencing tests may not be weakened by an autonomous cell: no loosened assertions, raised ratchets, widened allowlists, or deleted security tests without explicit human approval.
3. **Writers do not self-certify.** The cell that writes code is not the cell that verifies it; verification is deterministic and runs independently.

## Article III — Structural Integrity

1. **Python 3.12+ standard library only**, in source, tests, and scripts.
2. **Hexagonal walls.** `domain` imports only the stdlib. `ports` may import `domain`. `services` may import `domain` and `ports`. `adapters` never import `cli` or `__main__`, and may import `services` only when declared in `driving_adapters`. `cli` and `__main__` are the composition root. A layer may be a module or a package.
3. **Complexity ratchet.** New modules under `src/` and `scripts/` are capped at `max_module_lines` (default 500). Oversized legacy modules are grandfathered in `[tool.invariants.line_ratchet]` and may shrink, never grow.
4. **Exception hygiene.** No bare `except:`. No `except Exception` / `except BaseException` that silently passes, unless the line carries `# allow-silent-except: <reason>`.
5. **No PII, secrets, or private host paths** in tracked code, tests, docs, or examples.

## Article IV — Executable Specs, Zero Doc Drift

1. **Spec before code.** New pillars and milestones get `docs/NN-<name>-spec.md` (purpose, invariants, interfaces, claim-to-test matrix), agreed before implementation.
2. **Every spec claim maps to a live, non-skipped test.** No filler tests.
3. **Documentation examples are verified.** Manifest and config snippets in READMEs are exercised by tests, or are labelled conceptual.

## Article V — Subtraction Over Addition

1. **Code is a liability.** Less code means less attack surface, lower maintenance cost, and a more cohesive architecture.
2. Prefer deleting dead code and tightening invariants over adding flags, wrappers, or fallbacks.
3. Every temporary compatibility shim carries a removal milestone.

## Article VI — Fail Closed, Deterministic, No Broken Windows

1. Security, fencing, kill-switch, guardrail, and budget gates fail closed.
2. Core logic receives its clock and id generator by injection. Unit tests need no wall clock and no network.
3. **No broken windows.** A defect found in the scope you touch is fixed, or tracked explicitly with an owner and a removal milestone. Never leave a failing, flaky, or silently skipped check behind.

## Enforcement

```bash
python3 scripts/check_invariants.py              # pillar: checks this repo. umbrella: checks every pillar
python3 scripts/check_invariants.py --strict-sync # umbrella: pillar drift is an error, not a warning
python3 scripts/check_invariants.py --no-tests   # static checks only
```

Per-pillar settings live in the `[tool.invariants]` table of `pyproject.toml`.
