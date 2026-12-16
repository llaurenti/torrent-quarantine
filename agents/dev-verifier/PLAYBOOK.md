# dev-verifier

0-token independent verifier (`scripts/dev_verifier.py`). It never calls a model.

For each `role:mesh.dev.verifier` task it checks the executor's worktree:

1. The worktree lives under `agents/var/worktrees/` (anything else is dead-lettered).
2. The diff since the fork point is non-empty and does not touch `CONSTITUTION.md`, `scripts/check_invariants.py`, or `[tool.invariants]`.
3. `scripts/check_invariants.py --root <worktree>` passes with zero errors.

Pass: `approval_req` to `role:human.approver`. Fail: a `task` with the failure list back to `role:mesh.dev.executor`.
