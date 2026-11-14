# ADR 0004: Fail closed; reject WSL1

Status: Accepted — 2026-11-10

## Context
Claude Code's sandbox fails open unless `failIfUnavailable` is set; Landrun's `--best-effort` silently drops rules. Silent downgrades are the most common way sandboxes lose protection.

## Decision
- If the selected backend cannot fully enforce the policy, `sandboxai run` exits with an error and a `sandboxai doctor` hint. It never runs the command unsandboxed and never silently switches to a weaker backend.
- WSL1 is detected (kernel osrelease) and rejected with an upgrade instruction.
- Features not yet implemented (e.g. a policy option a backend can't enforce) are errors, not no-ops.

## Consequences
- Some hosts can't run SandboxAI until prerequisites are installed; `doctor` must explain fixes clearly.
