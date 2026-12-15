---
name: verify
description: Verify a change to sandboxai before committing, above all after a refactoring - static checks, unit tests, a behaviour diff of the CLI against a git ref (no diff expected for a pure refactoring), real sandboxed smoke runs, escape tests when the sandbox boundary was touched, weakened tests and stale docs. Use when asked to verify, double-check, "did I break anything", check a refactoring, or before committing a larger change.
---

# Verify

Report-only: find and explain problems, do not fix them unless asked. Paths
are relative to the repo root. Run the steps in order, stop at a failure only
if later steps depend on it (a build error), otherwise collect everything.

## 1. Scope

```bash
git status --short
git diff --stat HEAD          # uncommitted change; already committed: git diff --stat main...HEAD
```

Decide and say:
- **REF** to compare against: `HEAD` for uncommitted work, `main` (or the
  commit before the refactoring) when it is already committed.
- **Kind**: pure refactoring (no behaviour change expected) or behaviour
  change (feature/fix: which outputs should change, and why).
- **Boundary touched?** Anything in `internal/backend`, `internal/proxy`,
  `internal/session`, or in `internal/policy` deny/allow/hide/validate code.

## 2. Static checks + unit tests

```bash
make check     # gofmt -w, staticcheck + go vet for darwin/linux/windows, go test -race
git status --short   # gofmt -w may have rewritten files: list them
```

## 3. Behaviour diff (the refactoring guardrail)

```bash
.claude/skills/verify/behavior-diff.sh REF
```

It builds the binary at REF (temporary worktree) and from the working tree,
runs ~30 CLI cases with both (help, `allow list`, `strict`, `--dry-run` for
env/secrets/grants/strict/local ports/srt JSON, the claude/opencode/bash/zsh
presets, refusals such as `~` as workdir, `/` grant, `*.*.x`, secret `--env`,
and scratch-HOME runs), normalizes the proxy port and prints a per-case diff.
Nothing runs in a sandbox. Exit 0 = identical, 1 = differences, 2 = setup error.

- Pure refactoring: **any diff is a finding.**
- Behaviour change: every changed case must be explained by the intended
  change; list the cases and the reason. Unexplained diff = finding.
- Changed code no case reaches (a new flag, preset, refusal)? Add a case to
  `cases=(...)` in the script (`NAME|proj|home|scratch|ARGS`) and rerun.

## 4. Tests not weakened

```bash
git diff REF -- '*_test.go'
```

Flag removed tests or assertions, new `t.Skip`, loosened expectations
(exact match -> `Contains`, error check dropped) that the change does not
justify. For a refactoring, tests should change only in names/signatures.

## 5. Real sandboxed runs

```bash
.claude/skills/run-sandboxai/smoke.sh             # always; ~10 s, no API cost
.claude/skills/run-sandboxai/smoke.sh --escape    # boundary touched (step 1): + doctor --test
.claude/skills/run-sandboxai/linux/linux.sh --escape   # boundary touched: the same on Linux, locally (podman/docker, ~1 min)
.claude/skills/run-sandboxai/linux/ubuntu.sh --escape  # boundary or Linux backend/doctor touched: real Ubuntu 24.04 (Lima VM)
REL=26.04 .claude/skills/run-sandboxai/linux/ubuntu.sh --escape
```

On a Mac, run the Linux lines whenever the boundary was touched; don't defer
them to CI. Shared policy code runs on Linux too. Arch is optional on a Mac,
only when asked: `linux/arch.sh --escape` (x86_64 under QEMU, ~20 min first
run); CI's `escape-distro (arch)` covers it. If podman isn't running,
`podman machine start` first. A fresh Ubuntu VM needs `ubuntu.sh userns-off`
once (see the run-sandboxai skill). When the Linux runs are done (passed or
not), stop the VMs: `.claude/skills/run-sandboxai/linux/ubuntu.sh stop`
(and `arch.sh stop` if it ran; ~4 GB RAM each); the next run starts them again.

`--claude` (one real `claude -p`, uses the login) only when the claude preset,
the proxy routes or the session env changed. See the `run-sandboxai` skill
for gotchas (scratch HOME, saved allowances).

## 6. Platforms

`make check` already vets and lints for linux and windows. Linux escape tests
run locally in step 5 (Debian container; Ubuntu 24.04/26.04 VMs with the
AppArmor restriction, ADR 0015) and in CI on every PR and push to main
(`escape-linux`, `escape-distro`); the macOS escape tests run there too
(`escape`). WSL2 is not covered by either. If the boundary or macOS backend
code changed, say the PR's CI result is pending until it is green.

## 7. Docs and leftovers

For each renamed or removed identifier, flag, file or error message:

```bash
git grep -n 'OLD_NAME' -- docs README.md CLAUDE.md SECURITY.md .claude/skills cmd internal
```

Also: `cmd/sandboxai` help text still matches the flags; `docs/progress/status.md`
and `gaps.md` reflect the change if it is user-visible (see memory: docs sweep).

## 8. Report

Lead with the verdict, then a short table:

| Step | Result |
|---|---|
| make check | PASS / FAIL (first error) |
| behaviour diff vs REF | identical / N cases changed: explained / unexplained |
| tests | unchanged / weakened: where |
| smoke (+ escape) | N PASS, M FAIL (names) |
| docs | clean / stale references: file:line |
| smoke + escape on Linux (container, Ubuntu 24.04/26.04) | N PASS, M FAIL |
| not run | e.g. WSL2, `--claude` |

Never call a step passed that was skipped or failed; quote failing output.
