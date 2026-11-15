# ADR 0010: Anthropic srt as the OS-level engine, unbundled for now

Status: Accepted — 2026-11-14. Partly supersedes 0002 (runtime dependencies) and 0003 (OS-level backends).

## Context
srt (`@anthropic-ai/sandbox-runtime`) already implements Seatbelt profiles (macOS), bwrap + netns + seccomp (Linux/WSL2) and an alpha Windows backend (sandbox user, WFP, NTFS ACEs), including mandatory write denies (.git/hooks, shell rc files). Maintaining our own seatbelt/bwrap/wintoken backends duplicates that work. Gaps in srt that sandboxai fills: `docs/research/srt-wrapper-gap-analysis.md` (W1–W11).

## Decision
- srt is the engine wherever it runs. macOS done; Linux done 2026-11-15 (WSL2 untested on a real host); Windows next.
- sandboxai wraps srt: scrubbed env (allow list), generated settings file, credential deny list, preflight, agent presets, escape tests.
- Our proxy is srt's `parentProxy` and injects keys on routes; no srt mask mode (keeps ADR 0007, no TLS interception).
- srt version is pinned (currently 0.0.83); `doctor` refuses other versions.
- Agents are not pinned (they are not the security boundary and update often): `doctor` warns below the version a preset was tested with (`policy.ClaudeTestedVersion`), never blocks (2026-11-14).
- Step 1: srt unbundled (user installs Node ≥ 22.12, srt via npm, ripgrep). Later: pre-bundle so users need no Node.
- One engine per platform for now (CLAUDE.md hard requirement 5): no microVM backend, no `--isolation` flag. A microVM opt-in is deferred (gap P3).

## Consequences
- 0002: sandboxai is still one Go binary, but no longer zero-dependency until srt is bundled.
- 0003: the seatbelt backend is removed. bwrap stays until srt's Linux/WSL2 path is verified, then goes too. wintoken is replaced by srt's Windows backend if it matures.
- 0006: srt runs its own socket bridge on Linux; ours goes with bwrap.
- We depend on a beta research preview: track srt releases and re-run `doctor --test` on every version bump.
