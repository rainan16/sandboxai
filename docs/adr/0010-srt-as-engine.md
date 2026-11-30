# ADR 0010: Anthropic srt as the OS-level engine, unbundled for now

Status: Accepted — 2026-11-14. Partly supersedes 0002 (runtime dependencies), supersedes 0003 (backends) and 0006 (own socket bridge). Amended 2026-11-21 (mask mode rejected, reasons).

## Context
srt (`@anthropic-ai/sandbox-runtime`) already implements Seatbelt profiles (macOS), bwrap + netns + seccomp (Linux/WSL2) and an alpha Windows backend (sandbox user, WFP, NTFS ACEs), including mandatory write denies (.git/hooks, shell rc files). Maintaining our own seatbelt/bwrap/wintoken backends duplicates that work. Gaps in srt that sandboxai fills: `docs/research/srt-wrapper-gap-analysis.md` (W1–W11).

## Decision
- srt is the engine wherever it runs: macOS and Linux done (WSL2 partly verified, status.md); native Windows later (gap P1).
- sandboxai wraps srt: scrubbed env (allow list), generated settings file, credential deny list, preflight, agent presets, escape tests.
- Our proxy is srt's `parentProxy` and injects keys on routes. No srt mask mode (ADR 0007): strict mode (0012) and the planned git route limits (gaps F46) need our proxy to see route requests in plaintext; under mask mode srt terminates TLS and we see nothing. Mask mode also substitutes keys in bodies (srt #714), needs its CA trusted by every runtime inside (pinning breaks, Windows Schannel) and intercepts all allowed hosts.
- srt version is pinned (`backend.SrtVersion`); `doctor` refuses other versions.
- Agents are not pinned (they are not the security boundary and update often): `doctor` warns below the version a preset was tested with (`policy.ClaudeTestedVersion`, `policy.OpenCodeTestedVersion`), never blocks.
- Step 1: srt unbundled (user installs Node ≥ 22.12, srt via npm, ripgrep; Linux also bubblewrap, socat and `which`, which srt runs to find rg, bwrap and socat; minimal Arch and Fedora installs lack it, found by the distro containers 2026-11-29). Later: pre-bundle so users need no Node.
- One engine per platform for now (CLAUDE.md hard requirement 5): no microVM backend, no `--isolation` flag. A microVM opt-in is deferred (gap P3).

## Consequences
- 0002: sandboxai is still one Go binary, but no longer zero-dependency until srt is bundled.
- 0003/0006: our seatbelt and bwrap backends and our socket bridge are removed (backup in `misc/removed-non-srt/`); srt runs its own bridge on Linux. wintoken is replaced by srt's Windows backend if it matures.
- We depend on a beta research preview: track srt releases and re-run `doctor --test` on every version bump.
- Without mask mode each client needs a base URL or proxy setting. Revisit only if a needed tool supports neither, and then prefer a narrow per-host fix.
