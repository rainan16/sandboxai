# ADR 0001: Open source only; Windows native, WSL2, Linux, macOS

Status: Accepted — 2026-11-10

## Context
SandboxAI must be easy, lightweight, reliable and secure. The user requires open-source building blocks and support for Windows both natively and inside WSL2, plus Linux and macOS. A survey of existing tools found only Anthropic srt covers all four as a standalone tool, and its Windows backend is alpha.

## Decision
- SandboxAI and all runtime dependencies are open source (Apache-2.0 / MIT preferred; avoid AGPL dependencies).
- First-class targets: Windows (native), WSL2, Linux, macOS. Closed or SDK-only services are reference material only.

## Consequences
- Native Windows is the main engineering gap and a differentiator; it waits for srt's alpha Windows backend (ADR 0010, gap P1).
- Can study/borrow code from srt, Codex CLI sandbox, omac, nono (all Apache-2.0) with attribution.
