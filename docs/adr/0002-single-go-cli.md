# ADR 0002: Single Go CLI, stdlib only, no daemon

Status: Accepted — 2026-11-10. Runtime dependencies amended by [0010](0010-srt-as-engine.md): srt needs Node + ripgrep until it is bundled.

## Context
"Lightweight and easy" means one download, no services, no runtime dependencies. Go cross-compiles to all targets as a static binary. omac (Go) shows the approach works.

## Decision
- One binary `sandboxai` for every command (`sandboxai help` lists them).
- Standard library only for now (no cgo). External tools only where unavoidable: srt and what it needs (Node, ripgrep; Linux also bubblewrap and socat), ADR 0010.
- No background daemon; the proxy lives for the duration of a run.

## Consequences
- One static binary per platform (~7 MB).
- A microVM backend (gap P3) would need cgo or an external runtime and a new ADR (hard requirement 5: one engine per platform).
