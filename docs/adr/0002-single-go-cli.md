# ADR 0002: Single Go CLI, stdlib only, no daemon

Status: Accepted — 2026-11-10. Runtime dependencies amended by [0010](0010-srt-as-engine.md): srt needs Node + ripgrep until it is bundled.

## Context
"Lightweight and easy" means one download, no services, no runtime dependencies. Go cross-compiles to all targets as a static binary. omac (Go) shows the approach works.

## Decision
- One binary `sandboxai` (commands: run, doctor, version; internal `__bridge`).
- Standard library only for now (no cgo). External OS tools only where unavoidable (bubblewrap on Linux, sandbox-exec on macOS).
- No background daemon; the proxy lives for the duration of a run.

## Consequences
- Binary ~3.5 MB per platform.
- libkrun microVM backend needs cgo or an external runtime (smolvm/microsandbox) — decide in a later ADR.
- Pure-Go replacements for bubblewrap (direct namespaces + Landlock + seccomp) could remove the last Linux dependency later.
