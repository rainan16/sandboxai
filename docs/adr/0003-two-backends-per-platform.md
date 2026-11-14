# ADR 0003: At most two backends per platform

Status: Superseded by [0010](0010-srt-as-engine.md) — 2026-11-14. One engine per platform for now: srt (CLAUDE.md hard requirement 5). A microVM opt-in is deferred (gap P3) and would need a new ADR.

## Context
Many approaches exist (OS primitives, containers, gVisor, microVMs). Supporting all would hurt reliability. User: "only the best 1-2 for each".

## Decision
| Platform | Default `--isolation os` | Opt-in `--isolation vm` |
|---|---|---|
| macOS | seatbelt (sandbox-exec SBPL) | microvm (libkrun / Hypervisor.framework) |
| Linux, WSL2 | bwrap (+ Landlock + seccomp) | microvm (libkrun / KVM) |
| Windows | wintoken (restricted user/AppContainer + Job Object + ACLs + WFP) | microvm (libkrun / WHP) |

Containers (Docker/Podman) and gVisor are not backends: heavier install, shared kernel or Linux-only.

## Consequences
- One policy format must map onto both levels on every OS.
- microVM in WSL2 depends on nested virtualization (Windows 11 x86_64 only); fall back is explicit, never silent (see ADR 0004).
