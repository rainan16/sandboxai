# ADR 0017: No extra layers, no telemetry

Status: Accepted — 2026-11-21

## Context
Tools offer to sit between the agent and this repo (context layers, code maps, "learnings" stores, MCP servers, hooks). Trigger: Trail-Code (trailhq, MIT, npm/Node 22) was evaluated 2026-11-21. It has telemetry on by default, writes user-level files such as `~/.claude/settings.json` (all repos, and sandboxai runs use `CLAUDE_CONFIG_DIR=~/.claude`), reads past Claude sessions and PR comments, and its benchmarks are self-reported. The repo is small (36 Go files, ~8.5k lines at the time) and already keeps its context in `CLAUDE.md`, `docs/progress/`, ADRs and `key-decisions.md`.

## Decision
- No extra layer in the development workflow or the runtime (context layers, code maps, learnings stores, agent hooks/MCP servers from third parties) unless a concrete need outweighs its risk, decided in a new ADR.
- No telemetry: sandboxai sends none, and tools or dependencies with telemetry on by default are rejected.
- Project context stays in the existing docs; no second store.

## Rejected
- Trail-Code: little gain for a repo this size, duplicate context store, telemetry on by default, global config changes, extra npm/Node dependency.

## Consequences
- New tools and dependencies are checked for telemetry, global config writes and data they read before adoption.
- Compatibility of such tools with sandboxai (e.g. their hooks inside a sandboxed run) is a product question for `gaps.md`, not a reason to use them here.
