# ADR 0011: Tell agents about the sandbox through their presets

Status: Accepted — 2026-11-14. Amended 2026-11-14 (folders, strict mode), 2026-11-15 (local ports, `sandboxai help`, OpenCode), 2026-11-18 (Claude settings sentence), 2026-11-30 (Linux variant named).

## Context
When a host is not on the allow list, the agent should know it is a deliberate block, not an outage, so it reports it instead of retrying or looking for a way around. srt and our proxy already answer with a clear 403 (`host is not on the allow list`, `blocked by sandbox policy`, `X-Proxy-Error`), and curl shows it. But agents fetch with Node: `fetch` ignores `HTTPS_PROXY` and fails with `fetch failed` / `ENOTFOUND`; with `NODE_USE_ENV_PROXY=1` it fails with `Request was cancelled.` The status and reason are lost. Without TLS interception (ADR 0007) we cannot add a readable error page. No agent-neutral channel reaches the model.

## Decision
- One agent-neutral text, `policy.SandboxNote`:
  - you are in a sandbox; the allowed hosts (final list: saved allowances + flags), what a block looks like, do not retry or work around it, tell the user to run `sandboxai allow net HOST` and restart;
  - the writable folders (workdir + granted) and extra read-only folders (user grants only, not the preset's config dirs); a denied path is a deliberate `EPERM` (Linux variant, `Grants.Linux`: `No such file or directory` for hidden paths, `Read-only file system` for system folders, home writes thrown away; private localhost, all Unix sockets blocked); fix `sandboxai allow read|write PATH`;
  - in strict mode (ADR 0012): the model API's own web search, web fetch and MCP connector are blocked too; `sandboxai allow web-search` while search is blocked;
  - whether local ports are allowed, blocked, or blocked by strict mode (ADR 0013);
  - a pointer to `sandboxai help` when the binary is readable inside (outside home or below a granted folder; not after `go install` to `~/go/bin`); allowances still change only on the host.
- Each agent preset delivers it in the agent's own documented way: `Agent{Setup, Instruct}`. `Instruct` is nil for agents without a model (shells).
- Claude Code: `--append-system-prompt`, merged into the user's own if given; not added to subcommands (`claudeSubcommands`). Interactive sessions (not `-p`/`--print`) also get a Claude-only sentence naming its read-only settings files (user and project `settings*.json`, `CLAUDE.md`, hooks, skills, commands, agents, plugins, keybindings): `/model`, `/permissions` and memory edits last one session; lasting changes on the host, one run: `--model`. Claude's own EPERM message names no fix. Not `/config`: some options go to the sandbox's own `.claude.json` (writable, kept). Per-preset hook for other agents: gaps F44.
- OpenCode (ADR 0016): an `instructions` file in the inline config (`OPENCODE_CONFIG_CONTENT`), joined with the user's own instructions; OpenCode has no flag for system prompt text. All commands get it (subcommands without a model ignore it).
- Codex: with its preset.
- Our proxy keeps answering denials and internal addresses with 403 `blocked by sandbox policy (deliberate, not a network error)` + `X-Proxy-Error: blocked-by-sandboxai-policy` for tools that show it.

## Rejected
- `AGENTS.md` / `CLAUDE.md` written into the project: closest to a cross-agent standard, but changes the user's repo and leaks into host sessions.
- Undocumented agent env vars (e.g. Claude's `CLAUDE_CODE_APPEND_PROMPT_HEAD`): unstable, still agent-specific.
- `NODE_USE_ENV_PROXY=1` by default: the error is no clearer.

## Consequences
- Verified with a real `claude -p` run: Claude names the blocked host as a sandbox policy block, does not retry, suggests the fix.
- Shells and `-- CMD` get no note; generic clients still see `fetch failed` (gap F23). `sandboxai help` inside explains defaults and block messages to them.
- It is guidance, not enforcement: an agent ignoring it still hits the same blocks (SECURITY.md).
- The Claude subcommand list must be re-checked when bumping the tested Claude version (gap F24).
- Allow-list changes need a restart (gap F9).
