# Claude Code's built-in sandbox vs sandboxai (2026-12-01)

Question: can Claude Code's own sandbox (`sandbox` settings, `/sandbox`), which also runs on srt
(Seatbelt / bubblewrap + proxy), replace sandboxai? Source: code.claude.com/docs/en/settings-reference
("Sandbox settings") and code.claude.com/docs/en/sandboxing, read 2026-12-01. A settings file that
follows these decisions as far as Claude's settings allow: `examples/claude-code-sandbox/`.

**Answer: no, not as a replacement.** Same engine, but it sandboxes a different thing.

## What it sandboxes

- `sandbox.enabled` sandboxes **Bash tool commands** and their subprocesses. Claude's own process,
  MCP servers and hooks run on the host.
- Read/Edit/WebFetch tools are governed by permission rules in Claude Code (Read deny rules feed
  `denyRead`, Edit rules feed `allowWrite`/`denyWrite`, `WebFetch(domain:)` rules feed the domain lists).
  The OS boundary applies to Bash subprocesses.
- Platforms: macOS, Linux, WSL2. Native Windows is not supported.

## Against our hard requirements

| | Claude built-in | sandboxai |
|---|---|---|
| Sandboxed | Bash commands only | Whole agent process, incl. MCP servers, hooks |
| API token / OAuth login | In Claude's process (the agent) | On the host; placeholder inside (req. 3, ADR 0005) |
| Default reads | Whole filesystem, incl. credential files | Home hidden, credential deny list (ADR 0008) |
| Credential list | "only the entries you list; there is no built-in credential deny list" | Built in |
| Sandbox fails to start | Runs unsandboxed unless `failIfUnavailable` | Refuses to run (ADR 0004) |
| Escape hatch | `allowUnsandboxedCommands` default `true` (`dangerouslyDisableSandbox` retry) | None |
| Policy source | Settings files, partly the repo's `.claude/settings.json` | Host-only user config, repo config never loaded (ADR 0009) |
| Agents | Claude only | Claude, OpenCode, any `-- CMD` |
| Native Windows | No | Target (req. 2) |

Requirement 3 alone rules it out: the process holding the token is the agent. Only Bash subprocesses
get scrubbed (`CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`) or masked env. It is also Claude Code policing
itself: a bug, a prompt injection through a non-Bash tool, or an MCP server is outside the boundary.

## Settings worth knowing (and where they match us)

- Domains: `allowedDomains`/`deniedDomains`, optional `:port`, deny wins. An entry without a port matches
  every port (ours: 443/80 unless named, G5). `strictAllowlist` (default `false`) denies unlisted hosts;
  otherwise the permission mode decides (may prompt, `bypassPermissions` allows).
- `allowLocalBinding`: macOS only, own loopback per command on Linux (same as ADR 0013 / P6).
- `allowUnixSockets`: macOS only; Linux has only `allowAllUnixSockets` (seccomp can't see paths; on WSL2
  it reopens the `cmd.exe` interop socket).
- `httpProxyPort`/`socksProxyPort`: replace Claude's proxy with your own (it stops applying its lists).
  No `parentProxy` key here (we use srt's `parentProxy`, ADR 0005).
- `credentials.files` / `credentials.envVars`: `deny` hides; `mask` hands in a sentinel the proxy swaps
  for the real value on `injectHosts`. `mask` needs `tlsTerminate` (experimental MITM CA). Plus AWS
  SigV4 re-signing (`awsPairs`, `sigv4`).
- Linux globs: `allowWrite`/`denyWrite` only trailing `/**`; nonexistent `allowWrite` paths have no effect.
- Weakening switches (all default off): `enableWeakerNestedSandbox` (Docker `/proc`),
  `enableWeakerNetworkIsolation` (macOS trustd, Go TLS behind MITM), `allowAppleEvents`,
  `allowNestedUserNamespaces`.
- `ignoreViolations`: silences expected violation reports; access still blocked.

## Online research (2026-12-01): what else turned up

Sources: code.claude.com/docs/en/sandboxing; the managed-settings samples in
github.com/anthropics/claude-code `examples/settings/` (`settings-hipaa.json`, `README-hipaa.md`,
`settings-strict.json`, `settings-bash-sandbox.json`); press and advisories on Claude Code sandbox
escapes in 2026 (secondary sources, CVE numbers and dates not checked against the advisories).

**Anthropic's own docs agree with our design.** "The sandbox covers shell commands only": Read, Edit,
Write, WebFetch, WebSearch, command hooks, local MCP servers, plugin monitors, LSP servers, the status
line and `apiKeyHelper` "run with your full access". To put them behind one boundary, "run the Claude
Code process itself in a container, virtual machine, or the sandbox runtime", which is what sandboxai
does. `!` shell-mode commands run unsandboxed, except in background sessions and in Linux sessions with `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` set. Native Windows: "Claude Code runs commands unsandboxed".

**Reported escapes, and whether they apply to sandboxai:**

| Issue (2026) | Applies? |
|---|---|
| Read tool bypassed Bash env scrubbing (in-process file access) | Not that path: the whole process is sandboxed. But the host's `~/.claude.json` backups are readable inside (G29, open) |
| Missing `.claude/settings.json` got no mount protection under bwrap (CVE-2026-25725) | Handled: F55 creates missing files before the run |
| Unsandboxed parent followed symlinks planted by the sandbox (CVE-2026-39861) | Host-side checks: `.git` checks use `Lstat` (`gitdir.go`), F55's `.git/info/exclude` line only for files whose resolved path stays in the repo (`agents.go`); agent config through a symlink warned (`linked.go`, G27) |
| Null byte in the SOCKS5 hostname bypassed srt's allowlist (fixed March 2026) | Not through our HTTP proxy: its Go resolver refuses a NUL name (`invalid argument`, checked 2026-12-01). srt's own SOCKS listener may not go through our proxy, so that path relies on srt's fix (0.0.83 is newer than it; not checked) |
| Worktree escape (fixed in 2.1.163) | Details not read; G28 covers worktree folders |
| Domain fronting: the allowlist trusts the client-supplied hostname | Yes, the same holds for us (CONNECT passthrough, ADR 0007): G32 |

**Claude's protected paths compared with our deny-write list** (`ProjectAgentConfig`, `GitDenyWrite`):
same set, except two newer files the host Claude runs on its own: `.claude/workflows` and
`.claude/scheduled_tasks.json` (G30). Claude also blocks files that would turn the workdir into a bare
git repo (top-level `HEAD`, `objects`, `refs`, `config`). We only cover subfolder repos as "unchecked" in G28.

**Found through the HIPAA sample (checked live 2026-12-01):** its credential list includes
`~/.claude.json.backup*` and `~/.claude/backups`. Claude Code writes copies of the host `~/.claude.json`
to `~/.claude/backups/`. The claude preset grants `~/.claude`, so the sandboxed agent can read them
(`wc -c` inside the sandbox succeeded), including MCP server env vars and headers that G16 keeps on the
host, and `oauthAccount` (G29). Other credential paths in the sample that we don't list:
`~/.config/git/credentials`, `~/_netrc`; they only matter with a grant, since home is hidden (G31).

## Possible uses for sandboxai

1. **Inner second layer** (F66, untested): the claude preset passes `--settings` with `sandbox.enabled`,
   `failIfUnavailable`, `allowUnsandboxedCommands: false`. Risks: nesting likely fails (Seatbelt in
   Seatbelt on macOS; bwrap in bwrap needs user namespaces on Linux), and it touches agent permissions,
   which presets avoid (F25). Needs a nesting test first.
2. **User-defined masked secrets** (F65): per-secret placeholder plus `injectHosts`-style host list, done on
   our routes in headers only, without TLS interception. Claude's `mask` also rewrites bodies, so a host
   that stores input hands the real key back (tested with httpbin, see the example README;
   sandbox-runtime #714).
