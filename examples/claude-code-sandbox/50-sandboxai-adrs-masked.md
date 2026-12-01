# `50-sandboxai-adrs-masked.json`, setting by setting

What each setting in [`50-sandboxai-adrs-masked.json`](50-sandboxai-adrs-masked.json) does and why
it's there. ADR numbers refer to `docs/adr/`, IDs like G29 to `docs/progress/gaps.md`. Install
steps, the ADR mapping and known costs are in the [README](README.md).

The file sets up Claude Code's built-in sandbox to follow sandboxai's decisions as far as Claude's
settings allow, with the GitHub and GitLab tokens masked instead of hidden. Keep in mind: the
sandbox covers **Bash commands only**. Claude itself, its Read/Edit/Web tools, MCP servers and hooks
run on the host, so some rules below exist twice, once for the OS sandbox and once as a permission
rule for Claude's own tools.

Checked on macOS (2026-12-01) with `claude --settings` and as a managed drop-in; Linux is untested.

## `deniedMcpServers`

| Entry | Why |
|---|---|
| `claude-in-chrome` | Drives your real Chrome with your sign-ins. It runs outside the sandbox and ignores the network allowlist. Tested: 20 Chrome tools with `--chrome` without this file, none with it |
| `computer-use` | Clicks and types on your desktop, outside the sandbox. Desktop app only, so not tested here |

`ide` stays allowed: it only shows diffs and diagnostics, and denying it breaks IDE integration.

## `permissions`

| Setting | Value | Why |
|---|---|---|
| `disableBypassPermissionsMode` | `"disable"` | No mode that skips every prompt and check. sandboxai never runs anything unchecked (ADR 0004) |
| `blockReadsOutsideWorkingDirectories` | `true` | Hides home except the working folders, for Bash (OS level) and Claude's Read tool. This is sandboxai's "home hidden" rule (ADR 0008, G1), and it makes long per-file deny lists unnecessary |

### `permissions.deny`

| Rule | Why |
|---|---|
| `WebFetch` | WebFetch runs in Claude's process on the host, so it ignores `sandbox.network`. Inside sandboxai every fetch goes through the allowlist; here only Bash does, so use `curl` in Bash instead (ADR 0012) |
| `Read(**/.env)`, `.env.*`, `.envrc`, `*.env`, `.env-*`, `.env_*`, `.envs`, `.secrets` | The project folder is readable, but env files in it stay hidden. Same names as sandboxai's list (ADR 0008, F64). This covers the Read tool; `sandbox.filesystem.denyRead` covers Bash |
| `Edit(**/.claude/workflows/**)`, `Edit(**/.claude/scheduled_tasks.json)` | The host Claude runs these files later on its own, so code planted there would escape (G30). Claude's sandbox already protects them from Bash; this rule makes sure the Edit and Write tools are refused too (tested) |
| `Edit(**/opencode.json)`, `opencode.jsonc`, `.opencode/**` | OpenCode on the host loads project config, plugins, tools and agents from these (ADR 0016) |
| `Edit(**/.git/info/**)` | Host git trusts `info/` (exclude, attributes, sparse-checkout) (G28) |
| `Edit(**/.git/commondir)` | Can point host git at another git folder with planted config or hooks (G28) |
| `Edit(**/.git/config.worktree)` | Per-worktree config: `core.fsmonitor` or `core.hooksPath` there would run on the host (G28) |
| `Edit(**/.git/objects/info/alternates)` | Makes host git read objects from any folder (G28) |

Claude's own sandbox already protects `.git/hooks`, `.git/config`, `.claude/settings*.json`,
`hooks`, `skills`, `commands`, `agents`, `workflows`, `scheduled_tasks.json`, `.mcp.json`, shell
rc files, `.vscode` and `.idea`. The rules above add what sandboxai protects on top. `Edit` deny
rules also feed the sandbox's `denyWrite`, so they block Bash at the OS level too (tested on macOS:
a Bash write to `.git/info` fails with `Operation not permitted`). On Linux `denyWrite` accepts only
a trailing `/**`, so these `**/…` rules probably cover only the Edit tool there (untested).

## `env`

| Variable | Value | Why |
|---|---|---|
| `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` | `"1"` | Removes credentials from the environment of Bash commands, hooks and MCP servers, recognized by name or value (ADR 0005: secrets never inside). It deliberately leaves GitHub tokens in place, which is why they are listed under `envVars`. On Linux it also sandboxes `!` commands. Cost: sandboxed Bash asks for approval every time |
| `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` | `"1"` | No telemetry, error reports or feedback surveys (ADR 0017). Also stops the auto-updater, as sandboxai does |

## `sandbox`

| Setting | Value | Why |
|---|---|---|
| `enabled` | `true` | Runs Bash commands in srt: Seatbelt on macOS, bubblewrap on Linux and WSL2 |
| `failIfUnavailable` | `true` | Refuses to start when the sandbox can't run, instead of running commands unsandboxed (ADR 0004). On native Windows Claude then won't start, like sandboxai |
| `allowUnsandboxedCommands` | `false` | No retry outside the sandbox (`dangerouslyDisableSandbox`) after a block. With it set from `--settings` or managed settings the sandbox is "admin-required", and repo settings that loosen it are ignored (ADR 0009) |
| `autoAllowBashIfSandboxed` | `true` | No prompt for sandboxed Bash, since the sandbox is the boundary. Has no effect while `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` is set; takes over if you drop the scrub |
| `excludedCommands` | `[]` | Nothing runs outside the sandbox. Excluded commands get no filesystem or network limits at all |
| `enableWeakerNestedSandbox` | `false` | Keeps `/proc` isolated (Linux). Only for a container that is already the boundary |
| `enableWeakerNetworkIsolation` | `false` | No access to macOS `trustd` (only needed behind a TLS-intercepting corporate proxy) |
| `allowAppleEvents` | `false` | Sandboxed commands can't launch apps or send AppleScript outside the sandbox (macOS) |
| `allowNestedUserNamespaces` | `false` | No user namespaces inside (Linux). Allowing them turns off a security boundary |

### `sandbox.filesystem.denyRead`

| Entry | Why |
|---|---|
| `~/**/.env` and the same seven other names as above | Env files in projects stay unreadable for Bash at the OS level (ADR 0008, F64). They start at `~/`, so a project outside home (`/srv`, `/Volumes`) needs its own entries. On Linux srt matches only files present at start (G8) |

### `sandbox.credentials.files`

A backstop: `blockReadsOutsideWorkingDirectories` already hides these. They matter if home gets
reopened (`/add-dir ~`, a broad `allowRead`), because an exact deny still holds inside a broader
allow. sandboxai's own list is longer (`policy.homeDeny`); add more if you ever reopen home.

| Path | Holds |
|---|---|
| `~/.ssh` | SSH keys |
| `~/.aws` | AWS credentials |
| `~/.config/gh` | GitHub CLI token |
| `~/.git-credentials` | Passwords and tokens stored by git |
| `~/.netrc` | Logins for curl, git and ftp |
| `~/.claude/.credentials.json` | Claude login (Linux; macOS keeps it in the Keychain) |
| `~/.claude.json` | Claude config: MCP server env and headers, account |
| `~/.claude.json.backup*`, `~/.claude/backups` | Copies of `~/.claude.json`. sandboxai's claude preset exposes these today (G29). On Linux the wildcard entry may be skipped or match only files present at start (G8); the folder entry still applies |
| `~/Library/Keychains` | macOS keychains: Claude login, saved passwords |

### `sandbox.credentials.envVars`

Exact names only; there is no "secret-looking name" rule like sandboxai's. `deny` removes the
variable from Bash, `mask` hands in a placeholder.

| Name | Mode | Why |
|---|---|---|
| `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN` | deny | Model credentials. Claude itself keeps using them; only its subprocesses lose them (ADR 0005) |
| `CI_JOB_TOKEN` | deny | Only exists inside GitLab CI jobs |
| `GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN` | deny | The scrub leaves GitHub tokens in place, so every GitHub variable must be listed |
| `GH_TOKEN`, `GITHUB_TOKEN` | mask, for `api.github.com` and `github.com` | Bash sees `fake_value_<uuid>`; Claude's proxy puts the real token back only on requests to those two hosts. `gh` keeps working, and the model never sees the token in env, logs or output. Tested: both show only the placeholder inside |
| `GITLAB_TOKEN`, `GLAB_TOKEN` | mask, for `gitlab.com` | The same for `glab` and the GitLab API. Self-hosted GitLab: put your host in `injectHosts` and `allowedDomains` instead |

**Risk of masking:** the proxy also replaces the placeholder in request bodies. A prompt-injected
command can post `$GH_TOKEN` into a gist or issue on `api.github.com` (or `$GITLAB_TOKEN` into a
snippet or issue on `gitlab.com`) and read the real token back, and the post may be public. Use a fine-grained token with the fewest scopes. sandboxai avoids
this by adding keys only to request headers on fixed routes (ADR 0005). `deny` beats `mask` for the
same name in any settings file, so these four names must not appear as `deny` anywhere else.
The model credentials are never masked: masked for `api.anthropic.com`, a command could ask the model
to repeat the key and get the real one back in the reply.

## `sandbox.network`

| Setting | Value | Why |
|---|---|---|
| `strictAllowlist` | `true` | Unlisted hosts are refused without asking, like sandboxai's allow list. Tested: `403 host is not on the allow list` |
| `tlsTerminate` | `{}` | Required for masking: the proxy decrypts HTTPS with a temporary per-session CA to swap the placeholder. sandboxai never does this (ADR 0007); it is the price of masking |
| `allowedDomains` | `github.com:443`, `api.github.com:443`, `gitlab.com:443` | Only what the masked tokens need, port 443 only. An entry without a port allows every port (sandboxai: 443 and 80, G5). Add your own hosts in `~/.claude/settings.json`. Claude's API traffic doesn't pass the sandbox, so `api.anthropic.com` isn't needed |
| `allowLocalBinding` | `false` | No dev servers and no connections to localhost services (ADR 0013). macOS only; on Linux each command has its own localhost |
| `allowAllUnixSockets` | `false` | No Unix sockets: `docker.sock` alone would mean control of the host. On WSL2 it would also reopen the `cmd.exe` interop |
| `allowUnixSockets` | `[]` | No exceptions (macOS) |
| `allowMachLookup` | `[]` | No extra macOS services; listed services are reachable unconfined |
