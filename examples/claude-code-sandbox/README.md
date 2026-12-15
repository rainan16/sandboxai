# Claude Code's built-in sandbox, set up like sandboxai

For people who run `claude` without sandboxai. These files bring Claude Code's own sandbox
(`/sandbox`, srt underneath) as close to sandboxai's decisions (`docs/adr/`) as its settings allow.
**It is weaker by design:** only Bash commands are sandboxed, while Claude itself, its file and web
tools, MCP servers and hooks run on the host. See
[`docs/research/claude-builtin-sandbox-2026-12.md`](../../docs/research/claude-builtin-sandbox-2026-12.md).

Status: checked on macOS with `claude --settings` (2026-12-01). Home, `~/.ssh` and a `.env` file in
the project are unreadable at the OS level, and the Read tool refuses the `.env` too. Unlisted hosts
are refused without a prompt (`403 host is not on the allow list`), and a masked `GH_TOKEN` shows
only its sentinel. The masked file also works as a macOS managed drop-in (same checks, plus the
GitLab masks and no Chrome tools with `--chrome`). Linux is untested. Written from code.claude.com/docs
(settings reference, sandboxing, managed settings). Needs Claude Code v2.1.305 or later
(`allowNestedUserNamespaces`).

## Files

| File | What |
|---|---|
| `50-sandboxai-adrs.json` | The baseline. Fail closed, no escape hatch, home hidden, credential deny list, network allowlist that never prompts, no telemetry. Bash still asks per command (see Known costs) |
| `60-mask-secrets.example.json` | Only the masking part: a placeholder token the proxy swaps for the real one, the way sandboxai does. Needs TLS interception (see below) |
| `50-sandboxai-adrs-masked.json` | 50 and 60 merged, ready to use: `GH_TOKEN`/`GITHUB_TOKEN` are masked for `github.com`/`api.github.com` and `GITLAB_TOKEN`/`GLAB_TOKEN` for `gitlab.com` instead of denied (the GitHub Enterprise variants stay denied), and those hosts are allowed. Read the echo-back risk below first. Every setting explained: [`50-sandboxai-adrs-masked.md`](50-sandboxai-adrs-masked.md). Install it **instead of** file 50, not as well: lists merge across drop-ins, and file 50's `deny` would beat the `mask` |

## Install

Install as a managed-settings drop-in: root-owned, so neither the agent nor a repo can change it, and
it makes the sandbox "admin-required" (Claude then ignores repo settings that loosen it, the same idea as ADR 0009):

```bash
# macOS
sudo mkdir -p "/Library/Application Support/ClaudeCode/managed-settings.d"
sudo cp 50-sandboxai-adrs.json "/Library/Application Support/ClaudeCode/managed-settings.d/"
# Linux (not WSL: per the managed-settings docs "/etc/claude-code is user-writable as well" there; use --settings)
sudo mkdir -p /etc/claude-code/managed-settings.d
sudo cp 50-sandboxai-adrs.json /etc/claude-code/managed-settings.d/
```

Without root: `alias claude='claude --settings /path/to/50-sandboxai-adrs.json'`. That is also
admin-required, but the agent can edit the file if it lives in a writable folder, and the Edit deny
rules don't cover it. Keep it outside the projects you work in.

Linux and WSL2 need `bubblewrap` and `socat`. Native Windows has no sandbox, and
`failIfUnavailable` makes Claude refuse to start there, as sandboxai does.

Then allow hosts in `~/.claude/settings.json` (your saved allowances, like `sandboxai allow net`):

```json
{ "sandbox": { "network": { "allowedDomains": ["registry.npmjs.org:443", "proxy.golang.org:443"] } } }
```

Claude's own API traffic doesn't go through the sandbox, so `api.anthropic.com` isn't needed.
An entry without a port allows **every** port, so always add `:443` (sandboxai allows 443 and 80, G5).

## Why the deny lists are short

`blockReadsOutsideWorkingDirectories` hides all of home from Bash (OS level) and from Claude's Read
tool (tested), so per-file denies under home would repeat it. What's left:

- `.env` globs (the same names as sandboxai, F64): the project folder itself is readable (ADR 0008's
  env-file rule), as a sandbox `denyRead` and as `Read(...)` rules for the Read tool. The `denyRead`
  globs start at `~/`, so a project outside home (`/srv`, `/Volumes`, `/mnt`) is covered only by the
  Read rules, not at the OS level; add `/srv/**/.env` style entries for such roots. On Linux srt
  matches these globs only against files present at start (gaps G8), so a `.env` created during the
  session is covered only by the Read rules.
- About ten of the most common credential files as a backstop if home gets reopened (`/add-dir ~`,
  a broad `allowRead`): an exact deny still holds inside a broader `allowRead`. It is shorter than
  sandboxai's list (`policy.homeDeny`: also `.gnupg`, `.kube`, `.azure`, gcloud, docker config,
  `.npmrc`, `.pypirc`, shell histories, browser profiles); add those if you ever reopen home.
- `envVars`: `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` strips credentials by name or value, but it "leaves
  GitHub tokens in place", so every GitHub variable you use must be listed (`deny` or `mask`).
  Tested: an unlisted `GITHUB_TOKEN` reached Bash unchanged.
- `Edit(...)` rules only inside the project, where edits can be auto-accepted, for files the host
  runs later (G28, G30). Edits outside the working dirs ask anyway.

## How it maps to the ADRs

| ADR | sandboxai | This config | Gap |
|---|---|---|---|
| 0004 fail closed | Never runs unsandboxed | `failIfUnavailable`, `allowUnsandboxedCommands: false`, no `excludedCommands`, bypass mode off | `!` commands you type run unsandboxed (on Linux, `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` sandboxes them too) |
| 0005 secrets | Never inside; placeholder plus proxy injection | `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`; `credentials.envVars` deny list; optional masking (file 60) | Exact names only (no "secret-looking" rule); the scrub has its own heuristic. Claude's own token lives in the Claude process |
| 0007 no TLS interception | CONNECT passthrough | Same, unless you add file 60 | Masking requires `tlsTerminate` (an ephemeral MITM CA) |
| 0008 filesystem | Home hidden except workdir and grants; credential deny list; agent config never writable | `blockReadsOutsideWorkingDirectories`, `credentials.files` deny, env file globs; Claude's protected paths plus Edit denies | Read/Edit tools rely on permission rules, not the OS. Extra `.git` files (G28) only via Edit rules. Toolchains under home (`~/.cargo`, nvm, `~/go`) need `allowRead` |
| 0009 policy | Host-only config, repo never loaded | Managed drop-in plus admin-required | The agent can read the policy (sandboxai hides it) |
| 0010 engine | srt wraps the whole agent | srt wraps each Bash command; `claude-in-chrome` and `computer-use` denied (they drive your signed-in browser and desktop outside the sandbox; tested with `--chrome`: 20 Chrome tools without the config, none with it) | Other MCP servers and hooks run unsandboxed |
| 0012 strict mode | Off; client-side fetches go through the allowlist | `WebFetch` denied (it runs on the host, ignoring the allowlist); WebSearch kept | For strict mode, also deny `WebSearch` |
| 0013 local ports | Off, opt-in | `allowLocalBinding: false` | Same macOS-only limit |
| 0017 no telemetry | None | `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` (also stops the auto-updater) | |
| 0018 git push | Per-repo route with the host credential | Credentials hidden; push from the host | No equivalent |

## Masking secrets so the model never sees them (file 60)

This is the closest thing to sandboxai's placeholder. With `mode: "mask"`, sandboxed commands see a
per-session sentinel instead of the token, and Claude's proxy puts the real value back only on
requests to `injectHosts`. So `echo $GH_TOKEN` shows the sentinel, and so does anything the model reads.

Checked on macOS (2026-12-01, fake token, `injectHosts: ["httpbin.org"]`, echo services allowed):

| Test | Result |
|---|---|
| `printenv GH_TOKEN` | `fake_value_<uuid>`, the sentinel |
| Header to the inject host | Server gets the real value, but **echoes it back, so the model sees it** |
| Request body to the inject host | Replaced there too, and echoed back |
| Header to an allowed host that isn't an inject host | Sentinel only |

curl trusted the temporary CA without setup.

**No inject host is safe from echo-back if it stores input.** The real value is put into request
bodies too, so a command can write the token somewhere on the inject host and read it back:
`api.github.com` stores gists, issues and comments, so a prompt-injected command can post
`$GH_TOKEN` there and fetch the real token (possibly public). Masking keeps the token out of the
environment, logs and casual output. It doesn't stop a deliberate exfiltration through the inject
host. Use a fine-grained token with the least scopes (no gist or issue write if you don't need it).
sandboxai avoids this by injecting only into request headers on fixed routes (ADR 0005).

- It needs `network.tlsTerminate`: the proxy decrypts HTTPS with an ephemeral CA. sandboxai refuses
  that (ADR 0007), and a service that echoes request bodies can hand the real key back
  ([sandbox-runtime #714](https://github.com/anthropics/sandbox-runtime/issues/714)).
- Without TLS termination it fails safe: the sentinel reaches the server and authentication fails.
- `deny` beats `mask` for the same name in any scope, so remove the variable from the deny list in
  file 50 (the masked file does that for the GitHub and GitLab tokens).
- Every `injectHosts` host must also be in `allowedDomains`. Mask entries count only from user,
  managed or `--settings` files, never from a repo.
- Files: on Linux/WSL2 a masked file reads as a sentinel copy; on macOS it's unreadable (same as `deny`).
- Claude's own login never needs masking here: it stays in the Claude process (Keychain on macOS),
  and the scrub keeps it out of subprocesses.

## Optional tightening (from Anthropic's examples)

Anthropic's [settings examples](https://github.com/anthropics/claude-code/tree/main/examples/settings)
(`settings-strict.json`, `settings-hipaa.json`) add keys this config leaves out because they cost
features. Each closes a path that runs outside the Bash sandbox:

| Key | Closes | Cost |
|---|---|---|
| `strictKnownMarketplaces: []` (managed only) | Plugins: they run on the host, unsandboxed (ADR 0017) | No plugins |
| `allowManagedHooksOnly: true` (managed only) | User and project hooks running on the host | Your own hooks stop |
| `allowManagedMcpServersOnly: true`, `allowedMcpServers: []`; `ide` in `deniedMcpServers` | Local MCP servers run on the host with full access | No MCP; denying `ide` stops IDE integration |
| `permissions.deny`: `WebSearch` | Server-side search, past the allowlist (ADR 0012 strict mode, G17) | No web search |
| `permissions.deny`: `Artifact`, `Projects`, `SendUserFile`, `ShareOnboardingGuide`; `enableArtifact: false`, `disableRemoteControl: true`, `crossSessionInbound: "refuse"` | Tools that send content off the machine without passing the network allowlist | Those features |
| `disableSideloadFlags: true` | Plugins and skills passed on the command line | Same |

## Known costs

- `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` turns off `autoAllowBashIfSandboxed`, so Bash asks each time;
  the `true` in the files only takes effect if you drop the scrub. Without it only the listed
  `envVars` are removed (exact names), so add the other tokens your shell holds.
- `blockReadsOutsideWorkingDirectories` also checks the paths in Bash commands before they run, with
  false positives: `curl -o /dev/null …` was refused as a read outside the working directories.
  Plain commands that name a path under home ask first or get refused.
- On Linux, `denyWrite` entries with wildcards are skipped, and nonexistent paths become unreadable
  placeholders. Create each listed file before you rely on it.
- Check that it works: ask Claude to run `curl -sI https://example.com` (refused), `cat ~/.ssh/config`
  (refused) and `env | grep -i token` (nothing).
