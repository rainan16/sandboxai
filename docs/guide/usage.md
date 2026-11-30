# Usage

## Commands

```
sandboxai run [flags] -- CMD [ARGS...]   # any command
sandboxai run [flags]                    # no command: runs Claude Code
sandboxai run [flags] claude [ARGS...]   # Claude Code preset (API key, setup-token, saved token or host login, never visible inside)
sandboxai run [flags] opencode [ARGS...] # OpenCode preset (anthropic/openai key from env or `opencode auth login`, GitHub Copilot login)
sandboxai run [flags] zsh|bash [ARGS...] # shell preset (own rc + history in ~/.local/state/sandboxai/shell/)
sandboxai allow [list]                   # show saved allowances
sandboxai allow KIND VALUE...            # save for every run; KIND: net|read|write|env|git
sandboxai allow rm KIND VALUE...         # remove (an entry that is not saved: nothing removed, exit 1)
sandboxai allow [rm] web-search          # strict mode: still allow the model API's web search
sandboxai allow [rm] local-ports         # dev servers may listen; the agent can reach localhost
sandboxai strict [on|off]                # strict mode (default off): web content only from allowed hosts, no local ports
sandboxai login claude                   # save a one-year Claude token for long runs (runs claude setup-token)
sandboxai logout claude                  # delete the saved token
sandboxai doctor [--test]                # requirements checklist; --test also runs escape tests
sandboxai doctor --fix-mcp               # re-add mcp-remote MCP servers so they work inside (asks first)
sandboxai doctor --fix-leftovers         # Linux: remove empty files a killed run left (asks first)
sandboxai version                        # print the version
sandboxai help                           # also -h/--help on any command; works inside if installed outside ~
```

### Run flags

| Flag | Effect |
|---|---|
| `--allow-net HOST` | HTTPS to `HOST` (`example.com`, `*.example.com`, `example.com:8443`), repeatable |
| `--allow-read PATH` | extra readable path (not `/`, `~` or a parent of `~`; on WSL2 not a Windows drive, `/mnt` or a Windows user profile), repeatable |
| `--allow-write PATH` | extra writable path (same limits as `--allow-read`), repeatable |
| `--allow-git REPO` | git push/fetch to `HOST/OWNER/REPO` with your host git login (see [git push](#git-push)), repeatable |
| `--secret NAME` | API via the proxy without the key: `anthropic`, `openai` |
| `--env NAME` | pass a non-secret env var through (`*_TOKEN`, `*_KEY`, … refused; use `--secret`), repeatable |
| `--strict` | strict mode for this run (see below) |
| `--allow-web-search` | in strict mode, still allow the model API's web search |
| `--allow-local-ports` | listen on local ports (dev servers) and connect to any localhost port; off in strict mode |
| `--policy FILE` | JSON policy file; flags add to it |
| `--dry-run` | print what would run, don't execute |
| `--srt` | with `--dry-run`: print only the srt settings JSON, e.g. `sandboxai run --dry-run --srt > srt-settings.json` (proxy token and runtime dir as placeholders) |
| `-v` | log every proxied request |

> Run sandboxai from a project folder: the folder is writable inside, so
> starting it from `~` or `/` is refused.

> Flags go **before** the command; everything after it is passed to the
> command. `sandboxai run --dry-run claude` works, `sandboxai run claude --dry-run`
> hands `--dry-run` to Claude.

## Claude Code login

Claude Code runs in the project folder and can reach only the Claude API. It
never sees your API key or Claude login. With `ANTHROPIC_API_KEY` set on the
host the key is used, else `CLAUDE_CODE_OAUTH_TOKEN`, else a token saved by
`sandboxai login claude`, else your Claude subscription login.

Inside, a subscription credential looks like a `claude setup-token` token to
Claude Code: the header says "Claude API" (not your plan's name) and a custom
status line gets session usage (`rate_limits`). An `apiKeyHelper`, or an `env`
block setting `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`, in your Claude
settings comes first in Claude Code's order, so the run then counts as API
billing (it still works: sandboxai swaps the key on the way out).

The login's access token lasts about 8 hours and only Claude Code on the host
renews it; sandboxai reads the host login again for every request, so a token
renewed on the host is picked up mid-run. The run banner shows until when the
current token lasts. If you don't use Claude Code outside the sandbox, run
`sandboxai login claude` once: it runs `claude setup-token` (sign in in the
browser), picks the one-year token out of its output and saves it in
`~/.config/sandboxai/claude-token.json`, which the sandbox cannot read. Every
`run claude` then uses it; `sandboxai logout claude` deletes it. The token
covers model requests only (no claude.ai connectors or Remote Control).

The file is a plain file (mode 0600, like an exported `CLAUDE_CODE_OAUTH_TOKEN`):
the sandbox cannot read it, but programs you run outside the sandbox can, and
a copy stays valid for the token's year even after `logout`.

### Resuming a session

When Claude Code exits it prints `claude --resume ID`. That command starts
Claude **outside** the sandbox. sandboxai prints the sandboxed command after it,
with the same run flags:

```
sandboxai: resume in the sandbox: sandboxai run claude --resume ID
```

For that, each new interactive session gets its own ID (`--session-id`; yours
is kept if you pass one, a `--fork-session` gets one too). No hint when you quit
before the first message (Claude saved nothing), after `-p`, `--bg` or piped
input. After `--continue`, `--from-pr`, `--teleport`, or a `--resume` by name
or from the picker, the hint is `--continue`.

In [herdr](https://herdr.dev) (0.9.5 or newer), sandboxai tells herdr how to
resume the pane: after a herdr restart it runs `sandboxai run FLAGS claude
--resume ID` (reported by sandboxai from outside the sandbox), never herdr's own
`claude --resume`. Only runs with a known session ID (not `--continue` or a
resume by name). On macOS sandboxai sends this once herdr sees Claude in the
pane and reports only the session, so herdr reads the state (working, idle,
blocked) and notifies from Claude's screen, as without the sandbox; OpenCode
panes show their state the same way. On Linux and WSL2 herdr cannot see the
sandboxed agent (srt runs it in a session of its own), so sandboxai holds
the pane itself: herdr shows it as `sandboxai` and resumes it after a
restart. The state comes from hooks sandboxai adds to Claude (not when you
pass your own `--settings`: sandboxai warns): they write it to a file of the run, and
sandboxai passes it to herdr, so the status color and notifications work.
After Esc the pane stays working until Claude's idle notice (about a
minute) or your next message. Exit
code 0 or a failed start hands the pane back, so a closed session does not
come back. herdr stopping keeps it; on macOS a crash or any other signal
too, while on Linux herdr drops it once the pane is back at its shell. sandboxai
warns and herdr does not resume the pane with an older herdr, no `sandboxai`
on `PATH`, or flags herdr refuses (an apostrophe or control character, more
than 64 words or 8 KiB); if herdr still refuses it, the warning comes after
the run, not over Claude's screen. It warns too when the `sandboxai` on `PATH` is not
the one running (herdr resumes with the one on `PATH`). `sandboxai doctor`
checks the same.

## Granting access

```bash
sandboxai run --allow-net github.com claude    # this run only
sandboxai allow net gitlab.com '*.gitlab.com'  # every run from now on
sandboxai allow read ~/datasets                # folders work the same way (read|write)
```

Credentials stay hidden inside granted folders too (`~/.ssh`, `~/.aws`, every
`.env`, `.env.*`, `*.env`, `.envrc`, `.envs/`, `.secrets`, …). To let the agent read one file anyway, such
as test keys, grant that exact path:

```bash
sandboxai run --allow-read "$PWD/.env.test" claude
```

Every run that does this starts with a red warning naming the file. Writes to
it stay blocked, even with `--allow-write`.

### git push

```bash
sandboxai allow git github.com/me/project      # or --allow-git for one run
```

git inside can then push to and fetch that repo (HTTPS or SSH remote URL)
without seeing a credential: the proxy adds your host's git login (`git
credential fill`: gh, glab, Git Credential Manager, Keychain) to requests for
that repo only. Deleting branches or tags and force pushes are refused
(`! [remote rejected] … blocked by sandbox policy`); other repos on the host
are fetch-only, and only if the host is allowed.

**A push runs that repo's CI** with the pushed branch's own workflow files and
code, so the agent can reach every CI secret a push build can read. Before
you `allow git` a repo:

- keep deploy keys, cloud and registry tokens in protected environments
  (GitHub: environments with required reviewers or a `main`-only branch rule;
  GitLab: protected variables, which only protected branches and tags get);
- leave nothing secret in plain repo-level secrets or unprotected variables
  that a push workflow can read;
- or allow only repos without CI secrets.

sandboxai cannot limit which branches the agent pushes (ADR 0018).

### Saved allowances

Access you always want goes into `~/.config/sandboxai/config.json`, loaded on
every run and added to the flags:

```bash
sandboxai allow net gitlab.com '*.gitlab.com' gitlab.mycorp.com
sandboxai allow read ~/datasets
sandboxai allow list
sandboxai allow rm net gitlab.mycorp.com
```

- Domains are `example.com` or `*.example.com` (subdomains only, not the
  domain itself). Broader patterns like `*gitlab.*` are rejected: they would
  also match `gitlab.attacker.com`.
- A domain opens ports 443 and 80 only. For another port add it with the
  port: `sandboxai allow net git.mycorp.com:8443` opens that port only (list
  the plain domain too if you also need 443).
- Paths are absolute (`~`, `~/` and relative paths are expanded). `/`, your
  home directory and its parents (e.g. `/Users`) are rejected: they would
  unhide all of your home. The same goes for the folder you start sandboxai in.
- Env names that look like secrets (`GITHUB_TOKEN`, `*_KEY`, `*_SECRET`, …)
  are refused, with no override: give the agent an API with `--secret`, which
  keeps the key on the host.
- The agent's own permissions stay separate: Claude Code still asks before it
  touches a granted folder outside the workdir (`/add-dir`, `claude --add-dir`).
- The file is host-only: the agent can neither read nor change it, and a repo
  cannot add to it.
- Changes take effect on the next start.

### Policy files

For a setup you want to review or share, put it in a JSON file and pass it
with `--policy FILE` (flags and saved allowances add to it). A route gives
the agent any HTTP API the same way as `--secret`: the agent gets a base URL
and a placeholder key, and the proxy adds the real key from your host env.

```json
{
  "read_only": ["/home/me/datasets"],
  "read_write": ["/home/me/scratch"],
  "network": {
    "allow_domains": ["registry.npmjs.org"],
    "routes": [
      {"name": "mistral", "upstream": "https://api.mistral.ai",
       "header": "Authorization", "prefix": "Bearer ",
       "secret_from": "MISTRAL_API_KEY", "base_url_env": "MISTRAL_BASE_URL"}
    ]
  },
  "env": ["PATH", "HOME", "LANG", "TERM", "USER", "LOGNAME", "SHELL", "TMPDIR", "NODE_ENV"],
  "set_env": {"CI": "1"}
}
```

Inside, this run sees `MISTRAL_BASE_URL=http://mistral.sandboxai.internal`
and `MISTRAL_API_KEY=sandboxai-injected-by-proxy`. Other keys: `strict`,
`allow_web_search`, `allow_local_ports`, `network.git_repos`, `deny`,
`deny_write`, `hide_read`.

- Paths must be absolute (no `~`); the same checks as for flags apply.
- `env` replaces the default pass-through list, so list `PATH`, `HOME`, …
  too (gaps F56).
- A file can add to the built-in denies and the hidden home but never drop them.
- A policy file is trusted: it can widen access within those checks. Only
  use files you wrote or reviewed; sandboxai never loads one from the
  project by itself (ADR 0009).

### Strict mode

The allow list covers traffic from your machine. Model APIs also run web
tools on the provider's own servers (Claude's WebSearch, web fetch, the MCP
connector), so any public page can still reach the agent. Strict mode (off by
default) closes that: the SandboxAI proxy refuses model API requests that use
these tools, and the agent is told why.

```bash
sandboxai strict on             # every run from now on (or --strict for one run)
sandboxai allow web-search      # optional: keep web search, block the rest
sandboxai strict off
```

### The sandbox note: when a host or folder is blocked

Without TLS interception, a block can't explain itself: Node `fetch` reports a
blocked host as `fetch failed` / `ENOTFOUND`, a hidden folder is a bare
`Operation not permitted`. An agent would read that as an outage and retry or
work around it. So each run, the agent preset hands the agent a short text, the
**sandbox note**, built from that run's grants:

- you are inside sandboxai; blocks are deliberate, not outages or bugs
- the allowed hosts (saved allowances + flags, plus the model API)
- the writable folders (project + grants) and extra read-only folders
- what a block looks like (403 `blocked by sandbox policy`, `fetch failed`,
  `ENOTFOUND`, `EPERM`)
- whether local ports are allowed, and whether strict mode is on
- what to do: don't retry or work around it; tell the user to run
  `sandboxai allow net|read|write …` on the host and restart
- `sandboxai help` for details, when the binary is readable inside (installed
  outside your home, e.g. `/usr/local/bin`); allowances only change on the host

| Who | Gets the note |
|---|---|
| Claude Code | yes, in its system prompt (`--append-system-prompt`, merged with your own; not for `claude` subcommands), plus, in interactive sessions, which of its settings files are read-only inside and that lasting changes go on the host |
| OpenCode | yes, as an instructions file in its config (`OPENCODE_CONFIG_CONTENT`, added to your own instructions) |
| codex | with its preset (planned) |
| shells, `-- CMD` | no; they see the raw errors, and `sandboxai help` explains them |

See it with `sandboxai run --dry-run claude`. Tools like curl also see the
proxy's HTTP 403 `blocked by sandbox policy` / `host is not on the allow list`
with an `X-Proxy-Error` header. The note is guidance, not enforcement: the
sandbox blocks either way.

## Claude Code config and MCP servers

Claude Code inside keeps its own global config (`~/.claude/.claude.json`,
copied from `~/.claude.json`; account and caches refresh each run). The host
file stays hidden, so the agent cannot add MCP servers or trust a folder for
your host sessions.

Your host MCP servers are synced in each run. For remote servers with `headers`
(tokens), the SandboxAI proxy adds the headers on the host, so the agent never
sees them; local servers with `env` stay on the host. Folder trust is kept apart
in both directions; delete `~/.claude/.claude.json` to start again from the
host copy.

A local server that only wraps a remote one (`npx mcp-remote https://… --header
'Authorization: Bearer ${TOKEN}'`) does not work inside: with an `env` block
it stays on the host, without one it is copied in but `${TOKEN}` is not set
there. It is copied in only in a known clean form: `npx`/`bunx`/`pnpx [-y]
mcp-remote` or a global `mcp-remote`, a URL without user, query, fragment or
key-like path part (over 12 characters with a digit or inner capital), then
only plain header names with values set from `${VAR}` (optionally after
`Bearer`, `Basic` or `Token`), or `Accept`, `Content-Type`, `User-Agent`,
`Cache-Control`, `MCP-Protocol-Version` with a short plain value;
`--transport`, `--debug`, `--allow-http`, `--silent` or a callback port.
Anything else may hold a secret and keeps it on the host. `sandboxai doctor`
names such servers and why; `sandboxai doctor --fix-mcp` re-adds one as an `http`
server with the same headers (it asks first, backs up `~/.claude.json`, checks
the connection and offers to put the old entry back), or doctor prints the
`claude mcp` commands to do it by hand. The server then works inside with the
token kept on the host. Close other Claude Code sessions first: they run the
old server until restarted (2.1.331 keeps the change when it saves
`~/.claude.json`; other versions untested). A header with a secret must read
it from `${VAR}` set in your shell; doctor prints no command that would
show a literal secret. `--fix-mcp` refuses a linked `~/.claude.json` (it would
replace the link); use the printed commands there.

### Developing skills

Project `.claude/skills`, `hooks` and settings are read-only inside, because your
agent also loads them outside the sandbox. To let the agent work on skills, keep
them in an ordinary folder (e.g. `skills/`) and copy a reviewed version on the
host:

```bash
cp -R skills/. .claude/skills/
```

Don't link `.claude/skills` to `skills/`: the agent could then plant a skill
your agent runs outside the sandbox. sandboxai warns about such links (gaps G27).

## OpenCode

`sandboxai run opencode` (OpenCode 2) routes the `anthropic` and `openai`
providers: the key comes from `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` on the
host or, without them, from `opencode auth login` (read on the host with
`opencode auth export` each run). A GitHub Copilot login (github.com accounts)
works too: the sandbox gets a placeholder login and the proxy adds your real
token on the host; if the host login is broken, only Copilot is missing. Other
providers and OAuth logins (xAI, …) are not routed yet; a model on your own
machine (`127.0.0.1`) is not reachable either.

- Your config (`~/.config/opencode`: agents, commands, plugins, skills) and the
  install in `~/.opencode` are read-only inside; plugins run inside the sandbox.
  The config is readable inside, so keep keys out of it: `sandboxai doctor`
  warns about `apiKey`, `headers` or `environment` there.
- `XDG_DATA_HOME`, `XDG_STATE_HOME` and `XDG_CACHE_HOME` point to the sandbox's
  OpenCode dirs for the whole run, so other tools started inside (uv, mise,
  bun) keep their data and caches there too and don't find granted ones.
- The sandbox keeps its own sessions, database and cache in
  `~/.local/state/sandboxai/opencode/`. The host database holds every stored
  credential, so it stays hidden; host sessions are not visible inside.
- Every command runs with `--standalone`, so it never attaches to the host's
  OpenCode background service (whose tools would run outside the sandbox).
- **macOS: local ports needed.** `--standalone` starts OpenCode's own server
  inside the sandbox, which listens on a local port. sandboxai stops before
  the start and names the fix: `--allow-local-ports` for one run, or
  `sandboxai allow local-ports` for every run. Local ports also let the agent
  reach every service on your localhost and listen on your network
  ([known limits](known-limits.md#security)); strict mode turns them off, so
  OpenCode does not run in strict mode on macOS. `--help`, `--version` and
  `debug paths` need no server. Linux needs nothing: the sandbox listens on
  its own loopback.
- The model catalog is your host copy (`~/.cache/opencode/models.json`), so
  `models.dev` need not be allowed.
