# SandboxAI

**Run any AI agent in a sandbox: it sees your project, not your secrets.**

[![release: v0.1.0-alpha.2](https://img.shields.io/static/v1?label=release&message=v0.1.0-alpha.2&color=orange)](https://github.com/rainan16/sandboxai/releases/tag/v0.1.0-alpha.2)
![platform: macOS](https://img.shields.io/badge/platform-macOS-lightgrey)
![Go 1.24](https://img.shields.io/badge/go-1.24-00ADD8)
![license: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)

One Go CLI, no daemon, fail closed. The OS-level engine is
[Anthropic sandbox-runtime](https://github.com/anthropics/sandbox-runtime) (srt);
SandboxAI adds what srt lacks: env scrubbing, API key injection without TLS
interception, a credential deny list, agent presets and escape tests.

> **Alpha:** macOS only, Claude Code is the only agent preset so far.
> Linux, WSL2 and native Windows are planned.

---

## 🚀 Quick Start

```bash
# 1. Dependencies (Node >= 22.12, srt pinned)
brew install node ripgrep
npm i -g @anthropic-ai/sandbox-runtime@0.0.83

# 2. Install the latest release, v0.1.0-alpha.2: download
#    sandboxai_0.1.0-alpha.2_darwin_arm64.tar.gz from
#    https://github.com/rainan16/sandboxai/releases/tag/v0.1.0-alpha.2
#    (Intel Mac: darwin_amd64 here and below)
cd ~/Downloads
tar xzf sandboxai_0.1.0-alpha.2_darwin_arm64.tar.gz
xattr -c sandboxai_0.1.0-alpha.2_darwin_arm64/sandboxai   # unsigned: clear the download quarantine
sudo mkdir -p /usr/local/bin
sudo mv sandboxai_0.1.0-alpha.2_darwin_arm64/sandboxai /usr/local/bin/

# 3. Check the host (runs 36 escape tests)
sandboxai doctor --test

# 4. Run Claude Code in the sandbox, from your project folder
sandboxai run
```

> Releases are pre-releases (alpha) and the binary is not signed or notarized,
> hence the `xattr -c`. To verify the download, compare
> `shasum -a 256 sandboxai_*.tar.gz` with `checksums.txt` from the release.
> Prefer to build it yourself? See **Build** below.

That's it. Claude Code runs in the project folder and can reach only the Claude
API. It never sees your API key or Claude login, SSH keys, cloud credentials,
`.env` files or environment variables. With `ANTHROPIC_API_KEY` set on the host
the key is used; otherwise your Claude subscription login.

Need more access?

```bash
sandboxai run --allow-net github.com claude    # this run only
sandboxai allow net gitlab.com '*.gitlab.com'  # every run from now on
sandboxai allow read ~/datasets                # folders work the same way (read|write)
```

---

## ✨ What you get

| | |
|---|---|
| **Secrets stay on the host** | The agent gets a placeholder key; the SandboxAI proxy adds the real one on the way out. |
| **Clean environment** | Everything is stripped except `PATH`, `HOME`, `LANG`, `TERM`, `USER`, `SHELL`, `TMPDIR` and what you pass with `--env` (names that look like secrets, e.g. `GITHUB_TOKEN`, are refused). |
| **Allow-listed network** | Only hosts you allow; private and cloud-metadata addresses are always blocked, loopback too unless you allow local ports. |
| **Local ports (opt-in)** | `--allow-local-ports` / `allow local-ports`: dev servers (`go run`, `npm run dev`) can listen, and you open them from the host. |
| **Strict mode (opt-in)** | Also blocks the model API's own web search and fetch, so web content comes only from hosts you allowed, and turns local ports off. |
| **Project-scoped files** | Project folder read/write, the rest of your home hidden, credentials never readable. |
| **Agents know their sandbox** | Claude is told which hosts and folders are allowed and that a block is deliberate, so it asks you instead of retrying. |
| **Proves itself** | `doctor --test` runs 36 escape tests against the real sandbox. |
| **Fail closed** | If srt can't enforce the policy, SandboxAI refuses to run. Never unsandboxed. |

---

## 🧭 Commands

```
sandboxai run [flags]                    # no command: runs claude
sandboxai run [flags] claude [ARGS...]   # Claude Code preset (API key or host login, never visible inside)
sandboxai run [flags] zsh|bash           # shell preset (own rc + history in ~/.local/state/sandboxai/shell/)
sandboxai run [flags] -- CMD [ARGS...]   # any command
sandboxai allow [list]                   # show saved allowances
sandboxai allow KIND VALUE...            # save for every run; KIND: net|read|write|env
sandboxai allow rm KIND VALUE...         # remove
sandboxai allow [rm] web-search          # strict mode: still allow the model API's web search
sandboxai allow [rm] local-ports         # dev servers may listen; the agent can reach localhost
sandboxai strict [on|off]                # strict mode (default off): web content only from allowed hosts, no local ports
sandboxai doctor [--test]                # requirements checklist; --test also runs escape tests
sandboxai version
```

**Run flags**

| Flag | Effect |
|---|---|
| `--allow-net HOST` | HTTPS to `HOST` (`example.com` or `*.example.com`), repeatable |
| `--allow-read PATH` | extra readable path (not `/`, `~` or a parent of `~`), repeatable |
| `--allow-write PATH` | extra writable path (not `/`, `~` or a parent of `~`), repeatable |
| `--secret NAME` | API via the proxy without the key: `anthropic`, `openai` |
| `--env NAME` | pass a non-secret env var through (`*_TOKEN`, `*_KEY`, … refused; use `--secret`), repeatable |
| `--strict` | strict mode for this run (see below) |
| `--allow-web-search` | in strict mode, still allow the model API's web search |
| `--allow-local-ports` | listen on local ports (dev servers) and connect to any localhost port; off in strict mode |
| `--policy FILE` | JSON policy file; flags add to it |
| `--dry-run` | print what would run, don't execute |
| `-v` | log every proxied request |

> Run sandboxai from a project folder: the folder is writable inside, so
> starting it from `~` or `/` is refused.

> Flags go **before** the command; everything after it is passed to the
> command. `sandboxai run --dry-run claude` works, `sandboxai run claude --dry-run`
> hands `--dry-run` to Claude.

---

## 🔓 Granting access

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

### When a host or folder is blocked

Network errors alone can't say a block is deliberate (Node `fetch` reports it as
`fetch failed` / `ENOTFOUND`; a hidden folder is a bare `Operation not permitted`).
So agent presets hand the agent a short note: the allowed hosts, the writable and
read-only folders, that blocks are policy, and the `sandboxai allow net|read|write` fix.
Claude Code gets it in its system prompt (`--append-system-prompt`, merged with
your own); other agents follow with their presets. Tools like curl see HTTP 403
`blocked by sandbox policy` / `host is not on the allow list` with an
`X-Proxy-Error` header.

---

## 🔐 How it works

```
 ┌──────────────── sandbox (srt) ────────────────┐
 │  agent ── placeholder key, scrubbed env       │
 │    │                                          │
 │    ▼                                          │
 │  srt proxy ── filters by domain allow list ───┼──► blocked: 403
 └────┼──────────────────────────────────────────┘
      ▼
  SandboxAI proxy (host) ── adds the real API key on routes,
      │                     refuses private/metadata addresses
      ▼
  internet (HTTPS passthrough, no TLS interception)
```

- `--secret anthropic|openai` and agent presets point the agent's `*_BASE_URL`
  at a SandboxAI route (fake host `NAME.sandboxai.internal`); the proxy on the
  host adds the real key.
- Always blocked: loopback, link-local, cloud metadata and private addresses
  (RFC1918, CGNAT/Tailscale `100.64/10`, IPv6 ULA, multicast).

### Files

| | |
|---|---|
| **Read/write** | the project folder, plus `--allow-write PATH` / `sandboxai allow write PATH` |
| **Read-only** | `--allow-read PATH` / `sandboxai allow read PATH` (e.g. `~/.gitconfig`); the rest of your home is hidden |
| **Never readable** | `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.azure`, gcloud and `gh` config, `~/.docker/config.json`, `~/.npmrc`, `~/.netrc`, `~/.git-credentials`, `~/.pypirc`, shell histories, macOS Keychains and cookies, browser profiles, the Claude login, SandboxAI's own config, every `.env`, `.env.*`, `.envrc` |
| **Never writable** | shell rc files, `.gitconfig`, `.git/hooks`, `.git/config`, `.vscode`, `.idea`, `.mcp.json`, the project's `.claude/settings*.json`, `.claude/hooks`, `.claude/skills`, the agent's own settings, hooks, skills and plugins (anything that would run later on the host) |

Each run gets a private `TMPDIR` and `XDG_RUNTIME_DIR` (removed on exit). Unix
sockets work only there; host sockets are unreachable.

<details>
<summary><b>Claude Code config and MCP servers</b></summary>

Claude Code inside keeps its own global config (`~/.claude/.claude.json`,
copied from `~/.claude.json`; account and caches refresh each run). The host
file stays hidden, so the agent cannot add MCP servers or trust a folder for
your host sessions.

Your host MCP servers are synced in each run. For remote servers with `headers`
(tokens), the SandboxAI proxy adds the headers on the host, so the agent never
sees them; local servers with `env` stay on the host. Folder trust is kept apart
in both directions; delete `~/.claude/.claude.json` to start again from the
host copy.
</details>

---

## 🩺 Doctor

`sandboxai doctor` checks the host:

- each requirement (srt, Node, ripgrep, sandbox-exec) with the version found
  and the fix for anything missing
- the Claude Code version (warns below the tested version) and auth mode
  (API key or login)
- your saved allowances
- ends with `ready` or `not ready` (exit 1)

`--test` also runs the escape tests: reading secrets, writing outside the
project, leaking env or keys, reaching unknown or internal hosts, planting
hooks for the host.

| Platform | Backend |
|---|---|
| macOS | `srt` 0.0.83 (working) |
| Linux / WSL2 | `srt` Linux path (planned) |
| Windows | `srt` Windows backend (planned) |
| all (opt-in) | `microvm` (libkrun): deferred, one engine per platform for now (ADR 0010) |

---

## ⚠️ Known limits

**Security**
- Any host you allow can be used to send data out (no TLS inspection by design).
  On an allowed host, any port is reachable.
- The agent can spend your API key or subscription through its route.
- With local ports allowed, the agent can reach every service listening on your
  localhost (databases, Docker API, other dev servers), and a server it binds to
  `0.0.0.0` is reachable from your local network. Off by default and in strict mode.
- Without strict mode, the model API's own web search reaches any public site
  (it runs on the provider's servers, not through your allow list).
- srt is a beta research preview; SandboxAI pins and tests one version.
- The TUI needs a pty, so the agent can write output to your other terminals
  (typing into them is refused).
- `~/.claude/shell-snapshots/` is writable inside; the host Claude Code sources
  snapshot files from there (random names, so a planted file is not picked up
  automatically).
- System dirs outside your home (`/etc`, `/opt`, `/Users/Shared`) are readable.
- A file passed with `--policy` can add writable folders, hosts and routes
  (not `/`, your home, or secret-looking names in `env`/`set_env`). Only use policy files you trust.
- Local MCP servers that need `env` (tokens) are not available inside; a token
  in an MCP server's `args` or URL is copied in.

**Usability**
- Agent settings are changed only outside the sandbox. Inside, the agent cannot
  write its own settings (e.g. Claude's `/tui fullscreen` or `/config` choices
  are lost on exit). Set them by running the agent once on the host.
- `~/.claude/settings.json` is readable inside (Claude Code needs it). Keep
  secrets out of it; `sandboxai doctor` warns about an `env` block or `apiKeyHelper`.
- `mktemp` without `-p` fails on macOS (it ignores `TMPDIR`); use `mktemp -p "$TMPDIR"`.
- Skills symlinked from outside `~/.claude` (e.g. `~/.agents/skills`) can't be
  read; grant the target with `--allow-read`.
- `ps` can't run (process listing is blocked).
- Ctrl-C goes to the sandboxed command, not to sandboxai. To stop a run from a
  script, send SIGTERM (a SIGINT sent only to sandboxai is ignored while the
  command runs).
- Only Claude Code is told why a host or folder is blocked. Under `-- CMD` or a
  shell, Node `fetch` and similar clients report a block as a generic `fetch failed` /
  `ENOTFOUND`, a folder as `Operation not permitted`; changing the allow list needs a restart.
- Docker, the Gradle daemon and localhost dev servers can't be reached.
- Install needs Node, ripgrep and srt from npm next to the sandboxai binary
  (bundling srt is planned, ADR 0010). Release binaries are unsigned.
- In the herdr terminal multiplexer, Claude's last TUI frame stays on screen
  after exit (a plain terminal is clean). herdr's agent hook needs `HERDR_*` env
  and its socket, which the sandbox strips and blocks.

Full list: [`docs/progress/gaps.md`](docs/progress/gaps.md).

---

## 🗺️ Status and roadmap

**Working:** macOS `srt` backend (36/36 escape tests), `claude`, `bash` and
`zsh` presets, proxy with key injection and allow list, saved allowances
for hosts and folders (`sandboxai allow`), `doctor` checklist, blocked hosts and
folders explained to Claude, strict mode for the model API's server-side web tools,
opt-in local ports for dev servers (`sandboxai allow local-ports`).

**Next:**
1. codex and opencode presets (incl. the sandbox note)
2. WSL2 on srt, later native Windows
3. OS keychain for secrets (Credential Manager, Secret Service)
4. Interactive approve/deny for unknown hosts; audit log (JSONL)
5. `microvm` backend via libkrun

Details: [`docs/progress/status.md`](docs/progress/status.md), decisions in
[`docs/adr/`](docs/adr/README.md), research in [`docs/research/`](docs/research/).

---

## 🛠️ Build

Alternative to the release binary (needs Go 1.24+; the dependencies from
Quick Start step 1 still apply):

```bash
git clone https://github.com/rainan16/sandboxai && cd sandboxai
make build   # -> bin/sandboxai
./bin/sandboxai doctor --test
```

For development, `make check` runs gofmt, staticcheck, go vet
(darwin/linux/windows) and `go test -race`; it needs staticcheck:
`go install honnef.co/go/tools/cmd/staticcheck@2025.1.1`.

Releases (on a Mac, clean `main`): `make release RELEASE=X.Y.Z[-alpha.N]` runs
`make check` and the escape tests, puts the new version into this README,
commits, tags `vX.Y.Z[-alpha.N]` and pushes. The `release` workflow then
cross-compiles darwin arm64/amd64 on Linux (no macOS runner) and publishes
them; a version with `-` becomes a pre-release.

## 🔒 Security

Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## 📄 License

Apache-2.0, see [LICENSE](LICENSE).
