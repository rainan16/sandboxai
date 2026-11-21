# SandboxAI

**Run any AI agent in a sandbox: it sees your project, not your secrets.**

[![release: v0.1.0-alpha.7](https://img.shields.io/static/v1?label=release&message=v0.1.0-alpha.7&color=orange)](https://github.com/rainan16/sandboxai/releases/tag/v0.1.0-alpha.7)
![platform: macOS | Linux](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey)
![Go 1.24](https://img.shields.io/badge/go-1.24-00ADD8)
![license: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)

One Go CLI, no daemon, fail closed. The OS-level engine is
[Anthropic sandbox-runtime](https://github.com/anthropics/sandbox-runtime) (srt);
SandboxAI adds what srt lacks: env scrubbing, API key injection without TLS
interception, a credential deny list, agent presets and escape tests.

> **Alpha:** macOS, Linux and WSL2; agent presets for Claude Code and
> OpenCode. Native Windows is planned.

---

## 🚀 Quick Start

```bash
# 1. Dependencies (Node >= 22.12, srt pinned)
brew install node ripgrep
npm i -g @anthropic-ai/sandbox-runtime@0.0.83

# 2. Install the latest release, v0.1.0-alpha.7: download
#    sandboxai_0.1.0-alpha.7_darwin_arm64.tar.gz from
#    https://github.com/rainan16/sandboxai/releases/tag/v0.1.0-alpha.7
#    (Intel Mac: darwin_amd64 here and below)
cd ~/Downloads
tar xzf sandboxai_0.1.0-alpha.7_darwin_arm64.tar.gz
xattr -c sandboxai_0.1.0-alpha.7_darwin_arm64/sandboxai   # unsigned: clear the download quarantine
sudo mkdir -p /usr/local/bin
sudo mv sandboxai_0.1.0-alpha.7_darwin_arm64/sandboxai /usr/local/bin/

#    Linux / WSL2: Node >= 22.12 (nodesource.com or your distro), then
#    sudo apt install bubblewrap socat ripgrep; the npm line above;
#    the sandboxai_..._linux_amd64 (or _arm64) tarball, no xattr step.
#    Ubuntu 24.04+ (most WSL2 installs): AppArmor restricts the user
#    namespaces srt needs. `sandboxai doctor` prints the one-line fix:
#    srt's documented sysctl, on 25.04+ also Ubuntu's bwrap profile off
#    (machine-wide; trade-off: Known limits).

# 3. Check the host (runs the escape tests: 45 on macOS, 37 on Linux)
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
the key is used, else `CLAUDE_CODE_OAUTH_TOKEN`, else a token saved by
`sandboxai login claude`, else your Claude subscription login. The login's
access token lasts about 8 hours and only Claude Code on the host renews it;
the run banner shows until when. For long or sandbox-only use, run
`sandboxai login claude` once: it runs `claude setup-token` (sign in in the
browser), picks the one-year token out of its output and saves it in
`~/.config/sandboxai/claude-token.json`, which the sandbox cannot read. Every
`run claude` then uses it; `sandboxai logout claude` deletes it. The token
covers model requests only (no claude.ai connectors or Remote Control).
The file is a plain file (mode 0600, like an exported `CLAUDE_CODE_OAUTH_TOKEN`):
the sandbox cannot read it, but programs you run outside the sandbox can, and
a copy stays valid for the token's year even after `logout`.

Need more access?

```bash
sandboxai run --allow-net github.com claude    # this run only
sandboxai allow net gitlab.com '*.gitlab.com'  # every run from now on
sandboxai allow read ~/datasets                # folders work the same way (read|write)
```

---

## ✨ What you get

srt does the OS-level work: the Seatbelt profile, a domain allow list,
blocking of local and metadata addresses, and write denies on rc files and
`.git/hooks`. SandboxAI closes what srt leaves open:

| | SandboxAI | srt alone |
|---|---|---|
| **Secrets stay on the host** | The agent gets a placeholder key; the SandboxAI proxy adds the real one on the way out, without TLS interception. | Key masking needs a MITM CA, and masked keys are also replaced in request bodies, so a service that stores input can echo the real key back ([#714](https://github.com/anthropics/sandbox-runtime/issues/714)). |
| **Clean environment** | Everything is stripped except `PATH`, `HOME`, `LANG`, `TERM`, `USER`, `LOGNAME`, `SHELL`, `TMPDIR` and what you pass with `--env` (names that look like secrets, e.g. `GITHUB_TOKEN`, are refused). git gets your `user.name`/`user.email` and global ignore patterns; `~/.gitconfig` itself (credentials, token URLs) stays hidden. | Inherits the host env and withholds only the vars you list, so shell tokens (e.g. a Claude Code session token) are visible inside. |
| **Project-scoped files** | Project folder read/write, the rest of your home hidden, credentials never readable. | Reads allowed by default; `~/.ssh`, `~/.aws`, Keychains and `.env` are readable unless you list them. |
| **Allow-listed network** | Only hosts you allow; private and cloud-metadata addresses are always blocked, loopback too unless you allow local ports. | Same domain filter; no defaults for agents. |
| **Easy, trusted grants** | Per-run flags and host-only saved allowances (`sandboxai allow`); one validation rejects `/`, `~` (also through a symlink), wildcards in paths and broad host wildcards. | JSON settings only, read from whatever path it is given. |
| **Local ports (opt-in)** | `--allow-local-ports` / `allow local-ports`: dev servers (`go run`, `npm run dev`) can listen, and you open them from the host. Off in strict mode. | `allowLocalBinding` is all-or-nothing: any localhost service becomes reachable. |
| **Strict mode (opt-in)** | Also blocks the model API's own web search and fetch, so web content comes only from hosts you allowed, and turns local ports off. | Those tools run on the provider's servers, outside any allow list. |
| **Agents know their sandbox** | The sandbox note tells Claude which hosts and folders are allowed and that a block is deliberate, so it asks you instead of retrying. | Blocks look like outages (`fetch failed`, `EPERM`). |
| **Presets and proof** | `sandboxai run` starts Claude Code ready to go; `doctor --test` runs the escape tests (45 on macOS, 37 on Linux) against the real sandbox. | No agent presets, no escape tests. |
| **Fail closed** | Pinned srt version and preflight checks; if srt can't enforce the policy, SandboxAI refuses to run. Never unsandboxed. | Callers can fall back to running unsandboxed. |

---

## 🧭 Commands

```
sandboxai run [flags]                    # no command: runs claude
sandboxai run [flags] claude [ARGS...]   # Claude Code preset (API key, setup-token or host login, never visible inside)
sandboxai login claude                   # save a one-year Claude token for long runs (logout claude deletes it)
sandboxai run [flags] opencode [ARGS...] # OpenCode preset (anthropic/openai key from env or `opencode auth login`, GitHub Copilot login)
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
sandboxai help                           # also -h/--help on any command; works inside if installed outside ~
```

**Run flags**

| Flag | Effect |
|---|---|
| `--allow-net HOST` | HTTPS to `HOST` (`example.com` or `*.example.com`), repeatable |
| `--allow-read PATH` | extra readable path (not `/`, `~` or a parent of `~`; on WSL2 not a Windows drive, `/mnt` or a Windows user profile), repeatable |
| `--allow-write PATH` | extra writable path (same limits as `--allow-read`), repeatable |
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
| **Read-only** | `--allow-read PATH` / `sandboxai allow read PATH` (e.g. `~/.config/nvim`); the rest of your home is hidden; on WSL2 also `/mnt`, every Windows drive (wherever `wsl.conf` mounts it) and WSL interop, so Windows `.exe` files cannot start |
| **Never readable** | `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.azure`, gcloud and `gh` config, `~/.docker/config.json`, `~/.npmrc`, `~/.netrc`, `~/.git-credentials`, `~/.pypirc`, shell histories, macOS Keychains and cookies, browser profiles, the Claude login, OpenCode's database (stored keys) and service password, SandboxAI's own config, every `.env`, `.env.*`, `.envrc` |
| **Never writable** | shell rc files, `.gitconfig`, `.git/hooks`, `.git/config`, `.vscode`, `.idea`, `.mcp.json`, the project's `.claude/settings*.json`, `.claude/hooks`, `.claude/skills`, `opencode.json`, `.opencode/` (in subfolders too on macOS; on Linux only in the project root), the agent's own settings, hooks, skills and plugins (anything that would run later on the host) |

Each run gets a private `TMPDIR` and `XDG_RUNTIME_DIR` (removed on exit). Unix
sockets work only there (macOS; on Linux all Unix sockets are blocked); host
sockets are unreachable.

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

<details>
<summary><b>OpenCode</b></summary>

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
- The model catalog is your host copy (`~/.cache/opencode/models.json`), so
  `models.dev` need not be allowed.
</details>

---

## 🩺 Doctor

`sandboxai doctor` checks the host:

- each requirement (srt, Node, ripgrep; macOS: sandbox-exec; Linux: kernel (WSL1 refused), arch, bubblewrap, user namespaces for bubblewrap and srt's seccomp helper, socat) with the version found
  and the fix for anything missing
- the Claude Code version (warns below the tested version) and auth mode
  (API key, `CLAUDE_CODE_OAUTH_TOKEN`, saved token or login, with its expiry; warns
  when it has expired or the sign-in ends within 3 days; reading the login can
  show the macOS Keychain prompt); warns when your `model` setting is newer than the
  installed Claude Code knows (inside it then assumes a 200k window) and names
  the update command, when no TUI renderer is chosen on the host, and about
  secrets in Claude settings; the OpenCode version when installed, and
  secrets in its config
- your saved allowances, strict mode and local ports (on Linux, saved local
  ports are a FAIL: runs refuse them); a `HOME` other than your account's
  home (both stay hidden, so tools on `PATH` under your real home fail inside)
- ends with `ready` or `not ready` (exit 1); run inside a sandbox, it only says
  that it checks the host

Ubuntu 24.04+ restricts the user namespaces srt needs with AppArmor; the
`namespaces` row then names srt's documented fix
([srt README](https://github.com/anthropics/sandbox-runtime#platform-specific-dependencies)):
turn the restriction off with a file in `/etc/sysctl.d/`. On 25.04+ it also
disables Ubuntu's `bwrap-userns-restrict` profile, which takes capabilities
from whatever bubblewrap starts even with the restriction off (srt's README
does not cover it; it protects nothing then). This is an srt requirement,
not a sandboxai setting; no narrower AppArmor policy can work (bubblewrap's
no_new_privs, ADR 0015).

`--test` also runs the escape tests: reading secrets, writing outside the
project, leaking env or keys, reaching unknown or internal hosts, planting
hooks for the host, reading your real home with another `HOME`.

| Platform | Backend |
|---|---|
| macOS | `srt` 0.0.83 (working) |
| Linux / WSL2 | `srt` Linux path (working: 37 escape tests on Ubuntu 24.04 and 26.04 in CI; a real WSL2 host (Ubuntu 22.04) passed 37/37 before the 2 scratch-HOME tests were added; Ubuntu 24.04+ needs the userns restriction off (srt); local ports not supported yet) |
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
- Ubuntu 24.04+ (also most WSL2 installs): srt needs user namespaces with
  capabilities, which AppArmor restricts by default (a common step in Linux
  kernel exploits). srt's documented fix, which `doctor` names, turns the
  restriction off **for every program on the machine** (as on Debian or
  Fedora); on 25.04+ it also disables Ubuntu's bwrap profile, which adds
  nothing once the restriction is off. Inside the sandbox srt's seccomp filter still refuses new user
  namespaces; the exposure is other programs on the host. No narrower
  AppArmor policy works: bubblewrap sets no_new_privs, so no profile can give
  srt's seccomp helper the capabilities it needs (ADR 0015).
- On Linux, strict mode cannot switch off the sandbox's own private localhost
  (nothing outside can reach it); host localhost stays unreachable either way.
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

| Issue | Possible solution |
|---|---|
| Agent settings files can't be changed inside (e.g. Claude's `/model`, `/permissions` or memory edits last only for the session; Claude shows EPERM on `settings.json`) | Run the agent once on the host and set them there; for one run `sandboxai run claude --model NAME` |
| A `model` in your Claude settings newer than the installed Claude Code: inside, Claude says "isn't recognized" and assumes a 200k window (it only knows its built-in models behind the proxy) | Update Claude Code; `sandboxai doctor` warns and names the command |
| `~/.claude/settings.json` is readable inside (Claude Code needs it) | Keep secrets out of it; `sandboxai doctor` warns about an `env` block or `apiKeyHelper` |
| git inside gets only your `user.name`, `user.email` and global ignore patterns, not aliases, signing or other settings from `~/.gitconfig` (commits inside are unsigned) | `sandboxai allow read ~/.gitconfig` opens the whole file, including credential settings and token URLs in it |
| `git push` (and fetching private repos) fails inside: your git credentials, SSH keys and ssh-agent stay on the host | Commit inside, review and push on the host; push through the proxy with the host's token is planned (gaps F46) |
| `mktemp` without `-p` fails on macOS (it ignores `TMPDIR`) | `mktemp -p "$TMPDIR"` |
| Skills symlinked from outside `~/.claude` (e.g. `~/.agents/skills`) can't be read | `--allow-read` the link target, or `sandboxai allow read PATH` |
| `ps` and `pgrep` don't work. This is on purpose: host command lines often hold tokens, paths and hostnames, so the sandbox only sees its own processes (and macOS won't start the setuid `/bin/ps` from a sandbox) | Run `ps` on the host; inside, use `jobs` / `$!` for your own processes |
| In a terminal, Ctrl-C goes to the sandboxed command (e.g. Claude cancels its turn), not to sandboxai, so it doesn't end the run; a `kill -INT` to a sandboxai in the terminal's foreground is ignored too | Exit the command its own way, or send SIGTERM. When sandboxai isn't in the terminal's foreground (no terminal, CI, background job `&`, `timeout -s INT`), SIGINT stops the run like SIGTERM. A run stopped by a signal sent to sandboxai exits with 128+signal (130 SIGINT, 143 SIGTERM), unless the command exits with its own code. A Ctrl-C typed in the terminal currently exits 0 (srt reports 0 for a killed command, gap F30) |
| Only Claude Code and OpenCode get the sandbox note; under `-- CMD` or a shell a block is a bare `fetch failed` / `ENOTFOUND` / `Operation not permitted` | `sandboxai help` inside explains the messages; allow on the host with `sandboxai allow net\|read\|write …` |
| Allow-list changes don't apply to a running session | Restart the run |
| Localhost services (dev servers, databases) are blocked | `--allow-local-ports` / `sandboxai allow local-ports` (not in strict mode; see the security limit above) |
| Docker can't be used: the daemon listens on a host Unix socket, which is unreachable | Run `docker` on the host. Don't expose the Docker API on TCP localhost: with local ports allowed it gives the agent full control of your host |
| The Gradle daemon needs a localhost port and a writable `~/.gradle` (not tested yet) | `gradle --no-daemon` with `GRADLE_USER_HOME=$PWD/.gradle`, or local ports plus `--allow-write ~/.gradle`; allow its download hosts (e.g. `services.gradle.org`, `repo.maven.apache.org`) |
| Install needs Node, ripgrep and srt from npm next to the binary; release binaries are unsigned | Quick Start step 1 and `xattr -c`; bundling srt is planned (ADR 0010) |
| WSL2: a Windows drive, `/mnt` or your Windows profile (`/mnt/c/Users/NAME`) is refused as project folder | Start from a project folder below it, e.g. `/mnt/c/Users/NAME/src/app`, or better in the Linux home (faster) |
| Linux: local ports (`--allow-local-ports`, `sandboxai allow local-ports`) are refused; srt gives the sandbox its own localhost, so the host couldn't open a dev server | Run the dev server on the host (gaps P6) |
| Linux: all Unix sockets are blocked inside, so Claude sessions in one run can't message each other; writes into the hidden home succeed but are thrown away on exit | Known srt limits on Linux (gaps P7) |
| In the herdr multiplexer, Claude's last TUI frame stays on screen after exit; herdr's agent hook needs `HERDR_*` env and its socket, which the sandbox strips and blocks | Use a plain terminal, or clear the screen after exit |

Full list: [`docs/progress/gaps.md`](docs/progress/gaps.md).

---

## 🗺️ Status and roadmap

**Working:** `srt` backend on macOS (45/45 escape tests), Linux (37 escape tests in CI on Ubuntu 24.04 and 26.04) and WSL2 (37/37 on a real host, before the 2 scratch-HOME tests), `claude`, `opencode`, `bash` and
`zsh` presets, proxy with key injection and allow list, saved allowances
for hosts and folders (`sandboxai allow`), `doctor` checklist, blocked hosts and
folders explained to Claude and OpenCode, strict mode for the model API's server-side web tools,
opt-in local ports for dev servers (`sandboxai allow local-ports`, macOS).

**Next:**
1. codex preset (incl. the sandbox note)
2. Native Windows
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
cross-compiles darwin and linux arm64/amd64 on Linux (no macOS runner) and publishes
them; a version with `-` becomes a pre-release.

## 🔒 Security

Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## 📄 License

Apache-2.0, see [LICENSE](LICENSE).
