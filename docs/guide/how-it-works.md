# How it works

## SandboxAI vs. srt alone

srt does the OS-level work: the Seatbelt profile, a domain allow list,
blocking of local and metadata addresses, and write denies on rc files and
`.git/hooks`. SandboxAI closes what srt leaves open:

| | SandboxAI | srt alone |
|---|---|---|
| **Secrets stay on the host** | The agent gets a placeholder key; the SandboxAI proxy adds the real one on the way out, without TLS interception. | Key masking needs a MITM CA, and masked keys are also replaced in request bodies, so a service that stores input can echo the real key back ([#714](https://github.com/anthropics/sandbox-runtime/issues/714)). |
| **Clean environment** | Everything is stripped except `PATH`, `HOME`, `LANG`, `TERM`, `USER`, `LOGNAME`, `SHELL`, `TMPDIR` and what you pass with `--env` (names that look like secrets, e.g. `GITHUB_TOKEN`, are refused). git gets your `user.name`/`user.email` and global ignore patterns; `~/.gitconfig` itself (credentials, token URLs) stays hidden; `allow git` repos can be pushed to through the proxy, which adds your host git login (ADR 0018). | Inherits the host env and withholds only the vars you list, so shell tokens (e.g. a Claude Code session token) are visible inside. |
| **Project-scoped files** | Project folder read/write, the rest of your home hidden, credentials hidden (also in granted folders) unless you grant one by its path (red warning). | Reads allowed by default; `~/.ssh`, `~/.aws`, Keychains and `.env` are readable unless you list them. |
| **Allow-listed network** | Only hosts you allow; private and cloud-metadata addresses are always blocked, loopback too unless you allow local ports. | Same domain filter; no defaults for agents. |
| **Easy, trusted grants** | Per-run flags and host-only saved allowances (`sandboxai allow`); one validation rejects `/`, `~` (also through a symlink), wildcards in paths and broad host wildcards. | JSON settings only, read from whatever path it is given. |
| **Local ports (opt-in)** | `--allow-local-ports` / `allow local-ports`: dev servers (`go run`, `npm run dev`) can listen, and you open them from the host. Off in strict mode. | `allowLocalBinding` is all-or-nothing: any localhost service becomes reachable. |
| **Strict mode (opt-in)** | Also blocks the model API's own web search and fetch, so web content comes only from hosts you allowed, and turns local ports off. | Those tools run on the provider's servers, outside any allow list. |
| **Agents know their sandbox** | The sandbox note tells Claude which hosts and folders are allowed and that a block is deliberate, so it asks you instead of retrying. | Blocks look like outages (`fetch failed`, `EPERM`). |
| **Presets and proof** | `sandboxai run` starts Claude Code ready to go; `doctor --test` runs the escape tests (about 54 on macOS, 50 on Linux) against the real sandbox. | No agent presets, no escape tests. |
| **Fail closed** | Pinned srt version and preflight checks; if srt can't enforce the policy, SandboxAI refuses to run. Never unsandboxed. | Callers can fall back to running unsandboxed. |

## Architecture

```mermaid
flowchart LR
    you(["you: sandboxai run"]) --> cli

    subgraph host["Host"]
        secrets[("API keys, Claude login,<br/>git login, env")]
        cli["sandboxai CLI<br/>policy + validation<br/>agent preset"]
        proxy["SandboxAI proxy<br/>adds the real API key<br/>git route: your git login,<br/>allowed repos only<br/>blocks private/metadata IPs<br/>strict-mode check"]
        secrets -. "read on the host only" .-> cli
        cli -- "keys" --> proxy

        subgraph srt["srt: Seatbelt (macOS) / bubblewrap (Linux)"]
            agent["Claude Code<br/>(or OpenCode, a shell, …)<br/>placeholder key, scrubbed env,<br/>sandbox note"]
            fs["file rules<br/>project rw, home hidden,<br/>credentials hidden<br/>(~/.ssh, ~/.aws, .env, …)"]
            srtproxy["srt proxy<br/>domain allow list"]
            agent --- fs
            agent -- "all traffic" --> srtproxy
        end

        cli -- "srt settings + command" --> srt
    end

    srtproxy -- "allowed hosts only<br/>(else 403)" --> proxy
    proxy -- "HTTPS passthrough,<br/>no TLS interception" --> net(("internet,<br/>model API"))

    classDef engine fill:#fde7d9,stroke:#d9734e,stroke-width:2px,color:#000
    class srt engine
```

srt is the sandbox: it enforces the file rules and the domain allow list at OS
level. SandboxAI turns your flags and saved allowances into srt settings,
starts the agent inside with a clean env and a placeholder key, and sits behind
srt's proxy (as its `parentProxy`, guarded by a per-run token) to add the real
key on the way out. Secrets never enter the sandbox.

## Network

- `--secret anthropic|openai` and agent presets point the agent's `*_BASE_URL`
  at a SandboxAI route (fake host `NAME.sandboxai.internal`); the proxy on the
  host adds the real key.
- Allowed hosts: ports 443 and 80 only, unless the entry names a port
  (`example.com:8443`, that port only). srt and the proxy both check it.
- Always blocked: loopback, link-local, cloud metadata and private addresses
  (RFC1918, CGNAT/Tailscale `100.64/10`, IPv6 ULA, multicast), also as
  IPv4-mapped or NAT64 (`64:ff9b::/96`) IPv6 addresses.

## Files

| | |
|---|---|
| **Read/write** | the project folder, plus `--allow-write PATH` / `sandboxai allow write PATH` |
| **Read-only** | `--allow-read PATH` / `sandboxai allow read PATH` (e.g. `~/.config/nvim`); the rest of your home is hidden; on WSL2 also `/mnt`, every Windows drive (wherever `wsl.conf` mounts it) and WSL interop, so Windows `.exe` files cannot start |
| **Hidden, even in grants** | `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.azure`, gcloud and `gh` config, `~/.docker/config.json`, `~/.npmrc`, `~/.netrc`, `~/.git-credentials`, `~/.pypirc`, shell histories, macOS Keychains and cookies, browser profiles, the Claude login, OpenCode's database (stored keys) and service password, SandboxAI's own config, env files (`.env`, `.env.*`, `.envrc`, `*.env`, `.env-*`, `.env_*`, `.envs/`, `.secrets`), also in granted folders. Only a grant of that exact path opens one for reading, with a red warning at start |
| **Never writable** | shell rc files, `.gitconfig`, `.git/hooks`, `.git/config`, more of `.git` that host git trusts (`info`, an existing `commondir`, alternates, submodule hooks; the rest is checked after the run, see [known limits](known-limits.md)), `.vscode`, `.idea`, `.mcp.json`, the project's `.claude/settings*.json`, `.claude/hooks`, `.claude/skills`, `opencode.json`, `.opencode/` (in subfolders too on macOS; on Linux only in the project root), the agent's own settings, hooks, skills and plugins (anything that would run later on the host); not through a symlink you made (sandboxai warns, gaps G27) |

Each run gets a private `TMPDIR` and `XDG_RUNTIME_DIR` (removed on exit). Unix
sockets work only there (macOS; on Linux all Unix sockets are blocked); host
sockets are unreachable.

Agent-specific details (Claude Code config and MCP servers, OpenCode):
[usage.md](usage.md#claude-code-config-and-mcp-servers).
