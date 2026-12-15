# SandboxAI

[![release](https://img.shields.io/github/v/release/rainan16/sandboxai?include_prereleases&sort=semver&color=orange)](https://github.com/rainan16/sandboxai/releases)
![platform: macOS | Linux](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey)
![Go 1.24](https://img.shields.io/badge/go-1.24-00ADD8)
![license: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)

**Run any AI agent in a sandbox: your API keys, logins or env vars never reach the agent or the model**

**SandboxAI** builds on [Anthropic sandbox-runtime](https://github.com/anthropics/sandbox-runtime) (srt), which isolates processes at the OS level: [bubblewrap](https://github.com/containers/bubblewrap) on Linux, [Seatbelt](https://developer.apple.com/documentation/security/app-sandbox) (`sandbox-exec`) on macOS.

**SandboxAI** adds what **srt** lacks for agents:

<p align="center">
  <img src="docs/images/overview.svg" width="760" alt="SandboxAI sets up the srt sandbox for Claude Code: clean env, placeholder key, project folder with the home hidden, secrets denied, agent settings read-only. All traffic goes through the SandboxAI proxy, which checks the allow list and adds the real LLM key outside the sandbox, in the header only. Your keys and secrets never enter the sandbox; the LLM sees only the prompts.">
</p>

> One Go CLI, no daemon, fail closed.  
>
> **Pre-1.0 (0.x):** macOS, Linux and WSL2; presets for Claude Code and OpenCode.
> Native Windows is planned.

## 🚀 Quick Start

macOS shown (Linux, WSL2 and building from source: [install guide](docs/guide/install.md)).

```bash
# prerequisites
brew install node ripgrep
npm i -g @anthropic-ai/sandbox-runtime@0.0.83

# install: sandboxai_darwin_arm64.tar.gz from the newest release
# (https://github.com/rainan16/sandboxai/releases)
tar xzf sandboxai_darwin_arm64.tar.gz
xattr -c sandboxai_darwin_arm64/sandboxai
sudo mkdir -p /usr/local/bin
sudo mv sandboxai_darwin_arm64/sandboxai /usr/local/bin/

sandboxai doctor                               # check setup and host
sandboxai doctor --test                        # run the sandbox escape tests
sandboxai run                                  # Claude Code in the sandbox
sandboxai login claude                         # optional: one-year token if you don't use Claude outside the sandbox
```

Claude Code can now reach only the Claude API. It never sees your API key or
Claude login, SSH keys, cloud credentials, `.env` files or environment
variables.

Need more access?

```bash
sandboxai run --allow-net github.com claude    # this run only
sandboxai allow net github.com '*.github.com'  # every run from now on
sandboxai allow read ~/datasets                # folders: read|write
```

## ✨ Why not plain `srt`?

`srt` (orange) is the sandbox: it enforces files and network at OS level.

SandboxAI wraps it: it builds srt's settings, starts Claude Code (or another
agent) inside and adds the real key outside it (yellow). No key ever crosses
into the sandbox, so none can end up in the model's context.

```mermaid
%%{init: {"flowchart": {"curve": "linear"}}}%%
flowchart TD
    files[("your other folders,<br/>env vars")]
    secrets[("~/.ssh, ~/.aws, .env,<br/>secret env vars")]
    subgraph sai["sandboxai (host)"]
        start["starts Claude Code"]
        subgraph srt["srt sandbox"]
            cc["<b>Claude Code</b><br/>project folder, clean env,<br/>placeholder key"]
        end
        check["checks the<br/>allow list"]
        swap["replaces placeholder<br/>with real key (header only)"]
        keys[("<b>LLM provider key</b><br/>API key or<br/>login token")]
        start -.->|"injects a<br/>placeholder key"| cc
        cc ==>|"all outgoing traffic,<br/>incl. prompts to the LLM"| check
        keys --> swap
    end
    subgraph net["internet"]
        other["<b>allowed</b><br/>hosts you allowed"]
        blocked["<b>blocked (403)</b><br/>any other host"]
        subgraph llm["<b>allowed</b>: LLM provider (e.g. Anthropic)"]
            auth["<b>API auth</b><br/>checks the key"]
            model["<b>LLM</b><br/>sees only<br/>Claude Code's prompts"]
        end
    end

    files -.->|"only what you allow<br/>(sandboxai allow)"| cc
    secrets --x|"blocked, also inside allowed folders<br/>(only an exact-path grant opens one)"| cc
    check --> other
    check --> blocked
    check ==>|"LLM requests"| swap
    swap ==>|"body: prompts<br/>(unchanged)"| model
    swap -->|"header: key"| auth

    classDef engine fill:#fde7d9,stroke:#d9734e,stroke-width:2px,color:#000
    classDef vault fill:#fff4cc,stroke:#b38f00,stroke-width:2px,color:#000
    classDef ok fill:#dff3e4,stroke:#2e8b57,stroke-width:2px,color:#000
    classDef plain fill:#ffffff,stroke:#999999,stroke-dasharray:4 3,color:#000
    classDef deny fill:#fde2e2,stroke:#c0392b,stroke-width:2px,color:#000
    class srt engine
    class sai,keys vault
    class llm,other ok
    class blocked,secrets deny
    class net plain
    linkStyle 4 stroke:#c0392b,stroke-width:2px
```

What SandboxAI adds to srt:

- **Your keys never reach the agent or the model.** API keys, logins and env
  vars stay on the host; the agent gets a placeholder key and a clean env
  (only `PATH`, `HOME`, `LANG`, …), so neither a bug nor a prompt injection can
  leak them. The host proxy adds the real key on the way out, without TLS
  interception. srt inherits the host env, and its key masking needs a MITM CA.
- **Project-scoped files.** The rest of your home is hidden, credentials
  (`~/.ssh`, `~/.aws`, Keychains, `.env`) are not readable unless you grant one by
  its path (red warning). srt allows reads by default.
- **Easy, validated grants.** Flags and host-only saved allowances; `/`, `~` and
  broad wildcards are refused.
- **Agents know their sandbox.** A note tells the agent what is allowed and that
  blocks are deliberate, so it asks you instead of retrying.
- **Strict mode and local ports (opt-in).** Block the model API's server-side web
  tools; let dev servers listen.
- **git push and MCP without tokens inside.** `allow git` lets the agent push to
  one repo (fast-forward only) with your host git login; MCP server headers
  are added on the host too.
- **Presets and proof.** `sandboxai run` starts Claude Code ready to go;
  `doctor --test` runs escape tests against the real sandbox.
- **Fail closed.** Pinned srt version and preflight checks; never unsandboxed.

Step by step, side-by-side table and architecture: [how it works](docs/guide/how-it-works.md).

## 🧭 Commands

| Task | Command |
|---|---|
| Run Claude Code | `sandboxai run` |
| Run OpenCode, a shell, any command | `sandboxai run opencode` · `sandboxai run zsh` · `sandboxai run -- npm test` |
| Allow a host for this run (ports 443/80; others as `host:8443`) | `sandboxai run --allow-net github.com` |
| Allow a host or folder for every run | `sandboxai allow net gitlab.com` · `sandboxai allow read ~/datasets` |
| Let the agent push to one repo (fast-forward only) | `sandboxai allow git github.com/me/project` |
| Show or remove saved allowances | `sandboxai allow list` · `sandboxai allow rm net gitlab.com` |
| Dev server on localhost (macOS) | `sandboxai allow local-ports` |
| Block the model API's own web tools | `sandboxai strict on` |
| Long runs without the host login | `sandboxai login claude` |
| See what would run | `sandboxai run --dry-run claude` |
| Check the host | `sandboxai doctor --test` |

Flags go **before** the command. Full reference: `sandboxai help` or [usage](docs/guide/usage.md).

## ⚠️ Known limits

- Any allowed host can be used to send data out (no TLS inspection by design).
- The agent can spend your API key or subscription through its route.
- Ubuntu 24.04+ (most WSL2): srt needs the user-namespace restriction off, machine-wide.
- `git push` works only to repos you allow (`sandboxai allow git`), and a push runs
  that repo's CI: keep CI secrets in protected environments.
- Agent settings can't be changed inside; set them on the host.

All limits and workarounds: [known limits](docs/guide/known-limits.md).

## 🗺️ Status

**Working:** macOS, Linux and WSL2 (escape tests in CI), `claude`, `opencode`,
`bash`, `zsh` presets, key injection, saved allowances, git push to allowed repos,
sandboxed `--resume` (also after a herdr restart), strict mode, local ports (macOS).

**Next:** codex preset, native Windows, OS keychain for secrets, interactive
approve/deny and audit log.

Details: [status](docs/progress/status.md), [decisions](docs/adr/README.md),
[development](docs/guide/development.md).

## 🔒 Security

Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## 📄 License

Apache-2.0, see [LICENSE](LICENSE).
