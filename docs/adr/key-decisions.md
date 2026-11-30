# Key decisions

One-line summary of the decisions in force; the ADRs in this folder hold the reasoning. Keep it current when an ADR is added or superseded.

- Open source only; targets Windows native, WSL2, Linux, macOS (0001).
- Single Go binary, stdlib only, no daemon (0002); srt (Node) + ripgrep are runtime dependencies for now (0010).
- Fail closed, never run unsandboxed; WSL1 refused (0004).
- Secrets stay on the host; our proxy injects keys on routes; env allow list, secret-looking names refused (0005). Our proxy is srt's `parentProxy` with a per-run token (only in srt's settings file), so no other local process can use it.
- Claude credentials (0005, F47/F48): `ANTHROPIC_API_KEY` > `CLAUDE_CODE_OAUTH_TOKEN` (`claude setup-token`) > token saved by `sandboxai login claude` > host login; placeholder in `CLAUDE_CODE_OAUTH_TOKEN` for all subscription credentials (subscription, not API billing; F52), never `ANTHROPIC_AUTH_TOKEN`; sandboxai never refreshes the login.
- git (F45): `~/.gitconfig` stays hidden (tokens); a per-run `GIT_CONFIG_GLOBAL` hands over only `user.name`/`user.email` and the global ignore patterns.
- git push (0018, opt-in per repo: `allow git HOST/OWNER/REPO`): `insteadOf` sends the host's URLs to a proxy route that adds the host's `git credential fill`; only smart-HTTP to allowed repos (others fetch-only, no credential, host must be allowed); ref deletion and non-fast-forward pushes refused, proven from hash-checked workdir objects. A push runs the repo's CI (F51).
- No TLS interception; allowed hosts are CONNECT passthrough (0007); no srt mask mode (0010).
- Filesystem (0008): home hidden except workdir, grants and preset dirs; system dirs readable; write only workdir, private /tmp and grants (Linux in herdr: plus a per-run state folder, F14); credential deny list wins over folder grants and on writes; a grant of a denied path itself opens it for reading, named in red at start (F63); relative deny globs repeated below every grant.
  - `.git` (G28): srt denies `hooks`/`config`; we deny-write what else exists at start (`commondir`, `config.worktree`, `info`, alternates, submodule dirs except `config`), never missing paths (Linux `/dev/null` breaks git); the rest (new `commondir`, submodule config, gitlinks) is compared before/after the run and reported in red. Same rule on every platform.
  - Linux, claude preset (F55): missing Claude settings files in an existing project `.claude/`, `~/.claude/settings.json`, `~/.claude/keybindings.json` and the project `.mcp.json` are created on the host with an empty config (`{}`, `.mcp.json`: `{"mcpServers":{}}`, `keybindings.json`: `{"bindings":[]}`) (a missing one is `/dev/null` inside, which Claude refuses); the project `settings.local.json` goes into `.git/info/exclude` (never via host git); shared `settings.json`/`.mcp.json` stay visible to git.
- Policy (0009): JSON file plus add-only flags; saved allowances only in user-global `~/.config/sandboxai/config.json` (agent can't read it); repo config never auto-loaded (G10).
- One validation, `Policy.Validate`, for flags, saved config and policy files (0009):
  - paths: absolute, not `/`, `$HOME` (also the account's home) or a parent, also through a symlink; no wildcards (srt would expand them); WSL2: no drive, `/mnt` or Windows profile;
  - domains: `*.example.com` at most; ports 443 and 80 unless the entry names one (`example.com:8443`, that port only; G5);
  - env and `set_env`: no secret-looking names (hard block, no override);
  - route names (policy file): valid host labels, unique; route names and domains lower-cased where they enter.
- Engine (0010): Anthropic srt on macOS and Linux/WSL2, version pinned, agents not; Linux also needs bubblewrap, socat and `which` (srt finds its tools with it; minimal Arch/Fedora lack it). One engine per platform, microVM deferred (P3). WSL2 hides `/mnt`, `/run/WSL` and all drive mounts (`policy.WSLHidden`).
- Sandbox note (0011): network errors and `EPERM` can't explain themselves, so presets hand the agent `policy.SandboxNote` (hosts, folders, block messages, local ports/strict state, `sandboxai allow` fix, `sandboxai help` if readable inside) via `Agent.Instruct`; Linux variant (`Grants.Linux`).
  - Claude: `--append-system-prompt`, plus, interactive only, which settings files are read-only inside (lasting changes on the host).
  - OpenCode: `instructions` file. Shells and `-- CMD`: none.
- Strict mode (0012, default off): proxy refuses model API requests with server-side web tools (web search/fetch, MCP connector); `allow web-search` re-enables search; turns local ports off.
- Local ports (0013, opt-in, default off): `--allow-local-ports` / `allow local-ports` → srt `allowLocalBinding` (listen anywhere, connect to localhost on any port; no narrower option). Off in strict mode (`Policy.LocalPorts`). Linux: refused (srt gives each sandbox its own localhost, P6).
- Ubuntu 24.04+ (0015, supersedes 0014): no AppArmor policy works (bwrap's no_new_privs); `doctor` names srt's documented permanent sysctl with its cost and a link to srt's README; 25.04+ also disable Ubuntu's `bwrap-userns-restrict` (protects nothing then). One command; CI runs it.
- OpenCode preset (0016):
  - own XDG data/state/cache in `~/.local/state/sandboxai/opencode`; host `opencode.db` (all credentials) hidden;
  - anthropic/openai keys from host env or `opencode auth export`; baseURLs + sandbox note via `OPENCODE_CONFIG_CONTENT`;
  - `--standalone` on every command (the host service runs outside the sandbox); project `opencode.json`/`.opencode/` deny-write;
  - macOS: its standalone server needs local ports; never turned on by the preset, a run without them stops with the fix (F54);
  - GitHub Copilot: placeholder login imported inside the sandbox (never by the host binary), proxy adds the host login's token; optional route; cleanup protects parallel runs.
- No extra layers, no telemetry (0017): no context layers, code maps, learnings stores or third-party hooks/MCP without a new ADR; tools/deps with telemetry on by default are rejected.
- Releases (0019): SemVer 2.0.0 is mandatory, plain `X.Y.Z` (no alpha tags since 0.2.0); `make release` refuses anything else; 0.x minor = features/breaking, patch = fixes; 0.x are GitHub pre-releases.
