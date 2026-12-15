# Security policy

SandboxAI is a security tool: a bug that lets a sandboxed agent read secrets, write outside its grants or reach a host it was not allowed to is a vulnerability.

## Reporting

Please **do not open a public issue**. Report privately via GitHub: *Security → Report a vulnerability* on https://github.com/rainan16/sandboxai.

Include:
- OS and version (macOS, Linux distro, WSL2, Windows), `sandboxai version`, srt version
- the command or policy used, and your saved allowances (`sandboxai allow list`)
- what the agent could do that it should not (a minimal reproduction helps most)

You will get a reply within 7 days. Please allow time for a fix before disclosing.

## Scope

In scope:
- sandbox escapes: reading denied paths, writing outside granted paths, running code on the host
- a credential (`~/.ssh`, `~/.aws`, an env file, …) present at the start and readable inside a granted folder without a grant of that exact path, or any write to a denied path (ADR 0008, F63)
- secrets reaching the sandbox: host env vars, API keys, OAuth tokens, anything from your global git config beyond `user.name`, `user.email` and the global ignore patterns
- egress to hosts not on the allow list, or past the proxy; an allow entry matching more than it says (e.g. `*.gitlab.com` reaching `gitlab.com.evil.com`)
- the agent reading or changing SandboxAI's own config (`~/.config/sandboxai/config.json`), or a project file widening the sandbox without `--policy`
- fail-open behavior: running unsandboxed or with a weaker backend without an error
- in strict mode: a model API request that gets a server-side web tool past the proxy, or local ports open
- using the SandboxAI proxy of another run (its allow list or key routes), also with `allow local-ports`
- with `allow git`: the host git credential reaching another repo or host, a force push or ref deletion getting through, or a request other than git fetch/push passing the git route
- without `allow local-ports`: listening on a local port or reaching a host service on localhost

Known and open, to be fixed (no need to report; details in `docs/guide/known-limits.md`):
- claude preset: the host's `~/.claude.json` backups in `~/.claude/backups/` (MCP `env`/`headers`, `oauthAccount`) and other projects' transcripts are readable inside (gaps G29)

Out of scope (known, see `docs/progress/gaps.md`):
- exfiltration through hosts you allowed (no TLS inspection by design, ADR 0007)
- spending the API key or subscription through an allowed route
- with `allow git`: pushing new branches or tags to an allowed repo, and what that repo's CI then runs with its secrets (ADR 0018, gaps F51)
- server-side web tools (web search, web fetch) while strict mode is off (ADR 0012)
- with local ports allowed (`allow local-ports`): the agent reaching host services on localhost, or a listener reachable from the local network
- bugs in upstream srt (`@anthropic-ai/sandbox-runtime`) — report those to Anthropic; tell us too if SandboxAI should work around them
- a `--policy` file you passed adding folders, hosts or routes or turning on `allow_local_ports`: it is trusted by design (G10); one that unhides your home, grants `/` or passes a secret env var is in scope
- a credential you granted by its exact path (`--allow-read ./.env.test`): readable by design, named in red at every start (F63)
- Linux: an env file created during the run stays readable inside (srt matches globs at start only, gaps G8)
- an agent ignoring the sandbox note (blocked hosts, ADR 0011): it is guidance, not enforcement; only a block that does not hold is a vulnerability
- platforms and backends not implemented yet (native Windows, microvm), and the known srt differences on Linux listed in gaps P7

## Supported versions

Pre-1.0: only the latest commit on `main` gets fixes.
