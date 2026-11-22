# ADR 0016: OpenCode preset: own state, host keys read on the host, standalone only

Status: Accepted — 2026-11-15. Amended 2026-11-17 (GitHub Copilot route), 2026-11-18 (optional route; user decision: protect parallel runs).

## Context
OpenCode 2 (tested 2.3.0) differs from Claude Code in ways that matter for the sandbox:
- It keeps every stored credential (`opencode auth login`: API keys, OAuth tokens) in its database `~/.local/share/opencode/opencode.db` (`credential` table), next to sessions. The agent needs a writable database; it must not read the credentials.
- By default every command attaches to a background service on the host (`127.0.0.1:PORT`, password in `~/.local/state/opencode/service.json` and `~/.config/opencode/service.json`). Its tools run outside the sandbox.
- Its data and cache dirs hold binaries and plugin packages the host runs, and project `opencode.json` / `.opencode/` hold plugins that run on the next host start.
- It ignores `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL`; the base URL is set per provider in its config (`providers.NAME.settings.baseURL`). `OPENCODE_CONFIG_CONTENT` (inline config) is merged over the user's config: our values win, `instructions` lists are joined.
- Its GitHub Copilot plugin runs only with an OAuth login in its own store (no env/key method) and sends the stored GitHub token (`gho_`, no exchange) as `Authorization: Bearer` to `metadata.apiEndpoint`.

## Decision
- Own state: inside, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME` point to `~/.local/state/sandboxai/opencode/{data,state,cache}` (writable). The host's data, state and cache dirs and the config dir's `service.json` are denied. Host config (`~/.config/opencode`) and install (`~/.opencode`, or the binary's folder in home) are read-only.
- Keys: routes `anthropic` and `openai` (same presets as `--secret`, so strict mode applies). Key from the host env var if set, else source `opencode-auth`: the proxy reads the active stored API key on the host with `opencode auth export NAME` (once per run). Setup picks providers with `opencode auth list --format json`, which prints no secret; `--dry-run` reads none.
- Inline config: provider baseURLs to the route hosts, and the sandbox note (ADR 0011) as an `instructions` file. The note file is named by its content hash and lives in `~/.local/state/sandboxai/opencode-notes/`, readable but not writable inside and outside the writable state dir, so the agent cannot plant a note or a symlink for a later run.
- Every command gets `--standalone` (global flag, first), even when the user passed it later in argv: there it may be a prompt word or follow `--`. A duplicate makes some commands fail, visibly. `debug paths` rejects the flag and needs no server.
- macOS: OpenCode 2.3's standalone server listens on a local port (`serve --stdio --port 0`; no in-process or unix-socket mode), so it needs local ports. They stay the user's opt-in (ADR 0013): with them off, a run stops before start with the fix (`Agent.LocalPorts`, F54). Help, version, completions and `debug paths` start no server and get no Copilot route or step; a dry run warns and still prints the plan. Linux needs no allowance (own loopback, P6).
- Project `opencode.json`, `opencode.jsonc` and `.opencode/` are in the default `deny_write` for every run, like the project `.claude` files.
- Our proxy refuses tunnels (CONNECT) to route hosts: OpenAI's Responses WebSocket would bypass the strict-mode body check. OpenCode falls back to HTTP; logged only with `-v`.
- GitHub Copilot, route `github-copilot`:
  - When the host has a Copilot login (`auth list`, no secret read), a placeholder login (fixed id; a later import skips it) is imported **inside the sandbox**: the command runs behind `sh -c '"$0" --standalone auth import LOGIN; exec "$0" "$@"'`, login file read-only next to the notes. Imported on every start while the route is up (~0.4 s, OpenCode skips it when present), so a lost placeholder comes back.
  - Never imported by the host binary: the sandbox's store and cache are sandbox-writable, so the host would load planted plugins or a crafted database (review 2026-11-17).
  - The proxy adds token and API from the host login (`opencode auth export`: `apiEndpoint`, else `copilot-api.<enterprise host>`, else `https://api.githubcopilot.com`; must be https), so plan and Enterprise hosts work like on the host (the host store is not sandbox-writable). Strict mode checks Copilot requests like other model routes.
  - The route is optional (`Route.Optional`): if the host login cannot be read or used, the run starts without Copilot and warns. The inside step imports only when sandboxai sets `SANDBOXAI_COPILOT=1` (route up); a bad Copilot login must not block Anthropic/OpenAI runs (review 2026-11-18).
  - Placeholder cleanup, user decision: **protect parallel runs** (all sandboxed OpenCode runs share one store). The placeholder (`apiEndpoint` `http://github-copilot.sandboxai.internal`) is logged out only when the host definitely has no Copilot login (`auth list` answered without one), via `--standalone auth logout github-copilot <id>`, triggered by a marker in the sandbox's data dir. The marker is removed once `auth list` no longer shows the placeholder (also when it was already gone, so a failing logout cannot repeat forever) and stays while it is still there or the store cannot be read. When the route only fails at start (export timeout, host binary not usable), the placeholder stays; that run warns at start and its Copilot requests are blocked. Reviews should not flip this without a new decision.
  - An own `github-copilot` route (`--policy`) whose header is not `Authorization`: no import and no logout, so a placeholder left by an earlier run stays and OpenCode sends `Authorization: Bearer sandboxai-injected-by-proxy` next to the route's header (not a secret; a strict gateway may refuse). Accepted (user): the next run without the own route reuses the placeholder.

## Rejected
- Turning local ports on for the preset (F54): opens every host localhost service and LAN listeners (G18) without the user choosing it. Earlier tests passed only because the saved config had them on; the smoke driver now warns about that.
- Sharing the host database (sessions visible on both sides): it holds every credential; SQLite rows cannot be hidden.
- Granting the host data dir with the database denied: `bin/` and the cache's `node_modules` run on the host later (planting).
- Reading `opencode.db` directly: needs SQLite (cgo or a dependency; stdlib only) and ties us to its schema; `auth export` is OpenCode's own interface.
- Allowing `models.dev`: the preset passes the host's model catalog (`~/.cache/opencode/models.json`, read-only) instead; only without one does OpenCode try to fetch it.
- Copilot cleanup on every failure: breaks open runs after a hiccup. A store per run: bigger change, sessions would not carry over.

## Consequences
- Sandbox and host sessions are separate (gaps F32).
- Only `anthropic`, `openai` and GitHub Copilot are routed; other providers, other OAuth logins and models on the host's localhost do not work yet (F31).
- A user-passed `--server URL` still attaches to an outside server; needs the hidden password and local ports (G21).
- `doctor` shows the OpenCode version (warns below 2.3.0) and warns about keys in the readable config (G22); escape tests cover the hidden database (with its parent granted, so the deny itself is tested) and service password, read-only config, own sessions, project plugin files (nested ones on macOS).
- Host dirs follow the host's `XDG_*` variables (deny and grants), and a host `XDG_CONFIG_HOME` is passed in. Host `opencode` calls (`auth list`, `auth export`, `doctor`'s `--version`) use the agent's own binary (`argv[0]`; the route field is never read from a policy file), run in `/` (OpenCode loads project config and plugins from its working directory) and stop after 10 s.
- A binary in a folder the sandbox can write (workdir, writable grants, the preset's own dir, srt's own write paths such as `/tmp/claude`; checked for the path, its folder and its symlink target) is never run on the host; the host runs the resolved path: the agent could have planted it (`./opencode`, `node_modules/.bin`). Stored keys are then not used; env keys still are. `doctor` does the same for the current folder.
- Each run grants only its own note file (others name other projects' folders and hosts); notes untouched for 7 days are removed.
- A user's own `anthropic`/`openai` route (`--policy`, another upstream) is kept; OpenCode is pointed at it.
- CONNECT to a route host is refused always (a route only answers plain requests); a WebSocket upgrade on a model route only in strict mode, with a DENY line.
- The XDG redirect applies to every tool in the run (F35); nested project config is protected only on macOS (F36).
