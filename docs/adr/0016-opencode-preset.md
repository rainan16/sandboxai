# ADR 0016: OpenCode preset: own state, host keys read on the host, standalone only

Status: Accepted — 2026-11-15

## Context
OpenCode 2 (tested 2.3.0) differs from Claude Code in three ways that matter for the sandbox:
- It keeps every stored credential (`opencode auth login`: API keys, OAuth tokens) in its database `~/.local/share/opencode/opencode.db` (`credential` table), next to sessions. The agent needs a writable database; it must not read the credentials.
- By default every command attaches to a background service on the host (`127.0.0.1:PORT`, password in `~/.local/state/opencode/service.json` and `~/.config/opencode/service.json`). Its tools run outside the sandbox.
- Its data and cache dirs hold binaries and plugin packages the host runs, and project `opencode.json` / `.opencode/` hold plugins that run on the next host start.
It ignores `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL`; the base URL is set per provider in its config (`providers.NAME.settings.baseURL`). `OPENCODE_CONFIG_CONTENT` (inline config) is merged over the user's config: our values win, `instructions` lists are joined.

## Decision
- Own state: inside, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME` point to `~/.local/state/sandboxai/opencode/{data,state,cache}` (writable). The host's data, state and cache dirs and the config dir's `service.json` are denied. Host config (`~/.config/opencode`) and install (`~/.opencode`, or the binary's folder in home) are read-only.
- Keys: routes `anthropic` and `openai` (same presets as `--secret`, so strict mode applies). Key from the host env var if set, else source `opencode-auth`: the proxy reads the active stored API key on the host with `opencode auth export NAME` (once per run). Setup picks providers with `opencode auth list --format json`, which prints no secret; `--dry-run` reads none.
- Inline config: provider baseURLs to the route hosts, and the sandbox note (ADR 0011) as an `instructions` file. The note file is named by its content hash and lives in `~/.local/state/sandboxai/opencode-notes/`, readable but not writable inside and outside the writable state dir, so the agent cannot plant a note or a symlink for a later run.
- Every command gets `--standalone` (global flag, first), even when the user passed it later in argv: there it may be a prompt word or follow `--`. A duplicate makes some commands fail, visibly. `debug paths` rejects the flag and needs no server.
- Project `opencode.json`, `opencode.jsonc` and `.opencode/` are in the default `deny_write` for every run, like the project `.claude` files.
- Our proxy refuses tunnels (CONNECT) to route hosts: OpenAI's Responses WebSocket would bypass the strict-mode body check. OpenCode falls back to HTTP; logged only with `-v`.

## Rejected
- Sharing the host database (sessions visible on both sides): it holds every credential; SQLite rows cannot be hidden.
- Granting the host data dir with the database denied: `bin/` and the cache's `node_modules` run on the host later (planting).
- Reading `opencode.db` directly: needs SQLite (cgo or a dependency; stdlib only) and ties us to its schema; `auth export` is OpenCode's own interface.
- Allowing `models.dev`: the preset passes the host's model catalog (`~/.cache/opencode/models.json`, read-only) instead; only without one does OpenCode try to fetch it.

## Consequences
- Sandbox and host sessions are separate (gaps F32).
- Only `anthropic` and `openai` API keys are routed; other providers, OAuth logins and models on the host's localhost do not work yet (F31).
- A user-passed `--server URL` still attaches to an outside server; needs the hidden password and local ports (G21).
- `doctor` shows the OpenCode version (warns below 2.3.0) and warns about keys in the readable config (G22); escape tests cover the hidden database (with its parent granted, so the deny itself is tested) and service password, read-only config, own sessions, project plugin files (nested ones on macOS).
- Host dirs follow the host's `XDG_*` variables (deny and grants), and a host `XDG_CONFIG_HOME` is passed in. Host `opencode` calls (`auth list`, `auth export`, `doctor`'s `--version`) use the agent's own binary (`argv[0]`; the route field is never read from a policy file), run in `/` (OpenCode loads project config and plugins from its working directory) and stop after 10 s.
- A binary in a folder the sandbox can write (workdir, writable grants, the preset's own dir, srt's own write paths such as `/tmp/claude`; checked for the path, its folder and its symlink target) is never run on the host; the host runs the resolved path: the agent could have planted it (`./opencode`, `node_modules/.bin`). Stored keys are then not used; env keys still are. `doctor` does the same for the current folder.
- Each run grants only its own note file (others name other projects' folders and hosts); notes untouched for 7 days are removed.
- A user's own `anthropic`/`openai` route (`--policy`, another upstream) is kept; OpenCode is pointed at it.
- CONNECT to a route host is refused always (a route only answers plain requests); a WebSocket upgrade on a model route only in strict mode, with a DENY line.
- The XDG redirect applies to every tool in the run (F35); nested project config is protected only on macOS (F36).
