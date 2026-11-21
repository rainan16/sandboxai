# ADR 0005: Secrets stay on the host; proxy injects credentials

Status: Accepted — 2026-11-10

## Context
Requirement: env vars and API tokens must not be available to the LLM, but integration must stay easy. omac's documented gap: the harness's own model key is readable inside the sandbox. Superserve, Runtime, Islo, Vercel, Cloudflare and microsandbox broker credentials outside the sandbox.

## Decision
- Sandbox environment = allow list only (PATH, HOME, LANG, TERM + `--env NAME`). Any variable named as a secret is never passed, even if listed. **2026-11-14:** names that look like secrets (`*_TOKEN`, `*_KEY`, `*_SECRET`, …) are refused outright in `--env`, `allow env`, `env` and `set_env` of a policy file; hard block, no override.
- All egress goes through the SandboxAI proxy.
- `--secret NAME` (presets: anthropic, openai; custom routes in policy file) sets the client's base-URL variable to the route and the key variable to a placeholder. Route URL under srt (2026-11-14): fake host `http://NAME.sandboxai.internal` reached through srt's proxy (our proxy is its `parentProxy`); the original `http://127.0.0.1:3128/r/NAME` was removed with the non-srt backends. The proxy strips Authorization/x-api-key and sets the real key read on the host.
- **2026-11-15:** the proxy requires a per-run random token on every request (`Proxy-Authorization`, else 407). Only srt gets it, in the `parentProxy` URL of the settings file the sandbox cannot read. Without it any local process that can connect to localhost (a sandbox with local ports allowed, ADR 0013) could use another run's allow list and key routes (G19).
- Secret source v0: host environment at launch. Next: OS keychain (macOS Keychain, Windows Credential Manager, Secret Service).

## Consequences
- Works for any client that honours a base-URL env var (Anthropic/OpenAI SDKs, Claude Code with API key, Codex, OpenCode).
- Does not cover OAuth/subscription logins stored in harness config dirs (e.g. ~/.claude) — see gaps.
- Update: the claude preset reads, on the host and in this order, `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`, the token saved by `sandboxai login claude` (gaps F48) or the Claude login (Keychain / `.credentials.json`) and injects it; sandboxai never refreshes the login (rotating refresh token belongs to Claude Code; gaps F47, 2026-11-21). Measured (Claude Code 2.1.311): the login's access token lasts 8 h; Claude retries 401 and 502 for > 150 s, so an unreadable host credential mid-run answers 403 `authentication_error` (fails at once, shows the fix).
- The agent can still use the key via the route (by design); scoping/rate limits are future work.
