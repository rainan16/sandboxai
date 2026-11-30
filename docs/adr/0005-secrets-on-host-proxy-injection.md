# ADR 0005: Secrets stay on the host; proxy injects credentials

Status: Accepted — 2026-11-10. Amended 2026-11-14 (secret-looking env names refused, srt route URL), 2026-11-15 (per-run proxy token), 2026-11-21 (Claude credential order, F47/F48), 2026-11-22 (Claude placeholder in `CLAUDE_CODE_OAUTH_TOKEN`, F52), 2026-11-30 (env list and secret sources brought up to date).

## Context
Requirement: env vars and API tokens must not be available to the LLM, but integration must stay easy. omac's documented gap: the harness's own model key is readable inside the sandbox. Superserve, Runtime, Islo, Vercel, Cloudflare and microsandbox broker credentials outside the sandbox.

## Decision
- Sandbox environment = allow list only (PATH, HOME, LANG, TERM, USER, LOGNAME, SHELL, TMPDIR + `--env NAME`). Names that look like secrets (`*_TOKEN`, `*_KEY`, `*_SECRET`, …) are refused outright in `--env`, `allow env`, `env` and `set_env` of a policy file; hard block, no override.
- All egress goes through the SandboxAI proxy, which is srt's `parentProxy` (ADR 0010).
- `--secret NAME` (presets: anthropic, openai; custom routes in a policy file) sets the client's base-URL variable to the route and the key variable to a placeholder. The route is a fake host `http://NAME.sandboxai.internal`, reached through srt's proxy. The proxy strips Authorization/x-api-key and sets the real key read on the host.
- The proxy requires a per-run random token on every request (`Proxy-Authorization`, else 407). Only srt gets it, in the `parentProxy` URL of the settings file the sandbox cannot read. Without it any local process that can connect to localhost (a sandbox with local ports allowed, ADR 0013) could use another run's allow list and key routes (G19).
- Secret sources, all read on the host: the host environment at launch; the claude preset in this order `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`, the token saved by `sandboxai login claude` (F48), the Claude login (Keychain / `.credentials.json`); the opencode preset `opencode auth export` (ADR 0016); git routes `git credential fill` (ADR 0018). A generic OS keychain is open (F1).
- sandboxai never refreshes the Claude login: the rotating refresh token belongs to Claude Code (F47).
- Claude preset placeholder: an API key goes into `ANTHROPIC_API_KEY`; every subscription credential (login, setup-token, saved token) into `CLAUDE_CODE_OAUTH_TOKEN`, never `ANTHROPIC_AUTH_TOKEN` (F52). Claude Code treats `ANTHROPIC_AUTH_TOKEN` as API billing (header "API Usage Billing", no `rate_limits` for status lines); `CLAUDE_CODE_OAUTH_TOKEN` as a subscription. Replaces the earlier rule "never a placeholder `CLAUDE_CODE_OAUTH_TOKEN`" (feared: Claude Code acting on a login it does not have), which did not hold when tested.

## Consequences
- Works for any client that honours a base-URL env var (Anthropic/OpenAI SDKs, Claude Code, Codex, OpenCode).
- Measured (Claude Code 2.1.311): the login's access token lasts 8 h; Claude retries 401 and 502 for > 150 s, so an unreadable host credential mid-run answers 403 `authentication_error` (fails at once, shows the fix).
- Measured with the placeholder in `CLAUDE_CODE_OAUTH_TOKEN` (Claude Code 2.1.323, macOS; F52): header "Claude API" (no plan name: the token has no profile scope), `rate_limits` in the status line input; a 401 shows "Please run /login" after one retry, and the debug log says Claude Code keeps the given token instead of adopting a stored login; the mid-run 403 is unchanged. Claude Code ranks `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_API_KEY` and `apiKeyHelper` above `CLAUDE_CODE_OAUTH_TOKEN`: with an `apiKeyHelper` (or one of those variables in the settings' `env` block) in the user's settings the run still works (the proxy replaces `X-Api-Key`), but counts as API billing again.
- The agent can still use the key via the route (by design); scoping/rate limits are future work.
