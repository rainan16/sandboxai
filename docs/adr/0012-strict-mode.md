# ADR 0012: Strict mode blocks the model API's server-side web tools

Status: Accepted — 2026-11-14

## Context
The host allow list only covers traffic leaving this machine. Model APIs also run tools on the provider's own servers: Anthropic `web_search_*`, `web_fetch_*` and the MCP connector (`mcp_servers`); OpenAI `web_search*`. Their traffic goes to the provider over the allowed model route, so it never passes the allow list. Seen 2026-11-14: with only gitlab.com allowed, sandboxed Claude's WebSearch returned results from any site (`-v`: only `route anthropic POST /v1/messages`), while local WebFetch was blocked.

Risk compared with a local fetch: no access to the LAN, no exposure of the user's IP, a narrow channel out (search queries only). But any public page can reach the agent's context (prompt injection), so "the agent only sees content from hosts I approved" does not hold.

## Decision
- New setting, **strict mode**, **off by default** (user decision). `sandboxai strict on|off` (user config `strict`), `--strict` for one run, `strict` in a policy file. The saved config and flags can only turn it on.
- In strict mode our proxy reads the body of POST requests on model API routes (plain HTTP to us, so no TLS interception is needed, ADR 0007) and refuses a request with 403 that uses web search, web fetch or the MCP connector. MCP server routes (JSON-RPC) are not inspected.
- `sandboxai allow web-search` (`allow_web_search`, `--allow-web-search`) re-enables web search in strict mode. Web fetch and the MCP connector stay blocked: they reach any URL the agent names, like a local download.
- 2026-11-15: strict mode also turns off local ports (`allow local-ports`, F27, ADR 0013), even when allowed: srt's `allowLocalBinding` opens every service on the host's localhost. Enforced in `Policy.LocalPorts`, which the srt backend and the sandbox note use. Linux (2026-11-15): local ports are never shared with the host there (ADR 0013); the sandbox's own private localhost stays usable even in strict mode (srt gives it its own network namespace; nothing outside can reach it).
- Fail closed: the agent can send raw API requests itself (it has the route URL), so a JSON body that is not one clean object, has duplicate keys or a malformed `tools` list is refused, and so is a compressed body. Non-JSON bodies (file uploads) pass; they cannot carry tools.
- The refusal uses the provider's error shape (`permission_error`) plus `X-Proxy-Error`, and the sandbox note says strict mode is on, so the agent reports the block instead of working around it.
- Without strict mode nothing changes.

## Rejected
- Stripping the tools from the request and passing it on: the model would answer without searching and might make up results.
- Editing agent permissions (`--disallowedTools WebSearch`): presets keep agent permissions separate (F25), and it would only cover one agent.
- Blocking by default: the user wants it off by default.

## Consequences
- Verified with a real `claude -p` run: WebSearch refused with the reason and the `allow web-search` fix, regular model requests unaffected; with `--allow-web-search` search works. Claude Code shows the 403 prefixed with "Failed to authenticate".
- Tool type names are matched by prefix (`web_search`, `web_fetch`). A new server-side tool with another name passes until it is added (gap G17).
