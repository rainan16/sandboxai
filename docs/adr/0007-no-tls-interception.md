# ADR 0007: No TLS interception

Status: Accepted — 2026-11-10. Amended 2026-11-14 (srt route URL, strict-mode body check).

## Context
Injecting credentials into arbitrary HTTPS traffic would need a local CA trusted inside the sandbox (SSL_CERT_FILE, NODE_EXTRA_CA_CERTS, …): fragile across runtimes and a security risk of its own.

## Decision
- Allowed hosts (`--allow-net`) get plain CONNECT passthrough; SandboxAI never decrypts traffic.
- Credentials are only injected on explicit routes, which the client reaches over plain HTTP (fake host `http://NAME.sandboxai.internal` through srt's proxy); the proxy makes the HTTPS call upstream.
- Because route traffic is plain HTTP to our proxy, strict mode (ADR 0012) can read model API request bodies there and refuse server-side web tools. This is not interception: nothing is decrypted, and allowed hosts stay passthrough.

## Consequences
- Content filtering / DLP on allowed hosts is not possible; any allowed host is a potential exfiltration channel (documented gap).
- A blocked HTTPS host can't be explained in-band: there is no page to show, and clients like Node `fetch` drop the proxy's 403 and reason. Agents are told up front instead (ADR 0011).
- Revisit if an "inspect" mode is ever needed (opt-in only). srt's mask mode is rejected for the same reasons (ADR 0010).
