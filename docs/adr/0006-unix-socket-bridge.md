# ADR 0006: Linux/WSL2 proxy via Unix socket and in-sandbox bridge

Status: Superseded by [0010](0010-srt-as-engine.md) — 2026-11-14. Our own bridge was removed with the non-srt backends (backup in `misc/removed-non-srt/`). On Linux/WSL2 srt brings its own bridge into the network namespace; our proxy is its `parentProxy`.

## Context
omac's accepted gap: Landlock TCP rules grant a port number, not an address, so granting the proxy port also opens that port on any host. srt uses a Unix socket plus socat.

## Decision
- bwrap runs with its own network namespace (no route out).
- The host proxy listens on a Unix socket in a private temp dir; the dir is bound into the sandbox at /tmp/.sandboxai.
- The sandboxai binary itself is bound in read-only and started as `__bridge`: it listens on 127.0.0.1:3128 inside the sandbox, forwards to the socket, then runs the agent and returns its exit code. No socat dependency.
- macOS: proxy on a random loopback port; SBPL allows only that port. Windows: WFP filter allows only the proxy (planned).

## Consequences
- Tested: direct connections fail ("no route"), proxied traffic works.
- Port 3128 is fixed inside the sandbox; clashes are impossible because the netns is private.
