# ADR 0013: Local ports are opt-in and off in strict mode

Status: Accepted — 2026-11-15

## Context
Agents start dev servers (`go run`, `npm run dev`) and want the user to open them from the host. Under srt they fail with `bind: operation not permitted` (EPERM), and there was no allowance to point to (F27, user report 2026-11-15). srt's only switch is `network.allowLocalBinding`: on macOS it allows binding and accepting on any local port and connecting to localhost on any port. srt 0.0.83 has no narrower rule (bind only to 127.0.0.1, connect only to ports the sandbox owns).

## Decision
- New allowance **local ports**, **off by default**: `sandboxai allow [rm] local-ports` (user config `allow_local_ports`), `--allow-local-ports` for one run, `allow_local_ports` in a policy file. Like other allowances it can only be turned on (ADR 0009).
- It maps to srt `allowLocalBinding`. The srt backend and the sandbox note both read `Policy.LocalPorts()`, so they cannot disagree.
- Strict mode (ADR 0012) turns it off even when allowed.
- The sandbox note (ADR 0011) says which case applies: blocked + how to allow it, blocked by strict mode, or allowed.
- The run banner says when local ports are on, or allowed but off in strict mode.
- Escape tests: listening on a local port and reaching a host service on localhost are both blocked by default.

## Rejected
- On by default: localhost reaches every host service (databases, Docker API, other dev servers).
- Our own port forwarding or a loopback-only bind rule: not possible from outside srt's Seatbelt profile; ask upstream instead (G18).

## Consequences
- With the allowance on, the agent can reach every service on the host's localhost, and a listener on `0.0.0.0` may be reachable from the LAN (known limit in docs/guide/known-limits.md, SECURITY out of scope, gap G18).
- Our own proxy is a localhost service too. It now requires a per-run token that only srt holds (ADR 0005), so a sandbox with local ports cannot use another run's allow list or key routes (G19, closed).
- Linux (2026-11-15): srt ignores `allowLocalBinding` (own network namespace), so the Linux backend refuses a run with local ports on instead of ignoring it (ADR 0004; gaps P6).
- Verified 2026-11-15: bind EPERM by default; with the flag a server inside answers 200 inside and from the host, other hosts still blocked; 36/36 escape tests, incl. allowed and strict-mode cases (`doctor --test`).
