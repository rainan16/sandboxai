# Architecture Decision Records

`key-decisions.md` sums up the decisions in force, one line each.

Format: one file per decision, `NNNN-title.md`, status Proposed / Accepted / Superseded. New decisions get the next number; superseded ADRs stay and link to their replacement.

| # | Decision | Status | Date |
|---|---|---|---|
| 0001 | Open source only; must run on Windows native, WSL2, Linux, macOS | Accepted | 2026-11-10 |
| 0002 | Single Go CLI, stdlib only, no daemon | Accepted (amended by 0010) | 2026-11-10 |
| 0003 | At most two backends per platform: OS-level default, microVM opt-in | Superseded by 0010 | 2026-11-10 |
| 0004 | Fail closed; reject WSL1 | Accepted | 2026-11-10 |
| 0005 | Secrets stay on host; proxy injects credentials; env allow list | Accepted (amended 2026-11-14, -15, -21, -22, -30) | 2026-11-10 |
| 0006 | Linux/WSL2 proxy via Unix socket + in-sandbox bridge | Superseded by 0010 | 2026-11-10 |
| 0007 | No TLS interception; HTTPS passthrough for allowed hosts | Accepted (amended 2026-11-14) | 2026-11-10 |
| 0008 | Filesystem model: home hidden, write narrowly, deny sensitive | Accepted (amended 2026-11-14 G1, 2026-11-24 F55, 2026-11-27 G28, 2026-11-29 F14, 2026-11-30 F63/F64) | 2026-11-10 |
| 0009 | Policy as JSON + additive CLI flags; user-global config; one validation | Accepted (amended 2026-11-14, 2026-11-30) | 2026-11-10 |
| 0010 | srt as the OS-level engine, unbundled for now | Accepted (amended 2026-11-21) | 2026-11-14 |
| 0011 | Tell agents about the sandbox through their presets | Accepted (amended 2026-11-14, -15, -18, -30) | 2026-11-14 |
| 0012 | Strict mode blocks the model API's server-side web tools (default off) | Accepted | 2026-11-14 |
| 0013 | Local ports opt-in (srt `allowLocalBinding`), off in strict mode | Accepted | 2026-11-15 |
| 0014 | AppArmor policy for srt on Ubuntu 24.04+, not the machine-wide sysctl | Superseded by 0015 (does not work: bwrap's no_new_privs) | 2026-11-15 |
| 0015 | Ubuntu 24.04+: srt's documented sysctl, no AppArmor policy of our own | Accepted | 2026-11-15 |
| 0016 | OpenCode preset: own state, host keys read on the host, standalone only | Accepted (amended 2026-11-17, -18) | 2026-11-15 |
| 0017 | No extra layers (context tools, third-party hooks/MCP), no telemetry | Accepted | 2026-11-21 |
| 0018 | git push through a proxy route, per repo, fast-forward only | Accepted | 2026-11-21 |
| 0019 | Releases: SemVer `X.Y.Z`, no alpha tags; 0.x are GitHub pre-releases | Accepted | 2026-11-23 |
