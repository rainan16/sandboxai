# AI agent sandbox landscape — Nov 2026

Research notes for SandboxAI (goal: easy, lightweight, reliable, secure sandbox for AI agents). Snapshot from 2026-11-10; background for ADRs 0001, 0003 and 0010. Open items live in `../progress/gaps.md`.

## 1. The four isolation tiers

| Tier | How | Startup / overhead | Escape boundary | Examples |
|---|---|---|---|---|
| OS-primitive wrappers | Seatbelt (macOS), bubblewrap + Landlock + seccomp (Linux), restricted tokens (Windows) applied to the agent process on the host | ~0 | Host kernel (shared) | Claude Code `/sandbox` + `@anthropic-ai/sandbox-runtime` (srt), Codex CLI, Copilot CLI, Cursor, **TNG omac**, nono, Fence, Landrun |
| Containers | Docker/Podman workspace | Low | Host kernel (shared) | devcontainers, yolobox, Shai, Litterbox, workmux |
| Local microVMs | Own guest kernel via KVM / Hypervisor.framework / libkrun | ~100–200 ms | Hypervisor | Docker Sandboxes (`sbx`), microsandbox, smolvm, OpenShell microVM driver |
| Cloud microVMs | Firecracker-class, API/SDK driven | sub-second | Hypervisor, remote | E2B, Vercel Sandbox, Tencent CubeSandbox, Northflank, k8s SIG Apps Agent Sandbox |

Consensus in 2026: OS primitives for single-user local dev (the healthy new local entrants are container-free); microVMs for multi-tenant/production/unattended. Plain containers are considered weakest (shared kernel, docker.sock temptation, DinD needs privileged).

## 2. Notable tools

- **Anthropic sandbox-runtime (srt)** — TS, beta. Seatbelt/bwrap + HTTP/SOCKS proxy domain allowlist. Wraps whole process (hooks, MCP servers). Windows alpha. Claude Code's built-in sandbox is opt-in and fails open unless `failIfUnavailable: true`; it sandboxes Bash commands only, not Claude itself (comparison: `claude-builtin-sandbox-2026-12.md`).
- **Codex CLI** — bwrap + Landlock + seccomp on Linux, Seatbelt on macOS, native Windows sandbox; only major agent with sandbox on by default.
- **NVIDIA OpenShell** (alpha) — declarative YAML policy (filesystem/landlock/process static; network/inference dynamic hot-reload), Landlock + seccomp, per-binary network rules, credential providers, "privacy router" for inference. Container or microVM compute. HTTP inspection defaults to audit-only.
- **Docker Sandboxes (`sbx`)** — custom VMM on native hypervisors (mac/Win/Linux), own kernel + private Docker daemon, network policy proxy, credential proxy. Free locally; requires Docker login. Caveats: direct mounts edit host files, clone mode leaves `.env` readable.
- **microsandbox** — Rust, libkrun microVMs, OCI images, MCP server, Apache-2.0, pre-1.0.
- **nono / Fence / Landrun** — small host wrappers; Landrun is Landlock-only and `--best-effort` silently drops restrictions on old kernels.

## 3. TNG oh-my-agentic-coder (omac) — deep dive

Repo cloned 2026-11-10 (last commit same day). Go, Apache-2.0, ~41k LOC + ~61k LOC tests, 43★, 63 open issues. Very actively developed.

**What it is:** harness-agnostic launcher that runs Claude Code / OpenCode / Copilot (stable), Codex / Pi / CodeWhale (experimental) inside OS sandboxes. Linux (Ubuntu 24.04), macOS 15, Windows only via WSL2.

**Mechanics**
- Filesystem: workdir RW; harness config dirs RW; toolchains RO; private tmpfs `/tmp`; isolated tool cache; always-blocked `~/.ssh ~/.gnupg ~/.aws ~/.kube ~/.npmrc ~/.config/omac ~/.cache`, all `.env/.envrc` (masked at launch, plus 10 s rescan that only *warns* about new ones); macOS keychain files blocked.
- Network: all TCP via omac proxy; unknown hosts trigger native approve/deny dialog (once / session / permanent); headless = deny. Seccomp blocks UDP/ICMP and io_uring sockets on Linux. Cloud metadata IPs hard-blocked, incl. IPv6-embedded/NAT64 forms; DNS pinning.
- Env: allowlist (OMAC_*, HOME, PATH, LANG, provider key); everything else stripped (cloud tokens, SSH_AUTH_SOCK, DOCKER_HOST).
- Secrets/skills: tokens in OS keychain, injected only into host-side skill sidecars reached via a facade Unix socket; agent never sees them. Skills require human `omac register`; approval bound to bundle hash and frozen snapshot; tampered SKILL.md hidden at launch.
- Config trust: security-relevant settings only from user-global config, never from the repo.
- Audit log + `omac doctor` / `omac provenance --check`.

**Documented gaps (worth learning from)**
- Harness's own model API key is reachable inside the sandbox (env var or config dir).
- Port 22 pre-approved and bypasses the proxy to any host (git over SSH) → exfil channel.
- Landlock TCP rules are port-only, so the proxy-port grant reaches that port on any address (planned fix: Unix-socket proxy).
- RFC1918 / VPN ranges not hard-denied.
- macOS: securityd reachable; Seatbelt/sandbox-exec is deprecated by Apple.
- Mid-session `.env` files are not masked, only warned.

**Ease-of-use friction:** needs bwrap, zenity/kdialog, libnotify, libsecret, jq; AppArmor exception on Ubuntu 23.10+; Landlock ABI ≥4 (kernel 6.7+) for kernel network filtering; WSL keyring setup. Several harnesses experimental.

**Verdict:** the most thorough open-source OS-primitive sandbox seen — excellent reference for threat modelling (read `docs/security.md`). Heavy for "lightweight/easy": large surface, desktop dependencies, many moving parts.

## 4. Recurring lessons across the field

1. Fail closed — srt fails open by default; Landrun best-effort drops rules silently.
2. The agent can reason around its sandbox (documented case of Claude Code disabling bwrap / bypassing a denylist) → enforcement must be outside the agent's control, and agent must not be able to edit its own policy.
3. Allowed domains are still exfiltration channels; egress control is day-one, not later hardening.
4. Credentials: proxy-injection (Docker sbx, OpenShell providers, omac sidecars) beats env passthrough.
5. Repo-controlled config must never weaken policy.
6. macOS sandbox-exec deprecation is a long-term risk for every local tool.
7. Without TLS interception a block can't be explained in-band: Node-based agents see `fetch failed`, not the proxy's 403. Tell the agent up front (allow list, "blocks are policy") through its own instruction channel, or it retries and works around (2026-11-14, ADR 0011).

## 5. Whitespace for SandboxAI

- **Zero-dependency single static binary** (deferred: srt needs Node until bundled, ADR 0010), one command (`sandboxai run claude`), sane deny-by-default profile, no dialog libraries required (TUI prompt fallback).
- **Model API key injection at the proxy** so the agent never holds the provider key — the gap omac admits.
- Unix-socket-only egress (no TCP port grants), no SSH bypass; git via HTTPS with proxy-injected token.
- **Pluggable backends behind one policy file**: OS primitives by default, microVM (libkrun/Firecracker/sbx) as `--isolation=vm` for unattended/YOLO runs.
- Declarative, versionable policy (like OpenShell YAML) with static vs. hot-reloadable sections; strict mode that refuses to start if a primitive is missing.
- Native Windows story (most tools: WSL2 only).
- Built-in escape test suite / `doctor` that proves the policy, not just checks dependencies.
- Agents that know their sandbox: allow list and "blocked on purpose, ask the user" handed to each agent by its preset (done for Claude, 2026-11-14).

## 6. Platform fit (Win native + WSL2 + Linux + Mac), Nov 2026
**Yes (native Windows + WSL2 + Linux + Mac)**
- Anthropic sandbox-runtime (srt), Apache-2.0 — the only standalone open-source tool that covers all four. Native Windows is alpha (dedicated `srt-sandbox` account + Windows Filtering Platform egress fence + NTFS ACLs, one-time elevated install). WSL2 uses the Linux bubblewrap path. Shared kernel, very light.
- Codex CLI sandbox — covers all four but is embedded in Codex, not reusable as-is (Apache-2.0 code could be studied/borrowed).
- Containers via Docker Desktop / Podman (WSL2 backend) — dev containers, Steel. Weaker isolation (shared kernel), heavy install.
- bashkit4j — JVM library, runs anywhere, but only an emulated bash.

**Partial**
- smolvm — native Windows (WHP), Linux, Mac; inside WSL2 only if nested KVM (/dev/kvm) is available. WSL2 nested virtualization defaults on for amd64 on Windows 11, not available on Windows 10 or ARM. Untested.
- nono, Fence, TNG omac, microsandbox — WSL2/Linux/Mac, no native Windows (nono: "planned").

**No**: Minimal, Landrun, gVisor, Litterbox, OpenShell, K8s Agent Sandbox, Agent Substrate, CubeSandbox, OpenSandbox, E2B/Superserve/Beam self-host, cloud services.

### Implication for SandboxAI (Nov 10; see ADR 0010 for the srt pivot)
Native Windows + WSL2 is the clear gap. Realistic architecture:
- One CLI/policy format, per-platform backends (original plan, ADR 0003): Seatbelt (macOS), bubblewrap + Landlock + seccomp (Linux and WSL2), restricted user / AppContainer + WFP (native Windows) — srt's model, but production-grade on Windows.
- Optional "strong isolation" mode via libkrun microVM (KVM / HVF / WHP), smolvm-style; in WSL2 fall back to OS-level if /dev/kvm missing.
- Detect WSL1 vs WSL2 and refuse WSL1 (no bubblewrap/Landlock).


Sources: github.com/TNG/oh-my-agentic-coder (docs/security.md, quick-start.md); code.claude.com/docs/en/sandbox-environments; rywalker.com/research/local-agent-sandboxes; agentpatterns.ai/security/sandbox-runtime-comparison; docs.docker.com/ai/sandboxes; docs.nvidia.com/openshell; pillar.security agent sandbox analysis; developersdigest.tech local sandboxes compared; tembo.io AI agent sandbox.

Also reviewed (platform fit): TNG omac repo; rywalker.com local sandboxes; mastra.ai best sandbox platforms (Jul 2026); tizkovatereza/awesome-ai-sandboxes (Sep 2026); upstash.com 15 providers (Oct 2026, vendor-authored); kevinmeneses.com 7 sandboxes (Nov 2026); Google Open Source blog Agent Substrate + gVisor to CNCF (Nov 5 2026); srt README / marktechpost (Windows alpha); agentpatterns.ai + smolmachines.com (smolvm WHP); nono docs (Windows not yet supported); WSL .wslconfig reference (nestedVirtualization default true on amd64 Windows 11).
