# ADR 0009: Policy as JSON plus additive CLI flags

Status: Accepted — 2026-11-10, amended 2026-11-14 (user-global config, one validation for every source)

## Context
No third-party modules (ADR 0002) rules out YAML for now. Users want quick flags; teams want a reviewable file.

## Decision
- Policy file: JSON (`--policy file.json`) with workdir, read_only, read_write, deny, network {mode, allow_domains, routes}, env. **2026-11-14:** also `strict` and `allow_web_search` (ADR 0012).
- CLI flags (`--allow-read/-write/-net`, `--secret`, `--env`) only add to the policy; they never remove denies.
- Planned (from omac): security-relevant settings accepted only from the user-global config, never from a file inside the project.
- **2026-11-14:** user-global config `~/.config/sandboxai/config.json` (`allow_net`, `allow_read`, `allow_write`, `env`), loaded on every `run`, edited with `sandboxai allow [rm] KIND VALUE...` / `allow list`. Add-only like the flags; never drops denies. **2026-11-14:** also `strict` (`sandboxai strict on|off`) and `allow_web_search` (`sandboxai allow [rm] web-search`), ADR 0012; strict from the config or `--strict` cannot be switched off by a policy file. On the Deny list, so the agent can neither read nor change it. No file inside the project is ever loaded automatically (gap G10).
- **2026-11-14:** domains are `example.com` or `*.example.com` (what srt enforces), checked for the config and `--allow-net`. Broader patterns (`*gitlab.*`, `*.com`) are rejected: they would match attacker-owned hosts.
- **2026-11-14:** one check (`Policy.Validate`) for flags, saved config and `--policy` files: workdir and granted paths absolute and not `/`, `$HOME` or a parent of it; domains as above; pass-through env names and `set_env` keys that look like secrets (`*_TOKEN`, `*_KEY`, `*_SECRET`, `*PASSWORD*`, …) rejected (hard requirement 3; use `--secret`). A policy file can no longer drop `hide_read` (merged like `deny`). `sandboxai allow` reads the config without checks, so an entry a newer check rejects can still be listed and removed.

## Consequences
- Switch to YAML/TOML later is cheap if a dependency is accepted.
- Explicit `--policy` files can still widen access within the checks (add `read_write` folders, hosts, routes); only use trusted ones (G10).
