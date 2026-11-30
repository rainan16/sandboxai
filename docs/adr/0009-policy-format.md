# ADR 0009: Policy as JSON plus additive CLI flags

Status: Accepted — 2026-11-10. Amended 2026-11-14 (user-global config, strict mode settings, domain patterns, one validation for every source), 2026-11-30 (a grant of a denied path opens it for reading, F63).

## Context
No third-party modules (ADR 0002) rules out YAML for now. Users want quick flags; teams want a reviewable file. Following omac, security-relevant settings must not come from a file inside the project.

## Decision
- Policy file: JSON (`--policy file.json`) with workdir, read_only, read_write, deny, network {mode, allow_domains, routes}, env, set_env, `strict`, `allow_web_search` (ADR 0012), `allow_local_ports` (ADR 0013).
- CLI flags (`--allow-read/-write/-net`, `--secret`, `--env`, …) only add to the policy; they never remove deny entries. A grant that is a denied path, or lies inside one (`~/.ssh/known_hosts`), opens only the granted path for reading, named in red at start; the rest of the denied entry stays hidden and writes stay denied (ADR 0008, F63).
- User-global config `~/.config/sandboxai/config.json` (`allow_net`, `allow_read`, `allow_write`, `env`, `allow_git` (ADR 0018), `strict`, `allow_web_search`, `allow_local_ports`), loaded on every `run`, edited with `sandboxai allow [rm] KIND VALUE...` / `allow list` and `sandboxai strict on|off`. Add-only like the flags; never drops denies. Strict from the config or `--strict` cannot be switched off by a policy file. On the deny list, so the agent can neither read nor change it.
- No file inside the project is ever loaded automatically (gap G10).
- Domains are `example.com` or `*.example.com` (what srt enforces). Broader patterns (`*gitlab.*`, `*.com`) are rejected: they would match attacker-owned hosts.
- Ports (G5): a domain opens 443 and 80 only; `example.com:8443` opens that port only. srt reads a portless entry as every port, so the srt settings spell out `:443` and `:80`, and our proxy checks the same rule (`policy.DomainAllows`). An allowed HTTPS host must not double as an SSH, SMTP or database endpoint.
- One check (`Policy.Validate`) for flags, saved config and `--policy` files: workdir and granted paths absolute, not `/`, `$HOME` or a parent of it, also through a symlink, no wildcards (srt would expand them); domains as above; pass-through env names and `set_env` keys that look like secrets (`*_TOKEN`, `*_KEY`, `*_SECRET`, `*PASSWORD*`, …) rejected (hard requirement 3; use `--secret`). A policy file cannot drop `hide_read` (merged like `deny`). Host names match in any case, so route names and domains are lower-cased once where they enter (`Load`, `ReadConfig`, `--allow-net`, `allow net`) and compared plainly after that (a mixed-case route name used to 404). A policy file's route names must make a valid host (letters, digits, `-`, `_`; letter or digit at both ends; at most 63 per dot-separated part) and be unique; git route names (one label per host) are not checked, as a saved long host must keep loading.
- `sandboxai allow` reads the config without checks, so an entry a newer check rejects can still be listed and removed.

## Consequences
- Switch to YAML/TOML later is cheap if a dependency is accepted.
- Explicit `--policy` files can still widen access within the checks (add `read_write` folders, hosts, routes); only use trusted ones (G10).
