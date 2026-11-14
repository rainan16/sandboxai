# ADR 0008: Filesystem model v0 — read broadly, write narrowly, deny sensitive

Status: Amended 2026-11-14 (G1): reads under the home directory are an allow list now, see Update. Read broadly still applies outside home. Revisit before 1.0.

## Context
Narrow reads break toolchains in unpredictable ways (omac needs per-harness and per-toolchain path tables). Claude Code and srt start with broad reads.

## Decision (v0)
- Read: whole filesystem read-only, except the deny list.
- Write: project folder, private /tmp, `--allow-write` paths.
- Deny always wins: ~/.ssh, ~/.gnupg, ~/.aws, ~/.kube, ~/.config/sandboxai, every .env/.envrc in the project (scanned at launch, skipping node_modules/.git/vendor/.venv/target/dist/build).

## Update 2026-11-14 (G1)
- Reads under the home directory are now an allow list: home is hidden (`hide_read`), only the project folder, `--allow-read`/`--allow-write` paths and agent preset dirs are re-opened. System dirs and `/opt/homebrew` stay readable.
- Cause: demonstrated read of `~/.zshrc`, `~/.claude/settings.json` from inside; a per-file deny list cannot cover every plaintext-secret dotfile.
- Deny still wins inside re-opened paths (srt keeps the more specific deny).
- The workdir and every granted path must not be `/`, the home directory or a parent of it (e.g. `/Users`): any of them would undo the hidden home. Checked for flags, the saved config and `--policy` files; starting sandboxai from `~` is refused.

## Consequences
- Since G1: other projects and dotfiles under home are hidden; system dirs outside home (`/etc`, `/opt`, `/Users/Shared`) stay readable.
- Plan: narrow reads outside home too (system dirs + toolchains + harness config dirs) with presets, keeping broad reads as an explicit opt-in.
