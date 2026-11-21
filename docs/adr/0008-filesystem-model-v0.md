# ADR 0008: Filesystem model — home hidden, write narrowly, deny sensitive

Status: Accepted — 2026-11-10 as "read broadly, write narrowly, deny sensitive". Amended 2026-11-14 (G1): reads under the home directory are an allow list. Revisit before 1.0.

## Context
Narrow reads break toolchains in unpredictable ways (omac needs per-harness and per-toolchain path tables). Claude Code and srt start with broad reads. But a broad read under home was shown to leak: from inside, `~/.zshrc` and `~/.claude/settings.json` were readable, and a per-file deny list cannot cover every plaintext-secret dotfile (G1).

## Decision
- Read outside home: system dirs (`/etc`, `/opt`, `/opt/homebrew`, `/Users/Shared`, …) read-only, except the deny list.
- Read under home: hidden (`hide_read`), also the account's home when `HOME` points elsewhere. Only the project folder, `--allow-read`/`--allow-write` paths and agent preset dirs are re-opened.
- Write: project folder, private /tmp, `--allow-write` paths.
- Deny always wins, also inside re-opened paths (srt keeps the more specific deny): credential dirs and files in each home (`~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.azure`, gcloud, gh, docker config, `.npmrc`, `.netrc`, …), `~/.config/sandboxai`, shell histories, macOS keychains, cookies and browser profiles (`policy.defaultDeny`), and `**/.env`, `**/.env.*`, `**/.envrc` (on Linux srt globs match only files present at start, G8).
- The workdir and every granted path must not be `/`, the home directory or a parent of it (e.g. `/Users`): any of them would undo the hidden home. Checked for flags, the saved config and `--policy` files (ADR 0009); starting sandboxai from `~` is refused.

## Consequences
- Other projects and dotfiles under home are hidden; system dirs outside home stay readable (G1, open part).
- Plan: narrow reads outside home too (system dirs + toolchains + harness config dirs) with presets, keeping broad reads as an explicit opt-in.
