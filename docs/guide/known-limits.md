# Known limits

Full list with status: [`docs/progress/gaps.md`](../progress/gaps.md).

## Security

- Any host you allow can be used to send data out (no TLS inspection by design),
  on ports 443 and 80, or the port its entry names (`example.com:8443`).
- The agent can spend your API key or subscription through its route.
- The project folder is writable, so anything from it you run on the host
  (`npm …`, `make`, tests, git hooks that call project scripts, husky's
  `core.hooksPath`) runs code the agent may have changed, outside the sandbox.
  `.git/hooks` and `.git/config` themselves are protected. Review the diff
  first, or run it inside the sandbox (gaps G2).
- Some git files that make host git run commands cannot be blocked while
  git inside must still commit: a new `.git/commondir`, a submodule's config
  (`git submodule update` rewrites it) and a gitlink with a planted
  `<path>/.git`. sandboxai compares them before and after the run and warns in
  red right after it; a `git status` on the host *during* the run (your
  editor, a git-aware prompt) may already run what the agent planted, and a
  run that ended unseen (closed terminal or herdr pane) shows no warning
  (gaps G28).
- With local ports allowed, the agent can reach every service listening on your
  localhost (databases, Docker API, other dev servers), and a server it binds to
  `0.0.0.0` is reachable from your local network. Off by default and in strict mode.
  OpenCode on macOS needs them for its own server (gaps F54, G18).
- Ubuntu 24.04+ (also most WSL2 installs): srt needs user namespaces with
  capabilities, which AppArmor restricts by default (a common step in Linux
  kernel exploits). srt's documented fix, which `doctor` names, turns the
  restriction off **for every program on the machine** (as on Debian or
  Fedora); on 25.04+ it also disables Ubuntu's bwrap profile, which adds
  nothing once the restriction is off. Inside the sandbox srt's seccomp filter still refuses new user
  namespaces; the exposure is other programs on the host. No narrower
  AppArmor policy works: bubblewrap sets no_new_privs, so no profile can give
  srt's seccomp helper the capabilities it needs (ADR 0015).
- Agent config you reach through a symlink (e.g. `.claude/skills -> ../skills`
  in the project, or `~/.claude/skills` linked elsewhere) is not protected when
  the agent can write the link's target: your agent loads it on its next start
  outside the sandbox. sandboxai and `doctor` warn; copy the folder instead of
  linking it (gaps G27).
- On Linux, strict mode cannot switch off the sandbox's own private localhost
  (nothing outside can reach it); host localhost stays unreachable either way.
- Without strict mode, the model API's own web search reaches any public site
  (it runs on the provider's servers, not through your allow list).
- srt is a beta research preview; SandboxAI pins and tests one version.
- The TUI needs a pty, so the agent can write output to your other terminals
  (typing into them is refused).
- `~/.claude/shell-snapshots/` is writable inside; the host Claude Code sources
  snapshot files from there (random names, so a planted file is not picked up
  automatically).
- System dirs outside your home (`/etc`, `/opt`, `/Users/Shared`) are readable.
- A grant of a credential path itself (`--allow-read ./.env.test`,
  `~/.ssh/known_hosts`) opens it for reading; every run names it in red. A
  folder grant keeps credentials inside it hidden and writes stay blocked
  (gaps F63), but on Linux only for files present at the start: srt matches
  deny patterns once, so an env file created during the run stays readable
  inside (gaps G8).
- A file passed with `--policy` can add writable folders, hosts and routes
  (not `/`, your home, or secret-looking names in `env`/`set_env`). Only use policy files you trust.
- Local MCP servers that need `env` (tokens) are not available inside; a token
  in an MCP server's `args` or URL is copied in (an `mcp-remote` wrapper stays on
  the host unless it has a known clean form, see usage.md). An `mcp-remote`
  wrapper can be re-added as an `http` server that works inside: `sandboxai
  doctor` prints the commands
  ([usage.md](usage.md#claude-code-config-and-mcp-servers)), for a POSIX shell
  only; on Windows native use `sandboxai doctor --fix-mcp`.
- **Open, high (gaps G29), claude preset:** `~/.claude` is readable inside,
  including `~/.claude/backups/.claude.json.backup.*`. These are Claude Code's
  copies of your host `~/.claude.json`, with the MCP server `env` and `headers`
  (tokens) that sandboxai otherwise keeps on the host, and your account details
  (`oauthAccount`). Transcripts of your other projects (`~/.claude/projects/`,
  `~/.claude/history.jsonl`) are readable too. Until it is fixed: delete the
  backups before a run (`rm ~/.claude/backups/.claude.json.backup.*`; Claude
  Code writes new ones when it changes its config) and keep tokens out of MCP
  `env`/`headers` and out of chats.
- The saved Claude token (`sandboxai login claude`) is a plain file: programs
  outside the sandbox can read it, and a copy stays valid for its year even
  after `logout` ([usage.md](usage.md#claude-code-login)).

## Usability

| Issue | Possible solution |
|---|---|
| Claude Code's own exit line `claude --resume ID` would start Claude outside the sandbox; sandboxai can't hide it | Use the line sandboxai prints after it: `sandboxai run claude --resume ID` ([usage.md](usage.md#resuming-a-session)) |
| Agent settings files can't be changed inside (e.g. Claude Code's `/model`, `/permissions` or memory edits last only for the session; Claude Code shows EPERM on `settings.json`) | Run the agent once on the host and set them there; for one run `sandboxai run claude --model NAME` |
| Linux, claude preset: a missing `.claude/settings.json`, `settings.local.json` (project, or `~/.claude/settings.json`), `~/.claude/keybindings.json` or project `.mcp.json` would be a device inside, which Claude Code refuses, so sandboxai creates it on the host with `{}` (`.mcp.json`: `{"mcpServers":{}}`, `keybindings.json`: `{"bindings":[]}`) and says so (gaps F55) | Nothing to do. In a git repo the created `settings.local.json` goes into `.git/info/exclude` (local, never committed); a created `settings.json` or `.mcp.json` shows as untracked `{}`: commit or delete it. A tracked one you deleted comes back as `{}` (commit the deletion first); a created `~/.claude/settings.json` lands in your dotfiles repo if `~/.claude` is one; in a git worktree or submodule `settings.local.json` is not excluded (sandboxai warns: add it to `.gitignore`); if srt then fails to start, the created files stay |
| A `model` in your Claude settings newer than the installed Claude Code: inside, Claude says "isn't recognized" and assumes a 200k window (it only knows its built-in models behind the proxy) | Update Claude Code; `sandboxai doctor` warns and names the command |
| Native Claude install: Claude Code's `/status` inside warns about `~/.local/bin/claude` (the home is hidden; sandboxai starts Claude through its own link, ADR 0008) | Nothing to do: Claude runs normally; the warning stays |
| `~/.claude/settings.json` is readable inside (Claude Code needs it) | Keep secrets out of it; `sandboxai doctor` warns about an `env` block or `apiKeyHelper` |
| git inside gets only your `user.name`, `user.email` and global ignore patterns, not aliases, signing or other settings from `~/.gitconfig` (commits inside are unsigned) | `sandboxai allow read ~/.gitconfig` opens the whole file, including credential settings and token URLs in it |
| `git push` (and fetching private repos) fails inside unless you allow the repo: your git credentials, SSH keys and ssh-agent stay on the host | `sandboxai allow git github.com/me/project` (ADR 0018); or commit inside and push on the host |
| With `allow git`, the agent can push new branches, and a push starts that repo's CI with the branch's own workflows and code: CI secrets for push builds are within its reach | Allow only repos whose CI secrets you would hand the agent, or keep secrets in protected environments/variables (docs/guide/usage.md, gaps F51) |
| `allow git`: force pushes and branch/tag deletion are refused, also when you want them; Git LFS does not pass the git route | Do those on the host |
| Tools under a version manager (mise, asdf, volta, pyenv, rbenv, nodenv, goenv) are not found inside: their shims and installs sit in your hidden home. An agent installed that way (e.g. `claude`) does start: sandboxai asks `MANAGER which NAME` and uses the global version, not a project pin | `sandboxai allow read` the tool's install folder; works when `PATH` names that folder (e.g. `mise activate`), not with shims only (gaps F59) |
| `mktemp` without `-p` fails on macOS (it ignores `TMPDIR`) | `mktemp -p "$TMPDIR"` |
| Skills symlinked from outside `~/.claude` (e.g. `~/.agents/skills`) can't be read | `--allow-read` the link target, or `sandboxai allow read PATH` |
| `ps` and `pgrep` don't work. This is on purpose: host command lines often hold tokens, paths and hostnames, so the sandbox only sees its own processes (and macOS won't start the setuid `/bin/ps` from a sandbox) | Run `ps` on the host; inside, use `jobs` / `$!` for your own processes |
| In a terminal, Ctrl-C goes to the sandboxed command (e.g. Claude cancels its turn), not to sandboxai, so it doesn't end the run; a `kill -INT` to a sandboxai in the terminal's foreground is ignored too | Exit the command its own way, or send SIGTERM. When sandboxai isn't in the terminal's foreground (no terminal, CI, background job `&`, `timeout -s INT`), SIGINT stops the run like SIGTERM. A run stopped by a signal sent to sandboxai exits with 128+signal (130 SIGINT, 143 SIGTERM), unless the command exits with its own code. A Ctrl-C typed in the terminal currently exits 0 (srt reports 0 for a killed command, gap F30) |
| Only Claude Code and OpenCode get the sandbox note; under `-- CMD` or a shell a block is a bare `fetch failed` / `ENOTFOUND` / `Operation not permitted` | `sandboxai help` inside explains the messages; allow on the host with `sandboxai allow net\|read\|write …` |
| Allow-list changes don't apply to a running session | Restart the run |
| Linux: a large granted folder slows the start (srt scans it for each env-file pattern; about +0.4 s for `/usr`) | Grant the subfolder you need (gaps F63) |
| Localhost services (dev servers, databases) are blocked | `--allow-local-ports` / `sandboxai allow local-ports` (not in strict mode; see the security limit above) |
| Docker can't be used: the daemon listens on a host Unix socket, which is unreachable | Run `docker` on the host. Don't expose the Docker API on TCP localhost: with local ports allowed it gives the agent full control of your host |
| The Gradle daemon needs a localhost port and a writable `~/.gradle` (not tested yet) | `gradle --no-daemon` with `GRADLE_USER_HOME=$PWD/.gradle`, or local ports plus `--allow-write ~/.gradle`; allow its download hosts (e.g. `services.gradle.org`, `repo.maven.apache.org`) |
| Install needs Node, ripgrep and srt from npm next to the binary; release binaries are unsigned | [install.md](install.md) and `xattr -c`; bundling srt is planned (ADR 0010) |
| WSL2: a Windows drive, `/mnt` or your Windows profile (`/mnt/c/Users/NAME`) is refused as project folder | Start from a project folder below it, e.g. `/mnt/c/Users/NAME/src/app`, or better in the Linux home (faster) |
| Linux: local ports (`--allow-local-ports`, `sandboxai allow local-ports`) are refused; srt gives the sandbox its own localhost, so the host couldn't open a dev server | Run the dev server on the host (gaps P6) |
| Linux: sandboxai itself killed hard (`wsl --shutdown`, `kill -9`) leaves empty read-only files where protected files were missing (e.g. `~/.claude/commands`, a project `.bashrc`; older versions also `~/.claude/keybindings.json`, which Claude outside reports as "JSON Parse error: Unexpected EOF"). Closing the terminal or a crashed srt no longer does this: sandboxai stops what srt left and removes the files (F57) | `sandboxai doctor --fix-leftovers` removes them (asks first; keeps any a running sandbox still uses) |
| Linux: all Unix sockets are blocked inside, so Claude sessions in one run can't message each other; writes into the hidden home succeed but are thrown away on exit | Known srt limits on Linux (gaps P7) |
| In the herdr multiplexer, Claude's last TUI frame stays on screen after exit; herdr's agent hooks need `HERDR_*` env and its socket, which the sandbox strips and blocks | Use a plain terminal, or clear the screen after exit. Resume after a herdr restart works through sandboxai itself (herdr 0.9.5+, [usage](usage.md#resuming-a-session)). macOS: the pane shows as `claude` (herdr sees it and keeps a resume command only under that label); state (working/idle/blocked) and notifications come from herdr's screen detection. Linux/WSL2: herdr cannot see the sandboxed agent (srt's own session): the pane shows as `sandboxai`; sandboxai passes Claude's state from hooks it adds (none with your own `--settings`; after Esc it stays working for about a minute) (F14) |
