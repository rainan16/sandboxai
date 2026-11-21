# ADR 0018: git push through a proxy route, per repo, fast-forward only

Status: Accepted — 2026-11-21

## Context
git inside could commit but not push or fetch private repos: credentials, SSH keys and ssh-agent stay on the host (ADR 0005, F45). Users had to push from the host after every agent session (F46, user 2026-11-20). Handing a token or `~/.gitconfig` to the agent breaks hard requirement 3, and a host-wide GitHub token reaches every repo of the account.

## Decision
- **Opt-in per repo:** `sandboxai allow git HOST/OWNER/REPO` (user config `allow_git`), `--allow-git` for one run, `network.git_repos` in a policy file. Exact repos only (no wildcards); GitLab subgroups allowed. One validation (`ValidateGitRepo`, ADR 0009).
- **One route per git host** (`git-github-com.sandboxai.internal`; `-` in a host is doubled, so names never collide; Optional: no credential → warning, run goes on). Git routes come only from `git_repos`: a policy-file route with `source: git-credential` is refused, so the login cannot be sent to another upstream. Inside, `GIT_CONFIG_COUNT` variables rewrite `https://HOST/`, `git@HOST:` and `ssh://git@HOST/` to the route (`url.insteadOf`), so HTTPS and SSH remotes both work, also when `~/.gitconfig` is granted. `credential.helper` is reset inside: none can work there.
- **Credential:** the host's `git credential fill` (gh, glab, Git Credential Manager, Keychain), prompts off, run in the home folder (never the agent-writable workdir, whose repo config could name a helper), cached for a minute (one fetch or push makes several requests). Checked before the sandbox note is built: a host without a login is dropped with a warning, so the note never promises a push that cannot work. The macOS `/usr/bin/git` stub counts as no git (`platform.HostGit`). The proxy sends it as Basic auth to that host only.
- **Proxy filter:** only smart-HTTP endpoints (`info/refs?service=…`, `git-upload-pack`, `git-receive-pack`), no `%`-encoded or `.`/`..` paths, no extra query, no upgrade. Allowed repo: credential added. Another repo on the host: fetch only, without credential, and only if the host is on the allow list (it could be reached over HTTPS anyway).
- **Push check** (`internal/gitpush`): the pkt-line commands at the start of `git-receive-pack` are parsed (fail closed: push certificates, compressed bodies, malformed lines). Refused: ref deletion, and an update that is not a fast-forward. New refs pass. Refusals are answered with a receive-pack report, so git prints `! [remote rejected] REF (blocked by sandbox policy: …)`; the pack is read first (up to 2 GiB), else the server closes the connection mid-upload and git shows only "remote end hung up". git's probe before a push over `http.postBuffer` (a lone flush packet) passes.
- **Fast-forward proof on the host:** commits are walked from new to old with `git cat-file --batch` in a throwaway bare repo that borrows only the workdir repo's objects (alternates): no repo config, refs, replace refs, grafts, hooks or lazy fetch. Every commit read is hashed again, since git does not check a loose object against its name; the server checks the pushed pack, so commits that hash right are the ones it receives. Missing commits (shallow clone) are skipped, so another parent line can still reach old. Push from another repo (not the project folder) → refused. Over 200k commits → refused.
- The sandbox note (ADR 0011) lists the pushable repos and says force pushes and deletions are refused; without repos it says how to allow one.

## Rejected
- Token in the sandbox (`GH_TOKEN`, credential helper inside): readable by the agent, valid for every repo.
- `gh auth token` only: GitHub only; `git credential fill` covers GitHub, GitLab and corporate hosts with one code path.
- Whole host (`allow git github.com`): one prompt injection away from pushing to every repo of the account.
- `git merge-base --is-ancestor` in the workdir: reads the agent-writable repo config, replace refs and grafts, and trusts forged loose objects.
- Leaving force pushes to branch protection: not set up on most personal repos.
- Blocking pushes that touch `.github/workflows/`: CI also runs the repo's own code (`make test`, scripts), which the agent can change too (see Consequences).

## Consequences
- **A push runs that repo's CI** with the pushed branch's workflow files and code, so CI secrets available to push builds are within the agent's reach. `allow git` and `--allow-git` warn; the run banner says it; docs say to allow only repos whose CI secrets you would hand the agent, or keep secrets in protected environments/branches. Branch prefix limit: gaps F51.
- The agent can still push new branches and tags with any content to an allowed repo (that is the feature), and fetch it.
- Git LFS, protocol v2 push (none exists yet) and SHA-256 repos untested; LFS is refused by the path filter.
- Verified 2026-11-21: unit tests, end-to-end test with real git through the proxy against `git http-backend` (fast-forward lands, also over 1 MiB with git's probe, from a shallow clone too; force push, large force push and deletion refused with the reason shown; server refs unchanged; mutation checks for fast-forward, shallow and drain), real run against a private GitHub repo (scratch branch): `ls-remote`, branch creation and a fast-forward push land; force push and deletion show `! [remote rejected] … blocked by sandbox policy` and the branch stays put; push to a non-allowed repo refused with the reason shown.
