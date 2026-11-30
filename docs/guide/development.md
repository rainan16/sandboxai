# Development

Build: [install.md](install.md#build-from-source).

`make check` runs gofmt, staticcheck, go vet (darwin/linux/windows) and
`go test -race`; it needs staticcheck:
`go install honnef.co/go/tools/cmd/staticcheck@2025.1.1`.

Releases (on a Mac, clean `main`): `make release RELEASE=X.Y.Z` checks the
version is [SemVer 2.0.0](https://semver.org) and not tagged yet, runs
`make check` and the escape tests, puts the new version into the README,
commits, tags `vX.Y.Z` and pushes. The `release` workflow then
cross-compiles darwin and linux arm64/amd64 on Linux (no macOS runner) and publishes
them. Before 1.0.0 the minor version carries new features and breaking
changes, the patch version fixes only; 0.x releases are GitHub pre-releases
([ADR 0019](../adr/0019-semver-releases.md)).

Manual checks before a release, as no CI job covers them: herdr resume and
state against a real herdr, on macOS and on Linux (F14; they differ: srt's
own session hides the agent from herdr on Linux):
`.claude/skills/run-sandboxai/herdr.sh` (a herdr server of its own, never
yours; needs a Claude login). Name the platforms in the commit's
`Verified:` line. Escape tests run in CI on Ubuntu, Arch and Fedora
containers (`escape-distro`; every PR and push to main) and macOS (manual run);
locally `DISTRO=arch|fedora .claude/skills/run-sandboxai/linux/linux.sh
--escape`.

Design and progress: [`docs/adr/`](../adr/README.md),
[`docs/progress/status.md`](../progress/status.md),
[`docs/progress/gaps.md`](../progress/gaps.md), research in
[`docs/research/`](../research/).
