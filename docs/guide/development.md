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
state with a real herdr server, on macOS and on Linux (F14; Linux and macOS
differ: srt's own session hides the agent from herdr). Name the platforms in
the commit's `Verified:` line. Escape tests run in CI on Ubuntu (every push)
and macOS (manual run); Arch and Fedora only by hand (P10).

Design and progress: [`docs/adr/`](../adr/README.md),
[`docs/progress/status.md`](../progress/status.md),
[`docs/progress/gaps.md`](../progress/gaps.md), research in
[`docs/research/`](../research/).
