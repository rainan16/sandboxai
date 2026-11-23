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

Design and progress: [`docs/adr/`](../adr/README.md),
[`docs/progress/status.md`](../progress/status.md),
[`docs/progress/gaps.md`](../progress/gaps.md), research in
[`docs/research/`](../research/).
