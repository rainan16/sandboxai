# ADR 0019: SemVer releases, no alpha tags

Status: Accepted — 2026-11-23

## Context
Releases were tagged `0.1.0-alpha.N` (up to alpha.10). Every feature release bumped only the alpha counter, so the version said nothing about what changed, and `0.1.0` itself was never reached. SemVer 2.0.0 already marks 0.x as initial development ("anything may change"), so an alpha suffix on 0.x adds nothing.

## Decision
- SemVer 2.0.0 is mandatory for every release tag (`vX.Y.Z`); `make release` refuses a version that is not valid SemVer (no `v`, no build metadata) or is already tagged.
- No alpha tags; the next release after `0.1.0-alpha.10` is `0.2.0`.
- Before 1.0.0: minor (`0.Y.0`) for new features and breaking changes, patch (`0.Y.Z`) for fixes only.
- 0.x releases are published as GitHub pre-releases (as are tags with a `-`, which SemVer still allows, e.g. a release candidate); 1.0.0 and later are normal releases.

## Consequences
- The README badge keeps working (gap P5 still plans `include_prereleases` for the public repo).
- `releases/latest` skips pre-releases, so version-free links (P5) must point at the Releases page until 1.0.0.
