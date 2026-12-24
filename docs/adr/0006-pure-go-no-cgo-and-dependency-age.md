# 0006 Pure Go, no cgo, dependencies at least two weeks old

Date: 2026-11-18
Status: Accepted

## Context

A package manager is a high-value supply-chain target: compromising it
compromises every consumer. Its own build must be reproducible and its
dependency surface small. cgo breaks static linking and cross-compilation,
pulls in a C toolchain and C libraries, and moves memory safety outside Go.
A freshly published dependency release is also the moment a hijacked
account is most likely to be undetected.

## Decision

- `CGO_ENABLED=0` for every build. No cgo, no native plugins. Extensibility
  that needs foreign code goes through WASM via wazero.
- Standard library first; a dependency is added only when it saves
  substantial, security-relevant work.
- A dependency version must be at least fourteen days old when adopted or
  updated. Dependabot enforces this with a 14-day cooldown
  (`.github/dependabot.yml`). The same rule applies to the build tooling:
  GitHub Actions are pinned by commit SHA and limited to GitHub-owned
  actions; third-party tools (golangci-lint, GoReleaser, cosign, syft,
  govulncheck) are installed at versions pinned in the `Makefile` with
  `go install`, so they are resolved through the Go module proxy and verified
  against the Go checksum database rather than trusted as Marketplace
  actions.
- The project applies supply-chain controls to itself: signed commits,
  releases signed with cosign, SBOMs for every artifact, and fuzz targets
  for every parser that reads untrusted input, starting with roadmap M1.

## Consequences

- ~~SQLite must come through a pure-Go driver.~~ Superseded by
  [ADR 0009](0009-postgres-metadata-store.md): there is no SQLite, and the
  Postgres driver (pgx) is pure Go.
- Some fast or convenient libraries are excluded; the trade is accepted.
- Security fixes in dependencies also wait two weeks unless a maintainer
  explicitly overrides the rule for a named advisory, recorded in the pull
  request. The Go toolchain is the standing exception: a Go patch release
  that fixes a vulnerability `govulncheck` reports in code this project
  reaches is adopted as soon as it is published, because the age rule guards
  against third-party account compromise and a stdlib fix from go.dev is not
  that risk.
- Every pull request runs lint, tests with the race detector and a
  vulnerability scan. Fuzzing (`make fuzz`) is not part of the pull request
  gate: on CI it took over half an hour of every test job. Since 2026-11-27
  the weekly `fuzz.yml` workflow runs every target at night, and CI's plain
  `go test` still replays each fuzz target's seeds and saved `testdata/fuzz`
  cases.
- The terraform CLI of the Terraform acceptance test is the one tool that
  is not installed with `go install` (2026-12-19, ADR 0046's amendment):
  its module has `replace` directives, so `go install module@version`
  refuses it. `make tools-terraform` downloads the release archive of the
  version pinned in the `Makefile` from releases.hashicorp.com and refuses
  it unless its SHA-256 is the one pinned there. The age rule applies to
  the pin. Only the weekly `terraform-acceptance.yml` installs it; no
  build, release or pull-request job does.
