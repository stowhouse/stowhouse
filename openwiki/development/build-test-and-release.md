---
type: guide
title: Build, test and release
description: How to build and verify stowhouse — the Makefile targets and pinned tools, unit tests with the race detector, Postgres integration tests, fuzz smoke, the real-client end-to-end exit tests (npm, uv, go, cargo, hosted publishes, groups, the web UI), CI on the self-hosted ARC runner pool, the weekly online e2e, signed GoReleaser releases, and what adding a format or an architecture decision requires.
tags: [build, testing, ci, e2e, fuzzing, release, goreleaser, cosign, contributing]
generated: { by: "claude-code", at: "2026-12-06T03:02:30.900Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-038069682569ebc261f6ac80
    resource: repo://.claude/skills/verify-stowhouse/SKILL.md
  - id: openwiki-source-164e2da859b5277df81c7d94
    resource: repo://.github/workflows/ci.yml
  - id: openwiki-source-25da1fa48be7ae301c7ba382
    resource: repo://.github/workflows/e2e-online.yml
  - id: openwiki-source-adf47ddd99a45d672a64cb32
    resource: repo://.github/workflows/fuzz.yml
  - id: openwiki-source-4d1d392666be6dfdd7a91a2e
    resource: repo://.github/workflows/release.yml
  - id: openwiki-source-712642f5bc1b982bbec2b6da
    resource: repo://.goreleaser.yaml
  - id: openwiki-source-7c6a47f00a4e721b013d25ec
    resource: repo://docs/adr/0006-pure-go-no-cgo-and-dependency-age.md
  - id: openwiki-source-57f3abd221321445e7b8fc64
    resource: repo://docs/helm.md
  - id: openwiki-source-d65c6e1aa43daf2abe5bdc92
    resource: repo://docs/ROADMAP.md
  - id: openwiki-source-0f8d989334d0eecd0f0f544e
    resource: repo://internal/tools/coverfloor/main.go
  - id: openwiki-source-012f2c78e3b1446dfc35803f
    resource: repo://Makefile
  - id: openwiki-source-9aa8281bf38862abecb39fe9
    resource: repo://test/e2e/doc.go
  - id: openwiki-source-d0b63f21e491e20e41774fda
    resource: repo://test/e2e/e2e_test.go
  - id: openwiki-source-5918495a69f1172be7691370
    resource: repo://test/e2e/ha_test.go
---

# Build, test and release

## Make targets

Everything goes through the `Makefile`. Third-party tools (golangci-lint,
GoReleaser, cosign, syft, govulncheck, helm, kubeconform) are pinned there and
installed into `./bin` with `go install`, so they resolve through the Go module
proxy and checksum database (ADR 0006).

| Target | Does |
|---|---|
| `make build` | `dist/stowhouse` |
| `make test` | `go test -race -count=1 ./...` |
| `make cover` | Race tests with coverage; fails when a package is below its floor (90% for an unlisted package). Floors come from `coverage-floors.txt`, measured without Postgres; with `STOWHOUSE_TEST_POSTGRES_DSN` set (as in CI) `coverage-floors-postgres.txt` is layered over it with the higher with-Postgres floors. `make cover-update` raises floors in the file for the current environment to measured coverage less one point, never lowering one (`internal/tools/coverfloor`) |
| `make fuzz` | Discovers every `Fuzz*` target and runs each for `FUZZTIME` (default 20s). Not part of `make check`; the weekly `fuzz.yml` workflow runs it |
| `make vet`, `make lint`, `make vuln` | go vet, golangci-lint, govulncheck |
| `make check` | Run vet, lint, the coverage gate, and the vulnerability scan |
| `make e2e` | The exit tests in `test/e2e` (build tag `e2e`, race detector, 30 min timeout) |
| `make chart-lint` | `helm lint --strict`, render and `kubeconform -strict` against vendored schemas for every values set (offline) |
| `make chart-test` | Render the chart and check NetworkPolicy `ipBlock` rules the way the API server does (`test/chart`, `e2e` build tag, fails when helm is missing) |
| `make chart-config-check` | Render the chart's ConfigMap for every values set and run `stowhouse check-config` on it. A values set pinned to a legacy image is checked with that image's binary, built from `LEGACY_REF` (v0.6.0, the last release before `file_definitions_enabled`) |
| `make chart-schemas` | Re-download the vendored kubeconform schemas, checked against pinned git blob hashes |
| `make release-check`, `release-snapshot`, `release` | Validate `.goreleaser.yaml`, build locally without signing, or the full signed release |

The Go version is the one in `go.mod` (1.27.4 at v0.4.0).

## Test layers

- **Unit tests** next to each package, using fakes from `internal/testutil`
  (in-memory metadata store, fake upstreams, fake OIDC provider).
- **Postgres tests** read `STOWHOUSE_TEST_POSTGRES_DSN` and skip when it is
  unset; each creates and drops its own schema. The in-memory store passes the
  same conformance tests.
- **Fuzz targets** for every parser of untrusted input (config, path
  patterns, blob, OSV, versions, metrics exposition, uploads, RPM headers,
  xz and zstd decompression, and more), about 70 in all. Pull requests only
  replay each target's seeds and saved `testdata/fuzz` cases. A separate
  workflow, `.github/workflows/fuzz.yml`, runs every target for 3 minutes
  (or a time chosen when started by hand) every Sunday at 01:23 UTC on the
  self-hosted pool, and prints any failing input into the job log so it can
  be committed as a regression seed. `make fuzz` stops at the first failing
  target.
- **Real-client exit tests** (`test/e2e`, ADR 0005). Real `npm`, `uv`, `go`
  and `cargo` install real projects through a booted stowhouse, and for each
  format a known-malicious version and a too-new version are refused with the
  rule and reason in the audit log. With `STOWHOUSE_TEST_POSTGRES_DSN` set the
  suite runs `stowhouse serve` from one binary built on first use and shared
  across tests. Without the DSN, tests that support in-memory operation run
  the server in-process. go and cargo go through a
  TLS-terminating reverse proxy because go sends credentials over https only.
  Further files cover hosted npm and PyPI publishing (`npm_hosted_test.go`,
  `pypi_hosted_test.go`), groups (`group_test.go`) and the web UI
  (`ui_test.go`: two replicas, OIDC sign-in, an npm remote added in the UI on
  one replica and installed through the other, a viewer refused, a rule
  edited and restored). Later exit tests are `supplychain_test.go` (the M4
  policy "only provenance-verified packages reach prod"),
  `workload_exit_test.go`, `airgap_test.go` (export, import and replication
  between installations), and `ha_test.go` (the M5 node-loss test with a
  load generator in `test/load`, Postgres only; see
  [Replication and high availability](../architecture/replication-and-ha.md)).
  Format tests drive real clients where they exist: `apt-get` for apt hosted
  and proxy, `mvn` for Maven, `dnf` for rpm. The `mvn` and `dnf` steps skip
  where the tool is missing, which is the case in the CI runner image (no
  JDK, and a Debian base), so they have not yet run in CI. A missing client skips locally;
  `STOWHOUSE_REQUIRE_CLIENTS=1` (set in CI) makes it a failure.
- **Online variant**: `STOWHOUSE_E2E_ONLINE=1` proxies the real public
  registries and the live OSV feed.

## CI

`.github/workflows/ci.yml` runs on pushes to `main` and pull requests, on the
**self-hosted ARC runner pool** (`runs-on: arc-stowhouse-stowhouse`), because
GitHub-hosted minutes for the org are unavailable. On that pool Postgres is a
sidecar on `127.0.0.1:5432`, the runner image bakes in gcc (for `-race`) and
cargo, egress goes through a Squid allowlist, and jobs are skipped for pull
requests from forks. The macOS job is suspended.

- **Test (linux)** runs `go mod verify`, `make cover` with the Postgres
  coverage floors, and the offline `make e2e` suite.
- **Checks** runs lint, vet (including the E2E build tag), chart validation,
  the vulnerability scan, and the release configuration and snapshot checks.
  Vet runs in this job so it can overlap the coverage and E2E job. It also
  runs `make chart-test` (helm is installed only here) and checks out the
  v0.6.0 tag for the legacy-image `chart-config-check`.

`.github/workflows/e2e-online.yml` runs the online e2e weekly (Mondays 05:17
UTC) and on demand; it is not a pull-request gate. Only GitHub-owned actions
are used, pinned by commit SHA.

## Verifying against a running server

The project skill `.claude/skills/verify-stowhouse` launches a disposable
stowhouse built from the checkout, with its own Postgres 18, data directory
and ports, and proves behaviour through the real HTTP surface with real
clients (`curl`, `npm`, `uv`, `crane`). Feature maps under `features/` cover
generic files, hosted npm, hosted PyPI, hosted OCI and the `min-age` policy:
publish, install, refusal and audit checks. Inside the Claude Code sandbox
Postgres cannot start (SysV shared memory is refused), so the skill uses an
external Postgres the user starts once per session.

## Releases

`.github/workflows/release.yml` runs `make release` on a `v*` tag. GoReleaser
builds static binaries for linux and darwin on amd64 and arm64, SPDX SBOMs and
the `ghcr.io/stowhouse/stowhouse` image; checksums and images are signed with
cosign keyless (the workflow's GitHub OIDC identity). Verify with
`cosign verify-blob --bundle checksums.txt.sigstore.json ...` (see
`README.md`, "Releases").

The Helm chart is not published by the release workflow; it is installed from
a checkout and its `appVersion` is bumped by hand in the release pull request
(`docs/helm.md`, "Releasing the chart"). The current chart and application
versions are in `charts/stowhouse/Chart.yaml`.

## Adding things

- **A format** must ship with a real-client e2e test against recorded
  fixtures (ADR 0005), implement `format.Format` (and `HostedFormat` /
  `GroupFormat` if it hosts or groups), rewrite metadata to drop refused
  versions (ADR 0003) and have fuzz targets for its parsers.
- **A dependency** must be at least 14 days old and justify itself over the
  standard library (ADR 0006); Dependabot applies a 14-day cooldown.
- **A decision** is a new numbered ADR in `docs/adr/` added to its README
  table; accepted ADRs are not edited except for their status.
- **A migration** is a new numbered SQL file in
  `internal/meta/migrations/postgres`; keep it additive so the previous
  release keeps working during a rolling upgrade.

## Related pages

- [Goal and design principles](../concepts/goal-and-principles.md)
- [Request pipeline and package map](../architecture/request-pipeline.md)
- [Deployment, Helm chart and observability](../operations/deployment-and-helm.md)
