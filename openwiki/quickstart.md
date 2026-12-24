---
type: quickstart
title: Quickstart
description: Entry point to the stowhouse wiki — what the project is (a single Go binary proxying, hosting and grouping npm, PyPI, Go, Cargo, Maven, apt, rpm, OCI and generic artifacts with supply-chain policy in the request path), its state at v0.4.0, the repository layout, how to run it locally, and which page answers which question.
tags: [quickstart, overview, navigation, repository-layout, getting-started]
generated: { by: "claude-code", at: "2026-12-06T03:02:30.900Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-bf6e8d132d138491a34f1d08
    resource: repo://cmd/stowhouse/main.go
  - id: openwiki-source-d65c6e1aa43daf2abe5bdc92
    resource: repo://docs/ROADMAP.md
  - id: openwiki-source-a8910515ddd14810ad43f5c1
    resource: repo://internal/config/config.go
  - id: openwiki-source-23ba4eea67457f4b5ef4dae2
    resource: repo://internal/config/validate.go
  - id: openwiki-source-47d02fca3524898d5aae2b3b
    resource: repo://LICENSE
  - id: openwiki-source-23775c3de52f3ab95a13cb8b
    resource: repo://README.md
---

# Quickstart

## What stowhouse is

stowhouse is an open-source package and artifact manager: proxy, hosted and
group repositories with supply-chain policy in the request path, as one Go
binary with no artificial limits (`README.md`). It aims to replace Nexus and
Artifactory. Licence: Apache 2.0.

Today it:

- **proxies** npm, PyPI, Go (verified against the checksum database), Cargo
  (sparse index), Maven, apt, rpm and OCI registries, with caching,
  stale-serve and circuit breakers;
- **hosts** npm, PyPI, generic files, Maven, apt, rpm and OCI images, with
  generated and signed metadata for apt and rpm;
- **groups** hosted and proxy repositories behind one URL, keeping internal
  names away from public registries;
- **enforces policy**: OSV `MAL-` advisories, a minimum release age, licence,
  dependency-confusion, vulnerability, provenance, signature and WASM plugin
  rules, with refused versions removed from metadata, plus per-repository
  dry-run;
- **verifies supply-chain evidence**: sigstore signatures and attestations,
  SBOM storage with Trivy or Grype rescans, and promotion between repositories;
- **authenticates and authorizes** with `stw_` tokens, workload identity
  federation, `read`/`write`/`delete`/`admin`/`viewer`/`replicate` scopes, path
  patterns and runtime robot tokens;
- optionally serves a **web UI and admin API** (with a published OpenAPI
  contract and a separate Terraform provider) with OIDC sign-in, where admins
  add repositories, rules and tokens at runtime with versioned history and
  restore;
- **operates at scale**: online blob garbage collection, retention, quotas,
  signed air-gap bundles, replication between installations and tested
  survival of a node loss;
- stores bytes content-addressed on a filesystem or S3 and everything else in
  **PostgreSQL**, so replicas are stateless; ships a **Helm chart**.

M0, M1, M3 and M4 are done. M2 is code complete and dogfooded in daily
development instead of a formal soak. Both halves of the M5 exit test pass,
but M5 still has open items: the Terraform provider (now last priority), real
`mvn` and `dnf` in CI, and apt/rpm groups and Maven/apt/rpm promotion. Open
work is GitHub issues ordered by `docs/follow-ups-plan.md`
([roadmap](roadmap/milestones-and-risks.md)).

## Repository layout

| Path | Contents |
|---|---|
| `cmd/stowhouse` | The CLI: `serve`, `check-config`, `token new`/`hash`, `gc`, `export`, `bundle`, `import`, `retention`, `version` |
| `internal/` | All code; see the package map on [Request pipeline and package map](architecture/request-pipeline.md#package-map) |
| `internal/meta/migrations/postgres` | Embedded SQL migrations 0001–0023 |
| `test/e2e` | Real-client exit tests (npm, uv, go, cargo, OCI, apt, hosted formats, groups, UI, supply chain, air-gap, node loss) |
| `charts/stowhouse` | Helm chart, examples and vendored kubeconform schemas |
| `examples/stowhouse.yaml` | Every configuration setting and its default |
| `docs/` | `ROADMAP.md`, `operations.md`, `helm.md`, `ui.md`, `adr/` (48 ADRs, 0001–0050) |
| `.github/workflows` | CI, weekly online e2e, weekly fuzz, release |

## Running it locally

You need Go (version in `go.mod`), PostgreSQL and a blob directory:

```sh
make build
export STOWHOUSE_POSTGRES_DSN='postgres://stowhouse:PASSWORD@localhost:5432/stowhouse?sslmode=disable'
set -- $(./dist/stowhouse token new); TOKEN=$1 DIGEST=$2   # closed by default: make a token
# write stowhouse.yaml (see README.md, "Quickstart"); it must set
# file_definitions_enabled: true to list repositories or rules in the file, then:
./dist/stowhouse check-config -config stowhouse.yaml
./dist/stowhouse serve -config stowhouse.yaml
```

Clients point at `/repository/<name>/` with the token. `/readyz` stays 503
until the first OSV sync for an enforcing fail-closed rule (a few hundred MB
for npm). `make check` runs what CI runs (fuzzing is separate: `make fuzz`, weekly in CI); `make e2e` runs the real-client
tests (on an in-memory store when no test database is set).

## Where to look

| You want to know… | Read |
|---|---|
| Why the project exists and the constraints every change must satisfy | [Goal and design principles](concepts/goal-and-principles.md) |
| How a request flows, the extension interfaces and what each package does | [Request pipeline and package map](architecture/request-pipeline.md) |
| How npm, PyPI, Go, Cargo, Maven, apt and rpm proxying, caching and integrity checks work | [Proxy formats](formats/proxy-formats.md) |
| How apt, rpm and Maven repositories are hosted, with generated and signed metadata | [Hosted formats](formats/hosted-formats.md) |
| How container images are pushed, pulled, proxied and grouped | [OCI registry](formats/oci-registry.md) |
| How rules, the OSV feed, the decision cache and dry-run work | [Policy engine, OSV feed and dry-run](concepts/policy-and-osv.md) |
| Publishing, deployment policy, groups and dependency confusion | [Hosted and group repositories](concepts/hosted-and-group-repositories.md) |
| Signatures, provenance, SBOMs, rescans, plugins and promotion | [Supply-chain controls](concepts/supply-chain-controls.md) |
| Tokens, scopes, path patterns, robot tokens, workload identity | [Authentication, scopes and robot tokens](concepts/authentication-and-authorization.md) |
| Runtime repositories and rules, versions and restore, the admin API, UI and OIDC | [Runtime configuration, admin API and web UI](architecture/runtime-config-admin-api-and-ui.md) |
| Blob store, Postgres schema and migrations, advisory locks, audit log | [Storage](architecture/storage-and-metadata.md) |
| Garbage collection, retention, quotas, air-gap bundles | [Storage lifecycle](operations/lifecycle-gc-retention-quotas-bundles.md) |
| Replication between installations, high availability and the node-loss test | [Replication and high availability](architecture/replication-and-ha.md) |
| The OpenAPI contract and the Terraform provider | [Admin API contract and the Terraform provider](development/admin-api-contract-and-terraform-provider.md) |
| Running in production, Kubernetes, metrics, upgrades | [Deployment, Helm chart and observability](operations/deployment-and-helm.md) |
| Building, testing, CI, releases, adding a format | [Build, test and release](development/build-test-and-release.md) |
| Milestones, what is done and what is left, risks | [Milestones, status and risks](roadmap/milestones-and-risks.md) |

Source code and tests are authoritative; `docs/` and the ADRs explain the
reasons behind them.
