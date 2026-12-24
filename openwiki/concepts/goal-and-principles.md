---
type: concept
title: Goal and design principles
description: What stowhouse is for (a limit-free, single-binary Go alternative to Nexus and Artifactory) and the six roadmap principles, each with the ADRs that record it and how the v0.4.0 code honours it — policy in the request path, stateless nodes on Postgres and content-addressed blobs, real-client tests, pure Go with aged dependencies, declarative configuration amended by audited runtime state, and no artificial limits.
tags: [goal, design-principles, adr, supply-chain-policy, stateless, go, declarative-config, contributing]
generated: { by: "claude-code", at: "2026-11-28T00:29:42.251Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-3db62287629b0df5009cbbdc
    resource: repo://docs/adr/0002-implement-in-go.md
  - id: openwiki-source-2f8285ab08c79289b3b10a60
    resource: repo://docs/adr/0007-declarative-configuration.md
  - id: openwiki-source-f77dd4673e0fdad61f39f07d
    resource: repo://docs/adr/0009-postgres-metadata-store.md
  - id: openwiki-source-51667a54ad402030d5627f0f
    resource: repo://docs/adr/0014-runtime-repositories.md
  - id: openwiki-source-ad966d6b0a022a609a8c370f
    resource: repo://docs/adr/README.md
  - id: openwiki-source-d65c6e1aa43daf2abe5bdc92
    resource: repo://docs/ROADMAP.md
  - id: openwiki-source-7bd911fdd3026b7b031a01e3
    resource: repo://go.mod
---

# Goal and design principles

## The name

To *stow* is to pack something away carefully, in its place, ready for use.
stowhouse is the house where packages are stowed: received from upstream or
from your builds, checked, kept and handed out on request (`docs/ROADMAP.md`,
"Name").

## Goal

One Go binary that is a **limit-free open-source alternative to Nexus and
Artifactory**: proxy, hosted and group repositories with supply-chain policy
built into the request path (`docs/ROADMAP.md`, "Goal"). ADR 0002 records the
choice of Go (weighted score 4.25 against Rust, Java/Kotlin, TypeScript, C#
and Python), chiefly for ecosystem fit and a static, small binary.

## The six principles

Each principle is recorded as an ADR in `docs/adr/` (index in
`docs/adr/README.md`). ADRs are never edited after acceptance except to change
their status; later ADRs amend earlier ones. There are 48 ADRs, numbered 0001
to 0050 (0029 and 0043 do not exist), and the index records which ADRs amend
which.

### 1. Policy in the request path (ADR 0003)

Decisions are per package version and cached. A refused version is **removed
from the metadata the client sees** (npm packument, PyPI index, Cargo index
line, Go version list), so resolvers pick an allowed version instead of
failing on a 403 tarball. A direct request for a refused artifact still gets
403: the rewrite is for resolvers, not the enforcement boundary.

*In the code:* a format handler must parse and rewrite its ecosystem's
metadata; policy applies to hosted content too; a group's effective policy is
the union of its members'. See [Policy engine, OSV feed and dry-run](policy-and-osv.md).

### 2. Stateless nodes (ADR 0004, amended by ADR 0009)

Blobs are content-addressed on a filesystem or S3; **metadata is in
PostgreSQL only**. ADR 0004 originally allowed SQLite for one node; ADR 0009
removed it before any release, because production needs several replicas from
the start. Nothing lives only on a node's disk; in-memory caches are
accelerators that can be rebuilt. Cluster-once jobs use Postgres advisory
locks, not a leader. See [Storage](../architecture/storage-and-metadata.md).

### 3. A format ships only with real-client tests (ADR 0005)

A format is accepted only with integration tests that drive the real client
(`npm`, `pip`, `uv`, `go`, `cargo`, later `docker`) against stowhouse with
recorded upstream fixtures; OCI must also pass the conformance suite. This is
also the brake on format sprawl. See [Build, test and release](../development/build-test-and-release.md).

### 4. Pure Go, no cgo, aged dependencies (ADR 0006, 0010)

`CGO_ENABLED=0` for releases, standard library first, and every dependency
version at least 14 days old when adopted (Dependabot cooldown). Build tools
are pinned in the `Makefile` and installed with `go install`; GitHub Actions
are GitHub-owned and pinned by SHA. The Go toolchain is the standing exception
for vulnerability fixes. Every parser of untrusted input has a fuzz target.

*In the code:* the core direct dependencies are `jackc/pgx/v5`, `go.yaml.in/yaml/v3`
and `golang.org/x/mod` (for Go checksum database verification, ADR 0011). Later
milestones added libraries where hand-writing would be a security risk:
the sigstore, TUF, Rekor and certificate-transparency libraries for signature
verification (ADR 0025), `ProtonMail/go-crypto` for OpenPGP signing, `wazero`
for WASM policy plugins (ADR 0033), `ulikunitz/xz` and `klauspost/compress`
(zstd only) for the decompression of apt and rpm metadata (ADR 0047), and
`go-openapi/runtime` for the contract tests. Every one is pinned and at least two
weeks old unless it fixes a vulnerability (ADR 0006). S3
SigV4, Prometheus exposition and the OIDC client are hand-written rather than
imported (ADR 0010, 0016), and the web UI has no JavaScript build chain (ADR
0015).

### 5. Configuration is declarative (ADR 0007, amended by ADR 0014)

One YAML file, with the API, the web UI and the Terraform provider
(a separate repository, `stowhouse/terraform-provider-stowhouse`) on the
same schema. The UI is a client of the admin API, not a second source of
truth. ADR 0014 amends this: with `runtime_repositories.enabled`, repositories
(and, by ADR 0017-0020, rules and robot tokens) may also be created at runtime
as **versioned, audited state in Postgres** that exports back to the file
schema. The file still wins every name and file-defined objects are read-only
in the UI. Secrets are referenced by environment variable name, never stored
in the file. See [Runtime configuration, admin API and web UI](../architecture/runtime-config-admin-api-and-ui.md).

### 6. No artificial limits (ADR 0008)

No caps on components, requests, repositories, users or nodes. Quotas, if
ever, are an operator tool, off by default (M5). Bounds that protect a node
(group merge memory, upload size limits, metric series caps) bound transient
work and are not product tiers.

## How the principles bind the roadmap

- The M1 exit test checks principle 1: a known-malicious package and a
  too-new version are refused with the reason in the log.
- Principle 3 kept the language formats to npm, PyPI, Go and Cargo until M2
  exits, and makes OCI wait for its conformance suite in M3.
- Principle 4 is why M0 (CI, signed releases, ADRs) preceded feature work.
- Principle 5 is why v1.0 freezes the configuration schema.

Status today: M0 to M4 are done. M5 is done except the Terraform provider's acceptance tests and the real `mvn` and `dnf` client steps that the runner image cannot run.

See [Milestones, status and risks](../roadmap/milestones-and-risks.md).

## Related pages

- [Request pipeline and package map](../architecture/request-pipeline.md)
- [Quickstart](../quickstart.md)
