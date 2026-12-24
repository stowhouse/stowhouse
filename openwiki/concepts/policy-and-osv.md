---
type: concept
title: Policy engine, OSV feed and dry-run
description: How stowhouse decides per package version whether to serve it — the osv-malicious and min-age rules, on_error and rule dry-run, how verdicts combine, the Postgres decision cache and its key and expiry, the background OSV malicious-package sync, repository dry-run for dogfooding, readiness gating, runtime rules and the metrics and audit events policy emits.
tags: [policy, osv, malicious-packages, min-age, dry-run, decision-cache, readiness, supply-chain]
generated: { by: "claude-code", at: "2026-12-06T03:02:30.900Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-452c9bab155740d4521f4033
    resource: repo://docs/adr/0011-go-proxy-verifies-against-the-checksum-database.md
  - id: openwiki-source-e5b810bd73372dc68afad6de
    resource: repo://docs/adr/0013-repository-dry-run-for-dogfooding.md
  - id: openwiki-source-6594a820d9782ed848719222
    resource: repo://docs/adr/0033-wasm-policy-plugins.md
  - id: openwiki-source-d1a506dbe5374546142e2cfd
    resource: repo://docs/operations.md
  - id: openwiki-source-a8910515ddd14810ad43f5c1
    resource: repo://internal/config/config.go
  - id: openwiki-source-192f58d2c03659555b6ba846
    resource: repo://internal/config/rules_depconf.go
  - id: openwiki-source-b806d69e0e1db49620680001
    resource: repo://internal/config/rules_licence.go
  - id: openwiki-source-23746ce0405dbdf582217061
    resource: repo://internal/config/rules_vulnerability.go
  - id: openwiki-source-908d57c18d868fb6096107ea
    resource: repo://internal/config/rules_wasmplugin.go
  - id: openwiki-source-f7ece9d524d3a47ef6e6bd09
    resource: repo://internal/osv/sync.go
  - id: openwiki-source-cfa9f491eb80321164ac3191
    resource: repo://internal/policy/engine.go
  - id: openwiki-source-182018713d640f72e4f6c64f
    resource: repo://internal/policy/policy.go
  - id: openwiki-source-16f68579fb09044345d1dc67
    resource: repo://internal/server/ready.go
  - id: openwiki-source-86e4536a0087f2bfaea7ab69
    resource: repo://internal/server/runtime.go
---

# Policy engine, OSV feed and dry-run

Policy runs in the request path (ADR 0003): format handlers ask
`internal/policy.Engine` for a verdict on every version they list or serve,
drop refused versions from metadata, and answer a direct download of one with
403 and the reason.

## Rules

Rules are defined in `policy.rules` (or at runtime, see below) and named per
repository in its `policy:` list, evaluated in order.

| Type | Refuses | Cannot decide when |
|---|---|---|
| `osv-malicious` | Versions with an OSV `MAL-` advisory | The ecosystem's OSV feed has never synced |
| `min-age` | Versions (and, for PyPI, individual files) published less than `min_age` ago | Upstream metadata lacks a publish time |
| `licence` | Versions whose SPDX licence expression is not allowed by the rule (ADR 0031) | See the supply-chain page |
| `dependency-confusion` | Names listed as internal, claimed by a hosted repository, or one edit from an internal name; proxy repositories only (ADR 0032) | See the supply-chain page |
| `vulnerability` | Versions whose SBOM components have scanner findings at or above a severity (ADR 0042) | See the supply-chain page |
| `provenance` | Versions without verified attestations from an allowed identity, key or builder (ADR 0034) | See the supply-chain page |
| `signature` | Artifacts without a valid signature from an allowed identity or key (ADR 0034) | See the supply-chain page |
| `wasm` | Whatever a compiled WASM plugin refuses; a plugin trap, timeout or memory overrun is a rule error decided by `on_error` (ADR 0033) | See the supply-chain page |

The last five are the M4 rule extensions. They are explained, with their inputs and failure behaviour, on [Supply-chain controls](supply-chain-controls.md). They are evaluated by the same engine, so everything below (verdicts, caching, dry-run, readiness) applies to them too. Besides configured rules, a format handler refuses an artifact that fails its own integrity check under a reserved rule name: `go-checksum-database`, `cargo-checksum`, `oci-digest`, `maven-checksum`, and the apt and rpm equivalents.

Per-rule settings:

- `on_error`: `fail-closed` (default; a rule that cannot decide refuses) or
  `fail-open` (it allows); the reason says which happened.
- `dry_run`: the rule is evaluated and reported but never refuses.

Verdicts are `allow`, `deny` and `hold`, combined Deny over Hold over Allow,
with the deciding rule and a human-readable reason. `hold` is reserved for
quarantine and manual approval and treated like deny.

Publish time differs per format: npm packument `time`, PyPI file upload time,
Go `.info` Time (the commit time, so a backdated commit bypasses `min-age`,
ADR 0011), Cargo index `pubtime`, and upload time for hosted content.

Built-in integrity checks also appear as refusing rules in the audit log:
`go-checksum-database` and `cargo-checksum` (see
[Proxy formats](../formats/proxy-formats.md)).

## Decision cache

Verdicts are cached per version in Postgres (`policy_decisions`), shared by
every replica:

- **Key**: the coordinates plus `RuleSetHash` over the repository name, its
  dry-run setting and the ordered rule configurations, so any config change
  misses old entries. `osv-malicious` folds in the feed's validators (ETag,
  Last-Modified, record count), so new advisories apply as soon as a replica
  sees the new feed state (within 30 s, `DefaultFeedStateTTL`).
- **Expiry**: `policy.decision_cache_ttl` (default 1h), shortened to when a
  rule would change its own answer (a `min-age` refusal expires when the
  version becomes old enough).
- An evaluation in which any rule failed is not cached.
- Expired entries are deleted every `policy.gc_interval` (default 15m) by
  whichever replica takes the cluster lock.

Handlers evaluate a whole document with `EvaluateMany` (one cache read and
write per document, up to 8 misses in parallel); downloads use `Evaluate`;
PyPI files use `EvaluateUpload`.

## OSV feed

`internal/osv` keeps a local copy of OSV malicious-package advisories so no
request waits on osv.dev:

- A background syncer downloads `<osv.url>/<ecosystem>/all.zip` every
  `osv.sync_interval` (default 1h), keeps only `MAL-` records and replaces the
  ecosystem's rows in one transaction. Downloads are conditional (ETag /
  Last-Modified); the first one is large (about 220 MB for npm).
- A failed download keeps the previous data and records the error in the feed
  state (`GET /api/v1/osv`).
- Each ecosystem sync takes a cluster lock, so the cluster downloads each feed
  about once per interval.
- Ecosystems default to those of the configured repositories (`npm`, `PyPI`,
  `Go`, `crates.io`). Names are normalized per ecosystem for matching (PEP 503
  for PyPI; lowercase with `_` = `-` for crates.io); version ranges use SemVer
  or PEP 440 as OSV specifies.

## Dry-run (ADR 0013)

A repository's effective dry-run is its own `dry_run` when set, otherwise
`policy.dry_run` (default false). In dry-run every rule acts as if its own
`dry_run` were true, so nothing is refused, not even by a fail-closed rule
that cannot decide. Would-refuses are visible as:

- audit `decision` lines with `"decision":"allow"`, `"dry_run":true` and
  `dry_run_rules`;
- `stowhouse_policy_decisions_total{dry_run="true"}` and the
  `stowhouse_policy_dry_run{repo}` gauge;
- a WARN per repository at startup;
- a `Stowhouse-Policy: dry-run would-refuse ...` response header.

The setting is part of the cache key, so flipping a repository to enforcing
takes effect on the next request on every replica. Alert on
`stowhouse_policy_dry_run == 1` once dogfooding should be over.

## Readiness

`/readyz` fails until every OSV ecosystem that an **enforcing fail-closed**
`osv-malicious` rule depends on has synced once in the cluster, because until
then that rule refuses everything. Feed state is shared, so one replica's sync
makes all ready, and a synced ecosystem stays synced for the process's life.
Repositories in dry-run never gate readiness. `osv.readiness_grace` (default
0) reports ready after that long anyway.

The gating set follows the routes being served, not only the file: each time
runtime repositories or rules are reloaded, readiness recomputes the
ecosystems from the new routes and the effective configuration (file plus
valid runtime rules) before the router swaps to them. A runtime repository
given an enforcing `osv-malicious` rule therefore gates `/readyz` until its
ecosystem has synced (`internal/server/ready.go`, `installRoutes` in
`internal/server/runtime.go`).

## Runtime rules

With `runtime_repositories.enabled`, admins create `osv-malicious` and
`min-age` rules at runtime (ADR 0017), validated by the same code. Runtime
repositories may name file and runtime rules; file repositories only file
rules. A rule in use cannot be deleted (409). A rule edit rebuilds exactly the
runtime repositories naming it. See
[Runtime configuration, admin API and web UI](../architecture/runtime-config-admin-api-and-ui.md).

## Groups and hosted content

Hosted repositories apply their rules on every read. Groups have no policy of
their own; the effective policy is the union of members' in member order, and
a member's refusal is final (see
[Hosted and group repositories](hosted-and-group-repositories.md)).

## Related pages

- [Supply-chain controls: signatures, SBOMs, plugins, promotion](supply-chain-controls.md)
- [Request pipeline and package map](../architecture/request-pipeline.md)
- [Deployment, Helm chart and observability](../operations/deployment-and-helm.md)
