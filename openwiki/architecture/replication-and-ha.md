---
type: architecture
title: Replication and high availability
description: How a hosted or OCI repository is mirrored between installations through a trigger-written change feed, how replicas survive Postgres failover and node loss, and the exit test that proves it.
tags: [replication, high-availability, postgres, resilience, testing]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-f3ddf9df19aa6ceb5d329cf5
    resource: repo://docs/adr/0028-ha-expectations-and-store-resilience.md
  - id: openwiki-source-0fc74ce9371642fd1707935e
    resource: repo://docs/adr/0045-replication.md
  - id: openwiki-source-37e0f4304d871a84a9ca6be4
    resource: repo://internal/auth/authorize.go
  - id: openwiki-source-04a996fe3dfa0ae4d1df1016
    resource: repo://internal/meta/postgres_pool.go
  - id: openwiki-source-248a212e8febd52c556c9d4e
    resource: repo://internal/meta/postgres_replication.go
  - id: openwiki-source-520cbdb0f4b1149924ef570b
    resource: repo://internal/meta/postgres.go
  - id: openwiki-source-2aed2511457aa405402d3c73
    resource: repo://internal/metrics/stowhouse.go
  - id: openwiki-source-c9bd42d46e1d7f238884162a
    resource: repo://internal/replication/puller.go
  - id: openwiki-source-5918495a69f1172be7691370
    resource: repo://test/e2e/ha_test.go
generated: { by: "claude-code", at: "2026-12-06T03:02:30.900Z" }
---

# Replication and high availability

Two features keep stowhouse serving when a node, a Postgres connection or a whole site is lost: **replication** copies a repository to another installation, and the **HA expectations** (ADR 0028) say what one replica guarantees when its neighbours or its database fail. Both are exercised by the M5 node-loss exit test.

## Replication between installations

A hosted or OCI hosted repository in one installation (the *source*) is mirrored, minutes behind, by a repository in another (the *target*). It serves a second region, a disaster-recovery site, or an edge cache that keeps serving when the link is down. Replication reuses the record format of bundles (see [Storage lifecycle](../operations/lifecycle-gc-retention-quotas-bundles.md)) and the same apply path.

### The change feed

- **Triggers write the feed, not the store methods.** Migration 0022 adds `repository_changes`, one row per key that ever changed holding the sequence number of its latest change. Deferred constraint triggers on the replicated tables record changes at commit, so every write path, including retention and the admin API, feeds replication without knowing it (`docs/adr/0045-replication.md` section 1).
- **The feed is last-change-per-key, not a log.** A version published, retagged and deleted is one row whose `seq` moved three times. The table is bounded by the number of keys ever written, and a reader never replays a state that no longer exists, which is what makes deletes safe.
- **Ordering without gaps.** Postgres sequence values commit out of order. Writers take a transaction-scoped advisory lock *shared* before taking `nextval`. A feed reader takes the same key *exclusively* before it opens its `REPEATABLE READ` snapshot, so it waits for every writer that already holds a sequence number. A reader that sees `seq` N therefore sees every committed change below N. A reader or enable waits at most two seconds for the lock and otherwise answers `503` with `Retry-After`.
- **Only a source records.** An installation is a source only when its configuration says `replication: {source: true}`. The first feed request enables recording and backfills existing keys in batches of 1000, answering `503` until the backfill finishes.
- **Endpoints.** `GET /api/v1/replication/{repo}/feed?after=&limit=` streams NDJSON lines in the bundle record format with `Stowhouse-Feed-Next` and `Stowhouse-Feed-Head` headers. `GET /api/v1/blobs/{digest}?repo=` streams a blob, and answers `404` unless the repository references that digest now, so replicating one repository never reads another's bytes. The code is in `internal/replication/source.go`.
- **Authorization.** Both endpoints need the `replicate` scope on the repository, with no path patterns. `read` does not imply it, because the feed returns every stored version, including ones the source's rules refuse to serve (`internal/auth/authorize.go`). Workload identity is the preferred credential.

### Deletes never resurrect content

A delete line carries the key. Because the feed holds only the latest change per key, a stale put can never overtake a later delete, and retention's deletes reach the target as deletes at the key's latest `seq`.

### The target

A hosted repository with a `replication` block (`source_url`, `source_repo`, `token_file`, `interval`, `page_size`) is read-only for clients; only replication writes. The puller (`internal/replication/puller.go`) holds an advisory lock named `replication:<repo>`, fetches a page, copies the blobs by digest verifying each digest, and hands the page to the applier. Its idle timeout covers every response body, error answers included, so a source that sends a status and then stalls cannot hold the repository's lock. The applier is the import apply path, `bundle.ApplyPage`, run under `replace` with no `bundle_imports` row, so a replicated page neither blocks nor waits for an operator's import. The target judges replicated content with its own rules on every read; it does not trust the source's verdicts.

## High availability

ADR 0028 states what a replica guarantees and what it needs from the platform.

- **A replica guarantees** no ambiguous request outcome: a write is one statement or one transaction. A read that fails because its connection failed is retried once. A replica that cannot reach Postgres or the blob store reports not ready on its next `/readyz` check, bounded by 3 seconds.
- **The platform provides** a Postgres primary that can fail over behind one address, a durable S3 with read-after-write consistency, and a load balancer that ejects replicas on failed readiness and retries an idempotent GET once.
- **Connections.** `internal/meta/postgres_pool.go` sets `target_session_attrs=read-write` by default and installs a `ShouldPing` hook. The first attempt of a read pays no ping, but the retry is run with a context that makes the pool ping every connection it hands out, so dead connections left by a restart or `pg_terminate_backend` are dropped and a new one is dialled. Each retry increments `stowhouse_metadata_retries_total`, so a store that only works because it retries is visible in metrics.
- **Locks have their own pool.** Session advisory locks (`TryLock`, the replication backfill) pin connections from a separate lock pool sized like the query pool, not from the query pool itself. Any number of jobs holding locks therefore leaves the query pool's full capacity to the queries they run.
- **The stated limit.** A read can still fail while sessions are being killed one after another: its first connection dies, and the live one its retry pinged dies next. That is the guarantee as written, one retry and not survival across an outage still in progress. The replica itself is ready again within a second.

## The node-loss exit test

`test/e2e/ha_test.go` (Postgres only) boots three `stowhouse serve` processes on one schema and blob directory behind an in-test balancer from `test/load` (round robin, ejection on failed `/readyz`, one retry of an idempotent request). 32 workers drive npm, PyPI and OCI reads, hosted npm publishes (unique versions plus one contended version) and runtime repository edits.

- It SIGKILLs the replica that holds the OSV sync lock, then starts a replacement, then terminates every stowhouse Postgres session.
- It asserts no failed idempotent request in the node-loss phase, each publish either complete on every live replica or cleanly refused, one winner for the contended version, the sync resumed on a survivor, the replacement serving a new runtime repository, and a p99 bound.
- In the Postgres phase a failed idempotent read is allowed only if it was in flight between the terminate and two seconds after it, at most one per worker.
- The duration defaults to 45 seconds and `STOWHOUSE_E2E_HA_DURATION` changes it. Writing the test found the retry-on-dead-connection bug described above.

Related: [Storage and metadata](storage-and-metadata.md), [Deployment and Helm](../operations/deployment-and-helm.md).
