---
type: architecture
title: "Storage: blobs, Postgres metadata and the audit log"
description: Where stowhouse keeps state — the content-addressed blob store on a filesystem or S3 (with its hand-written SigV4 client), the PostgreSQL metadata store with embedded forward-only migrations 0001 to 0023, cluster-wide advisory locks instead of leader election, and the audit log's synchronous JSON line plus asynchronous Postgres row.
tags: [storage, blob-store, s3, postgres, migrations, advisory-locks, audit-log, stateless]
generated: { by: "claude-code", at: "2026-12-06T03:02:30.900Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-f77dd4673e0fdad61f39f07d
    resource: repo://docs/adr/0009-postgres-metadata-store.md
  - id: openwiki-source-7f01e395ad87548d42e967ec
    resource: repo://docs/adr/0010-hand-written-sigv4-and-prometheus-exposition.md
  - id: openwiki-source-1d439c5db8ad15b672667b65
    resource: repo://docs/adr/0018-hosted-repositories.md
  - id: openwiki-source-d1a506dbe5374546142e2cfd
    resource: repo://docs/operations.md
  - id: openwiki-source-f42f58941c9d73aeae96953f
    resource: repo://internal/audit/audit.go
  - id: openwiki-source-f0f4c1465e3a0a549012392d
    resource: repo://internal/blob/blob.go
  - id: openwiki-source-8803c0ee09afb2bef77b84e9
    resource: repo://internal/blob/fs.go
  - id: openwiki-source-9bf458e31233c83d37018797
    resource: repo://internal/blob/s3retry.go
  - id: openwiki-source-9412c85592868aac8849b49e
    resource: repo://internal/meta/function_search_path_test.go
  - id: openwiki-source-f9fd96a552b0ca63c8f6911e
    resource: repo://internal/meta/migrate.go
  - id: openwiki-source-1145f96708852783d55f95f1
    resource: repo://internal/meta/migrations/postgres/0007_hosted.sql
  - id: openwiki-source-c905425d0c532c4830f5df98
    resource: repo://internal/meta/migrations/postgres/0023_function_search_path.sql
  - id: openwiki-source-2aed2511457aa405402d3c73
    resource: repo://internal/metrics/stowhouse.go
  - id: openwiki-source-7d4ac4eaf17b216fdc5fd692
    resource: repo://internal/server/server.go
---

# Storage: blobs, Postgres metadata and the audit log

A node keeps nothing that only it has (ADR 0004). All state lives in two
stores shared by every replica:

| Store | Holds | Package |
|---|---|---|
| Blob store | Artifact and document bytes, addressed by SHA-256 | `internal/blob` |
| PostgreSQL | Cached upstream documents and the artifact index, policy decisions, OSV data and feed state, the audit log, runtime repositories/rules and their history, sessions, hosted versions/files/tags/claims, robot tokens | `internal/meta` |

In-memory caches are allowed only as accelerators that can be rebuilt from
these stores.

## Blob store

`blob.Store` has `Put`, `Get`, `Stat`, `Exists`, `Delete` and `Close`.

- **Content addressing.** `Put` streams the reader, computes SHA-256 as it
  reads, and stores under that digest; with a non-zero expected digest it
  stores nothing on mismatch (`ErrDigestMismatch`). A duplicate write is
  harmless. Callers never buffer an artifact in memory.
- **Verified reads.** `Get` returns a reader that checks content against the
  digest while streaming and returns `ErrDigestMismatch` instead of `io.EOF`
  on corruption.
- **Backends.** `storage.blob.type: fs` (one replica, or several on a shared
  POSIX filesystem with atomic rename) or `s3` (the multi-replica path).
  The `fs` backend makes each `Put` durable before reporting success: it
  syncs the shard directory after the rename, and on a process's first `Put`
  into a shard also syncs the `sha256/` directory holding the shard's entry.
  A failed directory sync fails the `Put` (and `WriteMarker`), so callers never
  publish metadata for a blob a power loss could take back; a filesystem that
  cannot sync directories at all (EINVAL, ENOTSUP, ENOSYS) is not an error.
- **S3 without the AWS SDK** (ADR 0010). `internal/blob/sigv4.go` signs
  requests with SigV4 per the AWS spec; the client on `net/http` does PUT,
  GET, HEAD, DELETE and multipart upload (objects of 256 MiB or more). Each
  upload is first spooled to `storage.blob.s3.temp_dir` while hashed, so the
  payload hash is known before sending. Credentials come only from the
  environment variables the config names; instance roles and IRSA are not
  supported. `s3:ListBucket` is optional: without it a missing key reads as
  403 and stowhouse uploads anyway (the PUT is idempotent).
- **Garbage collection** of unreferenced blobs (from deleted or failed hosted
  uploads) is roadmap M5 work; until then they only cost space.

## PostgreSQL metadata store

ADR 0009 made Postgres the only metadata store from M1 (SQLite, planned in ADR
0004, was removed before any release). The driver is `jackc/pgx/v5` with
`pgxpool`, pure Go.

- The DSN is read from the environment variable named by
  `storage.metadata.postgres.dsn_env` (default `STOWHOUSE_POSTGRES_DSN`),
  never from the file; errors name the variable, not the value.
- `storage.metadata.postgres.schema` (default `public`) is created if
  missing. `max_conns` defaults to 16 per replica.
- `meta.Store` composes narrower interfaces (`Documents`, `Artifacts`,
  `Packages`, `Decisions`, `Malicious`, `AuditLog`, `Locker`, `Sessions`,
  `RuntimeRepositories`, `RuntimeRules`, `Hosted`, `RobotTokens`) so packages
  depend only on what they use. An in-memory implementation in
  `internal/testutil` passes the same conformance tests.

### Migrations

Embedded SQL files in `internal/meta/migrations/postgres`, applied in order at
startup, each in its own transaction, recorded in `schema_migrations`, under a
Postgres advisory lock so replicas starting together migrate once. They are
forward only: a database newer than the binary is refused ("metadata schema is
newer than this build").

| Migration | Adds |
|---|---|
| `0001_init` | `documents`, `artifacts`, `policy_decisions`, `osv_malicious`, `osv_feeds`, `audit_log` |
| `0002_audit_principal` | `audit_log.principal` |
| `0003_runtime_repositories` | `runtime_repositories`, `runtime_repository_changes`, `runtime_repository_generation` |
| `0004_sessions` | `login_states`, `sessions` |
| `0005_browse_indexes` | Indexes `artifacts (repo, name)` and `audit_log (repo, name, id)`; a plain `CREATE INDEX` that blocks inserts while it builds on a large audit log |
| `0006_runtime_rules` | `runtime_rules`, `runtime_rule_changes`, `rule_refs`, `restored_from`, the `restore` action; additive so v0.3.0 replicas keep working in a rolling upgrade |
| `0007_hosted` | `hosted_versions`, `hosted_files`, `hosted_dist_tags`, `hosted_names`, `robot_tokens`, `robot_token_generation` |

Migrations 0008 to 0023 (all additive) came with the M3 to M5 features. Each file name says what it adds:

| Migration | For |
|---|---|
| `0008_oci`, `0010_oci_uploads` | The OCI registry's manifests, tags, blob links and upload sessions (ADR 0021) |
| `0009_attestations`, `0015_sboms` | Attestation bundles and SBOM documents keyed by package coordinates (ADRs 0025, 0036) |
| `0011_promotions` | Promotion records between repositories (ADR 0035) |
| `0012_search` | Package search (ADR 0026) |
| `0013_gc` | Garbage collection state and the blob guard (ADR 0038) |
| `0014_federation` | Runtime workload identity federation rules (ADR 0023) |
| `0016_retention`, `0017_retention_facts_index` | Retention policies and their facts (ADR 0040) |
| `0018_scans`, `0019_scan_state` | Vulnerability rescans of SBOM components (ADR 0042) |
| `0020_usage` | Per-repository usage counters and quotas (ADR 0044) |
| `0021_bundle_imports` | Bundle import records (ADR 0039) |
| `0022_replication` | The replication change feed and its triggers (ADR 0045) |
| `0023_function_search_path` | Pins `search_path` on the functions of 0013, 0019 and 0020, so a session with another `search_path` can still write the guarded tables |

Every Postgres function the migrations create runs with the store's schema in its own `search_path` (`SET search_path FROM CURRENT`), and a static test replays the migrations and fails for any function left without one.

### Correctness with many replicas

- Writes are upserts or single transactions that stay correct when replicas
  race (for example hosted publishes decide redeploy conflicts by row locks
  and primary keys).
- Work that should run once per cluster at a time — the OSV sync, decision
  cache, negative cache and session GC, and later the blob GC, retention
  and vulnerability rescans — takes a **session advisory lock**
  through `meta.Locker.TryLock`. The lock avoids duplicate work, not damage;
  the work stays safe to repeat. There is no leader election.
- Because the locks are session-level, a connection pooler must run in
  **session mode** only; transaction pooling silently breaks them.
- Tests needing Postgres read `STOWHOUSE_TEST_POSTGRES_DSN` and skip when it
  is unset; each creates and drops its own schema.

## Blob listing, S3 retries and deletes

The blob store interface gained a paged `List` (at most `MaxListLimit`, 1000, per page) for garbage collection, and a `Delete` that refuses to send an attempt when the context's deadline leaves less time than one attempt may take (`ErrDeleteDeadline`). The S3 client retries 5xx and throttling responses with a bounded backoff and caps a `Retry-After` at 10 seconds (`internal/blob/s3retry.go`). Each retry increments `stowhouse_s3_retries_total`, as each Postgres read retry increments `stowhouse_metadata_retries_total`, so a store that only works because it retries is visible. Details of what GC deletes are in [Storage lifecycle](../operations/lifecycle-gc-retention-quotas-bundles.md).

## Audit log

`internal/audit.Recorder` writes every policy decision and artifact serve to
two sinks:

1. **A JSON line** (`"msg":"audit"`) on `audit.output` (stderr, stdout or an
   absolute file path opened 0600), written synchronously before the response.
   It is the record of truth. Fields include `action`, `repo`, `coords`,
   `decision`, `rule`, `reason`, `dry_run`, `client_ip` and `principal`
   (token name or `anonymous`, never a credential).
2. **A row in `audit_log`**, written asynchronously in batches from a bounded
   queue, so a slow database never blocks installs. A full queue drops the
   row (not the line) and counts `stowhouse_audit_dropped_total`; shutdown
   flushes for up to 10 s.

Artifact requests record exactly one event (`serve` or a refusing
`decision`); metadata requests record decisions only for refused or
dry-run-would-refuse versions. Hosted writes add `hosted_*` events. The audit
table only grows: retention is M5 work.

## Related pages

- [Request pipeline and package map](request-pipeline.md)
- [Deployment, Helm chart and observability](../operations/deployment-and-helm.md)
- [Goal and design principles](../concepts/goal-and-principles.md)
