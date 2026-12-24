---
type: "Reference"
title: "Storage lifecycle: GC, retention, quotas and bundles"
openwiki_generated: true
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-224efc5284f4928fccf20dd2
    resource: repo://cmd/stowhouse/bundle.go
  - id: openwiki-source-c016d290a48efdfb78645df8
    resource: repo://cmd/stowhouse/noreplace_linux.go
  - id: openwiki-source-5c551e75fdec5966dbd6aa74
    resource: repo://docs/adr/0038-garbage-collection.md
  - id: openwiki-source-cb92600dc89085f4358943ce
    resource: repo://docs/adr/0039-bundles.md
  - id: openwiki-source-0e968cd769d4e7b79a0cc6fc
    resource: repo://docs/adr/0040-retention.md
  - id: openwiki-source-6cfafa032d2dbaaa7328161a
    resource: repo://docs/adr/0044-quotas.md
generated: { by: "claude-code", at: "2026-12-06T03:02:30.900Z" }
---


# Storage lifecycle: GC, retention, quotas and bundles

These four features keep the blob store and metadata bounded and let an installation move its state. They run beside request traffic with no downtime, and most work as cluster-wide jobs under Postgres advisory locks (see [Storage and metadata](../architecture/storage-and-metadata.md)).

## Garbage collection (ADR 0038)

**Blob GC** deletes blobs that nothing references. It is online and safe while writers run.

- **What is live.** A blob is live if a row in a registered reference column names it (cached documents and artifacts, hosted files, OCI manifests and blob links, attestations, SBOMs, and so on), a live *pin* names it, or it is a static root (the readiness probe blob). GC deletes a blob only when none holds, it has been continuously unreferenced for `gc.sweep_delay`, and its store mtime is older than `gc.min_age`.
- **The protocol.** Writers that add a reference take a transaction-scoped advisory lock for the digest *shared*; the sweeper takes it *exclusive* with a try-lock and skips a busy digest. Writers never take it exclusively and the sweeper never waits, so no deadlock is possible. In-flight writes are protected by pins with expiry. Every time comparison uses the Postgres primary's `clock_timestamp()`. Candidates are first *marked*, then *deleted* in a second phase, with state kept in `gc_candidates`, `gc_deleted` and `gc_runs` (migration 0013).
- **One sweeper at a time**, through a cluster lock. The store's blob `List` (pages of at most 1000) feeds it, and `Delete` refuses an attempt whose deadline is too close.
- **Operations.** `stowhouse gc` is a dry run unless `-delete`, and exits 3 when another run holds the lock. `gc explain DIGEST` shows what references, pins or marks a blob, `gc check` verifies every referenced blob is present (run it clean before enabling delete mode), and `gc reset-marker` and `gc reset-enforce` repair the ownership marker and switch off reference enforcement before a rollback.

## Retention (ADR 0040)

A repository opts in with a `retention:` block, in the file or as a runtime repository (then versioned and restorable with it). Without it a repository is never touched.

- **Criteria** are `keep_last` per package, `older_than` since publish (or promotion in), `unused_for` since the last download, scoped by `packages` patterns. **Protections** keep npm dist-tags, versions promoted into the repository, named packages and named versions.
- **Units differ per format.** Retention deletes whole versions, with per-format rules, and it carries the attestations and SBOMs of deleted versions.
- **Access tracking** keeps the last download of each unit in a table of its own, separate from the content tables, so `unused_for` can work.
- **A run** is a cluster job (and `stowhouse retention` previews or runs one). Deletes are conditional (`Delete*If`) so a version republished meanwhile is not removed. Retention only deletes rows; bytes go later through GC. Every deletion is audited, and nothing is undoable.

## Quotas and usage (ADR 0044)

- **What is counted.** Usage is kept per repository in logical bytes and files: hosted files, OCI manifests and blob links, and a proxy's cached artifacts. Each row counts its full size even if another row shares the blob, so one repository's usage depends on that repository alone. Cached metadata is not counted. The counters are kept by statement-level triggers on the counted tables (migration 0020), and a reconcile job corrects drift.
- **Hosted repositories: a hard limit.** `quota.max_bytes` is allowed on hosted repositories of every format. A check before the body is read gives an early refusal, and the binding check is in the write's transaction: the usage trigger raises `SQ001` when a statement raised the total above the limit, and the write is refused with a message naming the quota. Nothing is written.
- **Proxies: a soft budget.** `cache.max_bytes` is allowed on proxies only. A cache fill is never refused. A retention run evicts the least recently used cached versions of a proxy over budget until usage is at most 90% of it.
- **Visibility.** Usage and limits are exposed through the admin API, the UI and metrics.

## Bundles: export and import for air-gapped use (ADR 0039)

A **bundle** is a tar of NDJSON record files and content-addressed blobs with a signed manifest last: the `stowhouse-bundle` marker, `records/<kind>/<part>.ndjson`, `blobs/sha256/<hex>`, `bundle.json` and `bundle.sig`.

- **One record format.** The NDJSON line format is defined separately from the tar so that [replication](../architecture/replication-and-ha.md) streams the same lines over HTTP.
- **Integrity and signing.** Every blob and record part is checked by digest, every referenced digest must be present and every blob must be referenced. The manifest is signed with Ed25519 (a list of signatures allows key rotation), with the key named by `--signing-key-env`, and import trusts a public key with `--trusted-key`.
- **Export** (`stowhouse export`) selects repositories and optionally configuration, cache or OSV data, and records the replication feed's head in the manifest, taken in a consistent snapshot. The bundle is written to a temporary file and then placed at its destination without ever replacing a file another writer installed meanwhile: a hard link first, then an atomic no-replace rename (`renameat2` `RENAME_NOREPLACE` on Linux, `renamex_np` `RENAME_EXCL` on macOS). Where neither works, export fails with a placement error and keeps the completed temporary bundle; `-force` still replaces deliberately (`cmd/stowhouse/bundle.go`, `noreplace_*.go`).
- **Import** (`stowhouse import`) verifies the whole file before any write, then applies it under a cluster lock while replicas keep serving, with `--on-conflict fail|skip|replace`. The file must be seekable. Imported content passes the target's publish policy and quota unless the operator says `--skip-publish-policy` or `--ignore-quota`. `stowhouse bundle` verifies and inspects a bundle.
- **GC treats import as a writer**: every blob put pins its digest and every import transaction guards its blob references, so imported blobs are protected exactly as uploaded ones are, and `gc.pin_ttl` bounds one batch rather than the whole import.
- **The M5 exit** includes an air-gap test (`test/e2e/airgap_test.go`) that exports a populated installation and imports it into a fresh one.

Related: [Deployment and Helm](deployment-and-helm.md), [Hosted and group repositories](../concepts/hosted-and-group-repositories.md).
