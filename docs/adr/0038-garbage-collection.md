# 0038 Blob listing and online garbage collection

Date: 2026-11-26
Status: Accepted. Amended 2026-12-15 by REPL-4: pins have an owner, and a
job releases its own (the amendment below). Extended by ADR 0080:
`gc check -verify` also reads the content. Extended by ADR 0121: during a
move between blob stores a run lists and deletes in both, checks the
ownership marker of each, and sessions also say which store they write to.
Amended by ADR 0137: deleted hosted content can be kept restorable in a
trash can, whose entries are blob references; the passages below that
said there is no trash now point there.

## Context

Blobs are content-addressed and shared (ADR 0004). One blob may back a
cached npm tarball, a hosted PyPI file, an OCI layer linked under three
image names and an upload chunk, all at once. Nothing deletes a blob
today. Hosted deletes, OCI manifest and blob deletes, expired upload
sessions, replaced cache documents and refused publishes all leave blobs
that no row refers to, so the store only grows. M5 asks for online garbage
collection (M5-GC-1). Retention (M5-RET-1, ADR 0040) and quotas
(M5-QUOTA-1) remove rows and rely on GC to reclaim the bytes.

Deleting data is the riskiest thing stowhouse does. A GC bug destroys
packages, and there is no undo. Three facts in the code make GC harder
than "delete what nothing references":

- **Writers store the blob before the row.** Every writer calls
  `blob.Store.Put` and only then commits the row that refers to it. In
  between, the blob is unreferenced, and the gap can be long. An upload
  session holds chunks for up to 24 hours (`uploadTTL`). A hosted publish
  stores the tarball, runs the publish-stage policy, and then commits.
- **Put deduplicates.** A `Put` of content already stored succeeds without
  writing anything. S3 checks `Exists` and skips the upload, so the
  object's `LastModified` stays at the time of the first write. FS renames
  over the old file, which happens to refresh its mtime. So a blob's age
  does not show whether a writer has just "stored" it. A writer can
  deduplicate against an old, unreferenced blob that a sweeper is about to
  delete, and then commit a row that points to nothing.
- **There is already an unsafe inline delete.**
  `oci.(*Handler).dropChunk` deletes a chunk that a PATCH stored but could
  not append, if `DigestReferenced` reports it unused. A concurrent PATCH
  or blob upload of the same bytes may have deduplicated against it and
  not yet committed its row.

The plan proposed a global epoch that writers read before Put and recheck
FOR SHARE at commit. That protocol is not safe. Counter-example: the
sweeper bumps the epoch to E+1, marks X `deleting`, and commits. A writer
then reads E+1, Puts X (a dedup hit), and commits its row while the epoch
is still E+1. Then the sweeper deletes X. The epoch did not move inside
the writer's window, so the writer never rechecked.

The blob store has no List operation. The metadata store has
`DigestReferenced`, a hand-written `EXISTS` union over seven columns, and
nothing fails when the next digest column is not added to it.

This revision follows an adversarial review of the first draft. The
review's findings, and the coordinator's decisions on the draft's open
questions, are written in below as predicates. Each predicate has a named
test that must exist before the implementation merges.

## Decision

### 1. The reference model

A blob is **live** if any of these holds:

1. a row in a registered reference column names it;
2. a live pin names it (section 2);
3. it is a static root. Today the only static root is the readiness probe
   blob (`server.probeDigest`): nothing references it, and `/readyz`
   Stats it.

GC deletes a blob only if none of these holds, the blob has been
**continuously** unreferenced for `gc.sweep_delay`, and its store mtime
is older than `gc.min_age`.

**Registered reference columns** (main and open PRs):

| Table.column | Type | Source | Notes |
|---|---|---|---|
| `documents.digest` | bytea, nullable | main 0001 | cached upstream metadata; also the OCI proxy's link rows (`upstream.Link`, m3/oci-3) |
| `artifacts.digest` | bytea | main 0001 | cached upstream artifacts; also OCI proxy blobs and manifests (`upstream.IndexDocument`, m3/oci-3) |
| `hosted_files.digest` | bytea | main 0007 | npm, PyPI and generic hosted files, and promoted copies (m4/promotion) |
| `oci_manifests.digest` | bytea | main 0008 | manifests are blobs |
| `oci_blob_links.digest` | bytea | main 0008 | configs and layers per image name; mounts |
| `oci_uploads.chunks` | bytea[] | main 0010 | chunks of open upload sessions; GIN index `oci_uploads_chunks` |
| `attestations.bundle_digest` | bytea | main 0009 | sigstore bundles (SIG-1; written by m4/sigstore-2 `provenance/upload.go`) |
| `sboms.document_digest` | bytea | PR #35, m4/sbom (`0015_sboms.sql`) | SBOM documents as received; indexed, with its `gc_guard_check` trigger in the same migration |
| `bundle_imports.manifest_digest`, `bundle_imports.signature_digest` | bytea | BUNDLE-2 (ADR 0039) | the verified `bundle.json` and `bundle.sig` an import stored; registered, with indexes, by the migration that adds them (REG-1 fails until then) |

**Digest columns that do not keep a blob alive.** Each is listed in code
with its reason:

| Table.column | Why it is not a blob reference |
|---|---|
| `hosted_files.sha1`, `hosted_files.sha512` | other hashes of the same file, whose blob is `digest` |
| `robot_tokens.sha256` | the hash of a token |
| `oci_manifests.subject` | the spec allows referrers to a missing subject; a subject manifest is kept by its own row |
| `oci_tags.digest` | names a manifest of the same image, which has an `oci_manifests` row; deleting the manifest deletes the tag in the same transaction |
| `oci_manifest_refs.parent`, `.child` | the children are also linked or held under the same name, which manifest PUT enforces (`MANIFEST_BLOB_UNKNOWN`) |
| `attestations.artifact_digest` (text) | the signed artifact's digest in its ecosystem's algorithm; its blob is kept by its own row |
| `sboms.artifact_digest` (#35) | the artifact the SBOM describes, kept by its own row |
| `promotions.files` (jsonb, m4/promotion) | audit copy; the copied `hosted_files` rows keep the blobs alive |

These open branches add no digest columns: m5/search, the
m3/workload-identity-runtime federation tables, m3/oci-3 (it has no
migration and uses `artifacts` and `documents`), m4/sigstore-2,
m4/licence, m4/wasm-plugins, m5/maven-1 and m5/apt-1.

**Registration happens in one place:** `internal/meta/blobrefs.go`. It
holds two lists:

- `BlobRefColumns`: table, column, and scalar or array;
- `NotBlobRefColumns`: each excluded column, with its reason.

`DigestReferenced` and every reference query in GC are generated from
`BlobRefColumns`. The memstore implements the same lists.

| Predicate | Test |
|---|---|
| **REG-1.** Every column in the schema that is `bytea` or `bytea[]`, or whose name contains `digest`, `sha` or `chunk`, is in exactly one list, and every list entry exists. | `TestBlobRefColumnsCoverSchema` (migrated Postgres) and `TestBlobRefMigrationsStatic` (parses the migration files, so it runs without Postgres) |
| **REG-2.** Every registered column has an index that leads with it (GIN for an array). | `TestBlobRefColumnsIndexed` |
| **REG-3.** For each registered column, a row written through the store's public method makes the digest live. | `TestConformanceBlobRefLive/<table>` (memstore and Postgres) |

A jsonb or text column that embeds digests cannot be found by type. For
those columns, review is the control: register the column, or list it
with a reason. When unsure, register it, because keeping a blob too long
costs only bytes.

### 2. The protocol: pins, a per-digest lock, conditional state

**Definitions.**

- **`L(d)`** is a transaction-scoped advisory lock on
  `lockKey("gc-digest", schema, hex(d))`. Writers take it **shared**
  (`pg_advisory_xact_lock_shared`). The sweeper takes it **exclusive**
  (`pg_try_advisory_xact_lock`) and skips a busy digest. A key collision
  costs only waiting. Writers never take it exclusive, and the sweeper
  never waits for it, so no deadlock is possible. A writer locks several
  digests in sorted order.
- **Clock.** Every time comparison in the protocol uses
  `clock_timestamp()` on the Postgres primary, never `now()`. `now()` is
  the time the transaction started, and a transaction can wait on `L(d)`
  long enough for that to matter.
- **Schema** (migration `00NN_gc.sql`; the number is taken at merge
  time):
  - `gc_pins(id bigint identity, digest, created_at, expires_at)`;
  - `gc_candidates(digest PK, size, mtime, marked_at, state, run_id, deadline)`,
    where `state` is `marked` or `deleting` and `deadline` is set only
    while `deleting`;
  - `gc_deleted(run_id, digest, size, state, attempted_at, deleted_at)`,
    indexed on `digest`. `state` is `attempted` (written in A, before
    any DELETE is sent) or `done` (set in B);
  - `gc_takeovers(digest, deadline, taken_at)`: a TP that took over an
    expired `deleting` row;
  - `gc_runs(...)`;
  - `gc_state(install_id, epoch, marker_written, enforce)`.

  ADR 0039 (bundles) also needs `install_id`, so whichever of GC-1 and
  BUNDLE-1 merges first creates `gc_state` with `install_id`, a random
  id generated by its migration. The other slice then adds its own
  columns with `ALTER TABLE` and never regenerates the id.

**Transaction shape (predicate TX-1).** In TP, R, M and A below:

- each lock is acquired in **its own statement**, before any read of
  protocol state or reference rows;
- that statement runs inside **one explicit transaction** that also holds
  the guarded write;
- reads come after the lock, so under READ COMMITTED each read takes a
  snapshot that includes every transaction that released the lock before.

Store methods that are single pool statements today are converted to
explicit transactions: `LinkOCIBlob`, the chunk append
(`AppendOCIUpload`), `PutArtifact`, `PutDocument`, `PutAttestation`,
`PutSBOM`, and any others the structural guard (G-5) finds.

| Predicate | Test |
|---|---|
| **TX-1.** Lock statement first, in an explicit transaction, before any read; no guarded write outside a transaction. | `TestGCSQLLockFirst`, a static test on the SQL text of every guarded function, plus `TestPGInterleave/*` |

**TP: the pin, taken inside Put.** The blob backends gain a pre-commit
hook. In FS it runs after the temporary file is hashed and before the
rename. In S3 it runs after the spool file is hashed and before `Exists`
or the upload. It is wired once with `SetPinner` (`blob.PinnerSetter`), so every `Put`
pins and returns the pin's id in `Info.Pin`. In one transaction:

1. `L(d)` shared.
2. Read the candidate row for `d`, whether `d` is in `gc_deleted`, and
   `clock_timestamp()`.
3. Then one of three branches:
   - **No row, or `marked`:** run `DELETE FROM gc_candidates WHERE digest=$d
     AND state='marked'` (to keep the continuity of P-5), insert the pin
     (`expires_at = clock_timestamp() + pin_ttl`), and commit. Continue
     with the Put. If `d` is in `gc_deleted`, the Put is **forced**: it
     skips `Exists` and uploads.
   - **`deleting`, deadline not yet passed:** roll back, wait with
     backoff (bounded by the request context), and retry TP.
   - **`deleting`, deadline passed:** run `DELETE ... WHERE digest=$d AND
     state='deleting' AND deadline=$seen`, insert a `gc_takeovers` row,
     insert the pin, commit, and do a forced Put.

**`meta.PinBlob`: TP without a Put.** TP is exported as
`meta.PinBlob(ctx, d) (pin PinID, force bool, err error)`. It is for
callers that pin a digest without storing it, namely bundle export and
import (ADR 0039).

- **Equivalence to a Put's pin.** A pin from PinBlob, followed by a Stat
  that finds the blob, is as good as a Put's pin. The TP ran after any
  delete of `d` had completed (it waits out `deleting`), and nothing can
  sweep `d` while the pin lives. Its id passes R as the writer's own pin.
- **The force flag.** When `force` is true (`d` is in `gc_deleted`, or
  its `deleting` row expired), the caller must not trust a Stat (P-8):
  - import must `Put` the bytes from the bundle, forced;
  - export must rely on `Get`'s digest check, failing the export if the
    blob is gone.

Test: `TestPinBlobForceFlag`, `TestPinBlobThenStatEquivalentToPut`.

**R: the guard in every reference-adding transaction.** Each store write
method that inserts or updates a registered column calls
`guardBlobRefs(tx, refs...)` before its own writes. Each ref is a digest
plus the writer's **own pin id** (from `Info.Pin`), or plus "existing"
when no Put happened. For each `d`:

1. `L(d)` shared, in its own statement.
2. Fail with `ErrBlobUnpinned` if `d` has a `deleting` row.
3. Pass if **the writer's own pin** exists (`id = $pin AND digest = $d AND
   expires_at > clock_timestamp()`), or, for "existing", if a committed
   row in a registered column references `d`. Another writer's pin never
   counts.
4. Run `DELETE FROM gc_candidates WHERE digest=$d AND state='marked'`
   (continuity, P-5).
5. Append the digests' hex to the transaction-local setting
   `stowhouse.gc_guard` (`set_config(..., true)`, the `SET LOCAL` form),
   which the enforcement trigger reads (E-1).
6. Return a `blobguard.Token`. The token is bound to this `pgx.Tx` and
   to exactly the digests it covers. The insert helpers (G-5) refuse a
   token from another transaction, one whose transaction has ended, or a
   digest it does not cover.

**Fail-closed enforcement in the database (E-1).** Every registered
column has a `BEFORE INSERT OR UPDATE OF <column>` trigger,
`gc_guard_check('<column>')`. While `gc_state.enforce` is false, the
trigger returns at once. Once it is true, the trigger raises SQLSTATE
`SG001` for any digest value new to the row (for an array, the elements
not in `OLD`) whose hex is not listed in
`current_setting('stowhouse.gc_guard', true)`.

- **What it catches.** A binary from before this release, or a code path
  that bypasses the guard, cannot add a blob reference once GC has ever
  deleted. Such a writer fails closed instead of risking a dangling
  reference.
- **When it switches on.** `enforce` is set by the preflight of the first
  delete run, in its own transaction, before anything is deleted, so old
  binaries keep working until delete mode is first used. That run then
  waits, up to `gc.enforce_drain_timeout` (2m), until `pg_stat_activity`
  shows no transaction in the database (other than its own session) that
  began before the switch committed; on timeout it fails without
  deleting, and enforcement stays on for the next run.
- **Pooling.** The setting is transaction-local, so the trigger works
  through PgBouncer in transaction mode.
- **No SQL lock key is needed.** The trigger checks that the guard ran in
  this transaction, and the guard took `L(d)`.
- **Rolling back** to an older binary after a delete run therefore
  requires `stowhouse gc reset-enforce`, which is audited and refuses
  while a run holds the lock. Operations.md says to set `mode: dry-run`
  and reset enforcement before any rollback.

**Delete mode needs the binary's own schema (E-2).** A delete run refuses
unless `MAX(schema_migrations.version)` equals the binary's latest
migration. It checks this in preflight and again before each sweep batch.
A newer schema can mean a newer binary that registers a column this one
does not know. An older schema is not this binary's.

| Predicate | Test |
|---|---|
| **E-1.** With `enforce` on, an insert or update of a registered column without the guard's setting for that digest fails; with it off, or with the setting, it succeeds. Every registered column has the trigger. | `TestGuardTriggerRejectsUnguardedWrite`, `TestGuardTriggerOffUntilEnforced`, `TestBlobRefColumnsHaveGuardTrigger` (Postgres) |
| **E-2.** Delete refuses on any schema version mismatch, in preflight and per batch. | `TestDeleteRefusedOnSchemaMismatch` |
| **G-6.** A token is bound to its transaction and its digests. | `TestTokenBoundToTx`, `TestTokenRejectsUncoveredDigest`, `TestTokenRejectsEndedTx` |

**M: mark.** For each page of listed digests that are old enough:

1. In one transaction: `SELECT k, pg_try_advisory_xact_lock(k) FROM
   unnest($keys)` as its own statement. Busy digests are dropped. One
   transaction locks at most 200 digests (`markLockBatch`), well inside
   Postgres's default lock table (`max_locks_per_transaction` 64 times
   `max_connections`, shared). Operations.md says so, and how to raise
   it if mark batches fail with `out of shared memory`.
2. Then `INSERT INTO gc_candidates ... SELECT ... WHERE NOT EXISTS
   (registered reference) AND NOT EXISTS (live pin) ON CONFLICT (digest)
   DO NOTHING`.
3. Commit.

Holding the locks makes the mark atomic with respect to every guard. A
reference that commits after the mark deletes the `marked` row.

**A: transaction A, the decision to delete.**

1. **Before the lock and before transaction A** (defence only), Stat
   `d`. If its mtime is not older than `min_age` (measured against the
   run's start time on the Postgres clock), skip it. If it is missing,
   drop a `marked` row conditionally (`DELETE ... WHERE state='marked'
   AND marked_at=$seen`): there is nothing to delete, and removing a
   candidate never deletes anything.
2. Record `t0`, the app's monotonic clock, **before `BEGIN`**.
3. In one transaction:
   - if synchronous standbys exist, `SET LOCAL synchronous_commit =
     remote_apply` (P-7);
   - try `L(d)` exclusive in its own statement, and skip `d` if busy;
   - read the row, and check that `d` is not a static root, has no
     registered reference, and has no live pin;
   - check its state: either `marked` with
     `marked_at <= clock_timestamp() - sweep_delay`, or `deleting` with
     `deadline < clock_timestamp()`.
4. **If any check fails,** delete the row conditionally and commit:
   `DELETE ... WHERE digest=$d AND state='marked' AND marked_at=$seen`,
   or for an expired `deleting` row, `... AND state='deleting' AND
   deadline=$seen`.
5. **If all checks pass,** insert `gc_deleted(run, d, size,
   state='attempted', attempted_at=clock_timestamp())`, so the digest is
   recorded durably before any DELETE is sent. Then, as the last
   statement before `COMMIT`, run `UPDATE gc_candidates SET
   state='deleting', run_id=$run, deadline=clock_timestamp() +
   delete_fence WHERE digest=$d AND <the state and timestamp just read>
   RETURNING deadline`. It must affect exactly one row.

**Delete.** The Delete's context deadline is
`t0 + delete_fence - fence_margin`. Because `t0` precedes `BEGIN`, which
precedes the database's `clock_timestamp()` in the UPDATE, this local
deadline falls at least `fence_margin` before the database deadline, even
if the app runs its own clock slow by up to the margin over one fence.
`fence_margin` defaults to 10 minutes. **Before every DELETE attempt,
including each retry inside the S3 retry loop**, the store checks that
the remaining time exceeds one attempt's bound (the request header
timeout plus its send time). If not, it stops and leaves the row
`deleting`. `withRetries` gains this check through the context.

**B: record the delete.** After Delete returns success, in one
transaction:

- `UPDATE gc_deleted SET state='done', deleted_at=clock_timestamp()`
  for this run and digest;
- `DELETE FROM gc_candidates WHERE digest=$d AND state='deleting' AND
  run_id=$run AND deadline=$deadline`.

If Delete fails or its outcome is unknown, the row stays `deleting`. Only
an A after its deadline touches it again (P-3).

**Predicates and their tests:**

| Predicate | Test |
|---|---|
| **P-1. Fence.** No blob DELETE request is sent at or after `deadline - fence_margin` measured from `t0`; every attempt rechecks. Stat and mtime run before the lock and before A. | `TestSweepDeleteDeadlineFromBeforeBegin`, `TestSweepDeleteRechecksEachRetry`, `TestSweepStatBeforeLock` |
| **P-2. One clock, own pin.** TP, R and A compare only against `clock_timestamp()`. R accepts only the writer's own live pin, or an existing committed reference. | `TestGCSQLUsesClockTimestamp` (static: no `now()` in GC SQL), `TestGuardRejectsForeignPin`, `TestGuardRejectsExpiredOwnPin`, `TestGuardAcceptsExistingRef` |
| **P-3. Conditional writes.** A's failure branch only deletes `WHERE state='marked'` with the `marked_at` it read. B deletes only `WHERE run_id=$ AND deadline=$`. Mark is `INSERT ... ON CONFLICT DO NOTHING`. A `deleting` row is touched (by A or TP) only after its deadline, and conditionally on that deadline. | `TestInterleaveAFailVsMark`, `TestInterleaveBVsTakeover`, `TestInterleaveMarkVsMark`, `TestInterleaveDeletingBeforeDeadlineUntouched`, `TestInterleaveTPAfterDeadline` |
| **P-4. Lock first** (TX-1 above). | `TestGCSQLLockFirst`, `TestPGInterleave/*` |
| **P-5. Continuity.** A `marked` row with `marked_at = m` exists only if `d` has had no reference and no pin since `m`. M holds `L(d)` exclusive while inserting. TP and R delete the `marked` row under `L(d)` shared. | `TestInterleaveGuardVsMark`, `TestInterleavePinVsMark`, `TestPropertyContinuity` |
| **P-6. Epoch marker** (section 5). | `TestMarkerEpochCloneRefused`, `TestMarkerVanishedRefused`, `TestMarkerReadBackMismatchRefused` |
| **P-7. Durable decision.** With synchronous standbys configured, A commits with `synchronous_commit = remote_apply`. | `TestSweepRemoteApplyWhenSyncStandbys` (Postgres) |
| **P-8. Forced re-upload.** TP forces the upload when `d` is in `gc_deleted` (either state) or its `deleting` row expired. | `TestPinForcesAfterGCDeleted`, `TestPinForcesAfterExpiredDeleting` (the fake S3 lies about `Exists` after delete) |
| **P-10. Durable record before delete.** The `attempted` row commits in A, before Delete. A takeover writes `gc_takeovers`. A missing blob drops its `marked` row conditionally. | `TestDeletedRecordedBeforeDelete`, `TestTakeoverRecorded`, `TestSweepDropsMarkedMissingBlob` |
| **P-9. No unguarded replica.** Delete mode refuses while any stowhouse session lacks the guard tag (section 5). | `TestDeleteRefusedWithUntaggedSession` (Postgres) |
| **G-5. The guard is structural.** Every insert or update of a registered column goes through a helper that requires a `blobguard.Token`. | `TestRegisteredWritesUseHelpers` (static: no SQL literal outside `blobguard_helpers.go` writes a registered table) and compile-time use of the token |

**Proof that the race is closed.** Claim: when a transaction T commits a
row referencing `d`, `d` is present in the store, and it stays present
while any row references it.

T holds `L(d)` shared from its guard to its commit. Every A holds `L(d)`
exclusive. These intervals never overlap, and each of them reads after
its lock (TX-1).

- **Case 1: some A for `d` committed `deleting` before T's guard.**
  - If the row is still `deleting` at T's guard, R2 rejects T.
  - Otherwise the row was removed by that sweep's B (the Delete
    returned) or by a TP after the deadline.
  - If T passed with **its own pin**: the pin's TP ran under `L(d)`. If
    that TP ran before A, A would have seen the pin. The pin is live at
    T's guard, which comes after A, so it was live at A's read (one
    clock, P-2), and A would not have deleted. So the TP ran after A.
    The TP saw `deleting`: it either waited until B (by then `d` is in
    `gc_deleted`) or went past the deadline. Either way its Put was
    **forced** (P-8) and uploaded after the delete finished, or after the
    last moment a delete could land (P-1). So `d` is present.
  - If T passed with an **existing reference R**: R committed after A,
    because A saw none. R's own guard therefore ran after A's commit,
    and not while the row was `deleting` (R2). By induction on commit
    order, `d` was present when R committed, and no later delete of `d`
    could pass A while R existed.
- **Case 2: T's guard comes before every later A for `d`.** Each later A
  locks after T commits, sees T's row (P-4), and refuses. It also cannot
  find the `marked` row old enough, because T's guard deleted it (P-5).
- **A delete in flight.** It belongs to an A that committed before it,
  and until B or the deadline, every new pin and reference waits or is
  refused (Case 1).

**Environmental assumptions.** These are requirements for delete mode,
not properties stowhouse proves:

1. **The fence.** A DELETE request is not sent after its local deadline
   (P-1). The residual risk is a sweeper process frozen for longer than
   `fence_margin` between the per-attempt check and the send (a VM pause,
   SIGSTOP), which then resumes after the database deadline and sends a
   stale DELETE. The default fence is 1h with a 10-minute margin. This
   risk is mitigated by the **post-delete check** (section 4) after every
   delete run, which alerts on any dangling reference.
2. **Read-after-write and read-after-delete consistency** of the blob
   store for a single key. AWS S3, MinIO and the FS backend provide it.
   P-8 reduces reliance on it for digests GC itself deleted.
   **Multi-site or replicated buckets** (cross-region replication,
   active-active MinIO sites) are **unsupported in delete mode**.
3. **Zero-data-loss failover for transaction A.** P-7 covers synchronous
   replication. Without synchronous standbys, delete mode requires that
   failover never loses committed transactions. Losing A would let a
   writer deduplicate against a blob being deleted. Operations.md states
   this.
4. **Clocks.** The Postgres clock decides. The app refuses to run GC if
   its clock differs from `clock_timestamp()` by more than 1 minute, and
   a failover target must be NTP-synced.

The **mtime check** (`min_age`, default 24h, at least 1h) is defence in
depth against a code path that skips TP or R by mistake.

**Every writer path.**

On main:

| # | Path | Put/pin | Reference transaction |
|---|---|---|---|
| 1 | upstream artifact cache (`upstream/artifact.go`) | yes | `PutArtifact` with own pin |
| 2 | upstream document cache (`upstream/document.go`) | yes | `PutDocument` with own pin (existing reference if the content is unchanged) |
| 3 | hosted npm, PyPI and generic: `Upload`, then policy, then `Publish` | yes | publish transaction, own pin per file; a refused publish leaves an unreferenced blob |
| 4 | OCI monolithic upload | yes | `LinkOCIBlob` with own pin |
| 5 | OCI chunk `PATCH` | yes | chunk append with own pin; the session row then references the chunk |
| 6 | OCI final `PUT` with chunks | yes (assembled blob) | `LinkOCIBlob` with own pin; the chunks stay referenced by the claimed session while being read |
| 7 | OCI final `PUT` of a single streamed chunk | no | `LinkOCIBlob` with an existing reference (session `chunks`) |
| 8 | OCI manifest `PUT` | yes | `PutOCIManifest` with own pin |
| 9 | OCI cross-repository mount | no | `LinkOCIBlob` with an existing reference; `ErrBlobUnpinned` makes `mountBlob` return false ("cannot mount", so the client uploads), not `FailUpload` as today |

In open PRs:

| # | Path | Put/pin | Reference transaction |
|---|---|---|---|
| 10 | `upstream.IndexDocument` (m3/oci-3 `seen.go`): indexes an already cached document as an artifact | no | `PutArtifact` with an existing reference (the document row); if the document was refreshed away, retryable |
| 11 | `upstream.Link` (m3/oci-3 `seen.go`): a document row pointing at already fetched content | no | `PutDocument` with an existing reference |
| 12 | attestation upload (m4/sigstore-2 `provenance/upload.go`) | yes | `PutAttestation` with own pin |
| 13 | SBOM ingest (#35 `sbom/store.go`: upload, and attestation predicates through the same `Ingest`) | yes | `PutSBOM` with own pin (`SBOM.Pin` from the document's `Put`); guard first in its transaction, before the per-version lock |
| 14 | promotion copy and move (m4/promotion) | no | the guard runs first on the digests the promotion expects, each with an existing reference (the source rows), and holds `L(d)` while a move deletes them; a refusal means the source no longer holds that file, so it is `ErrSourceChanged` (409, retry) |

In the future:

| # | Path | Put/pin | Reference transaction |
|---|---|---|---|
| 15 | bundle import (ADR 0039) | `meta.PinBlob`, then Stat; `Put` (forced if `force`) when the blob is missing or `force` is set | import methods through the guard with the PinBlob or Put pin |
| 16 | bundle export (ADR 0039) | `meta.PinBlob` per batch before reading (a read, not a reference; it keeps a snapshot's blobs from being swept mid-export) | none |
| 17 | replication | as import | through the guard |

Paths that only remove references need nothing.

**Changes to OCI-2 code (approved):**

- `dropChunk` is removed;
- `DeleteExpiredOCIUploads` skips sessions with `claimed_until > now`;
- `mountBlob` falls back on `ErrBlobUnpinned`.

### 3. One sweeper at a time

A run holds `meta.LockBlobGC` (`"blob-gc"`) through
`meta.TryLockContext`. Its context is cancelled with `ErrLockLost` when
the session dies, and the Delete deadline (P-1) is derived from that
context as well. The lock only prevents wasted work. Safety comes from P-1
to P-5: two overlapping sweepers cannot both move a row, because every
state change is conditional on the state they read.

The sweeper can die at any step:

- **During mark:** the next run continues.
- **After A and before or during Delete:** the row stays `deleting`.
  Writers of `d` wait until the deadline (up to 1h, for that one digest
  only), then force an upload. The next run handles rows past their
  deadline through A.
- **After Delete and before B:** the same, and the next Delete is a no-op.

Expired pins are purged hourly under `meta.LockBlobPinGC`, even when GC
is disabled, because pins are always written.

**Amendment: releasing pins early (REPL-4, 2026-12-15).** A pin used to
end only by expiring, so a job that pinned many blobs (replication, bundle
import and export) kept every one out of reach for `pin_ttl` after its
references had committed, including blobs its next batch superseded.
`gc_pins` gains `owner text NOT NULL DEFAULT ''` (an additive migration:
the previous release inserts ownerless pins). The owner rides on the
context (`meta.WithPinOwner`), so a pinning blob store's Put pins carry it
too. `BlobGC.ReleasePins(owner)` deletes every pin of a non-empty owner;
ownerless pins (client writes) are never released. The release takes no
lock: deleting a pin lets M and A see only what they would see once it
expired, so P-1 to P-9 are unchanged. A caller releases only pins whose
references have committed, or that guarded only reads; one that releases
too early makes its own write fail R (`ErrBlobUnpinned`), never a
dangling reference. The puller releases a page's pins
(`replication:<repo>`) after its cursor commits, first pinning the blobs
of the records it refused under its own retry owner, released once the
retry list is empty; import releases `import:<bundle id>` after each
committed batch and when it returns; export releases `export:<bundle id>`
when it returns. `DELETE /api/v1/gc/pins?owner=` releases the pins a
stopped job left behind. Test: `TestReleasePins` (both stores),
`TestGCAfterRoundFreesSuperseded`.

### 4. Listing, the run and the dry run

**`blob.Store.List(ctx, after Digest, limit int) ([]Info, error)`**
returns blobs in ascending digest order, strictly after `after` (the zero
`Digest` means from the start), at most `limit` of them (1 to 1000).
`Info` gains `ModTime` and `Pin`.

- **FS** walks the `sha256/<xx>/` shards in order and skips any name that
  is not 64 lowercase hex digits; it never walks `tmp/`.
- **S3** uses `ListObjectsV2` with `prefix=<prefix>sha256/`,
  `start-after=key(after)` and `max-keys=limit`, parsed in `s3xml.go`.
  Keys that do not fit the layout are skipped.

GC needs `s3:ListBucket` and `s3:DeleteObject`. A listing never decides a
delete on its own: a stale listing only delays collection, and a listed
blob that is already gone makes Delete a no-op.

**A run** does these steps, in order:

1. Preflight checks:
   - the clock check (assumption 4);
   - the session check (P-9);
   - the epoch marker (P-6);
   - for delete mode, the mode must have been requested explicitly
     (below).
2. Sweep:
   - count the rows eligible for A now (`marked` past `sweep_delay`, and
     `deleting` past the deadline);
   - apply the brake to that count;
   - run A, Delete and B over them in batches of `gc.batch` (500).
3. Purge expired pins.
4. Mark the listed blobs (M) that are older than `min_age` and not roots.
5. **Post-delete check.** For every digest in `gc_deleted` (`attempted`
   or `done`) or `gc_takeovers` within `history` that a registered
   column now references, Stat it. Any
   missing one is a **dangling reference**: it raises
   `stowhouse_blob_gc_dangling`, logs at error level, writes an audit
   event, and blocks further delete runs until an operator clears it.
6. Record the run.

**Timing.** A blob is deleted no earlier than `sweep_delay` (default 7d)
after its last reference was removed. Usually it is deleted within
`sweep_delay` plus two `interval`s: the run that marks it, then the first
run after the delay. `sweep_delay` is validated to be at least `min_age`.
**For content that is not in the trash can (ADR 0137) this window is the
only undo.** Until the sweep, restoring the deleted
rows (from a database backup, by re-promoting, or by re-publishing)
brings the content back intact.

**Safety brake, counted at sweep time.**

- A run refuses to delete if the eligible count exceeds
  `max_delete_fraction` (0.25) of the blobs the last completed listing
  saw, or if `max_delete_bytes` is set and exceeded.
- It also refuses if deletes over the trailing `brake_window` (7d, from
  `gc_deleted`) plus this run would exceed `max_window_fraction` (0.40).
- A refused run is recorded and raises `stowhouse_blob_gc_brake_total`.
- The only override is `--force=<N>` (API: `"force": N`), where N must
  equal the eligible count that a dry run just reported. Any other N is
  refused.

**Dry run is the default everywhere.**

- `stowhouse gc` and `POST /api/v1/gc/runs` default to dry run.
- Deleting requires `stowhouse gc --delete` or `{"mode": "delete"}`, and
  `gc.mode: delete` for scheduled runs.
- A dry run may write `marked` rows and `gc_runs`. It never deletes a
  blob, never writes a pin, and never touches a `deleting` row.
- Its report gives:
  - listed blobs and bytes;
  - the eligible-now count, which is the N for `--force`;
  - new marks;
  - bytes that would be freed;
  - blobs skipped as young, as roots, or as busy;
  - the brake fractions;
  - an NDJSON list of digests, written to `--report`.
- `stowhouse gc explain <digest>` shows each reference, pin, root and
  candidate state for one digest.

The dry run guards against configuration mistakes (a wrong schema,
bucket or prefix, or a store shared by two installations) and against a
reference column that review missed. It cannot guard against a protocol
bug: that is the job of the predicates and their tests.

**`stowhouse gc check`** is the full scan for dangling references: one
Stat per referenced digest, run on demand. **It must be run, clean,
before delete mode is first enabled.** A clean scan clears the block of
step 5, but only the one that was there when the scan began:
`gc_state.dangling_seq` counts the times the block is set, the scan reads
it before it lists anything, and it clears on that count alone. A block
set while the scan ran is a finding the scan may have passed too early to
see, so it stays and the scan fails.

| Predicate | Test |
|---|---|
| **B-1.** The brake uses the sweep-time eligible count and the window total; `--force` must equal the dry run's count. | `TestBrakeAtSweepTime`, `TestBrakeWindow`, `TestForceMustMatchCount` |
| **B-2.** A dry run deletes no blob, writes no pin, and touches no `deleting` row; delete requires an explicit mode. | `TestDryRunDeletesNothing`, `TestCLIDeleteRequiresFlag`, `TestAPIDeleteRequiresMode` |
| **B-3.** The post-delete check runs after every delete run, covers attempted, done and takeover digests over the whole history window, and blocks on a hit. Only a scan that began after the block was set clears it. | `TestPostDeleteCheckBlocksOnDangling`, `TestPostDeleteCheckCoversAttemptedAndTakeovers`, `TestCheckKeepsBlockSetWhileItRan`, `TestVerifyKeepsBlockSetWhileItRan` |
| **L-1.** List paging is correct and skips junk on FS and on the fake S3. | `TestFSList*`, `TestS3List*` |

### 5. Operations

**Configuration** (a new `gc:` block, file only, applied on restart):

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | scheduled runs |
| `mode` | `dry-run` | `dry-run` or `delete` |
| `interval` | `24h` | time between runs |
| `min_age` | `24h` | at least 1h |
| `sweep_delay` | `168h` | continuously unreferenced time; at least `min_age` |
| `pin_ttl` | `24h` | pin lifetime |
| `delete_fence` | `1h` | lifetime of a `deleting` row |
| `fence_margin` | `10m` | at most half of `delete_fence` |
| `batch` | `500` | candidates per sweep batch |
| `max_delete_fraction` | `0.25` | brake, per run |
| `max_delete_bytes` | unset | brake, per run |
| `max_window_fraction` | `0.40` | brake, over the window |
| `brake_window` | `168h` | window for the cumulative brake |
| `history` | `720h` | retention of `gc_runs` and `gc_deleted` |
| `enforce_drain_timeout` | `2m` | first delete run: wait for transactions older than enforcement |

**Admin interface:**

- `stowhouse gc [--delete] [--force=N] [--report f]` runs in-process
  under the lock. It exits with status 3 if another replica holds it.
- `POST /api/v1/gc/runs` (admin scope; `mode`, `force`) runs
  asynchronously and answers 409 while a run is in progress.
- `GET /api/v1/gc/runs` and `GET /api/v1/gc/runs/{id}` return the
  reports.
- `stowhouse gc explain` and `stowhouse gc check`, as above.

**Metrics:**

- `stowhouse_blob_gc_runs_total{mode,result}`;
- `..._last_success_timestamp_seconds`;
- `..._run_duration_seconds`;
- `..._listed_blobs` and `..._listed_bytes`;
- `..._candidates`;
- `..._deleted_blobs_total` and `..._deleted_bytes_total`;
- `..._skipped_total{reason}`, where the reason is `referenced`,
  `pinned`, `young`, `busy`, `root`, `deleting` or `deadline`;
- `..._brake_total`;
- `..._dangling` (alert on any non-zero value);
- `..._pins`;
- `..._put_waits_total`.

**Audit:**

- one audit event per run (action `blob-gc`, the principal or `system`,
  the mode and counts, and `force`);
- every deleted digest recorded in `gc_deleted` and logged;
- dangling references audited.

**Ownership marker with an epoch (P-6).** The marker object is
`<prefix>stowhouse-gc-owner` (FS: `<root>/gc-owner`). It sits outside
`sha256/`, so List never sees it. It holds `{install_id, epoch,
system_identifier, database_oid, schema}`: the cluster's
`pg_control_system().system_identifier`, the current database's oid, and
the store's schema. Before each delete run, GC:

1. reads the marker;
2. refuses, and raises an alert, if:
   - the marker names another `install_id`, `system_identifier`,
     `database_oid` or schema (a different cluster, a logical restore into
     a new database, or another installation). This refuses until an
     operator runs `stowhouse gc reset-marker`;
   - the marker's epoch is greater than `gc_state.epoch` (the database is
     older than the store: a clone or a point-in-time restore);
   - `gc_state.marker_written` is true but the marker is missing;
3. increments `gc_state.epoch` and commits;
4. writes the marker with the new epoch, then reads it back, and refuses
   if the read-back does not match.

A crash between steps 3 and 4 leaves the database ahead of the marker,
which is allowed.

**Residual risk:** a physical base-backup clone (`pg_basebackup`, a
storage snapshot) keeps the `system_identifier`, the oid and the epoch.
If such a clone is started against the same bucket while the original
also runs, the marker cannot tell them apart until one of them writes a
newer epoch. Operations.md says never to point a clone at the original's
blob store in delete mode.

**Untagged replicas (P-9).** This release always sets
`application_name = 'stowhouse/<version>/gc-guard'`, overriding any
`application_name` set in the connection string; operations.md says so.
Delete mode refuses to run (in preflight and again before each sweep
batch, as an early warning ahead of E-1's trigger) while
`pg_stat_activity` for the current
database shows a session whose `application_name` starts with
`stowhouse` but lacks that tag. That is a replica of an older release,
which neither pins nor guards. E-1's trigger is the fail-closed
backstop for a session this check cannot see, such as an older binary
whose connection string set a different `application_name`. The rollout
rule follows:

1. finish the rollout;
2. run `gc check`;
3. dry-run;
4. then switch to delete mode.

The check needs the role to see other sessions' `application_name`. That
is the default for the same role; with different roles it needs
`pg_read_all_stats`. A refusal caused by another installation in the same
database fails safe.

**Switching to delete mode restarts the marks.** Dry runs write `marked`
rows, but while enforcement is off a writer without the guard may have
referenced a marked digest without removing its row, so those marks do
not prove continuity (P-5). The first delete run therefore drops every
`marked` row before it switches enforcement on, and deletes nothing; blobs
are first deleted `sweep_delay` later. In that order a run that fails
between the two leaves enforcement off, and the next one drops the marks
again (`TestFirstEnforceFailureStartsOver`); the run's lock keeps new
marks out meanwhile. Operations.md says so.

**Connection pooling.** Every protocol lock is transaction-scoped inside
an explicit transaction (TX-1), so writers may connect through PgBouncer
in **transaction** pooling mode. The sweeper's session lock
(`LockBlobGC`, ADR 0028) needs a real session: it connects directly or in
session mode. **Statement pooling is unsupported.**

**GC-1 itself undoes nothing.** A delete in a hosted repository can keep
what it removed in the trash can of ADR 0137 (off by default), whose
entries are blob references that a run honours like any other; restoring
from there is the first recovery. For everything else, recovery depends
on the content:

- **Within `sweep_delay`:** restore the rows; the blobs are still there.
- **Proxy-cached content** returns from upstream after its stale row is
  deleted.
- **Hosted, OCI, attestation and SBOM content** that was not in the
  trash can is lost unless the platform kept a copy. Operations.md recommends:
  - **S3 bucket versioning**, with noncurrent versions expiring after N
    days, or **filesystem snapshots**;
  - restoring exactly the keys in `gc_deleted`, then running
    `stowhouse gc check`.
- **After a database point-in-time restore,** the epoch marker blocks
  delete runs. Run `gc check` and restore any dangling digests from bucket
  versions before clearing the block (`stowhouse gc reset-marker`, which
  is audited).

### Considered and rejected

- **An mtime grace period alone.** S3 deduplication does not refresh
  `LastModified`.
- **A global epoch.** The counter-example is in Context. It also makes
  every writer contend on one row.
- **A generation marker per blob.** It needs a write to the blob store on
  every dedup.
- **Deleting by S3 `versionId`.** On a versioned bucket, deleting a
  specific version would make a late DELETE harmless to a re-upload,
  which is a new version, and so would close the fence residual. But it
  removes that version permanently, which destroys the recovery that
  bucket versioning provides for a mistaken delete. Recovery wins in v1.
  The trash can of ADR 0137 keeps deleted rows, not deleted blobs, and
  does not change this.
- **A trash prefix in the blob store.** A copy on S3 doubles the request
  cost. ADR 0137 keeps deleted hosted content restorable without copying
  a byte: it keeps the rows, and with them the blobs. Versioning and
  snapshots remain the recovery outside stowhouse's failure domain.
- **A replica heartbeat table.** Old replicas do not write to it;
  `pg_stat_activity` and the `application_name` tag see every session.
- **A trigger that takes `L(d)` or checks the pin itself.** That needs
  a lock key computable in SQL and the pin id passed in. The adopted
  trigger (E-1) checks only that the guard ran for the digest in this
  transaction, which is enough to fail closed. It needs neither.

## Consequences

- Blobs are reclaimed online. Retention and quotas can delete rows and
  rely on the bytes following within `sweep_delay` plus two intervals.
- Each `Put` costs one short extra transaction. Each reference-adding
  transaction costs one shared lock and one indexed lookup per digest.
- Several single-statement store writes become explicit transactions.
- Writers wait for the sweeper only while it holds one digest's exclusive
  lock, which never spans blob I/O. After a sweeper dies mid-delete, they
  wait up to `delete_fence` (1h) for that digest only.
- `meta.ErrBlobUnpinned` is a new, rare error: HTTP 503 with
  `Retry-After`, or "cannot mount" for an OCI mount.
- Write structs carry the pin id from `Info.Pin` to the store, and tests
  that insert rows without a Put use `testutil.PinBlob`.
- A new digest column fails CI until it is classified.
- Delete mode has explicit platform requirements:
  - single-key read-after-delete consistency, and no multi-site buckets;
  - zero-data-loss failover, or synchronous standbys;
  - NTP-synced clocks;
  - no statement pooling;
  - visibility of `pg_stat_activity`.
- The one residual risk that cannot be designed away is a sweeper frozen
  longer than `fence_margin` just before sending a DELETE. Every delete
  run's post-delete check detects it.
- Required tests: every predicate's named test above, plus:
  - an exhaustive interleaving test of one writer (Put-new, Put-dedup,
    existing reference, after-deadline) against one sweeper (M, A,
    Delete, B, death at each step), on the memstore and Postgres;
  - a randomized property test whose invariant is that every committed
    reference's blob exists.

## Amendment: a Put over an object of another size (2026-12-19)

"Put deduplicates" has one exception in S3 (issue #279, ADR 0021's
amendment of the same date). The existence check is a `HeadObject`, which
also gives the stored object's size. When that is not the size of the
content just hashed to the digest, the object is damaged, and the `Put`
uploads the content over it instead of skipping the upload. Nothing else
changes: TP runs before the check as before, a forced `Put` still skips
it, and the upload is the same atomic `PutObject` or multipart upload as
a first write, so the invariants and the P-table hold as they do for a
first write. The repaired object's `LastModified` is the time of the
repair.
