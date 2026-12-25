# 0040 Retention policies

Date: 2026-11-26
Status: Accepted (implemented; see "Implementation notes" for where the
implementation differs from the text below). Amended by ADR 0137: what
retention deletes from a hosted repository can go to a trash can and be
restored (section 7). Builds on ADR 0018 (hosted repositories), ADR 0021 (OCI),
ADR 0025 (attestations), ADR 0035 (promotion) and ADR 0038 (blob garbage
collection).

## Context

Nothing in stowhouse deletes content unless a person asks for it. A proxy
caches every artifact a client ever fetched, a staging repository keeps
every CI build, and an OCI repository keeps every pushed image and every
untagged manifest that a moved tag left behind. M5 asks for retention
(M5-RET-1): rules per repository that delete old content without a person
doing it by hand. Quotas (M5-QUOTA-1) build on it, because a proxy that is
over its budget evicts through retention.

ADR 0038 splits deletion in two. Retention, quotas and the delete APIs
remove **rows**. Blob GC then frees the **bytes** that no row refers to any
more. Removing a reference needs nothing from the GC protocol: it can only
make a blob collectable (ADR 0038, section 2). Retention therefore never
calls `blob.Store.Delete`. It deletes metadata rows through the store, in
transactions, exactly as the admin delete endpoints do.

The facts in the code that shape the design:

- **There is no record of use.** `artifacts`, `hosted_versions`,
  `hosted_files` and `oci_manifests` have a `created_at` and nothing else.
  A rule such as "unused for 30 days" needs a time of last download, and a
  download is the hottest path in the binary: one row update per download
  would multiply the write load by the read load. ADR 0020 has the same
  problem for `robot_tokens.last_used_at` and solves it by writing at most
  once a minute per token, asynchronously.
- **Content is shared.** One blob can back a cached npm tarball, a staging
  file, its promoted copy in prod and an OCI layer under three names.
  Attestations and SBOMs are keyed by coordinates and artifact digest, not
  by repository (ADR 0025, ADR 0035), so a promoted version and its source
  share them. Deleting a version from one repository must not delete the
  facts that another repository's copy still needs.
- **Promotion keeps the source's publish time.** ADR 0035 copies
  `created_at` from staging to prod, so that a `min-age` rule in prod sees
  the real publish time. A retention rule that measures age by
  `created_at` would see a version promoted today as months old.
- **OCI content is a graph.** An image index is tagged and its platform
  manifests are not. Signatures, SBOMs and attestations pushed as
  referrers (cosign, oras) are untagged manifests whose `subject` is the
  image. Cosign's fallback scheme tags them `sha256-<hex>.sig`. A rule that
  deletes "untagged manifests" naively deletes every platform image of a
  multi-arch tag and every signature.
- **`oci_tags` has no timestamp,** so "keep the last 10 tags" has nothing
  to order by.
- **Hosted claims protect against dependency confusion.** Deleting every
  version of an npm or PyPI package leaves its `hosted_names` claim
  (ADR 0018, ADR 0032). A group then still treats the name as internal.
- **Several replicas run every scheduled job,** and the cluster locks of
  ADR 0028 pick one per tick.

Retention is the second most dangerous thing stowhouse does, after GC. A
wrong rule deletes the version a production lockfile pins. GC cannot undo
it: the bytes may still exist for a day, but no row points at them. Only
the trash can of ADR 0137, where it is on, brings a row back.

## Decision

### 1. The rule model

A repository opts in with a `retention:` block in its configuration (file
or runtime repository, ADR 0014; a runtime block is versioned and
restorable with the rest of the repository, ADR 0017). Without the block a
repository is never touched. The block lists **criteria** and
**protections**:

```yaml
repositories:
  - name: npm-staging            # hosted npm
    retention:
      keep_last: 20              # per package, newest first
      older_than: 90d            # age since publish (or promotion in)
      unused_for: 30d            # time since the last download
      packages: ["@acme/*"]      # scope; default every package
      protect:
        dist_tags: all           # or a list: [latest, next]
        promoted: true           # versions promoted into this repository
        packages: ["@acme/core"]
        versions: ["1.0.0"]
  - name: npm-proxy              # proxy, any format
    retention:
      unused_for: 60d
  - name: oci-staging            # hosted OCI
    retention:
      keep_last_tags: 10         # per image name, newest first
      untagged_after: 7d
      protect:
        tags: ["latest", "v*", "prod-*"]
```

**Combination rule: every criterion narrows.** A unit of content (section
2) is deleted only if it is not protected, it is older than the global
floor `retention.min_age`, and **every** criterion the block sets says it
may go. So `keep_last: 20` together with `older_than: 90d` deletes a version
only if it is outside the newest 20 **and** older than 90 days. Adding a
criterion can only keep more content, never delete more. An operator who
reads a block can reason about its worst case from any one line. The
alternative, "any criterion deletes" (OR), makes a forgotten line delete
everything it matches. It is rejected.

**Criteria, by repository type:**

| Criterion | proxy | hosted npm, PyPI | hosted generic | hosted OCI |
|---|---|---|---|---|
| `keep_last` | no | per package, by version | per directory, by file | no |
| `older_than` | no | version age | file age | no |
| `unused_for` | cached version | version | file | no (`untagged_after` measures last use) |
| `keep_last_tags` | no | no | no | per image name |
| `untagged_after` | no | no | no | per image name |

Validation refuses a criterion the type does not support, with a message
naming the supported ones. A proxy supports `unused_for` only. Its cache
is a copy of the upstream, so there is no "last N" of what it holds, and
age since caching says nothing about use. A group holds nothing and takes
no block.

**Floors, validated at load:**

- `retention.min_age` (global, default 24h, at least 1h): nothing younger
  than this is ever deleted, whatever the block says. This covers an OCI
  push in progress (blobs are linked before the manifest), a CI pipeline
  that publishes to staging and promotes a few minutes later, and the
  access buffer's flush delay (section 3).
- `unused_for` is at least 24h on a proxy and at least 7d on a hosted
  repository. Hosted content is not refetchable.
- `keep_last` is at least 1, and a hosted package never loses its newest
  version to retention. Even a block with only `older_than` keeps one
  version per package, so retention never empties a package that clients
  resolve.

**How age is measured.** The *age* of a hosted version is
`max(created_at, last promotion of it into this repository)`, where the
promotion time comes from the `promotions` log (ADR 0035, migration 0011).
A version promoted into prod today is a day old in prod, even though its
publish time says otherwise. The *last use* of a unit is
`max(last access, age, access tracking start)` (section 3). Content that
existed before tracking began counts as used when tracking began, so
enabling retention never treats the whole history as unused.

**Order for `keep_last`.** Hosted versions are ranked by publish time,
newest first, and ties are broken by version string. Ranking by version
(semver, PEP 440) was considered. Publish time is what "the last 20 CI
builds" means, it needs no per-format comparison, and it ranks a backport
`1.4.9` published after `2.0.0` as new, which is what an operator who
keeps release lines expects. v1 ranks by publish time only. An
`order: version` option is a considered follow-up (section 8).

### 2. Per-format units and protections

**npm and PyPI hosted.** The unit is a **version**. All of a version's
files, its dist-tags and its access row go in one transaction, through a
conditional variant of `DeleteHostedVersion` (section 4). Retention never
deletes some files of a version and keeps others.

- A version that any **dist-tag** names is protected
  (`protect.dist_tags: all`, the default). With a list, only those tags
  protect. A package without a `latest` tag has a computed `latest`
  (ADR 0018). The version that computation picks is protected as if
  tagged, because it is what `npm install <name>` resolves.
- A version **promoted into** this repository is protected
  (`protect.promoted: true`, the default; see section 5).
- `protect.packages` and `protect.versions` take the path patterns of
  ADR 0020 (globs) and exact version strings.
- The package's **claim** (`hosted_names`) is never released by retention.
  Only an admin's explicit release removes a claim (ADR 0018).
- A deprecated or policy-hidden version gets no special treatment. It is
  content like any other.

**Generic hosted.** The unit is a **file**, since a generic file has no
version. `keep_last` ranks files per directory (the path up to the last
`/`), newest first. A directory of nightly build outputs keeps its newest
N. `protect.packages` patterns match paths.

**OCI hosted.** Retention decides on **tags** first, then on
**manifests** by reachability:

1. **Tags.** For each image name, a tag that matches `protect.tags` is
   kept. A tag matching the repository's immutable tag patterns
   (`oci.immutable_tags`) is always kept, because an immutable tag is a
   promise to clients. Cosign fallback tags
   (`sha256-<64 hex>` with an optional `.<suffix>`) are not counted and
   follow their subject (step 2). The other tags are ranked by
   `oci_tags.updated_at`, newest first. The newest `keep_last_tags` are
   kept and the rest are removed, if they are older than `min_age`.
   Without `keep_last_tags`, no tag is removed.
2. **Manifests.** The *roots* are the manifests a kept tag names, the
   manifests whose last use is within `untagged_after`, and the manifests
   that `protect.digests` names. A manifest is *live* if a root reaches it
   through an index's children (`oci_manifest_refs`, kind `manifest`) or
   through `subject`, followed backwards: a referrer of a live manifest is
   live. Every other manifest older than `min_age` is deleted with its
   remaining tags (fallback tags only, by now) and its refs. Without
   `untagged_after`, no manifest is deleted, and only tags are.
3. **Blob links.** After its manifests, an `oci_blob_links` row is deleted
   if no remaining manifest of that image name references the blob, and
   the link is older than `min_age`. The age check protects a push in
   progress, whose blobs are linked before its manifest exists.

So a multi-arch image keeps its platform manifests, and a signed image
keeps its signatures and attestations, for as long as its tag is kept.
When the tag goes, its referrers go in the same run. This differs from
the client `DELETE`, under which a manifest's referrers outlive it
(ADR 0021). Retention deletes what nothing can reach any more. The
client API deletes exactly what it is told to.

**Proxies (every format, including the OCI proxy's cached manifests and
blobs).** The unit is a **cached version**: the `artifacts` rows of one
`(repo, ecosystem, name, version)`, and the access row. Cached metadata
(`documents`) is left to the existing document GC (`LockDocumentGC`).
`protect.packages` applies.

**Maven SNAPSHOT builds (amendment of 2026-12-17, ADR 0049).** A hosted
Maven repository takes the hosted version criteria, and
`keep_snapshot_builds: N` beside them: a criterion of its own over the
timestamped builds of the SNAPSHOT versions those criteria keep, as
`untagged_after` stands beside `keep_last_tags`. ADR 0049's amendment holds
the unit, its floors and its conditional delete.

### 3. Access tracking

A new table records the last download of each unit, separate from the
content tables:

```sql
CREATE TABLE access (
    repo          text COLLATE "C" NOT NULL,
    name          text COLLATE "C" NOT NULL,
    version       text COLLATE "C" NOT NULL,  -- version, path, or "sha256:<hex>" of a manifest
    last_accessed timestamptz      NOT NULL,
    PRIMARY KEY (repo, name, version)
) WITH (fillfactor = 70);

CREATE TABLE access_state (
    singleton      boolean     NOT NULL PRIMARY KEY DEFAULT true CHECK (singleton),
    tracking_since timestamptz NOT NULL
);
INSERT INTO access_state VALUES (true, now());
```

**Why a separate table, not a column on `artifacts`.** The plan proposed
`artifacts.last_accessed`. A separate table is chosen for three reasons:

- An update to a wide content row writes a new copy of the whole row. A
  narrow `access` row is about 100 bytes.
- `last_accessed` is in no index, and the fillfactor leaves room on each
  page, so the updates are HOT updates: no index writes, and the dead row
  versions are pruned within the page.
- One table serves proxies, hosted versions and generic files, and OCI
  manifests alike. A content table's own migrations and conformance tests
  stay untouched.

**What counts as an access.** A download of a unit's content that ends in
200 or 304 (and 206): an artifact or file GET, or an OCI manifest GET by tag or by
digest. Metadata reads (packuments, simple pages, tag lists) do not
count. One packument read would otherwise touch every version. Blob GETs
of an OCI image do not count either: layers follow their manifest. A
download through a group touches the member that served it. A HEAD does
not count.

**Write amplification, and how it is bounded.** Every replica buffers
touches in memory and writes them in batches:

- **Coalesce.** The buffer is a map from `(repo, name, version)` to the
  newest touch time. A thousand downloads of `lodash@4.17.21` in one flush
  interval are one entry.
- **Throttle.** Each replica remembers, in a bounded LRU, when it last
  persisted each key. A key that was persisted less than
  `access.resolution` ago (default 1h) is not buffered at all. A hot
  version therefore costs at most one row write per hour per replica,
  whatever its download rate.
- **Flush.** Every `access.flush_interval` (default 30s), and when the
  buffer reaches `access.max_pending` (default 100 000), the replica
  writes the buffer in chunks of 1 000. Each chunk is one statement:

  ```sql
  INSERT INTO access (repo, name, version, last_accessed)
  SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::timestamptz[])
  ON CONFLICT (repo, name, version) DO UPDATE
     SET last_accessed = EXCLUDED.last_accessed
   WHERE access.last_accessed < EXCLUDED.last_accessed - $5::interval
  ```

  The `WHERE` makes a replica whose key another replica has just written
  skip the update, so N replicas do not cost N writes per hour per key.
  Keys are sorted within a chunk, so two replicas that flush overlapping
  keys lock rows in the same order and cannot deadlock.
- **Never on the request path.** A touch is a map write under a mutex. A
  failed flush is logged and counted, and its entries stay buffered for
  the next try. When the buffer is full and flushing is failing, new
  touches are dropped and counted. A download never waits for, or fails
  because of, access tracking.
- **Shutdown** flushes the buffer during the drain (ADR 0028).

The steady-state cost is about one write per distinct unit downloaded per
`resolution` per replica, at most. For a cache serving 50 000 distinct
versions an hour on three replicas, that is under 150 000 HOT updates an
hour in the worst case, and about 50 000 once the `WHERE` filters the
duplicates.

**Loss is bounded and safe in one direction.** A touch lost in a crash
makes a unit look older than it is, by at most `flush_interval` plus
`resolution`. The floors of section 1 (`unused_for` of at least 24h,
`min_age` of at least 1h) are far larger. Replicas of the previous release
do not touch at all during a rolling upgrade. That window is short, and
`tracking_since` already covers units that were last used before the
upgrade.

Tracking is on by default (`access.enabled: true`), whether or not any
repository has a retention block. Enabling an `unused_for` rule later then
has history behind it, and the dry run can report last use. Access rows
are deleted with their unit. Rows whose unit was deleted some other way
(an admin delete, a client unpublish) are swept by each retention run.

### 4. The run

A run holds the cluster lock `meta.LockRetention` (`"retention"`) through
`meta.TryLockContext`. Its context is cancelled with `ErrLockLost` when
the holder's session dies. As with GC, the lock prevents wasted work only.
Safety comes from the per-unit transactions, so two overlapping runs
(after a lock was lost and taken over) can at worst try to delete the same
unit twice. The second attempt finds nothing to delete.

For each repository with a block, in name order, and for each package or
image name, in pages:

1. **Plan.** Read the units with their age, last use, rank and
   protections, and decide which ones to keep and which to delete, with
   the deciding reason (for example `keep_last 20: rank 23` or
   `unused_for 30d: last used 2026-09-02`). The plan is made from
   snapshots and may be stale by the time it is applied.
2. **Apply,** one unit per transaction, through conditional store
   methods (`DeleteHostedVersionIf`, `DeleteHostedFileIf`,
   `DeleteOCITagIf`, `DeleteOCIManifestIf`, `DeleteArtifactsIf`). Each
   one locks the unit's row `FOR UPDATE`, as the existing deletes do, so a
   concurrent publish, redeploy, promotion or push lands wholly before or
   wholly after it (ADR 0018, ADR 0021, ADR 0035). Under that lock it
   **re-checks** every condition the plan used:
   - no dist-tag or kept tag names the unit now;
   - no promotion into the repository has happened since the plan;
   - the unit's age and last use (`access` read under the same lock)
     are still beyond their cutoffs;
   - for `keep_last`, at least N newer units of the same package still
     exist;
   - for an OCI manifest, no tag names it and no remaining manifest of
     the name refers to it as a child.

   If any check fails, the unit is kept and the report says why. A unit
   that was downloaded, tagged or promoted between plan and apply
   therefore survives. The plan only nominates units. The transaction
   decides.
3. **Record** the deletion in the same transaction (section 6).

After the repositories, the run sweeps orphaned access rows and orphaned
facts (section 5).

**Safety brake.** Before it applies anything to a repository, a run
refuses to delete in that repository, records the refusal and raises a
metric, if the plan would delete more than `retention.max_delete_fraction`
(default 0.5) of the repository's units, or more than
`retention.max_delete_units` (unset by default). The CLI and the API can
override this with `force`. The brake catches a block that is wrong in
the obvious way: `keep_last` mistyped as `older_than: 1d`, or a pattern
that matches more than intended.

**Arming.** A changed block is not applied at once. A run in `delete`
mode applies a repository's block only if a dry-run report for exactly
that block (by its hash) is at least `retention.arm_after` old (default
24h, at least the scheduled interval). Otherwise the run does a dry run
for that repository and records it, so the operator sees what the new
rule would delete a full day before it does. `force` skips the wait. The
first enabling of retention arms the same way. This is the guard for the
failure that dry-run mode alone cannot catch: an operator who switches to
`mode: delete` and edits a rule in the same change.

**Dry run.** `retention.mode: dry-run` (the default when
`retention.enabled: true`), a per-repository `retention.dry_run: true`,
`stowhouse retention --dry-run` and
`POST /api/v1/retention/runs {"dry_run": true}` all run step 1 only.
They write nothing except the run's report. The report has:

- per repository: the units considered, kept and to be deleted (counts,
  and bytes of the files and manifests they hold), whether the brake would
  stop the run, and the block's hash and arming state;
- per unit to be deleted: the repository, the name, the version, tag or
  digest, the reason, its age, its last use and its bytes;
- the protected units that the criteria alone would have deleted, with
  the protection that saved them (dist-tag `latest`, promoted, pattern),
  so an operator can see what the protections are doing;
- the orphaned facts and access rows the sweep would remove.

The bytes are *released references*, not freed space. A promoted
version's blobs are shared with its copy in prod, and an OCI layer may be
shared with another image, so deleting rows from staging can free nothing.
GC frees what is left unreferenced, at least `gc.min_age` later
(ADR 0038), and its own dry run says how much that is.

`stowhouse retention explain <repo> <name> [<version>]` prints every
unit of one package with its rank, age, last use, protections and the
decision a run would make now.

### 5. Promotion, attestations and SBOMs

**Promotion (ADR 0035).** Three rules:

- **Protected in the target by default.** A version that has a
  `promotions` row naming this repository as its target is protected
  (`protect.promoted: true`). A prod repository filled only by promotion
  keeps every release unless the operator opts out. Retention is meant to
  clean up staging, not to expire releases that clients pin.
- **Not protected in the source.** A version promoted out of staging (a
  copy) is staging content like any other, and "keep the last 20 builds"
  applies to it. The `promotions` log keeps the record of what was
  promoted from where. The target holds the bytes, which share their
  blobs, and the facts (below). A `protect.promoted_out` option was
  considered and left out of v1 (section 8): cleaning up staging is the
  point of retention.
- **Age restarts at promotion.** Even with `protect.promoted: false`, a
  promoted version's age in the target is measured from its promotion
  (section 1), so an `older_than` rule does not delete it the day it
  arrives.

Promotion and retention serialize on the source version's row: promotion
locks it `FOR SHARE`, retention's conditional delete locks it
`FOR UPDATE`. A promotion that loses the race gets 404, because the
version is gone. That is why `min_age` exists. A CI pipeline that
promotes within a day of publishing never races retention.

**Attestations and SBOMs.** The `attestations` and `sboms` rows (and,
through `ON DELETE CASCADE`, `sbom_components`) are keyed by coordinates
and artifact digest. They are shared by every repository that holds the
artifact. Retention therefore never deletes them as part of a unit.
Instead, each run ends with an **orphaned facts sweep**, narrowed in v1
to the coordinates that retention itself deleted. A fact is deleted if:

- its coordinates are among those whose unit **a retention run deleted**
  (recorded in `retention_items`, including those of earlier runs still
  inside the grace period); **and**
- no repository of its ecosystem still holds those coordinates: a
  `hosted_versions` row in a hosted repository of that format, an
  `artifacts` row with that ecosystem, or for OCI an `oci_manifests` row
  with that digest; **and**
- it was created more than `retention.facts_grace` ago (default 24h).
  This covers an attestation uploaded just before its version is
  published again; **and**
- if it came from an upstream (a proxy's fetched attestation), it was
  also last verified more than `facts_grace` ago. A fact a proxy still
  evaluates is re-verified, and so refreshed (ADR 0025).

The check is by coordinates rather than by digest, because an npm
attestation names the SHA-512 and `artifacts` holds only the SHA-256. The
check is conservative: a version held anywhere keeps all of its facts,
and keeping a fact too long costs only bytes. The facts that admin
deletes and client unpublishes leave behind are **not** collected. v1
changes no existing behaviour outside the units retention deletes. A
broader sweep of every orphaned fact is a follow-up (section 8). The
blobs of deleted facts (`attestations.bundle_digest`,
`sboms.document_digest`) are left to GC. A fact deleted in error comes
back by uploading it again (hosted) or by fetching it again (proxy).

OCI signatures and attestations stored as referrer manifests are content,
not facts. Section 2's reachability keeps or deletes them with their
subject.

### 6. Audit, history and metrics

- **One audit event per deleted unit**, action `retention_delete`, in the
  unit's repository. It carries the coordinates (or the tag or digest),
  the reason, the run's id, and the files or blobs it held (path, digest,
  size), so the event says exactly what went and why. The principal is
  `system` for a scheduled run, or the admin who started it. A removed OCI
  tag is `retention_untag`, with the digest it named.
- **Summary audit for proxies.** A first run on a large proxy cache can
  delete hundreds of thousands of cached versions. A repository's block
  takes `audit: per_unit | per_package`. With `per_package`, a run writes
  one `retention_delete` event per package, with the count of versions
  and files deleted, their bytes and the run's id. The per-unit detail
  stays in `retention_items` for `history`. The default is `per_unit`
  for every repository type. `per_package` is allowed only on proxies,
  whose content comes back from the upstream. Hosted and OCI deletions
  are always audited per unit. Audit volume depends on audit-log
  retention, which is separate M5 work: until it lands, the audit log only
  grows, and `per_package` is the way to bound what retention adds to it.
- **One event per run,** action `retention_run`, with the mode, the counts
  per repository and any brake or arming decision. A run that overrode
  the brake or the arming is audited with `force`.
- **Run history:** `retention_runs(id, started_at, finished_at, mode,
  principal, state, summary jsonb, error)` and `retention_items(run_id,
  repo, kind, name, version, action, reason, bytes)`. The items are the
  deleted units, or the would-be deletions of a dry run, and the
  protected units the criteria alone would have deleted. Both tables are
  kept for `retention.history` (default 720h). Kept units are counted,
  not listed, because listing them would make the report as large as the
  repository. `explain` answers for one package.
- **Metrics:**
  - `stowhouse_retention_runs_total{mode,result}`;
  - `stowhouse_retention_last_success_timestamp_seconds`;
  - `stowhouse_retention_deleted_units_total{repo,kind}`;
  - `stowhouse_retention_released_bytes_total{repo}`;
  - `stowhouse_retention_kept_on_recheck_total{repo,reason}`;
  - `stowhouse_retention_brake_total{repo}`;
  - `stowhouse_retention_unarmed_total{repo}`;
  - `stowhouse_access_pending` (gauge);
  - `stowhouse_access_flushed_rows_total`;
  - `stowhouse_access_flush_errors_total`;
  - `stowhouse_access_dropped_total`.

**Operations.** A new top-level `retention:` block (file only; changes
apply on restart). Per-repository blocks follow their repository and so
change at runtime for runtime repositories.

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | run on a schedule |
| `mode` | `dry-run` | `dry-run` or `delete` |
| `interval` | `24h` | time between scheduled runs |
| `min_age` | `24h` | nothing younger is deleted; at least 1h |
| `arm_after` | `24h` | a changed block waits this long after its dry run |
| `max_delete_fraction` | `0.5` | brake, per repository |
| `max_delete_units` | unset | brake, per repository |
| `facts_grace` | `24h` | orphaned facts sweep |
| `batch` | `200` | units per page |
| `history` | `720h` | retention of the run history |

The `access:` block has `enabled` (`true`), `resolution` (`1h`),
`flush_interval` (`30s`) and `max_pending` (`100000`).

The triggers mirror GC's:

- `stowhouse retention [--dry-run] [--force] [--repo r] [--report f]`
  runs in-process under the lock. It exits with status 3 if another
  replica holds the lock.
- `POST /api/v1/retention/runs` (admin scope) starts a run, and
  `GET /api/v1/retention/runs[/{id}[/items]]` returns the reports.
- `stowhouse retention explain`.
- The web UI shows, on each repository page, its block, its arming state
  and the last report's summary and items.

**Schema.** Migration `00NN_retention.sql` (the number is taken at merge
time) is additive: `access`, `access_state`, `retention_runs`,
`retention_items`, and `ALTER TABLE oci_tags ADD COLUMN updated_at
timestamptz NOT NULL DEFAULT now()`, which tag writes then set. On
Postgres 11 and later the column is added without a table rewrite.
Existing tags get the migration time, which makes them look newer, the
safe direction. A replica of the previous release that moves a tag does
not bump the column. That makes the tag look older than it is, and so
rank lower for `keep_last_tags`. Old replicas also do not touch `access`.
Delete mode therefore reuses ADR 0038's untagged-replica gate (P-9):
this release's sessions carry the `application_name` tag that ADR 0038
defines, and a delete-mode retention run refuses to start, recording the
refusal and running as a dry run, while `pg_stat_activity` shows a
`stowhouse` session without that tag. The rollout rule is the same as
GC's: finish the rollout, dry-run, then switch to delete mode. None of
these columns holds a blob reference.
The OCI digest in `access.version` and `retention_items.version` is text
that names a manifest that its own `oci_manifests` row keeps alive. Both
go into `NotBlobRefColumns` with that reason (ADR 0038, section 1) if the
schema test flags them.

### 7. What is undoable

A retention delete is as final as an admin delete: final by default, and
restorable where the trash can of ADR 0137 is on for the repository
(hosted repositories of every format but oci). There the deleted version
or file is kept as a trash entry until the trash's own retention has
passed, and one request puts it back. Everything below is about deletes
the trash does not hold: with it off, in a proxy, in an oci repository,
or after the entry was purged.

- **The rows are gone at commit.** Clients stop seeing the version at
  once. A lockfile that pins it fails to install.
- **The bytes go later, but that does not help.** GC frees the blobs at
  least `gc.min_age` after the last reference went. Until then the bytes
  exist, but nothing outside the trash makes a row point at them again,
  and the row's metadata (an npm version manifest, PyPI core metadata, an
  OCI tag) is gone with it.
- **Recovery depends on what the content was:**
  - **Proxy content** comes back from the upstream on the next request,
    *unless the upstream has removed it*. A proxy cache is sometimes the
    only copy left of a package that was unpublished upstream. An operator
    who relies on the cache as an archive must not set `unused_for` on
    that proxy. operations.md says so next to the key.
  - **Hosted content** comes back only by publishing it again from a copy
    outside stowhouse (a CI artifact, `npm pack`), or by promoting it
    again from staging if staging still holds it. A republished version
    gets a new publish time.
  - **The audit events** (section 6) list every deleted file with its
    digest and size. That is enough to restore the blobs from S3 bucket
    versions (ADR 0038, section 5), but not the rows. Only a
    point-in-time restore of Postgres brings rows back, and after one,
    GC must be paused and `stowhouse gc check` run (ADR 0038).

A soft-delete flag on the live rows was not built: every read path of
every format would have to filter deleted rows. ADR 0137 moves deleted
rows out of the live tables instead, so no read path changes, and decides
the two questions that remained: trash entries are blob references for
GC, and they count toward no quota. The guards before the delete stay as
they are: per-repository opt-in, AND-combined criteria, floors, default
protections, a dry-run default, arming and the brake.

### 8. Considered and deferred

- **`order: version` for `keep_last`.** Ranking by semver or PEP 440
  needs a per-format comparison. v1 ranks by publish time only (section 1).
  The option can be added later without changing the default.
- **`protect.promoted_out`.** Protecting the staging copy of a promoted
  version would defeat the main use of retention, cleaning up staging.
  The promotions log and the target's copy already keep the record and
  the bytes (section 5).
- **A sweep of every orphaned fact.** Collecting the attestations and
  SBOMs that admin deletes and client unpublishes leave behind would
  change the behaviour of those paths. v1 only sweeps the coordinates
  retention deleted (section 5). The broader sweep, with the same
  coordinate check and grace, is a follow-up.
- **Ranking OCI tags by the manifest's `created_at`** would need no
  migration but ignores retags. The new `oci_tags.updated_at` column is
  used instead (section 6).

## Implementation notes

Where the implementation differs from, or settles, the text above:

- **Immutable tags** are those matching `oci.immutable_tags` (ADR 0021),
  the OCI repository's only immutability setting; `deployment:
  disable_redeploy` does not apply to OCI tags.
- **`unused_for` is refused on a hosted OCI repository.** Its last use is
  what `untagged_after` measures for unreachable manifests; a tag is kept
  or removed by rank only.
- **What counts as an access**: every format handler records a download
  through `format.Deps.Touch` with the unit's key as the store holds it
  (a hosted PyPI version under its canonical version, "1" for a 1.0.0
  file; a proxy artifact under its cache coordinates). A 200 or 206, a
  304 revalidation of a hosted file, and an OCI manifest GET or HEAD (by
  tag or digest) count.
- **Access tracking off**: `unused_for` and `untagged_after` are refused
  while `access.enabled` is false, and a replica that starts with
  tracking on after it was off moves the tracking start
  (`access_state.tracking_since`) to that time, so the gap is not counted
  as unused time. `access.resolution` is bounded so that twice it plus
  `flush_interval` stays under `min_age`: two replicas can each skip a
  unit for one resolution.
- **An OCI proxy** keeps an image name's cached content while any of it
  (any manifest or blob of the name) was used within `unused_for`, because
  a pull touches the manifest and not the layers.
- **Blob links** of a hosted OCI image are deleted only when
  `untagged_after` is set. A manifest PUT racing such a delete can fail on
  a missing blob link; the client retries the push, which links the blob
  again.
- **Arming** is stored in a `retention_arming` table (repository, hash,
  armed since). The hash covers the block and what changes its meaning:
  the repository's type and format, `retention.min_age` and its
  `oci.immutable_tags`. A full run drops the arming of repositories that
  no longer have a block, so a block removed and added back is armed
  anew. Every run, dry runs included, records arming (a block is "in
  force" from the first run that sees it) and purges history older than
  `retention.history`. `retention_items` also records the unit's
  ecosystem, age and last use and a sequence number that pages the API.
- **The orphaned facts sweep** covers attestations and SBOMs (ADR 0036),
  with the same coordinate check and grace, and is no longer narrowed to
  the coordinates retention deleted (section 8's broader sweep): every
  fact whose coordinates no repository holds goes, whatever deleted the
  version (retention, an admin delete, an unpublish). Its candidates are
  every fact, so it pages through each table by id, a page of 1000 per
  transaction, and reads it once per run. It runs only as part of a
  delete-mode run, so a deployment without retention keeps them.
- **A dry run** neither sweeps access rows nor facts, and reports no
  sweep counts.
- **The `application_name` gate**: sessions of this release end in
  `/ret1/gc-guard`. ADR 0038's gate still checks the `/gc-guard` suffix;
  retention's delete mode refuses while any stowhouse session lacks
  `/ret1/gc-guard`, which also covers replicas of a GC release that move
  tags without bumping `oci_tags.updated_at`.
- **Deployment limits for delete mode**: no transaction-mode (or
  statement-mode) pooler in front of stowhouse, since the conditional
  deletes and the run's session lock need real sessions; every replica
  must run with the same `access:` setting, or downloads served by a
  replica with tracking off are missed and the tracking start flips; and
  arming is pruned only by a run that sees the block gone, so a block
  removed and re-added within one interval keeps its arming.
- **Cosign's tag scheme**: a manifest named by a fallback tag
  `sha256-<hex>[.suffix]` is treated as a referrer of `sha256:<hex>`, in
  the plan and in the conditional delete's re-check, as a `subject` is,
  across up to 8 hops (a signature of an attestation). A longer chain is
  treated as live: the bound can only keep a manifest.
- **`keep_last` and promotion**: a version promoted in ranks by its
  original publish time (the time the copy carries), not by its
  promotion. With `protect.promoted: false` a recently promoted old build
  can therefore rank low; its age (for `older_than` and `min_age`) still
  counts from the promotion.
- **A deleted version published again** (section 7) starts without cached
  policy decisions. A delete leaves the version's `policy_decisions`
  rows, which expire on their own, and a publish, import or promotion
  that creates the version row deletes those of its coordinates in its
  transaction, as a redeploy does, so no verdict reached on the deleted
  bytes answers for the new ones.
- **npm's computed `latest`** is re-computed under the lock at apply time
  when the package has no `latest` dist-tag, so a version that became
  what npm resolves between plan and apply is kept.
- **The e2e test** runs against Postgres only (the floors need the
  versions aged in the database), and does not run GC: GC's handling of
  rows retention deleted is the same as of any deleted row (ADR 0038's
  tests).
- **`order: version`** (section 8) is a block key of hosted npm and PyPI
  repositories, `publish` by default. It ranks a package's versions by
  Semantic Versioning (npm) or PEP 440 (PyPI) for `keep_last` and for the
  newest version a package keeps. A version that does not parse ranks
  below every one that does, and versions that compare equal rank by
  publish time, so the order is total. The conditional delete re-checks
  "N newer" with the same ranking (`HostedVersionCond.NewerThan`). The
  key is omitted from a block that does not set it, so the hash of an
  existing block, and its arming, are unchanged.

## Consequences

- Repositories can bound their own growth by rule, online, with no
  read-only window. Quotas can evict through the same planner (QUOTA-1
  asks it for units in last-use order).
- Every download costs a map write. Each replica costs at most one HOT
  row update per distinct unit per `access.resolution`. A replica crash
  loses at most `flush_interval` of touches, which can only make content
  look older by less than the floors allow for.
- Retention deletes rows only. Blobs follow through GC (ADR 0038), whose
  `min_age` and sweep delay add at least a day between a retention delete
  and freed space. GC need not run for retention to work, and retention
  need not run for GC to work.
- Prod repositories filled by promotion keep their releases by default.
  Staging can expire promoted builds, because prod's copy and the shared
  facts stay.
- Retention removes OCI referrers with their subject, which the client
  DELETE does not. Multi-arch children and signatures of a kept tag are
  never collected.
- Facts are removed only for coordinates retention deleted. Facts left by
  manual deletes and unpublishes stay, as they do today.
- `oci_tags` gains `updated_at`. During a rolling upgrade, tags moved by
  old replicas are ranked as older than they are. Delete mode waits, via
  ADR 0038's `application_name` gate, until every replica runs this
  release.
- New conditional delete methods in `meta` must pass the conformance suite
  on both stores, including their re-checks under the lock.
- Tests required by this ADR, beyond the usual coverage:
  - one table test per criterion and per protection, per repository type,
    including the AND rule and the floors;
  - the OCI reachability: a multi-arch index, referrers of a kept and of a
    dropped manifest, fallback tags, an immutable-tag repository and a
    push in progress;
  - plan-then-change races, each of which must end with the unit kept:
    download, dist-tag, promotion, tag push and new version, each between
    plan and apply;
  - two replicas running retention under the lock, and a run whose lock
    is lost midway;
  - access batching: coalescing, the throttle, the cross-replica `WHERE`,
    the full-buffer drop, flush on shutdown, and a flush failure never
    failing a download;
  - that a dry run writes nothing but its report;
  - the brake and arming, with `force`;
  - the orphaned facts sweep against promoted copies, proxies and grace;
  - an e2e that publishes 30 versions to staging, promotes two to prod,
    runs retention with `keep_last: 5`, checks with `npm view` that the
    right versions remain in both repositories, then runs GC and checks
    that the blobs shared with prod are still readable.

## Amendment: `release_type` (2026-12-24)

Nexus cleanup policies can treat pre-releases apart from releases
([#392](https://github.com/stowhouse/stowhouse/issues/392)). A block of a
hosted npm, PyPI, Go, Cargo, Helm or Maven repository now takes
`release_type: prerelease` or `release_type: release`.

- **It narrows, as every criterion does** (section 1). The block judges the
  versions of that type only, and every other version is kept. There is still
  no OR, and a block with the key deletes a subset of what it deletes without
  it.
- **`keep_last` counts the versions of that type.** `release_type:
  prerelease, keep_last: 3` keeps the newest three pre-releases, whatever
  releases were published since. The alternative, ranking among all versions,
  would delete every old pre-release once three releases follow it, which is
  not what the block says, and deletes more. A package always keeps its newest
  version of the type, as `keep_last: 1` would: under `release_type: release`
  the newest release stays even when a pre-release is newer. The conditional
  delete counts the same versions under the lock (`HostedVersionCond.Counts`).
- **It deletes nothing by itself.** Validation requires `keep_last`,
  `older_than` or `unused_for` with it: "every pre-release" is never what a
  block selects by leaving a line out.
- **The type comes from the format's version scheme**, through the parsers of
  `internal/version`: the pre-release part of a Semantic Version (npm, Go,
  Cargo, Helm; a Go pseudo-version has one); a PEP 440 pre-release or
  development release, while a post-release or a local version is a release;
  in Maven a SNAPSHOT, or the qualifiers alpha, beta, milestone and rc.
- **What is not known is kept.** A version that does not parse is neither, and
  so is a Maven version with a qualifier its version order does not define
  (`33.0-jre`, `1.0-dev`, `2.0-preview`). Maven orders those after the release,
  but nothing says which they are: counted as releases, a run of `-dev` builds
  would push real releases out of `keep_last`. Such a version is deleted under
  neither value and counts toward neither. This holds whatever else the version
  has: `1.0-jdk8-rc1` is neither. Maven also reads a lone `a`, `b` or `m` before
  a digit as alpha, beta or milestone, anywhere, which makes a beta of a commit
  hash (`1.4.2-3b9d1f0`). It is taken so only right after the version's numbers
  and with at most three digits, at the end (`1.0b2`, `2.0.0-M1`). The cost is that a repository of
  `-jre` versions gets nothing from the key. `explain` gives the reason.
- **Refused elsewhere.** Generic files and OCI tags have no version scheme, and
  stowhouse does not parse Debian and RPM versions, whose `~` is only a
  convention. A proxy's only criterion is `unused_for`, and its cache comes
  back from the upstream.
- **`keep_snapshot_builds`** judges builds, not versions, so it does not count
  as the criterion the key needs. With `prerelease` both apply, each to its own
  units. With `release` it is refused: a block limited to releases must not
  delete builds of a SNAPSHOT.
- **Arming and the brake are unchanged.** The key is part of the block's hash,
  so adding, changing or removing it arms the block anew. It is omitted from a
  block that does not set it, whose hash and arming stay. The brake's fraction
  is still of every version of the packages in scope.
- **Not done:** path and regular expression criteria, which the issue also
  names, beyond the globs of `packages`. [ADR 0129](0129-retention-version-patterns.md)
  adds patterns for versions and decides against the other two. One repository has one block, so
  different rules for pre-releases and releases in it are not possible.

## Amendment: `protect.builds` (2026-12-24)

`protect.builds: N` (1 to 1000, hosted repositories only) protects what the
last N recorded builds of each build name hold in the repository
([ADR 0112](0112-build-records.md), decision 18): versions, files of generic
repositories, image digests and the tags that name them. It is one more
protection of section 2, checked again under the lock of the conditional
delete. The key is omitted from the hash of a block that does not set it, so
such a block stays armed.
