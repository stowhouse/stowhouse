# 0044 Quotas

Date: 2026-11-27
Status: Accepted. Amended 2026-12-17 by QUOTA-2: a proxy can evict on its
own schedule (section 4a). Amended 2026-12-19 by #267: limits are checked on a
transaction's net change at its commit, unmeasured blob links refuse growth,
and namespace usage is served (see "The check at the end of the
transaction"). Amended 2026-12-21 by #169: the delta table is decided
against, with a measured trigger to revisit (see "A delta table: decided
against"). Builds on ADR 0008 (no artificial limits), ADR 0018
(hosted repositories), ADR 0021 (OCI), ADR 0035 (promotion), ADR 0038
(blob garbage collection), ADR 0039 (bundles) and ADR 0040 (retention).

## Context

M5 asks for storage quotas (M5-QUOTA-1). ADR 0008 allows them only as an
operator tool to protect shared infrastructure: off by default, set by the
operator, and clearly distinguishable from a failure to serve. The
coordinator settled the remaining owner decision the same way: quotas are
opt-in operator limits, off by default.

Two different things are wanted:

- A **hosted** repository (npm, PyPI, generic, OCI) holds content that
  exists nowhere else. When it is full, the only safe answer is to refuse
  the next publish with a message that says why.
- A **proxy** holds a copy of an upstream. When its cache is full it
  should forget what is least used, because every cached artifact comes
  back from the upstream on the next request. Refusing a download because
  a cache is full would turn an operator's disk budget into an outage.

The facts in the code that shape the design:

- Every byte stowhouse holds is a blob named by a row: `hosted_files`,
  `artifacts` (every proxy, including the OCI proxy's cached manifests and
  blobs), `oci_manifests` and `oci_blob_links`. Blobs are
  content-addressed and shared: one tarball can back a staging file, its
  promoted copy in prod and a cached copy in a proxy.
- Rows are written by many paths: the format handlers, promotion,
  retention, admin deletes, client deletes, and later bundle import
  (BUNDLE-2) and replication (REPL-1). Several replicas write at once.
- `oci_blob_links` has no size column. The size of an OCI layer is known
  when it is linked (the upload's size, or the mounted blob's), but it was
  never stored.
- Retention (ADR 0040) already plans proxy units by last use and deletes
  them through conditional deletes that re-check the plan under the unit's
  row lock. ADR 0040 says quotas evict through it.

## Decision

### 1. What is counted

Usage is kept **per repository**: bytes and files.

| Repository | Counted rows | Size of a row |
|---|---|---|
| hosted npm, PyPI, generic | `hosted_files` | the file's size |
| hosted OCI | `oci_manifests` and `oci_blob_links` | the manifest's size; the linked blob's size |
| proxy, any format | `artifacts` | the cached file's size |

These are **logical bytes**: each row counts its full size, whatever other
rows share its blob. A file promoted from staging to prod counts in both;
a layer shared by two images of one OCI repository counts once per image
name, because each image name links it. The sum over all repositories can
exceed the bytes in the blob store. That is the only definition under
which a repository's usage depends on that repository alone: physical
attribution of a shared blob would make one repository's usage change when
another deletes, and a promotion "free".

Not counted:

- **Cached metadata** (`documents`: packuments, simple pages, indexes). It
  is small next to the artifacts, it is revalidated constantly, and
  retention leaves it to the document GC (ADR 0040, section 2), so
  eviction could not reduce it anyway.
- **Attestations and SBOMs.** They are facts keyed by coordinates, shared
  by every repository that holds the version (ADR 0040, section 5), and
  each is bounded by its parser (4 MiB, 32 MiB).
- **Scan results** (`scan_results`, ADR 0042). They are findings keyed by
  an SBOM, reference no blob and belong to no repository.
- **Version metadata, dist-tags, tags, upload sessions in progress.** An
  OCI upload counts when its blob is linked.

The first version had **no per-namespace quota** (an npm scope, an OCI
image name): per-repository is what an operator sizes storage by, and a
namespace quota needs per-prefix counters on every write. The amendment
"Per-namespace quotas" at the end adds them.

### 2. How usage is kept: triggers on the counted tables

Migration `0020_usage.sql` adds

```sql
CREATE TABLE repo_usage (
    repo          text COLLATE "C" PRIMARY KEY,
    bytes         bigint      NOT NULL DEFAULT 0,
    files         bigint      NOT NULL DEFAULT 0,
    reconciled_at timestamptz
);
ALTER TABLE oci_blob_links ADD COLUMN size bigint CHECK (size IS NULL OR size >= 0);
```

and statement-level `AFTER INSERT`, `AFTER UPDATE` and `AFTER DELETE`
triggers on the four counted tables. Each trigger sums its transition
tables by repository and adds the difference to `repo_usage` with one
upsert per repository (`bytes = repo_usage.bytes + EXCLUDED.bytes`), in
repository order. An update that changes no size (a proxy re-caching an
artifact, a revalidation) touches nothing.

**Why triggers, not code in each write path.** The plan listed the paths
to maintain usage in: publish, delete, promote and import. There are more
(retention, admin deletes, OCI client deletes, upload links, cache fills,
later replication), and each future slice would have to remember. A
trigger runs in the writing transaction whatever path wrote the row, so
usage commits or rolls back with the content, and a replica of the
previous release, which knows nothing of quotas, still keeps usage right
during a rolling upgrade. The blob guard (ADR 0038) set the precedent for
triggers on these tables.

**No lost updates, across replicas.** The upsert is an atomic increment on
one row: concurrent writers to one repository serialize on that row lock
for the rest of their transactions, and under READ COMMITTED each adds to
the latest committed value. Writers to different repositories never
contend. Multi-repository statements lock usage rows in repository order,
so two of them cannot deadlock on usage. The cost is one row lock per
repository per writing transaction: a hot proxy fills new artifacts
serially per repository at commit, which the access table (ADR 0040)
already accepts for its own writes.

**The migration** creates the triggers before it fills `repo_usage` from
the content tables, in one transaction. `CREATE TRIGGER` takes a lock that
blocks writes to the table until the migration commits, so no write falls
between the backfill and the first trigger. Existing `oci_blob_links` rows
get `size` NULL ("not measured") and count 0 until the reconcile job
(section 5) measures them from the blob store.

### 3. Enforcement: hard limits on hosted repositories

```yaml
repositories:
  - name: npm-internal
    type: hosted
    format: npm
    quota:
      max_bytes: 107374182400   # 100 GiB
```

`quota.max_bytes` (positive, bytes) is allowed on hosted repositories of
every format. It is a **hard** limit: a write that would take the
repository's usage above it is refused, and nothing is written.

**Where it is decided: in the write's transaction.** A write that enforces
a quota sets the transaction-local setting `stowhouse.quota` to
`{"<repo>": <max_bytes>}` before it writes. The usage trigger, after its
upsert, raises SQLSTATE `SQ001` when the statement **increased** a
repository's bytes and the new total is over that repository's limit. The
store maps `SQ001` to a `*meta.QuotaError` (wrapping
`meta.ErrQuotaExceeded`) with the usage before, the bytes added and the
limit; the transaction rolls back.

This is exact under concurrency. The upsert holds the usage row until
commit, so of two publishes racing for the last free bytes, the second
waits, then adds to the first's committed total and is refused. The check
needs no read-then-write in Go and no advisory lock. A write that frees
bytes, or changes nothing (an `ON CONFLICT DO NOTHING` of a blob link that
exists), is never refused, so deletes, retention and redeploys of smaller
files always work on a repository that is over its quota because the
quota was lowered.

The writes that pass a limit (`MaxBytes` on the store's write structs):

| Path | Store write | Limit from |
|---|---|---|
| npm, PyPI, generic publish | `PutHosted` | the repository's `quota.max_bytes` |
| OCI blob upload and mount | `LinkOCIBlob` | the repository's `quota.max_bytes` |
| OCI manifest push | `PutOCIManifest` | the repository's `quota.max_bytes` |
| promotion into the repository | `PromoteHosted` | the target's `quota.max_bytes` |
| bundle import (BUNDLE-2) | its upsert transactions | each target's `quota.max_bytes`, unless `--ignore-quota` |
| proxy cache fill | `PutArtifact` | never limited (section 4) |

The limit is the writing replica's configuration, passed with the write,
not a value stored in the database. During a rollout that changes a quota,
each replica enforces the value it runs with; nothing has to be kept in
sync.

**Import (BUNDLE-1 decision 8).** Over-quota import is refused unless the
admin passes `--ignore-quota`. Import calls the same mechanism: before
writing anything it sums the bytes the bundle would add per target
repository and calls `meta.CheckQuota` for each (refusing the whole import
up front, before any blob is streamed), then sets `stowhouse.quota` for
every target in each batched transaction (`setQuotas` takes a map), so a
concurrent publish that fills the repository meanwhile still stops it.
`--ignore-quota` passes no limits; it is audited with the import.

The contract BUNDLE-2 implements:

- `meta.CheckQuota` is advisory. The binding check is `setQuotas` in each
  batch transaction; the trigger refuses there.
- Pass `CheckQuota` the **net new** bytes per target: content the target
  already holds (the same file, the same blob link) adds nothing.
- Blob links are written with the size the stream measured. A link
  written with size 0 is stored unmeasured (`NULL`) and the reconcile
  measures it, so a record without a size is still counted eventually.
- Write **one repository per transaction**, or retry a transaction that
  fails with a deadlock (SQLSTATE 40P01). Several repositories' usage
  rows taken in one transaction in content order can deadlock against
  another writer; the usage rows must be the last locks a transaction
  takes, in name order (as a move promotion does).

**Before streaming.** The bytes of a publish are stored before its
metadata transaction (ADR 0018), so the transaction alone would let a
client upload 10 GiB to be refused at the end. Each hosted handler
therefore pre-checks with `meta.CheckQuota` before it reads the body:

- when the body is the file itself (a generic PUT, an OCI monolithic blob
  PUT or a chunk PATCH with Content-Length), usage plus Content-Length
  over the limit is refused at once. A request that adds nothing (an
  empty body, a mount) is never refused early, as the trigger never
  refuses a write that does not add bytes;
- when the size is unknown (npm's base64 JSON and PyPI's multipart
  overstate the file; a chunk streamed without Content-Length), only a
  repository already at or over its quota is refused at once;
- a publish that may redeploy (`deployment: allow_redeploy`) is not
  checked early: replacing a file can free bytes, and only its
  transaction can tell.

The pre-check reads committed usage and is only an early answer: the
transaction is the decision. An upload refused in its transaction leaves
an unreferenced blob that GC reclaims (ADR 0038), as any failed publish
does. In particular, the chunks of an OCI upload streamed without
Content-Length are written to the blob store before the link is refused:
they take storage until GC reclaims them, bounded by the upload size
limit and the open-session cap per principal.

### 4. Proxies: a soft budget, enforced by retention's eviction

```yaml
  - name: npm-proxy
    type: proxy
    format: npm
    cache:
      max_bytes: 53687091200    # 50 GiB
```

`cache.max_bytes` (positive, bytes) is allowed on proxies only. A cache
fill is **never refused**: the budget is soft. A retention run evicts the
least recently used cached versions of each proxy that is over its budget,
until its usage is at most 90% of the budget. The 10% headroom keeps a run
from evicting a sliver every time.

Eviction is part of retention (ADR 0040), not a second delete path:

- **Plan.** For a proxy over its budget, the run reads every cached
  version with its last use (the same `RetentionCachedVersions` query and
  `LastUse` rule as `unused_for`), orders them least recently used first
  (then by name and version), and nominates them in that order until the
  bytes released bring usage to the target. The units the repository's own
  retention block already nominates are counted first. A unit younger than
  `retention.min_age`, or protected by the block's `protect.packages` or
  `protect.versions`, is never nominated.
- **Apply.** Each unit goes through `DeleteArtifactsIf` with
  `UnusedBefore` set just past the last use the plan saw. A unit that was
  downloaded between plan and apply is therefore kept on re-check, exactly
  as for `unused_for`.
- **Everything else is retention's:** the cluster lock, dry-run mode and
  per-repository `dry_run`, arming (the arm hash includes
  `cache.max_bytes`, so a changed budget waits for its dry run), the brake
  (`max_delete_fraction`, `max_delete_units`; a budget mistyped a thousand
  times too small is braked like any rule), audit (`retention_delete`
  events, `per_package` allowed), items and reports
  (`reason: cache.max_bytes ...: least recently used, last used <date>`),
  metrics, and GC freeing the bytes later.

So eviction happens on retention's schedule (`retention.enabled`,
`retention.interval`) and only in delete mode. An operator who sets
`cache.max_bytes` without enabling retention gets the usage gauges and
dry-run reports, and nothing is deleted. The docs say so next to the key.
A cache can exceed its budget between runs; `retention.interval` bounds
by how long.

### 4a. Amendment: eviction on its own schedule (QUOTA-2, 2026-12-17)

Section 4 ties eviction to retention's schedule, and section 8 deferred
anything else. That leaves an operator who only wants a bounded cache to
enable retention cluster-wide in delete mode, and a busy cache over its
budget for up to `retention.interval`. A proxy can now opt out of both:

```yaml
  - name: npm-proxy
    type: proxy
    format: npm
    cache:
      max_bytes: 53687091200    # 50 GiB
      evict_interval: 5m        # at least 1m; unset: section 4 only
```

`cache.evict_interval` is per proxy, next to the budget it enforces, and
is allowed on file and runtime repositories. It is off by default
(ADR 0008): without it nothing in section 4 changes.

- **Schedule.** Every replica checks each such proxy every
  `evict_interval`: it reads the proxy's `repo_usage` row and, only when
  usage is over the budget, starts an **eviction run**. A check of a proxy
  under its budget records nothing.
- **Fill trigger.** The upstream client reports each cache fill to the
  replica's evictor, which only sets a flag: nothing is read on the
  request path (section 7's rule for usage). Every 10 seconds the replica
  checks the proxies that were filled as it checks a due one. A fill that
  takes a proxy over its budget is therefore answered within seconds, on
  the replica that filled it, and by every replica within the interval.
- **Its own lock.** An eviction run holds the cluster lock `cache-evict`,
  not `retention`: a long retention run does not delay it, and it does not
  make a retention run busy. The two may run at the same time, but not
  evict one proxy at the same time: whichever run evicts a proxy, in
  delete mode, holds the cluster lock `cache-evict/<repo>` from before it
  reads the proxy's usage until it has applied its plan there. A run that
  finds that lock held leaves the eviction to its holder: a retention
  run goes on with the block's own criteria, an eviction run leaves the
  proxy out of its report and the replica tries again a minute later. So
  no eviction is planned against usage another eviction is lowering.
- **What a run is.** A retention run in delete mode, recorded in
  `retention_runs` with trigger `evict` (the interval) or `fill`, limited
  to the proxies found over budget, that plans eviction only: the
  proxy's own retention criteria are left to retention runs, while its
  `protect` lists, `dry_run`, `retention.min_age`, the re-check, audit,
  items, reports and metrics apply as in section 4. It runs whatever
  `retention.enabled` and `retention.mode` say: setting `evict_interval`
  is the operator's decision to delete from that cache. It does not sweep
  access rows or facts and does not prune arming; it purges run history
  as any run does.
- **Arming and the brake are retention's rules, with a key of its own.**
  ADR 0040 arms a block only by a report of what that block would
  delete. An eviction run reports nothing of the proxy's retention
  criteria, so it must not age the block's arming: eviction on its own
  schedule is armed in `retention_arming` under the key
  `<repo>/cache-evict` (no repository name has a slash), with a hash of
  its own over everything the block's hash covers. Retention runs keep
  these keys when they prune arming and do not arm them. Each check arms
  the proxy, over budget or not, so a new or changed budget waits
  `retention.arm_after` from its first check; while it waits, a run only
  reports what it would evict. An interval removed and put back must
  wait again, also with retention off, when no full run prunes arming.
  So each replica removes the eviction keys (those ending in
  `/cache-evict`, and no other arming) of proxies that are not scheduled:
  once before its first check, since it cannot know what left the
  schedule while it was down, and whenever it sees a proxy leave the
  schedule. A proxy seen to leave stays pending until such a cleanup has
  succeeded, also when it is back by then, and is not checked, armed or
  evicted before; nothing is checked before the first cleanup. A cleanup
  waits until the runtime repositories have loaded once, because a
  snapshot without them would name theirs removed. Each tick works from
  one snapshot of the repositories, in name order. The brake
  (`max_delete_fraction`, `max_delete_units`) refuses as for any run.
  Nothing here can force past either: `force` stays with `stowhouse
  retention` and the API.
- **Rechecks.** A run reads the opt-in again from the configuration in
  effect when it starts, so a proxy whose `evict_interval` was removed
  after the check is left alone. Because the two locks let a retention
  run and an eviction run delete from one proxy at once, each eviction
  delete (in either kind of run) first reads the proxy's usage again and
  keeps the unit when the proxy is already at its target
  (`kept_on_recheck`, `cache at its target`). With the proxy lock above
  this recheck is the second guard: it matters when a lock was lost, and
  against the block's own criteria deleting, in a retention run, while an
  eviction run of the same proxy applies its plan.
- **Reports and metrics.** An eviction run's summary carries eviction's
  arming, not the block's. The repository page therefore reads the
  block's arming and last report from retention runs only, and shows the
  last eviction run and eviction's arming in a section of their own.
  Eviction runs are counted in `stowhouse_cache_eviction_runs_total
  {trigger,result}` and not in `stowhouse_retention_runs_total`,
  `..._last_success_timestamp_seconds` or `..._run_duration_seconds`: an
  alert on retention's last success must not be satisfied by evictions.
  The per-repository counters (deleted units, released bytes, kept on
  recheck, brake, unarmed) count eviction runs too. There is no
  last-success gauge for eviction: a run happens only when a proxy is
  over its budget, so its absence says nothing.
- **History.** `PurgeRetentionHistory` no longer removes a run recorded
  as running (an eviction run may purge while a long retention run is
  still writing items), unless it is 30 days older than the cutoff, which
  only a crashed run's row is.
- **Retries.** A check that could not complete (a failed read, the lock
  held by another run) is tried again at the next tick, and a proxy a run
  left out (its proxy lock was held) once the minute below has passed. A proxy gets at
  most one eviction run a minute from a replica, whatever the run did.
- **Backoff.** A run that deletes nothing in a proxy (unarmed, braked,
  `dry_run`, an earlier release still connected, or nothing older than
  `min_age`) would otherwise be repeated, and reported, every interval.
  The replica leaves such a proxy alone for an hour, or until its arming
  or arm hash changes. The state is per replica and in memory (ADR 0004):
  a restart only costs one more report.

Consequences: with retention off, an armed proxy over its budget shrinks
to 90% of it within `evict_interval`, provided enough of it is older than
`retention.min_age` and unprotected; a cache of content younger than
`min_age` stays over budget until it ages, as in section 4. Replicas of a
release without the key ignore it at run time but refuse it at parse
time, so set it after the rollout. No migration: runs, arming and usage
use the existing tables.

### 5. Reconcile

Triggers keep usage exact as long as every change goes through SQL that
fires them. What does not: a point-in-time restore of one table, a manual
`TRUNCATE`, `ALTER TABLE ... DISABLE TRIGGER`, a bug, and the unmeasured
blob links of section 2. A **reconcile job** runs when one is due, under the cluster lock
`usage-reconcile`: when no repository's stored `reconciled_at` is within
`usage.reconcile_interval` (default 24h, at least 1m; file only), or none
was ever stored. Each replica checks every minute (and once soon after it
starts, after a random delay), so the schedule survives replicas
restarting more often than the interval; the lock and the stored stamp
keep it to one run per interval across replicas:

1. It measures unmeasured blob links (`size IS NULL`) from the blob store
   (`blob.Store.Stat`), in batches of 500, writing the size with a
   conditional update. A missing blob leaves the link unmeasured.
2. For each configured repository and each repository with a usage row, in
   name order, it recomputes bytes and files from the content tables in a
   transaction that first locks the repository's usage row. Writers to that
   repository wait on the row for the length of the recompute (one
   aggregate over the repository's rows, by its indexes), once per interval. The lock makes
   the recompute exact: a writer that has already upserted the row has
   committed before the recompute reads, and one that has not waits until
   after the corrected row commits, then adds its own difference.
3. It records `reconciled_at`, counts each correction
   (`stowhouse_usage_reconcile_corrections_total{repo}`) and logs the
   drift. Any correction outside the first run after the upgrade is a bug
   to report.

`POST /api/v1/usage/reconcile` (admin) runs it on demand.

Usage rows of a repository removed from the configuration stay in
`repo_usage`. The API and UI leave out an empty one; one that still holds
content stays listed, since that content still takes storage until it is
deleted.

### 6. What an over-quota client sees

The refusal is a 403 with a message naming the operator's limit, so it
cannot be mistaken for a failure to serve (ADR 0008) and no client
retries it. The message is

```
repository npm-internal is over its storage quota (quota.max_bytes): 107374182400 bytes used of 107374182400; this publish adds 52341 bytes
```

| Format | Status | Body | What the client shows |
|---|---|---|---|
| npm | 403 | `{"error": "<message>"}` | `npm ERR! 403 403 Forbidden - PUT ... - <message>` |
| PyPI | 403 | text `<message>` | twine and uv print the status and body |
| generic | 403 | text `<message>` | curl `-f` exits 22; the body has the message |
| OCI | 403 | `{"errors":[{"code":"DENIED","message":"<message>"}]}` | docker, crane, oras: `DENIED: <message>` |
| Maven, cargo, go, apt | n/a | | proxies only: never refused, evicted (section 4) |
| promotion API | 409 | `{"error": "<message>"}` | |

**OCI: `DENIED` (403), not `SIZE_INVALID` (413).** The distribution spec
has no quota code. `SIZE_INVALID` means the uploaded content does not match
its declared length, and 413 means this request is too large; clients
treat both as a broken upload. `DENIED` is the spec's code for "the
registry refuses this", and docker, crane and oras print its message
verbatim without retrying.

**npm: 403, not 413 or 507.** npm retries 5xx with backoff, so 507
(Insufficient Storage, the literal fit) would make every client retry a
request that cannot succeed. 413 is already taken by the upload size limit
(`hosted.max_upload_bytes`), whose message names that limit; one status
per cause keeps the two distinguishable.

**Promotion: 409.** A promotion is an admin API call; the API answers a
state of the target that refuses the request (an existing version without
redeploy) with 409, and a full target is the same kind of refusal.

The refusal is audited (`hosted_refuse`, result `over_quota`) and counted
(`stowhouse_hosted_uploads_total{result="over_quota"}`).

### 7. API, UI and metrics

- `GET /api/v1/usage` lists every repository's usage with its limit:
  `{"repo", "bytes", "files", "limit_bytes", "limit_kind": "quota" |
  "cache" | "", "reconciled_at"}`. `GET /api/v1/repositories/{name}/usage`
  is one repository. Both are readable by any signed-in identity, like the
  repositories themselves.
- The web UI shows usage, and the limit with the percentage used, on each
  repository's page.
- Metrics, refreshed every minute from `repo_usage` (never on the request
  path):
  - `stowhouse_repository_usage_bytes{repo}` and
    `stowhouse_repository_usage_files{repo}`;
  - `stowhouse_repository_quota_bytes{repo,kind}` with `kind` `quota`
    (hard) or `cache` (eviction budget), only for repositories that set
    one;
  - `stowhouse_usage_reconcile_corrections_total{repo}`,
    `stowhouse_usage_reconcile_runs_total{result}`;
  - refusals: `stowhouse_hosted_uploads_total{result="over_quota"}`;
    evictions: retention's `stowhouse_retention_deleted_units_total`.

  The quota gauge is an operator limit, separate from every error metric,
  as ADR 0008 asks. Alert on `usage_bytes / quota_bytes`; there is no
  separate soft-warning threshold to configure.

### 8. Considered and deferred

- **Per-namespace quotas** (npm scope, OCI image name, generic prefix).
  Per-prefix counters on every write; no user asked yet. Added later by
  the amendment "Per-namespace quotas" below.
- **Counting physical bytes** (each blob once per repository, or
  attributed to its first writer). Section 1.
- **A delta table instead of an in-place counter** (append a row per write,
  fold periodically), which removes the per-repository row lock. The
  contention is per repository and per writing transaction; it becomes
  worth it only if a single proxy's fill rate is limited by it. Decided
  against by the amendment "A delta table: decided against" below.
- **Eviction on its own schedule**, or triggered when a fill crosses the
  budget. v1 reused retention's run, its lock and its safety rails as
  ADR 0040 intended. Since built: section 4a.
- **Quota on file count.** Bytes are what storage is sized by.
- **Storing quotas in the database** so that every replica enforces one
  value. The configuration is declarative per replica (ADR 0007); a
  limit passed with the write needs no synchronization.

## Consequences

- An operator can cap a hosted repository and budget a proxy cache,
  with nothing on by default (ADR 0008).
- Every write to a counted table, from any path and any release after the
  migration, maintains usage in its own transaction. A new write path
  needs nothing for accounting, and only `MaxBytes` (or `setQuotas`) to be
  enforced.
- Concurrent writers to one repository serialize on its usage row until
  commit. Writers to different repositories do not.
- `oci_blob_links` gains `size`, written by every new link. Links written
  before the upgrade, or by a replica of the previous release, are
  measured by the reconcile job.
- A full hosted repository refuses publishes with 403 and a message naming
  `quota.max_bytes`; deletes, retention and smaller redeploys still work.
- A proxy over budget keeps serving and fills as before; retention evicts
  the least recently used content down to 90% of the budget on its next
  delete-mode run. Without retention in delete mode, nothing is evicted,
  unless the proxy sets `cache.evict_interval` (section 4a).
- `repo_usage` is not carried by bundles (it is derived; the target's
  triggers count what it imports) and holds no blob reference.
- Tests required, beyond the usual coverage: one test per counted table
  and per trigger event; the quota check on each enforcing write,
  including a write that frees bytes on an over-quota repository;
  concurrent publishes racing for the last bytes on Postgres and on the
  in-memory store, with exactly the writes that fit succeeding and usage
  equal to a recompute; reconcile correcting injected drift while writers
  run; the eviction plan's order, target, protections, min_age and
  re-check; the per-format refusal; and an e2e with a real npm client
  refused over quota.

## Amendment: per-namespace quotas (QUOTA-3, 2026-12-17)

Section 1 and section 8 deferred a quota per namespace. This amendment
adds it, with the mechanism of sections 2 and 3 repeated one level down:
a counter kept by triggers, and a limit passed with the write.

### A fixed namespace per format

The namespace of a row is a function of its name alone, fixed per format.
There is nothing to configure about what a namespace is.

| Format | Name stored | Namespace |
|---|---|---|
| npm | `@scope/pkg`, `pkg` | the scope with its `@` (`@scope`); an unscoped package has none |
| OCI | `team/app`, `team/tools/cli`, `app` | the first path segment (`team`); an image without a slash is its own namespace (`app`) |
| generic | the file's path | the first directory (`releases` of `releases/1.0/a.bin`); a file at the root has none |
| Maven | `groupId:artifactId` | the groupId, whole (`com.example`; `com.example.sub` is another namespace) |
| PyPI, apt, rpm | a flat name | none |

In SQL it is `usage_namespace(name, oci)`: the first path segment for the
OCI tables always, and for `hosted_files` when the name has a slash, else
the part before the first colon, else none. `meta.HostedNamespace` and
`meta.OCINamespace` are the same rule in Go, and a Postgres test holds the
two together. The rule reads the shape of the name, not the repository's
format, because a trigger does not know the format; the formats' name
syntaxes keep the shapes apart (an npm or PyPI name has no colon, a Maven
name no slash). A generic file at the root whose name has a colon is
counted under the text before the colon, which matters only to an operator
who sets a limit under exactly that text.

A row with no namespace is counted in the repository only and is under no
namespace limit.

### The counter

Migration `0029_namespace_quotas.sql` adds

```sql
CREATE TABLE repo_namespace_usage (
    repo      text COLLATE "C" NOT NULL,
    namespace text COLLATE "C" NOT NULL,
    bytes     bigint NOT NULL DEFAULT 0,
    files     bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (repo, namespace)
);
```

and a second set of statement-level triggers (`<table>_usagens_ins`,
`_upd`, `_del`) on the three hosted counted tables: `hosted_files`,
`oci_manifests` and `oci_blob_links`. `artifacts` gets none: a proxy has
no hard limit (section 4), so its fills do not pay for a counter nobody
reads. Each trigger sums its transition tables by repository and
namespace and upserts the differences, as `usage_track` does per
repository. The migration creates the triggers, then backfills from the
rows, in one transaction, as 0020 did. It is additive: a replica of the
previous release fires the triggers with its writes and sets no limit.

**No new lock order.** Postgres fires the triggers of one event in name
order, and `..._usage_*` sorts before `..._usagens_*`, so a statement
upserts its repository's `repo_usage` row before any namespace row. A
namespace row is therefore only ever locked by a transaction that holds
its repository's usage row: writers to one repository already serialize
there (section 2), the namespace rows add no contention and no deadlock
that the repository rows did not have, and the check below is exact for
the same reason the repository's is. The trigger names carry that order.
The `usage_track` of 0020 skips an update that changes no repository
total (a rename into another namespace of the same size), and the
namespace trigger then took that repository's usage row itself, after
the rows of the repositories whose totals did change: out of repository
order, so two statements over the same repositories could deadlock. The
migration therefore replaces `usage_track`: an update of a hosted or OCI
table takes the usage row of every repository whose totals or namespace
counters it changes, once, in repository order. An update of `artifacts`
(proxy content, in no namespace) is as before. Reconcile's rewrite of the
namespace rows relies on a namespace row never being written without its
repository's row held.

The cost is one more upsert per namespace per writing statement of a
hosted repository, whether or not a limit is set. The counters are kept
always rather than only for namespaces with a limit, so that setting a
limit needs no backfill and no agreement between replicas about which
namespaces are counted.

A namespace whose content is all deleted keeps a row of zeros until the
next reconcile, which rewrites the repository's namespace rows from its
content under the usage row lock it already takes (section 5). Readers
leave zero rows out.

### The limit

```yaml
repositories:
  - name: npm-internal
    type: hosted
    format: npm
    quota:
      max_bytes: 107374182400       # optional once namespaces is set
      namespaces:
        "@acme": 10737418240        # 10 GiB for the scope @acme
        "@tools": 1073741824
```

`quota.namespaces` maps a namespace to a hard limit in bytes. It is
allowed on hosted npm, OCI, generic and Maven repositories; a key must be
one namespace of the format, in the grammar its handler accepts (an npm
scope with its `@`, an OCI path component, a groupId of dot-separated
segments without a colon; no slash), so that a limit which could never
bind fails validation, and each limit positive. `quota.max_bytes` may
be left out when `namespaces` is set. A namespace that is not listed has
no limit of its own; there is no default for unlisted namespaces and no
pattern (considered below).

Enforcement is section 3's, one level down. The writes that pass
`MaxBytes` also pass `NamespaceMaxBytes` (the repository's map, from the
writing replica's configuration): `PutHosted`, `LinkOCIBlob`,
`PutOCIManifest`, `PromoteHosted` for the target, and bundle import's
writes unless `--ignore-quota`. The store sets the transaction-local
`stowhouse.namespace_quota` to `{"<repo>": {"<namespace>": <bytes>}}`;
`usage_namespace_add`, after its upsert, raises SQLSTATE `SQ002` when the
statement increased the namespace's bytes and the new total is over its
limit. The store maps it to the same `*meta.QuotaError`, with `Namespace`
set and the namespace's numbers, so every caller that answers
`ErrQuotaExceeded` answers this too: 403 for a publish or push (`DENIED`
for OCI), 409 for a promotion, a quota refusal for an import unit, audited
and counted as `over_quota`. The message names the limit that refused:
`namespace @acme of repository npm-internal is over its storage quota
(quota.namespaces): U bytes used of M; this publish adds N bytes`.

Both limits bind: a write must fit its repository's `max_bytes` and its
namespace's limit, and the refusal names the first one the statement
meets (the repository's, whose trigger fires first). As in section 3, a
write that frees bytes or adds none is never refused, so a namespace over
a lowered limit can still delete and shrink. The sum of the namespace
limits may exceed `max_bytes`; that is the operator's choice.

The in-memory store computes namespace usage from its content on every
read and checks the limits under the content mutex, as it does for the
repository.

**Early check.** `meta.CheckQuota` looks at the repository's limit and
`meta.CheckNamespaceQuota` at the namespace's (committed usage only, one
counter read by `GetNamespaceUsage`); the handlers call both through
`hosted.CheckQuotaIn(ns, size)` before they read a body: generic PUT, Maven
PUT, an npm publish and an OCI blob upload into a full namespace are refused
without reading it. As for the repository it is only an early answer from
committed usage: the transaction decides.

**Imports.** A bundle import and a replicated page plan a batch before
they write it (ADR 0039), so they do check early: each unit is held to
its namespace's committed usage plus what the batch has already admitted
to that namespace (a shrink earlier in the batch included), before the
repository's limit, and a unit its namespace refuses reserves nothing of
the repository's. The counter of a namespace is read once per batch
(`meta.Usage.GetNamespaceUsage`; until 2026-12-19 every counter of the
repository was listed). A unit whose write the transaction then refuses
gives its reserved bytes back, to the repository and to the namespace,
and the units of the batch refused on their account are planned again
(ADR 0039, amendment of 2026-12-19). Under
`-on-conflict fail` a batch over a namespace limit therefore stops
before any of it is written, and what depends on a refused unit (the
index of a refused child manifest) is refused with it. The write's
transaction still binds when a client fills the namespace in between.

The counters trust what a record says, so an import checks it first. A
declared size must be the size of the blob it names (hosted files and
OCI manifests), a `hosted_file` record's name must be its path, a Maven
version's files must lie in `<group path>/<artifactId>/<version>/` (and
its coordinates hold no path separator) under a name starting with
`<artifactId>-<version>`, and an npm version's file must
be its tarball, `<name>/-/<base>-<version>.tgz`: those handlers serve and
authorize a file as the package its path spells, so a file elsewhere
would be counted in one namespace and served from another. OCI content
is stored under the image name its record gives. PyPI, apt and rpm
names have no namespace; their file placement is checked all the same
since 2026-12-19, because their handlers too serve and authorize a file
as the package its path spells (ADR 0039, amendment of 2026-12-19, which
lists each format's rule). A bundle that breaks one of these is refused
before anything is applied (a false size as an invalid bundle, a
misplaced file by the preflight), and a page before any of it is.

### The check at the end of the transaction

*Amendment of 2026-12-19 (#267).* The limits of `quota.max_bytes` and
`quota.namespaces` are judged on what a transaction adds in net, at its
commit, not per statement. A publish writes one statement per file, so a
replacement of Maven files of 1 and 9 bytes by 9 and 1 under a 10-byte
limit passed through 18 bytes and was refused although it ends at 10.

Migration `0039_quota_net_change.sql` makes `usage_add` and
`usage_namespace_add` only count, and note in the transaction-local setting
`stowhouse.usage_net` (repository to namespace to bytes, `''` for the
repository itself) what the transaction has added; a rolled-back savepoint
restores it with the counters. Two deferred constraint triggers
(`repo_usage_quota`, `repo_namespace_usage_quota`, queued only when the
transaction set `stowhouse.quota` or `stowhouse.namespace_quota`, so other
writes pay nothing) fire at the commit: when the transaction's net change is
positive and the counter is over its limit they raise `SQ001` or `SQ002` with
the same DETAIL as before (the bytes before the transaction, its net change,
the limit), so the `*meta.QuotaError`, its message and the status every
caller answers are unchanged. A transaction that frees bytes or adds none is
never refused. The row stays locked from the first upsert until the commit,
so the check is exact for the same reason as before. The error now surfaces
at the commit instead of at the write; the stores map it in both places.
A replica of the previous release sets the same two settings and is held to
its limits by the same triggers (its writes are counted by the new
functions); it answers `SQ003` below as a failure.

**Unmeasured blob links.** The backfill of 0020 and 0029 counts a blob link
whose size was never measured (`oci_blob_links.size IS NULL`: written before
0020 or by an older replica) as zero. A repository or namespace under a limit
that holds such a link would admit more than its limit by their size, so the
same deferred check refuses a transaction that adds bytes under a limit while
the repository (or the namespace) holds one: SQLSTATE `SQ003`,
`QuotaError.Unmeasured`, 403 `DENIED` for OCI, with the message `holds OCI
blob links whose size is not measured yet ... writes that add bytes are
refused until the usage reconcile has measured them`. Writes that free bytes
or add none, reads, and every repository without a limit are unaffected; the
reconcile job (`UnsizedBlobLinks`, `SetBlobLinkSize`) measures the links, after
which writes pass again. Measuring before enforcement starts was rejected: a
migration cannot read the blob store. The in-memory store behaves the same.

Ordering with #169 (a delta table for the usage counter, decided against
below, so this ordering note is kept only for the record): both change the
same triggers. This change keeps `repo_usage` and `repo_namespace_usage` as
the counters and moves only the check; a delta table replaces where the
count is written and can keep `usage_quota_check` as it is, reading the
total from the sum.

### A delta table: decided against

*Amendment of 2026-12-21 (#169).* The counter stays in place: `repo_usage`
and `repo_namespace_usage` keep one row per repository (and namespace),
updated by the statement-level triggers. No migration, no ADR of its own.

What the row costs: the upsert locks the repository's row from the first
statement that counts until the commit, so the transactions that write one
repository commit one after the other; writes to different repositories do
not wait. Measured with `pgbench` on PostgreSQL 16 (4 cores, local socket,
`fsync` on, 16 clients; a transaction inserts 3 files and commits, the
shape of a small publish; the model tables carry the same trigger shape as
`usage_track`, not the full schema):

| Workload | No counter | In-place counter | Delta rows (one per file) |
|---|---|---|---|
| 16 clients, one repository | about 8,800-12,500 tx/s | about 1,250-1,490 tx/s | about 880-1,060 tx/s |
| 16 clients, 100 repositories | about 8,900 tx/s | about 6,700 tx/s | about 5,100 tx/s |
| 1 client | about 3,700 tx/s | about 3,900 tx/s | not measured |

So the ceiling is roughly 1,250 such transactions a second for one
repository, about 3,000 file records a second, with all clients writing
the same repository; a registry publishes far less than that, because
each publish also writes its blobs to the blob store first, outside the
transaction. The row lock is held for the database part of a write only.

Why a delta table was not built:

- It does not remove the wait where it matters. A limit is checked on the
  total at the commit (previous section), and an exact total of "counter
  plus deltas" under concurrent writers needs the writers of that
  repository serialised again, by a lock on the repository or on the
  fold. Repositories without a limit would gain, but they are the ones
  that never wait on the check, and the contention is the same row.
- A plain insert per file was not faster in the measurement above (the
  extra index and sequence cost more than the lock saved), at one
  repository and at a hundred.
- It adds a fold job, a table that grows between folds, reads that sum
  rows (the quota check, `GET .../usage`, the metrics, the retention
  recheck of ADR 0040), and a second path for the reconcile to keep
  right, for a load nobody has.

When to revisit: if `pg_stat_activity` or a profile shows writers to one repository waiting on
`transactionid` or `tuple` locks of `repo_usage` for a substantial share
of the write, with the database part of a write (not the blob store) the
limiting step. The cheaper steps come first: a statement per publish
rather than per file, and the existing per-statement aggregation of the
trigger, which already sums a batch before it locks. A delta table with a
folded total, checked without a lock for repositories under a limit with
a safety margin, would then be a new decision and its own ADR, because it
makes the limit approximate.

### Reading it

`meta.Usage.ListNamespaceUsage(repo)` lists a repository's namespaces
with their bytes and files, and `GetNamespaceUsage(repo, namespace)`
reads one of them by its key. *Amendment of 2026-12-19 (#267):*

- `GET /api/v1/repositories/{name}/usage` (`getRepositoryUsage`) lists the
  repository's `namespaces`: every one that holds something or has a limit,
  each with `namespace`, `bytes`, `files` and `limit_bytes` (0 for none).
  `GET /api/v1/usage` lists only the namespaces that have a limit, so the
  list of every repository stays bounded by the configuration (API contract
  1.23.0, additive).
- The repository page of the UI has a Namespaces table (the ones with a
  limit first, then the largest, at most 50), and the storage page marks a
  repository that has namespace limits and how many are over.
- Metrics: `stowhouse_repository_namespace_usage_bytes`,
  `stowhouse_repository_namespace_usage_files` and
  `stowhouse_repository_namespace_quota_bytes`, labelled `repo` and
  `namespace`, only for namespaces that have a limit, so the series are
  bounded by the configuration.

### Considered

- **A default limit for every namespace, or patterns** (`"*"`,
  `"@team-*"`). The trigger would need pattern matching on every write
  and an order between patterns. Exact names are what the issue asked
  for; a default can be added as one more key of the setting.
- **Counting only namespaces that have a limit.** Above: it needs a
  backfill whenever a limit is added and replicas that agree on the set.
- **Deriving the namespace from the repository's format** (the store
  would pass the format, or the trigger would look it up). The triggers
  must count writes from every path and release without being told, and
  the configuration is not in the database (ADR 0007).
- **Deeper namespaces** (two OCI path segments, a groupId prefix).
  A fixed rule per format keeps one counter per row; the first segment
  is the tenant boundary in the layouts we know.

### Tests required

The namespace of each name shape in Go and in SQL; each counted table and
trigger event per namespace; the limit on each enforcing write, including
one that frees bytes in a namespace over its limit and one refused by the
repository's limit instead; publishes racing for a scope's last bytes
while another scope publishes, with exactly those that fit succeeding and
the counters equal to a recompute, on Postgres and on the in-memory
store; the migration's backfill; reconcile correcting injected drift; the
per-format refusal for npm and OCI and the promotion's 409.
