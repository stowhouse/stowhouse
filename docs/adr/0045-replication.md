# 0045 Replication between installations

Date: 2026-11-27
Status: Accepted; amended by 0058 (signed feed pages) and 0125 (runtime
configuration). Builds on ADR 0020 (authorization), ADR 0023 (workload
identity), ADR 0038 (blob GC), ADR 0039 (bundles: the record format and
the apply path) and ADR 0040 (retention). M5-REPL-1 implements the source
side (sections 1 to 4), the transport and the target's pull loop
(sections 5 to 7); M5-REPL-2 makes the target's writes go through the
import apply path of M5-BUNDLE-2 (section 7, "Implementation status").

## Context

ADR 0039 moves an installation's state in a signed file. M5 also asks for
continuous replication: a hosted or OCI repository in one installation
(the **source**) mirrored, minutes behind, by a repository in another
(the **target**), for a second region, a disaster-recovery site or an
edge cache that must keep serving when the link is down. ADR 0039 fixed
the encoding (its record lines, section 8) and said that replication
pulls a change feed in that format plus blobs by digest, and carries
deletes. What it left open:

- what the feed is, and how a reader knows it has seen every change up
  to a point when transactions commit out of order;
- what a `delete` line carries;
- how the target authenticates, and what it may read;
- how retention (ADR 0040), which deletes rows on the source, reaches
  the target without ever bringing deleted content back;
- what the target judges, and what happens when both sides host a name.

Facts in the code that shape the design:

- **Every write to hosted and OCI content is a store transaction,** but
  there are many of them: publish, dist-tag and deprecation changes,
  unpublish and delete (hosted and admin API), manifest push and delete,
  tag delete, blob links, promotion, retention's conditional deletes
  (`Delete*If`), GC never (it removes bytes only). A feed written by
  hand in each would be one forgotten call away from a target that
  silently diverges.
- **Records reference each other.** A dist-tag names a version, a tag a
  manifest, an index its child manifests, a manifest its blob links
  (`MANIFEST_BLOB_UNKNOWN`). The import methods check these invariants as
  the client paths do (ADR 0039 section 4), so a target must receive a
  record after what it depends on.
- **Attestations and SBOMs are keyed by coordinates,** not by repository
  (ADR 0025, ADR 0036), and the target's provenance, signature and SBOM
  rules read them.
- **Postgres `bigserial` values commit out of order.** A transaction can
  take sequence value 5, another 6, and 6 commit first. A reader that
  saw 6 and stored "after 6" would never see 5.
- **Reads are judged on every request** (ADR 0003) by the serving
  installation's own rules, OSV snapshot and trusted root.

## Decision

### 1. The change feed: last change per key, written by triggers

Migration 0022 adds:

```sql
CREATE SEQUENCE repository_changes_seq;
CREATE TABLE repository_changes (
    repo text COLLATE "C" NOT NULL,
    kind text COLLATE "C" NOT NULL,   -- a record kind (ADR 0039 section 2)
    key  text[] COLLATE "C" NOT NULL, -- the record's key, as record.Key() gives it
    seq  bigint NOT NULL,
    changed_at timestamptz NOT NULL,
    PRIMARY KEY (repo, kind, key)
);
CREATE UNIQUE INDEX repository_changes_feed ON repository_changes (repo, seq);
CREATE TABLE replication_source (   -- one row
    singleton boolean PRIMARY KEY CHECK (singleton),
    enabled boolean NOT NULL,          -- the triggers record changes
    backfilled boolean NOT NULL,       -- existing keys are recorded
    enabled_at timestamptz
);
```

One row per key that ever changed, holding the sequence number of its
**latest** change. The feed is not a log: a version published, retagged
and deleted is one row whose `seq` moved three times. This compacts
itself (the table is bounded by the number of keys ever written, not by
the number of writes), and it means a reader never replays a state that
no longer exists, which is what makes deletes safe (section 4).

**Triggers write it, not the store methods.** A row trigger on each
replicated table maps the row to its record kind and key:

| Table | Kind | Key |
|---|---|---|
| `hosted_names` | `hosted_name` | repo, name |
| `hosted_versions` | `hosted_version` | repo, name, version |
| `hosted_files` with a version | `hosted_version` (files are nested) | repo, name, version |
| `hosted_files` without one | `hosted_file` | repo, path |
| `hosted_dist_tags` | `hosted_dist_tag` | repo, name, tag |
| `oci_blob_links` | `oci_blob_link` | repo, name, digest |
| `oci_manifests`, `oci_manifest_refs` | `oci_manifest` | repo, name, digest |
| `oci_tags` | `oci_tag` | repo, name, tag |
| `attestations`, `sboms` | the `hosted_version` or `oci_manifest` of every repository holding those coordinates (section 3) | |

An UPDATE that changes a key records both the old and the new key. The
trigger functions run with the migration's search_path (`SET
search_path FROM CURRENT`), so a session that writes a replicated table
with another search_path (an admin's psql, a pooler) still finds the
feed's tables and functions; a write never fails for it.
Every write path, present and future, retention's and the admin API's
included, feeds replication without knowing it, and so does a replica of
the previous release during a rolling upgrade.

**Only a source records.** An installation is a source only when its
configuration says so (`replication: {source: true}`); otherwise the
feed and blob endpoints are not mounted (`404`) and no credential can
turn the feed on. The triggers return at once unless the
`replication_source` row is enabled, so an installation that never
serves a feed keeps an empty table. The first feed request of a source
enables it (`meta.Replication.EnableReplicationSource`): one enable runs
at a time (a session advisory lock of its own; a concurrent request
answers `503` at once). It sets the flag under the feed's lock taken
exclusively (below), so no READ COMMITTED writer that read the flag as
off commits after it, then records every existing key in batches of
1000 keys, one transaction each, so a repository that predates
replication replicates whole and no single transaction holds a large
backfill. Until the backfill has finished the feed answers `503` with
`Retry-After`; a request runs it for at most 20 seconds and the next
carries on where it stopped. A key a writer changes during the backfill
is recorded by its trigger and skipped by the backfill. A REPEATABLE
READ or SERIALIZABLE writer reads the flag through a snapshot that may
predate enabling, after the backfill has passed its rows, so it records
its changes whatever the flag says (`repository_changes_enabled()`
checks `transaction_isolation`); none of the store's writers use those
levels, and recording is always safe. The in-memory
store of the tests, which has no
triggers, derives the same rows by comparing its state with the last
state it recorded whenever the feed is read; the feed's contract (the
latest change per key, put or delete decided by the snapshot, numbers
that only grow) is the same, and a conformance suite runs the same
scenarios against both.

**Ordering without gaps.** The triggers are `DEFERRABLE INITIALLY
DEFERRED` constraint triggers, so they run at commit. Each first takes
the feed's advisory lock **shared**, transaction-scoped (the two-key
form, which never collides with ADR 0009's one-key job locks), then
reads the flag and takes `nextval`; the lock is held until the commit
is visible. Writers share the lock, so they never wait for each other.
A feed reader (and an export, whose manifest records the feed's head)
takes the same key **exclusively** as a session lock *before* it begins
its `REPEATABLE READ` transaction, runs the transaction's first
statement, which fixes the snapshot, and releases the lock at once.
Taking it waits for every writer that holds it shared, so every writer
that took a sequence number before the snapshot has committed and is in
it; every writer after takes a higher number. A reader that sees `seq`
N therefore sees every committed change below N. Aborted transactions
leave gaps, which are harmless.

While a request for the lock exclusively waits, every new request for it
shared (every writer's commit) queues behind it, so one long commit in
flight would stall every writer until the reader got the lock. A reader
or an enable therefore waits at most two seconds (`lock_timeout`, set on
its session for the lock alone): past that it gives up, the feed answers
`503` with `Retry-After`, and the writers proceed. An export, which is
not in a hurry, tries again in turns until its context ends.

The cost, measured in where anyone waits: a writer's commit waits only
while a reader fixes its snapshot (one statement), and a reader waits
for the commits in flight. On an installation that is not a source, each
changed row of a replicated table still queues a deferred trigger event
and, at commit, takes the shared lock and reads the one-row flag table;
nothing is written. A bulk import queues one event per row, as any
deferred constraint does. The migration creates the triggers, which
takes a `SHARE ROW EXCLUSIVE` lock on each replicated table for the
migration's transaction (writes wait, reads do not); it creates no rows,
so it is quick.

**Beside the usage triggers (ADR 0044).** The same tables carry the
quota's statement-level `AFTER` triggers, which lock the repository's
`repo_usage` row during the statement and hold it to commit. The feed's
triggers run later, at commit, take only the feed's shared lock and the
`repository_changes` rows of the keys they record, and never touch
`repo_usage`; the usage triggers never touch the feed's tables. A feed
reader takes the exclusive lock on its own session before its
transaction begins and, holding it, runs one plain `SELECT`, which waits
for no row lock. So a writer may wait for the reader (behind the
exclusive request) and the reader for writers (holding the shared lock),
but the reader waits for nothing a writer could be waiting on: there is
no cycle. Enabling and the backfill touch only `replication_source` and
`repository_changes`. A reconcile that sets an OCI blob link's measured
size updates the link's row, so on a source that link is sent again
once, which the target applies as a no-op replace. Two writers that
record the same keys at commit in opposite orders can deadlock on
`repository_changes` rows; Postgres aborts one, as with any row
conflict. Such writers already conflict on the content rows the keys
describe, which orders them first, so this needs an unusual pair (facts
of the same coordinates written by two transactions that also record
other keys). The store's writers to replicated tables run their
transaction again, up to three times, when Postgres aborts it as a
deadlock victim (`40P01`) or a serialization failure (`40001`), during
it or at commit (`inTxRetry`); their transactions set every result
afresh and take their blob guard anew (pins are rows, which a rolled
back transaction leaves in place), so running one again is safe.

**Feed size.** The table holds one row per key ever written to a
source's replicated repositories, deletes included (a delete is a key
whose row is gone); `stowhouse_replication_feed_keys` reports it (the
planner's estimate on Postgres) on each feed request.

**Not in the feed:** runtime configuration, federation rules, the proxy
cache and the OSV snapshot (the promotions log travels as facts since the
amendment of 2026-12-19, "the promotions log, the retry list and the
target's access"). Replication
mirrors a repository's content; each installation keeps its own rules
(ADR 0007), its own OSV sync and its own cache. A bundle
(ADR 0039) remains the way to move those.

### 2. The feed endpoint

`GET /api/v1/replication/{repo}/feed?after=<seq>&limit=<n>` answers
`200` with `Content-Type: application/x-ndjson` and the headers:

- `Stowhouse-Install-Id`: the source's `gc_state.install_id`;
- `Stowhouse-Feed-Next`: the cursor to send next (the highest `seq` in
  the page, or `after` when the page is empty);
- `Stowhouse-Feed-Head`: the highest `seq` of the repository, for lag.

The page is read in one REPEATABLE READ, read-only transaction: the
change rows with `seq > after` in `seq` order (`limit` defaults to 500,
at most 5000), then, for each, the row its key names **as of the same
snapshot**. The page is built in memory and sent with its
`Content-Length`, so a target reads either all of it or an error, never
a truncated page that looks complete; once it passes 32 MiB it takes no
further change (it always takes one), and `Stowhouse-Feed-Next` is the
last change it took. A page never exceeds the bound the target reads
(32 MiB plus one record plus 16 MiB for the change it took past the
budget, with what that depends on, and 50 lines per change of the
largest page; one limit shared by both sides): a change whose lines
would take it past ends the page before that change, and a first change
that cannot fit at all (a manifest index with an enormous closure) is
refused with a `500` naming the change, a log line and
`stowhouse_replication_feed_too_large_total{repo}`, rather than sent as
a page the target would refuse. The feed of that repository waits until
the change is superseded or the bound is raised in a new release. A row that exists is a `put` line in the record format; a key
with no row is a `delete` line. The trigger's `TG_OP` is not stored: what
a change *is* is decided when it is read, so a put followed by a delete
of the same key can never be applied in the wrong order.

**Dependencies come first.** Because a key's row carries only its
latest `seq`, a record can move after what depends on it: a child
manifest re-touched by a new attestation now sorts after the index that
lists it. So every `put` line is preceded by the current state of what it
depends on, read in the same snapshot:

- `hosted_version`: its claim (`hosted_name`), and the attestations and
  SBOMs of its coordinates;
- `hosted_dist_tag`: the version it names, with that version's
  dependencies;
- `oci_manifest`: the blob links of its blob references, its child
  manifests (recursively, children first) and the attestations and SBOMs
  of `oci/<name>@<digest>`;
- `oci_tag`: its manifest, with that manifest's dependencies.

A record is written at most once per page. The target's apply is an
idempotent upsert (`replace`, ADR 0039 section 4), so a record sent
twice across pages costs a comparison and nothing else.

**The record format** is ADR 0039's envelope, version for version. A
bundle reader still refuses `op: delete`; the feed reader accepts it.

### 3. Attestations and SBOMs travel with their versions

They are facts about coordinates, which several repositories may hold,
so they have no repository and no change row of their own. They are
carried as dependencies of a `hosted_version` or `oci_manifest` put
(section 2), and a trigger on `attestations`, `sboms` and
`sboms` records a change of the `hosted_version` (same name and
version, any ecosystem but `oci`) or `oci_manifest` (same name, version
the digest, ecosystem `oci`) of every repository that holds them, so a
fact added after its version is re-sent with it. Matching by name and
version across ecosystems may send a few extra facts; ADR 0039 already
accepts that ("carrying a few extra facts is harmless"). The feed never
deletes an attestation or SBOM on the target: another repository there
may hold the same coordinates. They are kept, as import keeps them, and
reads re-verify them against the target's trusted root anyway (ADR 0039
section 5).

### 4. Deletes, and never resurrecting retention-deleted content

A `delete` line's `rec` is the key, as an array in the kind's key order:

```json
{"kind": "hosted_version", "v": 1, "op": "delete", "rec": {"key": ["npm-internal", "left-pad", "1.3.0"]}}
```

This amends ADR 0039's "rec holds only the key fields": one shape for
every kind, validated against the kind's key arity (`record.Kind.Key`),
each field storable and the repository field non-empty. The decoder is
strict and fuzzed like the others.

Retention (ADR 0040), unpublish, the admin API and GC-driven nothing:
every row removal is a trigger event, so it reaches the target as a
`delete` at the key's latest `seq`. The guarantees against resurrection:

- **A key's last change wins.** Because the feed holds only the latest
  change per key and decides `put` or `delete` from the snapshot, a stale
  `put` of a deleted key cannot be served after its `delete`: there is
  no older row to serve.
- **The cursor only moves forward,** and only after a page is applied.
  A target that crashes mid-page re-reads from its stored cursor and
  gets the current state, which for a deleted key is the delete.
- **The blob endpoint serves only digests the repository references
  now** (section 5), so a target cannot fetch the bytes of content the
  source has deleted, even with an old page in hand.
- **The target runs no retention of its own** on a replicated
  repository (`retention` and `replication` are refused together): its
  content is the source's, and a target-side delete would only be undone
  by the next change of the key, or not, depending on timing.
- **A bundle seed** starts the cursor at the bundle's
  `source.changes_seq`, read in the export's snapshot (ADR 0039 section
  1), so every delete after the snapshot reaches the target and none
  before it is needed.

**Tombstone pruning and the re-seed horizon** (REPL-3, amends the
paragraph this replaces: "tombstones are kept; pruning them is a
follow-up"). Tombstones (change rows of deleted keys) are kept forever
unless the source sets `replication.tombstone_retention` (top-level block,
needs `source: true`, at least 24h, default 0: keep). With it:

- **The pruner** runs hourly on every replica of the source under the
  cluster lock `replication-prune`. One statement per batch of 1000
  (`meta.Replication.PruneTombstones`) deletes the change rows last
  changed before `now - tombstone_retention` (now by the database's
  clock, which timed the changes; a run reads it once) whose key has no
  row (the test the feed makes when it reads a change), lowest `seq`
  first, at most 20 batches a run (a backlog is worked off over several
  runs; the position and the next-run time the replicas share are
  stored, see the amendment of 2026-12-21), and in
  the same statement raises `repository_change_horizons.horizon` of each
  repository it pruned to the highest `seq` it removed there (migration
  0030). It takes no feed lock: a writer that changes a doomed key first
  gives it a new `seq`, and the delete removes only the `seq` it chose,
  and one that comes second records its change afresh; a feed reader's
  snapshot sees the removed rows and the horizon together or not at all.
  A put is never pruned.
- **The horizon** is per repository and only grows. A target whose cursor
  is at or above it has applied every pruned delete. The feed's head
  (`Stowhouse-Feed-Head`) and a bundle's `source.changes_seq` are never
  below a horizon, so a bundle exported after a prune seeds a target the
  feed accepts. Every page carries `Stowhouse-Feed-Horizon`.
- **Below the horizon.** A request with `0 < after < horizon` is answered
  `410 Gone` with `{"error": ..., "code": "reseed_required", "horizon":
  N}`: the target may have missed a delete the feed no longer holds. The
  puller fails the round with `ErrReseedRequired`
  (`reason="reseed_required"`), applies nothing, leaves its cursor and
  records the error in its state, on every round until an operator
  re-seeds it: it never goes on to keep versions the source deleted.
- **Starting from nothing, and the bootstrap horizon.** A request with
  `after=0` and no `bootstrap` is a target with no state: the feed's
  current state is everything it needs, and it is always served. Its
  later pages have cursors below the horizon too (the surviving changes
  keep their sequence numbers), so the target stores, **before it applies
  its first page**, a state with cursor 0 and the page's
  `Stowhouse-Feed-Horizon` as `replication_state.bootstrap_horizon`
  (migration 0030), and sends `bootstrap=<that>` on every later request.
  The feed serves a cursor below the horizon when `bootstrap` equals the
  horizon: everything the target holds was read after those tombstones
  were pruned, and a later delete of it has a sequence number above that
  horizon, so pruning it moves the horizon and ends the exemption. A
  target that crashed between applying its first page and storing its
  progress resumes with its stored state, not as an empty one. A page
  that takes every remaining change answers `Stowhouse-Feed-Next` = the
  head, so the cursor passes tombstones pruned above the last surviving
  change instead of resting below the horizon.
- **Resetting state is not a re-seed.** Deleting the `replication_state`
  row of a replica that still holds content (section 7, "A different
  source") makes it a target with no state: it replays from 0 and keeps
  what the source deleted and pruned. That reset is safe only for an
  empty replica, or while the source has pruned nothing for the
  repository (horizon 0) **and** holds everything the replica does: a
  horizon of 0 alone is not enough after switching sources, since the
  new source sends no delete for a package it never held. The puller's
  messages and operations.md say so.
- **Rolling upgrades.** The check is made by the replica serving the
  request, and a replica of the previous release makes none. Pruning is
  off by default and the previous release refuses the configuration key,
  so it can only begin once the configuration naming it is rolled out;
  operators are told to do that in a rollout after the one that upgrades
  every source replica. No gate in the database enforces it: one would
  have to make old replicas refuse to serve, which they cannot learn.
  Targets must be upgraded first too: a target of the previous release
  sends no `bootstrap` and stores no bootstrap horizon, so its initial
  sync of a pruned repository is refused from its second page on and it
  reports the 410 as a fetch error, not `reseed_required`. A target of
  either release that has finished its initial sync is unaffected.
- **Re-seeding in place** was not done with REPL-3; the amendment of
  2026-12-19 ("re-seed in place") adds it, with the refusal of a first
  pull into a repository that holds content, the pruner's gate for
  rolling upgrades and the source naming a target of the previous
  release.

Alternatives not taken: a horizon for the whole installation (one busy
repository would force every repository's targets to re-seed); refusing
`after=0` below the horizon (a new target could never start); pruning by
default (an upgrade must not make a target that is merely slow need a
re-seed).

### 5. The blob endpoint

`GET /api/v1/blobs/{digest}?repo=<repo>` streams the blob, with
`Content-Length` and `Stowhouse-Digest`. It answers `404` unless the
repository **references the digest now**: a hosted file of it, one of its
OCI manifests or blob links, or the attestation bundle or SBOM document
of coordinates it holds (`meta.Replication.RepoHoldsBlob`, one indexed
`EXISTS` per column). Being able to replicate one repository never
reads another's bytes. The target verifies every blob with `blob.Put`'s
expected digest, so a corrupt or substituted response is refused. The
target reads at most the size the record declares (a blob link declares
none: then the repository's upload bound), and a `Content-Length` that
disagrees fails before anything is stored.

Neither endpoint calls `format.Deps.Touch`. A replica's download is a
copy, not a use; counting it would reset `last_accessed` for every
version once on every replica, and keep alive content nobody uses.
Downloads served by the target are tracked on the target. The
consequence: an `unused_for` rule on the source sees only the source's
own clients. An operator whose clients all use the target should not set
`unused_for` on the source; or set `report_access` on the target (the
amendment of 2026-12-19), which carries the target's downloads back.

### 6. Authorization: a `replicate` scope, workload identity preferred

Both endpoints require the new **`replicate`** scope on the repository
(`auth.ActionReplicate`): a token, robot token or workload identity rule
with `scopes: [replicate]` and the repository (or `*`), and no path
patterns (replication copies the whole repository). Anonymous read never
grants it, and `read` does not imply it, because the feed bypasses the
source's read-time policy: it returns every version, including those the
source's rules refuse to serve (a too-young or malicious version that is
still stored). The target judges them again itself (section 7). Admin
tokens hold every scope, as always.

**Credentials.** The target sends `Authorization: Bearer <credential>`,
taken from one of:

- `token_file`: a file re-read on every request, for a **workload
  identity** JWT (ADR 0023), such as a projected Kubernetes service
  account token with the source's audience. This is the recommended
  setup: nothing long-lived, nothing to rotate, and the source maps the
  target's identity to `replicate` with a federation rule.
- `token_env`: an environment variable holding a source token, as
  `dsn_env` holds the Postgres DSN, for installations with no shared
  issuer.

**Not chosen:** signing each request with the bundle Ed25519 keys (ADR
0039 section 3). It would add a third credential type to the
authenticator, with replay windows and clock-skew rules, to authenticate
a GET that TLS already protects; the federation machinery already gives
short-lived, audience-bound credentials. Robot tokens are never carried
by bundles or replication (ADR 0039 decision 1), so a `token_env` target
holds a token the source minted for it. Signed feed pages, for a feed
relayed through an untrusted party, were a follow-up here; ADR 0058 adds
them (amendment below).

### 7. The target: pull, cursor, lock, policy

A hosted or OCI hosted repository with a `replication` block:

```yaml
- name: npm-internal
  format: npm
  type: hosted
  replication:
    source_url: https://stowhouse.eu.example.com
    source_repo: npm-internal        # default: this repository's name
    token_file: /var/run/secrets/stowhouse/replication/token
    interval: 30s                    # default 30s
    page_size: 500                   # default 500, at most 5000
    skip_publish_policy: false       # admin switch, as import's --skip-publish-policy
```

- **Read-only for clients.** `hosted.deployment` must be `read_only`
  (the default when `replication` is set), so publishes, deletes and tag
  moves are refused; promotions into it are refused too (a read-only
  repository otherwise takes them, ADR 0035), because a replica holds
  only its source's content. Replication writes through the apply path,
  which is not a client write, as import is not. Only repositories in
  the file may replicate: a runtime repository could otherwise send the
  server's environment variables or files to a host its admin chose, the
  reason upstream credentials are file-only (ADR 0022).
- **Pull, not push.** The target asks; the source keeps no state per
  target, needs no route to it and no credentials for it. A target
  behind NAT or in a DMZ works. A source can serve any number of
  targets, and a target catches up after any outage by reading from its
  cursor.
- **The loop** runs on every replica of the target, every `interval`,
  under the cluster lock `replication:<repo>` (`meta.TryLockContext`,
  so a replica that loses its database session stops). It reads its
  state (`replication_state`: cursor, source install id, last success,
  last error), fetches a page, decodes every line strictly, refuses a
  kind a feed does not carry or a record of another repository than
  `source_repo` (a compromised source cannot write elsewhere in the
  target), refuses an attestation or SBOM whose coordinates no version
  or manifest put in the same page holds (the source sends facts only
  with their version, so any other is not this repository's), rewrites
  the repository field to the target's name, fetches the
  blobs the puts reference and the target lacks, hands the page to the
  applier and, once the applier returns, stores the new cursor. A full
  page is followed immediately by the next.
- **Bounds.** A page body is read up to the source's 32 MiB budget plus
  one record and room for its dependencies, and at most 50 lines per
  change of the largest page; past either the page is refused
  (`reason="decode"`). A response body that makes no progress for two
  minutes is abandoned with its request, so a stalled source cannot
  hold the cluster lock. A page that does not move the cursor although
  the source's head is ahead fails the round rather than spinning.
- **Resume.** The cursor is stored after each applied page; everything
  in a page is idempotent, so a crash redoes at most one page.
- **A different source.** If `Stowhouse-Install-Id` differs from the
  stored one (the source was restored from a backup, or the URL now
  points at another installation), the loop stops and reports it: the
  cursor means nothing there. An operator resets the state (`DELETE
  FROM replication_state WHERE repo = ...`, or re-seeds from a bundle).
- **Blobs** are fetched before the page is applied, each pinned as
  ADR 0038 requires: `blob.Put` pins the digest it writes; a digest the
  target already holds is pinned with `meta.BlobGC.PinBlobs` and then
  Stat'ed, exactly as ADR 0039 section 6 does for import. The pins are
  passed to the applier, whose transactions check them (`guardBlobRefs`).
- **The applier is import's.** Records are applied by the same code as
  `stowhouse import --on-conflict=replace` (ADR 0039 sections 4 to 6):
  the same store import methods and invariant checks, the GC guard, the
  quota hook, `hosted_names` claims and the dependency-confusion rules
  that read them, and the same audit. Replication passes the page's
  lines, the pins and the actor `replication:<source_url>#<source_repo>`.
- **Policy at the target.** As decided for BUNDLE-1 (decision 3 and its
  follow-through), the applier judges each hosted or OCI unit by the
  target's promote- and publish-stage rules by default; a refused unit is
  skipped, reported and audited (`import_refuse`), and the cursor moves
  on. `skip_publish_policy: true` is the audited admin switch. Reads on
  the target are judged by its own rules either way.
- **The applier's contract** (`replication.Applier`). Lines are applied
  in order: a page's deletes come first, dependants before what they
  depend on (a dist-tag before its version, a tag before its manifest,
  a manifest before its blob links), then its puts, each after what it
  depends on. Deleting a hosted version deletes its files and
  dist-tags, and deleting a manifest its tags, as the source's store
  does, so the order within a page never matters for correctness;
  deleting a key the target does not hold is a no-op. A put the target
  refuses, and every put that depends on one (a dist-tag naming a
  refused version), is skipped and reported in `ApplyReport.Refused`,
  never an error.
- **Refusals are retried.** Rules that depend on time (`min-age`, a
  cooldown) refuse a version today and admit it tomorrow, but the
  cursor has moved on. The puller keeps the refused puts, in order, and
  applies them again at the start of every round, before the new page;
  a newer change of the same key (its delete, or a newer put) drops
  the old one. The list holds at most 1000 records
  (`stowhouse_replication_retry_records`; the excess is counted by
  `stowhouse_replication_retry_dropped_total` and arrives only when the
  source changes the key again or the target is re-seeded). Their blobs
  stay pinned; the pins are taken again once half of `gc.pin_ttl` has
  passed, or when the list holds a blob this replica has no pin for.
  The list is stored (`replication_refusals`: kind, key, the record
  line as the target applies it, the page's sequence number, the last
  reason and the first refusal time) in the same transaction as the
  cursor that moves past it, and read at the start of every round under
  the cluster lock, so a restart or another replica taking the lock
  carries on with it. Deleting a repository's `replication_state` row
  deletes its refusals with it.
- **Conflicts.** The target is read-only, so the only content it holds
  under the repository is the source's, from replication or a seed
  bundle: `replace` is always right. A name claimed in another of the
  target's repositories (a group's dependency-confusion rules, ADR 0032)
  is the target's own business and is judged as any claim is: the
  replicated claim lands in the replicated repository only.

### 8. Metrics and failure modes

Metrics, labelled by target repository:

- `stowhouse_replication_lag_seconds`: now minus the time of the last
  page that reached the source's head;
- `stowhouse_replication_lag_changes`: `Stowhouse-Feed-Head` minus the
  stored cursor after the last page;
- `stowhouse_replication_records_total{op}`: lines applied, by `put` or
  `delete`;
- `stowhouse_replication_blob_bytes_total`: blob bytes fetched;
- `stowhouse_replication_errors_total{reason}`: `fetch`, `decode`,
  `blob`, `apply`, `source_changed`, `reseed_required`, `not_empty`,
  `state`;
- `stowhouse_replication_last_success_timestamp_seconds`;
- `stowhouse_replication_retry_records` and
  `stowhouse_replication_retry_dropped_total`: the refusals being
  retried, and those the full list could not keep.

On the source, `stowhouse_replication_feed_keys` (unlabelled) is the
feed's size.

| Failure | Behaviour |
|---|---|
| Source unreachable, 5xx, timeout | the round fails, `errors_total{reason="fetch"}`, retried next interval; the target keeps serving what it has |
| 401 or 403 | as above, with the status in `last_error`; nothing is applied |
| A line that does not decode (newer kind version, bad record) | the page is refused whole, `reason="decode"`; the cursor does not move. A newer source needs a newer target (ADR 0039: targets upgrade first) |
| A blob that 404s (deleted on the source since the page was read) | the page is refused, `reason="blob"`; the next round reads the current state, in which the key is a delete |
| A blob of a retried refusal that 404s (deleted on the source; its delete is on a later page) | the record is parked: kept in the retry list and `replication_refusals` with the reason, not applied; the round applies the rest and moves the cursor; the blob is asked for again each round until the record is superseded |
| A blob whose bytes do not match | refused by `blob.Put`, `reason="blob"` |
| `ErrBlobUnpinned` at apply (pins expired, GC deleting) | the page is retried next round, re-pinned |
| A record the target's policy refuses | skipped and audited by the applier, with the records that depend on it; the cursor moves on; retried every round until admitted or superseded |
| A page or response body past its bound, or a stalled body | the round fails, `reason="decode"` or `"fetch"`; nothing is applied |
| Another replica holds the lock | this replica skips the round |
| The lock's session dies mid-page | the context ends, the page is abandoned uncommitted past the batch in flight; the new holder resumes from the cursor |
| The source's install id changed | the loop stops for that repository, `reason="source_changed"` |
| The source database restored to an older state | caught by the install id only if the restore changed it (ADR 0038's epoch'd marker); otherwise the target is ahead of the source and sees no changes until the source passes its cursor. Restores are an operator event: re-seed |

## Consequences

- A hosted or OCI repository can be mirrored to any number of
  installations with one config block on each target and one
  `replicate` grant on the source. The source holds no state per target.
- Every write path feeds replication through triggers; adding a write
  path needs nothing, adding a replicated table needs a trigger and a
  record kind (and `TestEveryTableCarriedOrListed` names the table).
- Writers to hosted and OCI tables never wait for each other; they
  wait only while a feed reader fixes its snapshot. An installation that
  is not a source records nothing.
- Deletes, retention's included, propagate; nothing deleted on the
  source can come back on a target.
- Replica downloads are not use on the source (section 5), unless the target sets `report_access` (amendment of 2026-12-19).
- New migration 0022: `repository_changes`, its sequence and triggers,
  `replication_source`, `replication_state` and `replication_refusals`.
  New top-level config `replication.source`. New lock names `replication:<repo>`. New
  scope `replicate`. New config block `replication`. No new
  dependencies.
- Tests required: the feed predicate for each kind and each write path
  (publish, dist-tag, deprecate, unpublish, promote, retention delete,
  manifest push and delete, tag delete, attestation added later) on the
  memstore and Postgres; commit-order sequencing under concurrent
  writers (Postgres); the dependency closure (a child re-touched after
  its index; a tag before its manifest); deletes never followed by a
  stale put; the delete record codec and its fuzz target; the blob
  endpoint's reference check; the `replicate` scope; the puller's
  cursor, resume, install-id change, lock and failure handling; the
  `replication` config validation.

## Implementation status

M5-REPL-1 implements sections 1 to 8 except the applier itself.
Replication defines the interface it calls (`replication.Applier`): a
target repository, the page's decoded lines (repository already
rewritten), the pins it took for every referenced digest, the actor and
`SkipPublishPolicy`.

M5-REPL-2 makes bundle import's apply path that applier:

- **A batch entry point.** `bundle.ApplyPage` takes one page: its decoded
  lines, the pins replication took (the blobs already in the store) and
  the actor. It runs import's own plans and writes (`applyRecords`, the
  loop `bundle.Import` runs over a file), under `replace`, with no
  `bundle_imports` row and no `meta.LockBundleImport`: the puller holds
  `replication:<repo>`, so a replicated page neither blocks nor waits for
  an operator's import. Puts are applied in kind order, as a bundle's
  are, so a fact is written before the version it is judged with. A page
  holding a record of another repository, of a kind the repository does
  not hold, or of a kind a feed never carries is refused whole before
  anything is written. A blob link's size, which the quota counts
  (ADR 0044), is read from the blob store, which holds the blob by then;
  the `oci_blob_link` record needs no size field.
- **Deletes.** Each delete line goes through the store's delete method of
  its kind (a hosted version with its files and dist-tags, a generic
  file, a dist-tag, a name claim, an OCI tag, a manifest with its tags, a
  blob link), a no-op when the target lacks the key, audited as
  `hosted_delete`. A key the target still refers to (a claim whose name
  has versions, a manifest an index lists, a link a manifest references)
  is kept rather than failing the page: the source removes those only
  after what refers to them, so the target's reference is to content the
  next pages remove. The applier reports it (`ApplyReport.Kept`) and the
  puller logs and counts it (`stowhouse_replication_deletes_kept_total`),
  so a target that diverges shows it.
- **SBOMs follow their unit.** SBOMs are keyed by coordinates across
  repositories and read unverified by SBOM rules, so a page's SBOMs are
  applied after its other records, and only those whose version or
  manifest the target holds and the page did not refuse; the others are
  refused as dependencies and retried with their unit. A source can no
  longer plant an SBOM for coordinates by sending it with a version the
  target refuses. Attestations still go first (rules judging the version
  read them), are stored unverified, and every read verifies them
  against the target's trusted root.
- **Missing dependencies.** A manifest whose child or blob link the
  target does not hold (refused, or a retried record parked because its
  blob is gone) is refused as a dependency (`ErrOCIRefUnknown` at the
  write), with the tag naming it, rather than failing the round.
- **Refusals.** Import's refusals (policy, quota, dependency, and the
  bare claims it never writes) map to `[]Refusal` one to one, each
  reason naming the stage and rule; the puller stores them with the
  cursor (`replication_refusals`) and retries them.
- **Wiring.** A server given no applier uses its own
  (`server.pageApplier`): `ApplyPage` over its stores and configuration,
  its policy engines (`bundle.PolicyEngines` over the node's facts) and
  its audit. Every repository with a `replication` block starts a
  puller with it; the server no longer refuses to start.
- **Retried refusals whose blob is gone.** A retried record whose blob
  the source answers 404 for is parked (section 8), where M5-REPL-1
  failed the whole round on it.

Follow-ups from review: a parked record's blob is asked for, and the
retry list re-pinned, on every round until the record is superseded
(bounded by the retry list, but a cost per round); and a bare claim
refused with its version is audited as `import_refuse` again on every
retry. REPL-3 implements tombstone pruning and the re-seed horizon
(section 4): `replication.Pruner`, `meta.Replication.PruneTombstones`,
the feed's 410 and the puller's `ErrReseedRequired`
(`replication.TestReseedHorizon`, `.../TombstonePrune` in both stores'
conformance suites, `config.TestTombstoneRetention`); the in-place
re-seed command came with the amendment of 2026-12-19, and so did the
promotions log, the persisted retry list and the target's access
(amendment "the promotions log, the retry list and the target's
access"). Signed feed pages are ADR 0058 (amendment below).

| Predicate | Test |
|---|---|
| Every write path records its key's change, one row per key at its latest seq | `meta.TestInMemoryReplication/FeedWritePaths`, `meta.TestPostgresReplication/FeedWritePaths` |
| A deleted key reads as a delete above the cursor; republished, a put again | `.../FeedDeleteWins` (both stores) |
| OCI links, manifests, tags and their deletes | `.../FeedOCI` (both stores) |
| Attestations and SBOMs added later re-send their versions, in their ecosystem | `.../FeedFacts` (both stores) |
| Retention's conditional delete reaches the feed | `.../FeedRetention` (both stores), `replication.TestFeedDeleteNeverResurrects` |
| Sequence numbers follow commit order under concurrent writers: a reader following its cursor misses nothing | `.../SeqConcurrent` (both stores; the Postgres run exercises the shared and exclusive locks) |
| Nothing is recorded until the installation is a source; enabling backfills existing keys, in batches | `.../SourceGate` (both stores), `meta.TestPostgresBackfillBatches`, `replication.TestSourceEnable` |
| A page's rows are prefetched with one query per kind and read the same as single lookups | `meta.TestPostgresReplication/*` (every `readFeed` compares them) |
| Paging, head, argument checks; export snapshot's `ChangesSeq` | `.../FeedPaging` (both stores), `bundle.TestExportChangesSeq` |
| Blob endpoint serves only digests the repository references now | `.../RepoHoldsBlob` (both stores), `replication.TestBlobEndpoint` |
| Dependencies precede dependants in a page; each record once per page | `replication.TestFeedDependencies`, `replication.TestFeedPage` |
| Deletes come first, dependants first; a version's delete takes its dist-tags | `replication.TestFeedDeletesDependantsFirst` |
| A hosted version carries the facts of its repository's ecosystem only; the target refuses facts no page version holds | `replication.TestFeedFactsOfOtherEcosystems`, `replication.TestPullerFailures/fact_of_no_version` |
| Refused puts, and puts depending on them, are skipped, retried each round, dropped when superseded, bounded | `replication.TestPullerRetriesRefused`, `replication.TestRetrySupersededAndBounded` |
| The source never renders a page past the target's bounds; a change that cannot fit is refused loudly | `replication.TestRenderPageCap` |
| A feed read or enable that cannot take the feed's lock promptly answers 503; an export waits in turns | `meta.TestFakeFeedBusy`, `meta.TestPostgresFeedLock`, `replication.TestFeedBusy` |
| One enable at a time | `meta.TestPostgresFeedLock` |
| A REPEATABLE READ writer whose snapshot predates enabling still records | `meta.TestPostgresRepeatableReadWriterRecorded` |
| Writes from a session whose search_path lacks the store's schema succeed and are recorded | `meta.TestPostgresTriggersForeignSearchPath` |
| Writers retry a deadlocked or serialization-failed transaction | `meta.TestFakeInTxRetry` |
| Refusals are stored with the cursor and survive a restart or a lock handover | `.../Refusals` (both stores), `replication.TestRetrySurvivesRestart` |
| Only `replication.source: true` serves the feed; otherwise 404 and the feed stays off | `server.TestReplicationSourceOptIn`, `config.TestReplicationSourceFlag` |
| Page body and line bounds; blob size bound; stalled body; no-progress page | `replication.TestDecodePageBounds`, `replication.TestPullerFailures/blob_*`, `replication.TestPullerIdleTimeout`, `replication.TestPullerFailures/no_progress` |
| Unauthenticated requests learn nothing of which repositories exist | `replication.TestFeedAuthorization` |
| A token is sent over https only (http for a loopback host) | `config.TestReplicationConfig` |
| Every kind's put and delete; page byte bound; unreadable changes refused | `replication.TestRenderEveryKind`, `replication.TestRenderBounds` |
| A deleted version is never sent as a put again, even from cursor 0 | `replication.TestFeedDeleteNeverResurrects` |
| `delete` lines: encode, decode, arity, refusal by a bundle reader | `record.TestDeleteLines`, `record.TestDeleteRefusals` |
| Fuzz: record lines with deletes; the target's page reader | `record.FuzzDecode`, `replication.FuzzDecodePage` |
| `replicate` scope required; read does not imply it; anonymous never; no path patterns | `auth.TestAuthorizeReplicate`, `config.TestReplicateScope`, `replication.TestFeedAuthorization` |
| Puller: applies under the target's name, pins and fetches only missing blobs, stores cursor and install id, metrics | `replication.TestPullerReplicates` |
| Puller: partial pages followed at once; Run stops with its context | `replication.TestPullerPages` |
| Puller: a changed source stops the loop | `replication.TestPullerSourceChanged` |
| Puller: each failure leaves the cursor, records and counts the error | `replication.TestPullerFailures`, `replication.TestPullerLockAndState` |
| Config: `replication` block, read-only default, no retention, file only | `config.TestReplicationConfig` |
| Promotion into a replica refused | `promote.TestPromoteRefusals/into_a_replica` |
| Two nodes: source endpoints and a target's puller | `server.TestReplicationBetweenServers` |
| A node with no applier given applies with bundle import's: replicated, refused (stored for retry), deleted | `server.TestReplicationAppliesByDefault`, `server.TestRefusals` |
| A page is applied as import applies it, in kind order, idempotently, replacing the target's rows; audited as the page's actor | `bundle.TestApplyPage`, `bundle.TestApplyPageReplaces` |
| Every delete kind through the store's delete; absent keys skipped; keys the target still refers to kept | `bundle.TestApplyPageDeletes` |
| Policy, dependency and quota refusals reported with kind, key, stage and rule; nothing of them written; the SBOM of a refused version not stored | `bundle.TestApplyPageRefusals` |
| An index whose child the target lacks is refused with its tag, not a failed page | `bundle.TestApplyPageMissingChild` |
| Kept deletes counted, not a failed round | `replication.TestPullerCountsKeptDeletes` |
| A page that does not fit its repository, an option missing or a blob unpinned is refused before any write | `bundle.TestApplyPageRefusesMisfits`, `bundle.TestApplyPageStoreErrors` |
| A retried refusal whose blob 404s is parked, persisted, and applied once the blob is back; a page blob's 404 still fails the round | `replication.TestRetryParksBlobGone`, `replication.TestPageBlobGoneFailsRound` |
| Two installations with real clients: npm, PyPI and an attested OCI image replicated and served; a refused version recorded and not served; a source delete propagates; a restarted target resumes from its cursor | `e2e.TestReplication` |

## Amendment (2026-12-19): a replicated version put carries the version's whole file set

Section 1 nests a version's files in its `hosted_version` record, and a
change to any of them sends the version again with the files it holds
now. The applier compared and wrote only the paths the record lists
(`planVersion`, `filesDiff`), as a bundle import does. So when the source
removed some files of a version and kept the version (retention trimming a
Maven SNAPSHOT build, ADR 0049; a `DELETE` of one file), the put found the
remaining files identical and the target kept the rest until the whole
version was deleted at the source. Section 4's "every row removal reaches
the target" did not hold for a file inside a version that stays.

- **The contract.** A `hosted_version` put in a feed page is the version
  as the source holds it at the page's snapshot, with every file of it.
  The target makes its version equal to it: a file the target holds under
  the version at a path the record does not list is removed in the
  transaction that writes the record. The feed already rendered the whole
  version, so the wire format, the record version and the source do not
  change; only the target's reading of a put does.
- **Not for a bundle import.** `stowhouse import` writes into a repository
  that takes client writes and may hold files of its own under a version
  the bundle carries (ADR 0039). It keeps leaving them, under every
  `--on-conflict`. The applier tells the two apart by its entry point
  (`ApplyPage` or `Import`), not by an option a caller could set.
- **The store.** `meta.HostedPublish.ExactFiles` (with a version, without
  `AddToVersion`): a publish that replaces the version removes its files at
  paths not in `Files` and returns them (`HostedPutResult.Removed`). They
  are deleted before the publish's own files are written, so the usage
  triggers (ADR 0044) see the freed bytes first and the quota is judged on
  what the version ends with; a refused write removes nothing. Cached
  policy decisions of the coordinates are forgotten as for any replaced
  file. Both stores; conformance `HostedExactFiles`.
- **Planning.** For a page, the applier lists the target's files of the
  version (`HostedFileFilter.Version`, served by the index on repo, name,
  version) and counts a file the record lacks as a difference, so a put
  that only removes files is written, not found identical, and the early
  quota check subtracts their sizes. Applying the same page again is a
  no-op.
- **Audit.** Each removed file is an event `hosted_delete` in the
  replicated repository with the version's coordinates, the page's actor
  (`replication:<source_url>#<source_repo>`), and the path, digest and
  size, beside the put's own `import` event.
- **Refusals.** A version the target's policy or quota refuses is not
  written, so its extra files stay until the put is admitted (it is
  retried, section 7) or the source deletes the version.
- **Retention on a replica is still refused.** The rule was never there to
  cover this gap: a replica's content is its source's, and a target-side
  delete would be undone by the key's next put (section 4). With this
  amendment the reason given holds without exception (the source's
  retention reaches the target as deletes, of versions and now of files
  inside one), so nothing is loosened.
- **A target seeded before this change** converges version by version, as
  each one changes at the source. A version that never changes again keeps
  what it holds; re-seeding the repository (section 4) clears it at once.

| Predicate | Test |
|---|---|
| An exact publish removes the version's unlisted files, counts their bytes as free in the same write, leaves other versions alone | `meta.TestInMemoryHosted/HostedExactFiles`, `meta.TestPostgresStore/HostedExactFiles` |
| A page's put removes target-only files, audits each, restores the usage, and is identical when applied again | `bundle.TestApplyPageRemovesUnlistedFiles` |
| A bundle import leaves the target's own files, also under `replace` | `bundle.TestImportKeepsTargetOnlyFiles` |
| Two nodes: files the source removes from a kept version leave the target | `server.TestReplicationRemovesTrimmedFiles` |

## Amendment (2026-12-19): an image name's claim precedes its content

Section 1 orders a `put` after what it depends on. An oci record was
ordered after its blob links and manifests, not after the claim of its
image name, although the target claims a name by itself with the first
content it writes under it (ADR 0041). When the content's change had a
lower sequence than the claim's (the claims migration 0027 backfilled
follow the content already in the feed; a blob re-linked after its claim
changed), the target's claim carried the writer and time of the
replicated content, and the source's claim record, arriving later, found
a claim and left it.

- **The order.** An `oci_blob_link`, `oci_manifest` or `oci_tag` put is
  preceded, in its page, by the `hosted_name` record of its image name as
  the source holds it in the page's snapshot, once per name and page. The
  dependency list of section 1 gains: `oci_blob_link`, `oci_manifest`:
  the claim of the image name. A name without a claim at the source (a
  replica of a release before the claims wrote it) is sent without one,
  and the target claims it by itself, as before.
- **Wire format.** No new record kind, field or record version: a page
  holds a `hosted_name` line it would otherwise have held later or not at
  all. The applier already writes `hosted_name` before the oci kinds. A
  target of this release reads a source of the previous one and the
  reverse.
- **Reconciling.** Under `replace` an oci `hosted_name` record whose
  writer or time differ from the target's claim replaces them
  (`Imports.ReplaceHostedClaim`; the plan counts it as replaced, and an
  equal claim as identical, so applying a page again is a no-op). A page
  is always applied under `replace`. A bundle import does so only with
  `--on-conflict=replace`; under `fail` and `skip` an existing claim is
  kept and is not a conflict, as before.
- **A target seeded before this change** converges name by name, as each
  name's claim or content is sent again. A name whose claim record the
  target's cursor has passed and whose content never changes keeps the
  attribution it has; re-seeding the repository (section 4) corrects it
  at once. The name is internal either way.
- **Cost.** The source reads the claims of a page's image names in the
  page's prefetch, one query per page.

| Predicate | Test |
|---|---|
| A page writes each image name's claim before the name's first oci record, once, and reads it once | `replication.TestFeedClaimsBeforeOCIContent` |
| A page corrects a claim the target made by itself; applied again it is identical | `bundle.TestApplyPageOCIClaimAttribution` |
| A bundle import corrects it under `replace` and keeps it under `skip` and `fail` | `bundle.TestImportOCIClaimAttribution` |
| Two nodes, one record a page: the target's claim is the source's although the content's change precedes the claim's | `server.TestReplicationOCIClaimBeforeContent` |

## Amendment (2026-12-19): re-seed in place, the bundle cursor command, and the re-seed conditions checked in code

Section 4 left the re-seed to the operator: empty the replica and pull
again, or import a bundle and insert the state row by hand, with four
conditions to check by reading a manifest. Nothing stopped a replica that
held content from pulling from cursor 0 and keeping what its source no
longer had, and two cases of a rolling upgrade were told to operators
only. This amendment enforces them. It replaces section 4's "Not done"
(the in-place re-seed) and "Resetting state is not a re-seed", and adds
to its "Rolling upgrades" and "A bundle seed".

- **A first pull needs an empty repository.** A target with no state is
  sent the source's current state and no delete for anything else. Before
  it stores its first-page state the puller lists what the repository
  holds of the kinds a feed carries (the export snapshot, stopped at the
  first row); if it holds any, the round fails with `ErrTargetNotEmpty`
  (`reason="not_empty"`), nothing is applied, and the refusal is stored:
  a `replication_state` row with the error and an empty
  `source_install_id`. `meta.ReplicationState` allows that only with
  cursor 0, bootstrap horizon 0 and no success, and
  `ReplicationState.Started` is false for it: every reader treats it as
  no state, so the next round checks again. A target with state, which
  includes one that crashed after its first page, is never checked.
  Refused rather than warned: a warning leaves the replica diverging for
  good, and the repair is now one command. Alternatives not taken: a
  configuration key to allow it (a key for a state that is never right),
  and deleting the extra content automatically on a first pull (a
  `source_url` typed wrong would empty a repository without anyone asking).
- **Re-seed in place** (`replication.Puller.Reseed`, `stowhouse
  replication reseed`). Under `replication:<repo>` it reads the source's
  feed from cursor 0 to its head, sending `bootstrap` from the second
  page on as an initial sync does, applies each page through the applier
  as a round does, keeps the set of keys the feed named as held (a later
  delete of a key removes it from the set), then lists the repository
  (the export snapshot) and deletes every key not in the set through the
  applier, as delete lines in the feed's order (dist-tags and tags,
  versions and files, manifests, blob links and claims; a manifest an
  index lists is kept until the index is gone, so kept deletes are
  applied again while a pass removes some). Only then it stores the
  state, with the refusals of the read, in one transaction. Why this is
  the source's state at the cursor: sequence numbers are taken in commit
  order, so a key the source holds and the reader has not reached is
  above the reader's cursor, and a key deleted during the read is a
  delete on a later page or above the final cursor; the deletes the feed
  no longer holds are keys the source does not hold, which the
  comparison removes; and the source serves the later pages only while
  its horizon is the first page's, so a prune during the read fails the
  re-seed instead of hiding a delete. A `hosted_version` put removes the
  files the source no longer lists (the amendment above), so kept
  versions converge too. Attestations and SBOMs are not deleted, as the
  feed never deletes them. A failure stores nothing and deletes nothing;
  it is run again. It is a dry run unless `-apply`: the feed is read,
  nothing is fetched or written, and the keys it would delete are listed.
  It is the repair for `reseed_required`, `source_changed` and
  `not_empty`. It runs as a command beside the node, like `import`,
  because it needs an operator's decision and the node's stores, not a
  request path; it holds the source's key set in memory.
- **The bundle cursor** (`replication.Puller.Seed`, `stowhouse
  replication seed REPO BUNDLE_ID`) writes the state the manual `INSERT`
  wrote, from the manifest `bundle_imports` kept of an import on this
  installation, so the cursor is that of a bundle this installation
  verified and applied. It refuses unless: the manifest's
  `selection.repos` is empty or lists `source_repo`; the repository's
  name is `source_repo`; `source.changes_seq` is above 0; the last import
  of the bundle is `done` with no conflict and no refusal counted; the
  repository holds content; and it has no started state. `--map` on
  import (ADR 0039 follow-up) would change the name condition; until then
  it is exact. Not checked, because nothing records it: that the
  repository was empty before the import.
- **The pruner waits for older replicas.** Every session of this release
  carries `/hz1` in its `application_name`, before retention's and GC's
  tags (ADRs 0038 and 0040 use the same mechanism). On every run, under
  its lock and before it removes anything, the pruner lists the stowhouse
  sessions without it (`meta.Replication.PreHorizonSessions`) and, while
  there is one, prunes nothing (`ErrOldReplicas`,
  `stowhouse_replication_prune_blocked`). This is the gate section 4 said
  could not exist in the database: it does not make old replicas refuse,
  it keeps the horizon from moving while one could serve below it. It
  sees sessions, not intentions: a replica of an older release started
  after pruning began is not stopped. A minimum-version row that every
  replica checks before serving was not taken: releases that predate the
  row cannot check it, and those are the ones the gate is for.
- **A target of a release from before tombstone pruning** sends no
  `bootstrap`. A request with a cursor above 0, below the horizon, and no
  `bootstrap` can come from nothing else (a target of this release with
  state always sends one), so the source names it: the `410` keeps the
  code `reseed_required` and its error text starts with the instruction
  to upgrade and re-seed, within the 512 bytes such a target keeps of an
  error body; the source logs it and counts
  `stowhouse_replication_feed_old_target_total{repo}`. The response's
  shape is unchanged.
- **The UI** shows a replica's state (source, status, cursor, last
  success, refusals, the refusal and its command; the error text to
  admins only) and a source repository's horizon on the repository's
  page, read from the store (`ui.Replication`); no API route is added.

No migration: `replication_state.source_install_id` is `NOT NULL` and
takes the empty string. No configuration key.

| Predicate | Test |
|---|---|
| A first pull into a repository with content is refused every round, stored and counted; an emptied one starts; a target with state is not checked | `replication.TestPullerRefusesNonEmptyTarget` |
| A state that names no installation is valid only with nothing applied, on both stores | `.../State` (both stores' conformance suites) |
| A dry run lists what the target holds and the source does not and writes nothing; with Apply the deletes are exactly those, dependants first, and the state is stored | `replication.TestReseedInPlace` |
| A re-seed that cannot finish (a prune or another installation during the read, a failing applier, a held lock) deletes nothing and leaves the state | `replication.TestReseedFailuresWriteNoState` |
| Records refused during a re-seed are stored for retry and not deleted as extra | `replication.TestReseedKeepsRefusals` |
| Two nodes with the node's applier: refused first pull, dry run, re-seed, the puller carries on | `server.TestReplicationReseedInPlace` |
| The command: dry run, `-apply`, the lock, a repository without a block | `main.TestCLIReplicationReseed` |
| The bundle cursor's conditions, each refused with nothing written; a fitting cursor installed and followed | `replication.TestSeed`, `main.TestCLIReplicationSeed` |
| The pruner removes nothing while a session of an older release is connected, and prunes once it is gone | `replication.TestPrunerWaitsForOldReplicas`, `meta.TestPrunerGateSeesPreHorizonSessions` |
| A cursor below the horizon with no bootstrap is told to upgrade and re-seed, and counted apart | `replication.TestFeedNamesOldTarget` |
| The horizon of one repository is readable without a feed read | `.../TombstonePrune` (both stores) |
| The repository page shows a replica's state and each refusal with its command, the error text to admins only; a source repository's horizon | `ui.TestRepositoryReplicaState`, `ui.TestRepositoryReseedHorizon` |

## Amendment (2026-12-19): the promotions log, the retry list and the target's access

Issue 146. Four things the first release left as follow-ups.

**The promotions log travels as facts.** A log row (`promotions`) is a
new record kind `promotion`, keyed by its origin `<source install id>/<row
id>`, sent with the version or OCI manifest it names, before it. A
trigger (migration 0038) records a change of every hosted version and
manifest a log row lists, on both of its repositories, so the feed sends
the row again with them (also the source side of a copy, which a promotion
leaves as it is). The feed sends the kind only to a target that asks
(`?promotions=1`); a target of an earlier release asks nothing and gets
none, so a rolling upgrade needs no order. The target writes the row
under its own repository names through bundle import's path
(`bundle.ApplyPage`), whose fact checks refuse a row that names a
repository other than the replicated one or that is not for a version the
page carries; a row the target already holds, by origin, is a no-op. A
row for a version neither repository holds any more (the source side of a
move) is not sent: that key's change is its delete.

**The retry list is persisted, and a parked record costs nothing.** The
refusals stored with the cursor (`replication_refusals`) carry
`parked_at` and `parked_until`, the time a record's blob was first found
gone (the source answered 404) and the time before which the blob is not
asked for again; the delay starts at the replication interval and doubles
up to an hour. A parked record is not pinned and not fetched until due,
whichever replica pulls, and a round with only parked records applies
nothing. The retry list's blob pins are taken once and again only after
half their lifetime (`gc.pin_ttl`), not every round.

**A bare claim refused with its version is audited once.** A retried put
that the target refused before is applied with the reason it was refused
for (`Batch.Retried`); the apply path writes no second `import_refuse`
for an unchanged reason, and a changed reason is audited.

**The target's access goes back to the source.** `report_access` on a
replicated repository (needs `access.enabled`) makes the puller, after
each round, send the last download time of each unit its own clients
fetched (`POST /api/v1/replication/{repo}/access`, at most 5000 a
request, four requests a round) and keep how far it got in
`replication_state.access_reported_at`. The route exists only on a
source with `replication.accept_access: true` (needs `source: true` and
`access.enabled`), takes the `replicate` scope, records only units the
repository holds now, never a time in the future, and treats them as
downloads of the repository (`access.resolution` applies). A failed report
is counted (`stowhouse_replication_access_errors_total`), logged, and does
not fail the round. The feed and blob endpoints still record no access.
Both keys default off.

Migration 0035 is additive (a trigger function, two refusal columns, one
state column); a replica of the previous release runs beside it and writes
rows without the new columns. API contract 1.24.0: `report_access` joins the
repository replication block.

| Predicate | Test |
|---|---|
| The feed carries a log row before its version on request, none otherwise, and the puller hands it to the applier | `replication.TestFeedCarriesPromotions` |
| The page's fact checks refuse a log row of another repository or a version the page lacks | `replication.TestCheckFactsPromotions` |
| A log row is applied once under the target's names | `bundle.TestApplyPagePromotions` |
| A retried bare claim is not audited again | `bundle.TestApplyPageRetryAuditsDependentsOnce` |
| Parked records persist across restarts and replicas and cost no request | `replication` park tests, `.../Refusals` (both stores) |
| Reported access moves the source's last access, once; the route is replicate-scoped | `replication.TestReportAccess`, `replication.TestAccessEndpointAuthorization` |

## Amendment (2026-12-19): signed feed pages (ADR 0058, #168)

Sections 2, 6, 7 and 8 gain what ADR 0058 decides; nothing changes for an
installation that sets neither of its keys.

- **Section 2.** The feed request takes `nonce` (1 to 64 characters of
  `A-Z a-z 0-9 - _`, otherwise `400`). A source with
  `replication.signing_key_envs` adds `Stowhouse-Feed-Signature` to every
  `200`: Ed25519 signatures over a statement of the request as received,
  the install id, next cursor, head and horizon of the answer, and the
  SHA-256 of the body. The body and the four headers are as before.
- **Section 6.** "Authenticated by TLS and the replication token, per
  request" still describes the request. The page is now also
  authenticated on its own, for a target that sets
  `replication.trusted_keys`. Signing each *request* stays not chosen.
- **Section 7.** A target with `trusted_keys` sends a nonce, requires a
  statement signed by a trusted key for the request it made, takes the
  install id, cursor, head and horizon from the statement instead of the
  headers, and compares the body's digest before it fetches a blob, stores
  state or applies a line.
- **Section 8.** `stowhouse_replication_errors_total` gains
  `reason="signature"`; the failure is handled as any refused page (the
  cursor does not move, the error is recorded).

| Failure | Behaviour |
|---|---|
| A page that is unsigned, signed by no trusted key, signed for another request or nonce, or whose body differs from the signed digest, on a target with `trusted_keys` | the page is refused whole, `reason="signature"`; the cursor does not move and no state is written for a first page |

## Amendment (2026-12-21): pruning without a rescan, on one shared schedule (#266)

Section 4's pruner read the whole feed again for every batch and kept its
bound across replicas in `max(pruned_at)`. Migration 0040 changes both;
the contract (retention, horizon, `reseed_required`) is unchanged.

- **Position.** `repository_changes (seq)` is indexed. A batch
  (`meta.Replication.PruneTombstonesAfter`) examines at most
  `meta.TombstoneScanWindow` (10000) changes above a position in
  sequence order, stops before the first change that is not yet older
  than the retention, removes up to 1000 of the tombstones it examined
  (lowest first, raising horizons as before), and returns the position
  reached. A change recorded later has a higher number (the sequence
  only grows; a change older than the retention has long committed), so
  nothing below the position needs another look: the work is linear in
  the feed. `PruneTombstones` is the same from the start.
- **Schedule.** `replication_prune_state` is one row: the next-run time
  (database clock) and the position. Under the lock a run does nothing
  before the time, and every run past the gate stores a new one, nine
  tenths of an interval after it began (half an interval when
  `maxPruneBatches` stopped it with work left). The replicas together
  make one run an interval whether or not there is anything to remove.
  `LastTombstonePrune` is removed from the interface.
- **Unchanged limits.** 20 batches a run and the half-interval spacing
  after a capped run stay (a run now examines up to 200000 changes, so a
  backlog of N changes takes N/200000 runs, at most one every half hour).
  The retention is a minimum, so a slower catch-up harms nothing.

Tests: `replication.TestPrunerReplicasShareTheSchedule`,
`replication.TestPrunerBoundsARun`, `.../PruneResume` (both stores'
conformance suites).

## Amendment (2026-12-23): custom properties (ADR 0098, #378)

- **Section 2.** The feed request takes `properties=1` (or `0`, the default;
  anything else is `400`). With it each `hosted_version` and `hosted_file` put
  has `properties`, `{}` when there are none. Without it the field is left out,
  since a target of an earlier release refuses a field it does not know.
- **Section 7.** A target always asks. An absent field (an earlier source
  ignores the parameter) says nothing: the target keeps the properties it has,
  unless the record changes the bytes.

| Predicate | Test |
|---|---|
| A feed carries properties, `{}` for none, only to who asks; another value is `400` | `replication.TestFeedCarriesProperties` |
| A page sets, changes and removes them, and one that says nothing keeps them | `bundle.TestApplyPageProperties` |
