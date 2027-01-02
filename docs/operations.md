# Operating stowhouse

This page covers what a deployment needs and how a node behaves at run
time. [examples/stowhouse.yaml](../examples/stowhouse.yaml) documents every
configuration setting. `stowhouse check-config -config FILE` validates a file
and prints the effective configuration, with the names of the secret
environment variables and whether each one is set (never their values).
On Kubernetes, the Helm chart in `charts/stowhouse` applies the settings
below ([helm.md](helm.md)). The deb and rpm packages install a systemd service
([packages.md](packages.md)). [hardening.md](hardening.md) lists the settings to
review before production. [migration.md](migration.md) moves an
installation from Nexus or Artifactory.

## Topology

A node is stateless (ADR 0004). All state is in two stores:

- **Metadata**: PostgreSQL (ADR 0009). It holds cached upstream documents,
  the artifact index, cached policy decisions, OSV data, feed state and the
  audit log.
- **Blobs**: artifact and document bytes, addressed by SHA-256, on a
  filesystem (`storage.blob.type: fs`) in S3 (`s3`), in
  Azure Blob Storage (`azure`) or in Google Cloud Storage (`gcs`).

[Sizing](sizing.md) says what decides how many replicas, how much memory and
how many database connections an installation needs, with the benchmark
numbers the project has and a list of what has not been measured.

Several replicas may share one Postgres and one blob store. Work that must
happen once per cluster (the OSV sync, deleting expired decisions) takes a
Postgres advisory lock each time it runs, so you do not need to elect a
leader. Use S3, Azure or GCS for more than one replica. The `fs` backend is for a single
replica, or for several on one shared POSIX filesystem that supports atomic
rename.

## PostgreSQL

- The connection string comes from the environment variable named by
  `storage.metadata.postgres.dsn_env` (default `STOWHOUSE_POSTGRES_DSN`), in
  URL or keyword/value form. It never belongs in the file. Errors and logs
  name the variable, never the value. Use `sslmode=verify-full` outside a
  trusted network.
- **Privileges**: on first start stowhouse creates its schema
  (`storage.metadata.postgres.schema`, default `public`) if it is missing,
  and then its tables. The role needs `CREATE` on that schema. If the schema
  does not exist yet, the role also needs `CREATE` on the database, or
  create the schema beforehand and make the role its owner. Migrations run
  under an advisory lock, so replicas that start together migrate once. A
  database migrated by a newer stowhouse is refused, never migrated down.
- **`application_name`** is always
  `stowhouse/<version>/b<13 characters>/hz1/ret1/gc-guard` (or
  `<your application_name>/b.../hz1/ret1/gc-guard`): `/b...` is a hash of the
  schema and of the blob store the process writes to, for
  [moving the blobs](#moving-the-blobs-to-another-store); blob garbage collection
  uses the `/gc-guard` suffix, and retention the `/ret1/gc-guard` one, to
  refuse delete runs while an older replica is connected (see "Blob
  garbage collection" and "Retention policies"); a replication source's
  tombstone pruner uses the whole `/hz1/ret1/gc-guard` suffix the same way
  (see "Replication").
- **Connection poolers**: put PgBouncer (or any pooler) only in **session
  mode** in front of stowhouse. Schema migrations and the cluster locks
  (OSV sync, decision and negative-cache GC) are session-level advisory
  locks held on one pinned connection, which transaction or statement
  pooling breaks silently.
- **Pool size**: `max_conns` (default 16) per replica. A held cluster lock
  pins one connection of a separate lock pool, so held locks never take
  connections that queries need. Batch policy evaluation uses up to half the
  query pool, at most 8, in parallel per request. Size Postgres
  `max_connections` for `replicas × max_conns` plus a few connections per
  replica for held locks, plus headroom.
- **Idle and old connections**: `min_conns` (default 0, at most `max_conns`)
  is how many connections a replica keeps open while idle. Raise it if the
  first requests after a quiet period must not wait for a connection to open.
  `conn_max_lifetime` (default `1h`, must be positive) is how long a
  connection is used before it is replaced, which spreads the load again
  after a database failover. Both are under `storage.metadata.postgres`.
- The `audit_log` table grows by a row for every artifact served, for ever,
  unless `audit.retention` is set ([Audit log](#audit-log)). Prefer it to a
  `DELETE` of your own, which also takes the rows that say which versions are
  refused.

## Upgrades

Schema migrations run at startup, forward only, under an advisory lock, each
in one transaction; a binary older than the database schema refuses to
start. Take a database backup before an upgrade that adds migrations
("Backup and restore").

**Before an upgrade, `stowhouse migrate status`** lists the migrations the
database has and those the new release would add, and says which of these keep
writes waiting. Run it with the **new** binary and the installation's own
configuration, while the old replicas serve:

```
stowhouse migrate status -config FILE           # for people
stowhouse migrate status -config FILE -json     # for scripts
```

It only reads: one read-only transaction with a 10-second statement and a
2-second lock timeout, no migration lock, and neither the schema nor
`schema_migrations` is created when missing. (`stowhouse migrate nexus` and
`artifactory` are something else: they copy repositories from another
registry.)

| Exit status | `state` | Meaning |
|---|---|---|
| 0 | `up_to_date` | Nothing to apply |
| 4 | `pending` | The new release applies migrations when it starts. This says nothing about whether they block writes: read the report |
| 1 | `incompatible`, or no report | Do not start this release on this database yet; the problem is listed. Also any error, such as a database that does not answer |
| 2 | no report | Usage error |

For each pending migration, `blocks writes` (`blocks_writes`) is:

- **yes**: writes to a table that exists already wait while the migration
  indexes, scans or rewrites stored rows, or it updates or deletes them.
  Postgres keeps every lock to the end of the transaction, so a lock that is
  short in itself counts when longer work follows it in the same migration.
- **unknown**: it has a statement the check does not know, printed with the
  reason. Read the migration's file and its entry below. Never take it for
  harmless. A `yes` can have such statements as well.
- **rows** ("only of the keys it inserts"): it adds rows to an existing table;
  only a write of one of the same keys waits.
- **briefly**: it locks tables but changes only the catalog. The lock still
  waits for transactions that hold the table, a `pg_dump` for example, and
  everyone else queues behind it; migrations with a `lock_timeout` give up
  after it instead.
- **no**.

Below it are the tables, the kind of lock and what waits for it, with the
planner's row estimate and the size including indexes. The answer follows from
the kind of statement and not from the size: `yes` on a table of a few kB is
over at once, and on one of many GB calls for a quiet window. An index that a
migration creates with `IF NOT EXISTS`, and that you built beforehand, is seen
and counts as brief; its definition is not compared. What triggers and cascading
foreign keys do on other tables is not followed.

Problems (`incompatible`) are a database newer than the binary, which the
server refuses too; a gap in the recorded versions, or a version recorded under
another name, **which the server does not check: it would start** and apply only
what follows the highest version; a relation that a pending migration creates
and that exists already, so that the migration would fail; and an invalid index
that a migration would keep. No checksums are recorded, so an edited migration
is not found.

On Kubernetes, run it as a Job from the new image with the ConfigMap and the
Postgres Secret of the installation (the names are those the chart gives a
release named `stowhouse`), and without the chart's labels, so that no Service
sends it traffic:

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: stowhouse-migrate-status
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: stowhouse
          image: ghcr.io/stowhouse/stowhouse:<new version>
          args: [migrate, status, -config, /etc/stowhouse/config/stowhouse.yaml]
          env:
            - name: STOWHOUSE_POSTGRES_DSN
              valueFrom: {secretKeyRef: {name: stowhouse-postgres, key: dsn}}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}
          volumeMounts:
            - {name: config, mountPath: /etc/stowhouse/config, readOnly: true}
      volumes:
        - name: config
          configMap: {name: stowhouse}
```

`kubectl logs job/stowhouse-migrate-status` has the report. Kubernetes calls the
Job failed for every status but 0, so tell "pending" from an error by the
container's exit code: `kubectl get pods -l job-name=stowhouse-migrate-status -o
jsonpath='{.items[0].status.containerStatuses[0].state.terminated.exitCode}'`.

**The configuration schema is frozen for 1.x**
([ADR 0061](adr/0061-configuration-freeze-and-upgrade-policy.md)). A file
that loads on one minor release loads on the next: a minor may add keys
(omitting one keeps the old behaviour), but never removes, renames or retypes
one, and never changes what an omitted key does. `version: 1` stays the only
value, and the loader stays strict, so a key of a newer release is an error
for an older binary (to roll back, remove the new keys). A key to be retired
is first marked deprecated, keeps working with a startup warning for at
least two minors, and is removed only at 2.0; none is deprecated at 1.0. The
upgrade is tested from the two minors before 1.0: the example file of v0.8.0
and of v0.9.0 load unchanged (`internal/config/testdata/upgrade`), the
migrations those releases shipped are pinned by hash and never edited, and
their schemas are upgraded in order on a database in CI.

**Order of an upgrade across installations.** The configuration needs no
migration; the database migrates itself at startup. Replicas of one
installation may be upgraded in any order (a rolling upgrade). Between
installations, **upgrade replication targets, and installations that import
bundles, before their sources**, whenever the release notes below say that
records changed: a target on the older release refuses the new record, its
feed stops at that page and `stowhouse_replication_lag_seconds` grows until it
is upgraded, and `stowhouse import` refuses the bundle; nothing is lost and
replication resumes from its cursor. This rule holds for all of 1.x and is not
repeated for each release.

For the maintainer, at each release: copy its `examples/stowhouse.yaml` to
`internal/config/testdata/upgrade/stowhouse-<tag>.yaml` (keep the last two
minors and the 1.0 file), append the hashes of its new migrations to
`internal/meta/testdata/released_migrations.sha256`, add its last migration to
`upgradeReleases` in `internal/meta/upgrade_test.go`, and update
`internal/config/testdata/schema.golden` with `go test ./internal/config
-run TestSchemaGolden -update` only for a change the rule above allows.

**The web UI release (migrations 0003 to 0005)** adds the tables for
runtime repositories (0003) and for sign-in states and sessions (0004),
which are small and instant, and two indexes for browsing (0005):
`artifacts (repo, name)` and `audit_log (repo, name, id)`. 0005 builds them
with a plain `CREATE INDEX` inside the migration transaction, which blocks
inserts into `artifacts` and `audit_log` until the build finishes. On a
large audit log that can take minutes, during which audit rows queue up
(and are dropped once the queue is full, counted in
`stowhouse_audit_dropped_total`; the audit lines are still written) and
first-time artifact downloads wait. Upgrade in a quiet window. Do not create
the indexes beforehand: 0005 has no `IF NOT EXISTS`, so it fails when they are
there. To see the size, `SELECT pg_size_pretty(pg_total_relation_size('audit_log'))`.
These migrations change no existing table, and nothing is enabled until you
set `ui.enabled` or `runtime_repositories.enabled`.

**Attached SBOMs (no migration)** are indexed from this release on: SBOM
attestations and SBOM artifacts pushed to hosted oci repositories, and
SBOM attestations of npm and PyPI versions. Until now they were stored but
not read, so a version may gain an SBOM, and with it licence findings and
vulnerability scans that rules act on, the next time it is pushed. What is
stored already is not read again ("SBOMs").

**Runtime policy rules (migration 0006)** adds the tables for runtime rules
and their history, a `rule_refs` column on `runtime_repositories` and a
`restored_from` column on both change tables, and allows the `restore`
action. All of it is additive and instant, so v0.3.0 replicas keep working
beside the new ones during a rolling upgrade (ADR 0017).

**Policy rule extensions (no migration)** change the rule-set hash that
keys the shared decision cache ([ADR 0024](adr/0024-policy-rule-extensions.md)).
Every cached decision misses once after the upgrade and is evaluated
again, so expect one round of OSV lookups per version served and a short
rise in `stowhouse_policy_cache_total{result="miss"}`. During a rolling
upgrade old and new replicas each keep their own entries; expired ones are
collected as usual.

**v0.14.1: Go 1.27.5 and 1.26.12 through a go proxy (no migration)**
([ADR 0011](adr/0011-go-proxy-verifies-against-the-checksum-database.md)).
From these versions on, the go command requires a second signature on the
records of sum.golang.org. A go proxy kept the records it had cached before the
database added that signature, so `go mod download` of such a module failed with
`note has no verifiable signatures`. stowhouse now fetches such a record again
when a client asks for it, and keeps the new one. Nothing needs doing. An offline
repository cannot fetch it again: these Go versions still fail there for records
with one signature. If a cache in front of stowhouse keeps responses, clear its
`/repository/<repo>/sumdb/` paths: the old records were marked as cacheable for a
year.

**v0.14.0: npm and PyPI metadata is kept in memory (no migration)**
([ADR 0157](adr/0157-metadata-kept-in-memory.md)). Each replica keeps what its
npm and PyPI proxies read and write of package metadata, so it uses more memory
than before: up to `server.metadata_cache_memory` (default 64 MiB), and about as
much again until the Go runtime collects. Check the memory limit of a small
container before the upgrade. To keep the memory use of the previous release, set
the key to 0. The previous release refuses a configuration file with the key, so
set it once every replica runs this release, and remove it before a rollback; the
Helm chart refuses it with an older image tag. Policy is still evaluated for every
request. See "npm and PyPI metadata in memory" under
[Upstream caching](#upstream-caching).

**v0.14.0: responses that are cut off are in the access log (no migration)**.
A response that stowhouse or the client breaks off had no access log line. It has
one now, with `"aborted": true` and the bytes sent until then, so a count of
access log lines can rise after the upgrade. Its status is the one that was sent,
usually 200: leave lines with `aborted` out of a count of completed downloads.

**v0.14.0: a hosted hex repository does not hide releases it cannot read (no
migration)**. When the blob store failed to read a release's file, the package was
signed without that release, and clients did not see it. The request now fails,
and the error is logged. Only a release whose file is gone is left out.

**v0.13.0: `gc check` clears only the block it saw (migration 0081)**
([ADR 0038](adr/0038-garbage-collection.md)). The migration adds the column
`gc_state.dangling_seq`, which the previous release never reads, so replicas
upgrade in any order. A replica of the previous release sets the dangling
block without counting it and clears whatever block it finds, so run
`stowhouse gc check` from this release once the rollout is finished. See
[Blob garbage collection](#blob-garbage-collection), "Post-delete check".

**v0.13.0: the `huggingface` and `gitlfs` formats (migration 0076)**
([ADR 0147](adr/0147-hugging-face-repositories.md),
[ADR 0148](adr/0148-git-lfs-repositories.md)). The migration adds the empty
table `gitlfs_locks` and changes nothing that exists. Nothing changes until a
repository of one of the formats is defined. A replica of the previous release
refuses a configuration that names either format, so define such a repository
only once every replica runs this release; the Helm chart refuses both formats
with an older image tag. See [Hugging Face repositories](#hugging-face-repositories)
and [Git LFS repositories](#git-lfs-repositories).

**v0.13.0: projects (migration 0079)**
([ADR 0156](adr/0156-projects-and-delegated-administration.md)). The migration
adds the empty tables `projects`, `project_repositories` and `project_members`
and the nullable column `robot_tokens.project`; nothing existing is touched.
Nothing changes until `projects.enabled` is set. A replica of the previous
release refuses a configuration with a `projects` block and gives a
membership nothing, so turn it on once every replica runs this release; the
Helm chart refuses the key with an older image tag. See [Projects](#projects).

**v0.13.0: SCIM provisioning (migration 0073)**
([ADR 0141](adr/0141-scim-provisioning.md)). The migration adds the empty
table `scim_users` and the nullable columns `users.provisioned_by` and
`user_groups.managed_by`; nothing existing is touched. Nothing changes until
`scim.enabled` is set. A replica of the previous release answers 404 at
`/scim/v2`, lets an admin change a group a provisioning client manages, and
disables a provisioned user who signs in before they have access, so enable
SCIM once every replica runs this release. Nothing needs removing before a
rollback: the previous release ignores the columns and the table, and the
`scim` scope of a token in the file is unknown to it, so take the block and
the token out of the file first. See
[Provisioning with SCIM](#provisioning-with-scim).

**v0.13.0: replication notifications and lag (migration 0074)**
([ADR 0143](adr/0143-event-driven-replication.md)). The migration adds two
columns to `replication_state` (`source_head`, with a default, and
`caught_up_at`): instant, and the previous release ignores them, so nothing
needs removing before a rollback. Until a target's next round the status
shows a head of 0 and no lag. `replication.notify` and a repository's
`notify_secret_env` or `notify_secret_file` are new keys that the previous
release refuses: set them once every replica runs this release, and remove
them before a rollback. A target of the previous release answers a
notification with 404, which the source counts as `failed` and retries at
growing distances; its interval pulls go on. Upgrade targets first, as
always. See [Change notifications](#change-notifications).

**v0.13.0: user groups, custom roles and role bindings with a scope
(migration 0069)**
([ADR 0139](adr/0139-groups-custom-roles-and-scoped-bindings.md)). The
migration adds four empty tables (`custom_roles`, `user_groups`,
`user_group_members`, `user_group_mappings`) and nullable columns on
`role_bindings`, and widens three of its checks; existing bindings are not
touched and count as before. There is no new configuration key: all of it is
behind `auth.repository_roles.enabled`. A replica of the previous release
answers 404 at `/api/v1/roles` and `/api/v1/user-groups`, and a binding on a
user group, with a custom role or with a scope grants nothing there, so create
them once every replica runs this release. Nothing needs removing before a
rollback: the previous release ignores what it does not know. See
[User groups, custom roles and scopes](#user-groups-custom-roles-and-scopes).

**v0.12.0: the MCP server** ([ADR 0133](adr/0133-mcp-server.md), no
migration). Nothing changes until `mcp.enabled` is set. The previous release refuses
a configuration file with `mcp`, so set it once every replica runs this release, and
remove it before a rollback. See [Agents (MCP)](#agents-mcp).

**v0.12.0: sandbox profiles**
([ADR 0135](adr/0135-sandbox-profiles.md), no migration). The previous release
refuses a configuration file with `profiles`: add it when every replica runs this
release, and remove it before a rollback. See [Agent sandboxes](#agent-sandboxes).

**v0.12.0: SBOMs of upstream images**
([ADR 0131](adr/0131-upstream-image-sboms.md), no migration). Nothing changes
until an oci proxy has `oci.index_upstream_sboms`. Set it once every replica runs
this release: the previous one refuses a configuration file with the key, does not
serve a runtime repository that has it, and counts the SBOMs found as if you had
uploaded them, so `on_unscanned` would no longer apply to their images. Before
a rollback, remove the key and then the SBOMs, with
`DELETE FROM sboms WHERE source = 'oci-upstream'`. See
[SBOMs of upstream images](#sboms-of-upstream-images).

**v0.12.0: releases (migration 0065)**
([ADR 0127](adr/0127-releases.md)). The migration adds four empty tables and
touches no other. A replica of the previous release answers 404 at
`/api/v1/releases` and does not read the tables, so make releases once every
replica runs this release. The previous release refuses a configuration file with
`releases` or with the webhook event `release.promoted`: add them when every
replica runs this release, and remove them before a rollback. What was promoted
stays, and releases are there again after the next upgrade. See
[Releases](#releases).

**v0.12.0: whole folders of generic repositories**
([ADR 0018](adr/0018-hosted-repositories.md), amendment, no migration). The
previous release ignores `?archive=` and `?recursive=1` on a `GET` and answers
200 with the JSON listing of one level, so a script could save that as an
archive. It refuses a `DELETE` of a folder. Use the parameters when every
replica runs this release.

**v0.12.0: background jobs (migration `job_runs`)**
([ADR 0116](adr/0116-background-jobs.md)). The migration adds one small table
that the previous release never reads, so replicas upgrade in any order.
Until the last old replica is gone, its runs are missing from the list. See
[Background jobs](#background-jobs).

**v0.12.0: generic files are promoted by path (no migration)**
([ADR 0119](adr/0119-generic-file-promotion.md)). The previous release does not
have the route, and its retention counts the age of a promoted file from its
upload and not from its promotion: with `older_than` on a target, promote files
when every replica runs this release. Before a rollback, know that it could
delete files that were promoted lately and uploaded long ago.
A build's promotion now takes generic repositories in `promotions`; one in
`skip` is skipped as before.

**v0.12.0: moving the blobs to another store**
([ADR 0121](adr/0121-moving-blobs-between-stores.md), no migration). Nothing
changes until `storage.blob_move` is set. The previous release refuses a file
with it, and does not know the marker that stops a replica with an incomplete
store. So begin a move when every replica runs this release, and finish it, or
go back, before a rollback. `application_name` has a new part, `/b...`, before
`/hz1`: adapt monitoring that compares the whole name.

**v0.12.0: a blob integrity scrub (migration `blob_scrub`)**
([ADR 0080](adr/0080-blob-integrity-scrub.md)). The migration adds two small
tables that the previous release never reads, so replicas upgrade in any
order. The scrub is off until `gc.scrub.enabled` is set; the previous release
refuses a file with a `gc.scrub` block, so remove it before a rollback. See
[Blob integrity scrub](#blob-integrity-scrub).

**v0.12.0: the `nuget` format** ([ADR 0073](adr/0073-nuget-repositories.md),
no migration). The previous release refuses a configuration file with
`format: nuget` and does not serve such a repository created at runtime.
Add the first one when every replica runs this release, upgrade a
replication or bundle target before its source has one, and remove them
before a rollback.

**v0.12.0: the `helm` format** ([ADR 0067](adr/0067-helm-chart-repositories.md),
no migration). The previous release refuses a configuration file with
`format: helm` and does not serve such a repository created at runtime.
Add the first one when every replica runs this release, upgrade a
replication or bundle target before its source has one, and remove them
before a rollback.

**v0.12.0: the `conda` format** ([ADR 0092](adr/0092-conda-channels.md),
no migration). The same holds as for `helm` above: the previous release
refuses a file with `format: conda`, so add the first one when every replica
runs this release, upgrade a replication or bundle target before its source,
and remove them before a rollback. A proxy of a large channel needs room for
temporary files: see [Conda channels](#conda-channels).

**v0.12.0: the `rubygems` format** ([ADR 0100](adr/0100-rubygems-repositories.md),
no migration). The same holds as for `helm` above: the previous release
refuses a file with `format: rubygems`, so add the first one when every
replica runs this release, upgrade a replication or bundle target before its
source, and remove them before a rollback. See
[RubyGems repositories](#rubygems-repositories) for the memory it takes.

**v0.12.0: the `terraform` format** ([ADR 0097](adr/0097-terraform-registry.md),
no migration). The same holds: the previous release refuses a file with
`format: terraform`, `server.terraform_repository` or `auth.download_links`.
Links are valid on replicas with the same key only, so turn them on when every
replica runs this release. See
[Terraform and OpenTofu](#terraform-and-opentofu).

**v0.12.0: the `composer` format** ([ADR 0102](adr/0102-composer-repositories.md),
no migration). The same holds: the previous release refuses a file with
`format: composer`, so add the first one when every replica runs this release,
upgrade a replication or bundle target before its source, and remove them
before a rollback. See [Composer (PHP)](#composer-php).

**v0.12.0: the `conan` format** ([ADR 0110](adr/0110-conan-repositories.md),
no migration). The same holds: the previous release refuses a file with
`format: conan`, so add the first one when every replica runs this release,
upgrade a replication or bundle target before its source, and remove them
before a rollback. See [Conan (C/C++)](#conan-cc).

**v0.12.0: the `apk` format** ([ADR 0118](adr/0118-alpine-apk-repositories.md),
no migration). The same holds: the previous release refuses a file with
`format: apk`, and cannot use an RSA key in `signing_keys`, so add the first
when every replica runs this release, upgrade a replication or bundle target before its
source, and remove them before a rollback. See
[Alpine apk repositories](#alpine-apk-repositories).

**v0.13.0: the `pub` and `swift` formats**
([ADR 0150](adr/0150-pub-repositories.md),
[ADR 0149](adr/0149-swift-package-registry.md), no migration). The same holds:
the previous release refuses a file with `format: pub` or `format: swift`, so
add the first one when every replica runs this release, upgrade a replication
or bundle target before its source, and remove them before a rollback. See
[Pub repositories](#pub-repositories-dart-and-flutter) and
[Swift package registries](#swift-package-registries).

**v0.13.0: the `ansible` format**
([ADR 0153](adr/0153-ansible-galaxy-collections.md), no migration). The same
holds: the previous release refuses a file with `format: ansible`, so add the
first one when every replica runs this release, upgrade a replication or
bundle target before its source, and remove them before a rollback. See
[Ansible Galaxy collections](#ansible-galaxy-collections).

**v0.13.0: the `hex` format**
([ADR 0152](adr/0152-hex-repositories.md), no migration). The same holds: the
previous release refuses a file with `format: hex` or a `hex` block, so add
the first one when every replica runs this release, upgrade a replication or
bundle target before its source, and remove them before a rollback. See
[Hex repositories](#hex-repositories).

**v0.13.0: the `cran` format**
([ADR 0151](adr/0151-cran-repositories.md), no migration). The same holds: the
previous release refuses a file with `format: cran`, so add the first one when
every replica runs this release, upgrade a replication or bundle target before
its source, and remove them before a rollback. See
[R package repositories (CRAN)](#r-package-repositories-cran).

**v0.12.0: rules for some stages and packages (no migration)**
([ADR 0113](adr/0113-rule-stages-and-packages.md)). Rules may have `stages` and
`packages`. Nothing changes for rules without them, cached decisions included.
The previous release refuses a configuration file with either key, does not
apply a stored runtime rule that has one, and cannot import a bundle that does.
**Finish the rollout before using them**, and upgrade the target of bundles or
replication before its source. Remove the keys before a rollback. See
[Rules for some stages and packages](#rules-for-some-stages-and-packages).

**v0.12.0: apt and rpm groups serve source packages, advisories and
package groups (no migration)**
([ADR 0123](adr/0123-group-sources-advisories-and-paths.md)). Existing groups
gain `Sources`, `updateinfo` and `comps` without a setting, and so take more
memory while they merge ("apt and rpm groups" below). Three things to know:

- During the rollout old and new replicas build different indexes from the
  same members. An `apt-get update` or `dnf makecache` that reaches both can
  report a hash or signature mismatch or a 404; repeat it.
- Clients that got nothing from `dnf updateinfo` through a group now get
  advisories, but not those about versions the repositories no longer hold.
- Make a flat apt repository or an rpm proxy with `rpm.paths` a member only
  after every replica is upgraded: an older one refuses the file, and does
  not serve such a group created at runtime.

**v0.12.0: two signing keys for apt and rpm**
([ADR 0111](adr/0111-signing-key-rotation.md), no migration). For a
repository with `signing_key_env` only the armor of the signatures changes: it
now has its checksum line, without which dnf on EL 8 and EL 9 refused
`repomd.xml.asc` by an RSA 3072 key. The previous release refuses a
configuration file with `signing_key_envs`, `signing_key` or `signing_keys`,
and does not serve a runtime repository that has `signing_key`: add the first
when every replica runs this release, and remove them before a rollback. See
[Replacing a signing key](#replacing-a-signing-key).

**v0.12.0: build records (migration 0061)**
([ADR 0112](adr/0112-build-records.md)). The migration adds three empty tables
and touches no other. A replica of the previous release answers 404 at
`/api/v1/builds` and does not read the tables, so let CI jobs record builds
once every replica runs this release. The previous release refuses a
configuration file, and a repository created at runtime, with
`retention.protect.builds`: add it when every replica runs this release, and
remove it before a rollback. **Set `dry_run: true` in the block when you remove
it**, since the versions it protected may then be deleted. See
[Build records](#build-records).

**v0.12.0: PyPI's JSON API** ([ADR 0104](adr/0104-pypi-json-api.md), no
migration). `/pypi/<project>/json` and `/pypi/<project>/<version>/json` were a
404 on every PyPI repository and are now answered, to whoever may read the
project; nothing has to be set. A proxy's `/simple/` stays a 404 without
`pypi.project_list`. The previous release refuses a configuration file with a
`pypi` block: add the first when every replica runs this release, and remove
them before a rollback. The document of one release that a licence rule reads
from the upstream may now have 16 MiB at most. See
[PyPI's JSON API](#pypis-json-api).

**v0.12.0: `/v2/_catalog` and cloud registry credentials**
([ADR 0079](adr/0079-oci-catalog-and-cloud-registry-credentials.md), no
migration). `GET /v2/_catalog` was a 404 and now lists the images the caller
may pull. The previous release refuses a configuration file with `aws_ecr`,
`google_artifact_registry` or `azure_acr`: add the first when every replica
runs this release, and remove them before a rollback.

**v0.12.0: TLS without a proxy** ([ADR 0093](adr/0093-native-tls-listener.md),
no migration). Nothing changes without `server.tls`. The previous release
refuses a configuration file that has it: add it when every replica runs this
release, and remove it before a rollback. Clients, probes, Prometheus and
proxies in front must change to https with it, since the listener then takes
nothing else. See [TLS](#tls).

**v0.12.0: a title and a banner in the web UI**
([ADR 0096](adr/0096-title-and-banner.md), no migration). Nothing changes
without `ui.title` and `ui.banner`. The previous release refuses a
configuration file that has either: add them when every replica runs this
release, and remove them before a rollback. Both are public
([ui.md](ui.md#title-and-banner)).

**v0.12.0: a command line client** ([ADR 0106](adr/0106-client-command-line.md),
no migration). `stowhouse artifact` uses routes that were there: `put`, `get`
and `ls` of generic repositories and `promote` also work against a server of
the previous release. Nothing changes on the server. See
[Files from the command line](#files-from-the-command-line).

**v0.12.0: folders on the Files tab** ([ADR 0103](adr/0103-folder-browsing.md),
no migration). `/ui/hosted/<repo>/files` opens at the root folder in place of
the list of all files, which is one link away; addresses with `prefix` or
`after` open the list as before. The API has the new route
`GET /api/v1/hosted/{repo}/tree`, which a replica of the previous release
answers with 404. See [ui.md](ui.md#folders).

**v0.12.0: licences from Maven POMs and SBOMs**
([ADR 0090](adr/0090-licences-from-poms-and-sboms.md), no migration). Nothing
changes for a licence rule without `licence.sources`: a Maven version or an
image is still of unknown licence, and only the reason for a Maven version
now names the setting. The previous release refuses a configuration file, and
a runtime rule, with `sources` or `sbom_components`: add them when every
replica runs this release, upgrade a replication or bundle target before its
source has such a rule, and remove them before a rollback. Try the rule with
`dry_run: true` first.

**v0.12.0: Azure Blob Storage and Google Cloud Storage**
([ADR 0082](adr/0082-azure-and-google-cloud-blob-stores.md), no migration).
Nothing changes for `fs` and `s3`. The previous release refuses a
configuration file with `storage.blob.type: azure` or `gcs`, or with either
block, and cannot read those stores: to roll back after a move, copy the
blobs back to a store it knows. `stowhouse_blob_store_retries_total` is new
and also counts S3's retries; `stowhouse_s3_retries_total` stays.

**v0.12.0: OpenPGP and npm registry signatures in `signature` rules**
([ADR 0115](adr/0115-maven-pgp-and-npm-registry-signatures.md), no migration).
Nothing changes for a rule without the `pgp` or `npm_registry` block. The
previous release refuses a configuration file, and a rule created at
runtime, that has either: add the first when every replica runs
this release, and remove them before a rollback.

**v0.12.0: S3 server-side encryption settings**
([ADR 0086](adr/0086-s3-server-side-encryption.md), no migration). Without
`storage.blob.s3.sse` the requests to S3 are the same as before. The previous
release refuses a configuration file that has it: add it when every replica
runs this release, and remove it before a rollback. The previous release reads
the blobs written with it.

**v0.12.0: `maven.version_policy` and SNAPSHOTs through a proxy**
([ADR 0078](adr/0078-maven-version-policy.md), no migration). Nothing
changes for a repository that does not set the key: a proxy still serves
releases only, hosted repositories and groups both kinds. The previous
release refuses a configuration file, and a repository created at runtime,
that sets it: add it when every replica runs this release, and remove it
before a rollback.

**v0.12.0: `retention.release_type` in a repository's block**
([ADR 0040](adr/0040-retention.md) as amended, no migration). Nothing
changes for a block that does not set the key: it selects the same versions
and stays armed. The previous release refuses a configuration file, and a
repository created at runtime, that sets it: add it when every replica runs
this release, and remove it before a rollback. To remove it, remove the whole
retention block, or set `dry_run: true` in it: without the key, the criteria
left behind apply to releases and pre-releases alike.

**v0.12.0: `retention.versions` in a repository's block**
([ADR 0129](adr/0129-retention-version-patterns.md), no migration). Nothing
changes for a block that does not set the key: it selects the same versions
and stays armed. The previous release refuses a configuration file, and a
repository created at runtime, that sets it: add it when every replica runs
this release, and remove it before a rollback. To remove it, remove the whole
retention block, or set `dry_run: true` in it: without the key, the criteria
left behind apply to every version.

**v0.12.0: admin and viewer tokens with `paths` are refused**
([ADR 0046](adr/0046-admin-api-contract.md)). The admin API ignores path
patterns, so a token with the `admin` or `viewer` scope may no longer have
`paths`: a configuration that sets both fails validation at startup, and a
stored workload-identity federation rule with `admin` and `paths` is
disabled after the upgrade (it is listed with a problem and fails closed).
Remove `paths` from such tokens and rules before upgrading.

**v0.12.0: apt proxy package files are dated per pool path (migration
0034)** ([ADR 0037](adr/0037-apt-proxy.md) as amended). The migration adds
one table, `path_dates`, and scans the artifact index once for apt pool
paths that had two contents cached within one second; replicas of the
previous release ignore the table during a rolling upgrade. A `.deb`'s
`Last-Modified` was the time stowhouse cached it and is now the
upstream's own `Last-Modified` for files cached after the upgrade; files
cached before keep the date they had. A client resuming, across the
upgrade or between an old and a new replica, a download of a file whose
date differs gets the whole file again, nothing else. `If-Unmodified-Since`
on a package file is now evaluated (412 when the file is newer). A ranged
package download now reads only its range from the blob store, and those
bytes are no longer checked against the file's SHA256 by stowhouse (apt
checks the finished file). An apt proxy now also serves source package
files below `pool/` that a verified `Sources` index lists, under the
policy of their `apt:<Package>@<Version>`: a `deb-src` line that got 404
before now works, and nothing else changes for existing repositories.
New key `apt.flat` (flat repositories).

**v0.12.0: Go and apt `min-age` counts from the first-seen time
(migration 0026)** ([ADR 0011](adr/0011-go-proxy-verifies-against-the-checksum-database.md)
as amended). The migration adds one table and is instant; replicas of
the previous release ignore it and keep judging by the claimed publish
time during a rolling upgrade. After the upgrade a Go version the
repository had already cached counts from when it was first cached, and
one it had not is held for the full `min_age` from its first request,
however old its commit time. Expect a go repository with `min-age` to
refuse modules new to it for that long; a 7-day rule on a new or rarely
used Go repository is a week before a new dependency resolves. `min-age`
is now valid on apt proxies.

**v0.12.0: replication carries the promotions log and keeps its retry
list (migration 0038)** ([ADR 0045](adr/0045-replication.md), amendment
"the promotions log, the retry list and the target's access"). 0035 adds
a trigger and columns only; replicas of the previous release run beside
it. The promotions log reaches a target only once the target is
upgraded (it asks for it); a target upgraded after its source takes the
log's rows with the versions' next change or a re-seed. Parked refusals
are stored, so a restart or another replica does not ask the source for
a missing blob again before its time. The access reporting keys are
optional and off.

**v0.12.0: a replica's first pull is checked, and its repair is a
command (no migration)** ([ADR 0045](adr/0045-replication.md), amendment
"re-seed in place"). Four things change for replication:

- A replicated repository that **holds content and has no
  `replication_state` row** no longer pulls from cursor 0: its rounds
  fail with `reason="not_empty"` until it is re-seeded in place
  (`stowhouse replication reseed`) or given its bundle's cursor
  (`stowhouse replication seed`). Replicas that have a state row, which
  is every replica that has completed a round, are not affected by the
  upgrade. A deployment that deleted the row to start over, or imported a
  bundle and never inserted the row, sees the refusal on its next round.
  The refusal is stored in a `replication_state` row whose
  `source_install_id` is empty; a replica of the previous release reads
  such a row as no state and pulls from 0 as it always did, so finish the
  target's rollout before relying on the check.
- `application_name` gains `/hz1` before `/ret1/gc-guard`. Retention's
  and GC's checks are unchanged. On a source with
  `tombstone_retention`, pruning waits until no session of an older
  release is connected (`stowhouse_replication_prune_blocked`), so a
  rollout of this release pauses pruning until it has finished.
  Monitoring that matches the whole `application_name` needs the new
  suffix.
- The manual `INSERT INTO replication_state` after a bundle import is
  replaced by `stowhouse replication seed`, which checks its conditions.
  The `INSERT` still works.
- A source names targets of a release from before tombstone pruning
  that are stuck below its horizon
  (`stowhouse_replication_feed_old_target_total`).

**v0.12.0: OCI image names are claimed (migrations 0027 and 0028)**
([ADR 0041](adr/0041-oci-group-repositories.md) as amended). 0027
claims every image name a hosted oci repository holds: it reads the
manifests, blob links and upload sessions once and writes one row per
name (and, on a replication source, one feed row per name at commit),
without blocking pushes. 0028 indexes the upload sessions by name;
starting and continuing blob uploads wait while it builds, which is
short, since the table holds only the open sessions. Two orders matter:

- Within one installation, do not release an image name's claim until
  every replica runs this release (see Image name claims under OCI
  groups).
- Across installations, **upgrade replication targets, and
  installations that import bundles, before their sources.** An oci
  image name's claim now travels in the replication feed and in bundles,
  and the previous release refuses it: a target still on it stops
  applying that repository's feed at the first page carrying one (the
  round fails and is retried, the cursor does not move, and
  `stowhouse_replication_lag_seconds` grows until the target is
  upgraded), and `stowhouse import` refuses a bundle that holds one. If a
  source was upgraded first, upgrade the target; replication carries on
  from its cursor.

**v0.12.0: `library/` in dependency-confusion rules is Docker Hub's**
([ADR 0041](adr/0041-oci-group-repositories.md), amendment of
2026-12-19). `hosted_claims: true` on an oci proxy whose upstream is not
Docker Hub no longer refuses `library/<name>` for a claimed `<name>`; if
you relied on that, list `library/<name>` in `internal_names`. On a
Docker Hub proxy an `internal_names` entry without `library/` now also
refuses the one-component spelling it names (`alpine` refuses
`<proxy>/alpine`). Cached policy decisions of Docker Hub proxies are
judged again once after the upgrade.

**v0.12.0: hosted apt repositories take several distributions and
components, and share their indexes between replicas (migration
`hosted_indexes`)** ([ADR 0054](adr/0054-apt-hosted-distributions.md)). The
migration adds one empty table and is instant; replicas of the previous
release ignore it during a rolling upgrade and keep the indexes they
replaced in their own memory, as before. An existing repository (one
distribution, one component) serves the same `Release`, `Packages` and
package paths and takes uploads at any path, as before, with one
exception: an upload to a path that starts with `dists/<name>/<name>/` now
names that distribution and component and is a 400 when they are not the
configured ones. The table holds the indexes each replica serves, plus at
most 64 MiB per distribution of the ones a publish replaced, for about an
hour; it is not part of bundles or replication. New key `apt.components`;
`apt.distributions` of a hosted repository may list more than one.

**v0.12.0: the `scan_generation` sequence is dropped (migration
0031)** ([ADR 0042](adr/0042-vulnerability-rescans.md) as amended). The
scan generation has lived in the `scan_state` row since v0.5.0, the first
release with vulnerability scans; the sequence beside it was unused and
is now removed. The migration is instant and changes no table. **Upgrade
from v0.5.0 or later**: replicas of those releases never read the
sequence, so they keep scanning and serving beside the new ones during a
rolling upgrade (earlier releases have no scan code and are unaffected the
same way). Only a build of `main` from before v0.5.0 that still draws the
generation from the sequence must not run beside this release: stop such
replicas first, since their scan result writes fail once the sequence is
gone. Nothing of stowhouse reads the sequence afterwards; drop any query
or dashboard of your own that does (`SELECT generation FROM scan_state`
gives the value).

**v0.12.0: SBOMs in more serialisations (migration `sbom_encoding`)**
([ADR 0036](adr/0036-sboms.md) as amended). The migration adds one
column with a default to `sboms`, which is instant, and every stored SBOM
reads as JSON, as it is. Nothing changes for JSON uploads. Once a
tag-value, RDF/XML or CycloneDX XML SBOM is stored:

- A replica of the previous release, during a rolling upgrade, lists
  that SBOM with the JSON `media_type` of its format and gives it to the
  scanners as it is.
- **Upgrade replication targets, and installations that import bundles,
  before their sources store one.** Its record carries the serialisation
  (`encoding`), which the previous release refuses: a target still on it
  stops applying that repository's feed at the page carrying the record
  until it is upgraded, and `stowhouse import` refuses the bundle. Records
  of JSON SBOMs, SPDX 3 included, are unchanged.

**v0.12.0: findings are indexed (migration 0036)**
([ADR 0055](adr/0055-fleet-wide-findings.md)). The migration adds the
`scan_findings` and `scan_finding_counts` tables with a trigger on
`scan_results` that keeps them, three columns on `scan_state`, and a
partial index on `audit_log` for `promote_refuse` rows. All of it is
additive, so replicas of the previous release keep scanning and serving
beside the new ones, and the trigger indexes what they write. Inside its
transaction the migration copies every stored finding into the new table
and builds its indexes, and builds the `audit_log` index, which blocks
inserts into `audit_log` while it runs (audit rows queue, as for
migration 0005). Expect roughly 430 bytes per stored finding; to see how
many there are,
`SELECT sum(jsonb_array_length(findings)) FROM scan_results`. With many
findings or a large audit log, upgrade in a quiet window. Promotions
refused before the upgrade are not counted as blocked promotions (their
audit rows carry no rule), and a finding found before it shows its
result's last scan as its detection time.

**v0.10.0: users (migration 0041)** ([ADR 0062](adr/0062-users.md)). The
migration adds the `users` and `bootstrap_used` tables and two nullable
columns, `robot_tokens.owner_user_id` and `sessions.user_id`. It rewrites no
table, but it briefly locks `robot_tokens` and `sessions` exclusively, and
gives up after 5 seconds (`lock_timeout`) rather than queue: the node then
fails to start and the restart tries again. Existing tokens have no owner
and keep working. Local sign-in is off until you set
`ui.local_users.enabled`. During a rolling upgrade a token minted by a
replica of the previous release has no owner, so finish the rollout before
relying on a disable to revoke a person's tokens. A binary older than
v0.10.0 refuses to start on the migrated database, so take a backup first.

**v0.11.0: security fixes (no migration).** Every Maven file and its metadata
is served with a `Content-Security-Policy: sandbox` header, so a file opened
in a browser cannot run script on the origin of the web UI. Proxied Maven
files are cacheable for a year: a browser that opened a malicious one before
the upgrade may keep the copy without the header, so have people who use the
UI clear their browser cache. An OCI manifest that spells a known member in
another case (`Layers` for `layers`) is refused, with 400 on a push and 502
from a proxy, because clients disagree on what it says. A person whose new
sign-in gives a lower role has that role in the sessions they already had as
well. All three hold once the rollout is finished. No replication or bundle
record changes in this release. A binary older than v0.11.0 refuses to start
on the migrated database (0042 and 0043 below), so take a backup first.

**v0.11.0: personal tokens are checked at use** ([ADR
0062](adr/0062-users.md)). No migration. A personal token whose owner was
an admin when it was minted and is a viewer now loses the scopes a viewer
may not mint; no other token changes. Suspending the tokens of owners who
stopped signing in is a new key, `auth.personal_token_owner_idle_timeout`,
off by default (see "Tokens"). Replicas of the previous release make
neither check, so both hold once the rollout is finished; set the key only
then, as an older binary refuses a file that has it.

**v0.11.0: losing every SSO role revokes tokens.** A single sign-on
attempt that matches no role already disabled the person's user; it now also
revokes the tokens they own, for good. Move any CI that uses such a token to a
service token or workload identity first.

**v0.11.0: the audit log's owner column (migration 0042)**
([ADR 0062](adr/0062-users.md)). The migration adds one nullable column,
`audit_log.owner_user_id`, with no default, index or foreign key: it
rewrites and scans nothing, however large the table. It needs an exclusive
lock on `audit_log` for an instant and gives up after 5 seconds
(`lock_timeout`), so a long transaction that has read the table, such as a
`pg_dump`, makes the node fail to start and the restart tries again.
Replicas of the previous release keep reading and writing the table; the
rows they write have no owner (their log lines do, from v0.10.0 on).
**v0.12.0: `anonymous_read` per repository (no migration)**
([ADR 0070](adr/0070-anonymous-read-per-repository.md)). Nothing changes
until a repository sets it. Set it only after every replica is upgraded: an
older replica refuses a file that has the key, and does not serve a runtime
repository stored with it.

**v0.12.0: generic proxies, and generic paths are claimed (migration
0046)** ([ADR 0066](adr/0066-generic-proxy-repositories.md)). A `generic`
repository may be a proxy, and a generic group may have proxy members and
`exclusive`. So that a proxy never supplies a path that was internal once,
publishing a generic file now claims its path. The migration claims the
path of every hosted generic file: one row each and, on a replication
source, one feed row each at commit. It does not block publishes. Files
deleted before the upgrade are not claimed. Two orders matter:

- Within one installation, create the first generic proxy only after every
  replica is upgraded: an older replica refuses a file that has one, and
  does not serve a runtime repository of that kind. A path that an older
  replica was the first to publish during the rollout is claimed when it is
  next published; list internal directories in `group.exclusive`.
- Across installations, **upgrade replication targets, and installations
  that import bundles, before their sources.** The claims travel in the feed
  and in bundles, and the previous release refuses them for a generic
  repository: its replication of that repository stops, without moving the
  cursor, until the target is upgraded, and `stowhouse import` refuses the
  bundle.

**v0.12.0: download counts (the `download_counts` migration)**
([ADR 0081](adr/0081-download-counts.md)). The migration adds two columns to
`access` and one to `access_state`. It rewrites no table, needs an exclusive
lock on both for an instant and gives up after 5 seconds (`lock_timeout`);
the restart tries again. Counting starts at the migration: earlier downloads
are not in the counts, and neither are those a replica of the previous
release serves during the rollout. Each replica now writes a unit's row at
most once per `access.flush_interval` while it is downloaded, not once per
`access.resolution`; raise the interval if that is too many writes.

**v0.11.0: roles per repository (migration 0043)**
([ADR 0063](adr/0063-per-repository-roles.md)). The migration adds a table,
`role_bindings`, and nullable columns on `users` and `robot_tokens`, and lets
`users.role` be `none`. It rewrites no table. It needs an exclusive lock on
`users` and `robot_tokens`, and one on `runtime_repositories` that holds up
writes, for an instant and gives up after 5 seconds, as
0042 does. Bindings count only with a new key, `auth.repository_roles.enabled`, off
by default. **Finish the rollout, then set the key**: a previous release
refuses a file that has it, and disables a person who signs in there with
only a binding. One thing changes without the key. A person whose only access is a binding that is not
in effect is refused at sign-in but not disabled, and loses the admin or
viewer role they had. With the key, a personal token also gets what its
owner's bindings give, everyone creates and revokes their own tokens, and
**viewers no longer see other people's tokens** ("Personal tokens" below).
Turning the key off again, or rolling back, leaves tokens created by people
who are not admins, and any created with `grants`, without rights (403)
until it is back on. Set-up and
rollback: "Roles per repository".

**v0.12.0: npm login and npm audit (migration 0048)**
([ADR 0069](adr/0069-npm-login-and-audit.md)). The migration adds one empty
table, `npm_logins`, with a foreign key to `users`: it needs a lock on `users`
for an instant and gives up after 5 seconds, as 0042 does. **npm runs an audit
with every `npm install`, and until now that request failed.** npm proxies and
groups now send the names and versions of the tree to the upstream, without
the internal ones: read "npm login, logout and audit" and check
`upstream.exclude` for private scopes nobody has published here. Finish the
rollout before telling people about `npm login`: a replica of the previous
release makes npm ask for a password.

**v0.12.0: search by checksum and version (migrations 0051 and 0052)**
([ADR 0075](adr/0075-asset-search.md)). 0051 adds the empty column
`artifacts.sha1` and a trigger; it gives up after 5 seconds if it cannot lock
the table, and the node tries again when it restarts. 0052 builds eight
indexes on `artifacts`, `hosted_files` and `oci_manifests` with a plain
`CREATE INDEX` in its transaction. Reads go on, but caching a file, a publish
and an image push wait until all are built, and the node that migrates is not
ready until then. Measured on Postgres 16 for `artifacts`, which is the large
one: 3 seconds for 1 million cached files, 18 seconds and 72 MB for 5 million.
With many millions, upgrade in a quiet window, or build the six
`_name_base` and `_name_group` indexes beforehand: run their statements of
`internal/meta/migrations/postgres/0052_asset_search.sql` with
`CREATE INDEX CONCURRENTLY IF NOT EXISTS`, each outside a transaction and
with `search_path` set to stowhouse's schema, unchanged otherwise. Check that
none is invalid, as for 0044 below.

After the start each installation indexes the maven, oci, apt and rpm
packages its proxies have cached, reading one file or a few of each from the
blob store, one package at a time; the log says how many (`search: indexed
packages stored before`). Files cached before the upgrade, or by a replica of
the previous release during it, are found by SHA-256 and not by SHA-1.

**v0.12.0: custom properties (migration 0057)**
([ADR 0098](adr/0098-custom-properties.md)). The migration adds an empty column
to `hosted_versions` and `hosted_files` and an index on each that has no entries
yet. It gives up after 5 seconds if it cannot lock a table, and the node tries
again when it restarts. Both tables are locked until the indexes are built, which
reads each table once: meanwhile publishes to hosted repositories wait, and so do
downloads from them. With millions of hosted files, upgrade in a quiet window.
Set no properties until every replica runs the new release: a
replica of the previous one that replaces a file leaves the old file's
properties on it. Upgrade replication targets before their sources: a target
upgraded later misses the properties set in between, until the version changes
again or it is [re-seeded](#replication). A bundle that has properties is
refused by an earlier `stowhouse import`; one without is read.

**v0.12.0: refused versions (migration 0060)**
([ADR 0105](adr/0105-refused-versions.md)). The migration adds the nullable
column `audit_log.listed`, with no default and no index: it rewrites nothing,
needs a lock on `audit_log` for an instant and gives up after 5 seconds, as
0042 does; the node tries again when it restarts. Refusals recorded before it,
or by a replica of the previous release, do not say whether a client asked for
the version: `/ui/refused` counts them as "unrecorded" and shows a version that
has no others only with the listed ones.

**v0.12.0: waivers and VEX (migration 0059)**
([ADR 0101](adr/0101-vulnerability-waivers-and-vex.md)). The migration adds two
columns to the approvals and an empty table, and rewrites nothing. **Finish the
rollout, then add waivers**: a replica of the previous release ignores a waiver
and goes on refusing, and its page and API show it as an approval without
rules. That release also refuses a configuration file whose approvals have an
`advisory`, or a rule with `vex_from`. The CSV exports of findings have new
columns at the end, `waived` to `waiver_expires` in both and `vex_status` to
`vex_detail` in the one of scan findings, and every SARIF result has
`suppressions`, empty when there are none.

**v0.12.0: conditions of the vulnerability rules (migration 0058)**
([ADR 0099](adr/0099-vulnerability-rule-conditions.md)). The migration adds the
CVSS score to scan findings and OSV records, and tables for the exploit feeds
and for when each advisory was first known. Rules already configured decide as
before. A finding has a score only after the next scan of its SBOM, and an OSV
record only after the next sync: with `osv.vulnerabilities`, that sync downloads
each ecosystem's records in full once more. Until then `min_cvss` goes by the
severity. The previous release refuses a configuration file with
`exploit_feeds` or one of the new parameters. While the migration reads the stored
findings and OSV records, rules go on reading them, and scans and OSV syncs
wait. It gives up after 5 seconds if it cannot lock a table, and the node tries
again when it restarts. **Adding `grace` to a rule after the upgrade allows, for
that time, versions that the rule refused before:** findings of stored scans
count as known since they were first detected, and every OSV record stored at
the upgrade only since its ecosystem's last sync before it, however old the
advisory is. To avoid that, wait for the length of `grace` after the upgrade
before you add it.

**v0.12.0: the licence report (migration 0056)**
([ADR 0089](adr/0089-licence-report.md)). The migration adds a table that it
fills from the stored SBOMs, and an empty column to `artifacts`. Reads go on,
but storing an SBOM waits until it is done: 6 seconds for 1 million
components, measured on Postgres 16. `artifacts` is locked for a moment at the
end. It gives up after 5 seconds if it cannot lock a table, and the node tries
again when it restarts. Packages the proxies have cached show as "not recorded
yet" until each is next downloaded.

**v0.12.0: component search (migration 0044)**
([ADR 0036](adr/0036-sboms.md) as amended). The migration builds two
indexes on `sbom_components` with a plain `CREATE INDEX` inside its
transaction. Reads go on, but storing an SBOM (an upload, an attestation,
an OCI referrer, a promotion, replication or an import that carries one)
waits until both are built, and the node that migrates is not ready until
then. Measured on Postgres 16: 5 seconds and 105 MB for 1 million
components, 90 seconds and 530 MB for 5 million on a busy machine; count
yours with `SELECT count(*) FROM sbom_components`. With many millions,
upgrade in a quiet window, or build them beforehand: run the two
statements of
`internal/meta/migrations/postgres/0044_sbom_component_search.sql` with
`CREATE INDEX CONCURRENTLY IF NOT EXISTS`, each outside a transaction and
with `search_path` set to stowhouse's schema, unchanged otherwise. The
migration keeps indexes of those names, so check first that neither is
invalid (`SELECT indexrelid::regclass FROM pg_index WHERE NOT indisvalid`),
which an interrupted concurrent build leaves behind; drop such a one.

**v0.12.0: webhooks (migration `webhook_deliveries`)**
([ADR 0068](adr/0068-webhooks.md)). The migration adds an empty table and
locks nothing else. Nothing is sent until `webhooks.endpoints` lists a
webhook. **Finish the rollout, then set the key**: a previous release refuses
a file that has it, and what clients do on such a replica sends no event.

**v0.12.0: the audit log's retention and forwarding (migration
`audit_forwards`)** ([ADR 0077](adr/0077-audit-log-retention-and-forwarding.md)).
The migration adds an empty table and locks nothing else. No row is deleted
or sent until `audit.retention` or `audit.forward` is set. **Finish the
rollout, then set the keys**: a previous release refuses a file that has
them. The first run with `audit.retention` deletes everything older, so
export what you must keep first ([Audit log](#audit-log)).

**v0.12.0: users can be created, changed and deleted (migration 0045)**
([ADR 0071](adr/0071-user-management.md)). The migration adds a column and a
constraint to `users`; it gives up after 5 seconds if it cannot lock the
table, and the node tries again when it restarts. Two things change without
being used:

- The last enabled admin who can sign in can no longer be disabled: the API
  answers 409 `last_admin`. Automation that disables a sole admin has to
  create another first.
- The reason of a `user_unlock` audit row now reads `kind=local
  user=local:<username> failed_attempts=N locked=true|false`.

A replica of the previous release treats a deleted user as a disabled one,
and does not keep the last admin: finish the rollout before relying on that.
After a rollback, deleted users stay disabled and cannot be enabled there.

**v0.12.0: token rotation and lifetime (migration `token_rotation`)**
([ADR 0083](adr/0083-token-rotation-and-lifetime.md)). The migration adds three
nullable columns and a check to `robot_tokens`, rewrites nothing, and gives up
after 5 seconds if it cannot lock the table; the node tries again when it
restarts. **Finish the rollout before anyone rotates a token**: a replica of
the previous release takes the new secret within its poll interval, but from
then on refuses the old one, whatever the overlap. It never accepts an old
secret for longer than that interval. The same holds after a rollback.

`auth.max_token_lifetime` and `auth.default_token_lifetime` are off by default.
**Finish the rollout, then set them**: a previous release refuses a file that
has them. When you switch the maximum on:

- **No running token stops.** Tokens without an expiry, or with a longer one,
  keep working as they are. Each replica logs their number and up to 20 names
  (`"auth: robot tokens live longer than auth.max_token_lifetime: they keep
  working; rotate or revoke them"`), and the API and the token pages mark
  them. Rotating one brings it within the maximum.
- **Requests that name no expiry now get one**, the default or else the
  maximum, and requests for a longer one or `"never"` answer 400. Automation
  that creates tokens has to read `expires_at` in the answer and renew in time.

**v0.12.0: `stowhouse migrate` (no migration)**
([ADR 0074](adr/0074-migration-from-nexus-and-artifactory.md)). The command
copies repositories and their content from a Nexus or an Artifactory
([migration.md](migration.md)). Nothing changes for an installation that does
not run it.

**v0.12.0: policy evaluation (no migration)**
([ADR 0091](adr/0091-policy-evaluation.md)). `POST /api/v1/policy/evaluate` is
served to every token that may read a repository, with or without the web UI. A
replica of the previous release answers 404, so finish the rollout before CI
jobs use it. See [Asking policy](#asking-policy).

**v0.12.0: more sign-in events in the audit log (no migration)**
([ADR 0085](adr/0085-sign-in-audit-events.md)). `user_sign_in` is now recorded
for single sign-ons too: **an alert on every `user_sign_in` should now match
the name `local:<username>`**. New are `user_sign_in_refuse`, `user_lockout`,
`user_sign_out` and `user_password_change_refuse`. A replica of the previous
release records none of them, so the log is complete once the rollout is.

**v0.12.0: sign-in with LDAP or Active Directory (no migration)**
([ADR 0087](adr/0087-ldap-sign-in.md)). Off until `ui.ldap` is set. The previous
release refuses a file with that key: finish the rollout first, and remove the
key before a rollback. After one, the directory's users cannot sign in, and
their tokens go on. With the key set, `/ui/auth/login` leads to the directory's
form; link to `/ui/auth/login?method=sso` where you want single sign-on.

**v0.12.0: request IDs, `log`, `profiling` and
`upstream.forward_traceparent` (no migration)**
([ADR 0117](adr/0117-observability.md)). Every response now has an
`X-Request-Id` header, and log lines about a request have `request_id`. The
settings are off, or as before, until set. The previous release refuses a file
with one of the keys: finish the rollout first, and remove them before a
rollback.

**v0.12.0: several identity providers (no migration)**
([ADR 0114](adr/0114-several-identity-providers.md)). Nothing changes until
`ui.oidc_providers` is set. The previous release refuses a file with that key or
with `ui.oidc.display_name`: finish the rollout first, and remove them before a
rollback. With several providers `/ui/auth/login` is a page to choose from. For
every installation, a sign-in whose answer names another issuer (`iss`, RFC
9207) is now refused.

**v0.13.0: SAML sign-in (no migration)**
([ADR 0138](adr/0138-saml-single-sign-on.md)). Off until `ui.saml_providers` is
set ([ui.md](ui.md#saml)). The previous release refuses a file with that key:
finish the rollout first, and remove the key before a rollback. After one, the
providers' people cannot sign in, and their tokens go on. Assertions that were
used are remembered in `login_states`, which the previous release cleans up as
it does abandoned sign-ins.

**v0.12.0: sign-in by a reverse proxy (no migration)**
([ADR 0136](adr/0136-sign-in-by-a-reverse-proxy.md)). Off until
`ui.proxy_sign_in` is set ([ui.md](ui.md#sign-in-by-a-reverse-proxy)). The
previous release refuses a file with that key: finish the rollout first, and
remove the key before a rollback. After one, the proxy's people cannot sign in,
and their tokens go on.

**v0.12.0: two-step sign-in of local users (migration 0062)**
([ADR 0120](adr/0120-local-mfa.md)). Off until `ui.local_users.mfa.key_envs` names
a key ([ui.md](ui.md#two-step-sign-in)). The migration adds a nullable column to
`users` and one to `sessions` and three tables, rewrites nothing, and gives up after
5 seconds if it cannot lock the tables; the node tries again when it restarts.

- **Finish the rollout, then set the key.** The previous release refuses a file
  that has `ui.local_users.mfa`, and nobody can enrol before it is set. That is
  what keeps the next point from happening.
- **A replica of the previous release asks an enrolled user for the password
  only.** It does not know the second factor. The session it starts works on
  replicas of that release and is refused, and deleted, by the first new one that
  sees it. It also leaves the secret of a user it deletes, who cannot sign in, and
  its `admin unlock` does not clear a lockout of codes.
- **Rollback.** The previous release does not start on the migrated database, so a
  rollback means restoring the backup from before the upgrade: nobody is enrolled
  there. Remove the key from the file first. Replicas of it that are still running
  during a rollout sign people in with the password alone, as above.

**v0.12.0: sessions are listed and ended, and passwords can expire (migration
0063)** ([ADR 0122](adr/0122-sessions-and-password-expiry.md)). The migration adds three
columns to `sessions` and one to `users`. It rewrites `sessions`, which is small, and
gives up after 5 seconds if it cannot lock the tables; the node tries again when it
restarts.

- **New personal data**: a session's row has the client address and a coarse browser
  name of the sign-in. Both go with the session. Admins see them for every user,
  everybody for themselves.
- **Sessions from before the upgrade**, and those a replica of the previous release
  starts during it, show "not recorded" for both. They can be ended like any other.
- **`ui.local_users.password_max_age` stays off** unless you set it. Finish the rollout
  first: the previous release refuses a file that has it.
- **The age of existing passwords counts from the migration.** A password changed
  on a replica of the previous release during the rollout keeps the earlier date,
  so it expires a little early.
- **Rollback.** The previous release does not start on the migrated database, as
  above. Remove the key from the file first.

**v0.12.0: taking over another installation's runtime configuration (migration
0064)** ([ADR 0125](adr/0125-replicated-runtime-configuration.md)). Off until
`replication.serve_config` is set at the source and `replication.config` at the
target; replication as it was does not change. The migration adds a column with a
default to `runtime_repositories` and `runtime_rules`, and a table. It rewrites
nothing.

- **Finish the rollout at both sites, then set the keys**, first the source's. The
  previous release refuses a file that has them.
- **A replica of the previous release at the target** does not know which objects
  are read-only. If it still runs, a change made through it is undone by the next
  round.
- **Upgrade targets before their source**, as for the feed. A setting that the
  target does not know refuses that object, and an unknown kind of record the whole
  configuration; what the target holds stays.
- **Rollback.** Remove the keys from the file first. As above, a rollback means
  restoring the backup.

**v0.12.0: request rate limits (no migration)**
([ADR 0128](adr/0128-opt-in-request-rate-limits.md)). Nothing is limited until
`server.rate_limits` is set. The previous release refuses a file that has it, so
set it when every replica runs this release and remove it before a rollback. See
[Request rate limits](#request-rate-limits).

**v0.12.0: `cargo search` on hosted repositories (no migration)**
([ADR 0132](adr/0132-cargo-search.md)). It works against every hosted cargo
repository with the tokens that read it, and without one where `anonymous_read`
is on. There is nothing to set. A replica of the previous release answers 404. See
[Hosted Cargo repositories](#hosted-cargo-repositories).

**v0.12.0: search finds promoted, replicated and imported packages (no
migration)** ([ADR 0026](adr/0026-package-search.md)). Until now a hosted
package that came by promotion, replication or a bundle was not found by the
search page and API, `npm search`, `cargo search` or a NuGet client's search until
a version was published there directly. Now it is when it arrives, and what
arrived before the upgrade is indexed once, starting ten seconds after the start:
one replica goes through the hosted repositories, one package at a time, and logs
how many it indexed (`search: indexed packages stored before`). For cargo and conda,
and a few apt packages, it reads the newest file of each from the blob store. Expect
more search results than before, only for those who may read the repository. There is
nothing to set. See [Package search](#package-search).

- A package that moved away by promotion may keep its entry in the source from before
  the upgrade: the entry goes with the next promotion or delete of that name there.
- What a replica of the previous release promotes or imports during the upgrade is
  indexed within the hour.

**v0.12.0: address ranges of tokens (migration 0067)**
([ADR 0130](adr/0130-source-address-ranges-of-tokens.md)). Tokens that exist work
from every address, as before. The migration adds an empty column to `robot_tokens` and
rewrites nothing.

- **Set `allowed_cidrs` once every replica runs this release.** A replica of the
  previous one does not know the ranges of a robot token and accepts it from
  everywhere. Nothing it does to the token loses them. It refuses a
  file that has the key, and does not apply a runtime workload identity rule that has it.
- **Rollback.** Remove the key from the file first. The robot tokens with ranges
  then work from everywhere: revoke those that must not.
- An alert or a dashboard that lists the reasons of
  `stowhouse_auth_failures_total` needs the new one, `address`.
- `token_refuse` is a new action in the audit log.

**v0.12.0: tokens for agent runs (migration 0068)**
([ADR 0134](adr/0134-agent-runs.md)). Nothing changes until `auth.agent_runs.enabled` is
set. The migration adds two tables and three empty columns to `audit_log`, and rewrites and
indexes nothing that exists.

- **Turn it on once every replica runs this release.** The previous one refuses a file
  that has the key, or `server.rate_limits.per_agent_run`, and refuses the tokens.
- **Rollback.** Remove both keys from the file first. The tokens of runs then stop working.
- The CSV export of the audit log has three more columns at its end.
- `agent_run_create` and `agent_run_revoke` are new actions in the audit log.

**v0.13.0: trash can (migration 0070)**
([ADR 0137](adr/0137-trash-can.md)). Nothing changes until `trash.enabled` is set, for
the installation or for a repository: a delete is final, as before. The migration adds two
empty tables and rewrites and indexes nothing that exists.

- **Turn it on once every replica runs this release.** The previous one refuses a file
  that has the key. While both run, a delete that the previous one handles keeps nothing.
- **Garbage collection of the previous release deletes nothing once the migration is
  applied**, during the rollout and after a rollback: it does not know that a trash entry
  keeps a blob, and a delete run refuses a schema that is not its own (see
  [Blob garbage collection](#blob-garbage-collection)).
- **Rollback.** Restore or purge what is in the trash first if you can, and remove the
  keys from the file. Entries that stay are not purged by the previous release, and keep
  their blobs.
- `trash_move`, `trash_restore` and `trash_purge` are new actions in the audit log, and
  `trash-purge` is a new background job.

**v0.13.0: client certificates, and security keys of local users (migration 0072)**
([ADR 0142](adr/0142-client-certificates-and-webauthn.md)). Nothing changes until
`server.tls.client_auth`, `auth.client_certificates`, `ui.certificate_sign_in` or
`ui.local_users.mfa.security_keys.enabled` is set. The migration adds one table,
`user_security_keys`, and changes nothing that exists.

- **Turn each on once every replica runs this release.** The previous one refuses a
  file that has the keys, does not ask for certificates, and does not accept a
  session that a sign-in with a security key made.
- **Rollback.** Remove the keys from the file first. Clients that used a certificate
  need a token again; people sign in with the code of their app. The security keys
  stay in the table and work again after the next upgrade.
- `client_certificate`, `user_mfa_key_add` and `user_mfa_key_remove` are new actions
  in the audit log, and `certificate` a new ecosystem there.
- Two new metrics: `stowhouse_tls_client_ca_reloads_total` and
  `stowhouse_auth_client_certificates_total`.


## S3

- Credentials come from the source `storage.blob.s3.credentials` names.
  The default, `env`, reads the variables named by `access_key_id_env`,
  `secret_access_key_env` and `session_token_env` (defaults `AWS_*`) once at
  start. The other three take temporary credentials from a role; see
  "S3 credentials from a role" below.
- Grant `s3:GetObject`, `s3:PutObject` and `s3:DeleteObject`, and the use of
  the KMS key if there is one ("S3 encryption" below).
  **`s3:ListBucket` is optional** for serving, and required for blob
  garbage collection (see "Blob garbage collection"). Without it, S3 answers a request for a
  missing key with 403 instead of 404, so before an upload stowhouse cannot
  tell "not stored yet" from "access denied". It then uploads anyway: the
  PUT is idempotent and S3 checks the bytes against `X-Amz-Content-Sha256`.
  Granting ListBucket only saves that redundant upload of a blob that is
  already stored. Readiness does not need it (see below).
- Most non-AWS services (MinIO, Ceph, R2) need `path_style: true` and an
  `endpoint`.
- **Temporary disk**: each upload is first written to a local file while it
  is hashed, then uploaded under its digest, so the bytes stored always match
  their address. The file is in `storage.blob.s3.temp_dir` (default: the OS
  temp directory). Give that directory at least the size of the largest
  artifact times the number of concurrent cache misses. Objects of 256 MiB
  or more use multipart upload. At start, spool files (`stowhouse-s3-*`)
  older than 24 hours, left there by a crashed process, are removed. Add a
  bucket lifecycle rule with `AbortIncompleteMultipartUpload` (for example
  after 1 day): stowhouse aborts every failed multipart upload it can, and
  logs one it cannot (an unreadable CreateMultipartUpload answer) as
  "orphaned multipart upload" with the S3 request id.
- Objects are always read with `Accept-Encoding: identity`, so an object
  stored with `Content-Encoding: gzip` is served as the bytes stored.

### S3 credentials from a role

Set `storage.blob.s3.credentials` to one of the sources below and stowhouse
needs no long-lived keys (ADR 0010). There is no credential chain: exactly
the source named is used, the `*_env` key variables are ignored, and a
source that fails is an error, never a fall back to another one.

| `credentials` | For | What stowhouse does |
|---|---|---|
| `web-identity` | EKS with IAM roles for service accounts (IRSA), or any OIDC token a role trusts | Sends the token file to STS `AssumeRoleWithWebIdentity` and uses the role credentials it returns. |
| `pod-identity` | EKS Pod Identity | Asks the Pod Identity agent on the node, with the pod's token as the `Authorization` header. |
| `instance-metadata` | EC2 instance profile | Reads the instance role's credentials from instance metadata, IMDSv2 only. |

```yaml
storage:
  blob:
    type: s3
    s3:
      region: eu-west-1
      bucket: stowhouse-blobs
      credentials: web-identity
```

Each source reads its settings from the environment variables EKS injects
when a setting is left out, so on EKS the one line above is usually all it
takes:

- **`web-identity`** (`storage.blob.s3.web_identity`): `role_arn` (default
  `$AWS_ROLE_ARN`), `token_file` (default `$AWS_WEB_IDENTITY_TOKEN_FILE`),
  `session_name` (default `$AWS_ROLE_SESSION_NAME`, else `stowhouse`; it
  shows in CloudTrail) and `sts_endpoint` (default
  `https://sts.<region>.amazonaws.com`, the regional endpoint, with
  `.cn` appended for the China regions; it must be
  https, and may be a VPC endpoint). The request honours `HTTPS_PROXY` like
  the S3 requests do. Annotate the service account with
  `eks.amazonaws.com/role-arn` and the webhook injects both variables and
  the token volume.
- **`pod-identity`** (`storage.blob.s3.pod_identity`): `credentials_url`
  (default `$AWS_CONTAINER_CREDENTIALS_FULL_URI`, which EKS sets to
  `http://169.254.170.23/v1/credentials`) and `token_file` (default
  `$AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`).
- **`instance-metadata`** (`storage.blob.s3.instance_metadata`): `endpoint`
  (default `http://169.254.169.254`; an IPv6-only instance uses
  `http://[fd00:ec2::254]`). IMDSv1 is never used: if the IMDSv2 token
  request fails, so does the fetch. In a container on the instance's bridge
  network the instance's metadata hop limit must be 2
  (`aws ec2 modify-instance-metadata-options --http-put-response-hop-limit 2`),
  or the token request gets no answer. Prefer `web-identity` or
  `pod-identity` on EKS: the instance role is shared by every pod on the
  node.

What to expect:

- **Where it connects.** The Pod Identity and instance metadata endpoints
  must be plain http on an IP literal that is link-local (`169.254.0.0/16`,
  `fe80::/10`), in `fd00:ec2::/32`, or loopback; a host name or any other
  address is refused when the configuration is read, whether it came from
  the file or from the environment, and again when the socket connects.
  Those requests never go through a proxy and no redirect is followed.
  This and the credentials of [cloud registries](#cloud-registries-ecr-artifact-registry-acr)
  are the only places stowhouse reaches a metadata address; upstreams of
  runtime repositories still never can (ADR 0014).
- **Refresh.** Credentials are fetched on the first S3 request (the write
  probe at start, so a broken role fails the start with the reason) and
  kept in memory. They are fetched again 5 minutes before they expire, or
  halfway through what is left when they arrive with less than 10 minutes.
  The token file is read again for every fetch, so the kubelet's rotation
  needs nothing. If a refresh fails while the current credentials are
  still valid, they stay in use and a warning is logged (`s3 credentials
  refresh failed`); the source is asked again at most every 5 seconds.
  Once they have expired, S3 requests fail with `s3 credentials
  (<source>): ...` until a fetch succeeds, and `/readyz` reports the blob
  store. If S3 answers `ExpiredToken` before the stated expiry, the
  credentials are dropped and the request is sent again with new ones.
- **Logs.** Access keys, session tokens, service account tokens and the
  bodies of credential responses are never logged or put in an error. An
  error names the source, the HTTP status, the STS error code and message,
  and the token file's path. Text a credential endpoint sent (a role name, a
  redirect, a malformed answer) and rejected endpoint URLs are not repeated.
- **`stowhouse check-config`** lists the key variables only for
  `credentials: env`.
- **IAM.** The role needs the same S3 permissions as static keys (above).
  For `web-identity` its trust policy must allow
  `sts:AssumeRoleWithWebIdentity` for the cluster's OIDC provider and the
  service account; for `pod-identity`, `sts:AssumeRole` and
  `sts:TagSession` for `pods.eks.amazonaws.com`.

### S3 encryption

There are two ways to choose how S3 encrypts blobs at rest. stowhouse reads
them the same way in both.

**The bucket's default encryption** needs nothing from stowhouse. On AWS every
bucket has one, with keys S3 manages unless you change it:

```sh
aws s3api put-bucket-encryption --bucket "$BUCKET" --server-side-encryption-configuration \
  '{"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": "'"$KEY_ARN"'"}, "BucketKeyEnabled": true}]}'
```

Prefer it when you control the bucket. It covers every writer.

**`storage.blob.s3.sse`** makes stowhouse name the encryption in each upload
([ADR 0086](adr/0086-s3-server-side-encryption.md)). Use it when a bucket
policy refuses uploads that do not, when installations share a bucket under
different keys, or when you do not control the bucket:

```yaml
storage:
  blob:
    type: s3
    s3:
      region: eu-west-1
      bucket: stowhouse-blobs
      sse:
        type: sse-kms
        kms_key_id: arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab
        bucket_key: true
```

| `type` | Encryption | `kms_key_id` | `bucket_key` |
|---|---|---|---|
| `sse-s3` | keys S3 manages (`AES256`) | refused | refused |
| `sse-kms` | a KMS key (`aws:kms`) | required | optional |
| `dsse-kms` | a KMS key, in two layers (`aws:kms:dsse`) | required | refused |

- **`kms_key_id`** is a key ID, a key ARN, an alias (`alias/stowhouse`) or an
  alias ARN. Use the ARN for a key of another account. The key must be
  symmetric and in the bucket's region. The key AWS manages for S3 is
  `alias/aws/s3`. An S3-compatible service may have names of its own.
- **`bucket_key: true`** asks for an S3 Bucket Key, which saves most of the
  requests to KMS, and their cost and throttling. Left out, the bucket's own
  setting applies.
- **Permissions.** The identity needs `kms:GenerateDataKey` to upload, and
  `kms:Decrypt` to read and for multipart uploads (blobs above 256 MiB). The
  key's policy must allow it too.
  [Hardening](hardening.md#postgresql-and-s3) has a policy.
- **At start** the readiness probe is uploaded again, so a wrong key, a missing
  `kms:GenerateDataKey` or a service without the encryption fails the start
  with the reason. A missing `kms:Decrypt` shows only at the first download.
- **The service's answer is checked.** Some S3-compatible services ignore the
  setting and answer 200. An answer that does not confirm the type and the key
  fails the upload with `the service did not apply the encryption
  storage.blob.s3.sse asks for`. A multipart upload is aborted. An object
  uploaded in one request is stored by then and stays, as it was encrypted
  or not, because another replica may have written the same blob. With an
  alias the answer cannot be compared, only that it names a key. If your
  service encrypts but does not say so, use the bucket's default instead.
- **Blobs already stored keep their encryption**, and are not uploaded again
  when the same content arrives. The setting is for new ones. The same goes
  for a change of key: keep the old key enabled as long as blobs use it. KMS's
  own key rotation needs nothing.
- **KMS errors.** Throttling is retried like S3's own. A disabled or deleted
  key, or a missing permission, fails the upload or the download with the code
  and the message of the service (`KMS.DisabledException`, `AccessDenied`,
  ...) in the log. `/readyz` stays ready, since it does not read an object's
  content.
- **ETags** are not the MD5 of the content with a KMS key. stowhouse never takes
  them for that; other tools that compare a bucket with a copy might.

**To encrypt the stored blobs again**, copy them onto themselves. Replicas can
keep running: S3 replaces each object at once, and its content is the same.

```sh
aws s3 cp s3://"$BUCKET"/"$PREFIX" s3://"$BUCKET"/"$PREFIX" --recursive \
  --sse aws:kms --sse-kms-key-id "$KEY_ARN"
```

For millions of objects use S3 Batch Operations. The copies have a new
modification time, so garbage collection waits `gc.min_age` again before it
deletes one. Do not run it during a collection: a blob that is deleted while it
is copied comes back, and stays until the next run. On a versioned bucket the
previous versions keep the old encryption until they expire. To see what an
object has, use `aws s3api head-object`.

Encryption with keys that the client sends along (SSE-C) is not supported.

## Azure Blob Storage

```yaml
storage:
  blob:
    type: azure
    azure:
      account: stowhouseblobs
      container: blobs          # must exist
      credentials: workload-identity
```

| `credentials` | For | What stowhouse does |
|---|---|---|
| `workload-identity` | AKS with Microsoft Entra Workload ID, or any OIDC token an application trusts | Exchanges the token file at Entra for an access token. `tenant_id`, `client_id` and `token_file` default to `$AZURE_TENANT_ID`, `$AZURE_CLIENT_ID` and `$AZURE_FEDERATED_TOKEN_FILE`, which AKS injects. |
| `managed-identity` | A virtual machine, or an AKS node's identity | Asks instance metadata. `client_id` picks a user-assigned identity. On AKS prefer `workload-identity`: the node's identity is shared by every pod on it. |
| `shared-key` | Anything else, and emulators | Signs each request with the account key, read at start from the variable `account_key_env` names (default `AZURE_STORAGE_KEY`). The key can do anything in the account. |

`credentials` is required, and exactly the source it names is used.

- **Permissions.** Give the identity the role "Storage Blob Data
  Contributor" on the container. It covers serving, uploads and
  [garbage collection](#blob-garbage-collection), listing included. "Owner" or
  "Contributor" of the account do not give access to blobs.
- **Clouds and endpoints.** `cloud` is `public` (default), `us-government` or
  `china`, and decides the host and the Entra authority;
  `AZURE_AUTHORITY_HOST` is ignored. A private endpoint keeps the account's
  usual host name, so it needs only DNS. `endpoint` is for a custom domain,
  or with `path_style: true` for an emulator. It must be https, except on a
  loopback address or with `shared-key`.
- **Uploads.** Up to 64 MiB in one request, larger ones in blocks that appear
  as a blob only when all are there. Azure checks the MD5 of each request.
  There is no request to discard the blocks of a failed upload: Azure drops
  them after a week.
- **Encryption.** Azure encrypts every blob, with keys it manages or with a
  customer-managed key from Key Vault. Set that on the storage account, or as
  the container's default encryption scope: stowhouse names no scope or key.
- **Container settings.** Keep public access off. Use the hot, cool or cold
  tier: a blob in the archive tier cannot be read, so have no lifecycle rule
  that archives or deletes blobs. A blob that has snapshots, a lease or an
  immutability policy cannot be deleted, and garbage collection reports it
  as failed. Accounts with a hierarchical namespace have not been tested.

## Google Cloud Storage

```yaml
storage:
  blob:
    type: gcs
    gcs:
      bucket: stowhouse-blobs   # must exist
      credentials: metadata-server
```

| `credentials` | For | What stowhouse does |
|---|---|---|
| `metadata-server` | GKE with Workload Identity Federation, Compute Engine, Cloud Run | Asks the metadata server for a token of the attached service account. |
| `service-account-key` | Outside Google Cloud | Signs a request for a token with the key in `key_file` (default `$GOOGLE_APPLICATION_CREDENTIALS`). The file is read again for each token, so a new key needs no restart. It is a long-lived secret: rotate it, and prefer `metadata-server` where there is one. |

`credentials` is required, and exactly the source it names is used. Only files
of the type `service_account` are read.

- **Permissions.** Grant "Storage Object User" (`roles/storage.objectUser`) on
  the bucket, or a role with `storage.objects.get`, `.create`, `.delete` and
  `.list`. `.delete` is also what replacing an object needs. Without `.list`
  GCS answers 403 for a missing object, so stowhouse uploads a blob that
  may be there already; [garbage collection](#blob-garbage-collection) needs
  it.
- **Encryption.** Objects are encrypted with the bucket's default key: Google's
  own, or a Cloud KMS key you set on the bucket (`gcloud storage buckets update
  gs://"$BUCKET" --default-encryption-key="$KEY"`). Then Cloud Storage's service
  agent, not stowhouse, needs to use the key.
- **Endpoint.** `endpoint` is for a Private Service Connect address or an
  emulator. It must be https, except on a loopback address.
- **Uploads.** Up to 64 MiB in one request, larger ones in a resumable
  session. GCS checks the CRC32C of the whole object before it appears. A
  session that fails is canceled, and one left by a crash expires after a
  week.
- **Bucket settings.** Enforce public access prevention and use uniform
  bucket-level access. Have no lifecycle rule that deletes live objects. An
  object under a retention policy or a hold cannot be deleted, and garbage
  collection reports it as failed.

### What both do

- **Temporary disk.** As with S3, each upload is written to a local file
  while it is hashed: `temp_dir` in the store's block, sized for the largest
  artifact times the concurrent uploads. Files a crashed process left
  (`stowhouse-azure-*`, `stowhouse-gcs-*`) are removed at start when they are
  older than 24 hours.
- **`prefix`** is put before every name. Give each installation its own, or
  its own container or bucket.
- **Tokens** are fetched on first use, so a broken identity fails the start
  with the reason. They are kept in memory and renewed five minutes before
  they expire. If that fails, the current one stays in use until it expires,
  and a warning is logged. A token goes only to the configured endpoint, and
  no redirect is followed.
- **Metadata addresses** must be plain http on a link-local or loopback IP
  address, are never reached through a proxy, and default to
  `http://169.254.169.254`. `metadata_endpoint` names another one, with no
  path: under `storage.blob.gcs` for `metadata-server`, and under
  `storage.blob.azure` for `managed-identity`.
- **To move from another store**, see [Moving the blobs to another
  store](#moving-the-blobs-to-another-store).

## Downloads from the object store

stowhouse streams every download. With S3, Azure Blob Storage or Google Cloud
Storage it can instead answer the download of an image layer with a redirect to a
signed URL, and the client fetches the layer from the store
([ADR 0126](adr/0126-downloads-from-the-object-store.md)). stowhouse still decides
who may have it. Off by default, and only for `oci` repositories, hosted and proxy.

```yaml
storage:
  blob:
    type: s3
    s3: {region: eu-west-1, bucket: stowhouse-blobs, credentials: web-identity}
    signed_urls:
      endpoint: https://s3.eu-west-1.amazonaws.com   # required
      # lifetime: 5m        # 1m to 1h
      # min_size: 1048576   # bytes; smaller blobs come from stowhouse
repositories:
  - name: images
    format: oci
    type: hosted
    oci: {redirect_downloads: true}
```

**Before you turn it on**

- **Every client must reach the store**: laptops, CI runners, the nodes of a
  cluster. stowhouse does not notice when one cannot, and does not step in. For a
  client behind a firewall or a TLS proxy that is a new host. A policy of the
  bucket or a firewall of the account that admits only stowhouse's network
  refuses them.
- **`endpoint` is the address clients use**, which may differ from the one in the
  store's block, for example when stowhouse uses a VPC endpoint. It has no path and
  no bucket: with virtual-hosted S3 buckets stowhouse puts the bucket in front,
  with `path_style` behind it. For Azure it is
  `https://<account>.blob.core.windows.net`, for Google Cloud Storage
  `https://storage.googleapis.com`. A proxy in between must pass the `Host` header
  on, since the signature covers it. It must be https.
- **Use another host than stowhouse's.** Clients send their token along when a
  redirect stays on the host, whatever the port, or goes to a name below it. The start refuses
  this for `server.base_url`. A client that came by such a name gets the blob from
  stowhouse. Use a name, not a private IP address: crane and cosign refuse that.
- **Credentials that can sign.**

  | Store | Credentials |
  |---|---|
  | S3 | All. With a role a URL ends with the role's credentials at the latest |
  | Azure | `shared-key`; `workload-identity` and `managed-identity` with the role "Storage Blob Delegator" on the storage account too |
  | Google Cloud Storage | `service-account-key` only |
  | Filesystem | None |

- **Every replica must run this release first.** An older one does not start with
  these keys, and does not serve a runtime repository that has the option. The
  other way round, turn the option off in every repository, runtime ones too,
  before you remove `signed_urls`.

The start signs a URL and fails if it cannot. It does not fetch it: pull an image
from where your clients are. To see one, ask for a layer without following the
redirect:

```sh
curl -s -o /dev/null -D - -u "ci:$TOKEN" \
  https://stowhouse.example.com/v2/images/acme/app/blobs/sha256:<digest>
```

A `307` has the URL in `Location`. Do not paste it anywhere: it reads the blob for
whoever has it. A `200` means that stowhouse served the blob: it is below
`min_size`, or see `stowhouse_blob_redirects_total` and the log.

**What to know**

- **What is redirected.** The `GET` of a blob, with or without `Range`. Manifests,
  tags, `HEAD` and conditional requests are not. The first download through a proxy
  is fetched, checked and stored first. A [group](#oci-groups) answers as the
  member does.
- **A URL that was given out stays valid** until it expires, though the token is
  revoked, the image deleted or a rule changed in between. It reads one blob.
  Only a change at the store ends it earlier: the key or role it was signed with.
  `lifetime` is the time to start a download; one that runs goes on.
- **Garbage collection** can delete a blob while a URL for it lives only if
  nothing has used the blob for `gc.min_age` and it has been a candidate for
  `gc.sweep_delay`. The client gets a 404 from the store.
- **What stowhouse no longer sees**: the bytes, and whether the download
  succeeded. The [audit log](#audit-log) has the event with `"redirected":true` and
  size 0, `stowhouse_blob_bytes_served_total` does not count it, and
  `stowhouse_blob_redirects_total` does. Turn on the store's access log if you need
  the rest, and keep it private: it may have the whole URL. Download
  counts and `unused_for` are about manifests and do not change.
- **Integrity.** stowhouse checks the digest of what it streams. Here the client
  does: all container clients do so.
- **Clocks.** Signatures are dated one minute back. A replica whose clock is more
  than a minute ahead of the store's can make URLs that the store refuses.
- **During a [move of the blobs](#moving-the-blobs-to-another-store)** each store
  has its own `signed_urls`. A blob in a store without them comes from
  stowhouse.
- **S3 encryption** needs nothing from the client: S3 uses the rights of whoever
  signed.
- **Another stowhouse as the client**, an oci proxy of this repository, needs the
  store's host in its `upstream.artifact_hosts`. Replication, exports and
  bundles do not download through `/v2/` and are not redirected.

## Moving the blobs to another store

All blobs of an installation can move from any store to any other, a
filesystem to S3, S3 to Azure, one bucket or prefix to another, while the server
runs ([ADR 0121](adr/0121-moving-blobs-between-stores.md)). For a time both
stores are configured: the server writes to `storage.blob`, and reads from the
other store what is not there. `stowhouse blobs copy` copies the rest and says
when the next step is safe. It never deletes from the old store.

There are three changes of the configuration. Replicas can roll through each,
so there is no downtime with several. A single replica on a volume that only
one pod can mount restarts three times. Several replicas on a filesystem share
it already; they all need to reach both stores.

**Before you begin**

- Every replica and every host that runs a `stowhouse` command must run this
  release.
- `stowhouse gc check` finds nothing missing. If it does, restore those blobs or
  delete what uses them: no copy can find them, and the move would not end.
- Create the new bucket or directory, empty, with the settings and permissions of
  its section above. Until the end **both stores need all permissions**, to
  list, read, write and delete. A bucket's lifecycle rules must not delete.
- With two stores of one type and keys in variables, name other variables for
  the second, or both get the same keys. Roles of the platform (`web-identity`,
  `workload-identity` and so on) are one identity per pod: give it access to both.
- Take a [backup](#backup-and-restore).

**1. Configure the new store** beside the old one, on every replica:

```yaml
storage:
  blob:                       # the old store: written to
    type: fs
    fs: {path: /var/lib/stowhouse/blobs}
  blob_move:
    to:                       # the new store: read when the old one has no such blob
      type: s3
      s3: {region: eu-west-1, bucket: stowhouse-blobs}
```

Nothing moves yet. This step is there so that no replica is left that knows only
the old store when others begin to write to the new one. A replica that skips it
does not start. With a single replica that is stopped before the next one starts
it can be left out, but then everything is copied after the switch.

**2. Copy**, with the same configuration, in a pod or on a host that reaches both
stores and the database:

```sh
stowhouse blobs copy -config /etc/stowhouse/stowhouse.yaml
```

| Flag | Default | |
|---|---|---|
| `-parallel` | 4 | Blobs copied at once. |
| `-bytes-per-second` | 0 (no limit) | The most to read from the old store, over all of them. |

It prints its progress every 10 seconds, and at the end a report as JSON on
stdout. **Exit status 0 is "go on"**, 1 "not yet" (the `verdict` says why), 3
"another copy is running". Interrupt it when you like, and run it again: what is in
the new store with its size is not copied twice. Each blob is checked against
its digest on the way. An object store takes a blob through a temporary file, so
`temp_dir` needs `-parallel` times the largest blob; the chart's `/tmp` is 4 GiB.

**3. Switch.** When the copy says `safe to switch`, exchange the two stores on
every replica:

```yaml
storage:
  blob:                       # the new store: written to
    type: s3
    s3: {region: eu-west-1, bucket: stowhouse-blobs}
  blob_move:
    from:                     # the old store: read when the new one has no such blob
      type: fs
      fs: {path: /var/lib/stowhouse/blobs}
```

While the change rolls out, some replicas write to the old store and some to the
new one; each finds the blobs of both. Name each store exactly as in step 1.

**4. Copy again**, with the new configuration, when the rollout is done. It
copies what was written since step 2. After the switch exit status 0 means more:
the old store has nothing that the new one lacks, every blob the database
references is there, and no process that writes to the old store is connected. Until
then the exit status is 1, and a replica with the new store alone refuses to
start.

**5. Remove `storage.blob_move`** from every replica. From now on the new store
is the only one.

**6. Let the old store go**, later: keep it for as long as you may restore a
database backup from before the move, since it has blobs that garbage collection
deletes from the new one. Then delete it yourself.

### Going back

- **Before the switch**: remove `storage.blob_move`. What was copied stays in the
  new store, and a later attempt goes on from there.
- **After the switch**: the old store lacks what was written since. Move in the
  other direction: `storage.blob` is the old store again and
  `storage.blob_move.from` the new one, then steps 4 and 5. Replicas can roll
  through it.
- **After step 5** it is a new move, from step 1.

### What to know during a move

- **Cost.** A read of a blob that is only in the other store costs one more
  request, as does each question whether a blob exists that is in neither.
  `stowhouse_blob_fallback_reads_total` counts them: `found` falls to nothing after
  step 4. A long time between steps 1 and 3 costs nothing else.
- **Failures.** Only "not there" makes a read go on to the other store. When the
  store that is written to fails, requests fail as with one store.
- **Garbage collection** goes on, and deletes in both stores. A delete fails, and
  is repeated, when one of them refuses. A copied blob is new in its store, so
  nothing copied is deleted before `gc.min_age` is over.
- **The integrity scrub** reads each blob from where a client would get it. A
  damaged blob in the old store is not copied: the report names it under
  `problems` as `mismatch`, with what uses it. Restore the file from a backup, or
  switch without it and publish the same content again: that stores it in the new
  store. If nothing uses it, garbage collection removes it, or you delete the
  file. Until then the old store is not declared unnecessary.
- **Replication, exports, imports** and every other command work with both stores,
  if their configuration names both. Change the files of scheduled commands with
  the replicas'.
- **Backups.** Until step 4 has succeeded a backup of the blobs must have both
  stores. Back up the old store first, then the new one, both after the dump.
- **`stowhouse blobs check`** is the check alone, without the copy.

### When it refuses

| Message | Meaning |
|---|---|
| `the blob store does not have all blobs of this installation` | `storage.blob` alone took part in a move that is not finished. Configure both stores. |
| `a stowhouse process that reads only the other blob store is running` | Step 1 is not done on every replica, or a command with an old file is running. |
| `a stowhouse process that writes to the other blob store of a move is running` | A replica is still at an earlier step. Finish the rollout. |
| `the blobs cannot move between these stores` | They are one store, one belongs to another installation, or one does not say that a blob is missing (`s3:ListBucket`, `storage.objects.list`). |
| `other_writers` in the report | These database sessions write to the old store, or are of an older release. Finish the rollout; they disappear when their process ends. |

The state is in a small object in each store: `blob-move` in a directory,
`stowhouse-blob-move` after the prefix in a bucket. If you know that a store has all
blobs, for example after a restore from a backup that was taken during a
move, delete that object, and check with `stowhouse gc check`.

The checks of running processes read `application_name` in the database. A pooler
that replaces it hides them: then make sure yourself that no replica is left on
an earlier step before you go on.

## Backup and restore

Back up three things. No single export holds all of them: a bundle
([Offline bundles](#offline-bundles)) carries repository content, not users,
tokens, approvals, held names or the audit log.

| What | Holds | Lost without it |
|---|---|---|
| The Postgres database | every version, tag, user, token, approval, runtime rule and repository, and the audit rows | everything: the blobs alone have no names |
| The blob store | the bytes | hosted content, for good; cached upstream content is fetched again |
| The configuration and its secrets | the configuration file, `auth.tokens_file`, the exchange `key_file`, and every variable `stowhouse check-config` lists | apt, rpm and bundle signing keys cannot be recovered: clients must be given a new key. Without the key of `ui.local_users.mfa.key_envs` local users have to set up two-step sign-in again |

The secrets are in none of stowhouse's stores. Keep them in your secret
manager, and check there that each one `check-config` names is backed up.

### The order: database first, blobs second

The two stores have no common snapshot, so one is always newer. Only one
order is safe:

- **Blobs newer than the database: safe.** A write stores its blob before the
  row that names it, so a blob store copied after the dump began holds
  everything the dump references. What was published in between is an
  unreferenced blob, which garbage collection removes later.
- **Database newer than the blobs: data loss.** Every version published
  between the two has a row and no bytes; it answers a server error.

Garbage collection is the one thing that deletes blobs, and it can break the
safe order. A blob whose last reference is removed after the dump began is
deleted `gc.sweep_delay` (default 7 days) later at the earliest. So **finish
the blob copy within `gc.sweep_delay` of the start of the dump**, or set
`gc.mode: dry-run` until it is done. The same limit applies to a bucket that
is never copied: a database restored to a point more than `sweep_delay` ago
may reference blobs deleted since, which only bucket versioning brings back.

### Taking a backup

The node may keep serving. Do not upgrade while a dump runs: a migration
that needs an exclusive lock waits for it or fails to start.

**1. The database.** `pg_dump` reads one consistent snapshot. Use the client
tools of the server's major version. The connection is in libpq's variables
(and the password in `PGPASSFILE`), so that it is in no command's arguments:

```sh
export PGHOST=db.example.com PGUSER=stowhouse PGDATABASE=stowhouse PGPASSFILE=~/.pgpass
pg_dump --format=custom --no-owner --file=stowhouse.dump
```

Or use point-in-time recovery (WAL archiving, or your provider's), which
loses less. The order then holds by itself, provided that the blob store is
kept as below.

**2. The blob store, after the dump.** On a filesystem, blobs are written
once under their digest and never change, so an incremental copy is cheap:

```sh
rsync -a --exclude=/tmp/ --exclude=/gc-owner --exclude=/blob-move /var/lib/stowhouse/blobs/ /backup/blobs/
```

Do not add `--delete` unless you keep earlier dumps' blobs elsewhere: an older
dump references blobs that garbage collection has deleted since.

On S3, turn on versioning, which keeps what garbage collection (or a mistake)
deletes. Expire noncurrent versions after longer than your oldest restore
point, not sooner:

```sh
aws s3api put-bucket-versioning --bucket "$BUCKET" --versioning-configuration Status=Enabled
```

Versioning does not survive the loss of the bucket or the account. For that,
copy the bucket after each dump to another one:
`aws s3 sync s3://"$BUCKET"/ s3://"$BACKUP_BUCKET"/`.

On Azure and Google Cloud, soft delete does what versioning does on S3. Keep
deleted blobs longer than your oldest restore point:

```sh
az storage account blob-service-properties update --account-name "$ACCOUNT" \
  --enable-delete-retention true --delete-retention-days 30
gcloud storage buckets update gs://"$BUCKET" --soft-delete-duration=30d
```

To copy a container or bucket after each dump, use `azcopy sync` or
`gcloud storage rsync --recursive`, without their options that delete at the
destination.

### Restoring

**1. Stop every replica**, and set `gc.mode: dry-run` in the configuration.
Leave it there until the last step.

**2. Restore the blob store**, if it was lost. Copy it back with `rsync -a` or
`aws s3 sync` (`azcopy sync`, `gcloud storage rsync`). If the bucket
survived, leave it as it is: never roll it back to match the database. On a
filesystem, check the bytes too, before the database is there to say which
blobs matter (step 4 can do it for the blobs the database references, in a
bucket as well, with `gc check -verify`):

```sh
cd /var/lib/stowhouse/blobs/sha256 && find . -type f -printf '%f  %p\n' | sha256sum --check --quiet
```

It prints each damaged file. Delete those files, so that the next step
reports them as missing.

**3. Restore the database** into an empty one, under the same schema name.
The role must exist: a dump holds no roles. With point-in-time recovery,
recover to the chosen time instead.

```sh
createdb --template=template0 stowhouse
pg_restore --exit-on-error --single-transaction --no-owner --dbname=stowhouse stowhouse.dump
```

If your database restricts who may call `pg_control_system()`, a role that is
not a superuser cannot restore that grant: add `--no-acl`, and grant it again
as in "Requirements for delete mode" of
[Blob garbage collection](#blob-garbage-collection).

Use a binary at least as new as the one that made the dump. It migrates an
older database when it first opens it, the `gc` commands included.

**4. Find missing blobs**, before any replica starts:

```sh
stowhouse gc check -config FILE > missing.txt     # exit 0: none; exit 1: one digest a line
stowhouse gc explain -config FILE sha256:...      # which table references one
```

`stowhouse gc check -verify` also reads every blob and finds the damaged ones
(see [Blob integrity scrub](#blob-integrity-scrub)). It takes as long as
reading the whole store does.

For each digest, in this order of preference:

- **Bring the blob back.** Copy `sha256/<first two hex digits>/<hex>` from
  another backup. In a versioned bucket, remove the delete marker:

  ```sh
  grep '^sha256:' missing.txt | while IFS=: read -r _ hex; do
    key="sha256/$(printf %.2s "$hex")/$hex"
    marker=$(aws s3api list-object-versions --bucket "$BUCKET" --prefix "$key" \
      --query 'DeleteMarkers[?IsLatest].VersionId | [0]' --output text)
    aws s3api delete-object --bucket "$BUCKET" --key "$key" --version-id "$marker"
  done
  ```

  With soft delete, the command for each key (after your `prefix`) is
  `az storage blob undelete --account-name "$ACCOUNT" --container-name
  "$CONTAINER" --name "$key"` or `gcloud storage restore gs://"$BUCKET"/"$key"`.

- **A replicated repository** gets its blobs from its source again with
  `stowhouse replication reseed -config FILE -apply REPO`.
- **Cached upstream content** (`documents.digest`, `artifacts.digest`) is
  fetched again when a client next asks for it.
- **Hosted content with no copy is lost.** Delete the version and publish it
  again.

Run `gc check` until it is clean. Until then it keeps delete runs blocked.

**5. Start one replica, with clients still kept out, and undo what the
restore undid.** The database is back at the time of the dump, and so is
access:

- **Tokens revoked and users disabled since the dump work again.** So do
  sessions signed out since, federation rules and approvals deleted since,
  and old passwords. Find the changes in the audit log lines you shipped
  elsewhere (the `audit_log` rows went with the database) and make them again:

  ```sh
  grep -E '"action":"(token_revoke|token_rotate|user_disable|user_password_change|approval_revoke|federation_(update|delete)|held_name_refuse)"' audit.log
  ```

  If you have no such log, treat every robot token as suspect.
- **Rotations since the dump are undone.** For each `token_rotate` the old
  secret works again, also one that was ended because it leaked, and the new
  one, which clients have by now, does not. Rotate those tokens again, with an
  overlap of 0 for a leaked one.
- **End all sessions**: `psql -c 'DELETE FROM sessions'` (with the schema's
  name if it is not `public`).
- Tokens created since the dump are gone and must be minted again. With
  `auth.personal_token_owner_idle_timeout` set, personal tokens are judged
  by their owners' last sign-in before the dump, so some may be suspended
  until the owner signs in.
- Two-step sign-in of local users is as it was: recovery codes used since work
  again, who enrolled since is not enrolled, and who turned it off needs the old
  app. Have them get new recovery codes, or reset them.
- Runtime policy rules and repositories are back at their earlier versions.
  Compare them with your last export (`GET /api/v1/export/rules` and
  `/api/v1/export/repositories`), if you keep one.
- Versions deleted since the dump are back. Versions published since are gone,
  their names and numbers free again: publish them again from the original
  build, before anyone publishes something else under the same version.

**6. Replication.**

- **This installation is a source: re-seed every target.** A restored source
  is the same installation to its targets, and gives new changes sequence
  numbers they have already passed. A target ahead of it reports no error
  and silently misses those changes. On each target, for each repository:
  `stowhouse replication reseed -config FILE REPO`, read the list, then again
  with `-apply`. It deletes from the target what the source lost, so first
  consider whether the target holds the only copy of something you want back.
- **This installation is a target:** nothing to do. It carries on from its
  older cursor, and reports `reseed_required` if the source has pruned past it.

**7. Let clients in, start the other replicas**, and read some packages back.

**8. Turn garbage collection on again.** Delete runs are refused after a
restore into a new database, because the store's
[ownership marker](#blob-garbage-collection) names the old one. After a
point-in-time recovery in place they are refused only if a delete run has
happened since the recovery point. Once `gc check` is clean and you need
nothing more from the unreferenced blobs, run `stowhouse gc reset-marker
-config FILE` and set `gc.mode: delete` back.

### Practising a restore

Restore into a separate database **and a copy of the blob store**, never the
live one: garbage collection of one database would delete the other's blobs. The
copy has the original's installation id, so point no replication target at it,
and give it a configuration without `replication` blocks.

`make e2e` runs this procedure on every pull request
(`test/e2e/backup_restore_test.go`): it dumps, destroys, restores and reads
back by digest, with the blob store newer than the database, older than it,
and swept by garbage collection in between, and re-seeds the target of a
restored source.

## High availability

ADR 0028 sets out what a replica guarantees and what it needs from the
platform. In short: run at least 3 replicas on a Postgres that can fail
over and a durable S3, behind a load balancer that ejects replicas on
`/readyz` and retries an idempotent GET once on a connection error. The
chart's production example does this (3 replicas, a PodDisruptionBudget of
`minAvailable: 2`, spread over nodes and zones, soft anti-affinity).

**What a replica does when something fails.**

- *Postgres failover or restart.* Writes in flight on the old primary fail
  and are returned to the client as errors; they are never repeated behind
  its back, because a write whose connection died may have committed.
  Reads (a `SELECT` without row locks) that fail because their connection
  failed are sent once more on a fresh connection. New connections go to
  the new primary; idle connections to the old one are found and replaced
  within 15 s. `/readyz` fails on its next check while no primary answers.
- *A cluster job loses its lock.* The OSV sync runs under a Postgres
  session advisory lock. The connection holding it is pinged every 5 s; if
  the session is gone, another replica may already hold the lock, so the
  sync stops without writing anything. The garbage collectors are single
  statements and need no such check.
- *S3 throttles or fails.* A request that gets no response, a 5xx, a 429
  or a transient S3 error code (`SlowDown`, `InternalError`,
  `RequestTimeout`, KMS's `ThrottlingException`, ...) is retried up to 3 times, with jittered
  exponential backoff from 100 ms (capped at 5 s, or the response's
  `Retry-After` up to 10 s). Every request stowhouse sends is idempotent.
  A request whose response headers do not arrive within 60 s of being sent
  is cut off and retried, except `CompleteMultipartUpload`, which S3,
  MinIO and Ceph answer only after assembling the parts and is given as
  long as the request. If a completion's answer is lost and the retry finds
  the upload gone, stowhouse checks the object is there with the right size
  (its key is the content's digest) and counts the upload as done. Azure and
  GCS are retried by the same rules, with the codes those services document as
  transient. A download whose body is cut short is not
  retried: the client sees the failure (and its own retry starts over).
- *Shutdown or a node drain.* See "Timeouts and shutdown"; no request in
  flight is lost within the grace period.

**PostgreSQL for HA.** Point the connection string at the primary's
stable address: with CloudNativePG, the `<cluster>-rw` Service; with
Patroni, its primary endpoint; with a managed service, its writer endpoint.
A multi-host string (`postgres://h1,h2,h3/db`) also works: stowhouse
defaults to `target_session_attrs=read-write`, so it connects only to the
primary and refuses a standby (set `target_session_attrs` in the string,
or `PGTARGETSESSIONATTRS`, to choose otherwise). Never point it at a
read-only replica Service (`-ro`, `-r`). Without `connect_timeout` in the
string a connection attempt is bounded by 10 s, and TCP keepalives notice a
silent peer after about 30 s.

Two server-side timeouts are worth setting, as connection string
parameters, which pgx sends as session settings:

- `idle_in_transaction_session_timeout=60s` ends a session that holds a
  transaction open while doing nothing, releasing its locks; stowhouse
  itself never leaves a transaction idle.
- `statement_timeout` bounds every statement. Request queries take
  milliseconds, but the OSV sync replaces a whole ecosystem in one
  transaction (seconds to minutes for npm on a small database), so keep it
  generous: `statement_timeout=5min`, or leave it unset.

For example: `postgres://stowhouse@db-rw.databases:5432/stowhouse?sslmode=verify-full&idle_in_transaction_session_timeout=60s&statement_timeout=5min`.
Size `max_connections` for every replica's `max_conns` plus one replica's
worth during a rolling update (the surge pod), and a few more per replica for
the connections held cluster locks pin.

**S3 for HA.** Use a store with read-after-write consistency (AWS S3, and
MinIO, Ceph RGW and R2 in their usual configurations): a replica that
uploads a blob must be able to read it back from another replica at once.
Keep the bucket's `AbortIncompleteMultipartUpload` lifecycle rule (see
"S3"). Azure Blob Storage and Google Cloud Storage are consistent in this
way; reading from a geo-redundant account's secondary endpoint is not, so do
not set it as `endpoint`. A distributed MinIO or Ceph needs its own
redundancy; stowhouse does not replicate blobs.

**The load balancer.** A Kubernetes Service already ejects a replica whose
readiness probe fails (with the chart's probe, within about 10 s). For the
single retry of an idempotent request whose replica died mid-request, use
the proxy's retry policy: ingress-nginx retries `GET` on `error timeout`
by default (`proxy_next_upstream`), and also `PUT`, which nginx counts as
idempotent (it never retries a `POST`). Envoy Gateway's
`BackendTrafficPolicy` retries apply to every method, so limit them to
`retry.retryOn.triggers: [connect-failure]`, where the request never
reached a replica. A publish (`npm publish` is a `PUT`) whose connection
failed may have succeeded: retried, it is refused because the version
already exists (npm's 403 "cannot publish over the previously published
versions", unless `hosted.deployment` allows redeploying), so check with a
GET before publishing again.

**What CI checks.** The node-loss exit test, `test/e2e/ha_test.go` (part of
`make e2e`, run only with `STOWHOUSE_TEST_POSTGRES_DSN`), runs three
`stowhouse serve` processes on one schema and blob directory behind an
in-test load balancer that behaves as above (`test/load`), drives 32
workers of npm, PyPI and OCI reads, hosted publishes and runtime repository
edits through it, SIGKILLs the replica holding the OSV sync lock mid-run,
starts a replacement, and then terminates every stowhouse session in
Postgres. It fails on any idempotent request that fails after the
balancer's one retry, on a publish that is listed without its tarball or
missing after a success, on a second winner of a contended version, on a
lock job not resumed within an interval, and on an idempotent p99 over 3 s.
In the Postgres phase, a read in flight while the sessions are being
terminated may still fail (its retry can land on a session killed a moment
later); the test allows that only within two seconds of the terminate.
`STOWHOUSE_E2E_HA_DURATION` sets the node-loss phase's length (default
45 s).

**Manual drain runbook.** A real node drain or node loss is not part of
CI. Run it on a test cluster after an upgrade that changes the chart or
the Postgres or S3 setup:

1. Deploy with the production example (3 replicas, PDB `minAvailable: 2`)
   and check the pods are on three nodes (`kubectl get pods -o wide`).
2. Start client load through the ingress: a loop of `npm ci` and
   `uv sync` of real projects, and `crane pull` of an image, each logging
   failures.
3. `kubectl drain <node> --ignore-daemonsets --delete-emptydir-data` for
   one replica's node. The PDB lets one pod go; it drains (`/readyz` 503,
   then in-flight requests finish) and its replacement becomes ready.
4. Then simulate node loss: delete a second replica's node (or power it
   off) without draining.
5. Check: no client loop failed; `stowhouse_ready` is 1 on every running
   replica; `time() - stowhouse_osv_last_success_timestamp_seconds` stays
   under two sync intervals; `kubectl uncordon <node>` and the pods
   rebalance.

## Readiness

`/healthz` is liveness. It answers 200 while the process serves HTTP and
checks nothing else, so a database outage never gets a node restarted.

`/readyz` answers 200 when all of these hold, otherwise 503 with one line
per problem. Anyone who reaches the listener can read it, so a line names the
check that failed and not the error, which can hold database, host and bucket
names. The error is in the node's log (`"msg":"readiness: a check failed"`, at
most once a minute for each check):

1. The metadata store answers a ping.
2. The blob store returns the readiness probe blob. At startup each node
   stores a fixed tiny blob (`stowhouse readiness probe\n`; content-addressed,
   so all replicas share one object) and fails to start, with an error
   naming the probe blob, if it cannot. That checks write access before the
   node serves. `/readyz` then reads that existing key, which needs only
   read access (no `s3:ListBucket`, or its equivalent elsewhere). Do not
   delete it from the bucket or directory; a node then reports the blob store until it restarts.
3. Every OSV ecosystem that an enforcing (`dry_run: false`) `fail-closed`
   `osv-malicious` rule depends on has synced at least once in the cluster,
   and so have the vulnerability records of those an `osv-vulnerability`
   rule depends on (`osv npm vulnerabilities: never synced`), and the
   [exploit feeds](#conditions-cvss-kev-epss-and-a-grace-period) those rules'
   `kev` and `epss_above` need (`exploit feed kev: never synced`).
   Repositories in policy dry-run (see "Dogfooding in dry-run") never gate
   readiness, because they cannot refuse.
   Until then that rule refuses every version, so the node is not worth
   sending traffic to. Feed state is shared, so one replica's first sync
   makes all replicas ready. `osv.readiness_grace` (default `0`, wait for
   the sync) makes the node ready that long after start even without a
   sync. The rule then refuses (fail-closed) until data arrives.
   `exploit_feeds.readiness_grace` is the same for the exploit feeds.

Besides answering `/readyz`, a serving node runs the same check on its own
at start and every 10 s, and exports the result as `stowhouse_ready` and
`stowhouse_readiness_check_failures_total{check}` ([Metrics](#metrics)), so
the metrics stay current whether or not anything probes the node.

Upstream registries are deliberately not checked, and neither are OSV feed
failures after the first sync. stowhouse serves cached metadata and the last
good feed through those failures, and a shared upstream outage must not take
every replica out of the load balancer at once. An ecosystem seen synced
stays synced for the life of the process, so readiness does not flap with
the feed. Each check is bounded by 3 s. Give the probe a failure threshold
(the chart uses 2 failures 5 s apart) so that one slow database round trip
does not remove the node.

The first sync downloads each ecosystem's full export (about 220 MB for npm
in November 2026) from `osv.url`. Allow egress to
`osv-vulnerabilities.storage.googleapis.com`, or mirror it and set
`osv.url`. While a node is not ready because of the feed, the 503 body
says whether the last attempt failed; the error is in the log and on the web
UI's overview page. The exploit feeds, when enabled, need egress to
`www.cisa.gov` and `epss.empiricalsecurity.com`, or a mirror in their `url`.

## Timeouts and shutdown

Artifacts are streamed, and their size has no limit unless you set one
(ADR 0008). So the HTTP server has **no write timeout and no read
timeout**: either one would cut off a long download mid-stream. Instead:

- reading request headers is limited to 10 s (`ReadHeaderTimeout`), and so
  is a TLS handshake, with [`server.tls`](#tls);
- idle keep-alive connections close after 120 s;
- each upstream fetch is limited by its repository's `upstream.timeout`
  (default 60 s, which covers reading the body);
- `/healthz`, `/readyz`, `/version` and `/metrics` set a 30 s write deadline
  for each request.

A client that reads very slowly therefore keeps its connection open. When
that matters, put a reverse proxy with its own client timeouts in front.

### Uploads through the web UI

The upload form ([ui.md](ui.md#upload-files), ADR 0084) streams its files, so
an upload may take as long as it needs. It is cut off when the browser sends
nothing for a minute; the fields before the files have 15 seconds. The size
limit of each file is the repository's `hosted.max_upload_bytes`.

A reverse proxy in front may have a lower limit for request bodies, and then
answers 413 itself, with its own page. For ingress-nginx, allow the largest
upload (up to 16 files in one request) and do not buffer it on the proxy's
disk:

```yaml
nginx.ingress.kubernetes.io/proxy-body-size: "0"             # default 1m
nginx.ingress.kubernetes.io/proxy-request-buffering: "off"
```

Package clients that publish need the same.

On SIGTERM or SIGINT the node first **drains**: `/readyz` answers 503
("shutting down") at once while requests are still served, for
`server.shutdown_drain_delay` (default 5 s, 0 disables), so load balancers
and Kubernetes endpoints stop sending traffic before the listener closes.
It then stops accepting connections and lets in-flight requests finish for
up to 10 s, then closes those still open. It then stops the OSV sync and
the GC jobs, flushes the queued audit rows (for up to 10 s) and closes the
stores. Set the orchestrator's termination grace period to at least the
drain delay plus 25 s (30 s with the default). The drain delay should be at
least your load balancer's readiness probe interval times its failure
threshold.

## TLS

stowhouse serves plain HTTP unless `server.tls` is set
([ADR 0093](adr/0093-native-tls-listener.md)). Use the block on a host without
a proxy, or for TLS up to the pod; otherwise let a
[proxy](#a-proxy-on-a-bare-host), Ingress or Gateway do it.

```yaml
server:
  listen: ":8443"
  base_url: "https://stowhouse.example.com:8443"
  tls:
    cert_file: /etc/stowhouse/tls/tls.crt   # PEM, with its intermediates
    key_file: /etc/stowhouse/tls/tls.key    # PEM, without a passphrase
```

- The listener then speaks https only, `/healthz`, `/readyz` and `/metrics`
  included. Plain http gets a 400 that says so. There is no redirect: it would
  hide that a client sends its token in the clear.
- `server.base_url` must be https, with the port if it is not 443.
- TLS 1.2 and 1.3, HTTP/1.1 and HTTP/2. There are no settings for these. The
  [FIPS 140-3 variant](fips.md#what-changes) takes fewer algorithms.
- stowhouse does not send `Strict-Transport-Security`, which would hold for
  every other port of the host name too.
- `stowhouse check-config` reads the certificate and key and prints the names
  and the end of the certificate. Run it as the user that runs the server.

### Renewing the certificate

Replace the files; no restart or signal is needed. They are read every 10 s,
and new connections get the new certificate, while open ones go on undisturbed.
If the pair cannot be used, because a file is missing or damaged, the two do
not belong together, or the certificate is expired or not valid yet while the
previous one is valid, the previous one stays in use, the log says why, and
`stowhouse_tls_certificate_reloads_total{outcome="error"}` rises. A server
that starts with such a pair stops with an error. With no valid one to keep, an
expired certificate is served, with a warning in the log, so alert on
`stowhouse_tls_certificate_expiry_timestamp_seconds - time()`.

The service of the deb and rpm packages runs as the user `stowhouse`, which
cannot read certbot's files. A deploy hook copies them. It writes each file
under another name and renames it, because a certificate file read while it is
being written can lack its intermediates, which clients would then miss for up
to 10 s:

```sh
#!/bin/sh
# /etc/letsencrypt/renewal-hooks/deploy/stowhouse
set -e
dir=/etc/stowhouse/tls
install -d -m 0750 -g stowhouse "$dir"
install -m 0644 "$RENEWED_LINEAGE/fullchain.pem" "$dir/tls.crt.new"
install -m 0640 -g stowhouse "$RENEWED_LINEAGE/privkey.pem" "$dir/tls.key.new"
mv -f "$dir/tls.crt.new" "$dir/tls.crt"
mv -f "$dir/tls.key.new" "$dir/tls.key"
```

For port 443 that service needs a capability, which `systemctl edit stowhouse`
adds:

```ini
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
```

### Certificates of a private CA

Clients must trust the CA. Those that use the system's certificates find it
there; others have a setting of their own: `cafile` in `.npmrc`,
`/etc/docker/certs.d/<host>:<port>/ca.crt` for docker, `SSL_CERT_FILE` for
crane and uv, `PIP_CERT` for pip.

stowhouse is a client as well. A repository whose upstream is another
stowhouse has `upstream.ca_file`. Replication and `stowhouse migrate` have no
such key and use the system's certificates: add the CA there, or put it in a
directory of its own and set `SSL_CERT_DIR` to that directory, which adds to
the system's bundle file (`SSL_CERT_FILE` replaces it).

### Several replicas

A load balancer that passes TCP connections on distributes connections, not
requests, and an HTTP/2 client has one connection. One busy client then stays
with one replica. Give the load balancer an https check of `/readyz`.

### Client certificates

With `server.tls.client_auth`, the listener asks clients for a certificate, and
one that verifies can stand in for a token
([ADR 0142](adr/0142-client-certificates-and-webauthn.md)). It is off by default.

```yaml
server:
  tls:
    cert_file: /etc/stowhouse/tls/tls.crt
    key_file: /etc/stowhouse/tls/tls.key
    client_auth:
      mode: request                             # off (default), request or require
      ca_file: /etc/stowhouse/tls/clients.pem   # PEM, the authorities that issue client certificates
      # crl_file: /etc/stowhouse/tls/clients.crl  # PEM, their revocation lists
auth:
  client_certificates:
    - name: build
      match:
        issuer_spki_sha256: ["9f2c...64 hex digits"]   # an authority in the chain, by its public key
        uri: ["spiffe://example.org/ns/build/sa/*"]
      repositories: [npm-internal]
      scopes: [read, write]
      paths: ["@acme/*"]
      # allowed_cidrs: ["10.0.0.0/8"]
```

- **`request`** asks for a certificate and serves clients without one as
  before: they need a token, or read what is open to everybody. **`require`**
  gives a client without one no connection at all. That includes `/healthz`,
  `/readyz` and `/metrics`, so the kubelet's probes and Prometheus need a
  certificate too, or you keep to `request`. A certificate that does not verify
  gets no connection with either.
- **What verifies:** a chain to an authority in `ca_file`, within its dates,
  whose extended key usage, if it has one, includes client authentication. A
  certificate without that extension is accepted, as RFC 5280 says; one for
  servers only is not. A certificate that is itself an authority is refused.
  Intermediates not in `ca_file` must be sent by the client. Put only
  authorities that issue client certificates there, never a public one: every
  certificate below it verifies.
- **A rule** is like a [workload identity](#workload-identity) rule. `match` has
  `issuer_spki_sha256` (the key of an authority above the certificate in its
  verified chain; any of the listed), `issuer_subject` (the certificate's
  issuer, written as `CN=Build CA,O=Example`, exactly), and `common_name`,
  `dns`, `uri` and `email` with the patterns of `claims`: exact, `*` within a
  `/` segment, `**` across. All that are set must match; a list of names
  matches if one of the certificate's does. A rule needs at least one of the
  name patterns, and one that is more than wildcards unless an issuer is
  listed. The first rule that matches decides, and grants what a token with the
  same `repositories`, `scopes`, `paths` and `allowed_cidrs` would, on
  repositories, `/api/v1` and `/metrics`. The SHA-256 of an authority's key:
  `openssl x509 -in ca.pem -noout -pubkey | openssl pkey -pubin -outform der | sha256sum`.
- **The principal** in the audit log is `cert:<rule>:<name>`, with the first
  name of `principal` (`uri`, `dns`, `email` or `common_name`; default: the
  first of these that the rule matches on) that matched. A certificate no rule
  matches is `cert::<SHA-256 of the certificate>` and may do nothing a client
  without a token may not; it is answered 403, not 401, where a token is needed.
- **A token wins.** A request with an `Authorization` header is the token's,
  and the certificate is not looked at. A wrong token is not rescued by a good
  certificate.
- **The audit log** gets a `client_certificate` event when a certificate is
  first used and then every 5 minutes at most on each replica, with the rule,
  `subject`, `serial` and `sha256` of the certificate; a refused one too. Every
  other event of the client carries the principal.
- **Each request is checked again**, against the files as they are then. A
  connection opened before an authority was removed, or before a certificate
  was revoked or ran out, is answered 401 from then on, within 5 minutes for a
  certificate that was good and at once after the files change.
- **A certificate makes no agent run** and no exchanged token: those need a
  token. Tokens cannot be bound to a certificate (see the ADR).

Both files are read every 10 s, as the server's certificate is. Write a new
file under another name and rename it. A file that cannot be used leaves the
previous content in force, with an error in the log and in
`stowhouse_tls_client_ca_reloads_total{outcome="error"}`. The server does not
start with one. `stowhouse check-config` reads them and prints how many
authorities and lists they hold.

#### Revocation

Without `crl_file`, the ways to end a certificate are a short lifetime, taking
its name out of the rules, or taking its authority out of `ca_file`. There is no
OCSP.

With `crl_file`, the file holds the lists (PEM, `X509 CRL`) of **every**
authority in `ca_file` and of every intermediate your clients' chains use. A
certificate is refused when it or an intermediate above it is on its issuer's
list, and also when that issuer has no list in the file, or only lists whose
next update has passed. A missing or stale list refuses everybody below that
authority, so replace the file before the lists run out and alert on the
reload metric. Delta lists, lists for part of an authority's certificates
(issuing distribution point) and lists with other critical extensions are not
understood, and a file with one is refused as a whole.

#### Behind a proxy that ends TLS

A reverse proxy, Ingress or load balancer that ends TLS shows stowhouse its own
connection, not the client's certificate. Then none of this works, and
stowhouse does **not** read a certificate from a header such as
`X-Forwarded-Client-Cert` or `ssl-client-cert`: a header is a claim that anybody
who reaches the port can make. Let the proxy pass TLS through (TCP or SNI
routing) to a stowhouse with `server.tls`, or use tokens or
[workload identity](#workload-identity) behind it.

## Reverse proxies and client addresses

- `server.base_url`: set it when clients reach stowhouse through a URL
  different from the one it sees, for example TLS terminated at a load
  balancer. Rewritten metadata (npm tarball URLs, PyPI file URLs) points at
  it. If it is unset, the URL comes from each request's `Host` header.
  Its path must not have a `.` or `..` segment, percent-encoded (`%2e`)
  or not: clients resolve those before they send a request, so the
  configuration is refused at startup.
  **Set it in production.** Without it, metadata responses carry
  `Vary: Accept, Accept-Encoding, Host` (plus `X-Forwarded-Host,
  X-Forwarded-Proto` with trusted proxies) and `Cache-Control: no-cache`, so
  a shared cache in front of stowhouse revalidates them instead of handing
  one client's Host-derived links to another. With it set, they vary on
  `Accept` only and the `Host` header has no influence on any response.
- `server.trusted_proxies`: CIDR prefixes of proxies whose
  `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` are
  believed. With none (the default), the audit log records the TCP peer
  address, and forwarded headers are ignored, so a client cannot forge its
  address or make stowhouse write URLs to a host it chooses into responses
  that other clients may get from the cache. List only your own proxies, not a
  range that also holds clients: whoever connects from a listed address can
  choose the address the audit log, the limit on failed authentication,
  [request rate limits](#request-rate-limits) and the
  [address ranges of tokens](#address-ranges-of-tokens) see.

### A proxy on a bare host

[`examples/reverse-proxy/nginx.conf`](../examples/reverse-proxy/nginx.conf) and
[`examples/reverse-proxy/Caddyfile`](../examples/reverse-proxy/Caddyfile) are
complete configurations for a proxy on the same host as stowhouse.
[`nginx-sign-in.conf`](../examples/reverse-proxy/nginx-sign-in.conf) beside them has
nginx sign people in ([ui.md](ui.md#sign-in-by-a-reverse-proxy)). Replace the
host name and the certificate's paths, and give stowhouse:

```yaml
server:
  listen: "127.0.0.1:8080"                    # reached through the proxy only
  base_url: "https://stowhouse.example.com"
  trusted_proxies: ["127.0.0.1/32"]
```

If you write your own, a proxy in front of stowhouse must:

| | nginx's default | Why |
|---|---|---|
| Take bodies of any size | 1 MB (`client_max_body_size`) | Packages and image layers are large. Limits are stowhouse's (`hosted.max_upload_bytes`). |
| Pass bodies on as they come, both ways | Uploads are first written to disk, slow downloads too | Otherwise it needs space for them, and a client waits in silence at the end of an upload. |
| Allow long silences and long transfers | 60 s without a byte | stowhouse sends nothing while it fetches and checks a file that is not cached. |
| Leave the path as the client wrote it | Decoded, if `proxy_pass` has a path, even `/` | npm asks for `@scope%2fname`. |
| Route `/v2/` at the root of the host name | | Image clients look nowhere else, so stowhouse with images cannot be below a path. |
| Pass the `Host` header on, or set `server.base_url` | The upstream's name | Links in metadata. |
| Add the client to `X-Forwarded-For`, and overwrite `X-Forwarded-Proto` and `-Host` | None are set | See `server.trusted_proxies` above. |
| Offer only cipher suites with forward secrecy in TLS 1.2 | `HIGH:!aNULL:!MD5`, which has others (`ssl_ciphers`) | A recorded connection could be read, tokens included, by whoever gets the key later. |
| Not compress | Off, but often turned on for a whole server | Packages are compressed already, and nginx weakens the `ETag`, with which `If-Range` no longer resumes a download. |
| Pass `Range`, `If-Range`, `If-None-Match` and the answers on | It does | Resumed downloads and cheap revalidation. A cache in the proxy can change them. |
| Close idle connections to stowhouse before 120 s | 60 s | stowhouse closes them then, and an upload sent at that moment fails. |

Both files leave `/metrics`, `/healthz`, `/readyz` and `/version` out, and
send browsers from http to https but refuse package clients, whose token has
crossed the network in the clear by then.

## Upstream artifact hosts (SSRF guard)

Artifact URLs come from upstream metadata, which stowhouse does not control.
It fetches an artifact only from the upstream URL's own scheme and host, or
over https on port 443 from a host in `upstream.artifact_hosts`. Redirects
are held to the same rule, hop by hop (at most 5): a metadata document may
only redirect within the upstream URL's origin, an artifact only to a URL
the rule above allows, and no redirect from https to http is followed. A
refused redirect is answered 502 and logged; it does not count against the
circuit breaker. The OSV feed download may only redirect within `osv.url`'s
origin (the public bucket does not redirect), and an exploit feed's within its
`url`'s. The PyPI
default is `files.pythonhosted.org`, the default for Packagist is
`api.github.com`, `codeload.github.com` and `packagist.org`, the Cargo default `static.crates.io`
(where the crates.io index's `config.json` sends downloads), an oci proxy
of Docker Hub defaults to its blob CDN hosts
(`production.cloudfront.docker.com`, `production.cloudflare.docker.com`),
and npm and nuget have none. Any other URL is
refused: npm falls back to the conventional tarball path on the upstream,
and PyPI and NuGet answer the download with 502 and log a warning.
A hostile or compromised upstream therefore cannot
point stowhouse at internal addresses or cloud metadata endpoints. When a
mirror serves files from a CDN host, add that host explicitly.
A [generic proxy](#generic-proxy-repositories) builds each URL from the
requested path; only its redirects can lead to another host.

## Limiting what a proxy serves

`upstream.include` and `upstream.exclude` choose which packages a proxy
serves at all ([ADR 0064](adr/0064-proxy-patterns-and-cache-invalidation.md)).
Both are optional and work the same in the file and in a runtime repository:

```yaml
- name: npm
  format: npm
  type: proxy
  upstream:
    url: "https://registry.npmjs.org"
    exclude: ["@acme/*"]            # never asked of npm, never served
- name: vendor-images
  format: oci
  type: proxy
  upstream:
    url: "https://registry.vendor.example"
    include: ["vendor/**"]          # nothing else
```

A package that an `exclude` pattern matches, or, with a non-empty `include`,
that no `include` pattern matches, is refused with 403 in every spelling of
its name. Nothing is asked upstream for it, and a cached copy is not served
(it is not deleted either). Patterns use the token `paths` syntax:
'/'-separated segments, `*` and `?` within one segment, `**` for any number
of segments. They match the package name, not the request path:

| Format | Name | Example |
|---|---|---|
| npm | with its scope, letter case ignored | `@acme/*` |
| pypi | normalized: lowercase, `-` for `_` and `.` | `acme-*` |
| go | module path, not `!`-escaped; `/v2` is part of it | `github.com/acme/**` |
| cargo | lowercase, `-` for `_` | `acme-*` |
| maven | `<groupId>:<artifactId>` | `com.acme:*` |
| oci | image name; on Docker Hub `alpine` and `library/alpine` are one image, and a pattern for either decides | `acme/**` |
| apt, rpm | package name, for a source package its own | `acme-*` |
| apk | package name | `acme-*` |
| pub | package name | `acme_*` |
| swift | `<scope>.<name>`, lowercase | `acme.*` |
| ansible | `<namespace>.<name>`, lowercase | `acme.*` |
| hex | package name, lowercase | `corp_*` |
| cran | package name, case as R spells it | `corp*` |
| helm | chart name | `acme-*` |
| conda | package name, lowercase, without channel or build | `acme-*` |
| rubygems | gem name, with its capitals, without version or platform | `acme-*` |
| terraform | `<namespace>/<type>`, lowercase, without the registry's host | `acme/*` |
| composer | `<vendor>/<package>`, lowercase | `acme/*` |
| conan | recipe name; with user and channel `<user>/<channel>/<name>` | `acme-*` |
| nuget | package id in lowercase | `acme.*` |
| generic | the file's path below `upstream.url`, decoded | `releases/**` |

- `exclude` wins over `include`, and also matches with letter case ignored,
  because some upstreams ignore it.
- Repository-wide documents are not a package's and stay served (a Helm
  `index.yaml`, conda repodata, an Alpine index or a RubyGems `versions` without the packages
  that are refused): npm's
  signing keys, cargo's `config.json`, the Go checksum database's tiles, apt
  and rpm indexes. An apt or rpm index therefore still lists a package that
  is refused, except in an rpm repository with `filter_metadata`, which
  leaves it out. Search can still show a package cached earlier.
- An apt or rpm file is judged by the package in its file name and by the
  one the verified index gives. With `include`, name both if a vendor's
  file names differ from its package names.
- maven: the document that maps plugin prefixes of groupId `com.acme` has
  the name `com:acme`; include that too if builds use a prefix
  (`mvn acme:run`). It leaves out the plugins that are refused.
- The refusal is audited as a `deny` by rule `upstream:patterns`. It is not
  policy: `dry_run` does not soften it and an approval does not lift it.
- **In a group** the 403 is final, like a policy refusal: later members are
  not asked. List a proxy with a narrow `include` after the others. To keep
  a name away from every proxy of a group while hosted members serve it, use
  `group.exclusive` instead.

## Upstream authentication

A proxy repository in the file can authenticate to its upstream
([ADR 0022](adr/0022-authentication-to-upstreams.md)). The block names
environment variables, never the secrets, or a file of a directory that is
read again while the server runs (see [Upstream credentials from a
directory](#upstream-credentials-from-a-directory)):

```yaml
- name: npm-private
  format: npm
  type: proxy
  upstream:
    url: "https://npm.corp.example.com"
    credentials:
      token_env: NPM_UPSTREAM_TOKEN          # Authorization: Bearer <token>
      # or, for HTTP Basic (and for registries that issue bearer tokens):
      # username_env: NPM_UPSTREAM_USER
      # password_env: NPM_UPSTREAM_PASSWORD
```

- Credentials need an https upstream URL (plain http only for a loopback
  host, for tests). They are sent only to the upstream URL's scheme and
  host: never to an `artifact_hosts` host, and never along a redirect that
  leaves that origin. A go repository's checksum database gets none.
- The variables are read once, when the repository is built; a node does
  not start when one is unset or empty, and the error names the variable.
  Restart the pods after rotating a credential. `stowhouse check-config`
  reports each variable as set or unset. On Kubernetes, feed them with
  the chart's `extraEnv` and `secretKeyRef` (see [helm.md](helm.md)).
- A runtime repository may name only the variables listed in
  `runtime_repositories.credential_env`, which is empty by default: an
  admin could otherwise send any of the server's environment variables to
  a host of their choice. See "Private upstreams for runtime
  repositories" below, or declare the private upstream in the file.
- Bearer challenges (`WWW-Authenticate: Bearer realm=...`, as Docker Hub
  and ghcr.io send) are answered with or without credentials: stowhouse
  fetches a token from the realm (with the username and password as Basic,
  when set), caches it per realm, service and scope until shortly before
  it expires, and retries the request once. The realm must be on the
  upstream's origin or an https host in `upstream.token_realm_hosts` (not
  `artifact_hosts`: the realm receives the credentials). For Docker Hub:

  ```yaml
  upstream:
    url: "https://registry-1.docker.io"
    token_realm_hosts: [auth.docker.io]
  ```

  `artifact_hosts` is omitted on purpose: for an oci proxy whose upstream
  URL is `registry-1.docker.io`, `index.docker.io` or
  `registry.hub.docker.com` it defaults to Docker Hub's blob CDN hosts,
  `production.cloudfront.docker.com` and `production.cloudflare.docker.com`.
  List the hosts yourself to replace the default (a list naming only the old
  `production.cloudflare.docker.com` refuses every layer, 502 `UNKNOWN`).

  Any other realm is refused with 502 and a log line, and does not count
  against the circuit breaker. Token requests appear in
  `stowhouse_upstream_requests_total` with `kind="token"`; a realm that is
  down counts against the breaker like the upstream itself. If the
  upstream refuses a freshly issued token, that realm and scope is not
  asked again for 30 seconds for requests in the same directory (the
  client gets 502 meanwhile); other paths are unaffected.
- An upstream may use bearer tokens on some paths and Basic on others:
  Basic stops being sent unasked only under the top-level path where a
  bearer token worked, and a 401 that offers Basic is retried once with
  Basic when no bearer token succeeded.
- With `token_env`, a challenge is not answered: the upstream refused the
  token you configured, and the client gets the error.
- A persistent authentication failure is answered 502, not with stale
  cached metadata: stale serving covers an upstream that is down.

### Cloud registries (ECR, Artifact Registry, ACR)

The registries of the cloud providers take passwords that live for hours.
An oci proxy in the file can fetch them with the identity the server runs
with, so there is no secret to set or rotate
([ADR 0079](adr/0079-oci-catalog-and-cloud-registry-credentials.md)):

```yaml
- name: ecr
  format: oci
  type: proxy
  upstream:
    url: "https://123456789012.dkr.ecr.eu-west-1.amazonaws.com"
    timeout: 10m
    credentials:
      aws_ecr: {source: web-identity}
- name: gar        # <host>/gar/<project>/<repository>/<image>
  format: oci
  type: proxy
  upstream:
    url: "https://europe-west1-docker.pkg.dev"
    timeout: 10m
    credentials:
      google_artifact_registry: {}
- name: acr
  format: oci
  type: proxy
  upstream:
    url: "https://acme.azurecr.io"
    timeout: 10m
    credentials:
      azure_acr: {source: workload-identity}
```

- **`aws_ecr`.** `source` is `web-identity`, `pod-identity`,
  `instance-metadata` or `env`, with the settings `web_identity`,
  `pod_identity` and `instance_metadata` of
  [S3 credentials from a role](#s3-credentials-from-a-role) and the same
  defaults from the environment. `env` reads static keys from
  `access_key_id_env`, `secret_access_key_env` and `session_token_env`
  (default `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and
  `AWS_SESSION_TOKEN`). The identity needs `ecr:GetAuthorizationToken` on
  `*`, and `ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer` and
  `ecr:ListImages` on the repositories. ECR redirects layers to a bucket of
  AWS in the registry's region; when `artifact_hosts` is omitted it is that
  host, `prod-<region>-starport-layer-bucket.s3.<region>.amazonaws.com`. If a
  layer is refused with `is outside the allowed hosts` in the log, list the
  host the log names.
- **`google_artifact_registry`.** For `<location>-docker.pkg.dev` and
  `gcr.io` with its regional hosts. The token is that of the default service
  account of the metadata server: with GKE Workload Identity the one bound to
  the pod's Kubernetes service account. It needs Artifact Registry Reader;
  on Compute Engine the instance also needs an access scope that covers it.
- **`azure_acr`.** `workload-identity` exchanges the token AKS projects into
  the pod; `tenant_id`, `client_id` and `token_file` default to
  `$AZURE_TENANT_ID`, `$AZURE_CLIENT_ID` and `$AZURE_FEDERATED_TOKEN_FILE`,
  which the webhook injects. `managed-identity` asks the instance metadata
  service; set `client_id` for a user-assigned identity. The identity needs
  AcrPull. If layers are refused, list the storage host the log names in
  `artifact_hosts`; a registry with dedicated data endpoints uses
  `<name>.<region>.data.azurecr.io`.
- **Only for that cloud's registry.** The URL's host must be exactly one of
  the provider's registry hosts, over https; anything else, a custom domain
  included, is refused when the configuration is read. A cloud block takes no
  other credentials beside it and no `token_realm_hosts`, and runtime
  repositories cannot have one: the identity is the server's, and an admin
  could aim it at any registry it can read.
- **Who can pull.** Everyone who may read the proxy pulls with the server's
  rights. Give the identity pull access to those registries only, and use
  `upstream.include` to serve a part of one.
- **Refresh and failures.** Each replica fetches a password on first use and
  replaces it five minutes before it expires. If that fails the current one
  stays in use and a warning is logged (`upstream cloud credentials refresh
  failed`). With no valid password the upstream counts as unavailable:
  cached content is served, stale within `max_stale`, other pulls are a 503,
  and the log has `ecr credentials:`, `google credentials:` or
  `acr credentials:` with the reason. A failing source is asked at most every
  5 seconds. Tokens, keys and the endpoints' answers are never logged.
- **Network.** Beside the registry the pod must reach
  `api.ecr.<region>.amazonaws.com` (and `sts.<region>.amazonaws.com` for
  `web-identity`), or `login.microsoftonline.com`; these requests take the
  repository's `proxy_url` and `ca_file` if set, else `HTTPS_PROXY`.
  The metadata services are at `169.254.169.254` port 80 (EKS Pod Identity
  at `169.254.170.23`) and are never reached through a proxy.
  `metadata_endpoint` in `google_artifact_registry` or in `azure_acr` (with
  `managed-identity`) names another address: plain http on a link-local or
  loopback IP address, with no path.
- **Not supported**: ECR Public, `on.aws` hosts, ECS task roles, Google
  federation from outside Google Cloud, Azure client secrets. A Google key
  file works as `username_env` and `password_env` with the username
  `_json_key_base64`, and an ACR token as its name and password.

## HTTP proxy, CA bundle and client certificate per upstream

A proxy repository in the file can have its own way to its upstream
([ADR 0076](adr/0076-proxy-network-settings-and-offline.md)). Without these
keys it uses the process's `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` and
`SSL_CERT_FILE`, as before:

```yaml
- name: npm-partner
  format: npm
  type: proxy
  upstream:
    url: "https://npm.partner.example.com"
    proxy_url: "http://proxy.corp.example.com:3128"
    proxy_username_env: PARTNER_PROXY_USER       # optional, both or neither
    proxy_password_env: PARTNER_PROXY_PASSWORD
    ca_file: /etc/stowhouse/upstream/ca.crt
    client_cert_file: /etc/stowhouse/upstream/tls.crt
    client_key_file: /etc/stowhouse/upstream/tls.key
```

- **`proxy_url`** (http or https, no SOCKS) carries every connection of the
  repository: to the upstream, `artifact_hosts`, redirects, token realms
  and a go repository's checksum database. It overrides the environment's
  proxy variables, `NO_PROXY` included. Its credentials go to the proxy
  only, as Basic; a user name in the URL is refused.
- **`ca_file`** is trusted besides the system's roots, for all of those hosts
  and an https proxy.
- **The client certificate** is presented only to the scheme, host and port
  of `upstream.url`, never to another host or the proxy.
- **Which hosts may be contacted does not change:** `artifact_hosts` and
  `token_realm_hosts` apply before a request goes to the proxy.
- **Renewal needs no restart.** While the repository is used, the files are
  read again at most every 10 seconds, and changed ones apply to new
  connections. If they cannot be used (a certificate without its key yet),
  one warning is logged and the previous ones stay. A node does not start
  with files it cannot use; `check-config` reads them, so run it where they
  are. The proxy's credentials are read once: restart after changing them.
- **Runtime repositories cannot set these keys** (a 400 naming the field);
  they use the process's settings.
- A refusal by the proxy or a failed handshake counts as the upstream being
  down: stale metadata, or 503, with the reason in the log.

On Kubernetes see [helm.md](helm.md), "Upstream proxy and certificates".

## Taking a proxy offline

`upstream.offline: true` makes a proxy serve what it has cached and never
contact its upstream ([ADR 0076](adr/0076-proxy-network-settings-and-offline.md)):
during an incident upstream, or at a site cut off on purpose.

- Cached metadata is served however old it is, past `max_stale` too, and
  cached artifacts as always. Anything else is `503` with "this repository
  is offline". No 404 is cached because of it.
- Clients resolve against metadata as it was: a version may be listed whose
  artifact was never fetched, which is then a 503. Fetch what you need
  before you switch (install your projects once through the proxy).
- In a group the next proxy is asked for what an offline one lacks. Take
  every proxy of the group offline if none should be asked.
- Policy rules apply as always. A rule that needs something from upstream
  that is not cached behaves as in an outage (`on_error`), and `min-age` lets
  versions through as they age. An apt `Release` past its `Valid-Until` is
  refused (502): set `apt.check_valid_until: false` to go on serving it.
  `npm audit` answers 503.
- Retention and eviction only report on it, `-force` included. Readiness is
  unaffected.
- **Switch a runtime repository** in the web UI (*Edit*, "Upstream
  connection") or with a `PUT` of its specification; the other replicas
  follow within seconds, and the change log (*Changes*, `GET
  /api/v1/changes`) says who switched it and when. A fetch under way finishes. Upgrade every replica, and
  installations that import its bundles, first: an older release does not
  serve a repository stored with this key. **A repository in the file** is
  switched in the file, with a restart.
- Alert on `stowhouse_upstream_offline == 1` once it is meant to be over.
  Documents served past their TTL count as `result="offline"` in
  `stowhouse_cache_results_total`.

## Web UI and runtime repositories

`ui.enabled` mounts the web UI under `/ui/` and the admin API under
`/api/v1/` (off by default; off, both answer 404 and `/` is unchanged). It
needs `server.base_url` (https, except a loopback http URL for tests), a
`ui.oidc` block and the client secret in the variable
`ui.oidc.client_secret_env` names (default `STOWHOUSE_OIDC_CLIENT_SECRET`);
the node does not start without it. `ui.oidc_providers` adds more identity
providers, each with a secret of its own. In place of `ui.oidc`, or beside it,
`ui.ldap` signs people in with a directory account, `ui.local_users` with a
password kept in stowhouse, `ui.saml_providers` with a SAML identity provider and `ui.proxy_sign_in` as whom a reverse proxy names. `runtime_repositories.enabled` lets
admins add proxy, hosted and group repositories, policy rules and robot
tokens at runtime, stored in
Postgres and applied by every replica within
`runtime_repositories.poll_interval` (default 5s).
[ui.md](ui.md) covers setup with Microsoft Entra ID and other OIDC
providers, roles, the security model and the API.

The UI's stylesheet and its IBM Plex fonts are embedded in the binary and
served from `/ui/static/`; a browser needs no access to any other host,
so the UI works on an air-gapped network. The fonts under
`/ui/static/fonts/` are served without sign-in with `Cache-Control:
public, max-age=31536000, immutable`, so a proxy or CDN in front of
stowhouse may cache them; everything else under `/ui/` stays `no-store`.
A proxy that sets its own `Content-Security-Policy` for `/ui/` must allow
`font-src 'self'`, or browsers fall back to the system fonts.

To check what a running server was configured with, open **Global
settings** (`/ui/settings`) or `GET /api/v1/settings` as an admin or a
viewer: the effective configuration outside `repositories`, defaults
applied, each value under its file key. It is read-only, and it never
shows a secret, the name of an environment variable that holds one (the
`_env` keys), a scanner's `args` and `env`, or the credentials and query
of a URL. Changing a global setting is still an edit of the file and a
restart.

Operationally:

- With `ui.ldap` the pods must reach the directory's servers (port 636 for
  `ldaps://`, 389 for `ldap://`) at each sign-in. A server that fails is passed
  over for the next, and tried last for 30 s. The log has `"msg":"directory
  sign-in: the directory could not be asked"` with the server and the cause:
  `LDAP result code 49` for `bind of the service account` means its password is
  wrong or has expired. A person's refused sign-in is `"msg":"directory sign-in:
  refused"` with the `reason`, and somebody held back after wrong passwords can
  sign in again after `failure_window`, or on a replica that was restarted. The
  service account's variable is read at start, `bind_password_file` and `ca_file`
  when they are used.
- With `ui.saml_providers`, `"msg":"sign-in: SAML response rejected"` has the
  reason in `error`: which check of [ui.md](ui.md#saml) failed. `it does not
  verify with a certificate of the identity provider's metadata` after years of
  working means the provider has a new signing certificate that the metadata
  file lacks. `saml: metadata refresh failed` means `idp_metadata_url` did not
  answer and the last good metadata is in use. The request signing key is read
  at start.
- With `ui.proxy_sign_in`, `"msg":"reverse proxy sign-in: refused"` has the
  `reason` and the `peer`, the address the connection came from. `the connection
  is not from one of allowed_peers` for the proxy itself means that its address is
  another than you listed, as after its pod moved.
- The pods must reach the OIDC issuer (discovery, token endpoint and the
  key set at the discovery document's `jwks_uri`, which some providers
  serve from another host) over https; browsers reach its authorization
  endpoint. ID token signatures are verified with those keys. A replica
  that has fetched them keeps using them while the key set is unreachable
  (the log warns `oidc: key set refresh failed`), for up to 24 hours after
  its last successful fetch; a replica with no usable key for a token (just
  started, a key rotated during the outage, or those 24 hours over) fails
  the sign-in until a fetch succeeds (ui.md, "Security model"). Keep TLS-intercepting
  proxies off the path to the issuer (ui.md, "Security model").
- Every UI and API request reads its session from Postgres (one indexed
  lookup), and each replica reads the runtime repository generation once
  per poll interval. Expired sessions and sign-in states are deleted by
  the GC loop every `policy.gc_interval`, under a cluster lock.
- Runtime repository upstreams may not resolve to private or loopback
  addresses unless `runtime_repositories.allow_private_upstreams` (see
  ui.md). Repositories in the file are not restricted.
- `/ui` and `/api` are reserved paths with the UI on; `metrics.path` may
  not be under either, nor under `/v2/`, which is always the OCI registry.

#### Private upstreams for runtime repositories

The better way is a [directory of
credentials](#upstream-credentials-from-a-directory): it needs no restart,
and each credential goes only to the hosts its file lists. A runtime
repository can also authenticate with environment variables, those the file
lists and no others
([ADR 0022](adr/0022-authentication-to-upstreams.md), amendment):

```yaml
runtime_repositories:
  enabled: true
  credential_env: [NPM_CORP_TOKEN, DOCKERHUB_USER, DOCKERHUB_TOKEN]
```

An admin then sends the usual block through the API, for example
`"upstream": {"url": "https://npm.corp.example.com", "credentials":
{"token_env": "NPM_CORP_TOKEN"}}`.

- The list is empty by default: every `credentials` block on a runtime
  repository is refused (400, field `upstream.credentials`).
- A variable that is not listed is refused (400, field
  `upstream.credentials.token_env` and so on) without being read; the
  answer is the same whether or not the variable exists.
- **Every admin, and every token with the `admin` scope, can point any
  listed variable at an upstream of their choosing** and so obtain its
  value. List only credentials made for this, with the least rights the
  upstream offers (read-only). The file refuses to list a variable it
  reads another secret from (`dsn_env`, the S3 keys, the Azure account key,
  `client_secret_env`, a signing key, a replication `token_env`); do not list any other
  secret of the pod either.
- Set each listed variable on every replica (the chart's `extraEnv` with
  `secretKeyRef`). `stowhouse check-config` reports each as set or unset.
  An unset variable does not stop the node: a write naming it is refused
  (400), and a stored repository naming it is not served on that replica,
  is logged, and counts in `stowhouse_runtime_repository_invalid`.
- Restart the pods after rotating a credential or changing the list.
  Removing a variable from the list stops the runtime repositories naming
  it from being served until they are edited.
- `stowhouse import -import-config` applies the same checks to a
  bundle's runtime repositories: a variable that is not listed on the
  target is refused, and so is a listed one that is unset or unusable in
  the environment the command runs in, before anything is written. Run
  the import with the replicas' environment, or pass
  `-skip-credential-env-check` when the command runs elsewhere; a
  repository whose variable a replica lacks is then stored but not served
  there. The check judges what the import writes: a proxy the target
  already holds still receives the bundle's content, and one it holds
  exactly as the bundle has it is not written even with
  `-on-conflict replace`, so replaying a bundle does not need the
  variable again, and neither does resuming a run that stopped after
  writing the proxy and before a group that names it; it is still
  validated against the rules the import
  leaves, and if an admin changes or deletes it while the import runs,
  the import checks the variable before writing the bundle's and fails
  when it is not usable. A proxy of the target's own that differs from
  the bundle's is no member for a group the import writes while its
  variable is unset. The flag is among
  the run's recorded options (a run with another value starts over
  rather than resuming) and in the import's audit event; without
  `-import-config` it is a usage error (exit 2).
- Values never appear in API answers, exports, logs, audit records or the
  change history: all of them hold the variable's name.
- The web UI's repository form has no credentials fields; an edit there
  keeps the credentials the repository has, and refuses to change the
  upstream URL or `token_realm_hosts` of such a repository. Use the JSON
  editor, which shows the credentials block, to repoint it.

#### Upstream credentials from a directory

Credentials that can be added, rotated and revoked without a restart, for
repositories of the file and runtime ones
([ADR 0088](adr/0088-upstream-credentials-from-a-directory.md)):

```yaml
upstream_credentials:
  dir: /etc/stowhouse/upstream-credentials
  check_interval: 30s        # how often it is read again
```

Each file `NAME.yaml` in it is one credential, which a repository uses with
`"credentials": {"name": "NAME"}` in its `upstream` block:

```yaml
hosts: [registry-1.docker.io, auth.docker.io]  # required
username: acme-ci
password: "..."
repositories: [dockerhub]                      # optional
```

- **`hosts` are the only hosts it is sent to**: exact names or IP addresses,
  with a port when it is not 443 (`"npm.corp.example:8443"`). For a registry
  that issues bearer tokens from another host, list that host too, here and
  in the repository's `token_realm_hosts`.
- Instead of `username` and `password`, set `token` (sent as
  `Authorization: Bearer`), or `header` and `value` (such as `X-Api-Key`).
- `repositories` limits which repositories may use it. **Without it, any
  admin can create a repository on an allowed host and read through it what
  the credential can read there.** Use read-only credentials with the least
  rights the upstream offers.
- The file is YAML: quote a password, so that a `#`, a `: ` or a leading `*`
  or `@` in it is not taken for something else. One line break at the end of
  a value is removed.
- **Replace a file by renaming a complete one over it.** One that is written in
  place can be read half-written, and a token cut short is still valid YAML. A
  mounted Kubernetes Secret is replaced that way already.

On Kubernetes, make a Secret with one key per credential and set the
chart's `upstreamCredentials.existingSecret` ([helm.md](helm.md)):

```sh
kubectl create secret generic stowhouse-upstreams --from-file=npm-corp.yaml
```

With Docker, mount a directory, or a secret with the target
`npm-corp.yaml` and `dir: /run/secrets`. With systemd, use
`LoadCredential=npm-corp.yaml:/etc/stowhouse/npm-corp.yaml` and the path of
`$CREDENTIALS_DIRECTORY` (`/run/credentials/stowhouse.service`); systemd
sets it up at start, so a change there needs a restart. Files with other
names are ignored.

**Rotating.** Create the new credential at the upstream, update the file,
wait for every replica (the kubelet's sync period of about a minute plus
`check_interval`), then revoke the old one. The next request uses the new
credential; cached tokens and 404s of the old one are dropped. Replace a
file by renaming a new one over it, not by writing into it.

**Revoking.** Remove the file. Its repositories then serve what is cached
and send nothing upstream, not even anonymously.

| Symptom | Cause |
|---|---|
| 503, "this repository's credential for its upstream cannot be used" | The file is missing, unusable, or not for this host or repository. `credential_problem` of `GET /api/v1/repositories/{name}`, the repository's page and the log say which |
| 400 on `upstream.credentials.name` | The same, when the repository is written |
| 502, "upstream pointed at a URL stowhouse does not fetch from" | The token realm's host is not in `hosts`, or not in `token_realm_hosts` |
| A rotation has no effect | The new file cannot be used, and the previous content stays: see `GET /api/v1/upstream-credentials`, or alert on `stowhouse_upstream_credentials{state="invalid"} > 0` |
| The node does not start | The directory itself is missing or unreadable |

`stowhouse check-config` prints the state of each credential on the machine
it runs on. A repository that starts to use a credential, or uses it for
another upstream, is audited as `upstream_credential_use`. Upgrade every
replica before the first use of `name`: an older one does not serve such a
repository.

## Upstream caching

- **Changed in this release:** a 429 or 503 with `Retry-After` from any
  proxy's upstream (npm, PyPI, Go, Cargo and OCI alike) now opens that
  repository's circuit breaker at once, until the time it names (at most
  an hour) or `breaker.open_for`, whichever is later. Cached metadata is
  served stale meanwhile, and requests for anything not cached get 503
  without reaching the upstream. A 429 without `Retry-After` still counts
  as one failure toward `breaker.failure_threshold`.

- **Seeing an upstream change now.** An admin can make cached metadata
  expired instead of waiting for `metadata_ttl` or `negative_ttl`
  ([ADR 0064](adr/0064-proxy-patterns-and-cache-invalidation.md)):

  ```sh
  curl -X DELETE -H "Authorization: Bearer $ADMIN_TOKEN" \
    'https://stowhouse.example.com/api/v1/repositories/npm/cache?package=@acme/**'
  # {"repository":"npm","package":"@acme/**","expired":12,"negatives_removed":1}
  ```

  `package` is a name or a pattern as in `upstream.include` ("Limiting what a
  proxy serves"); without it the whole repository is meant, and for apt and
  rpm it must be left out. The next request for each document, on any
  replica, asks upstream again; remembered 404s are forgotten. No document,
  artifact or blob is deleted, a failing upstream is still covered by
  `max_stale`, and first-seen times and publish dates that rules judge by
  stay. Documents whose content cannot change (Maven POMs and checksums, Go
  `.info` files, full checksum database tiles, a generic proxy's immutable and
  pinned files) are not asked for again. Neither are checksum database records:
  stowhouse itself renews those of sum.golang.org that lack a signature the go
  command requires ("Go proxy"). For a generic proxy the documents
  are the files themselves, and `package` is a path. An OCI
  proxy still remembers for up to 30 seconds that its upstream refused
  access. Audited as `cache_invalidate`.
- **npm and PyPI metadata in memory.** A package's document can be many
  megabytes, and stowhouse needs it for every request, downloads included. Each
  replica keeps what it read of the documents, and the documents it wrote for
  clients, in up to `server.metadata_cache_memory` bytes (default 67108864 =
  64 MiB, shared by all proxy repositories; 0 turns it off). The least
  recently used go first, and a document that takes more than half of it is
  not kept. Nothing in it goes out of date: entries are found by the digest of
  the upstream's document, and policy is evaluated for every request. Raise it
  when many large packages are in use. The Go runtime can use about twice as
  much memory for it, so leave room under the container's limit, or lower it
  in a small container.
- A cached upstream 404 (negative cache) is kept for `upstream.negative_ttl`.
  Expired entries are deleted every `policy.gc_interval` by whichever
  replica takes the cluster lock, so names that do not exist do not pile up
  in the documents table.
- A 404 or 410 for a document whose cached copy is still within
  `metadata_ttl + max_stale` keeps that copy as the stale fallback for a
  later upstream outage, and caches no 404 until the copy ages out. The
  client still gets 404.
- npm: a tarball whose packument version has no usable `dist.integrity`
  (sha512 or sha1) or `dist.shasum` is refused with 502 and a log line,
  rather than served unverified. A packument whose top-level `name` is not
  exactly the requested name (npm names are case-sensitive) is refused with
  502, as is a PyPI page whose PEP 503-normalised `name` is not the
  requested project; PyPI pages always name the requested project.

## PyPI's JSON API

pip, uv and every index configured in Poetry use the simple API
(`/repository/<name>/simple/`). A few tools read PyPI's other API, one JSON
document per project or release, and every PyPI repository (proxy, hosted and
group) serves it beside the simple one, to the same tokens:

```
/repository/<name>/pypi/<project>/json
/repository/<name>/pypi/<project>/<version>/json
```

It never shows more than the simple API: the same versions and files, with
stowhouse's URLs. `info` describes the newest version the repository serves (a
final release before a prerelease, a yanked one last), not PyPI's newest. A
refused version's own document is a 403 with the rule and the reason. A
`fixed_in` of an advisory leaves out fixed versions that policy refuses, so an
advisory whose only fix is still under `min-age` reads as one without a fix.

| Client | How to point it at stowhouse |
| --- | --- |
| Renovate | the simple URL works; for the JSON API, a `registryUrls` entry `https://stowhouse.example.com/repository/pypi/pypi/` |
| Dependabot | the simple URL as the index; it derives the JSON one from it for changelogs and maintainers |
| pip-audit, Safety (hashes), Poetry's built-in PyPI source | `https://pypi.org` is fixed in their code: only a DNS name or a reverse proxy that rewrites `https://pypi.org/pypi/` to the repository can redirect them. An extra Poetry source uses the simple API |
| uv, pip | never use it |

pip-audit stops at the first 403: an environment that holds a version the
repository refuses fails its audit rather than passing it by.

What differs from PyPI's document:

- `digests` has what the simple API gives, SHA-256 on PyPI, and `md5_digest` is
  `null`.
- Members stowhouse does not know are left out, as are releases without files.
- `vulnerabilities` are the upstream's. The member is **absent** where nobody
  knows: on hosted packages, and behind an upstream without a JSON API.
  pip-audit reads that as no vulnerabilities; use
  [the known vulnerabilities](#known-vulnerabilities-of-proxied-packages) or a
  [scanner](#vulnerability-rescans) for those.
- Behind an upstream without a JSON API (a 404 for the document, or something
  else in its place) `info` comes from the core metadata the simple page
  offers (PEP 658), and is nearly empty without that. An upstream that fails
  is a 502 or 503, never a thinner document.

### The list of all projects

A hosted repository and a group list their projects at `/simple/`; a group
lists its hosted members' only. A proxy answers 404 unless told otherwise:

```yaml
  - name: pypi
    format: pypi
    type: proxy
    upstream: {url: "https://pypi.org"}
    pypi: {project_list: true}
```

No installer asks for it; some mirrors and search tools do. PyPI's has close to
a million names. Names that `upstream.include` and `exclude`, or an enforcing
`dependency-confusion` rule, refuse are left out; a project all of whose
versions another rule refuses is listed, as that takes its page to know. The
list is streamed: one request with a cold cache took 3 seconds and the process
stayed under 90 MB. While something keeps asking, each `upstream.metadata_ttl` that passes
fetches it again, close to 50 MB, and leaves the old copy to the
[garbage collection](#blob-garbage-collection).

## Go proxy

A `format: go` repository serves the GOPROXY protocol from
`upstream.url` (default `https://proxy.golang.org`) and checks every
module zip and go.mod against the checksum database in its `go.sumdb`
block (default sum.golang.org with the go command's built-in key) before
caching or serving it (ADR 0011):

- Each replica needs egress to both the proxy and the checksum database
  (`https://sum.golang.org` by default).
- A module zip is spooled to the operating system's temporary directory
  (`TMPDIR`) while its hash is checked: up to 500 MiB per concurrent
  download. With a read-only root filesystem, mount a writable volume
  there.
- Content that does not match the database, a database answer that does
  not verify, or a version the database does not know is answered 502,
  never cached, logged at ERROR (WARN for an unknown version) and audited
  as a `deny` by rule `go-checksum-database`; mismatches count in
  `stowhouse_integrity_failures_total`. Alert on any increase: upstream or
  the database is serving something it should not.
- Cached modules are served without the database, so a database outage
  (503 for uncached modules) does not stop builds that hit the cache.
- Go 1.27.5 and 1.26.12 and later require two signatures on a sum.golang.org
  record. When a client asks for a cached record that has one, stowhouse
  fetches it again and keeps the answer if it is the same record with both.
  Otherwise it serves the cached record, which older Go versions accept, logs
  a warning, and waits 10 minutes before it asks for that record again.
- `go.private_patterns` (GONOSUMDB syntax, such as `*.corp.example.com`)
  lists modules stowhouse never fetches or looks up; requests for them are
  404 and their names never leave the cluster.
- The `.info` Time is the version's commit time, which the module author
  sets, so `min-age` counts from the later of it and the first time the
  repository saw the version (ADR 0011 as amended). Every replica shares
  that time through Postgres. A version is held for the full age after
  its first request (a `@v/list` counts) however its commit is dated, so
  on a new repository every module is held at first; versions the
  repository had already cached count from when it first cached them.
- Lists, `@latest` and `.info` have the metadata caching headers; zips and
  go.mod files `Cache-Control: max-age=31536000, immutable`.

### Hosted Go repositories

A `format: go`, `type: hosted` repository stores module versions that are
published to it and serves them through the GOPROXY protocol
([ADR 0053](adr/0053-hosted-go-and-cargo.md)). What
[Hosted repositories](#hosted-repositories) says about deployment policy,
size, scopes, backup and audit applies.

```yaml
repositories:
  - {name: go-internal, format: go, type: hosted}
  - name: go
    format: go
    type: proxy
    policy: [dependency-confusion]   # hosted_claims: true
```

**Clients** list the hosted repository before the proxy and name the
hosted module prefixes in `GONOSUMDB`:

```sh
export GOPROXY=https://stowhouse.example.com/repository/go-internal,https://stowhouse.example.com/repository/go
export GONOSUMDB=git.example.com/acme     # not GOPRIVATE: that would bypass the proxy too
# ~/.netrc: machine stowhouse.example.com login token password <token>
```

- The go command asks the next entry only after a 404 or 410. A hosted
  module's version the hosted repository does not have is therefore asked
  of the proxy: give the proxy a `dependency-confusion` rule with
  `hosted_claims: true`, which refuses every module path a hosted go
  repository has published, or list the prefixes in the proxy's
  `go.private_patterns`.
- There is no checksum database for hosted modules (`/sumdb/` is 404 under
  a hosted repository, and the modules are not in sum.golang.org). Without
  `GONOSUMDB` the go command fails with a checksum database error; it does
  not install unverified content silently. go.sum pins what a client first
  downloaded, and with `disable_redeploy`, the default, a published
  version cannot change. Do not use `allow_redeploy` for modules: clients
  that have the old content in go.sum fail with a checksum mismatch.

**Publishing.** The GOPROXY protocol and the go command have no publish.
A version is published by `PUT` of its module zip, the file
`go mod download` stores, to the URL it is then read from, with the module
path and version case-encoded as the go command encodes them (`!a` for
`A`):

```go
// modzip.go writes the module zip of the source tree in a directory, with
// the library the go command creates module zips with.
// Usage: go run modzip.go <module> <version> <dir> > module.zip
package main

import (
	"log"
	"os"

	"golang.org/x/mod/module"
	"golang.org/x/mod/zip"
)

func main() {
	if len(os.Args) != 4 {
		log.Fatal("usage: modzip <module> <version> <dir>")
	}
	v := module.Version{Path: os.Args[1], Version: os.Args[2]}
	if err := zip.CreateFromDir(os.Stdout, v, os.Args[3]); err != nil {
		log.Fatal(err)
	}
}
```

```sh
go run modzip.go git.example.com/acme/lib v1.2.0 . > lib.zip    # in a checkout of the tag
printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- -T lib.zip \
  https://stowhouse.example.com/repository/go-internal/git.example.com/acme/lib/@v/v1.2.0.zip
# 201 {"module":"git.example.com/acme/lib","version":"v1.2.0","h1":"h1:...","gomod_h1":"h1:...","sha256":"..."}
printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- -X DELETE \
  https://stowhouse.example.com/repository/go-internal/git.example.com/acme/lib/@v/v1.2.0.zip   # delete scope; 204
```

`CreateFromDir` leaves out what a module zip never holds (`.git`, `vendor/`,
nested modules). Where the go command can reach the version control host,
`GOPROXY=direct go mod download -json <module>@<version>` prints the path
of the same zip (`Zip`). A zip made by `zip` or `git archive` is refused:
it has directory entries.

- The zip is checked as the go command checks one it creates: every entry
  under `<module>@<version>/`, valid file names, at most 500 MiB, no
  directory entries, and a go.mod that declares the module path (a zip
  without a go.mod gets `module <path>`). Anything else is 400 with the
  reason. The version must be canonical (`v1.2.3`, a pre-release or a
  pseudo-version) and valid for the path's major version (`/v2` for
  `v2.x.y`); a path that is not is 404, and `+incompatible` versions are
  400.
- The answer's `h1` and `gomod_h1` are the lines go.sum will hold.
- The zip is spooled to the temporary directory (`TMPDIR`) while it is
  checked, as on a proxy.
- `.info` is generated: its `Time` is when the version was published
  here, which is also what `min-age` counts from. `@v/list` has no
  pseudo-versions; `@latest` is the highest release, else pre-release,
  else pseudo-version. Policy coordinates are `go:<module>@<version>`.
- A token's `paths` match the module path: `git.example.com/acme/*`.
- Publishing needs only `write`.
- **Not done:** no checksum database (name the modules in `GONOSUMDB`), no
  version queries (`@branch`), no `retention.order: version`, no namespace
  quotas.

### Go groups

A `type: group` go repository puts hosted and proxy members behind one
`GOPROXY` URL ([ADR 0154](adr/0154-format-depth.md)); the rules of
[Group repositories](#group-repositories) apply.

```yaml
repositories:
  - name: go-all
    format: go
    type: group
    group:
      members: [go-internal, go]      # hosted first; go is the proxy
      writable_member: go-internal    # optional; PUT and DELETE go to it
      exclusive: ["git.example.com/**"]
```

```sh
export GOPROXY=https://stowhouse.example.com/repository/go-all
export GONOSUMDB=git.example.com     # the hosted module paths
```

- `@v/list` is the members' lists merged and sorted. A version comes from
  the first member that has it; one that a member's policy refuses is left
  out of the list and is not taken from a later member's list.
- `.info`, `.mod` and `.zip` come from the first member that has the
  version, with that member's policy, checksum database verification and
  audit. A refusal (403) is final.
- `@latest` is the highest version of the merged list (the highest release,
  else pre-release). For a module that no member lists a version of, it is
  the highest of what the members that have the module answer for
  `@latest`.
- A module path that a hosted member has, or had (a claim), or that
  `group.exclusive` matches, is never asked of a proxy: a public module
  under an internal path is neither listed nor served. Patterns match the
  module path as the go command spells it, capitals included.
- `/sumdb/<name>/...` is answered by the first proxy member that proxies
  that checksum database, so the go command verifies public modules through
  the group and needs no route to `sum.golang.org`: leave `GOSUMDB` at its
  default (or set it to the key of the database the proxy names in
  `go.sumdb`). Hosted modules are in no checksum database. Without
  `GONOSUMDB` naming them the go command refuses them ("verifying module:
  ... 404"), which is the safe failure; do not use `GOPRIVATE`, which also
  bypasses the group.
- A group takes no `go:` block: `private_patterns` and `sumdb` are the
  proxy members'.

## Cargo registry

A `format: cargo` repository serves the Cargo sparse index protocol,
read-only, from `upstream.url` (default `https://index.crates.io`):

- Each index file is rewritten line by line: the lines of refused versions
  are dropped and the rest are passed through byte for byte, so cargo
  resolves to an allowed version. A crate whose every version is refused is
  answered 403 with the reasons, which cargo prints. A requirement only a
  refused version meets (including a `Cargo.lock` pinning one) fails to
  resolve ("failed to select a version for the requirement"); the reason is
  in the audit log.
- Every line of an index file must name the requested crate and list a
  version once, or the file is refused with 502. Lines stowhouse cannot
  parse, or without a valid version and checksum, are dropped (cargo
  skips them too). A line longer than 2 MiB refuses the file.
- `config.json` is stowhouse's own: its `dl` points downloads at
  `/repository/<name>/api/v1/crates/{crate}/{version}/download`, and
  `auth-required` is true unless anonymous read is on for the repository. It has no
  `api`, so `cargo publish`, `search`, `yank` and `login` do not work
  against it.
- A download is looked up in the cached index file (the request supplies
  only the name and version) and fetched from the upstream `config.json`'s
  `dl` template, which must point at the upstream host or an
  `artifact_hosts` host. Its SHA-256 must equal the index line's `cksum`; a
  mismatch is answered 502, never cached, logged at ERROR and audited as a
  `deny` by rule `cargo-checksum` (counted in
  `stowhouse_integrity_failures_total`). `max_artifact_bytes` defaults to
  50 MiB for cargo repositories.
- The policy publish time is the line's `pubtime`, which crates.io writes on
  every line. A line without one gets the min-age rule's `on_error`
  outcome. Policy coordinates are `cargo:<name>@<version>` with the name as
  published; OSV advisories (ecosystem `crates.io`) match case-insensitively
  and with `-` and `_` equal, as crates.io treats names.
- Index files and `config.json` have the metadata caching headers and a
  strong ETag that covers the verdicts, so cargo's conditional requests get
  304 until the upstream file or a verdict changes. No `Last-Modified` is
  sent: a verdict can change while the upstream file does not. Crate files
  get `Cache-Control: max-age=31536000, immutable`.

### Hosted Cargo repositories

A `format: cargo`, `type: hosted` repository is a registry `cargo publish`
uploads to: the sparse index, generated from what is stored, and the
publish, yank and search calls of Cargo's registry web API
([ADR 0053](adr/0053-hosted-go-and-cargo.md)). What
[Hosted repositories](#hosted-repositories) says about deployment policy,
size, backup and audit applies.

```yaml
repositories:
  - {name: cargo-internal, format: cargo, type: hosted}
```

```toml
# ~/.cargo/config.toml (or .cargo/config.toml of the workspace)
[registries.internal]
index = "sparse+https://stowhouse.example.com/repository/cargo-internal/"

[registry]
global-credential-providers = ["cargo:token"]
```

```sh
export CARGO_REGISTRIES_INTERNAL_TOKEN="$STOWHOUSE_TOKEN"
cargo publish --registry internal
cargo yank --registry internal acme-lib@1.2.0          # and --undo
cargo search --registry internal acme
printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- -X DELETE \
  https://stowhouse.example.com/repository/cargo-internal/api/v1/crates/acme-lib/1.2.0   # delete scope; 204
```

A dependency names the registry (`acme-lib = { version = "1", registry =
"internal" }`), and a crate that may only go there sets `publish =
["internal"]` in its manifest. crates.io dependencies keep coming from
the cargo proxy repository, configured as a source replacement as before.

- **Scopes.** cargo reads the index before it uploads and again after, so
  a publisher's token needs `[read, write]`. Yank and unyank need `write`,
  the delete call `delete`. A token's `paths` match the crate name.
- **Names.** Names that differ only in case or in `-` and `_` are one
  crate, as on crates.io: a publish under a second spelling is 409, and
  the index and downloads answer under any spelling. Versions that differ
  only in build metadata (`1.0.0+a`, `1.0.0+b`) are one version: the
  second is 409.
- **The index line** is built from the publish: `cksum` is the SHA-256
  stowhouse computed, `pubtime` the publish time (what `min-age` counts
  from). A dependency on another registry keeps that registry's index URL;
  one on this registry or on crates.io is written as cargo expects.
- **Yank** marks the version (`"yanked": true`): lock files that name it
  still resolve and download it, new resolutions skip it. It is audited
  as `hosted_deprecate`. The delete call removes the version and its file;
  cargo has no command for it.
- **Policy.** Rules apply on reads: an index file lists the versions the
  rules allow, and is 403 with the reasons when they refuse every one.
  `cargo publish` waits for the new version to appear in the index, so in
  a repository whose rules refuse fresh versions (`min-age`) it uploads
  and then ends with that refusal. Use such a repository for staging and
  [promote](#promotion) from it, not for publish-then-build. The licence
  rule reads the `license` field of the crate's Cargo.toml.
- **Search** ([ADR 0132](adr/0132-cargo-search.md)). `cargo search` finds crates by
  words and parts of names, as [package search](#package-search) does. It
  shows what the token may read in the index: a crate with a version that
  the rules allow and that is not yanked, with the highest such version. The
  description is of the version published last, and is missing when that one is
  refused or deleted. cargo's "crates more" counts at most 100 in all. A crate that
  came by promotion, replication or a bundle is not found until a version is
  published in the repository itself; it still resolves.
- **Not done:** `cargo owner` and `cargo login`'s token page answer
  404; no `retention.order: version`; no namespace quotas.

### Cargo groups

A `type: group` cargo repository puts hosted and proxy members behind one
sparse index ([ADR 0154](adr/0154-format-depth.md)); the rules of
[Group repositories](#group-repositories) apply.

```yaml
repositories:
  - name: cargo-all
    format: cargo
    type: group
    group:
      members: [crates-internal, crates]   # hosted first
      writable_member: crates-internal     # optional; publish and yank go to it
      exclusive: ["acme-*"]
```

```toml
# ~/.cargo/config.toml
[registries.stowhouse]
index = "sparse+https://stowhouse.example.com/repository/cargo-all/"

[source.crates-io]
replace-with = "stowhouse"
```

- `config.json` is the group's: `dl` and `api` point at the group, and
  `auth-required` follows the group's own anonymous read.
- An index file holds a line per version, the hosted members' first. A
  version comes from the first member that lists it, with that member's
  line and checksum; one that a member's policy refuses is not taken from a
  later member. When the first member that answers refuses every version,
  its 403 is the answer.
- A download goes to the first member that has the version, with that
  member's policy, checksum verification and audit.
- A crate that a hosted member has, or had, or that `group.exclusive`
  matches, is never asked of a proxy. A crate is known as had by the name
  it was published under in lowercase: one first published with capitals
  and then deleted entirely is not recognised, so list such names in
  `group.exclusive`.
- `cargo publish --registry stowhouse`, `cargo yank` and the delete of a
  version go to `writable_member`. `cargo search` is answered by the first
  hosted member; a proxy has no search.

## apt repositories

A `format: apt` repository is a read-only proxy of a Debian-style archive
(`dists/` and `pool/`), Debian, Ubuntu or a third-party one, or of a flat
repository (ADR 0037), or a
hosted repository of uploaded packages (see [Hosted apt repositories](#hosted-apt-repositories)).
Everything upstream sends is verified before it is served or cached:

```yaml
repositories:
  - name: debian
    format: apt
    type: proxy
    upstream: {url: "https://deb.debian.org/debian"}
    apt:
      # The keys the archive's InRelease (or Release.gpg) must be signed by:
      # binary or armored keyring files, and/or inline armored keys (keys:).
      keyring_files: [/usr/share/keyrings/debian-archive-keyring.gpg]
      # The dists/ served; anything else under dists/ is 404.
      distributions: [bookworm, bookworm-updates]
      # Indexes searched for an _all .deb besides binary-all. Default [amd64].
      architectures: [amd64, arm64]
      # Refuse a Release past its Valid-Until. Default true.
      check_valid_until: true
```

- `InRelease` is served only when its signature verifies against the
  keyring, `Release` and `Release.gpg` only when the detached signature
  verifies, and none of them past the Release's `Valid-Until`. They are
  passed through byte for byte: apt verifies the same signature with the
  archive key, so clients keep their `signed-by` keyring and stowhouse
  needs no key of its own. A release that is unsigned, tampered, signed by
  a key outside the keyring, signed with SHA-1 or a key under 2048 bits, or
  expired is answered 502, logged at ERROR and counted in
  `stowhouse_integrity_failures_total`; so is every index of its
  distribution. So is a validly signed Release of another distribution
  (its `Suite` or `Codename` must be the configured distribution, or for a
  nested one like `bookworm/updates` its first segment), and one whose
  `Date` is older than the newest Release already accepted for the
  distribution (a replay; kept per replica, in memory). With
  `check_valid_until: false` the Date check is the only freshness guard.
  A keyring with no usable key (all expired, revoked or too weak) fails at
  startup or config validation.
- Any other file below `dists/<dist>/` (Packages, Sources, Translation,
  Contents, in any compression) is served only when the verified Release
  lists it, by path or by hash (`by-hash/SHA256/<hex>`, or `SHA512` when
  the Release lists SHA512), and only once its bytes match the listed
  SHA256 and size. With `Acquire-By-Hash: yes` stowhouse fetches it from
  upstream by hash.
- A `.deb` below `pool/` is served only when a verified `Packages` index of
  a configured distribution lists its path, and only once its bytes match
  that stanza's SHA256 and size. A mismatch is answered 502, never cached,
  logged at ERROR and audited as a `deny` by rule `apt-checksum`. stowhouse
  reads the `.gz`, `.xz`, `.zst`, `.bz2` or plain variant of a Packages
  file (an xz dictionary or zstd window of at most 64 MiB, checked before
  decoding); a component whose Release lists only `Packages.lz4` has its
  indexes served but not its `.debs` (a WARN log says so). Parsed Packages indexes are kept in
  memory, 16 per repository at most; a Debian `main/binary-amd64` one takes
  some tens of MiB.
- Policy coordinates are `apt:<Package>@<Version>` (with the epoch:
  `apt:libfoo@1:2.3-1`), and policy runs on `.deb` downloads only. The
  signed indexes cannot be rewritten without re-signing them, so a refused
  version stays listed and `apt-get install` fails on the 403 for it
  (the reason is in the body and the audit log) instead of choosing
  another version. Packages carry no publish time, so `min-age` counts
  from the first request for the version (any architecture), shared by
  every replica (ADR 0037 as amended); until the age has passed, `apt-get`
  fails on the 403. OSV has no Debian malicious-package feed, so
  `osv-malicious` is refused on apt repositories by config validation,
  and `min-age` on apt hosted repositories.
- A runtime repository (API) takes only inline `apt.keys`: it cannot name
  files on the server. The web UI's remote form does not offer apt.
- **Source packages.** Any other file below `pool/` (a `.dsc`, a tarball)
  is served only when a verified `Sources` index of a configured
  distribution (`<component>/source/Sources`, read in the same
  compressions as `Packages`) lists it in a `Checksums-Sha256` list, at
  the stanza's `Directory`, and only once its bytes match that line's
  SHA256 and size; a mismatch is refused and audited like a `.deb`'s.
  Clients add a `deb-src` line and `apt-get source` works. Policy
  coordinates are the stanza's `apt:<Package>@<Version>`, the same as the
  binary package of that name and version, so one rule, pin or `min-age`
  clock covers both. An upstream tarball that several versions list with
  the same SHA256 is served when policy allows any of them (its bytes are
  those of an allowed version) and refused, with the first version's
  verdict, when policy refuses them all. One path listed with two
  contents is served as neither (502).
- **Flat repositories** (no `dists/` and no `pool/`): set `apt.flat` to
  the directories that hold a `Release`, relative to `upstream.url`, `.`
  for the URL itself, instead of `apt.distributions` (a repository is one
  layout or the other):

  ```yaml
  - name: vendor
    format: apt
    type: proxy
    upstream: {url: "https://packages.vendor.example/apt"}
    apt:
      keys: ["-----BEGIN PGP PUBLIC KEY BLOCK-----\n..."]
      flat: ["."]            # or [stable], or [".", testing]
  ```

  ```text
  deb [signed-by=/etc/apt/keyrings/vendor.gpg] https://stowhouse.example.com/repository/vendor ./
  ```

  Each directory's `InRelease` (or `Release` and `Release.gpg`) is
  verified as a distribution's is, with one difference: a flat directory
  names no distribution, so the Release's `Suite` and `Codename` are not
  compared (apt compares nothing for `./` either); the signature, the
  `Date` replay guard and `Valid-Until` apply. The files the Release
  lists beside it (`Packages`, `Sources`, their compressions and
  `by-hash/` copies) are served once they match its SHA256. A `.deb`
  anywhere below the URL is served when a directory's `Packages` lists it
  by `Filename`, which is relative to `upstream.url` (a leading `./` is
  dropped), and a source package's file when a directory's `Sources`
  lists it. `apt.architectures` is not used: a flat directory has one
  `Packages` file for every architecture. apt asks for `<url>/./InRelease`;
  the server answers that with a redirect to the same path without the
  `./`, which apt follows.
- **Resumed downloads.** A package file `GET` (a `.deb` or a source
  package's file) honours one `Range` (`bytes=N-` or `bytes=N-M`) with
  206, which is how apt resumes a partial download, and answers 416 past
  the file's end. apt sends the `Last-Modified` date it was given in
  `If-Range`. That date is the upstream's own `Last-Modified` of the file
  when it sent a usable one (so a file collected and fetched again keeps
  its date, and a download begun before resumes after), otherwise the
  time stowhouse cached it. It is recorded per pool path in the metadata
  store (table `path_dates`, migration 0034) and no two contents of one
  path get the same second: when a path is republished with other bytes
  under a date already used there, the new content is dated the next free
  second, so a date always names one content and a resume never joins the
  bytes of two. When the store cannot be asked the response carries no
  `Last-Modified` and a date resumes nothing (apt starts again); an `ETag`
  in `If-Range` always works. `If-Match` and, without it,
  `If-Unmodified-Since` are answered 412 when they do not hold. Policy
  and the lookup in the verified index apply as for a whole download. The
  bytes of a range are read from the blob store as a range, so a resume costs the bytes it sends; they
  are not checked against the SHA256 again, which covers the whole file
  (apt checks the finished file), and a blob whose size is not the indexed
  one is refused. A reverse proxy in front must pass `Range`, `If-Range`,
  `Last-Modified` and `Accept-Ranges` through.
- `path_dates` holds one small row per content ever served at a pool
  path, and is not pruned with the cache: a date given out must stay
  taken for a later content of the path to be told apart from it.

With the Helm chart, mount the keyring with `extraVolumes` /
`extraVolumeMounts` (a ConfigMap from `debian-archive-keyring.gpg`), or put
the armored keys inline in `apt.keys`.

### Hosted apt repositories

A `type: hosted` apt repository stores uploaded `.deb` files and generates
and signs its own indexes (ADR 0048, ADR 0054):

```yaml
repositories:
  - name: debs
    format: apt
    type: hosted
    apt:
      distributions: [stable]        # one or more, each one path segment
      component: main                # default main; or, for several:
      # components: [main, contrib]  # the components of every distribution
      architectures: [amd64, arm64]  # binary-<arch> indexes; _all goes in each
      # contents: true               # also generate Contents-<arch> (ADR 0060)
      # valid_until: 7d              # add a Valid-Until to the Release (ADR 0060)
      # The environment variable holding the armored, passphrase-less
      # OpenPGP secret key the releases are signed with. Required.
      signing_key_env: STOWHOUSE_APT_SIGNING_KEY
```

Create the key once and keep the secret half only in the server's
environment (with the Helm chart: `extraEnv` with a `secretKeyRef`):

```sh
gpg --batch --passphrase '' --quick-gen-key 'stowhouse apt <apt@example.com>' ed25519 sign never
gpg --armor --export-secret-keys apt@example.com   # -> STOWHOUSE_APT_SIGNING_KEY
```

The key must be unencrypted, able to sign now, and not DSA, ElGamal or RSA
under 2048 bits; a missing or unusable key fails the repository at start.
The key is never logged (its fingerprint is). The public key is served at
`/repository/debs/archive-key.asc`. To replace the key, see
[Replacing a signing key](#replacing-a-signing-key). A repository created
through the API or the UI names a key of `signing_keys` instead
([Signing keys for runtime repositories](#signing-keys-for-runtime-repositories)).

- **Upload**: `PUT` the file to
  `dists/<distribution>/<component>/<package>_<version without epoch>_<arch>.deb`
  (directories may follow the component), with a token that may write the
  package. A repository with one distribution and one component also takes
  it at any path ending in that file name:
  `printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fT hello_1.0-1_amd64.deb -H @- https://stowhouse.example.com/repository/debs/hello_1.0-1_amd64.deb`
  (the header reaches curl through a pipe: see [Client configuration](#client-configuration)).
  The control file must name the same package, version and architecture,
  and the architecture must be configured or `all`. The answer is 201 with
  the pool path (`pool/main/h/hello/hello_1.0-1_amd64.deb`) in `Location`;
  409 for a file that exists (unless `hosted.deployment: allow_redeploy`,
  then 200), 405 in a read-only repository, 413 over
  `hosted.max_upload_bytes`, 403 over the quota or when a publish-stage
  rule refuses it, 400 for anything that is not a usable `.deb`, for a
  distribution or component that is not configured, and, in a repository
  with several, for an upload that names none.
- **Several distributions and components** (ADR 0054): list them in
  `apt.distributions` and `apt.components`; every distribution has every
  component, its own signed `Release`, and its own packages. The same
  file name may hold different packages in two distributions (a package
  rebuilt per release). Packages of the first distribution listed are
  stored at `pool/<component>/...`, where a repository with one
  distribution keeps them, and those of the others at
  `pool/<distribution>/<component>/...`. So add distributions after the
  first and keep the first one first: the packages stored in the short
  layout belong to whichever distribution is listed first. A package
  uploaded to two distributions is two files of one version: `DELETE`
  removes it from one distribution, retention removes a version from all
  of them, and a quota counts each file (the bytes are stored once).
- **Source packages** (ADR 0060): `PUT` the `.dsc` to
  `dists/<distribution>/<component>/<source>_<version without epoch>.dsc`
  (or any path ending in that name in a repository with one distribution
  and one component), then each file it lists by its name
  (`<source>_<upstream>.orig.tar.gz`, `<source>_<version>.debian.tar.xz`,
  `.diff.gz`, a `.asc`). The `.dsc` needs `Source`, `Version`, `Format` and
  `Checksums-Sha256`; the answer to it lists the `missing` files. A file is
  accepted only when a `.dsc` stored in the same distribution and component
  lists it with the same size and SHA-256, and lives in that `.dsc`'s
  version (400 otherwise, and for a `.dsc` that does not parse; 409 for
  other bytes under a stored path; the same bytes again are 200). A source
  package appears in `<component>/source/Sources` once the `.dsc` and every
  file it lists are stored, and is served from `pool/<component>/<prefix>/<source>/`.
  A tarball shared by two revisions belongs to the version that stored it:
  deleting that version leaves the other revision out of `Sources` until
  the tarball is uploaded again. Clients add `deb-src` lines.
  `dput`-style upload tools PUT file by file in the order above.
- **Indexes beside Packages** (ADR 0060): every component has
  `source/Sources`, `source/Sources.gz`, `i18n/Translation-en` and
  `i18n/Translation-en.gz`; the `Packages` keep their descriptions.
  `apt.contents: true` adds `Contents-<arch>` and `.gz` at each
  distribution's root, listing the files of every package (all
  components): it reads each package's whole data archive once per replica
  start and per new package, keeps the file names in memory, and leaves
  out a package whose data archive is over 1 GiB stored, 4 GiB unpacked or
  200,000 files, or in another format than uncompressed, gzip, bzip2, xz
  or zstd (logged: `apt: package left out of Contents`).
- **Names are claimed** (ADR 0060): a publish, a source upload or a
  promotion claims the package or source name in the repository, as npm and
  PyPI do; the claim stays when the versions go and only an admin releases
  it. Names stored before the upgrade are claimed by the next upload under
  them. Bundles and replication carry the claims.
- **`apt.valid_until`** (1h to 366d; default none): the `Release` carries a
  `Valid-Until` that long after it was signed, and is signed again by the
  first request after half of that, with the same indexes. Replicas sign
  on their own, so their `Release` files differ in that field and the
  signatures. Clients refuse the repository once it has passed, so keep
  at least one replica serving and its clock right; a stowhouse apt proxy
  of it honors `check_valid_until`.
- Control archives may be gzip, xz (dpkg-deb's default), zstd (recent
  Ubuntu's) or uncompressed: 4 MiB stored, 16 MiB decompressed, and an xz
  dictionary or zstd window of at most 64 MiB. Over those the 400 says so.
- `DELETE` of a pool path removes the package (delete scope).
- **Clients**:

  ```text
  # /etc/apt/sources.list.d/stowhouse.list
  deb [signed-by=/etc/apt/keyrings/stowhouse.asc] https://stowhouse.example.com/repository/debs stable main
  ```

  (one line per distribution, each with the components the machine uses:
  `... bookworm main contrib`)

  with `archive-key.asc` saved as `/etc/apt/keyrings/stowhouse.asc`, and a
  token in `/etc/apt/auth.conf.d/` as for a proxy when anonymous read is
  off.
- Indexes (`InRelease`, `Release`, `Release.gpg`,
  `<component>/binary-<arch>/Packages` and `Packages.gz`, `Sources`,
  `Translation-en` and, with `apt.contents`, `Contents-<arch>`, per
  distribution) are rebuilt on the first request after the stored packages
  change, per replica, and are the same bytes on every replica apart from
  the signatures. The `Release` `Date` is the time of the repository's
  last change: an upload, a deletion (retention's included), a promotion
  into or out of it, or a bundle import or replication, which may replace
  a package with one uploaded earlier. The database keeps it per
  repository and moves it forward in the transaction of each change
  (migration `0037`), so it never goes back and does not depend on the
  audit log; a change to one distribution therefore dates every
  distribution's `Release` forward. A blob
  store error while building answers 500 rather than leaving a package out.
- The `Release` says `Acquire-By-Hash: yes` and each index is also served
  at `<directory>/by-hash/SHA256/<hex>` (`main/binary-<arch>/`,
  `main/source/`, `main/i18n/`, or the distribution's root for `Contents`),
  which apt uses by itself.
  An index a publish replaced stays served by hash for one hour, so an
  `apt-get update` that read the earlier `InRelease` does not report a hash
  mismatch, whichever replica answers: the indexes each replica serves
  are also kept in the database (table `hosted_indexes`, ADR 0054), for
  an hour after a replica last served them as current and at most 64 MiB
  of replaced indexes per distribution; an index over 64 MiB is kept only
  in the memory of the replica that built it. If the database cannot be
  written the indexes are still served and the failure is logged
  (`apt: sharing the indexes between replicas`); a replica that never
  built the earlier indexes then answers 404 for them, and apt's next
  update
  succeeds. While a rolling upgrade from a release without by-hash is in
  progress, old and new replicas serve different `Release` files; an
  update that mixes them can report a hash mismatch until the rollout ends.
- Retention (`keep_last`, `older_than`, `unused_for`, by version), quotas,
  bundle export and import, and replication treat apt versions like any
  hosted version, and so does [promotion](#promotion). A publish claims the
  package name (see [apt and rpm groups](#apt-and-rpm-groups)). A bundle, a replication feed and
  a promotion carry each package's distribution and component in its
  path: configure the importing or replicating installation, or the
  repository promoted into, with the same distributions (the first one
  first) and components, or the packages of the others are stored and not
  indexed.
  `make e2e` uploads `.deb`s and, when apt-get is on PATH, runs
  `apt-get update`, `apt-get download` and, into a private root,
  `apt-get install` against the hosted repository: from two distributions
  of one repository, from a replication target, and across two replicas
  while a publish races the update.

## rpm repositories

A `format: rpm` repository is a read-only proxy of one rpm (yum/dnf)
repository: `upstream.url` is the directory holding `repodata/` (ADR 0047).
Everything upstream sends is verified before it is served or cached:

```yaml
repositories:
  - name: rocky9-baseos
    format: rpm
    type: proxy
    upstream: {url: "https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os"}
    rpm:
      # The keys repodata/repomd.xml.asc must be signed by (required unless
      # verify_repomd: false); a missing or bad signature is a 502.
      keyring_files: [/etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9]
      # The explicit opt-out for a repository that signs no repomd.xml
      # (Fedora's, RHEL's): needs an https upstream and no keys. Default true.
      # verify_repomd: true
      # Serve primary metadata without the versions policy refuses, and an
      # unsigned repomd.xml listing it. Default true.
      filter_metadata: true
      # Several rpm repositories below upstream.url, each the directory
      # holding a repodata/; $releasever and $basearch stand for the
      # client's. Default none: upstream.url is the one repository.
      # paths: ["$releasever/BaseOS/$basearch/os"]
      # Serve files a repository lists with a SHA-1 checksum only (EL5-era
      # repositories), verified against it. Default false.
      # allow_sha1: false
    policy: [min-age]
```

A client's `.repo` file points `baseurl` at the repository and keeps
package signatures on:

```ini
[rocky9-baseos]
name=Rocky 9 BaseOS through stowhouse
baseurl=https://stowhouse.example.com/repository/rocky9-baseos/
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9
repo_gpgcheck=0
```

- `repodata/repomd.xml` is served only once `repomd.xml.asc` verifies over
  it against the keyring (the apt algorithm policy: no SHA-1, no DSA, RSA of
  at least 2048 bits). A repomd.xml that is unsigned, tampered or signed by
  another key is answered 502, logged at ERROR and counted in
  `stowhouse_integrity_failures_total`, and so is every file and package
  below it. So is one whose newest data timestamp is older than the newest
  repomd.xml already accepted (a replay or roll-back; per replica, in
  memory), or more than a day in the future. With `verify_repomd: false`
  the signature is not checked, and validation requires an https upstream.
- Every file repomd.xml lists (primary, filelists, other, updateinfo,
  comps, in any compression) is served only once its bytes match the listed
  SHA-256 and size. An entry listed only with a sha1 or md5 checksum, or
  with an `xml:base` pointing elsewhere, is not served. With
  `allow_sha1: true` an entry (a metadata file, a package or a delta rpm)
  listed with a SHA-1 only is served, verified against that SHA-1; a
  warning is logged at startup. SHA-1 still detects a file changed after
  it was published, but not two files prepared to share a checksum, so
  set it only for old repositories that offer nothing else. md5 is never
  accepted, and a SHA-1 signature over repomd.xml is still refused.
- An `.rpm` is served only when the verified primary lists its location,
  and only once its bytes match that entry's SHA-256 and size. A mismatch is
  answered 502, never cached, logged at ERROR and audited as a `deny` by
  rule `rpm-checksum`.
- A delta rpm (`drpms/*.drpm`) is served only when the verified
  `prestodelta` metadata lists it, for a version the verified primary
  lists, and only once its bytes match the listed checksum and size. It
  rebuilds that version on the client, so policy judges it as that
  version: a refused version's deltas are a 403, and a served delta is
  audited as a serve of the version. (dnf 5 no longer uses deltas; dnf 4
  does with `deltarpm=1`.)
- `.rpm`, `.drpm` and metadata files accept one byte range
  (`Range: bytes=N-` or `bytes=N-M`), so an interrupted download resumes;
  other range forms get the whole file. The range is read from the start
  of the cached file, which is still checked whole.
- stowhouse reads primary compressed with gzip, bzip2, xz (an LZMA2
  dictionary of at most 64 MiB, checked before decoding), zstd (a window of
  at most 64 MiB; Fedora 39 and later and EPEL publish it), or plain. A
  larger dictionary or window is a 502 naming it. Parsed primaries are kept
  in memory, 4 per repository. All decoders of a server (rpm and apt
  metadata, uploaded `.deb` control archives) share
  `server.decompress_memory` (bytes, default 268435456 = 256 MiB, at least
  67108864 = 64 MiB): a zstd window or xz dictionary larger than 8 MiB,
  read from the stream header before anything is allocated, waits for room
  in it until other decoders finish. Smaller windows take none. Only the
  first frame of a zstd stream and the first block of an xz file count;
  later ones are still capped at 64 MiB each.
- With `filter_metadata: true` (the default) dnf never sees a refused
  version: stowhouse serves `repodata/<sha256>-primary.xml.gz` without
  those packages and a repomd.xml rewritten to list it, without the sqlite
  and zchunk variants. That repomd.xml is not upstream's and stowhouse
  holds no signing key, so `repomd.xml.asc` is 404 and clients must use
  `repo_gpgcheck=0` (dnf's default); `gpgcheck=1` still verifies every
  package's own signature. Every version is judged once per 10 minutes per
  replica. A refusal found then is audited once per 24 hours and replica
  while it stands (again at once when its rule, verdict or the rule set
  changes, and once more after a restart); a refused download is audited
  every time. The filtered primary is spooled to
  `TMPDIR` (the chart's `/tmp` volume), at most 4 per repository; size the
  volume for 4 compressed primaries per rpm repository. With `filter_metadata: false`,
  repomd.xml and repomd.xml.asc pass through byte for byte (for
  `repo_gpgcheck=1` clients) and a refused version fails at download with a
  403 whose body gives the rule and reason.
- Policy coordinates are `rpm:<name>@[<epoch>:]<version>-<release>.<arch>`,
  the epoch only when not 0: `rpm:bash@5.2.26-3.fc40.x86_64`,
  `rpm:openssl@1:3.2.2-3.fc40.x86_64`. `min-age` uses the primary entry's
  file time (when the package entered the repository); `licence` its
  `rpm:license`. OSV has no malicious-package feed for rpm, so
  `osv-malicious` is refused on rpm repositories by config validation.
- Without `rpm.paths` one stowhouse repository serves the one rpm
  repository at `upstream.url`. With it, it serves each rpm repository
  below `upstream.url` at one of the listed paths, and a path may hold
  dnf's `$releasever` and `$basearch` (written exactly so, without
  braces):

  ```yaml
    - name: rocky
      format: rpm
      type: proxy
      upstream: {url: "https://dl.rockylinux.org/pub/rocky"}
      rpm:
        keyring_files: [/etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9]
        paths:
          - "$releasever/BaseOS/$basearch/os"
          - "$releasever/AppStream/$basearch/os"
  ```

  ```ini
  baseurl=https://stowhouse.example.com/repository/rocky/$releasever/BaseOS/$basearch/os/
  ```

  `$releasever` stands for up to 16 letters, digits and dots, `$basearch`
  for up to 16 letters, digits and underscores; a request below none of
  the paths is a 404. Each rpm repository below the paths is verified,
  guarded against replay, filtered and cached on its own (so the limits
  above, 4 parsed primaries and 4 spooled filtered primaries, are per rpm
  repository: size memory and `TMPDIR` for the ones clients use). Policy
  coordinates do not name the path: a version listed in several is one
  version to rules, audit and retention. One stowhouse repository holds
  at most 64 rpm repositories whose repomd.xml verified; a request for one
  more is a 503 saying to split `rpm.paths` over several stowhouse
  repositories. A restart forgets them.
- For a `.repo` file that uses `mirrorlist=` or `metalink=` instead of
  `baseurl=`, each rpm repository answers `mirrorlist` (one line, its own
  URL) and `metalink` (a metalink for repomd.xml with its SHA-256 and
  SHA-512 as served now, and that one URL), built from `server.base_url`
  or the request's host:
  `mirrorlist=https://stowhouse.example.com/repository/rocky/$releasever/BaseOS/$basearch/os/mirrorlist`.
  stowhouse does not read an upstream's mirrorlist or metalink: point
  `upstream.url` at one mirror.
- A runtime repository (API) takes only inline `rpm.keys`. Not served:
  group repositories.

With the Helm chart, mount the keyring with `extraVolumes` /
`extraVolumeMounts`, or put the armored keys inline in `rpm.keys`.

### Hosted rpm repositories

A `type: hosted` rpm repository stores uploaded binary `.rpm` files and
generates and signs its own `repodata/` (ADR 0050):

```yaml
repositories:
  - name: rpms
    format: rpm
    type: hosted
    rpm:
      # The environment variable holding the armored, passphrase-less
      # OpenPGP secret key repomd.xml is signed with. Required.
      signing_key_env: STOWHOUSE_RPM_SIGNING_KEY
```

The key is made and handled as a hosted apt repository's (above): created
once with `gpg --quick-gen-key ... sign never` and exported with
`gpg --armor --export-secret-keys`, kept only in the server's environment,
never logged (its fingerprint is). It is
[replaced](#replacing-a-signing-key) in the same way, and a runtime repository
[names one](#signing-keys-for-runtime-repositories) instead. One key
may sign both. The public key is served at
`/repository/rpms/repodata/repomd.xml.key`.

- **Upload**: `PUT` the file to any path ending in its rpm file name,
  `<name>-<version>-<release>.<arch>.rpm`, with a token that may write the
  package:
  `printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fT hello-1.0-1.el9.x86_64.rpm -H @- https://stowhouse.example.com/repository/rpms/hello-1.0-1.el9.x86_64.rpm`.
  The header's name, version, release and architecture must match the file
  name. Source packages (`.src.rpm`, `.nosrc.rpm`) are accepted: their
  header must have a source lead, no `SOURCERPM` tag and the file name's
  name, version and release, and they are listed in `primary.xml` with
  the architecture `src` or `nosrc`, as createrepo lists them, under the
  version `<evr>.src`. dnf does not install them; `dnf download --source`
  and `dnf builddep` read them. The answer is 201 with
  `Packages/<first letter>/<file>` in `Location`; 409 for a file that exists
  (unless `hosted.deployment: allow_redeploy`, then 200; the same file name
  under another epoch counts as the same file), 405 in a read-only
  repository, 413 over `hosted.max_upload_bytes`, 403 over the quota or
  when a publish-stage rule refuses it, 400 for anything that is not a
  usable rpm. The header is read up to its end only, with at most
  65535 entries per header, 16 MiB of signature-header data and 64 MiB of
  header data; strings of at most 4 KiB (64 KiB for the summary,
  description and each changelog entry), at most 100000 files, and 16 MiB
  of parsed values per package.
- `DELETE` of a `Packages/` path removes the package (delete scope).
- **Advisories, groups and modules**: `PUT` the uncompressed
  `updateinfo.xml` to `repodata/updateinfo.xml`, `comps.xml` to
  `repodata/comps.xml` and `modules.yaml` to `repodata/modules.yaml`
  (see below for modules):
  `printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fT updateinfo.xml -H @- https://stowhouse.example.com/repository/rpms/repodata/updateinfo.xml`.
  `repomd.xml` then lists them (`updateinfo`; `group` and `group_gz`), so
  `dnf updateinfo list`, `dnf upgrade --security` and `dnf group list`
  work. A second `PUT` replaces the document (200) whatever
  `hosted.deployment` is, except `read_only` (405); `GET` returns what was
  uploaded and `DELETE` removes it (delete scope). The token must be
  allowed to write that path: one limited by `paths` to package names is
  refused (403). 400 for anything but well-formed UTF-8 XML with an
  `<updates>` or `<comps>` document element (compress nothing: stowhouse
  does), for elements nested more than 128 deep and for a `<!DOCTYPE`
  with an internal subset (`[...]`); 413 over 64 MiB or
  `hosted.max_upload_bytes`, 403 over the quota. A refused document
  leaves nothing stored.
  stowhouse does not check that the packages a document names exist.
  Package policy rules are not applied to these documents, on upload,
  on bundle import and replication, or on promotion. Each
  document counts toward the quota, travels in bundles and replication,
  appears as a package named by its path with the one version `current`,
  and is never removed by retention. A bundle import and a replication
  hold a document to the same size and XML checks as an upload: one that
  fails is refused (stage `format`, rule `rpm.metadata_document` in the
  import's report) and the target keeps what it has.
  `modules.yaml` is a stream of modulemd YAML documents, uncompressed:
  `repomd.xml` lists it as `modules` (`<sha256>-modules.yaml.gz`), which
  `dnf module list` reads. Each document needs a `document` of
  `modulemd`, `modulemd-defaults`, `modulemd-translations` or
  `modulemd-obsoletes`, an integer `version` and a `data` mapping (400
  otherwise, and for YAML that is not well-formed UTF-8), at most 2 MiB
  per document (split at its `---` lines) and 64 MiB in all; what a
  module contains is not interpreted, and stowhouse does not check that
  the packages it lists are stored. It is stored, replaced, deleted,
  imported, replicated and promoted as the other two documents.
  [Promotion](#promotion) copies one
  (`package: repodata/updateinfo.xml`, `version: current`) after the same
  checks (409 for a source document that fails them): the target's rules
  do not judge it, and it replaces the target's document whatever
  `hosted.deployment` is, as an upload does.
- **Clients**:

  ```ini
  [stowhouse-rpms]
  name=stowhouse hosted rpms
  baseurl=https://stowhouse.example.com/repository/rpms/
  repo_gpgcheck=1
  gpgkey=https://stowhouse.example.com/repository/rpms/repodata/repomd.xml.key
  gpgcheck=1
  ```

  `repo_gpgcheck=1` checks `repomd.xml.asc` with stowhouse's key;
  `gpgcheck=1` checks each package's own rpm signature, which stowhouse
  does not add (set `gpgcheck=0` for unsigned packages, or add the
  builder's key to `gpgkey`).
- `repodata/repomd.xml`, `repomd.xml.asc` and
  `repodata/<sha256>-primary.xml.gz`, `-filelists.xml.gz` and
  `-other.xml.gz` (gzip only, the newest 10 changelog entries) are rebuilt
  on the first request after the stored packages change, per replica, and
  are the same bytes on every replica apart from the signature. The
  previous build's metadata files stay served, for a client that read the
  older repomd.xml just before. The revision and timestamps are the time
  of the repository's last change in Unix seconds: an upload, a deletion
  (retention's included), a promotion into or out of it, or a bundle
  import or replication, which may replace a package or a document with
  one uploaded earlier. The database keeps it per repository and moves it
  forward in the transaction of each change (migration `0037`), so it
  never goes back and does not depend on the audit log. A blob
  store error while building answers 500 rather than leaving a package
  out. A stored document over 64 MiB (one written by an import of an
  earlier release) is left out of the metadata and logged
  (`rpm: metadata document left out of the metadata`); the packages stay
  served. Upload it again, smaller, or delete it.
- Policy coordinates are the proxy's:
  `rpm:<name>@[<epoch>:]<version>-<release>.<arch>`, one version per
  architecture; publish-stage rules see the header's licence.
- Retention (`keep_last`, `older_than`, `unused_for`, by version), quotas,
  bundle export and import, replication and [promotion](#promotion) treat
  rpm versions like any hosted version. A publish claims the package name
  (see [apt and rpm groups](#apt-and-rpm-groups)). By decision (ADR 0050),
  sqlite (`*_db`) and zchunk (`*_zck`) metadata, delta rpms
  (`prestodelta`, `.drpm`) and stowhouse's own signature on packages
  are not generated or added: dnf reads the gzip XML,
  and a package keeps the signature its builder gave it. `make e2e`
  uploads an `.rpm`, an `updateinfo.xml` and a `comps.xml` and, when dnf is
  on PATH, runs `dnf makecache` with `repo_gpgcheck=1`, `dnf download`,
  `dnf group list` and `dnf updateinfo list` against the hosted
  repository.

### Replacing a signing key

A hosted apt or rpm repository, or a group, can sign with two keys while one
replaces the other ([ADR 0111](adr/0111-signing-key-rotation.md)). Both
signatures are on `InRelease`, `Release.gpg` and `repomd.xml.asc`, and both
public keys are in `archive-key.asc` and `repodata/repomd.xml.key`.

1. **Make the new key** as the first one was made, and give it to every replica
   in a variable of its own. An Ed25519 key, or RSA 4096 where clients are EL 8
   or older.
2. **Add it after the old one** and restart the replicas one by one:

   ```yaml
   apt:
     distributions: [stable]
     # in place of signing_key_env: STOWHOUSE_APT_SIGNING_KEY
     signing_key_envs: [STOWHOUSE_APT_SIGNING_KEY, STOWHOUSE_APT_SIGNING_KEY_2]
   ```

   The key that clients have must be first. dnf5 (Fedora) reads only the first
   signature, and refuses the repository when that is by a key it does not
   have.
3. **Give the clients the new key**, by fetching the served file again. It has
   both, so it can replace what is there:

   ```sh
   # apt: the file that signed-by names
   curl -fsS https://stowhouse.example.com/repository/debs/archive-key.asc -o /etc/apt/keyrings/debs.asc
   # dnf, zypper, when gpgkey names a local file
   curl -fsS https://stowhouse.example.com/repository/rpms/repodata/repomd.xml.key -o /etc/pki/rpm-gpg/RPM-GPG-KEY-rpms
   ```

   Compare the fingerprints with those in the server's log, or on the machine
   that made the key.

   dnf keeps its own copy of the keys it has imported, and reads `gpgkey` again
   only when it meets a signature by a key it does not have. It then asks
   whether to import the key, or imports it with `-y`. So a client whose
   `gpgkey` is the served URL needs no new file. dnf5 (Fedora) does this only
   without cached metadata: after step 5 it fails with `Signing key not found`
   until `dnf clean metadata` has been run. Running it earlier does not help;
   deleting the repository's directory in dnf5's cache during step 3 does.
4. **Wait until every client has it.** The server cannot tell which key a
   client trusts. Images and machines that are seldom on count too.
5. **Remove the old key**, so that the new one is alone, and restart the
   replicas one by one:
   `signing_key_envs: [STOWHOUSE_APT_SIGNING_KEY_2]`. Then delete the old
   secret.

Do not swap the two keys, and do not go from the old key to the new one in one
step. A replica restarted at each step signs with a key that the step before
also had, so clients work during the rolling restarts. Nothing signed is
stored: every replica signs again when it starts.

Remove a key before it expires. An expired key of two is left out at the next
start, with a warning in the log; when no key is left the repository fails.
The same key under two names is refused. If a private key has leaked, skip the
wait: remove it at once, and clients fail until they have the new one.

**apk repositories** do the same with RSA keys: both signatures are in every
`APKINDEX.tar.gz`, and `keys/` lists both public keys. Step 3 is to put the
second file into `/etc/apk/keys`; each has a name of its own, and either order
works.

### Signing keys for runtime repositories

A repository created through the API, the UI or Terraform cannot name the
server's environment variables. It signs with a key that the configuration
file names:

```yaml
signing_keys:
  - name: packages
    key_envs: [STOWHOUSE_PACKAGES_KEY]   # a second one while it is replaced
    repositories: [debs, rpms]           # who may sign with it; ["*"] for all
```

```sh
printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -H @- -H 'Content-Type: application/json' \
  https://stowhouse.example.com/api/v1/repositories \
  -d '{"name": "debs", "format": "apt", "type": "hosted", "apt": {"distributions": ["stable"], "signing_key": "packages"}}'
```

- `repositories` is required. It has exact names, which need not exist yet.
  With `"*"` every admin can publish under the key by creating a repository.
- A repository of the file can use `signing_key` as well, so that several share
  one entry and are rotated together.
- Set the variables on every replica and restart them **before** the first
  repository names the key. A replica that does not have it lists the
  repository with a problem and does not serve it.
- `GET /api/v1/signing-keys` (admins) and `stowhouse check-config` list the
  names, the kind (OpenPGP, or RSA for apk repositories), the fingerprints and
  what is wrong with a key. Neither shows a key.
- A bundle has the name of the key, not the key. The importing server needs a
  key of that name, for that repository.

### A signing key that stays in Vault

A key of `signing_keys` can stay in the Transit secrets engine of a HashiCorp
Vault (ADR 0155). stowhouse then never holds the private key: it reads the
public key once, when it starts, and asks Vault for each signature over HTTPS.

```yaml
signing_keys:
  - name: packages
    repositories: [debs, rpms]
    vault:
      address: "https://vault.example.com:8200"
      key: packages               # the Transit key's name
      versions: [1]               # two while the second replaces the first
      token_env: STOWHOUSE_VAULT_TOKEN
      openpgp:                    # for apt and rpm; left out, the key signs apk indexes
        user_id: "Example Packages <packages@example.com>"
        created: "2026-01-01T00:00:00Z"
```

This was built and tested against a fake of the Transit API written from
Vault's documentation, not against a Vault server. Try it against yours with
a test repository before you depend on it.

- **The key in Vault** is an RSA key of 2048 bits or more:
  `vault write transit/keys/packages type=rsa-3072`. OpenPGP signatures by an
  ECDSA or Ed25519 key in Vault are not possible with the OpenPGP library in
  use, and apk indexes are signed with RSA. A key of another type is refused
  when the server starts, with its type.
- **`openpgp`** makes the Transit key an OpenPGP key: `user_id` and `created`
  become part of the public key clients install, and `created` is part of
  its fingerprint. Choose both once. Every replica derives the same key from
  them, so the public key file is the same from each. Changing `created`
  makes a key that clients do not have.
- **`versions`** always names the version. A rotation in Vault
  (`vault write -f transit/keys/packages/rotate`) changes nothing until the
  new version is listed, and replacing a key follows
  ["Replacing a signing key"](#replacing-a-signing-key) with `versions: [1, 2]`
  in place of two variables. Keep `min_decryption_version` in Vault at or
  below the lowest version listed.
- **The token** comes from `token_env`, or from `token_file`, an absolute
  path that is read for every request: Vault Agent, or the Vault Secrets
  Operator, writes and renews one there. stowhouse does not log in to Vault
  itself (no AppRole or Kubernetes login) and does not renew a token.
  The policy the token needs:

  ```hcl
  path "transit/keys/packages" { capabilities = ["read"] }
  path "transit/sign/packages" { capabilities = ["update"] }
  ```

- **`address`** is `https`; `http` is accepted only for a loopback address,
  such as a Vault Agent listening in the same pod. `ca_file` is the
  certificate authority of a private Vault; `namespace`, `mount` (default
  `transit`) and `timeout` (one request; default 10 s, 1 s to 2 m) are
  optional. Redirects are not followed: name the active node or a load
  balancer in front of it.
- **At the start** every key is opened: the public key is read, a test
  message is signed and verified, and an OpenPGP key's self-certification is
  signed. A repository of the file whose key cannot be opened keeps the
  server from starting, with the reason, as a variable that is not set does.
  A key that only runtime repositories name is logged, and those
  repositories are listed with a problem and not served **until the replica
  is restarted**: the keys are not opened again while it runs.
  `stowhouse check-config` contacts nothing; it prints where the key is.
- **While Vault cannot serve** (no answer, sealed, a standby, 5xx, 429), a
  hosted apt or rpm repository keeps serving the index it signed last and
  asks Vault again every 15 s. Packages published in the meantime are stored
  and appear in the index once Vault signs again; a package deleted in the
  meantime stays listed until then and answers 404. A replica with no index
  signed yet (it started during the outage, or the repository was never
  read on it) answers 500 for the index. Groups, proxies that sign a
  filtered index and apk repositories do not keep a stale index: they answer
  500 until Vault is back. **No repository ever serves an unsigned index or
  one with a signature that does not verify**: each signature is verified
  with the public key before it is used. A token Vault refuses, or a key
  that was deleted, is not an outage, and nothing stale is served for it.
- **An apt `valid_until`** is not extended by a stale index: clients refuse
  the Release once it passes, so an outage longer than half of
  `valid_until` shows on clients.
- **Metrics and the alert to write.** `stowhouse_signed_index_stale{repo}`
  is 1 while a repository serves a stale index;
  `stowhouse_kms_requests_total{key,operation,outcome}` counts the requests
  (`outcome`: `ok`, `unavailable`, `error`), and
  `stowhouse_kms_request_duration_seconds{operation}` times them. Alert on
  `max(stowhouse_signed_index_stale) > 0` for a few minutes and on an
  increase of `outcome="error"`.
- **Cost.** A hosted apt distribution takes two signatures for each key
  version when its content changes (InRelease and Release.gpg), an rpm
  repository one, an apk index one. Nothing is signed for a request that
  finds the index unchanged.
- **Not built:** AWS KMS, Google Cloud KMS and Azure Key Vault (each needs
  its SDK or its request signing, and none is a dependency); a Vault login
  by stowhouse; a KMS for the Ed25519 keys of releases, bundles, replication
  feeds and audit checkpoints, and for the Terraform provider key.

### apt and rpm groups

A group of `format: apt` or `format: rpm` (ADR 0059) serves hosted and
proxy members from one URL: `apt-get` and `dnf` read one index that lists
an internal package from a hosted member and a public one from a proxy.
The group builds the index from its members' own, in process, and signs it
with **its own key**, so clients trust the group's key and not the
members':

```yaml
repositories:
  - name: all-debs
    format: apt
    type: group
    group:
      members: [debs, debian]        # hosted first; debian is the proxy
      writable_member: debs          # optional; PUT and DELETE go there
      exclusive: ["acme-*"]          # optional; package names only hosted members serve
    apt:
      distributions: [bookworm]      # the dists/ the group serves
      signing_key_env: STOWHOUSE_APT_GROUP_KEY
  - name: all-rpms
    format: rpm
    type: group
    group: {members: [rpms, rocky9-baseos], writable_member: rpms}
    rpm: {signing_key_env: STOWHOUSE_RPM_GROUP_KEY}
```

- **Keys.** `apt.signing_key_env` and `rpm.signing_key_env` name the
  environment variable holding an armored, passphrase-less OpenPGP secret
  key, as for hosted repositories (the same key may be used for both, and
  for the hosted members). Clients fetch the public half from
  `.../repository/<group>/archive-key.asc` (apt, `signed-by`) and
  `.../repository/<group>/repodata/repomd.xml.key` (dnf, `gpgkey` with
  `repo_gpgcheck=1`). A proxy member keeps verifying its upstream (keyring,
  checksums) before the group reads anything from it; the group's
  signature says that every package it lists was listed by an index its
  member verified. Package files are served by their member, so a member's
  policy (a 403 for a refused version), audit and checksum verification
  apply as on a direct request. A group can sign with
  [two keys](#replacing-a-signing-key), and one created at runtime
  [names its key](#signing-keys-for-runtime-repositories).
- **apt.** `apt.distributions` lists the distributions the group signs a
  `Release` for; components and architectures are those its members have.
  Each `InRelease`, `Release` and `Release.gpg` is built from the members'
  `Release` files: `Date` is the newest member's, `Valid-Until` the
  earliest, and `Packages` and `Packages.gz` are the members' stanzas
  merged. Indexes are also served by hash (`Acquire-By-Hash: yes`); one a
  member's publish replaced stays available by hash for an hour in the
  memory of the replica that built it, so with several replicas an
  `apt-get update` that spans a publish and two replicas can need a second
  try. Policy runs at download: a refused
  version stays listed and its download is 403, as on the proxy.
- **apt source packages** ([ADR 0123](adr/0123-group-sources-advisories-and-paths.md)).
  The members' `Sources` are merged into `<component>/source/Sources.gz`, so
  a `deb-src` line with the group's URL and key and `apt-get source` work.
  A source package is listed with all its files or not at all: one whose
  file is already another member's, with other bytes, is left out. A
  proxy's source package is also left out when it says it builds a package
  with an internal name, or when a hosted package says it was built from a
  source of that name. `Contents` and `Translation` are not merged.
- **Flat apt repositories** (`apt.flat`) can be members. Their packages are
  in the component `main` of **every** distribution of the group, at the
  paths the flat repository gives them; use a group of its own for one that
  is only for some distributions.
- **rpm.** The group's `repomd.xml` lists a merged `primary`, `filelists`
  and `other`, named by SHA-256, and `updateinfo` and `comps` when a member
  has them; sqlite and zchunk variants, delta rpms and modules of the members
  are not part of it. A proxy's primary is the one it serves, so what its
  `filter_metadata` policy leaves out is left out of the group too.
- **rpm advisories and package groups** (ADR 0123). `dnf updateinfo` and
  `dnf group` work through a group. An advisory names the packages the
  group lists, in that very version, and a package group the names it
  lists; one with nothing left is dropped. An advisory or group id a hosted
  member uses is that member's. Of two proxies the first one's text stays
  and the packages of both are named. **An advisory about a version its
  repository no longer holds is not in the group.** Where a security update
  was followed by a bug fix, as is common in Fedora's `updates`, `dnf
  upgrade --security` through the group does not offer the update that it
  would offer from the repository itself. Use plain `dnf upgrade`, or the
  proxy, if you select updates by advisory.
- **`rpm.paths`.** A proxy with paths can be a member and counts as one
  member for each path, in their order: `paths: [9/BaseOS/x86_64/os,
  9/AppStream/x86_64/os]` gives one repository of both. A path the upstream
  does not have is skipped. Write the paths out: one with `$releasever` or
  `$basearch` is refused in a group, which has one `repodata/`. For the
  same reason do not list two releases or architectures.
- **Names.** Hosted members are asked first. A name a hosted member lists,
  has claimed (a publish to a hosted apt or rpm repository claims the
  package name from this release; an admin releases a claim as for npm) or
  that an `exclusive` pattern matches (apt names are lowercase; rpm names
  as they are) is never taken from a proxy member: it is not in the index
  and its package path is 404, whatever the version. Of two entries for one
  package or one path the first member's stays.
- **Package paths.** A package is served only when the group's index lists
  its path, by the member that contributed it; any other path is 404. The
  group looks at its members again, at most once a second, before it
  answers 404 for a path it does not list.
- **Failures and limits.** A member that fails (5xx, not served, an index
  it lists and cannot serve) fails the request with that answer rather than
  producing a signed index without it; a member without the distribution
  (404) is skipped. A proxy's `Sources`, and any member's `updateinfo` or
  `comps`, that is listed but missing, unreadable or too large is left out
  instead, with a warning in the log (`left out of the group`), until the
  member's `Release` or `repomd.xml` changes. A group holds its members' indexes in memory while it
  merges (the same 128 MiB per request and `server.group_merge_memory` as
  [other groups](#group-repositories), counted on the compressed
  documents): an rpm group of a complete Fedora or EL repository does not
  fit, so mirror such a repository into a hosted member instead. Each
  `Sources` is counted on its own. Merging a distribution the size of
  Debian's `main` takes about 180 MiB for a moment, and 315 MiB with its
  sources. `make
  e2e` runs `apt-get update` and `apt-get download`, and `dnf makecache`
  with `repo_gpgcheck=1` and `dnf download`, against a group of a hosted
  and a proxy member, and checks that a public package under an internal
  name is not listed or served. It also runs `apt-get source`, `dnf
  updateinfo` and `dnf group` against groups with a flat and a multi-path
  member.

## Helm chart repositories

`format: helm` is the classic chart repository: an `index.yaml` and `.tgz`
archives (ADR 0067). Charts pushed to `oci://` URLs belong in an
[oci repository](#oci-repositories) instead.

```yaml
repositories:
  - name: charts-public
    format: helm
    type: proxy
    upstream:
      url: "https://charts.example.org"
      artifact_hosts: [github.com, release-assets.githubusercontent.com]   # only if its index points there
    policy: [min-age]
  - name: charts-internal
    format: helm
    type: hosted
  - name: charts
    format: helm
    type: group
    group:
      members: [charts-internal, charts-public]
      writable_member: charts-internal
      exclusive: ["acme-*"]
```

```sh
printf '%s\n' "$STOWHOUSE_TOKEN" | helm repo add charts https://stowhouse.example.com/repository/charts --username token --password-stdin
helm search repo charts/
helm pull charts/web --version 1.2.0
```

**Proxy**

- The index is served with every URL rewritten to stowhouse, and without
  the versions policy refuses. A refused version asked for by URL is 403
  with the reason.
- A chart is served only if it has the SHA-256 the index gives. Otherwise
  the answer is 502, and the refusal is audited under the rule
  `helm:digest`. A version whose entry has no digest is kept as first
  downloaded.
- An index may keep its archives on another host. Name that host in
  `upstream.artifact_hosts`; until then the chart is listed and its
  download is a 502 that names the host. GitHub redirects a release
  download, so it needs both hosts above.
- Entries stowhouse cannot serve are left out: a version that is not SemVer
  2 (a leading `v` is accepted), a name other than its key, a digest that
  is not a SHA-256, only `oci://` URLs. The log line `helm: index entries
  left out` counts them and names the first five.
- `min-age` counts from the first time this repository saw the version. The
  index's `created` is the publisher's claim, and many repositories reset
  it on every release. Expect a new proxy with `min-age` to refuse every
  version until the age has passed; [approve](#policy-approvals) the ones you need
  before that.
- Bounds: an index of 64 MiB with 200,000 versions, 1 MiB for one version.

**Rules.** `osv-malicious` and `vulnerability` are refused by config
validation: OSV knows no charts, and a chart holds only the names of
images. Put those rules on the repository the images come from. `licence`
reads the annotation `artifacthub.io/license`. `package-list` and
`dependency-confusion` work as for other formats. `provenance` and
`signature` find no evidence for a chart and refuse every version.

**Hosted**

```sh
helm package ./web
printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- -T web-1.2.0.tgz https://stowhouse.example.com/repository/charts-internal/
```

- The chart's `Chart.yaml` must have the name and version of the file name.
  The archive may hold only files below one directory named as the chart,
  no links, at most 100 MiB decompressed. A chart whose own name contains a
  version (`a-1.0.0`) is uploaded to `charts/<chart>/<chart>-<version>.tgz`.
- `helm cm-push web-1.2.0.tgz <repository name>` works, with `helm repo add`
  as above and a token that may write. `--force` has no effect: `hosted.deployment`
  decides whether a version may be replaced.
- After the chart, upload its signature the same way as
  `web-1.2.0.tgz.prov`. It must state the chart's SHA-256; stowhouse does
  not verify the signature, `helm pull --verify` does.
- `1.2.0` is refused while `v1.2.0` or `1.2.0+build` is stored, since Helm
  takes them for one version.
- `DELETE` of a chart's path removes the version with its `.prov`.

**Group.** Hosted members come first. A chart name a hosted member has, has
claimed, or that `exclusive` matches is never taken from a proxy. For other
charts the versions of all members are merged, and the first member that
has a version serves it. A version one member refuses is not taken from a
later one. An index request fails while any member fails, because helm
would otherwise resolve a range to another version.

`make e2e` runs helm's `repo add`, `search`, `pull`, `pull --verify`,
`template` and `dependency update` against all three types, and `helm
cm-push` when the plugin's `helm-cm-push` is on PATH.

## Conda channels

`format: conda` is a conda channel: a `repodata.json` for each platform and
`.conda` or `.tar.bz2` packages (ADR 0092). One repository is one channel.

```yaml
repositories:
  - name: conda-forge
    format: conda
    type: proxy
    upstream:
      url: "https://conda.anaconda.org/conda-forge"
    policy: [package-list]
  - name: conda-internal
    format: conda
    type: hosted
  - name: conda
    format: conda
    type: group
    group:
      members: [conda-internal, conda-forge]
      writable_member: conda-internal
      exclusive: ["acme-*"]
```

```yaml
# ~/.condarc, read by conda, mamba and micromamba
channels:
  - https://stowhouse.example.com/repository/conda
channel_priority: strict
```

```text
# ~/.netrc, mode 0600; pixi reads it too
machine stowhouse.example.com login token password <YOUR_TOKEN>
```

`pixi init -c https://stowhouse.example.com/repository/conda <project>` does
the same for pixi. conda also expands a variable in the channel URL:
`https://token:${STOWHOUSE_TOKEN}@stowhouse.example.com/repository/conda`.
The `/t/<token>/` form of the URL is not supported: a token in a path ends up
in access logs.

**What is served.** `<subdir>/repodata.json`, the same with `.zst`, and the
packages; on a proxy also below `label/<label>/`. The other forms of the
index (`current_repodata.json`, `.bz2`, shards, `channeldata.json`,
`run_exports.json`) are 404, and clients go on to the two that exist.
Repodata signatures are not passed on.

**Policy.** A version is one build for one platform, written
`<version>-<build>.<subdir>`: approve `1.3.1-hb9d3cd8_2.linux-64` of `zlib`,
for example. The `.conda` and `.tar.bz2` files of a build share it. Refused
builds are not in the index, and a refused one asked for by URL is 403 with
the reason.

- `osv-malicious` and `osv-vulnerability` are refused by config validation:
  OSV has no data for conda. Use `package-list` for what you know to be bad,
  and `min-age`.
- `min-age` counts from the first time this repository saw the build, or from
  the record's `timestamp` if that is later. The builder writes the timestamp,
  so it is never taken as proof of age. **A new proxy with `min-age` lists
  nothing until the age has passed.** Run it with
  `dry_run: true` for that long, or approve the builds you need.
- `licence` reads the record's `license`. `package-list` ranges use conda's
  version order. `provenance` and `signature` find no evidence and refuse
  every build.
- An index in which more than 10,000 builds are refused is logged with their
  number (`conda: too many packages refused to audit each`) in place of one
  audit event each. Refused downloads are always audited.

**Proxy**

- Every package is checked against the SHA-256 of its record, or the MD5 if
  that is all there is. A mismatch is a 502, audited under the rule
  `conda:digest`.
- Records are passed on as the channel has them, with its patches to
  dependencies and its list of removed packages. A record whose file name,
  digest or name is unusable is left out; the log line `conda: repodata records
  left out` counts them and names the first five. conda-forge has about ten.
- A channel that keeps its packages on another host (`base_url` in its
  repodata) needs that host in `upstream.artifact_hosts`.
- **The first request for a large channel is slow.** conda-forge's `linux-64`
  is 487 MB of JSON. It took 9 seconds after the download without rules, and
  about a minute with `min-age` the first time, on a machine with 4 cores.
  Requests after that take a fraction of a second, and while a newer index is
  read the last one is served. To have it ready before the first client asks,
  request it once after a start:

  ```sh
  for d in linux-64 noarch; do
    printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- -o /dev/null --max-time 900 https://stowhouse.example.com/repository/conda/$d/repodata.json.zst
  done
  ```
- **Memory and disk.** That index took the process to about 250 MB. The
  temporary directory (`TMPDIR`) needs about three times the compressed size
  of each platform in use, some 200 MB for `linux-64`, and a third more when
  clients ask for gzip instead of zstd; a group needs its own. A proxy keeps up
  to 16 platforms and 8 of labels.
  The files have no name and are gone when the process ends. With `min-age`
  the database holds a row for every build, about 150 MB for `linux-64`.
- Bounds: 1 GiB compressed, 4 GiB decompressed, 3 million records, 1 MiB for
  one record.

**Hosted**

```sh
ARTIFACTORY_TOKEN="$STOWHOUSE_TOKEN" rattler-build upload artifactory \
  --url https://stowhouse.example.com/repository --channel conda-internal acme-lib-1.0-h4616a5c_0.conda
printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- -T acme-lib-1.0-h4616a5c_0.conda https://stowhouse.example.com/repository/conda-internal/linux-64/
```

- The package's `info/index.json` must have the name, version and build of
  the file name, and the platform of the directory. Names are lowercase.
- A build is published once. Its other file (`.tar.bz2` beside `.conda`) may
  follow if its `index.json` is the same; otherwise the answer is 409 and the
  package needs a new build number. `hosted.deployment: allow_redeploy`
  replaces the build instead.
- `DELETE` of a file's path removes it, and the version with its last file.
- A package is read to its end before it is stored. A `.tar.bz2` may unpack to
  1 GiB (about a minute of one core); store a larger package as `.conda`.
- `anaconda upload` is not supported.

**Group.** Packages come from the first member that has the name, with all
versions, as under conda's strict channel priority. Hosted members come
first, and a name a hosted member has or has claimed, or that `exclusive`
matches, is never taken from a proxy. A member that has a package and
refuses it is not passed over. An index request fails while any member fails.

`make e2e` creates environments from all three types with micromamba when it
is on PATH (`STOWHOUSE_REQUIRE_MICROMAMBA=1` makes its absence a failure);
`make tools-conda` installs the pinned one, as CI does.

## RubyGems repositories

`format: rubygems` serves gems to Bundler and `gem` (ADR 0100): the compact
index (`versions`, `info/<gem>`, `names`), the gems, and the marshalled
indexes that `gem list`, `search`, `outdated` and `update` still read.

```yaml
repositories:
  - name: rubygems
    format: rubygems
    type: proxy
    upstream:
      url: "https://rubygems.org"   # the default
    policy: [osv-malicious, min-age]
  - name: gems-internal
    format: rubygems
    type: hosted
  - name: gems
    format: rubygems
    type: group
    group:
      members: [gems-internal, rubygems]
      writable_member: gems-internal
      exclusive: ["acme-*"]
```

For Bundler, make the repository the mirror of rubygems.org. `Gemfile` and
`Gemfile.lock` stay as they are, without the server's name or the token:

```sh
bundle config set --global mirror.https://rubygems.org https://stowhouse.example.com/repository/gems
bundle config set --global https://stowhouse.example.com/repository/gems "token:$STOWHOUSE_TOKEN"
```

`gem` takes the token in the source's URL only, and keeps it in `~/.gemrc`:

```sh
gem sources --add "https://token:${STOWHOUSE_TOKEN}@stowhouse.example.com/repository/gems/" --remove https://rubygems.org/
```

**Policy.** A version is one gem file, written `<version>` or
`<version>-<platform>`: approve `1.18.0-x86_64-linux-gnu` of `nokogiri`, for
example. Ranges in `package-list` and OSV's advisories compare the version
without its platform.

- Refused versions are not in `info/<gem>`, from which Bundler and
  `gem install` choose, so they take the newest one that is allowed. A gem
  asked for by URL is a 403 with the reason.
- `versions`, `names` and the marshalled indexes leave out what
  `package-list`, `osv-malicious`, `osv-vulnerability` and
  `dependency-confusion` refuse. **They still list what other rules refuse**,
  `min-age` and `licence` among them: `gem outdated` may show such a version, and
  `gem update` then finds nothing to update. `bundle update` and
  `gem install <name>` take the newest version that is allowed.
- `min-age` counts from the index's `created_at`, which rubygems.org writes
  for every version. For a server that does not, it counts from the first time
  this repository saw the version, so that a new proxy refuses them all until the age has
  passed.
- `licence` reads the gemspec in the gem, so a version is refused when it
  is downloaded, not left out of the index. Many old gems state no licence:
  see `on_unknown`.
- `provenance` and `signature` find no evidence and refuse every gem.
- While an OSV rule has no data yet and fails closed, the indexes are a 503
  with `Retry-After`.
- After you tighten `min-age` or another rule that `versions` does not show, a
  client may keep choosing a version from its own cache, and get a 403.
  Delete `~/.bundle/cache/compact_index` there.

**Proxy**

- Every gem is checked against the SHA-256 in the index. A mismatch is a 502,
  audited under the rule `rubygems:checksum`. A yanked gem is a 404, also when
  it is cached.
- **Memory and disk.** With rubygems.org (200,000 gems, 25 MB) the first
  `versions` takes some seconds, those after it milliseconds. The marshalled
  indexes are made when the first client asks for one, and took the process
  to about 500 MB for a few seconds. The temporary directory (`TMPDIR`) needs about 40 MB for each
  proxy and 65 MB for each group with one, and up to twice that while a newer
  index is made. The files have no name and are gone when the process ends.
- Bounds: 256 MiB for `versions`, 64 MiB for an info file, 1 MiB for a gemspec.

**Hosted**

```sh
gem build acme-lib.gemspec
GEM_HOST_API_KEY="$STOWHOUSE_TOKEN" gem push acme-lib-1.0.gem --host https://stowhouse.example.com/repository/gems-internal
GEM_HOST_API_KEY="$STOWHOUSE_TOKEN" gem yank acme-lib -v 1.0 --host https://stowhouse.example.com/repository/gems-internal
```

- `gem signin` is not supported: the API key is the token. Set
  `metadata["allowed_push_host"]` in the gemspec, so that `gem push` refuses
  to send an internal gem to rubygems.org.
- `gem yank` deletes the version and its file, and needs the `delete` scope.
  Unlike on rubygems.org, a lockfile that names it no longer installs.
- A version is published once, and `1.0` is `1.0.0`: the second is a 409.
  `hosted.deployment: allow_redeploy` replaces the same version.
- `PUT` of a gem to `gems/<file>.gem` works too, and is the way for a very old
  gem, whose gemspec is not its first file.

**Group.** A gem comes from the first member that has it, with all versions.
Hosted members come first, and a name a hosted member has or has claimed, or
that `exclusive` matches, is never taken from a proxy. A member that has a gem
and refuses it is not passed over. An index request fails while any member
fails. After a publish each client fetches `versions` whole once, 25 MB with rubygems.org behind the group.

`make e2e` runs `bundle install` and `update`, and gem's `install`, `push`,
`yank`, `list` and `update`, when they are on PATH (`STOWHOUSE_REQUIRE_RUBY=1`
makes their absence a failure).

## Terraform and OpenTofu

`format: terraform` is a registry of providers and modules for Terraform and
OpenTofu (ADR 0097). A proxy serves the providers of one registry, a hosted
repository your own providers and modules, and a group both. It is not the
provider that manages stowhouse.

```yaml
server:
  base_url: "https://stowhouse.example.com"
  terraform_repository: tf          # optional: see "By this host's name"
auth:
  download_links:
    key_file: /etc/stowhouse/links/key   # openssl rand -base64 48, from a Secret
repositories:
  - name: tf-public
    format: terraform
    type: proxy
    upstream:
      url: "https://registry.terraform.io"      # or https://registry.opentofu.org
      artifact_hosts: [releases.hashicorp.com, github.com, release-assets.githubusercontent.com]
    policy: [package-list]
  - name: tf-internal
    format: terraform
    type: hosted
    terraform:
      signing_key_env: STOWHOUSE_TERRAFORM_KEY  # an armored OpenPGP secret key
  - name: tf
    format: terraform
    type: group
    group:
      members: [tf-internal, tf-public]
      writable_member: tf-internal
      exclusive: ["acme/**"]
```

The registry decides where files are, so the `artifact_hosts` above are a start
and not a complete list. When a provider is on a host that they do not name,
the answer is a 502 and the log line `terraform: provider on a host that is not
allowed` has the host.

**https is required.** The clients take a mirror and a registry over https
only: use `server.tls` or a proxy in front.

**The network mirror** leaves source addresses as they are:

```hcl
# ~/.terraformrc or ~/.tofurc
provider_installation {
  network_mirror {
    url = "https://stowhouse.example.com/repository/tf/"
  }
}
credentials "stowhouse.example.com" {
  token = "<YOUR_TOKEN>"
}
```

With no `direct` block nothing is installed past stowhouse. The token can also
be in `TF_TOKEN_stowhouse_example_com` (a `-` in the host is written `__`). A
proxy mirrors the host name of `upstream.url`; set `terraform.hostname` when
source addresses have another one, as with a stowhouse behind a stowhouse. A
lock file gets the checksums of the current platform only; for others:

```sh
terraform providers lock -net-mirror=https://stowhouse.example.com/repository/tf/ \
  -platform=linux_amd64 -platform=darwin_arm64
```

**By this host's name.** `stowhouse.example.com/acme/web` as a provider's
source, or `stowhouse.example.com/acme/network/aws` as a module's, works for
the one repository that `server.terraform_repository` names. The document that
clients look for, `/.well-known/terraform.json`, is given only to those who may
read that repository. For another repository, or without the setting, name the
services on the client:

```hcl
host "stowhouse.example.com" {
  services = {
    "modules.v1"   = "https://stowhouse.example.com/repository/tf-internal/v1/modules/"
    "providers.v1" = "https://stowhouse.example.com/repository/tf-internal/v1/providers/"
  }
}
```

**Downloads carry no token.** Both clients ask for versions with the token and
then download without it. `auth.download_links.key_file` makes stowhouse put a
signed permission in the links it gives to a client that may read: good for one
file, for ten minutes, and audited as the client's own download. The file holds
at least 32 random bytes and is the same on every replica; restart to change
it. A link can be used by whoever reads it in those minutes, and survives a
revoked token by as long. Stowhouse logs no query strings; keep them out of
your proxy's log too. Without the setting, a repository that needs a token
fails with 401 at the download, except for Terraform's mirror and modules when
`~/.netrc` has the token as well (`machine stowhouse.example.com login token
password <YOUR_TOKEN>`; with the port if there is one). A repository with
anonymous read needs neither.

**Policy.** Coordinates are `terraform:hashicorp/aws@5.80.0`, and
`terraform:acme/network/aws@1.0.0` for a module, in lowercase.

- `osv-malicious` and `osv-vulnerability` are refused by config validation: OSV
  has no data for providers. Use `package-list` and `min-age`.
- `min-age` counts from the first time this repository saw the version, since
  registries give no date. A new proxy with it lists nothing at first: start
  with `dry_run: true` for that long, or approve what you need.
- `licence` finds none stated, so `on_unknown` decides. `provenance` and
  `signature` find no evidence and refuse every version.

**Proxy**

- The list of checksums must be signed by a key the registry names, and the zip
  must be the one it lists. Otherwise the answer is a 502, audited under
  `terraform:signature` or `terraform:digest`. A registry that names no key is
  accepted; the checksums must agree all the same.
- SHA-1 signatures, DSA keys and RSA keys under 2048 bits are refused.
- **Modules are not proxied**: most are git repositories, which stowhouse does
  not fetch. Modules of the public registry are asked from there directly,
  unless a `host` block says otherwise; upload those you want to control.

**Hosted**

```sh
printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- \
  -T terraform-provider-web_1.0.0_linux_amd64.zip https://stowhouse.example.com/repository/tf-internal/v1/providers/acme/web/1.0.0/
tar -czf module.tar.gz -C modules/network .
printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- \
  -T module.tar.gz https://stowhouse.example.com/repository/tf-internal/v1/modules/acme/network/aws/1.0.0/
```

- A provider's zips are uploaded one for each platform, named
  `terraform-provider-<type>_<version>_<os>_<arch>.zip`. Stowhouse makes the
  list of checksums and signs it with the key; your own `SHA256SUMS` is not
  taken. Without a key the providers are installed through the network mirror
  only.
- Changing the key changes who clients say the provider is signed by, not what
  is in their lock files.
- A module is one `.tar.gz` or `.zip` with its files at the root, not in a
  directory.
- A file is published once; `hosted.deployment: allow_redeploy` replaces it,
  and then fails every client that has the old one in its lock file.
- `DELETE` of a file's path removes it, and the version with its last file.

**Group.** A provider or module comes from the first member that has the name,
with all its versions. Hosted members come first, and a name one of them has or
has claimed, or that `exclusive` matches, is never taken from a proxy. Of
several proxies the first that has the name answers for it alone. While one
does not answer, later ones are not asked, since the same name can be another
program there: list the registry you use most first, or use the network mirror,
whose paths name the registry.

`make e2e` runs `init` with `terraform` and `tofu` when they are on PATH
(`STOWHOUSE_REQUIRE_TERRAFORM_REGISTRY=1` makes the absence of both a failure).

## Composer (PHP)

`format: composer` is a repository for Composer 2 (ADR 0102): `packages.json`,
`p2/` metadata and the packages' zips.

```yaml
repositories:
  - name: packagist
    format: composer
    type: proxy
    upstream:
      url: "https://repo.packagist.org"   # the default; not https://packagist.org
    policy: [osv-malicious, min-age]
  - name: php-internal
    format: composer
    type: hosted
  - name: php
    format: composer
    type: group
    group:
      members: [php-internal, packagist]
      writable_member: php-internal
      exclusive: ["acme/*"]
```

In the project's `composer.json`, or in `config.json` in Composer's home for
every project of a user:

```json
{
  "repositories": [
    {"type": "composer", "url": "https://stowhouse.example.com/repository/php"},
    {"packagist.org": false}
  ]
}
```

and the token in `auth.json` in Composer's home (or in `COMPOSER_AUTH`), for
the metadata and the zips:

```json
{"http-basic": {"stowhouse.example.com": {"username": "token", "password": "<YOUR_TOKEN>"}}}
```

`{"bearer": {"stowhouse.example.com": "<YOUR_TOKEN>"}}` works too. Composer
refuses `http://` unless `secure-http` is `false`.

**Two ways past stowhouse, to close first:**

- Composer adds packagist.org by itself. Without `{"packagist.org": false}` it
  asks there for each package that stowhouse does not have.
- A `composer.lock` written before has GitHub's URLs, and `composer install`
  follows them. Run `composer update --lock` once: it changes the URLs and keeps
  the versions, and fails when policy refuses one of them. Then look for
  `api.github.com` in the file. In CI, block GitHub for the build if you can.

**Policy.** Coordinates are `composer:symfony/console@v7.2.0`, the version as
`composer.lock` spells it, and for a proxied branch
`composer:acme/web@dev-main#<commit>`: every commit is judged on its own.

- `osv-malicious` and `osv-vulnerability` use OSV's `Packagist` data.
- `min-age` counts from `published-time`, when Packagist first saw the version.
  A repository that does not state it has only `time`, the date of the commit,
  which its author can set: the rule then counts from the later of that and the
  first time this repository saw the version.
- `licence` reads the metadata's; several are a choice (`MIT OR GPL-2.0-only`).
- A branch without a number (`dev-main`) has no place among versions. A
  `package-list` entry with `versions` refuses it, and the OSV rules follow
  their `on_error` when an advisory has a range for the package. Leave
  `versions` out to decide about a branch by name.
- `replace` and `provide` entries with an internal name (the
  dependency-confusion rule's, or a group's `exclusive`) are removed from
  public packages, so none of them can stand in for yours.
- `provenance` and `signature` find no evidence and refuse every version.

**Proxy**

- Packagist lists zips that GitHub makes on request, without a checksum. The
  commit that GitHub writes in the zip must be the listed one, and an upstream
  that does state a `shasum` is held to it. Otherwise the answer is a 502,
  audited under `composer:reference` or `composer:digest`.
- **The first download pins a release to its commit.** When its tag is moved
  later, the new commit is a 502 under `composer:reference`, and lock files with
  the old one keep working. Look at what changed before you go on: the new
  commit is taken only after retention has removed the cached one.
- Git sources are removed from all versions, so `--prefer-source` installs the
  zip. A version without a zip is left out; the log line `composer: versions
  left out` counts these and versions with unusable metadata.
- Zips on another host than those in `upstream.artifact_hosts` (default for
  Packagist: `api.github.com`, `codeload.github.com`, `packagist.org`) are a 502
  that names the host, for example `gitlab.com`. A zip may have 500 MiB unless
  `upstream.max_artifact_bytes` says otherwise.
- A lock file with a branch's commit works while that zip is cached. After the
  branch has moved, a commit that was never downloaded here is a 404: run
  `composer update` for the package.
- `composer audit` asks the upstream through stowhouse, without the names that
  are internal or excluded. The log line `composer: names held back from an
  audit` counts those; Composer does not show it.

**Hosted**

```sh
composer archive --format=zip --file=package
printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- \
  -T package.zip https://stowhouse.example.com/repository/php-internal/dists/acme/web/1.4.0.zip
```

- `composer.json` is at the zip's root or in its single top directory. Its name
  must be the path's. The version is the path's; with
  `dists/acme/web.zip` it is taken from `composer.json`.
- A version is published once, and `1.4` and `v1.4.0` are one version.
  `hosted.deployment: allow_redeploy` replaces it, and then fails every client
  that has the old one in its lock file. A branch (`dev-main.zip`) needs it to
  be uploaded twice. Branches cannot be promoted.
- `DELETE` of a zip's path removes the version.

**Group.** A package comes from the first member that has its name, with all its
versions. Hosted members come first, and a name one of them has or has claimed,
or that `exclusive` matches, is never taken from a proxy. Of several proxies the
first that has the name answers for it alone. While one does not answer, later
ones are not asked, since the same name can be another package there: list the
repository you use most first.

`make e2e` runs `composer` when it is on PATH (`STOWHOUSE_REQUIRE_COMPOSER=1`
makes its absence a failure).

## Conan (C/C++)

`format: conan` is a remote for Conan 2 (ADR 0110). Conan 1 clients cannot use
it.

```yaml
repositories:
  - name: conancenter
    format: conan
    type: proxy
    upstream:
      url: "https://center2.conan.io"   # the default
    policy: [min-age]
  - name: conan-internal
    format: conan
    type: hosted
  - name: conan
    format: conan
    type: group
    group:
      members: [conan-internal, conancenter]
      writable_member: conan-internal
      exclusive: ["**/acme-*"]
```

```sh
conan remote add stowhouse https://stowhouse.example.com/repository/conan --index 0
conan remote disable conancenter
CONAN_LOGIN_USERNAME=token CONAN_PASSWORD="$STOWHOUSE_TOKEN" conan remote auth stowhouse --force
conan install --requires 'zlib/[>=1.3]'
```

`conan remote login stowhouse token -p "$STOWHOUSE_TOKEN"` works too, and shows
the token to every user of the machine who can list processes. Conan keeps the
token in its home (`~/.conan2`). In CI, set the two variables for the job.

**Ways past stowhouse, to close first.** Without `conan remote disable
conancenter` Conan asks ConanCenter for what stowhouse does not have. And a
recipe that is built downloads its sources itself, from GitHub and elsewhere:
`conan install` without `--build` does not, and fails when there is no binary.

**Policy.** Coordinates are `conan:zlib@1.3.1#<recipe revision>`. A recipe with
a user and channel is another package: `zlib/1.3.1@acme/stable` is
`conan:acme/stable/zlib@1.3.1#...`, with `_` for the one that is missing. Token
`paths`, `upstream` patterns and `exclusive` match that name, so a pattern
`acme-*` does not match recipes with a user and channel; `**/acme-*` matches
both.

- Each recipe revision is judged on its own. A `package-list`
  range covers all revisions of a version. An approval for `1.3.1#<revision>`
  covers one; an approval for `1.3.1` covers all, also those to come, and so
  works only for the rules that an approval without a version works for.
- `min-age` counts from the upload of the revision. A binary that was added
  later counts from its own upload: it is a 404 until it is old enough, and
  Conan says `Missing binary`.
- `osv-malicious` and `osv-vulnerability` are a configuration error here: OSV
  has no data for Conan. Use `package-list` for what you know to be bad, and
  SBOMs for vulnerabilities.
- `licence` reads `license` in `conanfile.py` when it is a plain string or a
  list of them. The recipe is not run, so a computed licence is unknown.
- A version range takes the newest version that is allowed. `conan search 'z*'`
  and `conan list` of binaries can show some that an install then refuses.

**Proxy**

- Every file is checked against the recipe's or the binary's
  `conanmanifest.txt`, and that against the revision, before it is cached. A
  mismatch is a 502, audited under `conan:manifest`; Conan shows only the
  status, the reason is in the audit log. The checksums are MD5s;
  what that is worth is in the ADR.
- Revisions are cached for good. A lock file with a revision that the upstream
  has removed works while it is cached.
- If downloads fail with a 502 that names another host, the upstream redirects
  to it: add it to `upstream.artifact_hosts`. A file may have 5 GiB unless
  `upstream.max_artifact_bytes` says otherwise.
- Files in `metadata/` are passed on without a check.

**Hosted**

```sh
conan create . && conan upload 'mylib/1.0' --remote conan-internal --confirm
conan remove 'mylib/1.0#<revision>' --remote conan-internal --confirm
```

- A revision appears when its manifest has arrived, which Conan uploads last. An
  upload that stops before is forgotten after 24 hours; run it again.
- Revisions never change, also with `allow_redeploy`, which only lets files in
  `metadata/` be replaced. Uploading the same revision again is accepted.
- A version in the UI, in retention and in promotions is a recipe revision with
  all its binaries. `conan remove 'mylib/1.0:*'` removes binaries alone.
- `conan remove` needs a token with `delete`.

**Group.** A recipe comes from the first member that has it, hosted members
first. A name one of them has or has claimed, or that `exclusive` matches, is
never taken from a proxy, in any version. A search needs the answer of every
member, and one with a wildcard in the name (`acme*`) is sent to the upstreams as
it was typed.

`make e2e` runs `conan` when it is on PATH (`STOWHOUSE_REQUIRE_CONAN=1` makes
its absence a failure).

## Alpine apk repositories

`format: apk` serves Alpine packages to `apk` (ADR 0118), from apk-tools 2.7
on (Alpine 3.6) and with apk-tools 3.

```yaml
repositories:
  - name: alpine-cdn
    format: apk
    type: proxy
    upstream:
      url: "https://dl-cdn.alpinelinux.org/alpine"
    apk:
      key_files:
        - /etc/stowhouse/alpine/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub
      signing_key_env: STOWHOUSE_APK_SIGNING_KEY
    policy: [min-age]
  - name: alpine-internal
    format: apk
    type: hosted
    apk: {signing_key_env: STOWHOUSE_APK_SIGNING_KEY}
  - name: alpine
    format: apk
    type: group
    apk: {signing_key_env: STOWHOUSE_APK_SIGNING_KEY}
    group:
      members: [alpine-internal, alpine-cdn]
      writable_member: alpine-internal
      exclusive: ["acme-*"]
```

**Keys.** There are two kinds, and they are not to be mixed up:

- `key_files` (or `keys`, inline): the public keys the upstream signs with. Take
  them from `/etc/apk/keys` and `/usr/share/apk/keys` of an Alpine image you
  trust, for every architecture you serve. An index that none of them signed is
  a 502.
- The signing key is yours. The proxy leaves refused packages out of the index,
  so it has to sign it again. Make one, RSA with 2048 to 8192 bits and no
  passphrase, and give it to every replica in the variable:

  ```sh
  openssl genrsa -out apk.rsa 4096
  ```

  To replace it, see [Replacing a signing key](#replacing-a-signing-key).

**Clients.** `apk` adds the architecture to the address. For a proxy or a group,
what follows the repository's name is the upstream's path:

```sh
cat > /etc/apk/repositories <<'X'
https://stowhouse.example.com/repository/alpine/v3.22/main
https://stowhouse.example.com/repository/alpine/v3.22/community
X
echo "machine stowhouse.example.com login token password $STOWHOUSE_TOKEN" > ~/.netrc
chmod 600 ~/.netrc
```

The public half of the signing key goes into `/etc/apk/keys` under the name it
is served by, or apk says `UNTRUSTED signature`:

```sh
for key in $(printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- https://stowhouse.example.com/repository/alpine/keys/); do
  printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- -o "/etc/apk/keys/$key" "https://stowhouse.example.com/repository/alpine/keys/$key"
done
```

An Alpine image has no curl: fetch the key outside and `COPY` it into the image.
In a Dockerfile, mount the credentials for the step that needs them:
`RUN --mount=type=secret,id=netrc,target=/root/.netrc apk add ...`.

**Policy.** Coordinates are `apk:zlib@1.3.1-r2.x86_64`.

- A refused package is not in the index, so apk takes another or says
  `unable to select packages`. The audit log has the rule.
- **`min-age`** counts from the build time in the index or from when this proxy
  first saw the version, whichever is later. An Alpine index has only the newest
  version of a package: **while an update is held back, the package is missing
  and cannot be installed**. With a new proxy that is all of them. Start with the
  rule in `dry_run`, keep the age short, or approve what cannot wait.
- `package-list` ranges use apk's order and cover every architecture:
  `versions: ["<3.5.1-r0"]`.
- `osv-malicious` and `osv-vulnerability` are a configuration error: OSV's data
  for Alpine is by branch and source package. Use SBOMs for vulnerabilities.
- `dependency-confusion` also refuses a package that `provides` one of your
  names, under `apk:provides`.
- `licence` reads the licence in the index, an SPDX expression in Alpine's.

**Proxy**

- A package is checked against the index and against the hash of its files
  before it is cached. A mismatch is a 502, audited under `apk:checksum`.
- `filter_index: false` passes the upstream's index through with its own
  signature. Clients need no new key and no signing key is configured, but apk
  fails with a 403 where a package is refused.
- Memory: about 20 MB for each directory in use, 16 at most
  (`edge/community` is the largest).
- `v3` at the start of a line in `/etc/apk/repositories` asks for
  `Packages.adb`, which stowhouse does not have: that is a 404.

**Hosted**

```sh
printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- \
  -T web-1.0-r0.apk https://stowhouse.example.com/repository/alpine-internal/x86_64/
```

- The path's architecture must be the package's. A `noarch` package at
  `noarch/` is in the index of every architecture; it can be uploaded to one of
  them as well, and is then in that alone.
- 409 if the file exists, unless `hosted.deployment: allow_redeploy`. 400 for
  what is no usable v2 package, or not what its name says.
- The package's own signature is kept and not looked at: apk trusts the index.
- One repository is one Alpine repository. Make one for each branch you build
  for.
- `DELETE` of the path needs a token with `delete`.

**Group.** Hosted packages are in the index of every directory, `v3.22/main` and
`v3.22/community` alike. A name one of the hosted members has or has claimed, or
that `exclusive` matches, is never taken from a proxy, and neither is a package
that `provides` such a name. If a member does not answer, neither does the
group. Writes go to `writable_member`, at `<arch>/<file>`.

`make e2e` runs `apk` when it is on PATH (`make tools-apk` installs it on Linux, as
CI does;
`STOWHOUSE_REQUIRE_APK=1` makes its absence a failure).

## Hugging Face repositories

`format: huggingface` serves models and datasets of the Hugging Face Hub to
`huggingface_hub`, the `hf` command, `transformers` and `datasets`
([ADR 0147](adr/0147-hugging-face-repositories.md)).

```yaml
repositories:
  - name: huggingface
    format: huggingface
    type: proxy
    upstream:
      url: "https://huggingface.co"      # the default
      timeout: 30m
      # auth: {type: bearer, token_env: HF_UPSTREAM_TOKEN}   # gated and private models
    huggingface:
      refuse_files: ["**/*.bin", "**/*.pkl", "**/*.pt", "**/*.pth", "**/*.ckpt"]
    policy: [min-age]
  - name: models-internal
    format: huggingface
    type: hosted
  - name: models
    format: huggingface
    type: group
    group: {members: [models-internal, huggingface], writable_member: models-internal}
```

Clients:

```sh
export HF_ENDPOINT=https://stowhouse.example.com/repository/models
export HF_TOKEN="$STOWHOUSE_TOKEN"
hf download google-bert/bert-base-uncased
```

**Proxy.**

- A revision (`main`, a tag) is resolved to a commit and looked up again after
  `upstream.metadata_ttl`; while the Hub is down the last answer is served for
  `upstream.max_stale`. What a commit holds is cached for good, so a client
  that pins a commit, or already resolved one, needs no upstream.
- A file is fetched once, checked against the SHA-256 (a file the Hub keeps in
  LFS) or the git blob id the Hub states, and cached under the commit. Content
  that does not match is refused and audited under the rule name
  `huggingface:integrity`.
- The Hub redirects large files to a CDN. The redirect is followed only to a
  host in `upstream.artifact_hosts`; for `huggingface.co` the default list is
  the Hub's CDN hosts. If a download fails with an error that names a host
  that is not allowed, add the host. `upstream.max_artifact_bytes` is 50 GiB by
  default for this format; raise `upstream.timeout` for large weights.
- The package of a rule is `<organization>/<model>`, or
  `datasets/<organization>/<name>`; the version is the commit.
- `min-age` counts from the later of the commit's date and the time this
  repository first saw the commit: a commit's date is its author's to set. A
  model you start using through stowhouse is therefore held for the whole age
  once; a policy approval lets a commit you trust through earlier.
- A `licence` rule reads the model card's `license`. The Hub's identifiers are
  SPDX in lower case where SPDX has one (`apache-2.0`, `mit`); others
  (`openrail`, `llama3`) are allowed only by an allow list that names them.
- OSV rules are refused: no open source of malicious-model records exists, and
  stowhouse does not read the Hub's own scan results.
- A refusal by policy is a 403 that `huggingface_hub` reports as
  `GatedRepoError`, with the rule's reason in the message.

**`huggingface.refuse_files`** refuses files by their path in the model, in the
pattern syntax of a token's `paths` (`**/*.bin` matches at any depth). A refused
file is answered 403 (audited as `huggingface:file`) and left out of the file
listings, so `snapshot_download` skips it. The list above refuses the pickle
formats, which run code when loaded; it is a rule on names and does not look
inside a file. A model that ships only pickle weights then has no weights:
`from_pretrained` fails with a message about a missing file. A hosted
repository with the setting does not accept such a file either.

**Hosted.** A file is published by `PUT`:

```sh
printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- \
  -T README.md https://stowhouse.example.com/repository/models-internal/acme/classifier/resolve/main/README.md
printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- \
  -T model.safetensors https://stowhouse.example.com/repository/models-internal/acme/classifier/resolve/main/model.safetensors
```

- `hf upload`, `HfApi.upload_file` and `git push` do not work: the Hub's commit
  API is not served. Current clients upload through Xet, which stowhouse does
  not speak.
- A dataset is at `datasets/<organization>/<name>/resolve/<revision>/<path>`.
- A revision is a name (`main`, `v1.0`; not 40 hex digits). Clients see a
  commit id that is a digest of the revision's files: it changes with every
  upload, and there is no history. To pin, publish to a revision name you do
  not write to again, and download with `--revision`.
- The licence a revision is judged by is the `license` in the front matter of
  its `README.md`. Where a licence rule denies an unknown licence, upload the
  `README.md` first.
- 409 if the file exists, unless `hosted.deployment: allow_redeploy`.
  `X-Checksum-Sha256` is checked when sent. `hosted.max_upload_bytes` is
  10 GiB by default for this format; a reverse proxy in front must allow the
  body. `DELETE` of the path needs a token with `delete`.
- A token's `paths` match the name: `acme/*`, `datasets/acme/*`.

**Group.** A hosted member is asked first. A name published to a hosted member
is never taken from a proxy, also after it was deleted, and whatever its
revisions are called: without a `main`, the group answers 404 for `main`. Of
the proxies, the first that has a name answers for it alone: a file or revision
it lacks is a 404, not a later proxy's. While a proxy does not answer, a later
one is not asked, since nobody can tell whether the first has the name.

**Content inspection** (`inspect.enabled`) reads hosted files like those of any
hosted repository, up to `inspect.max_artifact_bytes` (4 GiB by default; larger
files are recorded as skipped). It does not read a proxy's cache and does not
understand pickle.

`make e2e` runs `huggingface_hub` from a venv it makes with `uv`
(`STOWHOUSE_REQUIRE_HF=1` makes the absence of uv or of the package index a
failure).

## Git LFS repositories

`format: gitlfs` is a Git LFS server for the large files of Git repositories
kept elsewhere ([ADR 0148](adr/0148-git-lfs-repositories.md)). Hosted only.

```yaml
repositories:
  - name: lfs
    format: gitlfs
    type: hosted
    # quota: {max_bytes: 536870912000}
```

In the Git repository:

```sh
git config -f .lfsconfig lfs.url https://stowhouse.example.com/repository/lfs/acme/app
git add .lfsconfig
git lfs track '*.psd'
git lfs push --all origin    # objects that exist already
```

- `acme/app` is the project: a path of your choice, one to eight segments of
  letters, digits, `.`, `_` and `-`. A token's `paths` match it (`acme/*`).
  The endpoint git-lfs derives from a remote, `<project>.git/info/lfs`, names
  the same project.
- git asks for a user name and a password: any user name, and the token as the
  password. Use a credential helper (`git config credential.helper`). Reading
  takes the `read` scope, pushing and locking `write`.
- The batch API with the `basic` transfer adapter is served. An object is
  uploaded in one request and stored only if its SHA-256 is its OID.
  `hosted.max_upload_bytes` (10 GiB by default for this format) bounds one
  object, and a reverse proxy in front must allow the body.
- A project serves only the objects uploaded to it. The same object in two
  projects is stored once and counted in each.
- File locking works: `git lfs lock`, `git lfs locks`, `git lfs unlock`. The
  owner of a lock is the token's name. `git lfs unlock --force` on another's
  lock needs a token with `delete`. Locks are advisory, as everywhere.
- Policy rules are refused: an object has no version, date or licence.
- Quotas count objects by project (the namespace is the project's first
  segment). An upload over a quota is refused with 507 before anything is
  sent.
- **Retention**: only `unused_for` is accepted, and it removes an object nobody
  downloaded for that long, whether or not an old commit still names it.
  stowhouse does not see the Git repository. Leave retention off unless that
  loss is acceptable; with the trash on, a removed object can be restored for
  the trash's retention.
- Objects are in bundles and replicated like any hosted file. Locks are not:
  they belong to the installation they were taken on.
- The LFS API has no delete. Remove an object as a version of its project, in
  the web UI or with the admin API; the blob is collected when no project has
  it.

`make e2e` runs `git` and `git-lfs` when both are on PATH
(`STOWHOUSE_REQUIRE_GITLFS=1` makes their absence a failure).
## Pub repositories (Dart and Flutter)

`format: pub` serves Dart and Flutter packages to `dart pub` and `flutter pub`
(ADR 0150): the hosted pub repository specification, version 2.

```yaml
repositories:
  - name: pub-dev
    format: pub
    type: proxy
    upstream:
      url: "https://pub.dev"   # the default
    policy: [osv-malicious, min-age]
  - name: dart-internal
    format: pub
    type: hosted
  - name: dart
    format: pub
    type: group
    group:
      members: [dart-internal, pub-dev]
      writable_member: dart-internal
      exclusive: ["corp_*"]
```

**Clients.** Name the repository in the environment and add the token once:

```sh
export PUB_HOSTED_URL=https://stowhouse.example.com/repository/dart
dart pub token add https://stowhouse.example.com/repository/dart --env-var STOWHOUSE_TOKEN
dart pub get
```

`flutter pub` reads the same variable and the same token store. With
`--env-var` pub stores the variable's name and reads the token from it at each
run; without it pub asks for the token and stores it in `pub-tokens.json`. pub
sends a token only over https, or to localhost.

**Two ways past stowhouse, to close first:**

- A `pubspec.lock` written before names `https://pub.dev` for each package,
  and `pub get` keeps to it. Delete the lock file once, or run
  `dart pub upgrade`, and look for `pub.dev` in the new one.
- A dependency with `hosted: <url>` in a pubspec goes to that URL, whatever
  `PUB_HOSTED_URL` says.

**Policy.** Coordinates are `pub:http@1.2.0`.

- A refused version is not in the list of versions, so pub resolves another or
  says that version solving failed; the audit log has the reason. A direct
  request for a refused archive is a 403 with the reason.
- `osv-malicious` and `osv-vulnerability` use OSV's `Pub` data. Add `Pub` to
  `osv.ecosystems` when that is set.
- `min-age` uses the `published` time of the upstream's list. A version
  without one is as old as the time it was first seen here.
- **The licence is unknown.** A pubspec names no licence, and stowhouse does
  not match the text of a `LICENSE` file. A `license` rule treats every pub
  package as it treats an unknown licence.
- `package-list` and `upstream.include`/`exclude` match the package name.
  Ranges are SemVer.
- A proxy passes on what the upstream says of retracted versions and
  discontinued packages, and its security advisories, which `dart pub get`
  prints.

**What a proxy verifies.** An archive must have the SHA-256 the upstream's
list states (`archive_sha256`). A mismatch is a 502, audited under
`pub:checksum`, and nothing is cached. An upstream that states none is taken
at its word. A cached archive is not fetched again.

**Publishing.** In the package's `pubspec.yaml`:

```yaml
publish_to: https://stowhouse.example.com/repository/dart-internal
```

then `dart pub publish`, with a token that has the `read` and `write` scopes.
The URL of a group with a `writable_member` works too. Without the client:

```sh
curl -fsS -H "Authorization: Bearer $STOWHOUSE_TOKEN" -T corp_web-1.0.0.tar.gz \
  https://stowhouse.example.com/repository/dart-internal/packages/corp_web/versions/1.0.0.tar.gz
```

- The archive must be a gzipped tar with a `pubspec.yaml` at its root that has
  the name and version, without links, at most 256 MiB unpacked.
- A version is published once. A version is deleted in the web UI or with
  the admin API; there is no retraction and no way to mark a
  package discontinued.
- A token restricted to some package names is checked once the pubspec was
  read: the name is nowhere else.

**Limits.** `pubspec.lock` is not read by the lock file check. Content
inspection does not open these archives. The sandbox set-up writes nothing for
dart. `make e2e` runs `dart` when it is on PATH (`make tools-dart` installs
the pinned SDK) and fails without it under `STOWHOUSE_REQUIRE_DART=1`.

## Ansible Galaxy collections

`format: ansible` serves collections to `ansible-galaxy collection install`
and takes them from `ansible-galaxy collection publish`, through the Galaxy v3
API ([ADR 0153](adr/0153-ansible-galaxy-collections.md)). It is tested with
`ansible-galaxy` of ansible-core 2.22 against a stand-in for Galaxy;
galaxy.ansible.com itself could not be reached where it was built. Roles
(`ansible-galaxy role install`) are not served.

```yaml
repositories:
  - name: galaxy
    format: ansible
    type: proxy              # upstream.url defaults to https://galaxy.ansible.com
    policy: [min-age, licences]
  - name: collections-internal
    format: ansible
    type: hosted
  - name: collections
    format: ansible
    type: group
    group:
      members: [collections-internal, galaxy]
      writable_member: collections-internal
      exclusive: ["corp.*"]
```

**Clients.** One Galaxy server, the repository's URL with a trailing slash:

```ini
# ansible.cfg
[galaxy]
server_list = stowhouse

[galaxy_server.stowhouse]
url = https://stowhouse.example.com/repository/collections/
```

```sh
export ANSIBLE_GALAXY_SERVER_STOWHOUSE_TOKEN="$STOWHOUSE_TOKEN"
ansible-galaxy collection install community.general
```

`token = ...` in the server's section does the same as the variable.
`server_list` names this server only, so nothing is fetched from
galaxy.ansible.com directly. The client sends `Authorization: Token <token>`,
which these repositories read as the stowhouse token; Bearer and Basic work
too. Without anonymous read a request without a token is 401.

**Policy.** Coordinates are `ansible:community.general@9.4.0`.

- The list of a collection's versions leaves out what a rule refuses by name,
  version or age (`created_at` of the upstream), so the client resolves among
  the rest and says a refused pin does not exist. The decision is in the
  audit log.
- The licence is `metadata.license` of the version's document, a list of SPDX
  identifiers. It is known only there, so a licence rule decides when the
  client reads that document or downloads: a 403 whose reason the client
  prints. With `on_unknown: deny`, a collection that states only a
  `license_file` is refused.
- Package lists and `exclusive` patterns match `namespace.name`:
  `community.*`, `corp.tools`. Versions compare as semantic versions.
- OSV has no data for collections: validation refuses an OSV rule on an
  ansible repository. There is no `pkg:ansible/` package URL type; SBOM and
  VEX matching use the generic form.

**Proxy.** The proxy finds the upstream's API from its root, reads all pages
of a collection's version list (at most 200 pages) and each version's document
as clients ask, under `upstream.metadata_ttl`, and serves them from the cache
when the upstream is down. A tarball is fetched from the `download_url` of its
version's document and must have the SHA-256 that document states: a mismatch
is a 502, audited under the rule `ansible:integrity`, and nothing is cached.
The download may be on another host: for galaxy.ansible.com
`upstream.artifact_hosts` defaults to its bucket,
`ansible-galaxy-ng.s3.dualstack.us-east-1.amazonaws.com`. If downloads fail
with a 502 that names a host that is not allowed, add that host to
`upstream.artifact_hosts`. For an Automation Hub or another Galaxy NG, set
`upstream.url` to the URL its `ansible.cfg` entry has and credentials as for
any proxy. Detached signatures the upstream states are passed on, not
verified.

**Publishing.**

```sh
ansible-galaxy collection build
ansible-galaxy collection publish corp-tools-1.4.0.tar.gz
```

with a token that may write. Or without the client:

```sh
curl -fsS -H "Authorization: Bearer $STOWHOUSE_TOKEN" -T corp-tools-1.4.0.tar.gz \
  https://stowhouse.example.com/repository/collections-internal/download/corp-tools-1.4.0.tar.gz
```

- The file must be named `<namespace>-<name>-<version>.tar.gz` and its
  `MANIFEST.json` must name the same collection and version. Namespace and
  name are lowercase letters, digits and `_`; the version is a semantic
  version without `+build`.
- The command waits for an import task: it is answered as completed at once,
  because the upload is stored when its request returns. Galaxy's import
  checks (ansible-lint) are not run.
- A version is published once (409 after that) unless the repository allows
  redeploys. Delete a version with
  `DELETE api/v3/collections/<namespace>/<name>/versions/<version>/` and a
  token that may delete, or in the web UI.
- A hosted repository stores no signatures.

Promotion, bundles, replication, retention, quotas, the trash, search and the
licence report cover these repositories as they do the others. `make e2e` runs
`ansible-galaxy` from a venv that uv makes, and fails without it under
`STOWHOUSE_REQUIRE_ANSIBLE=1` or `STOWHOUSE_REQUIRE_CLIENTS=1`, which CI sets.

## R package repositories (CRAN)

`format: cran` serves R packages in the layout of CRAN, as `install.packages`
and `available.packages` read it
([ADR 0151](adr/0151-cran-repositories.md)). It is tested with requests as R
sends them against a stand-in for a CRAN mirror: neither R nor
cloud.r-project.org could be reached where it was built, so run
`install.packages` against a new repository before relying on it.

```yaml
repositories:
  - name: cran
    format: cran
    type: proxy              # upstream.url defaults to https://cloud.r-project.org
    policy: [min-age]
  - name: r-internal
    format: cran
    type: hosted
  - name: r
    format: cran
    type: group
    group:
      members: [r-internal, cran]
      writable_member: r-internal
      exclusive: ["corp*"]
```

```r
# ~/.Rprofile
local({
  token <- Sys.getenv("STOWHOUSE_TOKEN")
  options(repos = c(CRAN = sprintf("https://stowhouse:%s@stowhouse.example.com/repository/r", token)))
})
```

R sends the user and password of the URL as basic authentication; the
password is the token and the user name is not read. Name this repository
only, so that no package comes from a mirror directly.

**What is served.** `src/contrib/PACKAGES` and `PACKAGES.gz`, the source
packages `src/contrib/<package>_<version>.tar.gz`,
`src/contrib/Archive/<package>/<package>_<version>.tar.gz`, and the same for
binary packages in `bin/windows/contrib/<R x.y>/` (`.zip`),
`bin/macosx/contrib/<R x.y>/` and `bin/macosx/<platform>/contrib/<R x.y>/`
(`.tgz`). `PACKAGES.rds` is answered 404: it is R's serialization of the same
index, which cannot be filtered, and R then reads `PACKAGES.gz`. Anything
else (the web pages of a mirror, `bin/linux`, task views) is 404. An upstream
that serves Linux binaries at `src/contrib` under another root, as Posit
Package Manager does, works when `upstream.url` is that root.

**Policy.** Coordinates are `cran:<package>@<version>`, the name as R spells
it (case matters), for example `cran:data.table@1.15.4`; a binary package has
the coordinates of its source package.

- The index is the upstream's without the packages a rule refuses, written
  anew with the fields R reads (`Package`, `Version`, `Depends`, `Imports`,
  `LinkingTo`, `Suggests`, `Enhances`, `License`, `MD5sum`,
  `NeedsCompilation`, `Built` and a few more). CRAN's index has one version of
  a package: when that one is refused the package is absent, and R does not
  fall back to an older one. Take the older one from `Archive` by URL
  (`remotes::install_version`), which is judged like any download.
- The index states no publish time. `min-age` counts from when this server
  first saw the version in an index.
- The licence is the index's `License`, mapped to SPDX where the name is one
  of R's standard ones: `GPL-2` is `GPL-2.0-only`, `GPL (>= 2)` is
  `GPL-2.0-or-later`, `MIT + file LICENSE` is `MIT`, and alternatives
  (`GPL-2 | GPL-3`) become an `OR`. Any other text (`file LICENSE`) is passed
  as it is, which matches no allow-list. A version from `Archive` has no
  known licence.
- OSV advisories of the ecosystem `CRAN` apply; versions are compared as R
  compares them (`1.0-2` equals `1.0.2`). SBOMs and VEX use `pkg:cran/`.
- A version scheme for `versions:` in a package list is R's: `versions:
  ["<1.2"]`.

**Integrity.** A package file is served only while the upstream's index lists
it, and must have the `MD5sum` the index states: one that does not is a 502,
audited under the rule `cran:integrity`, and is not cached. MD5 is all a CRAN
index has, so it guards against damage and a mirror out of step, not against
an upstream that lies in both places; the SHA-256 of what was first stored is
kept and the file is served by it from then on. A file from `Archive` has no
checksum upstream at all: it is trusted on its first fetch. CRAN builds a
binary package again under the same version; the proxy then fetches the new
file, while a source package of a version never changes.

**Hosted repositories.**

```sh
R CMD build .
curl -fsS -u "stowhouse:$STOWHOUSE_TOKEN" --upload-file corpkit_1.4.0.tar.gz \
  https://stowhouse.example.com/repository/r-internal/src/contrib/corpkit_1.4.0.tar.gz
```

- R has no publish command: a package file is stored by `PUT` at the path it
  is served from, or in the web UI. The `DESCRIPTION` in it must name the
  package and version of the file's name; a source package is refused in a
  directory of binaries and the other way round (`Built`).
- `PACKAGES` and `PACKAGES.gz` of each directory are written from the
  `DESCRIPTION` files with the `MD5sum` of each file, and list the highest
  version of each package that policy allows. Older versions stay
  downloadable at their path and below `src/contrib/Archive/<package>/`.
- A binary package is a version of its own in the web UI, the API and
  retention, named `<version>_<target>` (`1.4.0_windows-4.4`,
  `1.4.0_macosx.big-sur-arm64-4.4`); rules see `1.4.0`.
- The publish time is the upload's; `Date/Publication` of a DESCRIPTION is
  not used. `DELETE` on a file's path with a token that may delete removes
  it.

**Groups** merge the members' indexes: a package comes from one member only,
hosted members first. A package that a hosted member has or has claimed, or
that `group.exclusive` names, never comes from a proxy, and one that a
member's policy withholds does not come from a later member.

Promotion (from a proxy's cache: source packages only), bundles, retention,
quotas, the trash, search and the licence report cover these repositories.
`make e2e` reads a node's repositories with the requests of
`install.packages`, and runs R itself (`Rscript`) where it is installed; it
fails without it under `STOWHOUSE_REQUIRE_R=1`, which CI sets.

## Hex repositories

`format: hex` serves Hex packages to `mix`, `rebar3` and `gleam`
([ADR 0152](adr/0152-hex-repositories.md)). It is tested with requests as
those clients send them against a stand-in that signs as hex.pm does: neither
mix nor repo.hex.pm could be reached where it was built, so run `mix deps.get`
against a new repository before relying on it.

```yaml
repositories:
  - name: hexpm-proxy
    format: hex
    type: proxy              # upstream.url defaults to https://repo.hex.pm
    policy: [min-age]
    hex: {signing_key_env: STOWHOUSE_HEX_KEY}
  - name: hex-internal
    format: hex
    type: hosted
    hex: {signing_key_env: STOWHOUSE_HEX_KEY}
  - name: hex
    format: hex
    type: group
    group:
      members: [hex-internal, hexpm-proxy]
      writable_member: hex-internal
      exclusive: ["corp_*"]
    hex: {signing_key_env: STOWHOUSE_HEX_KEY}
```

**Signing.** A Hex client verifies a signature on everything it reads of a
registry, and that it was signed for the repository it asked. A repository
that leaves releases out cannot pass on hex.pm's signature, so every hex
repository, a proxy and a group too, signs what it serves with its own key
and under its own name. Make a key and give it to the server in the
environment:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out hex.pem
export STOWHOUSE_HEX_KEY="$(cat hex.pem)"
```

`hex.signing_key_env` names the variable; `hex.signing_key` names a key of
[`signing_keys`](#signing-keys-for-runtime-repositories) instead (of kind
`rsa`), which is the only form a repository created at runtime can use.
Repositories may share a key. A repository has one key: to change it, give
every client the new public key, then change the variable and restart.

**Clients** add the repository under its stowhouse name, with its public key:

```sh
curl -fsS -u "stowhouse:$STOWHOUSE_TOKEN" -o stowhouse.pem https://stowhouse.example.com/repository/hex/public_key
mix hex.repo add hex https://stowhouse.example.com/repository/hex --public-key stowhouse.pem --auth-key "$STOWHOUSE_TOKEN"
```

```elixir
# mix.exs
{:plug, "~> 1.15", repo: "hex"}
```

A dependency of a package is looked for in the repository the package came
from, so through a group everything resolves through the group. To replace
the built-in repository for every dependency without `repo:`, use
`mix hex.repo set hexpm --url ... --public-key stowhouse.pem --auth-key ...`
and either name the stowhouse repository `hexpm` or set
`HEX_NO_VERIFY_REPO_ORIGIN=1` in the build. The repository page's setup
section has these commands with the server's own URL.

**What a proxy verifies.** Each of `/names`, `/versions` and
`/packages/<name>` must carry the upstream's RSA signature. hex.pm's public
key is built in for the default upstream; for any other set `hex.keys` (PEM,
inline) or `hex.key_files` (absolute paths; not in a runtime repository),
taken from `GET <upstream>/public_key` and compared with a copy from another
channel. A resource that is not signed by one of those keys, or that is
signed for another package than the one asked, is answered `502`, audited as
a denial by rule `hex:integrity`, and not cached; there is no setting to
accept it. A tarball is served only for a release in the verified registry,
with the outer checksum stated there and files of the stated inner checksum
(`hex:integrity` otherwise). Only the RSA `signature` field is checked: the
newer root-key signatures, key lists and freshness header of hex.pm are not,
so an old but validly signed resource of the same package is not detected.

**Policy.** Releases a rule refuses are left out of `/packages/<name>` and
their tarballs answer `403`. `min-age` counts from the release's
`published_at` in the registry, or from the first time the proxy saw a
release that states none. A licence rule reads `licenses` of the tarball's
`metadata.config`, fetching the tarball to do so. `/names` and `/versions`
list what the upstream has less `upstream.exclude`; they are not judged by
version. A retirement is passed on and shown by the client as a warning; it
refuses nothing. OSV advisories of ecosystem `Hex` apply.

**Publishing** to a hosted repository, or to a group with a
`writable_member`:

```sh
HEX_API_URL=https://stowhouse.example.com/repository/hex-internal/api \
HEX_API_KEY="$STOWHOUSE_TOKEN" mix hex.publish package

# without mix
mix hex.build
curl -fsS -u "stowhouse:$STOWHOUSE_TOKEN" --upload-file corp_lib-1.0.0.tar \
  https://stowhouse.example.com/repository/hex-internal/tarballs/corp_lib-1.0.0.tar
```

The key is a stowhouse token with the `write` scope; mix sends it as the
whole `Authorization` header. The tarball must be of version 3 with a
`CHECKSUM` that matches its files and a `metadata.config` that names the
release. A release is published once unless `hosted.deployment:
allow_redeploy`; mix's `--replace` does not override that. Documentation is
not stored, so publish the `package` alone. `mix hex.retire` and
`mix hex.retire --unretire` work with the same variables; `mix hex.publish
--revert` deletes a release and needs the `delete` scope. Package owners,
API key management and `mix hex.user` are not served.

| Path | |
|---|---|
| `names`, `versions`, `packages/<name>` | the signed registry |
| `tarballs/<name>-<version>.tar` | a release (`GET`; `PUT` on a hosted repository) |
| `public_key` | the repository's public key |
| `api/packages/<name>/releases` | `POST`: publish (hosted) |
| `api/packages/<name>`, `api/packages/<name>/releases/<version>` | `GET`: describe; `DELETE` a release |
| `api/packages/<name>/releases/<version>/retire` | `POST`, `DELETE` |

## Swift package registries

`format: swift` is a Swift package registry for SwiftPM 5.7 and later
(ADR 0149). CI resolves and builds a package with SwiftPM itself from a
hosted repository that anonymous clients may read. The rest (a login, a
publish, proxies and groups) is tested by replaying SwiftPM's requests, **not
with SwiftPM itself**. Try it with your toolchain before you depend on it.

```yaml
repositories:
  - name: swift-up
    format: swift
    type: proxy
    upstream:
      url: "https://registry.example.com"   # required: there is no public default
    policy: [min-age]
  - name: swift-internal
    format: swift
    type: hosted
  - name: swift
    format: swift
    type: group
    group:
      members: [swift-internal, swift-up]
      writable_member: swift-internal
      exclusive: ["corp.*"]
```

**Clients.** In the package's directory, or with `--global` for the user:

```sh
swift package-registry set https://stowhouse.example.com/repository/swift
swift package-registry login https://stowhouse.example.com/repository/swift --token "$STOWHOUSE_TOKEN" --no-confirm
```

SwiftPM stores the token in the keychain on macOS and in `~/.netrc`
elsewhere, sends it only over https, and refuses an http registry without
`--allow-insecure-http`. A dependency is named by its identifier,
`.package(id: "corp.networking", from: "1.0.0")`. Dependencies named by the URL
of a source repository are still cloned from there, past stowhouse, unless
SwiftPM runs with `--replace-scm-with-registry` and the registry knows the
URL (below).

**Policy.** Coordinates are `swift:corp.networking@1.4.0`, the identifier in
lowercase.

- A refused release is not in the list of releases. A direct request for one
  is a 403 as problem details, which SwiftPM prints.
- `min-age` uses `publishedAt` of the upstream's release. A proxy fetches the
  document of every release once to learn it, so the first list of a package
  with many releases is slow. A release without the date is as old as the time
  it was first seen here.
- `package-list`, `upstream.include`/`exclude` and `group.exclusive` match the
  identifier: `corp.*` is a scope. Ranges are SemVer.
- **The licence is unknown**: the metadata has a `licenseURL` and no
  identifier.
- **OSV has no data** for registry identifiers. The configuration refuses an
  OSV rule on a swift repository.

**What a proxy verifies.** A source archive must have the checksum its
upstream's release states. A mismatch is a 502, audited under
`swift:checksum`, and nothing is cached; a release without a checksum is not
served. `Package.swift` and the manifests for single Swift versions are read
out of the verified archive, not asked of the upstream.

**Signatures are not verified.** A signature that comes with a publish
(`cms-1.0.0`) or that an upstream states is stored and passed on to SwiftPM,
which verifies it against the trust roots configured for it. stowhouse does
not look at it.

**Publishing.**

```sh
swift package-registry publish corp.networking 1.4.0 \
  --url https://stowhouse.example.com/repository/swift-internal
```

with a token that has the `read` and `write` scopes. The scope and the name
are stored in lowercase. Without the client, from `swift package archive-source`:

```sh
curl -fsS -H "Authorization: Bearer $STOWHOUSE_TOKEN" -T networking-1.4.0.zip \
  https://stowhouse.example.com/repository/swift-internal/corp/networking/1.4.0.zip
```

- The archive must be a zip with `Package.swift` at its root or in its single
  top directory, at most 4 GiB unpacked, without entries or links that lead
  out of it.
- A release is published once, and is answered at once (`201`); there is no
  asynchronous publish.
- A release whose metadata names `repositoryURLs` is found by
  `identifiers?url=`, which is what `--replace-scm-with-registry` asks. The
  URLs are compared without scheme, user, `.git` and case.
- `quota.namespaces` is refused for the format; `quota.max_bytes` works.

**Limits.** `Package.resolved` is not read by the lock file check. Content
inspection does not open these archives. The sandbox set-up writes nothing for
SwiftPM. A release promoted from a proxy has its manifests, not the metadata
or signature of its upstream. `make e2e` runs `swift` when it is on PATH and
fails without it under `STOWHOUSE_REQUIRE_SWIFT=1`, which CI sets.

## NuGet repositories

`format: nuget` serves .NET packages over the NuGet v3 API (ADR 0073), to
`dotnet`, `nuget.exe`, MSBuild and Visual Studio.

```yaml
repositories:
  - name: nuget-org
    format: nuget
    type: proxy
    upstream:
      url: "https://api.nuget.org/v3/index.json"   # the default
    policy: [osv-malicious, min-age]
  - name: nuget-internal
    format: nuget
    type: hosted
  - name: nuget
    format: nuget
    type: group
    group:
      members: [nuget-internal, nuget-org]
      writable_member: nuget-internal
      exclusive: ["acme.*"]
```

The source is the repository's `index.json`. NuGet replaces `%NAME%` with an
environment variable on every system, so the token stays out of the file:

```xml
<!-- nuget.config, beside the solution -->
<configuration>
  <packageSources>
    <clear />
    <add key="stowhouse" value="https://stowhouse.example.com/repository/nuget/index.json" protocolVersion="3" />
  </packageSources>
  <packageSourceCredentials>
    <stowhouse>
      <add key="Username" value="token" />
      <add key="ClearTextPassword" value="%STOWHOUSE_TOKEN%" />
    </stowhouse>
  </packageSourceCredentials>
</configuration>
```

Keep `<clear />`: without it, NuGet also asks the sources of the user's own
configuration, nuget.org by default, and takes a package from whichever
answers. Over plain http the source needs `allowInsecureConnections="true"`.

**Ids and versions.** An id has no letter case and is written in lowercase in
rules, approvals, token `paths` and `exclusive`. `1.0`, `1.0.0` and `1.0.0.0`
are one version, written `1.0.0`; a fourth part is kept when it is not zero,
and build metadata (`+...`) does not count. Coordinates look like
`nuget:newtonsoft.json@13.0.3`.

**Proxy.** `upstream.url` is the feed's service index. stowhouse reads which
versions exist from the feed's registration and leaves out those that policy
refuses.

- **Integrity.** A package is served only if it has the SHA-512 the feed
  gives, in the registration or, as on nuget.org, in the catalog document it
  names, and if the `.nuspec` in it is of that id and version. Otherwise the
  request fails with 502 and is audited under `nuget:integrity`. When the
  catalog cannot be read the download fails too. A feed that gives no hash
  has its packages kept as first downloaded. The bytes, and so the author's
  and repository's signatures, are passed on unchanged; stowhouse does not
  verify the signatures, clients can (`dotnet nuget verify`).
- **`min-age`** counts from the publish time in the registration. nuget.org
  gives the year 1900 for an unlisted version; its real time then comes from
  the catalog. A feed that gives no time has a version's age counted from
  the first time this repository saw it.
- **Unlisted versions** are passed on marked as unlisted, as the feed does:
  Visual Studio does not offer them, and a project that names one still
  restores.
- **Other hosts.** Metadata must be on the host of `upstream.url`. A package
  may be on another one in `upstream.artifact_hosts`; until it is there the
  download is a 502 that names the host.
- **`licence`** reads the license expression. A license file or URL is
  unknown (see `on_unknown`).
- **`provenance` and `signature`** find no evidence for a NuGet package and
  refuse every version.
- **Audit.** The feed's vulnerability data is passed on, so `dotnet restore`
  warns of known vulnerabilities (NU1901 to NU1904). It decides nothing in
  stowhouse.
- **Reasons.** An error's reason is also in the `X-NuGet-Warning` header,
  which `dotnet` prints.

**Hosted.**

```sh
dotnet pack -c Release
dotnet nuget push bin/Release/Acme.Core.1.2.0.nupkg --source stowhouse
```

- The credentials in `nuget.config` are used. `--api-key` takes a stowhouse
  token in place of them for the push, so that `nuget.config` can hold one
  that only reads. Any other key is ignored beside credentials. The key
  alone is not enough unless the repository has anonymous read, because
  `dotnet` first reads the service index and sends no key with that.
- A version that exists is refused with 409 in any spelling;
  `--skip-duplicate` goes on. With `deployment: allow_redeploy` it is
  replaced.
- A package needs one `.nuspec` at its root, and no file whose path leaves
  the package or that is there twice. Ids are ASCII.
- **Symbol packages** ([ADR 0154](adr/0154-format-depth.md)). The service
  index names `api/v2/symbolpackage` as `SymbolPackagePublish/4.9.0`, so
  `dotnet nuget push` sends the `.snupkg` beside a package there after the
  package. It is taken only for a version that is stored (404 otherwise),
  needs `write` on the id, follows `hosted.deployment` (409 for a second
  one without `allow_redeploy`) and the quota, and is checked as a package
  is. It is served at
  `v3/flatcontainer/<id>/<version>/<id>.<version>.snupkg`, judged by policy
  as its package is, and is deleted with the version; `DELETE` of that path
  (the `delete` scope), the UI or the admin API remove it alone. A
  `.snupkg` sent to `api/v2/package` is 400. There is no symbol server: a
  debugger does not find the PDBs by itself (see below).
- `dotnet nuget delete <id> <version>` **unlists**, as on nuget.org: the
  version is no longer found, still restores, and cannot be pushed again. It
  needs the `write` scope. `POST` to the same URL,
  `api/v2/package/<id>/<version>`, lists it again.
- To delete a version, send `DELETE` to its path,
  `v3/flatcontainer/<id>/<version>/<id>.<version>.nupkg`, with the `delete`
  scope, or use the UI or the admin API.

**Group.** Hosted members come first. An id a hosted member has, has claimed,
or that `exclusive` matches is never looked up in a proxy, whatever the
version. For other ids the versions of all members are merged, and the first
member that has a version serves it. A version one member refuses is not
taken from a later one. A package's metadata fails while a member it needs
fails, because NuGet would otherwise resolve to another version.

**Search** (`GET v3/search`, which Visual Studio and `dotnet package search`
use) covers what the repository holds, and for a proxy what was fetched
through it; it never asks the upstream. A proxy answers it only to a caller
with a token.

Not supported: a symbol server (the `symsrv`/SSQP lookup by PDB id that
debuggers use: download the `.snupkg` and point the debugger at its PDBs),
symbols for a proxy or of an upstream, the autocomplete and repository-signature
resources, V2 (OData) feeds, ids with non-ASCII letters, and packages with
65,535 files or more.

`make e2e` runs `dotnet restore`, `pack`, `nuget push` and `nuget delete`
against all three types. `make tools-dotnet` installs the SDK it uses into
`./bin`.

## Maven repository

A `format: maven` proxy serves the Maven repository layout, read-only,
from `upstream.url` (default `https://repo.maven.apache.org/maven2`, Maven
Central), to Maven, Gradle and every other tool that reads it (ADR 0027).
Hosted and group maven repositories are below ("Hosted and group Maven
repositories"):

```yaml
  - name: maven
    format: maven
    type: proxy
    upstream:
      url: "https://repo.maven.apache.org/maven2"
      # max_artifact_bytes: 2147483648   # the maven default (2 GiB)
    maven:
      require_checksums: true   # the default; see below
      # version_policy: release # the default for a proxy; see "SNAPSHOT versions"
    policy: [osv-malicious, min-age]
```

- `<group path>/<artifactId>/maven-metadata.xml` is parsed and rendered
  again. Refused versions are left out of `<versions>`. `<latest>` is the
  newest remaining version and `<release>` the newest remaining one without
  a pre-release qualifier (alpha, beta, milestone, rc, snapshot; the newest
  when every one has one), in Maven's version order, so version ranges,
  `LATEST` and `RELEASE` resolve to an allowed version. When that changes
  the document, `<lastUpdated>` becomes the time stowhouse last had the
  upstream document confirmed (stored in Postgres, so every replica renders
  the same bytes, and renders again once the document is revalidated). An artifact whose every version is refused is answered
  403 with the reasons. A document naming another groupId or artifactId
  than its path, repeating an element Maven reads, listing more than 50,000
  versions, or not well-formed UTF-8 XML is refused with 502; a version's
  own metadata (`<g>/<a>/<v>/maven-metadata.xml`) is 404 unless the version
  is a SNAPSHOT the repository serves. Unknown elements are not passed on. Its `.sha1`, `.md5`, `.sha256` and
  `.sha512` are computed over the same rendered bytes, which each replica
  keeps for 30 seconds (a checksum request takes them up to 30 seconds
  longer rather than rendering again), so a client's document and checksum
  requests match.
  The document has no `Last-Modified` and a strong ETag over its bytes.
- `<group path>/<artifactId>/<version>/<artifactId>-<version>[-classifier].<ext>`
  is a file of a version (POM, jar, sources, Gradle `.module`, `.asc`).
  Policy judges the version first; a refused one is 403 with the reason,
  checksums included. The file is verified against the strongest checksum
  its upstream publishes beside it, `.sha512`, then `.sha256`, then `.sha1`
  (Central has a `.sha1` for every file and the others for recent ones),
  before it is cached; the algorithm used is logged at debug level and
  named in a refusal. The checksum file may be the bare hex digest,
  `<hex>  <file name>` or BSD's `SHA1 (<file>) = <hex>`; one that does not
  parse is answered 502 and not kept in the cache. A mismatch is answered
  502, never cached, logged at ERROR and audited as a `deny` by rule
  `maven-checksum` (counted in `stowhouse_integrity_failures_total`).
- A file whose upstream publishes no checksum is refused the same way
  while `maven.require_checksums` is true (the default). Set it false only
  for an upstream that publishes none: its files are then stored
  unverified, with a WARN log line each, and a checksum that is published
  is still checked. A signature (`.asc`) without a checksum is always
  served; whether it is a good signature of its file is checked by a
  `signature` rule with a `pgp` block
  ([Maven OpenPGP and npm registry signatures](#maven-openpgp-and-npm-registry-signatures)). A file's own checksums are computed from the verified
  copy. Files get `Cache-Control: max-age=31536000, immutable`.
  `max_artifact_bytes` defaults to 2 GiB for maven repositories. A cached
  copy that no longer matches its own SHA-256 (storage corruption) is
  answered 500 and logged, not counted or audited as an upstream integrity
  failure.
- The files of a version whose POM upstream does not have are 404 (that
  404 is cached for `negative_ttl`); every release on Maven Central has one.
- SNAPSHOT versions are served only with `maven.version_policy: snapshot` or
  `mixed` (see "SNAPSHOT versions and `version_policy`"); otherwise they are
  404 and left out of `<versions>`.
- Policy coordinates are `maven:<groupId>:<artifactId>@<version>`; OSV
  advisories (ecosystem `Maven`, name `<groupId>:<artifactId>`) match
  exactly, and ranges use Maven's version order. Maven metadata has no
  publish times, so a version's publish time is the `Last-Modified` of its
  POM, fetched once when a rule needs it and cached for good (release POMs
  never change). A listing fetches POMs for its newest 500 versions only:
  older versions get an unknown publish time, so `min-age` applies its
  `on_error` to them (with `fail-open` they are listed, with `fail-closed`
  left out), and a cold listing costs at most 500 small upstream requests;
  later ones are answered from the cache and the decision cache. A POM that
  cannot be fetched, or has no parsable `Last-Modified`, likewise gets
  `on_error` for its own version only.
- A private upstream (Nexus, Artifactory, a GitHub Packages Maven
  registry) authenticates with `upstream.credentials` (see "Upstream
  authentication"): HTTP Basic with `username_env` and `password_env`.

### Hosted and group Maven repositories

A hosted maven repository takes `mvn deploy` and Gradle's `maven-publish`
(ADR 0049); a group serves it beside a proxy of Maven Central from one URL:

```yaml
  - name: maven-internal
    format: maven
    type: hosted
    hosted: {deployment: disable_redeploy}   # releases are immutable
  - name: maven-public
    format: maven
    type: group
    group:
      members: [maven-internal, maven]        # hosted first
      writable_member: maven-internal         # deploys to the group land here
      exclusive: ["com.acme:*", "com.acme.*"] # com.acme and its subgroups, never asked of Maven Central
```

- **Deploy.** Each `PUT <g>/<a>/<v>/<file>` stores a file of version `v`
  (201; 200 when it replaced one). A release file that exists is 409 under
  `disable_redeploy` and replaced under `allow_redeploy`; `read_only`
  refuses with 405. Files of a SNAPSHOT version (`1.0-SNAPSHOT`, the
  timestamped builds `lib-1.0-20261127.120000-3.jar` Maven 3 and Gradle
  upload, or a plain `lib-1.0-SNAPSHOT.jar`) are always replaceable. A
  release's existing files are immutable, but new files can still be added
  to it (a classifier jar, a `.module`, an `.asc`).
  `hosted.max_upload_bytes`, `quota.max_bytes` and publish-stage rules apply
  as for the other hosted formats.
- **Checksums and metadata are the server's.** A client's `.sha1`, `.md5`,
  `.sha256` or `.sha512` is checked against the stored file (400 when it
  does not match, 409 when the file has not been uploaded yet) and
  discarded. A client's `maven-metadata.xml` is discarded (201). stowhouse
  generates the artifact's `maven-metadata.xml` from the stored versions
  (Maven's version order; `<latest>` the newest, `<release>` the newest
  that is not a SNAPSHOT; `<lastUpdated>` when the newest file was stored)
  and each SNAPSHOT version's own metadata from its builds (`<snapshot>` the
  newest build, `<snapshotVersions>` the newest build of each classifier and
  extension), with every checksum computed over those bytes. Both are the
  same on every replica, and concurrent deploys never lose each other's
  versions.
- **Reads** apply the repository's rules as a proxy does, with a version's
  first deploy as its publish time (so `min-age` on a SNAPSHOT counts from
  its first build: keep `min-age` on proxies, not on snapshot
  repositories).
- **Names.** Authorization paths, claims and group `exclusive` patterns use
  `<groupId>:<artifactId>`: a token with `paths: ["com.acme:*"]` deploys
  every artifact of groupId `com.acme`, and `exclusive: ["com.acme:*",
  "com.acme.*"]` keeps `com.acme` and its subgroups off the group's
  proxies (add `"com.acme.*"` to a token's paths for the subgroups too).
  `*` does not stop at a dot: `com.acme*` would also match `com.acmecorp`
  and `com.acmeevil`, other organizations' groupIds, so never use it, least
  of all in a token's paths, where it grants writes to them. The first
  deploy claims the artifact for dependency-confusion protection (see Group
  repositories). `DELETE <g>/<a>/<v>/<file>` (delete scope) removes a file;
  the version goes with its last file.
- **Groups** merge the members' `maven-metadata.xml`: every version once,
  minus those an earlier member's policy refused, in Maven's order, with
  `<latest>`, `<release>` and checksums computed over the merged document.
  Files and SNAPSHOT metadata come from the first member that has them.
  Before a proxy is asked for a file no hosted member has, the group asks
  each hosted member whether it has the artifact at all. That check judges
  the member's versions and writes no audit event; a refusal is audited
  when a client reads the metadata or asks for the refused file.
- **SNAPSHOT cleanup:** `retention.keep_snapshot_builds: N` on the
  repository keeps the newest N timestamped builds of each SNAPSHOT version
  (see Retention; at most 100). Without it old builds stay until deleted or until
  retention removes the whole SNAPSHOT version.
- **Plugin prefixes.** A `maven-plugin` deployed here is found by its goal
  prefix: `<group path>/maven-metadata.xml` lists the plugins stored under
  that groupId, each with the prefix and name read from
  `META-INF/maven/plugin.xml` of its newest version's jar. Add the groupId
  to `<pluginGroups>` in `settings.xml` and `mvn <prefix>:<goal>` resolves
  it, from the repository or through a group, where a hosted prefix wins
  over a proxy's and the proxies' other plugins of the groupId stay
  listed. Nothing is stored beside the jar, so replicas, replication
  targets and bundle imports list the same plugins. A jar larger than 64
  MiB, or whose descriptor is malformed, is not listed (the plugin still
  works by its full coordinates); a new plugin shows on other replicas
  within 5 seconds. Policy is not applied to the list: a plugin whose
  versions are all refused is listed and answers 403 when resolved.
- Releases are [promoted](#promotion) like any hosted version; a SNAPSHOT
  is not.

### SNAPSHOT versions and `version_policy`

`maven.version_policy` says which versions a repository serves and takes
([ADR 0078](adr/0078-maven-version-policy.md)): `release`, `snapshot`
(versions ending in `-SNAPSHOT`) or `mixed`. Omitted it is `release` for a
proxy and `mixed` for a hosted repository or a group.

```yaml
  - name: vendor-snapshots
    format: maven
    type: proxy
    upstream: {url: "https://nexus.example.com/repository/snapshots"}
    maven: {version_policy: snapshot}
    policy: [osv-malicious]
  - {name: maven-releases, format: maven, type: hosted, maven: {version_policy: release}}
  - {name: maven-snapshots, format: maven, type: hosted, maven: {version_policy: snapshot}}
  - name: maven-all
    format: maven
    type: group
    group: {members: [maven-releases, maven-snapshots, vendor-snapshots, maven], writable_member: maven-releases}
```

- **Through a proxy** a SNAPSHOT version's `maven-metadata.xml` is asked for
  again after a minute, or after `upstream.metadata_ttl` when that is
  shorter, so a new build shows within that time (Maven itself looks once a
  day unless run with `-U`; [invalidating the
  package](adr/0064-proxy-patterns-and-cache-invalidation.md) is the way to
  see it at once). A timestamped build's files
  (`lib-1.0-20261127.120000-3.jar`) never change and are verified and cached
  as a release's are. `lib-1.0-SNAPSHOT.jar` is answered with the newest
  build's file and `Cache-Control: no-cache`.
- An upstream that keeps one `lib-1.0-SNAPSHOT.jar` and overwrites it, with
  no timestamped builds, is not supported: such a version is 404.
- **Policy judges each build.** Its coordinates are
  `maven:<g>:<a>@1.0-20261127.120000-3` in decisions, the audit log, usage
  and the cache. `min-age` counts from that build's POM, so a project that
  publishes more often than `min_age` never gets its newest build: keep
  trusted SNAPSHOTs in a repository without the rule. When the newest build
  is refused, the version's metadata is 403 with the reason, not an older
  build. `osv-malicious` and a `package-list` deny entry apply when they
  cover the build or its `-SNAPSHOT` version; an allow entry must cover the
  `-SNAPSHOT` version.
- **Approvals.** One that lists `1.0-SNAPSHOT` lets that version's builds,
  present and future, past `min-age` only. To let a build past another rule,
  list the build's own version.
- **Deploys** of a version the repository does not take are refused with 400
  and audited (`hosted_refuse`). A stored version of the other kind (from
  before the policy was set, or from replication or a bundle) is not served
  or listed; delete it with `DELETE`.
- **A group's** policy filters what its members serve. A group has one
  `writable_member`, so with split repositories, as above, set
  `<snapshotRepository>` in `distributionManagement` to the snapshot
  repository's own URL.
- **Old builds** leave a proxy's cache through `retention.unused_for` and
  `cache.max_bytes`, which count each build as a version;
  `retention.keep_snapshot_builds` is for hosted repositories. A
  `protect.versions` pattern matches the build's version (`1.0-2026*`).

## Hosted repositories

A hosted repository (`type: hosted`, formats `npm`, `pypi`, `maven`, `apt`,
`go`, `cargo` and `generic`) stores what clients publish to it. Go and Cargo
have their own sections: [Hosted Go repositories](#hosted-go-repositories)
and [Hosted Cargo repositories](#hosted-cargo-repositories). Design:
[ADR 0018](adr/0018-hosted-repositories.md).

```yaml
repositories:
  - name: npm-internal
    format: npm
    type: hosted
    hosted:
      deployment: disable_redeploy   # default; allow_redeploy or read_only
      max_upload_bytes: 536870912    # default 512 MiB per file
    policy: [osv-malicious]          # rules apply to hosted content too
  - name: pypi-internal
    format: pypi
    type: hosted
  - name: files
    format: generic
    type: hosted
    hosted: {deployment: allow_redeploy}
```

- **Deployment policy.** `disable_redeploy` publishes a version or file
  once: publishing it again is 409 (npm's own 403 for npm). With
  `allow_redeploy` it replaces what is there. `read_only` refuses every
  publish, delete, dist-tag change and deprecation with 405, for freezing
  a repository. Two replicas racing to publish the same new version give
  exactly one winner.
- **Size.** Each file is limited to `max_upload_bytes` while it streams
  (413); no file is held whole in memory. npm sends its tarball base64
  inside the JSON packument, and stowhouse streams it out of the document
  as it arrives, so an npm publish holds the document without the tarball
  (at most 32 MiB of manifest and readme) plus small buffers, not the
  tarball; a PyPI file streams from its multipart part. Memory therefore
  does not grow with `max_upload_bytes`; set it to the largest artifact
  you publish. With S3, Azure or GCS, each upload is first written to
  `temp_dir` of the store's block while it is hashed, so size that directory
  for the largest upload times concurrent uploads. A PyPI upload must send
  the file after its form fields (twine and uv do); one that sends it
  first is refused with 400 rather than spooled.
- **Releases.** A PyPI release is its canonical version ("1.0" and
  "1.0.0" are one release) and holds one sdist and one wheel per tag
  set, however their names are spelled or cased: a second sdist is 409
  without `allow_redeploy` and replaces the first with it. Versions must
  be PEP 440, and npm versions canonical SemVer of at most 256 bytes.
- **Policy.** Rules the repository names apply on every read as on a
  proxy. A file's publish time is its upload time, so `min-age` holds a
  fresh internal version back like a public one; leave `min-age` off
  hosted repositories that serve your own CI. Hosted generic files have no
  version and are served without evaluation; `osv-malicious` is refused on
  a generic repository. Every publish (npm, PyPI and generic) is also
  judged at the *publish stage* before anything is recorded
  ([ADR 0024](adr/0024-policy-rule-extensions.md)): a rule that refuses it
  answers 403 with the rule and its reason, audited as `hosted_refuse` and
  counted as `result="refused"`. `min-age` and `osv-malicious` do not judge
  publishes (they apply to reads); `provenance` and `signature` do, except
  OCI pushes, which they judge at pull (see
  [Provenance and signature rules](#provenance-and-signature-rules)). In policy dry-run such a
  publish succeeds and its `hosted_publish` audit event carries
  `dry_run_findings` and `policy_reason`.
- **Scopes.** Publishing needs `write`, deleting `delete`
  ([Tokens](#tokens)); `write` does not imply `read`. npm reads the
  packument before it publishes, so an npm publisher needs `[read, write]`,
  as does `cargo publish`, which reads the index; a PyPI, generic or Go
  publisher needs only `write`. A token with neither
  `write` nor `delete` on the repository (for a group: on its writable
  member) is refused with 403 before any of the body is read; these
  refusals show in `stowhouse_auth_failures_total{reason="forbidden"}` and
  the log, not as `hosted_refuse` audit events.
- **Back up Postgres, then the blob store**
  ([Backup and restore](#backup-and-restore)). Hosted content exists
  only in stowhouse: its metadata in Postgres, its bytes in the blob store.
  A filesystem blob store without a persistent volume loses it.
- **Deleting content.** Deleting a hosted repository (from the file or at
  runtime) keeps its content: a repository created again under that name
  serves it again. Delete versions and files explicitly, with the format's
  client or the content API below. A deleted version or file is gone for
  good unless the [trash can](#trash-can) is on for the repository; with it,
  an administrator can restore it for a set time. Deleted and failed uploads
  leave unreferenced blobs until blob garbage collection (M5).
- **Audit and metrics.** Every publish, overwrite, delete, dist-tag change,
  deprecation and refused write is an audit event (`hosted_publish`,
  `hosted_overwrite`, `hosted_delete`, `hosted_dist_tag`,
  `hosted_deprecate`, `hosted_refuse`; an admin releasing a claimed name,
  `hosted_claim_release`; changed [custom properties](#custom-properties),
  `hosted_properties`; a recorded or deleted [build](#build-records),
  `build_record` and `build_delete`, one event for each artifact; a
  [release](#releases) made or promoted, `release_create` and `release_promote`,
  one for each repository) with the principal, path and
  digest. Uploads are counted in `stowhouse_hosted_uploads_total` and
  `stowhouse_hosted_upload_bytes_total` ([Metrics](#metrics)).

**npm.** Publish with the repository as the registry (`.npmrc` as in
[Client configuration](#client-configuration)):

```ini
# .npmrc of the package being published
@acme:registry=https://stowhouse.example.com/repository/npm-internal/
//stowhouse.example.com/repository/npm-internal/:_authToken=${STOWHOUSE_TOKEN}
```

```sh
npm publish --registry https://stowhouse.example.com/repository/npm-internal/
npm dist-tag add @acme/widget@1.2.0 stable
npm deprecate @acme/widget@1.0.0 "use 1.2"
npm unpublish @acme/widget@1.1.0          # needs the delete scope
```

**PyPI.** Publish to `<repository>/legacy/` (or the repository URL itself)
with the legacy upload API, which `uv publish` and twine speak. The
username is `__token__` (any non-empty name works), the password the
token. `sha256_digest` is required; both clients send it.

```sh
UV_PUBLISH_PASSWORD="$STOWHOUSE_TOKEN" uv publish \
  --publish-url https://stowhouse.example.com/repository/pypi-internal/legacy/ \
  --username __token__ 'dist/*'
```

The token is in uv's environment, not in its arguments (`--password` and
`--token` would show it to every local user while the upload runs). Keep
the quotes around `dist/*`: uv then finds the files itself and uploads the
attestations beside them.

```ini
# ~/.pypirc, for twine upload -r stowhouse dist/*
[distutils]
index-servers = stowhouse

[stowhouse]
repository = https://stowhouse.example.com/repository/pypi-internal/legacy/
username = __token__
password = stw_...
```

Install from `<repository>/simple/` as from a PyPI proxy (or through a
group, below). The index's file links are
`<repository>/files/<project>/<version>/<file>`; `DELETE` on one removes
that file (delete scope), and the release with its last file.

Each file on the page carries its size and upload time and the page its
versions (PEP 700). A wheel's core metadata is served at
`<file>.metadata` (PEP 658), read out of the stored wheel, and the page
says so (`core-metadata` in JSON, `data-core-metadata` and
`data-dist-info-metadata` in HTML), so pip and uv resolve without
downloading wheels. An sdist, and a wheel without a readable `METADATA`,
has none. The metadata is judged by policy as its wheel is.

**Yanking a release** (PEP 592, [ADR 0154](adr/0154-format-depth.md)).
PyPI's clients have no yank command, so it is a request to the
repository, or the package's page in the web UI:

```sh
stw() { printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -H @- "$@"; }
R=https://stowhouse.example.com/repository/pypi-internal
stw -X POST --data-urlencode 'reason=breaks on Python 3.9' "$R/yank/acme-widget/2.0"
stw -X DELETE "$R/yank/acme-widget/2.0"           # take it back
```

- Every file of the release is then marked on the page (`"yanked":
  "<reason>"` or `true` in JSON, `data-yanked="<reason>"` in HTML), also on
  a group's page and in the JSON API. pip and uv skip a yanked release
  unless a requirement pins exactly that version (`==2.0`), and pip prints
  the reason when it installs one. The files stay and are served.
- A yank needs the `delete` scope on the project and taking it back the
  `write` scope, as NuGet's unlist and relist do; in the UI, who may delete
  content in the repository does both. A `read_only` repository refuses
  both (405). A missing release is 404. Through a group the request goes to
  its writable member and is authorized against that.
- The reason is optional: one line of at most 512 bytes of UTF-8 without
  control characters, else 400. A second yank replaces it.
- Both are audited as `hosted_deprecate`. The mark is stored where npm's
  deprecation message is, so it travels with the version through
  replication, bundles and promotion, and `/api/v1/hosted/.../versions`
  shows it as `deprecated` (`yanked` or `yanked: <reason>`).
  [The latest-version API](#the-latest-version-of-a-package) does not look
  at it yet: it can still name a yanked release.

**Generic.** Any HTTP client; curl:

```sh
# The header reaches curl through a pipe (-H @-), so the token is in no
# command's arguments.
stw() { printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -H @- "$@"; }
R=https://stowhouse.example.com/repository/files
stw -T app-1.4.0.tar.gz \
  -H "X-Checksum-Sha256: $(sha256sum app-1.4.0.tar.gz | cut -d' ' -f1)" \
  "$R/releases/app/1.4.0/app-1.4.0.tar.gz"         # 201, or 409 if it exists
stw -O "$R/releases/app/1.4.0/app-1.4.0.tar.gz"
stw "$R/releases/app/"                             # directory listing (JSON)
stw -X DELETE "$R/releases/app/1.4.0/app-1.4.0.tar.gz"   # 204; delete scope
```

`stowhouse artifact` does the same for whole trees, with checked digests
([Files from the command line](#files-from-the-command-line)).

A stored file is served with its upload's `Content-Type`, an `ETag` of
its SHA-256, `X-Checksum-Sha256` and `-Sha1` headers, and
`Content-Security-Policy: sandbox`, so an HTML file cannot run script in
the UI's origin. To cache files of another web server, see
[Generic proxy repositories](#generic-proxy-repositories).

A directory URL (it ends in `/`) also stands for the whole folder:

```sh
stw -OJ "$R/releases/app/1.4.0/?archive=zip"       # 1.4.0.zip; or archive=tar
stw "$R/releases/?recursive=1&limit=500"           # every file below, as pages
stw -X DELETE "$R/releases/app/1.4.0/?recursive=1" # 204; delete scope
```

- **Archive.** Files lie below one top directory named after the folder (the
  repository for its root), uncompressed, in path order, with their upload
  time and mode 0644. A folder with a file the token may not read is 403, as
  an archive would lack it; ask for a subfolder. One with more than 10,000
  files or 10 GiB of content is 400. Each file is audited and counted as a
  download of its own. If a file cannot be read once the download has begun,
  the connection is cut: check the client's exit code (in a
  shell pipe, use `set -o pipefail`). There is no `ETag` and no resuming.
- **Recursive listing.** At most `limit` files (1 to 1000, the default), those
  the token may read. `truncated` and `next_after` say that there are more:
  pass the latter, URL-encoded, as `after`. `truncated` without `next_after`
  means that more than 100,000 files the token may not read follow; list a
  subfolder.
- **Recursive delete.** Refused as a whole, with nothing deleted, when the
  token may not delete one of the files (403), the repository is read-only
  (405), or there are more than 10,000 files (400). The files are then deleted
  one after another, each with its audit event. If that fails halfway the
  answer is an error that says how many are gone: repeat the request to delete
  the rest. Deleting many files takes a while; a client or load balancer that
  gives up stops the deletion after the current file. The repository's root
  cannot be deleted this way, and a `DELETE` of a directory without
  `recursive=1` is 400.

To copy or move a file or a folder into another generic repository without
downloading it, see [Promoting generic files](#promoting-generic-files).

Any other value of `archive` or `recursive` is 400, and so are an unknown
parameter beside them and both on a file's path. A generic proxy has no listing (404) and no archives (400), since
it knows only the files it has cached. A group merges its hosted members'
recursive listings, serves no archives (400), and sends a recursive delete to
its `writable_member`, which deletes its own files only.

**Content API.** With the UI on, the admin API lists and deletes hosted
content without a format client: packages, each package's versions and
files (policy-refused versions included) and files by path prefix or folder
by folder (`tree?path=releases/`), for viewers and admins; deleting a version
(with its files and dist-tags) or a file, for admins, audited as `hosted_delete`. It removes versions npm
cannot unpublish because the policy hides them, and PyPI files, which
pip and uv cannot delete. Routes are under `/api/v1/hosted/{repo}/`
([ui.md](ui.md#admin-api)); a scoped npm name is one segment, `@acme%2Fwidget`.

### The latest version of a package

For a script that has curl and no package manager, a hosted repository of any
format with versions (not `generic`, not `oci`) says which version of a package
is the newest, and redirects to its file ([ADR
0094](adr/0094-latest-version-download.md)):

```sh
# The token stays out of the process list: curl reads the header from a file
# that holds "Authorization: Bearer stw_...".
curl -fsS -H @header "$STOWHOUSE/api/v1/hosted/debs/packages/tool/latest?arch=amd64"
# {"repository":"debs","format":"apt","name":"tool","version":"1.10.0-1",...,"files":[{"name":"tool_1.10.0-1_amd64.deb",
#  "url":"https://.../repository/debs/pool/main/t/tool/tool_1.10.0-1_amd64.deb","size":...,"sha256":"...",...}]}
curl -fsSL -H @header -o tool.deb "$STOWHOUSE/api/v1/hosted/debs/packages/tool/latest/download?arch=amd64"
```

`-L` follows the redirect. Name the output with `-o`: `-O` would call it
`download`.

- **Who may ask.** Whoever may download the package from the repository, with
  the same token; without one where the repository is read anonymously. It
  works with the UI off.
- **What is the latest.** The highest version in the format's own order, not
  the last published. npm's `latest` dist-tag goes first. Prereleases, Maven
  SNAPSHOTs, Conan prereleases, Composer branches and Go pseudo-versions count only with `prerelease=true`, yanked
  crates and unlisted NuGet packages never. In apt, rpm, apk and conda repositories every version
  counts. A
  gem version with a letter in it is a prerelease.
- **`prefix=1`** keeps to 1.x: `1.10.0`, not `10.0.0`. Write a Go version with
  its `v`. An epoch counts only when the prefix has one: `prefix=0.5` finds
  `1:0.5-1`, and so does `prefix=1:0`, but `prefix=1` does not.
- **One file.** When the version has several, the download is a 400 that names
  them. Choose with `file=*.whl` (a pattern of the file's name; quote the URL),
  `arch=` (apt, rpm, apk; `arch=source` for the source package; for conda and
  RubyGems the platform, `arch=linux-64` or `arch=java`, and for a Terraform provider too, `arch=linux_amd64`), or `extension=` and
  `classifier=` (Maven). An apt repository with several distributions needs
  `distribution=`. The answer is then the newest version that has such a file.
  Signatures, POMs, `go.mod` files and sources are found only when asked for.
- **Policy does not change the answer.** A version that policy refuses is still
  the latest, and its download is the repository's own 403 with the reason:
  **you never get an older version instead**. (Hosted apt and rpm repositories
  judge packages when they are uploaded or promoted, not when they are
  downloaded, so what they already hold is served.) This differs from `npm install`,
  which does not see refused versions and takes the one before. Ask for the
  older one with `prefix=` or by its own URL, or [ask policy](#asking-policy)
  first.
- **Proxies and groups** answer 404: ask the hosted repository itself.

The download is counted and audited as any other, once. The JSON answer has an
`ETag`, so a job that polls can send `If-None-Match`.

### Custom properties

A version in a hosted repository can carry key-value metadata of your own: a
build number, a commit, a ticket ([ADR 0098](adr/0098-custom-properties.md)).
In a `generic` repository, whose files have no version, each file can. A
pipeline sets them after it publishes, with the token it published with:

```sh
curl -fsS -X PATCH -H @header -H 'Content-Type: application/json' \
  -d '{"build.number":"4711","vcs.commit":"0f343b0","draft":null}' \
  "$STOWHOUSE/api/v1/hosted/npm-internal/packages/@acme%2Fwidget/versions/1.4.0/properties"
# A file of a generic repository:
curl -fsS -X PATCH -H @header -H 'Content-Type: application/json' \
  -d '{"ticket":"OPS-12"}' "$STOWHOUSE/api/v1/hosted/files/properties/tools/app.bin"
```

What is named is set, `null` removes, and the rest stays. `GET` on the same
path reads them. They are also in the admin API's list of versions and on the
package's page in the web UI, which has a form to set and remove them.

- **Do not put secrets in them.** Everyone who may read the package reads its
  properties, also anonymously where the repository allows that, and they are
  copied by promotion, replication and bundles.
- **They decide nothing.** No policy rule, permission or retention rule reads
  them: `approved=true` approves nothing. They are no proof either: anyone who
  may publish can write them. For evidence of where a package came from, use
  [attestations](#uploading-an-attestation).
- **Who may.** Reading takes what downloading the package takes. Changing takes
  `write` on it, within the token's `paths`; in the UI, the role to publish
  there. A `read_only` repository, a replica too, answers 405: set them at the
  source, or before the promotion.
- **Limits.** 32 per version or file, 8 KiB in all. A key has at most 64
  letters, digits, `.`, `_` and `-`, and case matters; a value at most 1024
  bytes of printable text on one line.
- **When they go.** With the version or file, and when its bytes are replaced,
  since they described the old ones. Publishing the same bytes again or adding a
  file to the version keeps them. Promotion takes them along.
- **Finding packages by them**: `property=` in the [file
  search](#file-search).
- **Audit.** Each change is a `hosted_properties` event that lists the keys and
  not the values.
- OCI images have none: use annotations or attached artifacts.

### Build records

A CI job can record what it published, in any of the hosted repositories, as one
build with a name and a number ([ADR 0112](adr/0112-build-records.md)). You then
see what a build produced and which build a version came from, compare two
builds, promote a build in one call, and keep the versions of the last builds.

The job sends the record once, after its last publish, with the token it
published with:

```sh
curl -fsS -X PUT -H @header -H 'Content-Type: application/json' --data-binary @- \
  "$STOWHOUSE/api/v1/builds/web/1432" <<'EOF'
{
  "started_at": "2026-12-01T10:00:00Z",
  "url": "https://ci.example.com/web/1432",
  "revision": "0f343b0",
  "artifacts": [
    {"repository": "npm-staging", "package": "@acme/web", "version": "2.1.0"},
    {"repository": "images", "package": "web", "version": "2.1.0"},
    {"repository": "files", "path": "web/2.1.0/notes.txt"}
  ]
}
EOF
```

`package` and `version` are spelled as for a [promotion](#promotion); the
version of an image is a tag or a digest. A `path` may come with the `sha256`
that the file must have. The name of a build may have `/` in it, written `%2F`
in the URL.

```sh
curl -fsS -H @header "$STOWHOUSE/api/v1/builds?name=web"              # the latest first
curl -fsS -H @header "$STOWHOUSE/api/v1/builds/web/1432"              # one, with its files
curl -fsS -H @header "$STOWHOUSE/api/v1/builds/web/1432/diff?from=1431"
# Which build did this version come from? Also for a promoted copy:
curl -fsS -G -H @header --data-urlencode 'package=@acme/web' \
  -d repository=npm-prod -d version=2.1.0 "$STOWHOUSE/api/v1/builds"
```

The web UI shows the same under *Builds*, and a hosted package's versions link
to theirs.

- **A record does not change.** Sending the same document again is a 200, so a
  job may retry; another document for the same build is a 409. A rerun that
  published something else needs its own number (`1432-2`).
- **It outlives its artifacts.** Each has a `state`: `present`, `changed` (the
  repository holds other bytes or files than were recorded, such as another file
  added to the version) or `gone`. A record keeps no version and no blob; for
  that see `protect.builds` in [Retention policies](#retention-policies).
- **Who may record.** `write` on every artifact named. The name belongs to the
  first artifact of its first build: later builds of that name need `write` on
  that package too, or get a 403. The name is free again when its last build is
  deleted.
- **Who may read.** Whoever may read one of the artifacts sees the build with
  those they may read, and in `hidden_artifacts` how many others there are.
  `recorded_by` is shown only to who may read them all. **Do not put secrets in
  the URL, the revision or the names.** There is no anonymous access.
- **Deleting.** `DELETE` on the build removes the record and nothing else. It
  takes `delete` on every artifact it names.
- **It is a statement, not proof**, by a token that may publish the artifacts.
  For proof of where a package came from, use
  [attestations](#uploading-an-attestation).
- **Limits.** 500 artifacts with 5000 files, 5000 dependencies, and 2 MiB of document.
- **Not carried along.** Bundles and replication do not have build records.

**Promoting a build** promotes each of its versions as [Promotion](#promotion)
says, and each generic file to the same path, with the same rights and the same
rules:

```sh
curl -sS -H @header -H 'Content-Type: application/json' \
  -d '{"promotions":[{"from":"npm-staging","to":"npm-prod"},{"from":"images","to":"images-prod"}],"skip":["files"]}' \
  "$STOWHOUSE/api/v1/builds/web/1432/promotions"
```

Every repository of the build is in `promotions` or in `skip`. What is promoted
is what was recorded: a version or file whose bytes changed since is a 409.

- **First everything is checked.** If a right is missing or a rule refuses one
  version, nothing is promoted, and `versions` in the answer has the `error` of
  each that failed.
- **Then the versions are promoted one after another**, and it stops at the
  first that fails, for example because a quota is full, which is not checked
  beforehand. What was promoted stays. `status` says of each version whether it
  is `promoted`, `unchanged` (the target had it; an image is promoted again
  instead, which only adds a line to the log), `failed` or `not_attempted`.
  Remove the cause and send the same request again: it does the rest.
- **The HTTP status** is 200 when all is done, and otherwise that of the first
  failure (403, 409, 422, ...), so `curl -f` fails the job; without `-f` you see
  which version it was.
- It copies: there is no `move` and no `dist_tags`.

## Promotion

Promotion copies one version of a package from a hosted repository, or out
of a proxy repository's cache (see below), into
another hosted repository of the same format: staging to prod, so prod
gets exactly the bytes staging built and tested, judged by prod's rules on
the way in. Formats `npm`, `pypi`, `maven`, `apt`, `rpm`, `go` and
`cargo`. Design:
[ADR 0035](adr/0035-promotion.md).

```yaml
repositories:
  - {name: npm-staging, format: npm, type: hosted}
  - name: npm-prod
    format: npm
    type: hosted
    hosted: {deployment: read_only}   # only promotion fills it
    policy: [osv-malicious]
auth:
  tokens:
    # CI: may read staging and write prod (add delete on staging to move)
    - {name: release, sha256: ..., repositories: [npm-staging, npm-prod], scopes: [read, write]}
```

```sh
printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -H @- -H 'Content-Type: application/json' \
  -d '{"from":"npm-staging","to":"npm-prod","package":"@acme/lib","version":"1.4.0"}' \
  https://stowhouse.example.com/api/v1/promotions        # 201 with the promotion
printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -H @- \
  'https://stowhouse.example.com/api/v1/promotions?repo=npm-prod&limit=20'   # the log, newest first
```

- **What is copied.** The version and its files, as stored: metadata,
  deprecation, publish time and publisher, so the version is as old in
  prod as in staging. The bytes are not copied (both repositories read
  the same blobs), and attestations, which are stored per package
  version and digest, apply to the copy at once. npm dist-tags are not
  copied unless the request sets `"dist_tags": true`, which also points
  every dist-tag that names the version in the source at it in prod (a tag
  prod holds already moves; the response lists them); without it prod's
  `latest` is its highest version unless set. The target
  claims the package name where a publish does (npm, PyPI, Maven, Go, Cargo, apt, Helm, NuGet, conda, RubyGems, terraform, composer, conan, apk, pub, swift, ansible, cran; not rpm). Maven, apt, rpm and apk metadata (`maven-metadata.xml`, `Release`
  and `Packages`, `repodata/`, `APKINDEX.tar.gz`) is generated from what the target holds, so
  the promoted version is listed there on the next read; nothing else is
  written. `"move": true` also removes
  the version from the source. The copy, the move and the log row are one
  transaction; a version that changed in the source while it was judged is
  409 (retry), and of two promotions of the same version into one
  repository one wins.
- **Names.** `package` and `version` are spelled as clients spell them; a
  PyPI project is normalized and a version such as `1.0.0` is the release
  `1`. A Maven package is `<groupId>:<artifactId>` (`com.acme:lib`), an apt
  version is the control file's with its epoch (`1:2.10-3`), and an rpm
  version is `[<epoch>:]<version>-<release>.<arch>` (`2.12-1.el9.noarch`;
  a `0:` epoch may be spelled or not). Every architecture's file of an apt
  version is promoted together.
- **Credentials.** Any credential a repository accepts (a configuration or
  robot token, a workload identity token), never anonymous. The caller
  needs `read` on the package in the source, `write` in the target and, to
  move, `delete` in the source; path patterns apply. No admin scope is
  needed. With the web UI on, a signed-in admin may promote from a hosted
  repository's page, and viewers may list the log.
- **Policy.** The target's rules judge every file at the `promote` stage,
  with the source's publish time, the file's digest and the licence the
  version declared when it was published (the npm manifest's `license`,
  the PyPI core metadata's `License-Expression` or classifiers, the rpm
  header's `License`; apt versions declare none, as at publish, and Maven
  versions only to a rule with `licence.sources: [pom]`, their parents then
  read from the target),
  then at
  the `publish` stage as a publish to the target would be judged. A
  refusal is 422 with `rule`, `reason` and `stage`, so a `min-age` rule on
  prod holds back a version published in staging less than its age ago, a
  `licence` rule refuses a version whose declared licence it denies (and
  applies `on_unknown` to one that declared none, as at publish), and the
  provenance rule (M4) refuses an unverified one. In policy dry-run
  nothing is refused and the response and audit event carry
  `dry_run_findings`.
- **Deployment.** A `read_only` target takes promotions; clients cannot
  publish to it. A target that holds the version already is 409 unless it
  has `allow_redeploy`, in which case the promotion replaces its copy (and
  drops the decisions cached for the version, so the copy is judged
  afresh). A move from a `read_only` source is 409.
- **Who may write prod.** `read_only` does not stop promotion, so on a
  prod target `write` is the right to promote into it: grant it only to
  trusted principals (the release CI token, admins), never to the tokens
  builds publish to staging with. Whoever holds it is still held to the
  target's rules in full: every promoted file is judged at the promote
  and the publish stage, as above.
- **From a proxy's cache.** `from` may be a proxy repository of an npm,
  PyPI, Maven, apt, rpm, apk, helm, nuget, conda, rubygems, terraform, composer, conan, pub, swift, ansible, cran or oci format. Only what was pulled through the
  proxy is promoted; nothing is fetched from its upstream, so a version it
  has cached no file of is 404, and an oci image it holds only a part of
  (every platform's manifest and layer are needed; pull them all, for
  example with `crane copy` or `skopeo copy --all`, or promote one
  platform's manifest by digest) is 409. The proxy's own rules judge every
  file as for a pull, so a version they refuse (an advisory published
  since it was cached, say) is refused here with a 422 naming the proxy
  repository, its rule and the stage `artifact`, then the target's rules
  judge it as above. The caller needs `read` on the proxy as for a pull.
  A move from a proxy is 400. The publish time is the upstream's where it
  states one, else when the proxy first cached the version.
- **Verifying rules.** A provenance or signature rule verifies a file's
  bundle once per promotion, not once at the promote stage and again at the
  publish stage.
- **Errors.** 400 for a malformed request, a target that is not hosted, a
  group source, a move from a proxy, `dist_tags` for a format but npm, a proxy of a format
  promotion does not support, mixed formats, a generic repository (its files are promoted by path, below), or a Maven SNAPSHOT
  (its builds change in place, so promote a release) or a target with
  `maven.version_policy: snapshot`; 401 without
  credentials; 403 without the rights above; 404 for an unknown
  repository or version; 409 and 422 as above.
- **Audit.** Each promotion is a `promote` event in both repositories
  (the reason says from or to where), and each refused one that named a
  target and a package a `promote_refuse` event in the target, with the
  result and, for a policy refusal, the rule. The `promotions` table keeps
  every promotion with its files and digests.

### Promoting generic files

Generic files have no version, so they are copied or moved by path: one file, or
with a `/` at the end every file below a folder
([ADR 0119](adr/0119-generic-file-promotion.md)).

```sh
printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -sS -H @- -H 'Content-Type: application/json' \
  -d '{"from":"files-staging","to":"files-prod","path":"app/1.4.0-rc2/","to_path":"app/1.4.0/","move":true}' \
  https://stowhouse.example.com/api/v1/promotions/files
stowhouse artifact promote -files -move -from files-staging -to files-prod -to-path app/1.4.0/ app/1.4.0-rc2/
```

- **Where they go.** Without `to_path`, to the same path. `to_path` is a file's
  new path or, with a `/` at its end, the folder it goes into; `/` is the root.
  A folder's files keep their paths below it. Both repositories are hosted, and
  not the same one. The root of a repository is not promoted as a folder.
- **What is kept.** Upload time, uploader, type, checksums and properties. The
  download count starts at zero.
- **Rights, deployment, quota, audit and log** are those of any promotion:
  `read` in the source, `write` on the new path and, to move, `delete` in the
  source. A folder with a file the token may not read is 403.
- **Rules** of the target judge each file by its new path, at the `promote` and
  the `publish` stage. `min-age` counts from the upload. With `packages:
  ["release/**"]` a rule is for one folder of the target.
- **A folder is checked whole first.** If one file lacks a right, is refused by a
  rule or finds another file in its place (409, unless the target has
  `allow_redeploy`), nothing is promoted, and `files` in the answer has the
  `error` of each. A quota is not checked beforehand.
- **Then file by file**, and it stops at the first that fails. What was promoted
  stays, and a move has removed it from the source; every other file is still in
  the source. `status` says which is `promoted`, `unchanged` (the target
  had the same bytes), `failed` or `not_attempted`. Remove the cause and send the
  same request again: it does the rest.
- **Limits.** 10,000 files (400) and 5 minutes (503, then repeat it, or name the
  subfolders). Raise a load balancer's idle timeout for large folders: the
  answer comes at the end, and a client that is cut off stops the promotion
  after the current file.
- **The log** (`GET /api/v1/promotions`) has a row for each file: its new path as
  `package`, an empty `version`, and its old path as the file's `source_path`
  where that differs.
- **Retention** on the target counts a file's age from its last promotion.

### Releases

A release is a named set of versions that belong together: packages, images and
generic files of hosted repositories, each pinned by its digests
([ADR 0127](adr/0127-releases.md)). It is promoted whole or not at all.

```sh
export STOWHOUSE_URL=https://stowhouse.example.com   # and STOWHOUSE_TOKEN
stowhouse release create -file files-staging/web/notes.txt web 2.4.0 \
  npm-staging/@acme/web@2.4.0 npm-staging/@acme/api@1.9.2 images/acme/web@2.4.0
stowhouse release promote web 2.4.0 npm-staging=npm-prod images=images-prod files-staging=files-prod
stowhouse release show web 2.4.0
```

Without the command, `PUT /api/v1/releases/web/2.4.0` takes `{"entries":
[{"repository": "npm-staging", "package": "@acme/web", "version": "2.4.0"},
{"repository": "files-staging", "path": "web/notes.txt"}]}`, and `POST
.../promotions` takes `{"promotions": [{"from": "npm-staging", "to":
"npm-prod"}]}`. A `/` in the name is `%2F` in a URL.

- **Making one** takes `write` on every version named. The name then belongs to
  the first version's package: later releases of that name need `write` on it.
  A release never changes and cannot be deleted; the same command again is no
  error, one with other versions is a 409. Maven SNAPSHOTs are refused.
- **Promoting first judges every version** as [Promotion](#promotion) says, with
  the same rights and the same rules. If one is refused, nothing is promoted, and
  the answer says what stands in the way of each.
- **Then all versions are copied in one transaction.** A quota counts them
  together. If anything fails, a crash included, none of them is in the targets.
- **It is safe to repeat.** What the target holds with the same content is
  `unchanged`. A 409 that says to retry means that something changed in
  between, or that this replica is promoting another release.
- **Every repository of the release needs a target.** Versions are copied, never
  moved, and npm `dist-tags` are not set: do that in the target. An image named by
  a tag gets that tag there.
- **To undo a promotion**, delete the versions from the target.
- **A release keeps nothing.** Retention and people can delete its versions.
  `show` then says `gone`, or `changed` where the version came back with other
  bytes or a tag was moved, and the promotion is refused (404 or 409). So promote
  before `retention` of the staging repository deletes them, or give it a longer
  time.
- **Who may read.** Whoever may read one version sees the release with those they
  may read, and how many others there are. The manifest is for who may read all.
- **Limits.** 100 versions with 2000 files; for one promotion 2000 different
  files and image layers, 64 MiB of image manifests and 5 minutes. Raise a load
  balancer's idle timeout for large ones: the answer comes at the end. The
  transaction takes a lock for each blob; if Postgres says `out of shared memory`,
  raise `max_locks_per_transaction`.
- **Not carried along.** Bundles and replication have the versions, not the
  release.

**The signed manifest.** Make a key, give the server the private part through a
variable and keep the public one:

```sh
openssl genpkey -algorithm ed25519 -out release.key
openssl pkey -in release.key -pubout -out release.pub
```

```yaml
releases:
  signing_key_envs: [STOWHOUSE_RELEASE_SIGNING_KEY]
```

```sh
stowhouse release manifest web 2.4.0          # saves release.json and release.sig
stowhouse release verify -trusted-key release.pub release.json   # needs no server
```

The manifest lists every version with the SHA-256 of its files. Each key signs
the bytes `stowhouse-release-v1\n` followed by those of `release.json`. A release
is signed when it is made: one made without a key stays unsigned. To replace a
key, list both, give out the new public key, then remove the old one; keep the
old public key for the releases it signed. The server does not start when a
variable holds no key.

## OCI repositories

A repository of format `oci` holds container images, Helm charts and
other OCI artifacts, served through the OCI distribution spec under
`/v2/<repository>/<image>` at the root of the host
([ADR 0021](adr/0021-oci-registry.md)). Hosted oci repositories take
pushes, deletes and the referrers API, tested with crane, oras, helm,
cosign and notation and the distribution-spec conformance suite. Oci proxies of Docker
Hub, ghcr.io and other registries are served (see
[OCI proxies](#oci-proxies)), and oci groups put hosted and proxied
images under one registry prefix (see [OCI groups](#oci-groups)).

```yaml
repositories:
  - name: images            # clients use stowhouse.example.com/images/<image>
    format: oci
    type: hosted
    hosted:
      deployment: disable_redeploy   # read_only refuses every push and delete
      # max_upload_bytes: 10737418240   # per blob; the oci default, 10 GiB
    oci:
      immutable_tags: ["v*"]   # tags that never move; others (latest) do
      # redirect_downloads: true   # layers come from the object store itself
    policy: [min-age]
```

- **Names.** A client's image reference is
  `<host>/<repository>/<image>[:<tag>|@<digest>]`, for example
  `stowhouse.example.com/images/library/nginx:1.27`. The image needs at
  least one path component after the repository: `<host>/images/app:1.0`
  works, `<host>/images:1.0` names no image (`NAME_UNKNOWN`). The repository name
  must also be a valid OCI name component (lowercase letters and digits,
  separated by `.`, `_`, `__` or runs of `-`); validation says so.
- **`/v2/` is reserved.** It is always routed to the OCI registry, and
  `metrics.path` may not be under it. OCI clients expect `/v2/` at the root
  of the host, so behind a reverse proxy stowhouse needs a host of its own
  for them (a `server.base_url` with a path does not help).
  A hostname can name one repository, so that images are
  `<host>/<image>`: see [Hostnames for a repository](#hostnames-for-a-repository).
- **Credentials.** `docker login`, `crane auth login`, `oras login` and
  `helm registry login` with any username and a stowhouse token as the
  password. `GET /v2/` tells clients whether they need credentials (401
  with a Basic challenge, or 200 when every oci repository is open to
  [anonymous reads](#anonymous-read-per-repository)). Reads need `read`, pushes `write` and
  deletes `delete`, each with the image name as the path for token path
  patterns: `paths: ["acme/*"]` covers `images/acme/app` but not
  `images/other/app`. Clients that want the registry token flow (a Bearer
  challenge and a token endpoint) get it with
  [Registry tokens](#registry-tokens); Basic keeps working beside it.
- **Pushing.** `docker push`, `crane push`/`append`/`copy`, `oras push`
  and `attach`, `helm push oci://<host>/<repository>` and `cosign sign`
  work as against any registry. Blobs arrive monolithically or through an
  upload session that any replica can continue (its state is in Postgres,
  its chunks in the blob store); an idle session expires after 24 hours.
  A principal may hold 256 open sessions (429 `TOOMANYREQUESTS` past
  that), a session 10 000 chunks, and every chunk but the last must be at
  least 1 MiB (advertised as `OCI-Chunk-Min-Length`). A failed final `PUT`
  (a blob store hiccup, say) leaves the session for the client to retry;
  two `PUT`s racing on one session complete it once, the other getting
  409. Blob publishes are audited as `hosted_publish`, mounts with
  `mounted_from` and counted as result `mounted` without bytes.
  Each blob is limited by `hosted.max_upload_bytes`, 10 GiB by default
  for oci (413 `SIZE_INVALID` over it); a manifest by 4 MiB. A manifest
  that references a blob or child manifest the image does not hold is
  `MANIFEST_BLOB_UNKNOWN`: push the blobs first, as clients do.
  `crane copy` between images (or repositories the token may read) mounts
  the layers instead of sending them again.
- **Tags** move freely by default, so pushing `latest` again works. Tags
  matching a pattern in `oci.immutable_tags` (`path.Match` syntax, `"*"`
  for every tag) are set once: pushing another manifest under one, or
  deleting it, is 409 `DENIED`, and so is deleting the manifest it points
  at. `hosted.deployment` does not freeze tags for oci (a manifest is
  content-addressed, so there is nothing to redeploy); `read_only`
  refuses every push and delete.
- **Tags on a push by digest.** `PUT
  /v2/<repository>/<image>/manifests/<digest>?tag=<tag>&tag=<tag>` stores
  the manifest and points each named tag at it in one request, and
  answers with one `OCI-Tag` header per tag set. It is from the
  distribution spec's main branch, which has no release yet, so clients
  that do not know it are unaffected and ones that do stop pushing each
  tag separately. The push is all or nothing: an invalid tag, more than
  64 of them or a query that does not parse is 400 `MANIFEST_INVALID`, an immutable tag
  (`oci.immutable_tags`) that points elsewhere is 409 `DENIED`, and then
  neither the manifest nor any tag is written. It is audited as one
  `hosted_publish` (or `hosted_overwrite`) with `tags` and, for tags it
  moved, `previous_tags`. On a push by tag the parameter is ignored. A
  group passes it to its writable member.
- **Deleting.** `crane delete`, `oras manifest delete` and `DELETE` of
  `/v2/<repository>/<image>/manifests/<tag or digest>` and
  `.../blobs/<digest>` with a `delete` token: a tag is untagged, a digest
  deletes the manifest and every tag on it, a blob is unlinked from the
  image. A manifest or blob still referenced by another manifest of the
  image (an index's child, an image's layer) is 409 `DENIED` naming it;
  delete the referencing manifest first. Deleted content stays in the
  blob store until blob garbage collection (M5). The
  [trash can](#trash-can) does not cover oci repositories: a deleted tag
  or manifest is final, and can be pushed again without uploading layers
  while garbage collection has not removed them (`gc.sweep_delay`).
- **Referrers.** `GET /v2/<repository>/<image>/referrers/<digest>` (used
  by `oras discover` and cosign) lists the image's manifests whose
  `subject` is the digest, with their artifact type and annotations,
  filtered by `?artifactType=`. A listing is paged at 1 000 referrers or
  about 4 MiB, with a `Link` header naming the next page; annotations
  over 16 KiB are left out of the listing (the manifest keeps them). A pushed manifest with a subject is
  answered with `OCI-Subject`. The listing of a subject the repository's
  policy refuses is 403 `DENIED`; the referrers listed are not filtered
  by policy, as tag listings are not.
- **Policy.** Rules judge manifests, as `oci:<image>@<digest>`; a pull by
  tag is judged on the digest the tag points at. Publish-stage rules
  (ADR 0024) judge each manifest push the same way before it is stored: a
  refused push is 403 `DENIED` and leaves no manifest or tag (the blobs it
  named stay unreferenced); blobs alone are not judged. A manifest's publish time
  is when it was stored, so `min-age` holds a fresh image back. A refused
  manifest is 403 `DENIED` with the rule and reason. `osv-malicious` is
  refused on an oci repository (OSV has no OCI data). Blobs are served
  without an evaluation; they are reachable through a manifest only. A
  tag listing includes tags whose manifest policy refuses; pulling that
  manifest is what fails. A cosign signature or attestation manifest is
  judged by the image it signs (see
  [OCI signatures and attestations](#oci-signatures-and-attestations)).
- **Digests** are SHA-256 only. A manifest asked for by a digest of
  another algorithm is `MANIFEST_UNKNOWN`; a blob, `UNSUPPORTED`.
- **Resumed downloads.** A blob `GET` honours one `Range` (`bytes=N-` or
  `bytes=N-M`) with 206, and answers 416 past the blob's end. Only the
  range is read from the blob store (on S3, Azure and GCS, a ranged request), so a
  resumed download costs the bytes it sends. A range is not checked
  against the blob's digest, which covers the whole blob: the client
  checks the layer it assembled, and a `GET` without `Range` is checked
  by stowhouse as before. An S3-compatible store that ignores `Range`
  still works, at the cost of reading the blob up to the range's end.
  A range is checked against the size the blob was linked with: a blob of
  another size in the store is a 500 with nothing sent. A blob linked
  before sizes were recorded has no size until the usage reconcile job
  measures it; until then each range of it is served from a read of the
  whole blob, which checks the digest, and a mount from it reads the blob
  once for the same check.
- **Damaged blobs.** A blob whose content no longer has its digest is
  never served whole: the download is cut off and the error is logged
  (`oci: content stream failed`). When the damage changed the blob's size
  (a truncated object), ranges are refused too, and the next push of that
  digest repairs it: the S3, Azure and GCS stores replace an object whose size is not
  the uploaded content's, and the filesystem store always writes the
  upload over the file. So `docker push` of an image that has the layer
  repairs it for every repository that links it. Damage that kept the
  size is not repaired by a push to those stores (the object is taken for the
  sound one and not uploaded again), and a range of it is served for the
  client to refuse: replace the object in the bucket with the sound
  content, at the same key.
- **Errors** carry the spec's JSON body
  (`{"errors":[{"code":"MANIFEST_UNKNOWN","message":"..."}]}`), including
  authentication refusals, and every `/v2/` response carries
  `Docker-Distribution-API-Version: registry/2.0`.
- **Isolation.** A digest is visible only under the repository and image
  that hold it: knowing a layer's digest gives no access to it through
  another image.
- **Tag listing.** `GET /v2/<repository>/<image>/tags/list` lists tags in
  byte order, paged with `n` and `last`; a listing without `n` stops at
  10 000 tags and links to the next page in a `Link` header.
- **Catalog.** `GET /v2/_catalog` (`crane catalog <host>`) lists the images
  the caller may pull, of every oci repository, as `<repository>/<image>`
  in byte order ([ADR 0079](adr/0079-oci-catalog-and-cloud-registry-credentials.md)).
  A token's `paths` narrow it where they narrow pulls (they do not on a proxy).
  A hosted repository lists images with at least one manifest, a proxy those
  in its cache, a group what its members would serve through it. Images
  whose manifests policy refuses are listed, as their tags are. It is paged
  with `n` and `last` and a `Link` header, at most 1 000 names a page.
  Without credentials it lists the repositories open to
  [anonymous reads](#anonymous-read-per-repository), and is a 401 when there
  are none. A page may be short and still link to the next one: a
  request looks at no more than 100 000 names. A token whose patterns all
  start with a wildcard (`*/app`) can get a 400 `UNSUPPORTED` on a large
  store; give it patterns with a fixed start.
- **Audit and metrics.** Every manifest and blob served is a `serve` audit
  event (manifests with their policy verdict) and counted in
  `stowhouse_blob_bytes_served_total`. A manifest push is a
  `hosted_publish` event (`hosted_overwrite` when it moved a tag, with the
  previous digest), a delete `hosted_delete`, a refused write
  `hosted_refuse`; blob and manifest uploads are counted in
  `stowhouse_hosted_uploads_total{format="oci"}`.
- **Layers from the object store.** With `oci.redirect_downloads` clients fetch
  blobs from S3, Azure or Google Cloud Storage with a signed URL, see
  [Downloads from the object store](#downloads-from-the-object-store).
- **docker** itself is tested by hand before a release (the CI runners
  have no Docker daemon); crane, oras, helm, cosign and notation run in CI
  ([ADR 0005](adr/0005-formats-ship-with-real-client-tests.md)).

### Registry tokens

Off by default. With a key, stowhouse serves the token endpoint of the
distribution token specification and accepts the tokens it issues
([ADR 0144](adr/0144-registry-tokens-and-repository-hostnames.md)):

```yaml
oci:
  token_auth:
    key_file: /etc/stowhouse/registry/key   # at least 32 random bytes, the same on every replica
    challenge: basic                        # basic (default), bearer or both
    token_lifetime: 5m                      # 1m to 1h
    # previous_key_file: /etc/stowhouse/registry/previous-key
    # service: stowhouse                    # the challenge's service; the host by default
```

Make the key with `head -c 48 /dev/urandom | base64 > key`, readable by
stowhouse alone. It is another key than `auth.token_exchange`'s and
`auth.download_links`'s.

- **Turning it on takes two restarts.** First set `key_file` on every
  replica and leave `challenge: basic`: the endpoint exists and tokens are
  accepted, and no client sees a difference. Then set `challenge`. In the
  other order a replica would send clients for tokens that another cannot
  check.
- **`challenge`** is what a 401 under `/v2/` carries. `bearer` sends clients
  to `GET <host>/v2/token`; `both` sends the Bearer challenge and then the
  Basic one, for a client that knows only Basic. Credentials sent as Basic
  are accepted in every mode: `docker login` and existing pipelines need no
  change.
- **What a token may do** is the scopes the client asked for
  (`repository:<repository>/<image>:pull,push`, `delete`,
  `registry:catalog:*`), cut to what the credential it presented may do at
  that moment: its scopes, repositories and `paths`, the roles and bindings
  of its owner, and the anonymous-read settings. A scope the credential may
  not have is left out, and the request that needs it is 401 with
  `error="insufficient_scope"`.
- **A token ends with the credential it was issued for.** Every request
  with a registry token looks that credential up again: revoke or rotate
  the token, end the agent run, change the federation rule or take the
  owner's rights away, and the registry token stops or narrows at the next
  request, on every replica. It is also never good for longer than the
  credential's own expiry, and it is checked against the credential's
  `allowed_cidrs`. The audit log and the access log name the credential,
  not the registry token; issuing one is logged (`registry token issued`)
  with the principal, the token's id and its expiry.
- **`token_lifetime`** bounds what that lookup cannot see: a token issued
  for a CI platform's JWT lives until the JWT would have expired at most,
  and a token copied out of a log is useless soon after. Clients fetch
  another when one expires.
- **Without credentials** the endpoint issues a token for what anonymous may
  pull ([anonymous reads](#anonymous-read-per-repository)), and for nothing
  else. A wrong password is 401, not anonymous.
- **Only `GET` is served.** The OAuth2 form (`POST`) is 404 and no refresh
  token is issued; docker then asks with `GET`, as it does of registries
  without that form.
- **Registry tokens work under `/v2/` only**, not for `/repository/`, the
  admin API or the token endpoint itself.
- **Rotating the key.** Put the current key in `previous_key_file` and a
  new one in `key_file`, restart every replica, and remove
  `previous_key_file` after `token_lifetime`. Tokens signed with the
  previous key are accepted meanwhile; none is signed with it.
- **Failed attempts.** A wrong password at the endpoint and a token with a
  wrong signature count against the failure limit of the client's address,
  as other failed authentications do. An expired token does not.
- **Behind a reverse proxy** the challenge's realm is built from
  `server.base_url`, or from the request's host as
  [`server.trusted_proxies`](#a-proxy-on-a-bare-host) lets it be known. The
  proxy must pass `/v2/token` on, which the `/v2/*` of the examples does.
- **Clients.** crane (go-containerregistry, which ko, cosign and kaniko
  use) and containerd's registry client (which BuildKit, nerdctl and the
  kubelet pull through) run against `bearer` and `both` in the end-to-end
  tests. The docker daemon, podman and skopeo were not run with it: try the
  client you depend on with `challenge: both` before switching to `bearer`.

### Hostnames for a repository

`oci.hosts` lets a hostname stand for one oci repository, so that an image
is `images.example.com/team/app` instead of
`stowhouse.example.com/images/team/app`
([ADR 0144](adr/0144-registry-tokens-and-repository-hostnames.md)):

```yaml
oci:
  hosts:
    - {host: images.example.com, repository: images}
    - {host: "*.registry.example.com"}   # <name>.registry.example.com is the repository <name>
```

- An entry is a hostname and its repository, or a wildcard, whose first
  label is the repository's name. One wildcard at most, for one label; a
  listed hostname wins over it. Up to 256 entries. A hostname may not be
  the host of `server.base_url`.
- Only `/v2/` is mapped: on such a host `/v2/<image>/...` is the
  repository's `/v2/<repository>/<image>/...`, for hosted repositories,
  proxies and groups. The long form keeps working on the main host, and
  both name the same images, tags and digests.
- `GET /v2/_catalog` on a mapped host lists that repository's images. The
  token endpoint is on the mapped host too, so `docker login
  images.example.com` is what a client needs.
- A cross-repository mount on a mapped host names an image of the same
  repository. To mount from another stowhouse repository use the long form.
- **DNS, TLS and the proxy are yours.** The names must resolve to stowhouse
  or its proxy, and the certificate must cover them (a wildcard certificate
  for a wildcard entry). A reverse proxy or ingress must route the names to
  stowhouse and pass the `Host` header on, or set `X-Forwarded-Host` and be
  listed in `server.trusted_proxies`; a forwarded host from any other
  address is ignored. The nginx and Caddy examples pass both, and need the
  names added to `server_name` or the site address. In the Helm chart add
  the names to `ingress.hosts` and to the certificate.
- The client set-up snippets of the UI show the hostname when one names
  the repository. Sandbox profiles use the long form.
- There is no port per repository: a hostname needs a DNS record and a
  certificate name, a port a listener, a Service and a firewall rule each.

### OCI proxies

An oci proxy pulls through to an upstream registry and caches what it
fetched ([ADR 0030](adr/0030-oci-proxy.md)). Clients pull
`<host>/<repository>/<image>` as from a hosted repository; pushes are
refused (405).

```yaml
repositories:
  - name: dockerhub          # docker pull stowhouse.example.com/dockerhub/alpine:3.20
    format: oci
    type: proxy
    upstream:
      url: "https://registry-1.docker.io"
      token_realm_hosts: [auth.docker.io]
      timeout: 10m             # bounds a whole layer download
      # credentials: {username_env: DOCKERHUB_USER, password_env: DOCKERHUB_TOKEN}
    policy: [min-age]
  - name: ghcr               # stowhouse.example.com/ghcr/<owner>/<image>
    format: oci
    type: proxy
    upstream:
      url: "https://ghcr.io"
      artifact_hosts: [pkg-containers.githubusercontent.com]
      timeout: 10m
```

For Amazon ECR, Google Artifact Registry and Azure ACR see
[Cloud registries](#cloud-registries-ecr-artifact-registry-acr).

- **Caching.** A manifest by tag is metadata: cached for `metadata_ttl`,
  revalidated after it, served stale within `max_stale` when the upstream
  is down, a 404 remembered for `negative_ttl`. The revalidation is a
  `HEAD`: when the upstream's `Docker-Content-Digest` is the cached
  manifest's digest, nothing is downloaded, and Docker Hub, which counts
  manifest `GET`s against the pull limit, counts nothing. A `GET` follows
  only when the tag has moved or the upstream's `HEAD` has no usable
  digest. A manifest by digest and a
  blob are fetched once, checked against their digest, and served from the
  blob store from then on. Tag listings and the referrers API come from
  the upstream under `metadata_ttl`.
- **Layers from the object store** work as for a hosted repository
  (`oci.redirect_downloads`, see [Downloads from the object
  store](#downloads-from-the-object-store)), once stowhouse has the blob.
- **Referrers.** The listing is the upstream's, filtered by
  `?artifactType=` by stowhouse, after the subject is fetched and judged.
  A subject the upstream does not hold lists none (200, an empty index)
  when the upstream has the referrers API, which stowhouse learns from one
  probe request per image (a 200 remembered in each replica's memory for
  an hour, a 404 for `negative_ttl`), and is 404
  `MANIFEST_UNKNOWN` when it has not. An upstream without the API answers
  404 for every subject, and clients fall back to `sha256-<hex>` tags.
- **Digests are verified.** Content whose SHA-256 is not the digest it
  was asked by is answered 502, never cached, audited as `deny` by rule
  `oci-digest` and counted in `stowhouse_integrity_failures_total`.
- **Docker Hub.** Set `token_realm_hosts: [auth.docker.io]` (its bearer
  realm); its blob CDN hosts are the `artifact_hosts` default. On Docker Hub a
  one-component name gets `library/`: `dockerhub/alpine` and
  `dockerhub/library/alpine` are one image. Anonymous pulls share Docker
  Hub's low per-IP limit; credentials of an account raise it.
- **SBOMs** that BuildKit attached to the images are indexed with
  `oci.index_upstream_sboms`, see [SBOMs of upstream
  images](#sboms-of-upstream-images).
- **Rate limits.** A 429 (or 503) with `Retry-After` opens the circuit
  breaker until then (at most an hour): no request goes upstream, cached
  tags are served stale, and clients get 429 `TOOMANYREQUESTS` or 503 for
  what is not cached. This holds for every proxy format.
- **Policy.** Rules judge manifests by digest. For `min-age`, the publish
  time is the first time stowhouse fetched the digest from the upstream,
  recorded once for all replicas (the image's own `created` is the
  author's claim). The first pull of a new image through a `min-age`
  repository is therefore refused (403 `DENIED`, with the rule and the
  date it will be allowed) until the age has passed. A platform manifest
  pulled by digest may count from when the first index listing it was
  fetched; a pull by tag counts from the tagged manifest's own first
  fetch. `osv-malicious` is refused for oci.
- **Upstream refusals.** A 401 or 403 from the upstream after the bearer
  challenge (a private image without credentials, or a name that does not
  exist on Docker Hub) is 502 `DENIED`, and is answered from memory for 30
  seconds per path.
- **Tag listings** are read from the upstream in pages of 1000 and
  answered complete up to 10 000 tags, with a `Link` beyond; `last` must
  be a valid tag.
- **Read access** is decided per repository, as for the other proxies;
  token path patterns scope hosted content, not proxied images.

### OCI groups

An oci group serves its members' images under one registry prefix,
`<host>/<group>/<image>` ([ADR 0041](adr/0041-oci-group-repositories.md)),
with the rules of every group (below) applied per image name.

```yaml
repositories:
  - name: containers     # docker pull stowhouse.example.com/containers/library/alpine:3.20
    format: oci
    type: group
    group:
      members: [images, dockerhub]   # images is hosted, dockerhub a proxy
      writable_member: images        # docker push .../containers/acme/app lands here
      exclusive: ["acme/**"]         # never asked of dockerhub
```

- **Pulls.** A manifest (by tag or digest) or blob comes from the first
  member, hosted members first, that has it, streamed with that member's
  `Docker-Content-Digest`. A member's policy refusal (403 `DENIED`) is
  final: the digest is not served from a later member.
- **Internal image names.** When no hosted member has what was asked, the
  group asks them whether they hold the image name at all; if one does
  (any manifest or blob under it, or a claim of it), the answer is 404
  and no proxy is asked, so a public registry cannot add a tag or digest
  to an internal image. Names matching `group.exclusive` (lowercase
  image-name patterns in token path syntax, `acme/**`) are never asked of
  a proxy.
- **Image name claims.** A hosted oci repository claims an image name
  with the first request of its first push (the upload session, a mounted
  blob or a manifest), as an npm or PyPI publish claims a package name
  (see Dependency confusion under Group repositories). A first push is
  protected while it is still uploading, also when its first request
  carries a whole blob (`POST …/blobs/uploads/?digest=`): the name is
  claimed before the body is read, and stays claimed when the body is
  refused. A name stays internal after
  every manifest and blob under it is deleted, or its upload is
  cancelled, until an admin releases the claim:
  `GET /api/v1/hosted/{repo}/claims` lists the claimed image names and
  `DELETE /api/v1/hosted/{repo}/claims/{name}` releases one (the name
  URL-escaped; 409 while it has a manifest, a blob or an upload session,
  an expired session included until the sweep removes it; audited as
  `hosted_claim_release`). Read directly, a claimed name with nothing
  under it lists no tags (200) instead of answering `NAME_UNKNOWN`.
  Upgrading claims the names that exist (migration 0027), and
  replication targets and bundle importers are upgraded before their
  sources (see Upgrades). During a
  rolling upgrade, do not release an image name's claim until every
  replica runs this release: a replica of the previous one releases it
  while manifests or blobs remain. A replication target's claim carries
  the source's writer and time: the feed sends a name's claim before its
  content, and a claim the target made by itself from content that came
  first is corrected when the name is next sent (or by re-seeding the
  repository). Names that must
  be internal before their first push, and whole namespaces, still go in
  `exclusive`. A registry that pushes a new image name per build keeps a
  row per name; retention does not release names.
- **Tags and referrers.** `tags/list` is the sorted union of the members'
  tags (only the hosted members' when one holds the name), paged by the
  group with `n`, `last` (which must be a tag) and `Link`. The referrers
  API is the hosted member's listing when a hosted member holds the
  subject, and otherwise the union of the members' listings by digest, an earlier member's
  descriptor winning, filtered by `artifactType` by the group (members are
  asked unfiltered) and paged by the group. Every member is asked for its
  listing after `last`; when a member's listing has a next page, the
  group's page ends at the last key that member listed and carries a
  `Link`, so following the group's `Link` pages lists everything, however
  many pages a member has. A member that says it has more but lists
  nothing after `last` is answered 502. A subject no member holds lists
  none (200, an empty index) when every proxy member's upstream has the
  referrers API; when one of them has no listing the group answers 404, so
  that clients read that upstream's `sha256-<hex>` tags. Both listings carry
  `Cache-Control: no-cache`; the group caches nothing itself.
- **Pushes** (upload sessions, manifests, tag and blob deletes) go to
  `writable_member`, which checks the token's `write` or `delete` on
  itself (an upload session's `GET` included); Locations point at the
  group, so clients keep talking to it. A cross-repository mount from
  `<group>/<image>` mounts from that image of the writable member only,
  under the token's own `read` there; anything else opens an upload
  session (202). Without a writable member, pushes are 405 `UNSUPPORTED`.
- **A push and a pull of the same tag can differ.** A push through the
  group lands in `writable_member`, but a pull walks the members in order:
  if an earlier hosted member also has that image name and tag, the pull
  returns its manifest, not the one just pushed. List `writable_member`
  first among the hosted members, or keep image names to one hosted
  member, when that matters.
- **Runtime.** Oci repositories, groups included, can be created, edited
  and exported at runtime through the API and the UI's JSON mode; the
  remote, hosted and group create forms have `oci` as a format, the remote
  form with *Token realm hosts* under
  *Advanced* for Docker Hub.
- The distribution-spec conformance suite runs against a group as well as
  a hosted repository, and crane and oras push and pull through a group
  in the e2e tests.

## Generic proxy repositories

A generic proxy caches the files of a web server: release archives,
installers, tool downloads. `/repository/<name>/<path>` is
`<upstream.url>/<path>`. Design:
[ADR 0066](adr/0066-generic-proxy-repositories.md).

```yaml
repositories:
  - name: github-tool
    format: generic
    type: proxy
    upstream:
      url: "https://github.com/acme/tool/releases/download"
      # GitHub redirects a release download to this host.
      artifact_hosts: [release-assets.githubusercontent.com]
      timeout: 10m                  # bounds a whole download; default 60s
      # max_artifact_bytes: 5368709120   # per file; the default, 5 GiB
      include: ["v*/**"]            # optional: nothing else is fetched
    generic:
      immutable: ["v*/**"]          # optional: never changes once published
      checksums:                    # optional: SHA-256 by path
        v1.4.0/tool-linux-amd64.tar.gz: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
```

- **Changed files.** Nothing says whether a file on a web server can
  change. A cached file is used for `metadata_ttl` (default 5 minutes), then
  revalidated with its `ETag` or `Last-Modified`; an upstream that sends
  neither is downloaded from again. While upstream is down a cached file is
  served for `max_stale` longer, then 503. A 404 is remembered for
  `negative_ttl`. Files that match `generic.immutable` are kept for good and
  never asked for again, also when upstream is gone; list only paths that
  carry a version.
- **Pinned files.** Content whose SHA-256 is not the one in
  `generic.checksums` is neither cached nor served: 502, and a denial by
  rule `generic:checksum` in the audit log. A pin added later also applies
  to the cached copy. A pinned file is immutable. In a group, a 502 of one
  proxy lets the next proxy answer: give every proxy of the group the same
  pins.
- **No policy rules.** A file has no version, publish time or known
  vulnerability, so no rule could judge it: `policy` on a generic proxy is
  refused when the configuration is loaded. Limit it with `include` and
  `exclude`, and pin what matters.
- **Redirects** may lead to the upstream's own origin or, over https on port
  443, to a host in `artifact_hosts`; any other is 502 and not followed. The
  refused host is in the server log. Credentials of `upstream.credentials`
  are sent to the upstream's own host only.
- **Paths** are decoded and written in one form, so each file has one URL
  upstream and one cache entry. `..`, empty segments, an encoded `/`, `\`
  and white space are 400, as is `@` after the first character: a release
  whose tag is `pkg@1.0` cannot be fetched. A query string is 400: it is
  never sent upstream.
- **No listing.** A directory is 404, and upstream's index page is not
  served. `?archive=` on one is 400.
- **Responses** have `ETag` and `X-Checksum-Sha256` of the content, the
  upstream's `Content-Type`, and take one byte range (`curl -C -`). The first
  request, `HEAD` too, downloads the whole file before it is answered.
- **Disk.** Cached files count in the repository's usage, and
  `cache.max_bytes` and `retention.unused_for` evict them
  ([Storage quotas](#storage-quotas)).
- **In a group** hosted members are asked first. A path published once in a
  hosted member is never taken from a proxy, also after it was deleted,
  until an admin releases its claim. A
  path nobody published yet is: keep a whole internal directory away from
  proxies with `group.exclusive: ["acme/**"]`.

## Group repositories

A group (`type: group`, npm, PyPI, [go](#go-groups), [cargo](#cargo-groups), Maven, generic, oci, [helm](#helm-chart-repositories), [nuget](#nuget-repositories), [conda](#conda-channels), [rubygems](#rubygems-repositories), [terraform](#terraform-and-opentofu), [composer](#composer-php), [conan](#conan-cc), [apk](#alpine-apk-repositories), [pub](#pub-repositories-dart-and-flutter), [swift](#swift-package-registries), [apt or rpm](#apt-and-rpm-groups)) serves its `group.members`
from one URL: one registry or index URL for clients, hosted packages and
proxied public ones side by side.

- **Reads.** A token that may read the group reads every member through
  it, with the group's path patterns, and needs no grant on the members.
  Without a token a group is readable only while it and every member are
  open ([Anonymous read per repository](#anonymous-read-per-repository)).
  npm packuments and PyPI project pages are merged (an earlier member wins
  a version or file both have, and an npm dist-tag both set); the
  directory listings of hosted generic members are merged (a generic proxy
  lists nothing); artifacts come from the first member, in
  order, that has them. Every URL in merged metadata points at the group.
  A member's policy refusal (403) is final: no later member is asked.
  Policy is the union in member order: a version an earlier member's
  policy refuses is left out of every later member's contribution too.
- **Dependency confusion.** When a package or project name exists in any
  hosted member, proxy members are not asked about it at all, so a public
  package that takes an internal name, at whatever version, never shows in
  the group or downloads through it. A name stays "existing" after every
  version of it is unpublished or deleted: the first publish
  claims it (for a generic file, its path), and only an admin releases a claim
  (`DELETE /api/v1/hosted/{repo}/claims/{name}`, 409 while anything is
  still published under it; `GET /api/v1/hosted/{repo}/claims` lists
  them; audited as `hosted_claim_release`). Names that must never come
  from a proxy, even before their first publish, go in
  `group.exclusive` (below). Hosted members are asked first, and if any
  of them fails (5xx, not served) the whole request fails with that
  answer and `Cache-Control: no-store`, even when another hosted member
  has the name: the group neither falls back to a proxy nor merges
  without it. List hosted members before proxies so their precedence is
  obvious.
- **Exclusive names.** `group.exclusive` lists name patterns only hosted members serve; a matching name is never
  asked of a proxy and is 404 unless a hosted member has it (Nexus
  routing rules, Artifactory include/exclude patterns). Patterns use the
  token `paths` syntax: '/'-separated segments, `*` and `?` match within
  one segment, `**` any number of segments. npm names match with their
  scope (`@acme/*` is every package of the scope); PyPI names match
  normalized, so patterns are lowercase with `-` (`acme-*`); oci image
  names match as they are, lowercase (`acme/**`); a generic file's name
  is its path (`acme/**`); Maven names are
  `<groupId>:<artifactId>`: `["com.acme:*", "com.acme.*"]` is groupId
  `com.acme` and its subgroups (`*` does not stop at a dot, so `com.acme*`
  would also match `com.acmecorp`).
- **Writes.** `npm publish`, `uv publish`, dist-tag changes, deprecation,
  unpublish, generic `PUT`/`DELETE` and oci pushes sent to the group go to
  `group.writable_member`, which checks the token's `write` or `delete` on
  *that member*: a token with `write` on the group alone cannot publish.
  Without a writable member, writes get 405. What npm reads in order to
  change a package (`npm publish`, `unpublish` and `deprecate`, by the
  `Npm-Command` header, and `?write=true`) is the writable member's own
  packument, so a first internal publish of a name the public registry
  also has is not refused for an "older" version.
- **Runtime groups** may name runtime repositories. A runtime repository
  that a group names cannot be deleted (409), and a group cannot be saved
  naming one that was deleted meanwhile. A group resolves its members at
  every request, so a member changed at runtime takes effect in its groups
  at once; a member that is briefly not served answers 503 through the
  group.
- **Limits.** A group holds its members' metadata documents in memory to
  merge them: at most 128 MiB per request across all members (502
  beyond). All groups of a server share `server.group_merge_memory`
  (bytes, default 1073741824 = 1 GiB, must be positive): a request that
  cannot reserve what it buffers within 2 seconds answers 503 with
  `Retry-After: 5`. Size it to the concurrent merges you expect (a busy
  npm group with large public packuments needs several hundred MiB); it
  should be at least 128 MiB, or the largest merges can never run.
  Artifacts are streamed, never buffered.

```yaml
repositories:
  - name: npm-all
    format: npm
    type: group
    group:
      members: [npm-internal, npm]   # hosted first; npm is the proxy
      writable_member: npm-internal  # optional; without it writes are 405
      exclusive: ["@acme/*"]         # optional; never asked of npm
```

Clients then use the group's URL for installs and, with a writable
member, for publishing (`.npmrc` `registry=` and the PyPI index URL point
at `/repository/npm-all/` and `/repository/pypi-all/simple/`). A runtime
repository that runtime groups name cannot be changed to another format,
into a group, or (the writable member) into anything but hosted: the
update is refused with 409 naming the groups. Design:
[ADR 0019](adr/0019-group-repositories.md).

## npm login, logout and audit

[ADR 0069](adr/0069-npm-login-and-audit.md). These work on npm proxy, hosted
and group repositories; people should use the group.

```sh
npm config set registry https://stowhouse.example.com/repository/npm-all/
npm login      # prints a link; approve it in the web UI
npm whoami     # npm-login-3f9c0a51be77
npm audit
npm logout     # revokes the token
```

**Login.** `npm login` prints a link to the web UI. Someone signed in there
sees which repository, address and client ask, and approves or denies. npm
then gets a personal token of theirs that reads that repository for 90 days
(or what `auth.default_token_lifetime` and `auth.max_token_lifetime` say),
and publishes if they ticked the box. It is listed and revoked like any other
("Tokens").

- It needs `ui.enabled`, and `server.base_url` must be the address both npm and
  the browser reach. Without `auth.repository_roles` only admins have personal
  tokens, so only they can approve.
- A link works for 10 minutes, once. **Approve only a login you started**:
  whoever started it gets the token. If its address is not yours, the page
  says so and asks again.
- The address shown is right only if `server.trusted_proxies` is.
- Resetting or changing a person's password, changing their role, or disabling
  them also ends a login they approved that npm has not collected yet.
- `npm login --auth-type=legacy`, which sends a password, is refused.
- `npm logout` revokes only tokens that belong to a person. It refuses a
  service token, which others may use.
- With several replicas a new token may be refused with 401 by the others for up to
  `runtime_repositories.poll_interval`.
- stowhouse's access log has neither the values in the links nor the token
  that `npm logout` puts in the path. A reverse proxy's log may: leave out
  query strings, and paths with `/-/user/token/`.

**Audit.** A proxy asks its upstream for the advisories of the packages in the
tree; a group asks all its proxies. npm does this with every install unless
`audit=false` is set.

- **What leaves** is package names and versions, never the project's name. Not
  sent are names a hosted npm repository here holds or has claimed, names that
  match `internal_names` of the repository's dependency-confusion rules, names
  `upstream.include` and `upstream.exclude` refuse, and for a group the names
  of `group.exclusive`. Any other name is sent, such as a private workspace
  package nobody published: add its scope to `upstream.exclude`.
- npm prints how many packages were left out. They were **not audited**.
- 404 means that the upstream has no audit, or that the repository is hosted.
  503 can mean that the claims could not be read; nothing was sent then. The
  log says which.
- A failing audit does not open the repository's circuit breaker.
- pnpm works too. **yarn 1 sends its audit to the public registry whatever
  registry is configured**, so its names do leave; block
  `registry.yarnpkg.com` or do not run it.

### What a build used and where it ran

A [build record](#build-records) can also say what the run used and where it ran
([ADR 0145](adr/0145-query-language-and-build-details.md)). All of it is
optional:

```json
{
  "started_at": "2026-12-01T10:00:00Z", "finished_at": "2026-12-01T10:02:30Z",
  "revision": "0f343b0",
  "vcs": {"url": "https://git.example.com/acme/web.git", "branch": "main"},
  "agent": {"name": "github-actions", "version": "2.330"},
  "issues": [{"key": "WEB-12", "url": "https://issues.example.com/WEB-12"}],
  "environment": {"RUNNER_OS": "Linux"},
  "artifacts": [{"repository": "npm-staging", "package": "@acme/web", "version": "2.1.0", "module": "ui"}],
  "dependencies": [
    {"module": "ui", "package": "left-pad", "version": "1.3.0", "scope": "dev",
     "sha256": "…", "repository": "npm"}
  ]
}
```

`stowhouse build` writes it for you:

```sh
stowhouse artifact put -json dist/ files/web/2.1.0/ > put.json
stowhouse build publish -ci -from-put put.json -sbom bom.cdx.json \
  -env RUNNER_OS -env NODE_VERSION web "$GITHUB_RUN_NUMBER" npm-staging/@acme/web@2.1.0
stowhouse build show web 1432
stowhouse build diff web 1431 1432          # what was published and what was used
stowhouse build promote web 1432 npm-staging=npm-prod
stowhouse build import build-info.json      # a JFrog Build Info document
```

- **Dependencies are what the job says.** Nothing is checked against what is
  stored. One with a `repository` is shown only to who may read that package
  there; `hidden_dependencies` counts the others.
- **Environment.** `publish` sends only the variables named with `-env`, never
  the whole environment. A value whose name has `TOKEN`, `SECRET`, `KEY`,
  `PASSWORD` or the like, or that looks like a key, an authorization header or a
  URL with a password, is sent and stored as `[redacted]`; the server does the
  same for other clients. This is a net and not a guarantee: name only what is
  not secret. The environment is shown only to a caller that may read every
  artifact of the build.
- **`-from-put`** takes the `-json` output of `artifact put` and pins each file
  by the digest that was uploaded. **`-sbom`** takes CycloneDX JSON; its
  components become dependencies. **`-ci`** fills the run's URL, the revision,
  the branch and the CI system from the variables GitHub Actions or GitLab CI
  set.
- **`import`** finds each artifact of the document by its SHA-256 with the
  [file search](#file-search), which takes the `viewer` or `admin` scope, in
  `-repo` if given. What it cannot carry over is named on stderr: artifacts the
  server does not store or that have no SHA-256, properties and environment
  variables not named with `-env`, and fields a record has no place for.
  `-dry-run` shows the report and records nothing. Upload the artifacts first.
- A list of builds does not have these fields; one build and its diff do.

## Query language

With `query.enabled`, `POST /api/v1/query` finds stored files and build records
by a condition ([ADR 0145](adr/0145-query-language-and-build-details.md)). It
is off by default; the routes then answer 404.

```yaml
query:
  enabled: true
  max_concurrent: 4     # queries one replica runs at once, 1 to 64; one more is answered 429
```

```sh
stowhouse artifact query 'repository = libs and size > 10mb and published older than 30d'
stowhouse artifact query -select repository,path,properties -sort -size 'properties.team in (web, mobile)'
stowhouse artifact query 'not build(recorded newer than 90d)'          # in no build for 90 days
stowhouse artifact query -find builds \
  'dependency(package = "org.apache.logging.log4j:log4j-core" and version = 2.14.1)'
curl -fsS -H @header -H 'Content-Type: application/json' \
  -d '{"where": "sha256 = 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}' \
  "$STOWHOUSE/api/v1/query"
```

**The language.** Conditions joined with `and`, `or`, `not` and parentheses.
A condition is a field, an operator and a value: `=`, `!=`, `<`, `<=`, `>`,
`>=`, `in (a, b)`, `not in (a, b)`, `~` for a pattern (`*` any run of
characters, `?` one), and `exists`. A value with a space or a character of the
grammar goes in double quotes. Sizes take `kb`, `mb`, `gb`, `tb`; a time is RFC
3339 or an age, `older than 30d` and `newer than 12h` (`m`, `h`, `d`, `w`).

| `find` | Fields | Relations |
|---|---|---|
| `artifacts` (the default): files of hosted versions, files of generic repositories, what proxies have cached | `repository`, `format`, `type` (`hosted`, `proxy`), `package`, `version`, `path`, `size`, `sha256`, `published`, `publisher`, `downloads`, `last_download`, `properties.<key>` | `build(…)`: a build recorded it; `used_by(…)`: a build used a file with this SHA-256. Both take the fields of a build. |
| `builds` | `name`, `number`, `recorded`, `started`, `finished`, `duration`, `revision`, `branch`, `url`, `vcs_url`, `agent`, `agent_version` | `artifact(repository, package, version)`, `dependency(repository, package, version, sha256, scope, module)` |

`GET /api/v1/query/fields` is the list as the server has it, with which fields
sort. A field without a value matches no comparison, so `not properties.team =
web` also finds what has no team. Text is compared exactly, by bytes. Images of
hosted OCI repositories are not artifacts of a query; a build's `artifact(…)`
finds them.

**Pages.** `limit` is at most 1000 (100 without it). An answer with more has
`next`; send it as `after` with the same `where` and `sort`.

**Who finds what.** Every route takes a token, also where repositories are
read anonymously, and never a web UI session. A caller finds what it may
download: rows of other repositories, and of paths that a token's `paths` or a
grant limited to paths leaves out, are dropped before a page is counted.
Builds, `build(…)` and `used_by(…)` count only repositories the caller reads
whole. What is in the [trash can](#trash-can) is not found.

**Bounds.** 4096 bytes of condition, 64 terms, 8 levels; a statement timeout
(the answer is then a 400 that says to add a condition on the repository, the
package, the digest or a property); `max_concurrent` queries at once. A query
that reads far more than its caller may see is refused with the same advice.

**Acting on an answer.**

```sh
stowhouse artifact get -out ./mirror -query 'repository = files and path ~ "web/2.1.0/*"'
stowhouse artifact rm -query 'repository = files and published older than 365d'          # names them
stowhouse artifact rm -apply -query 'repository = files and published older than 365d'   # deletes them
stowhouse artifact props set -query 'repository = libs and package = app and version = 1.0.0' reviewed=yes
stowhouse artifact props set -apply -query 'build(name = web and number = 1432)' released=2026-12
stowhouse artifact props rm -apply -query 'properties.reviewed exists' reviewed
stowhouse artifact props get libs app 1.0.0
```

- `rm -query` and `props` **change nothing without `-apply`**. They take at
  most `-limit` files or versions from the query (1000 for `rm`, 100 for
  `props`) and do nothing at all when it selects more.
- `rm -query` deletes a file of a generic repository by its path and, of any
  other hosted repository, the whole version a file belongs to, through the
  admin API (`ui.enabled`, and the rights a single delete takes). The trash can
  and the audit log see each delete as they see a single one. Its plan and its
  report name every file of such a version: one the query did not select says
  so (`"unselected": true` with `-json`) and does not count toward `-limit`.
  A query for the one wheel over 10 MB names the source distribution beside
  it before it deletes both.
- `props` goes through `POST /api/v1/query/properties`: each version is
  changed as its caller, with the permission and the audit event of a single
  change, and one that the caller may read and not write is reported
  `forbidden`. What a proxy cached has no properties and is left alone.
- `get -query` writes each file below the name of its repository. What a proxy
  cached is named and not downloaded.

Retention rules are not driven by queries.

## Package search

stowhouse searches the packages it has seen (ADR 0026): what hosted
repositories hold, and what proxies have fetched from upstream. It is
Postgres full-text search over one table, `package_search` (migration
0012), with no service to run.

- **Where.** `npm search` against an npm hosted or group repository
  (`GET /-/v1/search`); `cargo search` against a hosted cargo repository
  (`GET api/v1/crates`, ADR 0132); the web UI's Search page and `GET /api/v1/search`
  across repositories ([ui.md](ui.md)). An npm proxy repository answers
  it too (ADR 0069), from what it has fetched and never by asking the
  upstream, and only to a caller with a token, even with anonymous read on.
- **What is indexed.** A hosted package when it is published (npm: the
  description and keywords of the version tagged `latest`; PyPI: the
  upload's summary and keywords; Helm, conda and RubyGems: those of the package uploaded last;
  NuGet: those of the newest listed version;
  generic: the file path), until a delete or a move
  leaves nothing of it. One that arrives by promotion, replication or a bundle
  import is indexed the same way when it arrives, from what the repository then
  holds: the version published last, by the publish time it brought along, and for
  npm the one tagged `latest` if there is one. So the order of arrival does not
  matter, and an older version promoted after a newer one leaves the entry as it is.
  A proxy package when its metadata is fetched from
  upstream: npm with its description, keywords and `latest` version; NuGet
  with those of its newest listed version; PyPI,
  Go and Cargo by name (and latest version for Go and Cargo), as their
  protocols carry no description. A maven, oci, apt, rpm, apk, conda or rubygems package, when a
  file of it is cached (ADR 0075): with the newest cached version and its
  POM's description; the image annotations for description and version, of
  an image that has them; the version and synopsis of the .deb, or summary of
  the .rpm, cached last. An image pushed to a hosted oci repository is not
  indexed; "File search" below finds it. Metadata cached before an upgrade is
  indexed at its next refresh (`upstream.metadata_ttl`). Proxies index in
  the background, at most four documents at once per replica, with a 10 s
  timeout, and never read a document body over 16 MiB to index it (both
  skips are logged at debug level). A document stored while all four are
  busy is kept (at most 1024 per replica, the oldest given up beyond that)
  and indexed when upstream next answers 304 for it, so a package whose
  metadata never changes still reaches the index;
  `stowhouse_search_index_pending` and `stowhouse_search_index_work_total`
  show the backlog. An indexing failure is logged at
  warning level (`search: index upstream metadata`) or error level
  (`hosted: search index`, `admin: search index`, `promote: search index`,
  `bundle: search index`) and never fails the publish, promotion, replication or
  import. Deleting or creating a runtime repository drops every entry of
  its name; what a re-created hosted repository still holds is indexed again
  within the hour.
- **Queries.** Words (all must match; `-word` excludes that exact word),
  or at least 3 bytes of a name (ASCII case ignored). At most 256 bytes
  and 32 words; longer queries are refused with 400. With `pg_trgm`
  (below), 3 bytes or more also find the names similar to them, so
  `widgit` finds `widget` and `@acme/widget-core`: after the matches of
  the words, most similar first.
- **Who sees what.** The API and UI search only the repositories that
  exist and the caller may read. npm search shows a package only if the
  token may read it (path patterns included); through a group it applies
  the group's dependency confusion rule, so the public package of an
  internal name never shows. Neither does, from a proxy, a name its
  upstream patterns refuse. `cargo search` shows only versions policy
  allows. The others do not hide packages policy refuses: the API and UI
  show each package's latest decision and reason.
- **`pg_trgm` (optional).** A partial name (`widg`) is found by a
  substring match on the name. If the `pg_trgm` extension is installed
  when migration 0012 runs, a trigram index serves it; without it the
  match scans the searched repositories' rows, which is fine for tens of
  thousands of packages. With the extension (1.3 or later, in a schema
  stowhouse's role has `USAGE` on) search also matches and ranks names by
  trigram similarity, in the API, the UI and `npm search` alike; the same
  index serves it. Each replica notices the extension being installed or
  dropped within a minute, no restart needed, and the similarity
  thresholds are stowhouse's own (0.3 for the whole name, 0.5 for the
  query within a name): `pg_trgm.similarity_threshold` set on the
  database does not change them. stowhouse never creates the extension. To
  add the extension and the index later, as a role that may create
  extensions:

  ```sql
  CREATE EXTENSION IF NOT EXISTS pg_trgm;
  CREATE INDEX CONCURRENTLY IF NOT EXISTS package_search_name_trgm
      ON <schema>.package_search USING gin (lower(name) gin_trgm_ops);
  ```

**Packages described from cached files.** A replica describes two at a time
and keeps at most 4096 waiting; one more counts as `dropped` in
`stowhouse_search_index_work_total`. Ten seconds after the start and then
hourly, one replica indexes every cached maven, oci, apt and rpm package that
has no entry, so what was dropped, imported or cached before an upgrade is
found within the hour. A file that cannot be read is logged (`search: describe
cached package`), and its package is found by name and version.

**Hosted packages search does not know.** The same hourly job indexes every package
of a hosted repository, but for oci, that has no entry or holds a version published
later than its entry says. That is what arrived before the upgrade or when indexing
failed. With nothing to do it costs one query for each repository. A file that cannot be
read is logged (`search: index hosted package`), and its package is found by name and
version.

### File search

`GET /api/v1/search/assets` and the UI's `/ui/search/assets` find stored files
rather than packages (ADR 0075), in hosted repositories and proxy caches:

```sh
# Which repositories hold this file?
curl -H "Authorization: Bearer $TOKEN" \
  "$STOWHOUSE/api/v1/search/assets?sha256=$(sha256sum app.jar | cut -d' ' -f1)"
# Every cached or published 2.14 of an artifact.
curl -H "Authorization: Bearer $TOKEN" \
  "$STOWHOUSE/api/v1/search/assets?group=org.apache.logging.log4j&name=log4j-core&version=2.14*"
```

- **What to give.** A `sha256`, a `sha1`, a `name`, a `group` or a
  `property`, and any of
  `version`, `format` and `repo` to narrow it. The group is what comes before
  the last `/` or `:` of a name; `name` is the whole name or what comes after
  the group. All ignore ASCII case, and a `*` at the end matches how they
  start (at least 3 bytes of a name or group).
- **By custom property.** `property=build.number=4711` finds the files of the
  hosted versions, and the generic files, with that [custom
  property](#custom-properties). Both key and value are whole and in the case
  they were written. Give it up to five times; all must match. In curl, use
  `-G --data-urlencode 'property=ticket=OPS 12'`.
- **Order and pages.** `sort` is `name`, `version`, `repository`, `created`
  or `size`, with `-` before it for the reverse. Versions are compared as
  text, so `10` comes before `9`. Pass `next` as `after` for the next page.
- **Who sees what.** As package search: only repositories the caller may
  read, and for a caller with a role on a group what the group serves, under
  its name. There is no total. Repository tokens and anonymous readers cannot
  use it.
- **An empty answer** means that no repository you may read holds the file
  now. It does not prove that nobody fetched it (caches are evicted; the audit
  log has the decisions). The SHA-1 is not known for image manifests, for the
  blobs of hosted images, for files cached before the upgrade that added
  this, and for files an offline bundle brought: search those by SHA-256.
- **Refused files are listed.** The search does not ask policy.
- A search that runs over 10 seconds is given up with 400: a short prefix
  over many files. Give more of the name, or one repository.

## Files from the command line

`stowhouse artifact` puts, gets, lists, deletes, finds and promotes files on a
running server ([ADR 0106](adr/0106-client-command-line.md)). It is part of the
`stowhouse` binary and needs no configuration file:

```sh
export STOWHOUSE_URL=https://stowhouse.example.com
export STOWHOUSE_TOKEN=stw_...
stowhouse artifact put dist/ files/app/1.4.0/                 # what is in dist, not dist itself
stowhouse artifact put 'build/**/*.deb' notes.txt files/app/1.4.0/
stowhouse artifact ls files/app/1.4.0/                        # -recursive for all below
stowhouse artifact get -out app files/app/1.4.0/              # the same tree, in ./app
stowhouse artifact get 'files/app/*/checksums.txt'
stowhouse artifact rm -recursive -dry-run 'files/app/1.3.*/**'
stowhouse artifact rm -recursive 'files/app/1.3.*/**'
stowhouse artifact search -sha256 "$(sha256sum app.jar | cut -d' ' -f1)"
stowhouse artifact promote -from npm-staging -to npm-prod @acme/widget@1.2.3
stowhouse artifact promote -files -from files -to files-prod app/1.4.0/
```

| Command | Repositories | Token |
|---|---|---|
| `put` | generic, hosted or a group with a `writable_member` | `read` and `write` |
| `rm` | the same | `read` and `delete` |
| `get`, `ls` | generic | `read` |
| `get`, `ls` of a folder or pattern | other hosted ones, not OCI | `read` and `viewer`, with the UI on |
| `get` of one path | any | `read` |
| `search` | as [File search](#file-search) | `viewer`, with the UI on |
| `promote` | as [Promotion](#promotion) | `read` on the source, `write` on the target; `delete` on the source with `-move` |

To other repositories, publish with the format's own client.

- **Paths and patterns.** `REPO/PATH` is one file, `REPO/FOLDER/` everything
  below a folder. `*` and `?` match within a name, `**` as a whole segment any
  number of folders. Quote patterns, or the shell expands them. A match keeps
  its path below the folder before the first wildcard: `get 'files/app/*/x'`
  writes `1.4.0/x`. A local directory keeps its name; with a `/` at the end only
  its content goes.
- **The token** comes from `STOWHOUSE_TOKEN`, another variable (`-token-env`), a
  file or stdin (`-token-file FILE`, `-token-file -`), and is never an argument.
  It is sent to that server only, and over plain http to another machine only
  with `-allow-plain-http`. Without one, reads are anonymous.
- **Digests.** `put` sends each file's SHA-256 for the server to check, and
  `get` checks what comes before the file gets its name, so a broken download
  leaves nothing behind. A file that is already there with the same content is
  `unchanged` on either side, so a command that failed halfway can be run again.
  `get` replaces a file with other content only with `-overwrite`; whether `put`
  may is up to `hosted.deployment`.
- **Deleting** a folder or pattern takes `-recursive`. `-dry-run` of `put`, `get`
  and `rm` says what would be done. A folder of more than 100 000 files is not
  deleted in one go: name the folders below it.
- **Promoting** takes versions, or with `-files` paths of a generic repository
  ([Promoting generic files](#promoting-generic-files)). `-to-path` gives one of
  them another path. Patterns are not taken.
- **Failures.** One file's failure does not stop the others (but in a folder that
  is promoted); each is named on
  stderr with what the server says, such as the policy rule. Exit status 0 means
  that all was done, 1 that something failed or matched nothing, 2 wrong usage.
  429, 502, 503, 504 and broken connections are tried again up to five times; a
  promotion is not.
- **`-json`** prints one object. For `put`, `get` and `rm` each of its `files`
  has a `status`: `uploaded`, `replaced`, `downloaded`, `deleted`, `unchanged`,
  `planned`, `failed` (with `error`) or `not_attempted`. A file that `rm -query`
  deletes with its version also has `package` and `version`, and `unselected`
  when the query did not select it.
- **`-parallel`** is how many files are transferred at a time, 4 by default and
  32 at most.
- **Platforms.** The release binaries for Linux, macOS and Windows (amd64,
  arm64) have the command. See [Windows](#windows) for what the Windows
  binary does and does not do.

### Windows

The release has `stowhouse_<version>_windows_amd64.zip` and
`..._windows_arm64.zip` ([ADR 0155](adr/0155-operations-and-packaging-depth.md)).
The Windows binary is a **client**. The server is not supported on Windows.

| On Windows | Commands |
|---|---|
| Work | `artifact`, `build`, `release`, `trash`, `policy explain`, `mcp`, `sandbox setup`, `replication push` and `status`, `bundle verify`, `check-config`, `token`, `version` |
| Refuse to start (exit status 1, with the reason) | `serve`, `gc`, `blobs`, `export`, `import`, `migrate`, `retention`, `audit`, `admin`, `support-bundle`, `replication reseed` and `seed` |

The refused commands open the server's database and blob store. They rely
on POSIX file semantics that Windows does not give: the filesystem blob
store syncs directories for durability and replaces and deletes files that
readers still hold open, scanners run in a process group that is killed as
one, and the scanner sandbox is Landlock, which is Linux only. None of this
was built for or tested on Windows, so the binary says so instead of
starting. Run the server on Linux (a container, a VM or WSL 2) and point the
Windows clients at it.

What to know about the client there:

- **Status of testing.** CI cross-compiles the Windows binary for both
  architectures and runs `go vet` on every package, tests included
  (`make windows-check`). No test runs on Windows: the path handling is
  tested on Linux with the Windows rules as an argument. Treat the Windows
  binary as less proven than the others and report what breaks.
- **Paths.** Local paths take `\` or `/`. Repository paths always use `/`.
  `artifact get`, with a path, a pattern or `-query`, refuses a server's file name that
  Windows cannot hold or would read as something else: a name with one of
  `< > : " | ? *` (a colon makes a drive letter or an alternate data
  stream), a name that ends in a dot or a space, and the device names
  (`CON`, `NUL`, `COM1`, ...). The file is reported as failed and the others
  are downloaded.
- **Tokens.** As elsewhere: an environment variable, `-token-file` or stdin.
  The mode of a file says nothing about who can read it on Windows; keep
  token files inside your profile directory.
- **Interrupting.** Ctrl+C stops a command as on other systems. Windows has
  no `SIGTERM`.
- **`sandbox setup`** writes the same POSIX layout as on Linux below
  `%USERPROFILE%` (or `-home`): right for a home directory that WSL, Git
  Bash or a container uses, and for npm, Cargo, Docker, Gradle, Bundler and
  conda, which read those files on Windows too. pip, uv, Go, Helm, Composer
  and Terraform read `%APPDATA%` there, and `.netrc` is `_netrc`: the
  command warns about each such file it writes, and they have to be
  configured by hand for native Windows clients. `~/.config/stowhouse/env`
  holds assignments for a POSIX shell.
- **CI integrations** (`integrations/`) are shell scripts and stay Linux
  and macOS only.

## Asking policy

Would this version install, and if not, why? Would everything in this
lockfile? `stowhouse policy explain` asks a running server, which downloads
nothing to answer ([ADR 0091](adr/0091-policy-evaluation.md)):

```sh
export STOWHOUSE_TOKEN=stw_...     # any token that may read the repository
stowhouse policy explain -url https://stowhouse.example.com -repo npm npm:left-pad@1.3.0
stowhouse policy explain -url https://stowhouse.example.com -repo npm -fetch -lockfile package-lock.json
```

For one version it prints what each rule makes of it. For several it prints
those that are refused, unknown or missing, those that an approval lets
through or a dry-run rule would refuse, and the counts. `-json` prints
everything.

| Exit status | Meaning |
|---|---|
| 0 | Every version is allowed. |
| 4 | At least one is refused. |
| 5 | None is refused, and at least one is unknown, or every package of the lockfiles was skipped. `-allow-unknown` makes this 0. |
| 1 | An error, or a version the repository does not have. |
| 2 | Wrong usage. |

- **It is the answer a download gets.** The server asks the repository's own
  handler, so approvals, `on_error`, upstream patterns, cached decisions and,
  for a group, its members and their order count as for an install. It can
  still differ later: ages, advisories, tags and rules change. `allowed` is
  about policy, not about whether the upstream still has the file.
- **Unknown** means that a fact is not in the cache. With `-fetch` the server
  gets missing or expired metadata from the upstream, as an install would.
  Without it, metadata of any age is judged and the answer says so. Some facts
  need the package itself, such as a crate's licence or whether an
  OpenPGP signature is of a Maven file: they stay unknown until
  somebody downloads it.
- **Nothing is recorded**: no decision, audit event, download count or last
  use, and a minimum age that counts from the first sight does not start. The
  server logs `"msg":"policy evaluated on request"` with the principal, the
  repository and the counts.
- **A token limited to some repositories** is told that an approval lets a
  version through, but not the approval's name.
- **Plain http**: the token is sent to an `http://` URL of another machine only
  with `-allow-plain-http`.
- **Coordinates** are spelled as in the audit log: `npm:@types/node@22.0.0`,
  `pypi:requests@2.32.3`, `go:golang.org/x/net@v0.30.0`, `cargo:serde@1.0.200`,
  `maven:org.slf4j:slf4j-api@2.0.16`, `helm:nginx@15.0.0`,
  `oci:library/alpine@3.20`, `conda:numpy@2.1.0-py312h1103770_0.linux-64`,
  `rubygems:nokogiri@1.18.0-x86_64-linux-gnu`,
  `terraform:hashicorp/aws@5.80.0` (another platform than linux_amd64 with
  `#<zip>`), `composer:symfony/console@v7.2.0` (a branch: `@dev-main#<commit>`),
  `conan:zlib@1.3.1` (one recipe revision: `#<revision>`),
  `apk:zlib@1.3.1-r2.x86_64#v3.22/main/x86_64/zlib-1.3.1-r2.apk` (the file only
  where several of Alpine's repositories are below one), `pub:http@1.2.0`,
  `swift:corp.networking@1.4.0`.
  An apt or rpm package needs its file too:
  `apt:hello@2.10-3#pool/main/h/hello/hello_2.10-3_amd64.deb`. The argument `-`
  reads one per line from stdin. Generic repositories cannot be asked.
- **Lockfiles**: `package-lock.json` and `npm-shrinkwrap.json` (version 2 and
  3), `pnpm-lock.yaml` (6 and 9), `uv.lock`, `poetry.lock`,
  `requirements*.txt` with `==` pins, `go.sum`, `Cargo.lock`, `Gemfile.lock`,
  `composer.lock` and `conan.lock`. For a file
  with another name, give `-lockfile-format`. All platforms' and groups'
  packages are asked about. `go.sum` also lists versions that no build uses.
- **Skipped** dependencies are listed and do not change the exit status, unless
  nothing is left to ask (5): git, URL, file and workspace ones, and packages
  the lockfile takes from another registry than the public one or this server.
  `-registry HOST` adds one. An npm package whose `resolved` URL is not the
  archive of its own name and version is skipped too.
  `-skip PATTERN` leaves packages out, such as your own private Go modules,
  which `go.sum` does not tell apart. `requirements.txt` names no registry for
  a package, so all of them are asked about.

In CI, use it to fail early with all refusals at once
([CI integrations](ci.md#checking-a-lockfile)). It is not what enforces
policy: installing through stowhouse is.

The API behind it is `POST /api/v1/policy/evaluate`:

```sh
curl -H "Authorization: Bearer $STOWHOUSE_TOKEN" -H "Content-Type: application/json" \
  -d '{"repo": "npm", "coordinates": ["npm:left-pad@1.3.0"], "fetch": true}' \
  "$STOWHOUSE/api/v1/policy/evaluate"
```

A request takes 1000 coordinates, or 100 with `fetch`, and at most 60 seconds;
what it did not get to is `unknown`. A replica evaluates four requests at once,
three of them of one principal, and answers one more with 503 and
`Retry-After`. The command splits its
question and waits by itself.

Which version instead? `POST /api/v1/policy/nearest` takes one version, and for one
that is refused or missing looks for the nearest that is allowed:

```sh
curl -H "Authorization: Bearer $STOWHOUSE_TOKEN" -H "Content-Type: application/json" \
  -d '{"repo": "npm", "coordinates": "npm:left-pad@1.3.0", "fetch": true}' \
  "$STOWHOUSE/api/v1/policy/nearest"
```

It judges up to 20 versions on each side in the format's own order, and answers
`nearest`, `newer` and `older`, with the reasons of those it passed over in `judged`.
`limited` says that there were more. It takes npm, pypi, go, cargo, maven, nuget and
rubygems, and leaves out prereleases (unless you ask about one) and yanked or unlisted
versions. Whether the version works for you is for you to check.

## Agents (MCP)

An agent can ask all this itself, over the Model Context Protocol
([ADR 0133](adr/0133-mcp-server.md)). There are two ways, with the same tools:

- **`stowhouse mcp`**, which the agent starts, and which asks the server's API. It
  needs no change on the server. Most agents are configured with a block like this,
  and pass the variable on from their own environment:

  ```json
  {
    "mcpServers": {
      "stowhouse": {
        "command": "stowhouse",
        "args": ["mcp", "-url", "https://stowhouse.example.com"],
        "env": {"STOWHOUSE_TOKEN": "${STOWHOUSE_TOKEN}"}
      }
    }
  }
  ```

  `-token-file` reads the token from a file instead. With `-lockfiles` the agent may
  name a lockfile below the working directory instead of sending its content.
- **`https://stowhouse.example.com/mcp`** (streamable HTTP), with the token as
  `Authorization: Bearer`, once the server has:

  ```yaml
  mcp:
    enabled: true
  ```

  Set `server.base_url` too. A browser's request is taken from that origin only.

| Tool | Answers | The token needs |
|---|---|---|
| `evaluate_versions` | whether versions, or all of a lockfile, may be downloaded, and why not | read access to the repository |
| `find_allowed_version` | the nearest allowed version to a refused one | the same |
| `search_packages` | what the registry stores or has cached | the scope `viewer` or `admin` |
| `get_version_details` | licence and known vulnerabilities of a version | the same |
| `get_client_config` | how to configure clients for a repository, without a token | the same |

- **They only read.** There is no tool to approve a version, publish or delete. A call
  can do what its token can over the API, and nothing else. Give an agent a token of
  its own, with `scopes: [read]`, or `[read, viewer]` for all the tools; `viewer`
  shows every repository.
- **The last three need `ui.enabled`** on the server, because they ask the admin API.
- **Limits.** One call evaluates 2000 versions, or 200 with `fetch`, and says how many
  it left out. A lockfile sent as content is at most 1 MiB. A call takes at most 90
  seconds: allow for that in a proxy in front of `/mcp`.
- **Text in results is written by others**: descriptions, reasons, advisories. It is
  cut and cleaned of invisible characters, and the model is told that it is data. It
  may still be misled, so keep what the agent can do elsewhere in bounds.
- **The log** has a line `mcp tool called` for each call over HTTP, with the tool, the
  principal and the address.
- **Protocol versions** 2026-07-28, 2025-11-25 and 2025-06-18. There are no sessions,
  so replicas behind a load balancer need no affinity.

## Rules for some stages and packages

A rule judges every package of the repositories that name it, wherever its type
is judged. `stages` and `packages` make it narrower
([ADR 0113](adr/0113-rule-stages-and-packages.md)):

```yaml
policy:
  rules:
    # Block the promotion of a GPL package, and only warn when one is downloaded.
    - name: gpl-promotion
      type: licence
      stages: [promote]
      licence: {deny: [GPL-3.0-only]}
    - name: gpl-warning
      type: licence
      stages: [download]
      dry_run: true
      licence: {deny: [GPL-3.0-only]}
    # This one is for our own packages only.
    - name: acme-licences
      type: licence
      packages: ["acme-*", "@acme/*"]
      licence: {allow: [MIT, Apache-2.0]}
repositories:
  - name: npm-prod
    format: npm
    type: hosted
    policy: [gpl-promotion, gpl-warning, acme-licences]
```

| Stage | When |
|---|---|
| `download` | A listing, which leaves refused versions out, and a download, which answers 403. Always both |
| `publish` | A client publishes to a hosted repository; also the second check of a promotion |
| `promote` | A promotion into a hosted repository; also an import or replication of anything but images |

- **Left out means all.** An empty list is refused.
- **A warning is a rule in `dry_run`.** Blocking at one stage and warning at
  another takes two rules, and the audit log and metrics name each.
- **`[promote]` does not stop a direct publish.** Give the repository
  `hosted.deployment: read_only`, or use `[publish, promote]`.
- **`[publish]` applies to promotions too**, since a promotion publishes to its
  target.
- **Images in bundles and replication are judged at `publish` only.** A rule
  that must see them needs that stage.
- **Patterns** are those of tokens and [package lists](#package-lists): `*`
  within a path segment, `**` across them. Another spelling of a name is no way
  around: PyPI and crate names are compared normalized, and letter case is
  ignored.
- **Not for `osv-malicious` and `dependency-confusion`.** Let a single version
  past them with an [approval](#policy-approvals). `min-age` and
  `osv-vulnerability` are never judged at `publish`.
- **A combination without effect is an error**: a rule for `promote` on a proxy,
  or a pattern that no package of the repository's format can match. A rule
  shared by repositories of several formats needs patterns that can match in
  each of them; split it otherwise.
- **`stowhouse policy explain`** answers for a download. It does not list a rule
  that leaves out that stage or that package.

## Licence rules

A `licence` rule refuses versions whose declared licence its lists do not
allow. Its parameters are a `licence:` block:

```yaml
policy:
  rules:
    - name: licences
      type: licence
      on_error: fail-closed       # the licence could not be fetched
      licence:
        # Only these, when set; each entry one SPDX licence, optionally
        # with "+" or "WITH <exception>", or a LicenseRef-.
        allow: [MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, "GPL-2.0-only WITH Classpath-exception-2.0"]
        # Refused; with deny alone, everything else is allowed.
        deny: [AGPL-3.0-only, AGPL-3.0-or-later]
        on_unknown: warn          # allow | warn (default) | deny
        exceptions:
          - packages: ["@acme/*"] # exempt altogether, unknown licence included
            reason: our own packages
          - packages: [left-pad]
            licences: [WTFPL]     # allowed for these packages only
repositories:
  - name: npm
    # ...
    policy: [osv-malicious, min-age, licences]
```

- **Expressions.** Metadata states SPDX licence expressions. `A OR B` is
  allowed when either side is (the licensee chooses), `A AND B` only when
  both are. Several declared licences (PyPI classifiers) must all be
  allowed. Identifiers match case-insensitively, operators must be upper
  case, and identifiers come from the embedded SPDX License List 3.29.0
  (refreshed with `make spdx-list SPDX_LIST_VERSION=x.y.z`, which needs
  network). Deprecated identifiers read as their replacements: `GPL-2.0`
  as `GPL-2.0-only`, `GPL-2.0+` as `GPL-2.0-or-later`,
  `GPL-2.0-with-classpath-exception` as `GPL-2.0-only WITH
  Classpath-exception-2.0`.
- **Matching.** A `deny` entry for a GNU licence version (GPL, LGPL,
  AGPL, GFDL) refuses every form of it: `deny: [GPL-3.0-only]` also
  refuses `GPL-3.0-or-later` and `GPL-3.0+`. `allow` entries are exact:
  `allow: [GPL-3.0-only]` does not allow `GPL-3.0-or-later`; list both to
  allow both. Otherwise an entry without `+` or `WITH` also matches the
  licence with them (`Apache-2.0` allows `Apache-2.0+`; `GPL-2.0-only` in
  `deny` refuses `GPL-2.0-only WITH Classpath-exception-2.0`); an entry
  with them matches only that form, and the more specific entry wins over
  the other list. An entry may not be in both lists, nor may an allow
  entry be one that a deny entry always overrules.
- **Unknown licences.** No declared licence, or one that is not a valid
  expression (`UNLICENSED`, `SEE LICENSE IN LICENSE`, the classifier "BSD
  License"), gets `on_unknown`. `warn` allows the version with a reason
  starting "warning: licence unknown", recorded on the audit log's serve
  event, so a dry run of `deny` is a search of the log. Listings never
  refuse an unknown licence; the download does. **A strict allow list
  needs `on_unknown: deny`**: with `warn`, unparseable declarations such
  as `GPLv3`, `UNLICENSED` or `SEE LICENSE IN LICENSE` pass.
- **Where the licence comes from.** npm: each version's `license` in the
  packument, so listings drop refused versions. PyPI: at download, the
  upstream's JSON API (`/pypi/<project>/<version>/json`:
  `license_expression`, else the licence classifiers); an upstream
  without it leaves the licence unknown; one extra cached request per
  release. Cargo: at download, `package.license` of the crate's
  `Cargo.toml` (the crate is fetched for the check and then served from
  the cache). Go and OCI: none, always unknown, so `on_unknown: deny`
  refuses every Go module; use exceptions, or keep `warn` there. Hosted
  npm and PyPI: the published manifest or upload fields, so an enforcing
  hosted repository refuses a non-conforming publish (403) before storing
  it. It trusts the licence the authorised publisher declares in the
  manifest or upload fields; it does not inspect the package contents.
  Generic files: unknown. Maven versions and images state none in their
  metadata; `sources` (below) says where else to look.
- **Patterns** in `exceptions` use the token `paths` syntax: npm names with
  their scope, PyPI names normalized, Go module paths, crate names as the
  index spells them.

### Licences from Maven POMs and SBOMs

`sources` names further places to look for the licence of a version whose
metadata states none ([ADR 0090](adr/0090-licences-from-poms-and-sboms.md)).
Without it nothing below applies.

```yaml
    - name: maven-licences
      type: licence
      on_error: fail-closed
      dry_run: true               # look at the findings first
      licence:
        allow: [MIT, Apache-2.0, BSD-3-Clause, EPL-2.0]
        on_unknown: deny
        sources: [pom, sbom]      # asked in this order
        # sbom_components: true   # judge every component of the SBOM too
```

Sources are asked at download, publish and promotion, not for a listing,
which still shows a version whose download is then refused. A source is asked
only when the one before declares nothing; a declared licence that is not
understood stays unknown.

**`pom`** (Maven) reads the version's POM or, when that has no `<license>`,
the nearest of up to 10 parents that has one.

- Parents are looked for in the same repository: a proxy's upstream, a hosted
  repository's own files, the target of a promotion or an import. One that is
  not there makes the licence unknown. An in-house artifact whose parent is on
  Maven Central should declare its own licence.
- Ranges and properties (`${...}`) are not resolved: unknown.
- Several licences in a POM are a choice, as Maven defines them: one allowed
  licence is enough.
- Names and URLs are free text. A fixed table reads the usual ones ("The
  Apache Software License, Version 2.0" is `Apache-2.0`), matched whole. A
  name without a version ("BSD License") needs a URL that settles it, and a
  name and URL that disagree are unknown. The reason quotes what was not
  understood; use an exception for such a package.
- The POM itself, its checksums and signatures are always served, since Maven
  reads the POMs of versions it does not use. The other files are judged.
- A build has fetched the POMs before it asks for a jar, so the rule normally
  adds no upstream request. If a POM cannot be fetched, `on_error` decides; a
  `fail-closed` refusal is then answered 502 or 503, not 403.
- A hosted repository refuses a POM whose licence is not allowed. `mvn deploy`
  sends the jar first: it is stored, and with `on_unknown: deny` not served
  until a POM with an allowed licence is.

**`sbom`** reads the SBOMs stored for the file judged, by coordinates and
SHA-256 (see [SBOMs](#sboms)): the licence of the component that is the
package itself.

- All stored SBOMs count, and all must be allowed. Nobody verified them: a
  token that may publish the same version to any hosted repository can state
  its licence. For a verified source, add a `provenance` rule.
- An SBOM that a proxy read from its upstream unasked is only asked for a licence
  to refuse, when there is no other and the version would be let through
  ([SBOMs of upstream images](#sboms-of-upstream-images)).
- `sbom_components: true` also judges every component. For an image that is the
  licence judged; other packages still need their own. A component without a
  known licence makes the version unknown. The reason names the first five.
- Left out are only components without a licence that are no packages: one
  with an image's package URL (`pkg:oci/`, `pkg:docker/`), or one without a
  package URL that the SBOM says is an image, an operating system or a file
  (CycloneDX `type`, SPDX `primaryPackagePurpose`). An SBOM that does not say
  so, or that lists lock files or programs as components without a licence,
  leaves the version unknown.
- A publish comes before its SBOM, so it is let through, and with
  `on_unknown: deny` the download is refused until the SBOM is stored (within
  30 seconds after). For images, publish to a staging repository without the
  rule, attach the SBOM there, and promote into one with it. `cosign` and
  `oras` read the image to attach to it, which the rule would refuse.
- With `on_unknown: deny` an image index, a signature or an SBOM artifact is
  refused too unless it has an SBOM of its own. Pull images by the platform's
  digest, or use a `deny` list with `on_unknown: warn`.
- Proxies of Maven and npm do not know a file's SHA-256 when they judge it, so
  they find no SBOM.

Design: [ADR 0031](adr/0031-licence-rules.md),
[ADR 0090](adr/0090-licences-from-poms-and-sboms.md).

The report below shows what a rule would refuse before you set it.

## Licence report

*Licences* (`/ui/licences`) and `GET /api/v1/licences` count the licences in
the repositories you can read ([ADR 0089](adr/0089-licence-report.md)), each
once per repository:

- `versions`: stored and cached versions of npm, PyPI, Cargo, rpm, Helm, NuGet,
  conda, RubyGems, Composer, Conan and apk repositories that declare it;
- `components`: components with it in the SBOMs of what a repository holds,
  a component once in each SBOM. The two are not to be added.

*Packages by licence* (`/ui/licences/components`,
`GET /api/v1/licences/components`) lists them one by one. Both take these
filters:

| Filter | Selects |
|---|---|
| `repo` | One repository, or a group's members |
| `licence` | One licence, whole: `MIT OR Apache-2.0`, in any spelling of it |
| `identifier` | Every expression that names it: `MIT` also finds `Apache-2.0 OR MIT` |
| `status` | `recognised` (an SPDX expression), `unrecognised` (something else is declared, such as `SEE LICENSE IN LICENSE`), `none` (nothing is), `unrecorded` |
| `source` | `declared` (by the version) or `sbom` |

```sh
# Everything that involves the AGPL, for a spreadsheet:
printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -H @- -o agpl.csv \
  "https://stowhouse.example.com/api/v1/licences/components?identifier=AGPL-3.0-only&format=csv"
```

What to know when you read it:

- **It reports declarations, not contents**, as the licence rule does. Maven,
  apt, Go, generic and OCI versions declare nothing stowhouse reads; only
  their SBOMs are in it.
- `unrecorded` is a version cached before this release, or brought by an
  air-gap import. Its next download records the licence.
- `policy` says whether the repository's licence rules, as configured now,
  would refuse a download (`dry_run` when that is only recorded). Approvals
  and other rules are not considered. The summary ignores a rule's
  `exceptions`; the list applies them. SBOM components are not judged. It has
  no answer where a rule's `sources: [sbom]` or `sbom_components` decides.
- For PyPI the report reads the file's own metadata and the rule the index's
  JSON API. They can differ.
- A report is given up after 10 seconds, or at 20,000 different declarations
  or 32 MiB of them, with 400: ask for one repository. A replica reads 3 pages
  of it at once; one more waits up to 5 seconds, and then gets 503. With 1 million components and 1 million
  cached versions the whole took 3 to 6 seconds.

`format=csv` answers with everything the filters select, without `limit` and
`after`, in the form of the [audit log's export](#export): values that a
spreadsheet would run as a formula have an apostrophe in front, and a broken
connection is an incomplete file. At most 4 exports of licences and findings
run at once on a replica; more get 429. Run it from your scheduler for a
monthly report.

## Package lists

A `package-list` rule refuses packages by name and version ([ADR
0065](adr/0065-package-list-rule.md)). Use it to keep a known-bad release
out without waiting for an advisory, to ban a package, or to limit a
repository to the packages you chose.

```yaml
policy:
  rules:
    - name: banned
      type: package-list
      package_list:
        deny:
          - ecosystem: npm
            packages: [event-stream]
            versions: ["=3.3.6"]                # one version
            reason: SEC-101 compromised release # shown in the refusal
          - ecosystem: maven
            packages: ["org.apache.logging.log4j:log4j-core"]
            versions: [">=2.0-beta9, <2.17.1"]  # an interval
          - ecosystem: oci
            packages: [acme/old-base]           # every version
    - name: npm-only-these
      type: package-list
      package_list:
        allow:
          - {ecosystem: npm, packages: ["@acme/*", react, react-dom]}
repositories:
  - name: npm
    # ...
    policy: [osv-malicious, min-age, banned, npm-only-these]
```

- **Deny beats allow.** A version a `deny` entry matches is refused,
  whatever `allow` says.
- **An allow list is exhaustive.** With `allow`, a version that no `allow`
  entry of the repository's ecosystem matches is refused, dependencies of
  the listed packages included. A repository whose format has no `allow`
  entry in the rule cannot name it: validation fails. A rule with `deny`
  alone lets everything else through and may be shared by every format.
- **Allow is not an exemption.** An allowed version still has to pass
  every other rule of the repository (`osv-malicious`, `min-age`, ...),
  other `package-list` rules included. To let a version past another rule,
  use an [approval](#policy-approvals).
- **`ecosystem`** is a repository format: `npm`, `pypi`, `go`, `cargo`,
  `maven`, `oci`, `apt`, `rpm`, `helm`, `conda` or `rubygems`. `generic` is refused, because generic
  files are served without a policy evaluation.
- **`packages`** are patterns in the token `paths` syntax. `*` does not
  cross a `/`: on npm, `*` is every unscoped package and `**` every
  package. A pattern that can never match is a validation error.

  | Ecosystem | Write | Names compare |
  |---|---|---|
  | npm | `name`, `@scope/name`, `@scope/*` | `deny` ignores case; `allow` does not |
  | pypi | normalized: `acme-lib` | every PEP 503 spelling is one name |
  | cargo | lowercase with `-` | case, and `_` for `-`, do not count |
  | go | the module path, with its capitals | `deny` ignores case; `allow` does not |
  | maven | `group:artifact`, `org.acme.*:*` | `deny` ignores case; `allow` does not |
  | oci | image name, no host, tag or digest | on a Docker Hub proxy `alpine` and `library/alpine` are one name |
  | apt, rpm | package name (apt: source name for source files) | `deny` ignores case; `allow` does not |
  | apk | package name | `deny` ignores case; `allow` does not |
  | pub | package name | names are always lowercase |
  | swift | `scope.name`, lowercase | names are always lowercase |
  | ansible | `namespace.name`, lowercase | names are always lowercase |
  | cran | package name | case matters, as it does to R |
  | helm | chart name, without a repository | `deny` ignores case; `allow` does not |
  | conda | package name, lowercase, without a channel | names are always lowercase |
  | rubygems | gem name, with its capitals | `deny` ignores case; `allow` does not |
  | terraform | `namespace/type` or `namespace/name/system`, without the registry's host | names are always lowercase |
  | composer | `vendor/package`, lowercase | names are always lowercase |
  | conan | recipe name; with user and channel `user/channel/name` | names are always lowercase |
  | nuget | package id in lowercase: `acme.core` | case does not count |

  A Go major version is a module of its own: `github.com/acme/lib` does
  not match `github.com/acme/lib/v2`, but `github.com/acme/lib/**` matches
  both.
- **`versions`** are ranges, and a version in any of them matches. A range
  is comma-separated bounds that must all hold, each `=`, `<`, `<=`, `>` or
  `>=` and a version. Without `versions`, every version matches. The order
  is SemVer for npm, Go, Cargo, Helm, Terraform, pub and Swift, PEP 440 for PyPI, and Maven's,
  NuGet's (`1.0` is `1.0.0.0`), conda's, RubyGems', Composer's, Conan's and apk's own for those. A Composer branch without a number
  (`dev-main`) has no place in that order, so an entry with `versions` refuses it. A conda range matches every build of a
  version, a RubyGems range the version for every platform, a Conan range every recipe revision, an apk range every architecture. `oci`, `apt` and `rpm`
  have no version order here, so `versions` is a validation error there.
- **Pre-releases are ordinary versions in a range**, unlike in npm's and
  pip's range syntax: `<2.0.0` includes `2.0.0-rc.1`, and `>=2.0.0` does
  not. To deny a major version with its pre-releases, write `>=2.0.0-0`
  (npm, Go, Cargo, NuGet), `>=2.0.dev0` (PyPI) or `>=2.0.a` (RubyGems). Build metadata does not count.
  Denying a PyPI version also denies its local builds (`1.0+cu118` with
  `=1.0`); allowing it does not allow them.
- **A version that cannot be compared is refused.** If an entry with
  `versions` names the package and the version does not parse in the
  ecosystem's order, a `deny` entry refuses it and an `allow` entry does
  not cover it. `on_error` does not change that; the rule never fails.
- **Where it applies.** Listings, downloads, publishes and promotions, on
  proxy and hosted repositories. Refused versions leave the listing for
  the formats whose listings policy filters. An apt index is served as
  its archive signed it, and an image's tags are not filtered, so there
  the refusal comes at the download or pull.
- **Approvals.** Only an approval that lists the exact version (for an
  image, the digest) lets a refused version through; one of the name alone
  does not.
- **Rollout.** Start with `dry_run: true`, above all for an allow list, and
  read the audit log's decision events with `dry_run_rules` naming the
  rule. The rule can also be made at runtime, in the web UI (*Policies >
  New rule*, its block as JSON) or with `POST /api/v1/rules`.

## Policy approvals

An approval lets named packages past named rules until it expires (ADR
0052). It is for the version a lockfile pins and a rule refuses: `npm ci`
cannot fall back to an older version, and the alternative was turning the
rule off for the repository.

```yaml
policy:
  approvals:
    - id: pi-1-10                       # named in decision reasons
      repository: npm                   # or "*" for every repository
      ecosystem: npm                    # optional
      package: "@earendil-works/pi-*"   # pattern, as licence exceptions
      versions: ["1.10.0"]              # optional exact versions
      rules: [min-age]                  # rule names it bypasses
      reason: managed installer lockfile pins it   # required
      expires: 2026-12-24T00:00:00Z     # required
```

- **With `versions`**, the approval bypasses any rule it names, for those
  versions only. **Without**, it covers every version of the matching
  packages, but only past rules that judge time (`min-age`). A version
  `osv-malicious` or `osv-vulnerability` flags is refused under a name
  approval; only an approval
  listing that exact version lets it through.
- `versions` are compared as written, except for PyPI, where every
  PEP 440 spelling of a release is one version: an approval of
  `1.0.post1` also covers `1.0-1` and `1.0.0.post1`, and the other way
  round. A version that is not PEP 440 matches only as written. NuGet
  versions compare likewise: `1.0` also covers `1.0.0`. No other
  ecosystem is normalised (Maven's `1.0` and `1.0.0` are different
  artifacts); the refusal's reason and the audit log show the form to
  copy.
- `ecosystem` is a repository format (`npm`, `pypi`, `cargo`, ...).
- An approval applies to what a repository serves (listings and
  downloads), not to a publish or a promotion. A dry-run rule refuses
  nothing, so approvals leave its findings alone.
- The decision reason, and so the audit log, reads `approved by <id>
  (<reason>) until <expiry>; rule <name> would deny: ...`.
- Cached decisions are keyed by the approvals covering the version, so a
  new, changed, revoked or expired approval takes effect on the next
  request for the versions it covers, and no other decision is
  re-evaluated. A cached allow never outlives the approval's `expires`.
  The Maven `maven-metadata.xml` and rpm `primary` listings stowhouse
  renders are keyed the same way, so they follow an approval at once
  rather than when their own cache (30 seconds, 10 minutes) expires.
- `rules` and `repository` are not checked against the configured names,
  because both can be defined at runtime; a name nothing has matches
  nothing. Check the decision reason after adding one.

### Approvals at runtime

An approval in the configuration needs a configuration change and a
restart of every replica. An admin adds one at runtime instead, in the
web UI (*Approvals*, then *Policy approvals*: `/ui/approvals`) or through
the admin API:

```sh
curl -sS -X POST "$STOWHOUSE/api/v1/approvals" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"id": "sec-1412", "repository": "npm", "package": "@earendil-works/pi-core",
       "versions": ["1.10.0"], "rules": ["min-age"],
       "reason": "SEC-1412: the installer lockfile pins it", "expires_in": "7d"}'
```

- A runtime approval has the fields and the rules of one in the file.
  `expires` (RFC 3339) or `expires_in` (a duration from now) is required
  and must be in the future.
- It is stored in the database and applies on the replica that took the
  request at once, and on every other replica within
  `runtime_repositories.poll_interval`, at most 30 seconds whatever that
  key is set to: within a minute everywhere. Each replica keeps the live
  approvals in memory and polls one row to see a change, as for held
  names; a request never queries the store for them.
- `PUT /api/v1/approvals/{id}` replaces what an approval covers, its
  reason or its expiry, also of one that expired; `POST
  /api/v1/approvals/{id}/revoke`, with an optional `{"note": "..."}`,
  ends it at once. An approval is never deleted and its `id` is never
  used again, not for a revoked or expired one either, nor may it be the
  `id` of an approval in the file: the audit log's references stay
  unambiguous.
- Every add, change and revocation is an audit event with the admin as
  the principal: `approval_add`, `approval_change`, `approval_revoke`,
  with the coordinates `approval:<id>`, the approval's repository, the
  rules it bypasses and a reason saying what it covers, why and until
  when. An expiry is audited once, as `approval_expire`, by whichever
  replica records it first; nobody performs it, so its principal is
  `system` and the reason names who last wrote the approval. An approval
  in the file has no such events: its history is the file's.
- A viewer, or a `viewer` token, can read the approvals but not change
  them.
- A bundle export does not carry runtime approvals: each is a dated
  exception granted on one installation.

### Waivers of one advisory

A waiver accepts one vulnerability of a package until a date
([ADR 0101](adr/0101-vulnerability-waivers-and-vex.md)). It is an approval with
an `advisory` and without `rules`:

```sh
curl -sS -X POST "$STOWHOUSE/api/v1/approvals" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"id": "sec-1502", "repository": "npm", "package": "lodash",
       "advisory": "CVE-2021-23337",
       "reason": "SEC-1502: we never call template()", "expires_in": "90d"}'
```

In the web UI, *Waive* beside a finding on the *Vulnerabilities* pages opens
the form filled in. In the file it is an entry of `policy.approvals` with the
same fields.

- **What it does.** Every `vulnerability` and `osv-vulnerability` rule judges
  the packages it covers without that advisory. Any other advisory still
  refuses them. It lets nothing past any other rule. The decision's reason
  names the waiver and when it expires, not why it was given.
- **`advisory`** is the identifier of the advisory or any of its aliases, in
  any case.
- **`versions` is optional**: without it, the waiver covers every version of
  the packages, future ones too.
- **It counts at a publish and a promotion as well**, unlike other approvals.
  A promotion is judged by the target, so the waiver must cover the target
  repository.
- **`known_exploited: true`** is needed for it to go on holding for a rule with
  `kev` once CISA lists the vulnerability. Without it, the rule refuses again
  on that day.
- **Expiry, revocation, permissions, audit events** and the time until every
  replica follows are those of any approval.

The findings pages and `GET /api/v1/vulnerabilities` (and `/proxied`) show the
waiver with each finding, the CSV exports have it in columns, and the SARIF
export marks the result as suppressed.

### VEX export

`GET /api/v1/vulnerabilities.vex?repo=npm` (**Export VEX** on the pages, with
one repository chosen) states what is waived in a repository as an
[OpenVEX](https://openvex.dev) document, or with `format=cyclonedx` as a
CycloneDX one. `package`, and with it `version`, narrow it.

A waiver is stated as `affected` (CycloneDX: `exploitable`) with the action
"Risk accepted until ... (waiver sec-1502): ...", because that is what it says.
**So a scanner that reads the document keeps reporting the finding.** To tell
a scanner that a finding does not apply, write a VEX document that says
`not_affected` and why. Statements of [VEX documents that
count](#vex-documents) are repeated as they are.

The answer is 404 when there is nothing to state, 400 when it would hold more
than 10,000 findings, and 429 while 4 exports run on the replica. The reason of
a waiver is in the document: read it before you pass it on.

## Dependency confusion on proxy repositories

Groups keep internal names internal for clients that use the group's URL.
A client pointed straight at a proxy gets the same protection from a
`dependency-confusion` rule in the proxy's `policy` (proxy repositories
only: validation refuses it on a hosted repository, which would refuse
its own names). A refused version is left out of metadata and its
download is 403 with the rule and reason, like any other policy refusal.

```yaml
policy:
  rules:
    - name: dependency-confusion
      type: dependency-confusion
      on_error: fail-closed          # refuse when the claims cannot be read
      dependency_confusion:
        internal_names: ["@acme/*", acme-sdk]
        hosted_claims: true
        similar_to_internal: hold    # hold (default), deny or off
        allow_similar: [acme-sdks]   # public look-alikes to serve anyway
repositories:
  - name: npm
    format: npm
    type: proxy
    policy: [osv-malicious, min-age, dependency-confusion]
```

- **`internal_names`**: name patterns the proxy never serves, published
  internally or not (token `paths` syntax: `*` and `?` within a segment,
  `**` for any number of segments). Names compare normalized for their
  format: npm in lowercase with its scope (`@acme/*` also covers
  `@ACME/Tool`), PyPI by PEP 503 and crates by lowercase with `-` for
  `_`, so PyPI and Cargo patterns are written lowercase with `-`
  (validation refuses a pattern that could never match). Go module paths
  compare as written.
- **`hosted_claims: true`**: refuses a name that any hosted repository of
  the same format has claimed: every name an npm, PyPI, Go or Cargo
  publish has taken, including names whose versions were all unpublished, until an
  admin releases the claim (see Group repositories), and on an oci proxy
  every image name a hosted oci repository has claimed (see OCI groups).
  On a proxy of Docker Hub, and only there, `alpine` and
  `library/alpine` are one name for this rule: a claimed `alpine`, an
  `internal_names` entry `alpine` and an `allow_similar` entry `alpine`
  each cover both spellings, and the look-alike check compares both. On
  any other registry `library/alpine` is an image of its own.
  Each proxy loads the
  claims in one query and keeps them 30 seconds: a new internal name is
  refused at once by the proxies of the replica that took its first
  publish, and within 30 seconds by the other replicas. When the claims
  cannot be read, the failure is remembered for 2 seconds before the
  next query.
- **`similar_to_internal`**: a name one edit from an internal name (one
  character inserted, deleted, changed, two neighbours swapped, or only
  the case different: `acme-sdk` → `acme-sdj`, `amce-sdk`, `Acme-SDK`) is
  a likely typosquat. Internal names here are the claimed names and the
  `internal_names` entries without wildcards, of 4 to 256 characters.
  `hold` refuses it like a denial, with the verdict `hold` in the audit
  log (`decision`) and in `stowhouse_policy_verdicts_total`, and a reason
  naming the internal name it resembles. A hold lasts until you decide.
  Every held name goes into the approval queue: the web UI's *Held
  names* page (`/ui/held-names`) and `GET /api/v1/held-names`. An admin
  approves a real public package there, and the rule that held it
  serves it, or refuses a typosquat, and the rule denies it. Each
  decision is audited (`held_name_approve`, `held_name_refuse`, with the
  rule and the admin) and applies on the replica that took it at once
  and on the others within `runtime_repositories.poll_interval` (5
  seconds when unset). A decision affects only the look-alike check:
  internal names and hosted claims stay refused. A viewer, or a
  `viewer` token, can read the queue but not decide. To serve a whole
  pattern of look-alikes, list it in `allow_similar`. To refuse
  look-alikes without review, set `similar_to_internal: deny`, which
  queues nothing. A configuration change misses the cached decisions at
  once.
- **Rollout**: start with `dry_run: true` on the rule and read the audit
  log's decision events with `dry_run_rules` naming it for the names it
  would refuse, then enforce.
  When the claims cannot be read, `on_error` decides: `fail-closed`
  refuses every version through the proxy until the database answers.

Design: [ADR 0032](adr/0032-dependency-confusion-rules.md).

## Authentication

stowhouse is **closed by default**. `auth.anonymous_read` defaults to
`false`, and a configuration with it false must declare at least one token
(`auth.tokens` or `auth.tokens_file`) or workload identity rule
(`auth.federation`, see [Workload identity](#workload-identity)), or
validation fails. Set
`anonymous_read: true` deliberately, for a proxy that only trusted networks
can reach; each node then logs a WARN at startup. A repository can override
it ([Anonymous read per repository](#anonymous-read-per-repository)), and
the columns below are the repository's effective setting.

| Request | `anonymous_read: false` | `anonymous_read: true` |
|---|---|---|
| No credentials | 401 | allowed, principal `anonymous` |
| Malformed or unknown token | 401 | 401 |
| Valid token, used from outside its [`allowed_cidrs`](#address-ranges-of-tokens) | 401 | 401 |
| Valid token, repository granted | allowed, principal = token name | same |
| Valid token, repository not granted | 403 | allowed, principal = token name |
| Too many failures from the client | 429 with `Retry-After` | same |

A 401 carries `WWW-Authenticate: Basic realm="stowhouse"` and
`Cache-Control: no-store`. A presented but wrong credential is refused even
when anonymous read is on, so a misconfigured client fails loudly instead of
silently reading as anonymous. `/healthz`, `/readyz` and `/version` never
need a token. `/metrics` does not either unless `metrics.require_token:
true`, which demands a token whose repositories are `["*"]` with the
`read` or `admin` scope; otherwise keep it off your proxy's routes
("Metrics").

### Anonymous read per repository

A repository's own `anonymous_read` overrides `auth.anonymous_read`: `true`
opens it to reads without a token, `false` closes it, and leaving it out
inherits. A public proxy beside a private hosted repository:

```yaml
auth:
  anonymous_read: false        # everything needs a token
  tokens_file: /etc/stowhouse/tokens/tokens.yaml
repositories:
  - name: npm
    format: npm
    type: proxy
    upstream: {url: "https://registry.npmjs.org"}
    anonymous_read: true       # except this one
  - name: npm-internal
    format: npm
    type: hosted
```

- **Reads only.** Publishing, deleting, replication and the admin API need
  credentials whatever it says.
- **Groups.** A group is open only while the group and every member are. One
  closed member makes every anonymous read of the group a 401, since a
  group's reads are its members'; the node logs a WARN naming the group. Put
  the open repositories in a group of their own.
- **Runtime repositories** take it too (API, JSON editor and forms), and a
  change reaches every replica within `runtime_repositories.poll_interval`.
  Set it only once every replica runs a release that knows it: an older one
  stops serving a repository that sets it.
- **Docker.** `GET /v2/` answers without credentials only while every oci
  repository is open. With a closed one beside it, containerd, podman,
  skopeo, crane and oras still pull from the open repository without a
  login, but the docker daemon's own registry client needs a `docker login`
  first, with any valid token.
- **Dependency confusion.** An open proxy's refusal says that a name is
  claimed internally, or resembles an internal one, without naming a closed
  hosted repository or its packages; so does its audit event.
- **Caches.** A shared cache in front of stowhouse may keep what it fetched
  without credentials. Purge it when you close a repository.
- `stowhouse check-config` lists the repositories that differ from
  `auth.anonymous_read`, and the API and a repository's page show the
  effective value.

A file with `auth.anonymous_read: false` must still declare a token or a
workload identity rule, even if it opens a repository. Design:
[ADR 0070](adr/0070-anonymous-read-per-repository.md).

### Tokens

A token is a bearer secret: `stw_` followed by 32 random bytes in unpadded
base64url. Secret scanners match it with:

```
stw_[A-Za-z0-9_-]{43}
```

Register that pattern with GitHub secret scanning (custom pattern),
gitleaks or trufflehog. Generate a token and its digest:

```sh
stowhouse token new            # line 1: the token (shown once), line 2: its sha256
stowhouse token hash < tok.txt # sha256 of an existing token, read from stdin
```

Only the digest goes into configuration; the loader rejects a `sha256` that
looks like a token, and there is no field for a plaintext token. Store the
token itself in your secret manager and hand it to clients.

```yaml
auth:
  anonymous_read: false
  tokens:
    - name: ci                 # the principal in the audit log; not secret
      sha256: "<64 lowercase hex characters>"
      repositories: ["*"]      # names of configured repositories, or ["*"]
      scopes: [read]           # default; also write, delete, admin, viewer, replicate
      # paths: ["@acme/*"]     # optional: limit to these package paths
      # allowed_cidrs: ["10.0.0.0/8"]  # optional: accept it only from these addresses
  tokens_file: /etc/stowhouse/tokens/tokens.yaml
  tokens_file_check_interval: 30s
```

Token names and digests are unique across `auth.tokens` and the tokens file.
A token naming a repository that is not configured is an error, except with
`runtime_repositories.enabled`: then it may name a repository that does not
exist yet, and grants nothing until a runtime repository of that name is
created. `["*"]` covers runtime repositories.

**Scopes.** `read` (the default) lets a token read the repositories it
names. `write` lets it publish to the hosted repositories among them (new
versions and files, redeploys their deployment policy allows, npm
dist-tags and deprecation); `delete` lets it unpublish and delete there.
The scopes are independent, so a CI publisher usually has
`scopes: [read, write]`. `admin` lets it use the admin API (`/api/v1/`,
[ui.md](ui.md)) as an admin; it requires `repositories: ["*"]` and implies
`read`, `write` and `delete` on every repository (an admin can mint itself
any token anyway). `viewer` lets it use the admin API as a viewer: every
read, no change, the read-only credential for automation such as a
`terraform plan` or a dashboard (ADR 0046). It also requires
`repositories: ["*"]` and grants no repository action. A token with
`admin` or `viewer` may not have `paths`: the admin API ignores them. A token with
neither `admin` nor `viewer` gets 403 from the admin API; one without
`read` (or `admin`) gets 403 from repositories, or reads as anonymous
when anonymous read is on.

**Automation.** The admin API's contract is the OpenAPI document served
at `GET /api/v1/openapi.yaml` (and kept in the repository as
`internal/api/openapi.yaml`). It changes only additively within
`/api/v1`. For a tool that converges state (the Terraform provider,
scripts): import an object with `GET /api/v1/<collection>/<name>`; send
its `ETag` back as `If-Match` on `PUT` and `DELETE` (412 means someone
changed it since you read it; a retry of an update that already applied
answers 200); treat 404, or a robot token with `"active": false`, as
gone; and branch on an error's `code` (`exists`, `read_only`, `stale`,
`in_use`, ...), never on its message. There are generated
[clients](api-clients.md) for Go, TypeScript and Python. Lists that take `sort`
name a key, with `-` before it for the reverse; send the same `sort` with
every page.

**Paths.** `paths:` limits `write` and `delete` (and reads of hosted
content) to the packages whose repository-relative name matches one of
its patterns: an npm package name with its scope, a PyPI normalized
project name, a generic file path. Patterns are `/`-separated segments,
each a glob (`*`, `?`, `[a-z]`, never matching `/`) or `**` for any number
of segments: `@acme/*`, `acme-*`, `releases/**`. Empty or omitted: every
path. Anonymous clients never write, whatever `anonymous_read` says.

**Robot tokens.** Admins also create tokens at runtime through the admin
API (`POST /api/v1/tokens`) or the web UI's *Tokens* page
([ui.md](ui.md#robot-tokens)), with the same repositories,
scopes and paths plus an optional expiry; the token is shown once and only
its digest is stored. Every replica loads them from the metadata store and
sees a new or revoked token within `runtime_repositories.poll_interval`
(default 5 s; the replica that revokes refuses it at once). An expired
token is refused like an unknown one (401). A robot token's name may not
be one a configuration token has, and a revoked token's name is never
reused, so the audit log's principal stays unambiguous. Last use is
recorded at most once a minute per token.

#### Address ranges of tokens

`allowed_cidrs` limits the addresses a token is accepted from, so one that leaks from
a build log is of no use elsewhere
([ADR 0130](adr/0130-source-address-ranges-of-tokens.md)):

```yaml
auth:
  tokens:
    - name: ci
      sha256: "<64 lowercase hex characters>"
      repositories: ["*"]
      allowed_cidrs: ["10.20.0.0/16", "192.0.2.7/32", "2001:db8:40::/48"]
```

Tokens in the tokens file and [workload identity](#workload-identity) rules take the same
key. A robot token gets it when it is created, in the API (`"allowed_cidrs": [...]`)
or in *Accepted from* of the web UI's form, and keeps it when it is rotated. To change
it, create a new token. Without the key a token works from everywhere. An empty
list is refused, and so are more than 32 ranges and host bits (`10.1.2.3/8`).

- **Behind a proxy, set `server.trusted_proxies` first.** The address is the one the
  audit log has. Without that setting it is the proxy's for everyone. If the setting
  covers clients too, they can choose their address, and the ranges protect nothing. On
  Kubernetes, a Service of type `LoadBalancer` or `NodePort` may hide the
  address, unless it has `externalTrafficPolicy: Local`. Look at `client_ip` in the
  audit log before you set a range.
- **Clients with IPv4 and IPv6** need both ranges: a client may use either, and another
  one for the next request.
- **From elsewhere the token is refused as an unknown one is**: 401, also where
  anonymous read is on, and it counts against the address's budget of failed
  authentications. The client is not told why.
- **You are.** `stowhouse_auth_failures_total` has the reason `address`. The log has a
  warning, `auth: valid token refused: the client's address is not in its
  allowed_cidrs`, and the audit log the action `token_refuse`, with the token, the
  client's address and the ranges, at most once a minute for a token and address. Unless a
  client of yours moved, somebody else has the token: rotate it.
- **What a token leads to has the same ranges**: an exchanged token (those its rule has
  now) and the links Terraform downloads with. A token with ranges is not redirected
  to [the object store](#downloads-from-the-object-store), as such a URL works from
  anywhere: stowhouse sends the layers itself.
- **An admin token** with ranges can create tokens without any.
- Sessions of the web UI, and tokens of `npm login`, have no ranges.

#### Tokens for agent runs

An agent that installs packages with your token leaves your name in the audit log, and
nothing says which run it was. With `auth.agent_runs` whoever starts the agent makes a
token for that one run ([ADR 0134](adr/0134-agent-runs.md)):

```yaml
auth:
  agent_runs:
    enabled: true            # off by default
    # default_lifetime: 1h
    # max_lifetime: 24h      # at most 168h
    # max_active: 100        # active runs of one token
```

```sh
curl -fsS -H "Authorization: Bearer $STOWHOUSE_TOKEN" -H "Content-Type: application/json" \
  -d '{"agent_name": "fix-bot", "run_id": "ci/4711", "repositories": ["npm"], "expires_in": "30m"}' \
  https://stowhouse.example.com/api/v1/agent-runs     # "token" in the answer, shown once; "id" names the run
```

Give the agent that token (`stwr_...`) in place of yours; clients use it as any other.

- **It is never wider than yours**, whenever it is used: it may do what the request asked for and
  your token may do at that moment. Without `repositories` that is every repository your
  token has, without `scopes` only `read`. `write` and `delete` can be added, `admin`,
  `viewer` and `replicate` cannot. `paths` narrow it further. When your token is revoked,
  expires or loses rights, so does the run's. Address ranges are your token's.
- **Who can make one**: a configuration token, a robot token or an [exchanged
  workload token](#workload-identity). Not a session of the web UI, not a workload's platform token,
  and not a run's own token.
- **What the run did.** Every audit event and access log line of its requests has `agent_run` (the
  `id`), `agent_name` and `run_id` beside the `principal`, which stays your token's name. The audit page
  filters by them, and `action=serve` gives the list of what the run installed:

  ```sh
  curl -fsS -H "Authorization: Bearer $STOWHOUSE_ADMIN_TOKEN" \
    "https://stowhouse.example.com/api/v1/audit?agent_run=12&action=serve&format=csv"
  ```

  Who may read the audit log is as before.
- **The two names are claims.** Whoever makes the run chooses them, and stowhouse proves neither. Both
  are letters, digits and `._:/-`, at most 64 and 128. `agent_run` is stowhouse's own number. An agent
  that can also read your token can use that and leave no trace of the run, so do not
  give it both. Repositories with anonymous read need no token at all.
- **Stop one run**: `DELETE /api/v1/agent-runs/<id>`, with your token or as an admin. The replica that
  answers refuses the token at once, the others within `runtime_repositories.poll_interval`
  (default `5s`). Your token and its other runs keep working.
- **List them**: `GET /api/v1/agent-runs?active=true`. A token sees its own runs, an admin all. A run is
  listed until 30 days after its expiry; its audit events stay as long as others.
- **Limit them**: [`per_agent_run`](#request-rate-limits). One token can make 1000 runs an hour.

Secret scanners match these tokens with `stwr_[A-Za-z0-9_-]{43}`.

#### Rotating a token

`POST /api/v1/tokens/<name>/rotate`, or *Rotate token* on the token's page,
gives a robot token a new secret under its name, so nothing that refers to the
name changes ([ADR 0083](adr/0083-token-rotation-and-lifetime.md)). Its
repositories, scopes, paths, address ranges and owner stay as they are. (`api` and `S` are
defined below.)

```sh
api -X POST "$S/api/v1/tokens/ci-widget/rotate"        # old secret works 24 hours more
api -X POST -H 'Content-Type: application/json' "$S/api/v1/tokens/ci-widget/rotate" \
  -d '{"overlap": "3d", "expires_in": "90d"}'
api -X POST -H 'Content-Type: application/json' "$S/api/v1/tokens/ci-widget/rotate" \
  -d '{"overlap": "0"}'                                # leaked: the old secret ends now
```

- The answer's `token` is the new secret, shown only now. This replica accepts
  it at once, the others within `runtime_repositories.poll_interval`: wait for
  that before you hand it out.
- **Overlap.** The old secret works for `overlap` more: 24 hours unless you
  say otherwise, at most `7d`. It never outlives the expiry the token had.
  With `"0"` this replica refuses it at once and the others within the poll
  interval.
- **At most two secrets work at a time.** While the old one still does,
  another rotation answers 409 (`previous_secret_expires_at` says until when),
  except with an overlap of `"0"`, which ends every earlier secret. Do that if
  the answer with the new secret was lost, or if it turns out that the old one
  has leaked.
- **Expiry.** The token gets the lifetime it was given before, counted from
  now, unless you give `expires_at` or `expires_in`, and never more than
  `auth.max_token_lifetime`. An expired or revoked token cannot be rotated.
- Revoking the token, and its expiry, end both secrets.
- **Who.** An admin rotates service tokens. A personal token is rotated by its
  owner, signed in, and by nobody else: an admin can revoke it. A personal
  token cannot rotate itself.
- The audit log has `token_rotate`, with when the old secret ends. The last
  use shown for a token is that of either secret, so it does not tell whether
  clients have moved.

**Lifetime.** Two keys limit how long robot tokens live, both off by default
and at least `1h`:

```yaml
auth:
  max_token_lifetime: 90d       # longer, or no expiry, is refused
  default_token_lifetime: 30d   # when a request names no expiry; default: the maximum
```

They hold for every token created or rotated through the API, the web UI or
`npm login`, for admins too. A token of `npm login` works for the default, or
90 days without one, and at most the maximum. Tokens that exist when the
maximum is set keep working (`"exceeds_max_lifetime": true` in the API) until
they are rotated or revoked. Tokens in the configuration or the tokens file
have no expiry and are not affected; exchanged tokens live for an hour at
most. Lifetimes are judged by the clock of the replica that answers, so keep
the nodes' clocks in step.

**Personal tokens.** A robot token minted from a signed-in session belongs
to that person ([ADR 0062](adr/0062-users.md)); `owner_user_id` in the API
says whose it is. One minted with an admin-scope token has no owner and is a
service token. Two checks apply at every use of a personal token, and to no
other credential (service tokens, configuration tokens and workload
identity have no owner):

- **Role.** Its scopes are capped by the owner's current role, by the rule
  that applies when it is minted: a viewer's token does `read` and `viewer`
  only. After an admin signs in as a viewer, their tokens lose every other
  scope (403) on every replica within `runtime_repositories.poll_interval`,
  and get them back if a later sign-in finds them an admin again. A token
  with only `admin` is left with nothing: the cap never adds a scope. The
  log says so once per replica, and again when what is refused changes
  (`"auth: personal token is limited"`, with `token`, `owner_user_id`,
  `role`, `refused_scopes` and `refused`). The role is the
  one of the last sign-in, so a change at the identity provider counts from
  the next one.
- **Owner activity**, off by default. With
  `auth.personal_token_owner_idle_timeout` (recommended: `30d`; at least
  24h and `ui.session_ttl`; needs `ui.enabled`) a personal token is
  suspended while its owner has not signed in to the web UI, in whatever
  way, for that long; an owner who never signed in counts from
  the user's creation. It is refused like an expired token (401, and it
  counts against the client's failure budget), with a line
  `"auth: personal token refused"` naming `token`, `owner_user_id` and
  `owner_last_active`. Nothing is revoked: the owner's next sign-in
  restores it within the poll interval. The API and the UI still show a
  suspended token as active.

```yaml
auth:
  personal_token_owner_idle_timeout: 30d
```

With `auth.repository_roles.enabled` ([ADR 0063](adr/0063-per-repository-roles.md))
the **Role** check counts the owner's roles on repositories as well:

- On a repository where the owner is a reader the token may read, as a
  publisher also write, as a maintainer also delete; never more than it was
  created with. `*` on a token of someone with bindings only means the
  repositories they are bound to. A role on a group reads its members through
  the group, not at their own URLs.
- Taking a role or a binding away takes effect on every replica within
  `runtime_repositories.poll_interval`, and giving it back restores the
  token. A replica that cannot read the database keeps what it last read. An
  owner it does not find, or a role it does not know, gives nothing.
- The log line's `refused` says what was left out and where (`write on npm`),
  at most 20 entries.
- Everyone who can sign in creates, lists, rotates and revokes their own tokens, in
  the UI or with a session, for what they hold at that moment: at
  most 100 active ones, with at most 100 paths each, for anyone but an
  admin. A personal token cannot create, rotate or revoke tokens for its owner; one
  with the `admin` scope creates and rotates service tokens and revokes any.
  A name that is taken answers 409, also when the token is someone else's.
  Revoking by an admin works on every token, as before.
- `POST /api/v1/tokens` takes `grants`, for service tokens too:

```sh
api -X POST -H 'Content-Type: application/json' "$S/api/v1/tokens" -d '{
  "name": "ci-app", "expires_in": "90d", "grants": [
    {"repositories": ["npm-internal"], "scopes": ["read", "write"]},
    {"repositories": ["pypi", "files"], "scopes": ["read"]}]
}'
```

(`api` and `S` are defined below.) The audit log's reason for such a token is
`grants=npm-internal:read,write;pypi,files:read paths=…`.

Before turning the owner timeout on, list the tokens with an `owner_user_id` and compare
their owners' `last_sign_in_at` (`GET /api/v1/users`): CI tokens minted in
the UI are personal and stop with their owner. Mint those again as service
tokens, through the API with a configuration token of scope `admin`.
Tokens an admin kept when disabling their owner (`"revoke_tokens": false`)
keep working, under the same two checks. A disabled user cannot sign in, so
with the timeout on kept tokens stop once it has passed since the owner's
last sign-in. A single sign-on attempt that matches no role disables the
person and revokes all their tokens, kept ones included.

Create, list and revoke robot tokens with an admin-scope token (or from a
signed-in admin session); the full API is in [ui.md](ui.md#admin-api):

```sh
api() { printf 'Authorization: Bearer %s\n' "$STOWHOUSE_ADMIN_TOKEN" | curl -fsS -H @- "$@"; }
S=https://stowhouse.example.com
# A CI publisher for one npm scope, valid for 90 days. The answer's "token"
# is the stw_ token, shown only now: put it in the CI secret store.
api -X POST -H 'Content-Type: application/json' "$S/api/v1/tokens" -d '{
  "name": "ci-widget", "repositories": ["npm-internal"], "scopes": ["read", "write"],
  "paths": ["@acme/widget"], "expires_in": "90d"
}'
api "$S/api/v1/tokens"                       # every token, never a secret
api -X POST "$S/api/v1/tokens/ci-widget/rotate"  # a new secret; "Rotating a token" above
api -X DELETE "$S/api/v1/tokens/ci-widget"   # revoke: refused everywhere within the poll interval
```

Design: [ADR 0020](adr/0020-authorization-and-robot-tokens.md).

**Tokens file.** To keep digests out of the ConfigMap, put them in a
Kubernetes Secret mounted as a file and point `auth.tokens_file` at it. The
file has the same schema under a top-level `tokens:` key:

```yaml
tokens:
  - {name: team-a, sha256: "...", repositories: [npm, pypi]}
```

It is read at startup (missing or invalid: the node does not start) and
re-read every `tokens_file_check_interval` (default 30 s). When its content
changes, the new set replaces the file's tokens atomically; in-flight
requests see either the old set or the new one. A reload that fails (file
missing, unreadable, invalid) keeps the last good set, logs an ERROR once
per distinct error and counts `stowhouse_auth_tokens_file_reloads_total
{outcome="error"}`. There is no SIGHUP reload, since Kubernetes updates a
mounted Secret without signalling the process. Rotation takes up to the
kubelet's sync period (about a minute) plus the check interval: add the new
token, roll clients, then remove the old one. `stowhouse check-config`
loads the tokens file too and prints how many tokens are active.

**Brute force.** Failed authentications (malformed or unknown credentials)
are limited per client address: 20 in a row, then one every 3 s; a limited
client gets 429 even with a valid token until it has an attempt again, so
the limiter is not an oracle. Requests without credentials are never
limited (pip and others probe anonymously before sending credentials),
and neither are successes or 403s. IPv6 clients are limited per /64. The
client address follows `server.trusted_proxies`, as in the audit log. At
most 65 536 clients are tracked; beyond that, fully refilled entries are
dropped first. Each failure is logged at INFO (`"msg":"auth: refused"` with
repo, client_ip, reason, and the token name for a 403); a client becoming
limited is logged at WARN once. Tokens and the `Authorization` header are
never logged.

**Unlocking a local user.** Repeated wrong passwords lock a local user (the
break-glass admin, see [ui.md](ui.md#local-users)) for up to 5 minutes at a
time, and whoever keeps guessing can keep it locked. `stowhouse admin
unlock` clears the failed attempts and the lockout in the database, and those of
[two-step sign-in](#two-step-sign-in-of-local-users)'s codes, without
going through the sign-in endpoint under attack:

```sh
kubectl exec deploy/stowhouse -- stowhouse admin unlock \
  -config /etc/stowhouse/config/stowhouse.yaml root
```

It takes the username in any case, or the audit principal `local:root`. It
changes nothing else: the password stays, and a disabled user stays disabled
(the command says so). Sign in right after it: the account has its 5 free
attempts back, and further guesses lock it again, so also block the source
at the ingress. An unknown username and an SSO user, who has no password or
lockout here, are refused with exit status 1; a usage error is 2. Each
unlock is audited as `user_unlock` on `local:<username>`, with the principal
`cli` (or `cli:$USER`). With `audit.output` stderr or stdout the audit line
goes to the terminal of the `kubectl exec`, not to the pod's log; the
`audit_log` row is written either way. An admin who can sign in has the same
on the user's page (**Clear lockout**).

#### Managing users from the command line

When nobody can sign in, `stowhouse admin` manages users on the database
([ADR 0071](adr/0071-user-management.md)). It needs the configuration file
and the database, not a running server or a signed-in admin, and follows the
rules of the admin API: one admin who can sign in always stays, and each
change is audited, with the principal `cli` (or `cli:$USER`).

```sh
admin() { kubectl exec -i deploy/stowhouse -- stowhouse admin "$1" -config /etc/stowhouse/config/stowhouse.yaml "${@:2}"; }
admin list                                   # every user with id, role and state
openssl rand -base64 24 > pw                 # a one-time password
admin create -role admin -password-file - root < pw
admin reset-password -password-file - root < pw
admin enable root
admin disable id:7                           # -keep-tokens leaves their tokens working
admin set-role -role viewer alice
admin reset-mfa root                         # lost the authenticator app and the recovery codes
admin sessions alice                         # where they are signed in to the web UI
admin end-sessions alice                     # sign them out; -session ID ends only that one
admin delete alice
rm pw
```

- A password is read from a file or, with `-`, from stdin, never from an
  argument. It is one line of 12 characters to 1024 bytes, and must be
  changed at the next sign-in. Setting one needs `ui.local_users.enabled`.
- A user is a local username (or `local:root`), or `id:N` with the id from
  `list`, which is also how to name a single sign-on user.
- **Locked out**, for example because the identity provider is down: turn
  `ui.local_users.enabled` on, restart, `admin create` (or `enable` and
  `reset-password`), and sign in at `/ui/auth/local`.
- A disable, reset or role change ends sessions at once. Running replicas
  refuse revoked tokens within `runtime_repositories.poll_interval`.
- `reset-password` leaves two-step sign-in on, and `reset-mfa` leaves the
  password. Somebody who lost both needs both. `list` shows who has it on.
- `end-sessions` does not keep anybody out: they can sign in again. For that,
  `reset-password` or `disable`.
- `reset-password` keeps the user's tokens; add `-revoke-tokens` when somebody
  else may have known the password.
- Exit status 1 is a refusal or failure, 2 a usage error. If the audit line
  cannot be written after the change, the command says so and exits 1.

#### Two-step sign-in of local users

What it does and how to turn it on is in [ui.md](ui.md#two-step-sign-in).

**The key** that `ui.local_users.mfa.key_envs` names encrypts the secrets of the
authenticator apps. It is in none of stowhouse's stores: back it up with the
other secrets, and apart from the database, since the two together make codes. On
Kubernetes put it in a Secret and into the pods with the chart's `extraEnv`.

**To replace the key**, restart all replicas after each step:

1. `key_envs: [STOWHOUSE_MFA_KEY, STOWHOUSE_MFA_KEY_NEW]`: every replica can read
   what the new key encrypts.
2. `key_envs: [STOWHOUSE_MFA_KEY_NEW, STOWHOUSE_MFA_KEY]`: the new one encrypts. At
   startup each replica encrypts again what is under the old one and logs how many.
   Once all replicas run with this, restart one more: it has nothing left to do and
   logs nothing.
3. `key_envs: [STOWHOUSE_MFA_KEY_NEW]`, and delete the old key.

If the old key may have leaked together with a copy of the database, have the
users set up their apps again: a new key does not change the secrets.

**If the key is lost**, or `key_envs` is emptied, codes cannot be checked, and
the password alone still lets no enrolled user in. The log says at startup
`"two-step sign-in: no key of ui.local_users.mfa.key_envs decrypts these users'
authenticator secrets"` with their number. They sign in with a recovery code, or
after a reset.

**Somebody is locked out.** Without the app: a recovery code. Without both: **Reset
two-step sign-in** on their page, or, when no admin can sign in,
`stowhouse admin reset-mfa`. Neither needs the key. After wrong codes: wait up to
an hour, use a recovery code, or clear the lockout as above.

**Codes that are always wrong** mean a clock that is off by more than about
30 seconds, on the phone or on the servers.

**Caching.** Responses to authenticated requests carry no `Cache-Control:
public`, so a shared cache in front of stowhouse does not store them (RFC
9111 section 3.5). Do not configure such a cache to override that.

### Roles per repository

By default a person is an admin or a viewer of the whole registry. A role
binding ([ADR 0063](adr/0063-per-repository-roles.md)) gives a user, or
everyone with a group or app role of the identity provider, `reader`,
`publisher` or `maintainer` on one repository. Bindings only add. Someone who
must see only some repositories therefore must match neither
`ui.oidc.admin_groups` nor `viewer_groups`: with a binding in effect they
sign in with the global role `none`. Service tokens, configuration tokens and
workload identity are not affected.

**Turn it on.** Finish the rollout of the release that has the key on every
replica, then set it and restart:

```yaml
auth:
  repository_roles:
    enabled: true
```

A previous release refuses a configuration file with this key, and one that
still runs disables a person who signs in there with only a binding (enable
them again on their page or with `POST /api/v1/users/{id}/enable`).

**One Entra app role per team.** With the app registration of
[ui.md](ui.md#microsoft-entra-id):

1. *App registrations > stowhouse > App roles > Create app role*, allowed
   member types *Users/Groups*, one per team and kind of access, for example
   with the value `stowhouse.payments.publisher`.
2. *Enterprise applications > stowhouse > Users and groups*: assign the
   team's group or people to it. With *Assignment required* on, this is also
   what lets them sign in at all.
3. Keep `groups_claim: roles`. The new values go in no `ui.oidc` list.
4. Bind the value to the repository, in the UI (*Access > Role bindings*) or
   with an admin-scope token:

   ```sh
   api -X POST -H 'Content-Type: application/json' "$S/api/v1/role-bindings" -d '{
     "repository": "npm-payments", "role": "publisher", "claim_value": "stowhouse.payments.publisher"
   }'
   api "$S/api/v1/role-bindings?repository=npm-payments"   # who has a role on it
   ```

Whoever can put people in the group, or create a group whose name is bound,
controls the access. App role values are defined in the app registration;
with another provider prefer a group's ID to its display name. A group of the
directory in `ui.ldap` is bound by its DN, with `"issuer": "ldap:<name>"` where
`ui.oidc` is configured too, and a group of an entry of `ui.oidc_providers` with
its `issuer`; a value of the `groups_attribute` of an entry of `ui.saml_providers`, with
`"issuer": "saml:<name>"`; a group the proxy of `ui.proxy_sign_in` sends, with
`"issuer": "proxy:<name>"`. Values are
compared exactly, and with the issuer of the time the binding was
made: after a change of issuer create the bindings again.

**When access ends.**

| Change | Takes effect |
|---|---|
| A binding is deleted or its role lowered | At the next request, in open sessions on every replica. Personal tokens: at once on the replica that made the change, on the others within `runtime_repositories.poll_interval` |
| A runtime repository is deleted | The same; its bindings are deleted with it. One created or restored under the name has none |
| A repository leaves the configuration file | Its bindings grant nothing from the restart on. They come back if the file declares the name again; delete them if it will not |
| The issuer of `ui.oidc` or of an entry of `ui.oidc_providers`, or `ui.ldap.name` or `ui.proxy_sign_in.name`, changes or goes, or a user is disabled and their tokens kept | Nobody new gets the role. People who signed in before keep it in their tokens and open sessions: disable them and revoke their tokens, or delete the binding |
| A person loses the group or app role | At their next sign-in, so at the latest when the session reaches `ui.session_ttl`. Their tokens keep the access until then: set `auth.personal_token_owner_idle_timeout`, and disable a leaver |

Someone left with no role at all is signed out. They are not disabled for
it, but if they then try to sign in with neither a group nor a binding, they
are, and the tokens they own are revoked for good. Everyone
still reads a repository open to anonymous reads by its URL.

**Rollback.** Remove the key and restart. No binding grants anything then:
people with only bindings are refused at sign-in without being disabled, and
admins and viewers keep their global role. The bindings stay stored and
count again when the key is set. To go back to the previous release, remove
the key *first*, as that release refuses the file with it. That release does
not know the global role `none` and disables a person with only a binding
who signs in.

#### User groups, custom roles and scopes

With the same key on
([ADR 0139](adr/0139-groups-custom-roles-and-scoped-bindings.md)), a binding
can also name a user group, a custom role, and several repositories or only
some paths. All of it is in the UI under *Access*, and in the API:

```sh
# A role that deletes without publishing.
api -X POST -H 'Content-Type: application/json' "$S/api/v1/roles" -d '{
  "name": "janitor", "description": "Removes old versions", "actions": ["read", "delete"]
}'
# A group: members added by hand, and everyone the identity provider puts in "payments-eng".
api -X POST -H 'Content-Type: application/json' "$S/api/v1/user-groups" -d '{
  "name": "payments", "mappings": [{"claim_value": "payments-eng"}]
}'
api -X PUT "$S/api/v1/user-groups/1/members/42"
# The group publishes to every repository named npm-*, but only under @payments/.
api -X POST -H 'Content-Type: application/json' "$S/api/v1/role-bindings" -d '{
  "group_id": 1, "role": "publisher", "repositories": ["npm-*"], "paths": ["@payments/*"]
}'
api "$S/api/v1/role-bindings?scoped=true"   # every binding on names
```

**Actions.** `read`; `write` (publish); `annotate` (custom properties);
`promote` (into the repository); `delete` (also yank, and move a version
out); `audit` (the repository's audit log). A custom role must have `read`,
and `write` needs `annotate` and `promote`. `reader`, `publisher` and
`maintainer` are fixed. No role changes a repository's settings, rules or
members. A personal token carries `read`, `write` and `delete` as its owner's
roles have them; the other three count for a signed-in person only.

**Scope.** `repositories` are names or patterns in the syntax of a token's
`paths` (`*` is every repository). Such a binding is on the names: it covers
a repository created later under a matching name and is not deleted with one.
Review them before choosing names for new repositories. `paths` and
`exclude_paths` limit a binding to packages or paths.

**A binding limited to paths counts for package clients and tokens only.**
The API and the UI show a repository as a whole, so its holder signs in,
makes tokens, and sees nothing of the repository there. As with a token's
paths, reads through a proxy or group repository are not limited by path.

**When access ends**, beside the table above:

| Change | Takes effect |
|---|---|
| A member is removed from a user group, or the group or a binding on it is deleted | At the next request, in open sessions on every replica; personal tokens and the tokens of their agent runs within `runtime_repositories.poll_interval` |
| A custom role loses an action | The same, for everyone the role is bound to |
| A mapping is removed from a user group | The same, for everyone who was a member through it |
| A person loses the identity provider's group that a mapping names | At their next sign-in, as with a binding on the value |

A custom role that a binding names cannot be deleted (409 `in_use`).
Deleting a user group deletes the bindings on it. With the key off, groups,
roles and bindings can be read and deleted, and nothing else.

#### Projects

A project is a set of repositories with its own members and its own
administrators, who manage it without a role on the registry
([ADR 0156](adr/0156-projects-and-delegated-administration.md)). Off by
default; it needs `auth.repository_roles.enabled` and the admin API.

```yaml
auth:
  repository_roles: {enabled: true}
projects:
  enabled: true
  repositories:                      # what a project's administrator may make
    formats: [npm, pypi, generic]    # default: every format
    types: [hosted, group, proxy]    # default: hosted and group
    upstreams:                       # the only upstream.url a project's proxy may have
      - https://registry.npmjs.org
      - https://pypi.org
    required_policy: [no-malware]    # rules every such repository lists first
```

**Set the limits before the first project.** A proxy fetches from the address
its administrator names, from inside your network, and serves what it finds:
leave `proxy` out of `types`, or list the upstreams you accept. There is no
setting for "any upstream". A project's administrator can never set upstream
credentials, an egress proxy, artifact hosts, certificates, `anonymous_read`,
`dry_run` or replication; create such a repository as an admin, assign it,
and the project changes the rest. Their updates must repeat those settings as
they are stored: one that leaves a stored setting out is refused, except that
they may take back an `anonymous_read` or `dry_run` that is `true`. They add rules to a repository and remove
none.

**Making a project** (admin; `POST /api/v1/projects` or Projects in the web
UI): a key of 2 to 16 lowercase letters and digits, which never changes; a
name; optionally `quota_bytes` over all its repositories and
`max_repositories`. Then add the first administrator: a user group with the
role `admin` (`POST /api/v1/projects/{key}/members`). Use a group provisioned
over SCIM or mapped from an identity provider's group, so the team's lead is
whoever the identity provider says; the page marks such groups. Existing
repositories are assigned by an admin, whatever their name
(`PUT /api/v1/projects/{key}/assignments/{name}`); new ones are created in the
project and are named `<key>-…`.

**What members get.** A member's role (`reader`, `publisher`, `maintainer` or
a custom role) counts on every repository of the project from their next
request. `admin` is the project's administrator: a maintainer of its
repositories who also creates, changes and deletes its runtime repositories,
manages its members, binds roles on single repositories of it, mints its
tokens and shares its repositories. They sign in to the web UI (or use a
session); a token never administers a project. On the registry's own pages
and routes they are anyone with roles on some repositories: no users, no
rules, no roles, no other project (its key answers 404).

**Sharing.** `PUT /api/v1/projects/{key}/repositories/{name}/sharing` with
`{"all": true}` or `{"projects": ["ops"]}` lets the members of other projects
read the repository and lets a group repository of those projects include
it. A group of a project takes only repositories of the project or shared
with it; ending a share a group still uses answers 409 and names the group.

**Tokens.** `POST /api/v1/projects/{key}/tokens` makes a token named
`<key>-…` for repositories of the project named one by one, with `read`,
`write` and `delete`. It stops for a repository that leaves the project, and
deleting the project revokes it.

**Quota.** `quota_bytes` is checked beside each repository's own quota on
uploads and promotions, against usage read every 15 seconds, so it can be
passed by what arrives in that time. Restoring from the trash, bundle import
and replication do not check it. `GET /api/v1/projects/{key}/usage` and the
project's page show the usage; metrics are
`stowhouse_project_usage_bytes`, `stowhouse_project_quota_bytes` and
`stowhouse_project_repositories`, by `project`. Alert on usage over 90% of
the quota.

**Audit.** Every change of a project, its repositories' places, shares and
members is an audit event (`project_*`), read with
`GET /api/v1/projects/{key}/audit` and forwarded like any other.

**Rollback.** Set `projects.enabled: false` and restart: the routes answer
404, memberships and project tokens give nothing, no project quota applies,
and people who had only a membership are signed out without being disabled.
Repositories made in a project stay, as runtime repositories an admin
manages. The rows stay and count again when it is turned back on. To go back
to the previous release, remove the `projects` block first.

#### Provisioning with SCIM

An identity provider can create users and groups here before anybody signs
in, and deactivate a person the moment they leave
([ADR 0141](adr/0141-scim-provisioning.md)). stowhouse serves SCIM 2.0 at
`<base_url>/scim/v2`; it is off by default and needs
`auth.repository_roles.enabled`.

```yaml
auth:
  repository_roles: {enabled: true}
  tokens:
    - name: scim-okta
      sha256: "<stowhouse token hash>"    # the provider gets the token itself
      repositories: ["*"]
      scopes: [scim]                      # this scope and no other
      allowed_cidrs: [203.0.113.0/24]     # optional: the provider's addresses
scim:
  enabled: true
  clients:
    - name: okta                          # "scim:okta" in the audit log
      token: scim-okta
      issuer: https://example.okta.com    # ui.oidc.issuer, an issuer of ui.oidc_providers, or saml:<name>
      subject_attribute: externalId       # externalId or userName; see below
```

The token can also be a service token made with `POST /api/v1/tokens`
(`{"name": "scim-okta", "repositories": ["*"], "scopes": ["scim"]}`); a
personal token cannot have the scope. The `scim` scope opens `/scim/v2` and
nothing else, and nothing else opens `/scim/v2`: an admin token is answered
403 there. Rotate it as any token. A reverse proxy or Ingress that routes by
path must route `/scim/v2/` to stowhouse.

**`subject_attribute` decides whether provisioning works.** A provisioned
user is the single sign-on user of `issuer` whose subject equals the value of
this SCIM attribute, exactly. The subject is what the provider sends when the
person signs in: the `sub` claim with OpenID Connect, the NameID (or the
attribute named by the provider's `subject_attribute`) with SAML. Look at a
user who has already signed in (*Users* in the UI shows the subject), find
which SCIM attribute your provider fills with the same value, and name it. If
they differ, people are provisioned as users nobody ever signs in as: the
person is "not authorised" although their provisioned user has access. The
value cannot be changed on an existing user (400 `mutability`); delete and
create the user at the provider instead.

**What the provider controls.**

| At the provider | Here |
|---|---|
| A user is assigned | A user with no role, shown as provisioned by SCIM. Somebody who signed in before keeps their row and what is on it |
| A user is deactivated (`active: false`) or unassigned | The user is disabled, their sessions end at the next request on every replica, and their personal tokens are revoked: at once on the replica that took the request, within `runtime_repositories.poll_interval` on the others |
| A user is activated again | They may sign in again. Sessions and tokens do not come back |
| A user is deleted (`DELETE`) | Disabled as above, then deleted as *Delete user* does: the row stays for the audit log with no role, token, binding or group |
| A group is pushed | A user group managed by the client: its name and members change only through the provider. A change of members counts at the member's next request |
| A group is deleted | The group goes with the role bindings on it |

**What you control.** A provisioned group gives nothing until an admin puts a
role binding on it (*Access*, or `POST /api/v1/role-bindings` with its
`group_id`), and a provisioned user who is in no bound group and in none of
the provider's admin or viewer groups cannot sign in yet. SCIM never gives the
admin or viewer role, never creates a local user and never sets a password.
A group made by hand is invisible to the client, and a pushed group with the
name of one is refused (409). A managed group has no mappings from claim
values; to combine both, bind both groups.

**The provider wins.** It can deactivate the last admin, and it can enable a
user you disabled by hand. To keep a provisioned person out, remove them at
the provider. Keep a break-glass local admin or an admin token, and alert on
`user_disable` events whose principal starts with `scim:`.

**Okta.** Add SCIM provisioning to the application people sign in to
stowhouse with: SCIM version 2.0, connector base URL `<base_url>/scim/v2`,
authentication mode HTTP Header with the token as the bearer token. Okta
deactivates with a PATCH of `active` and pushes group members with PATCH; both
forms are supported. The `sub` of an Okta ID token is the Okta user id
(`00u...`), and Okta's SCIM documentation shows that id in `externalId` of the
user it creates; check in the integration's attribute mappings that yours
sends it before setting `subject_attribute: externalId`.

**Microsoft Entra ID.** In the enterprise application's *Provisioning*, the
tenant URL is `<base_url>/scim/v2` and the secret token is the token. Entra's
requests are accepted with or without its `aadOptscim062020` flag (it sends
`"active": "False"` as a string without it). The OpenID Connect `sub` Entra
issues is specific to the application and is not something its provisioning
can send, so the join does not work over OpenID Connect; sign people in with
SAML (`ui.saml_providers`) and make the SAML subject and a SCIM attribute the
same value, for example NameID and `userName` both the user principal name
with `issuer: "saml:<name>"` and `subject_attribute: userName`. Entra
deactivates a user first and sends `DELETE` only when the account is removed
for good.

**Not supported:** bulk operations, sorting, ETags, `/Me`, `/.search`,
filters other than `eq` joined by `and`, the enterprise extension, nested
groups, and changing passwords. `GET /scim/v2/ServiceProviderConfig` says the
same to the client. A request is limited to 1 MiB and 10 000 members.

**Watching it.** `stowhouse_scim_requests_total{client,resource,operation,status}`
counts requests; a run of 401 or 403 means the token or `scim.clients` is
wrong, 409 `uniqueness` that the provider is creating what exists, and 400
that it sends something not supported (the error body says what). Every
change is in the audit log with principal `scim:<client>`: `user_provision`
(with `adopted=true` when the person had signed in before),
`user_provision_update`, `user_disable`, `user_enable`, `user_delete`,
`token_revoke` and the `user_group_*` events.

### Client configuration

Every client sends the token in the `Authorization` header. stowhouse
accepts `Bearer <token>`, `Basic base64(<user>:<token>)` (the username is
ignored; when the password is empty the username is taken as the token) and
a bare `<token>` (cargo). Use https outside loopback: a bearer token is as
good as a password.

**Keep the token out of command arguments.** Every local user can read
the arguments of a running process (`ps`), so a token in
`curl -H "Authorization: Bearer $TOKEN"`, `uv publish --password` or
`docker login -p` is disclosed for as long as the command runs. The
examples in this document therefore hand it over another way, as the web
UI's CLI setup page does: to curl (7.55 or later) as a header read from
its standard input, written by the shell's own `printf`
(`printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -H @- ...`); to uv
in `UV_PUBLISH_PASSWORD` or `UV_PUBLISH_TOKEN`; to docker and crane
through `--password-stdin`; to npm, Maven and Gradle in an environment
variable their configuration names. With curl's standard input taken by
the header, send a body from a file (`-T`, `--data-binary @file`) or an
argument (`-d`).

The CLI setup page (`/ui/cli-setup`) and
`GET /api/v1/repositories/{name}/client-config` hand out the configuration
below for a chosen repository, built from `server.base_url`
([ui.md](ui.md#admin-api)).

**npm** (`.npmrc`, per registry URL; npm sends `Bearer`):

```ini
registry=https://stowhouse.example.com/repository/npm/
//stowhouse.example.com/repository/npm/:_authToken=${STOWHOUSE_TOKEN}
```

To an npm hosted repository, `npm publish --registry <repo URL>`, `npm
dist-tag`, `npm deprecate` and `npm unpublish <pkg>@<version>` work as
against the npm registry. npm reads the packument before it publishes or
changes it, so a publishing token needs `scopes: [read, write]`;
unpublishing needs `delete` as well. Publishing a version that exists is
refused with npm's own 403 ("cannot publish over the previously published
versions") unless the repository has `deployment: allow_redeploy`. Path
patterns match the package name with its scope (`@acme/*`).

**pip** (`pip.conf`, or `PIP_INDEX_URL`; pip sends Basic). The username is
any non-empty string:

```ini
[global]
index-url = https://token:stw_...@stowhouse.example.com/repository/pypi/simple/
```

pip and uv also read `~/.netrc` (`machine stowhouse.example.com login token
password stw_...`), which keeps the token out of the URL. Both read a
backslash there as an escape and a leading double quote as the start of a
quoted value: an imported token that has either is written with a
backslash before each of them (a token stowhouse generated has neither).

**uv** (Basic):

```sh
export UV_DEFAULT_INDEX=https://token:${STOWHOUSE_TOKEN}@stowhouse.example.com/repository/pypi/simple/
# or a named index with separate credentials:
#   [[tool.uv.index]] name = "stowhouse", url = "https://stowhouse.example.com/repository/pypi/simple/"
export UV_INDEX_STOWHOUSE_USERNAME=token UV_INDEX_STOWHOUSE_PASSWORD=${STOWHOUSE_TOKEN}
```

**go** (Basic from `.netrc`, which `GOAUTH`'s default `netrc` reads). The go
command sends credentials over https only (it refuses `.netrc`, `GOAUTH`
and user info in `GOPROXY` for an http URL), so the Go proxy needs TLS in
front of it. List stowhouse alone in `GOPROXY`: with `,direct` (or
`,https://proxy.golang.org`) any 404 from stowhouse, such as a module
matching `private_patterns` or a `@latest` with every version refused,
sends the go command to the origin instead. Leave `GOSUMDB` at its
default: the go command finds `/sumdb/sum.golang.org/supported` on
stowhouse and verifies through it.

```sh
export GOPROXY=https://stowhouse.example.com/repository/go
export GOPRIVATE=*.corp.example.com   # the repository's private_patterns: fetched directly, not via stowhouse
# keep GOSUMDB at its default: no GOSUMDB=off, and no GONOSUMDB or GOINSECURE for public modules
# ~/.netrc (or the file named by NETRC). The machine is the host as it
# appears in GOPROXY, with the port when it is not 443:
#   machine stowhouse.example.com login token password stw_...
```

A refused version asked for by version fails the go command with the
reason, which it prints from stowhouse's response (output of `make e2e`,
host shortened):

```
$ go mod download example.com/e2e/log@v1.0.1
go: example.com/e2e/log@v1.0.1: reading https://stowhouse.example.com/repository/go/example.com/e2e/log/@v/v1.0.1.info: 403 Forbidden
	server response: example.com/e2e/log@v1.0.1 is refused by stowhouse policy rule osv-malicious: malicious package: MAL-2099-0003 (Malicious code in example.com/e2e/log (Go))
$ go mod download example.com/e2e/router@v1.1.0
go: example.com/e2e/router@v1.1.0: reading https://stowhouse.example.com/repository/go/example.com/e2e/router/@v/v1.1.0.info: 403 Forbidden
	server response: example.com/e2e/router@v1.1.0 is refused by stowhouse policy rule min-age: published 2026-11-22T19:15:38Z, 0s ago, under the minimum age 7d; allowed from 2026-11-29T19:15:38Z
```

Refused versions are also left out of `@v/list` and `@latest`, so `go get
<module>` without a version resolves to the newest allowed one.

**cargo** (registry token, sent as is). Replace crates.io with stowhouse in
`~/.cargo/config.toml` (or `$CARGO_HOME/config.toml`). With anonymous read
off, the repository's `config.json` says `"auth-required": true` and
answers 401 without a token, so cargo sends its token on every request:

```toml
# ~/.cargo/config.toml
[registries.stowhouse]
index = "sparse+https://stowhouse.example.com/repository/cargo/"

[source.crates-io]
replace-with = "stowhouse"

[registry]
global-credential-providers = ["cargo:token"]
```

```toml
# ~/.cargo/credentials.toml, or CARGO_REGISTRIES_STOWHOUSE_TOKEN=stw_...
[registries.stowhouse]
token = "stw_..."
```

The value in the file is a TOML string, so an imported token with a
backslash or a double quote has a backslash before each of them there; in
the environment variable it is written as it is.

Refused versions are left out of the index cargo reads, so the resolver
settles on the newest allowed version. A requirement only a refused version
meets (`foo = "=1.2.3"`) fails resolution as if the version did not exist;
the reason is in the audit log. A crate whose every version is refused gets
a 403 for its index file with stowhouse's reason in the body. `make e2e`
runs exactly this configuration (with `CARGO_REGISTRIES_STOWHOUSE_TOKEN`)
and logs what cargo prints for each refusal; cargo runs only in CI, so
those messages are in the CI log rather than quoted here.

**apt** (HTTP Basic, from `auth.conf`). Point the `sources.list` entry at
the repository and keep the archive's own key in `signed-by`: stowhouse
passes the archive's signed releases through unchanged. With anonymous read
off, give apt the token in `/etc/apt/auth.conf.d/` (the login is ignored):

```text
# /etc/apt/sources.list.d/debian.list
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://stowhouse.example.com/repository/debian bookworm main

# /etc/apt/auth.conf.d/stowhouse.conf (mode 0600)
machine stowhouse.example.com/repository/debian login token password stw_...
```

A refused version stays in the index, so `apt-get install` of it fails
with `403 Forbidden` and stowhouse's reason; the audit log has the rule.
`make e2e` runs `apt-get update` and `apt-get download` this way when
apt-get is on PATH (`STOWHOUSE_REQUIRE_APT=1` makes its absence a failure).

**helm** (HTTP Basic). See [Helm chart
repositories](#helm-chart-repositories) for `helm repo add` and uploads. A
refused version is not in the index, so helm says that no chart version was
found; the audit log has the rule.

**conda, mamba, micromamba and pixi** (HTTP Basic from `~/.netrc`). See
[Conda channels](#conda-channels). A refused build is not in the index, so
the solver takes another or says that none exists; the audit log has the
rule.

**gem and Bundler** (HTTP Basic). See
[RubyGems repositories](#rubygems-repositories). A refused version is not in
the index, so the resolver takes another or says that none fits; the audit log
has the rule.

**terraform and tofu** (Bearer from a `credentials` block or
`TF_TOKEN_<host>`; downloads need `auth.download_links`). See
[Terraform and OpenTofu](#terraform-and-opentofu). A refused version is not
listed; one that is locked fails with the bare status 403, and the audit log
has the rule.

**composer** (`http-basic` or `bearer` in `auth.json`). See
[Composer (PHP)](#composer-php). A refused version is not in the metadata, so
Composer takes another or says that none matches, and prints why when a package
has none left; one that is locked fails with a 403.

**conan** (`conan remote login`, or `CONAN_LOGIN_USERNAME` and
`CONAN_PASSWORD`). See [Conan (C/C++)](#conan-cc). A range takes another
version; for a pinned one that is refused Conan stops and prints the reason.

**apk** (HTTP Basic from `~/.netrc`, or the file `NETRC` names). See
[Alpine apk repositories](#alpine-apk-repositories). A refused package is not in
the index, so apk says that it is unable to select packages; the audit log has
the rule.

**dotnet** (HTTP Basic, from `nuget.config`). See [NuGet
repositories](#nuget-repositories). A refused version is not listed, so a
range or a floating version resolves to another one; asking for exactly the
refused one restores the next higher version with the warning NU1603, or
fails. When every version of a package is refused, the restore shows
stowhouse's reason.

**maven** (HTTP Basic, the token as the password). Make the repository the
mirror of every repository in `~/.m2/settings.xml`, with the token under a
server of the mirror's id:

```xml
<!-- ~/.m2/settings.xml -->
<settings>
  <mirrors>
    <mirror>
      <id>stowhouse</id>
      <mirrorOf>*</mirrorOf>
      <url>https://stowhouse.example.com/repository/maven</url>
    </mirror>
  </mirrors>
  <servers>
    <server>
      <id>stowhouse</id>
      <username>token</username>
      <password>${env.STOWHOUSE_TOKEN}</password>
    </server>
  </servers>
</settings>
```

To resolve SNAPSHOTs through the mirror, enable them on the mirrored
repository with a profile, and point `distributionManagement` at a hosted
repository (or a group with a `writable_member`) to deploy; the server id
is the mirror's, so the same token is sent:

```xml
  <profiles>
    <profile>
      <id>snapshots</id>
      <repositories>
        <repository><id>central</id><url>http://central</url><snapshots><enabled>true</enabled></snapshots></repository>
      </repositories>
      <pluginRepositories>
        <pluginRepository><id>central</id><url>http://central</url><snapshots><enabled>true</enabled></snapshots></pluginRepository>
      </pluginRepositories>
    </profile>
  </profiles>
  <activeProfiles><activeProfile>snapshots</activeProfile></activeProfiles>
```

```xml
<!-- pom.xml -->
<distributionManagement>
  <repository><id>stowhouse</id><url>https://stowhouse.example.com/repository/maven-public</url></repository>
  <snapshotRepository><id>stowhouse</id><url>https://stowhouse.example.com/repository/maven-public</url></snapshotRepository>
</distributionManagement>
```

Gradle takes the same URL as a `maven { url = uri("...") }` repository with
`credentials { username = "token"; password = providers.environmentVariable("STOWHOUSE_TOKEN").get() }`,
under `repositories` to resolve and under `publishing.repositories` for
`maven-publish`. `make e2e` runs that with real `gradle` (`TestMavenGradle`:
publish, a dynamic version, a SNAPSHOT and a refusal through a group) where
`gradle` and a JDK are on `PATH`, and skips elsewhere;
`STOWHOUSE_REQUIRE_GRADLE=1` makes a missing `gradle` a failure (ADR 0049).
Run Maven with `-C` (`--strict-checksums`) to make a checksum mismatch fail
the build. Refused versions are left out of `maven-metadata.xml`, so a
version range resolves to the newest allowed version; a pinned refused
version fails with the 403 and stowhouse's reason in Maven's error.
`make e2e` has this configuration with real `mvn` (`TestMavenOffline`),
which runs only where `mvn` and a JDK are on `PATH`; elsewhere it checks the
same repository over plain HTTP and skips the `mvn` steps (ADR 0027). CI sets
`STOWHOUSE_REQUIRE_MAVEN=1`, which makes a missing `mvn` a failure. `TestMavenHosted` deploys over HTTP as `mvn deploy`
does and, with `mvn`, resolves a hosted release and SNAPSHOT through a group;
real `mvn deploy` runs in the online test (`TestMavenHostedOnline`), since
the deploy plugin comes from Central (ADR 0049).

### Workload identity

A GitHub Actions job or a Kubernetes pod can authenticate with the OIDC
token its platform issues it, so no stowhouse secret is stored for it (ADR
0023). The token is the credential: send it wherever a token goes (npm
`_authToken`, the Basic password with any username, `oidc` for crane and
docker, or bare for cargo). Each rule in `auth.federation` trusts one
issuer and audience, matches claims, and grants what a token would:

```yaml
auth:
  federation:
    # GitHub Actions: acme/app's release workflow on main publishes @acme/*.
    - name: acme-release
      issuer: https://token.actions.githubusercontent.com
      audience: https://stowhouse.example.com   # what the workflow asks for
      claims:
        repository: acme/app                    # pin the owner (required for GitHub)
        ref: refs/heads/main
        job_workflow_ref: "acme/app/.github/workflows/release.yml@refs/heads/main"
      repositories: [npm-internal]
      scopes: [read, write]
      paths: ["@acme/*"]
    # Kubernetes: the ci/builder service account reads everything, through
    # the in-cluster API server's keys.
    - name: ci-builder
      issuer: https://kubernetes.default.svc.cluster.local   # the cluster's --service-account-issuer
      audience: https://stowhouse.example.com
      jwks_url: https://kubernetes.default.svc/openid/v1/jwks
      ca_file: /var/run/secrets/stowhouse/kubernetes/ca.crt   # Helm: kubernetesIssuer.enabled
      bearer_token_file: /var/run/secrets/stowhouse/kubernetes/token
      claims: {sub: "system:serviceaccount:ci:builder"}
      repositories: ["*"]
```

- **Verification.** The signature must verify with a key the issuer
  publishes (RS256, RS384, RS512, ES256, ES384 or EdDSA; `none` and HMAC
  are refused). `iss` must equal `issuer` exactly, `aud` must contain
  `audience`, `exp`, `iat` and `nbf` are checked with 60 s of skew, and
  `exp - iat` may not exceed `max_token_lifetime` (default 1h, at most
  24h). Keys come from the issuer's discovery document, or `jwks_url`, or a
  static `jwks_file` (`kubectl get --raw /openid/v1/jwks`), re-read at most
  once a minute when a token names an unknown key and every hour otherwise.
  `ca_file` replaces the trusted roots for that issuer; `bearer_token_file`
  (only with `jwks_url`) authenticates stowhouse to the in-cluster API
  server, whose `system:service-account-issuer-discovery` binding lets any
  service account read the keys. Rules for one issuer share these fields.
- **Claims.** Every listed claim must be a string in the token matching
  one of its patterns (a string or a list) over the whole value, case
  sensitively: `*` matches within one `/` segment, `**` across segments,
  nothing else is special. `repository: "acme/*"` admits `acme/app`, not
  `acme-evil/app`. A rule needs at least one claim. A GitHub rule must pin
  the owner: `repository_owner`, `repository_owner_id` or `repository_id`
  without wildcards, or `repository` or `sub` literal up to the first `/`;
  any GitHub repository can mint a token with any audience. **Pin by ID**:
  prefer `repository_owner_id` and `repository_id` (numbers that never
  move) over `repository_owner` and `repository`. A name follows whoever
  holds it: an organization or repository that is renamed or deleted can
  be re-registered by someone else, whose tokens then carry the name your
  rule trusts. Find the IDs with `gh api repos/<owner>/<repo> --jq
  '.id, .owner.id'`.
  `environment`, `ref`, `job_workflow_ref` and `event_name` narrow further.
  Validation knows only GitHub as a shared issuer: for another
  multi-tenant issuer (gitlab.com, Bitbucket Pipelines, a cloud provider)
  pin the tenant yourself (for gitlab.com, `namespace_id` or `project_id`),
  or every tenant of that issuer can mint a token your rule admits.
- **Audience.** Use one unique to this stowhouse, such as its base URL.
  The issuer URL, Kubernetes API server audiences and GitHub's default
  (`https://github.com/<owner>`) are refused: tokens for other parties
  carry them.
- **Decisions.** Rules for the token's issuer are tried in order; the
  first whose audience, lifetime cap and claims match grants its scopes as
  the principal `oidc:<rule>:<sub>`, which the audit log records. A token
  that is valid but matches no rule's claims gets 403 under the first
  rule for its audience, counts against the client's failure limit (any
  GitHub account can mint one), is never cached, and is logged at most
  once a minute with `suppressed_since_last`. An unknown issuer, bad
  signature, expired token, wrong audience or lifetime over the cap gets
  401 and counts against the failure limit too. Each verification is
  logged at INFO with `rule`, `iss`, `sub` and `jti` (`"msg":"auth:
  workload token verified"`), and each refusal with its reason
  (`"msg":"auth: workload token refused"`); values the client chose are
  cut to 64 printable characters. A `sub` with control, format (bidi,
  zero-width) or other non-graphic characters is refused.
- **Addresses.** `allowed_cidrs` of a rule ([address ranges](#address-ranges-of-tokens))
  does not choose the rule: a workload that the first matching rule does not accept
  from its address gets 401, and no later rule is tried.
- **Anonymous read.** With `anonymous_read: true`, a workload token that
  matches no rule is no better than no token: it may read, as anyone may,
  and is refused every write (403). With it off, it is refused reads too.
- **Revocation lag.** A matching token is reused without re-verifying
  until it expires, for at most 5 minutes. Keys are refetched every hour
  (and when a token names one not yet seen), so a key the issuer removes
  stops verifying new tokens within an hour, or at the next unknown-kid
  refetch. If the issuer cannot be reached, keys fetched before stay
  trusted for at most 24 hours. To cut a workload off at once, delete or
  narrow its runtime rule (every replica within the poll interval, cache
  included), or remove or narrow its file rule and roll the configuration
  out: the cache does not survive a restart.
- **Outages.** If the issuer cannot be reached, keys already fetched keep
  working for up to 24 hours after the last successful fetch; before the
  first fetch and after that, workload tokens get 401 (logged as
  `"msg":"oidc: key set refresh failed"`) until it answers. Static and
  robot tokens are unaffected.
- **Lifetime.** A GitHub ID token lives minutes and clients resend it with
  every request, so a long publish can outlive it: request it right before
  the step that uses it, or exchange it (see [Token
  exchange](#token-exchange)).

The [CI integrations](ci.md) do this for GitHub Actions, GitLab and
Jenkins and configure the clients. By hand:

**GitHub Actions** (the job needs `permissions: id-token: write`):

```yaml
- name: Publish
  run: |
    TOKEN=$(printf 'Authorization: bearer %s\n' "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" | curl -sSf -H @- \
      "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://stowhouse.example.com" | jq -r .value)
    echo "//stowhouse.example.com/repository/npm-internal/:_authToken=$TOKEN" >> ~/.npmrc
    npm publish --registry https://stowhouse.example.com/repository/npm-internal/
```

`UV_PUBLISH_TOKEN="$TOKEN" uv publish` and
`printf '%s' "$TOKEN" | crane auth login -u oidc --password-stdin stowhouse.example.com`
take the same token, from the environment and from a pipe: neither puts it
in a command's arguments.

**Kubernetes**: mount a projected service account token with the audience
and read it as the credential (the kubelet refreshes it):

```yaml
volumes:
  - name: stowhouse-token
    projected:
      sources:
        - serviceAccountToken: {audience: "https://stowhouse.example.com", expirationSeconds: 3600, path: token}
# then, for example: UV_INDEX_STOWHOUSE_PASSWORD=$(cat /var/run/stowhouse/token)
```

A cluster with a public issuer (AKS, EKS, GKE) needs only `issuer`: its
discovery document names its keys. For an in-cluster issuer, stowhouse
reads the API server's keys with its own pod's token and the cluster CA,
as in the example above; the Helm chart mounts both at
`/var/run/secrets/stowhouse/kubernetes` with `kubernetesIssuer.enabled:
true` (see docs/helm.md).

#### Token exchange

For a step that outlives the platform token, stowhouse can trade a
platform token for a short token of its own. It is off unless a signing
key is configured:

```yaml
auth:
  token_exchange:
    key_file: /etc/stowhouse/exchange/key   # openssl rand -base64 48, from a Secret
    token_lifetime: 15m                     # default; 1m to 1h
```

```sh
STW=$(printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -sSf -X POST -H @- \
  https://stowhouse.example.com/auth/workload-token | jq -r .token)
echo "//stowhouse.example.com/repository/npm-internal/:_authToken=$STW" >> ~/.npmrc
```

The reply is `{"token", "token_type", "principal", "expires_at",
"expires_in"}`. The token (`stwx_...`) goes wherever a token goes, acts as
the same principal (`oidc:<rule>:<sub>`) with the grants of the rule the
platform token matched, and works for `token_lifetime` from the exchange,
whatever the platform token's expiry.

- **Same checks.** The platform token is verified exactly as on a
  repository (issuer, signature, expiry, audience, lifetime cap, claims),
  with the same answers: 401 for a token stowhouse does not accept, 403
  for one no rule's claims match, 429 for a client that failed too often.
  A static, robot or exchanged token cannot be exchanged (400): to go on
  past `token_lifetime`, exchange a fresh platform token.
- **The key.** At least 32 bytes after trimming whitespace, the same on
  every replica (mount one Secret), read at startup; a missing or short
  file fails startup. Whoever can read it can mint a token for any rule,
  so guard it like the tokens file. To rotate, replace it and roll the
  deployment: tokens signed with the old key get 401 and the job
  exchanges again. During the roll, replicas on the old key refuse tokens
  the new ones issued and the other way round.
- **Revocation.** Nothing is stored, so one exchanged token cannot be
  revoked. It has the grants its rule has now: narrow the rule and the
  token narrows; delete the rule, or change its issuer, audience, key
  source (`jwks_url`, `jwks_file`, `ca_file`, `bearer_token_file`),
  lifetime cap or claims, and its exchanged tokens get 401. A key the
  issuer removes behind the same key source does not end the tokens
  already exchanged with it: they last until they expire (at most
  `token_lifetime`), or until the exchange key is replaced. So do the exchanged
  tokens of every rule behind a rule of the same issuer that is added,
  removed or changed in what it admits: the first matching rule decides,
  so such a change may hand the workload to another rule, and the job
  exchanges again to get the rule that decides now (within one poll
  interval on the other replicas for a runtime rule, at the rollout for a
  file rule). Replacing the key ends all of them.
- **Logs.** `"msg":"auth: workload token exchanged"` with `rule`, `iss`,
  `sub`, `jti` (the platform token's), `exchanged_jti` and `expires`;
  `"msg":"auth: workload token exchange refused"` and `"msg":"auth:
  exchanged token refused"` with the reason. No token and no key is ever
  logged. Refused exchanges count in the authentication failure metric
  with an empty `repo`.
- **Routing.** The endpoint is `/auth/workload-token`, outside the
  prefixes `charts/stowhouse/examples/production.yaml` routes
  (`/repository`, `/v2`, `/api/v1`), so behind that Gateway or Ingress it
  answers the gateway's 404 until it is routed. Add one exact match, not
  `/` (which would also expose `/metrics`): for a Gateway
  `- path: {type: Exact, value: /auth/workload-token}` under
  `httpRoute.matches`, for an Ingress a path `/auth/workload-token` with
  `pathType: Exact`.
- The Helm chart has no value for the key yet: mount the Secret with the
  chart's extra volumes and set `auth.token_exchange` in the configuration.

#### Runtime federation rules

Admins can add, replace and delete federation rules at runtime through
the admin API (`/api/v1/federation`, see docs/ui.md), without a
configuration rollout. They are stored in Postgres and applied by the
replica that wrote them at once and by every other replica within
`runtime_repositories.poll_interval` (default 5s), as robot tokens are;
a deletion takes effect as fast, since a rule change also drops the
verified-token cache. The body is the file's rule schema as JSON:

```sh
api -X POST -H 'Content-Type: application/json' "$S/api/v1/federation" -d '{
  "name": "acme-deploy", "issuer": "https://token.actions.githubusercontent.com",
  "audience": "https://stowhouse.example.com",
  "claims": {"repository_owner_id": "1234567", "repository": "acme/deploy", "ref": "refs/heads/main"},
  "repositories": ["npm-internal"], "scopes": ["read", "write"], "paths": ["@acme/*"]}'
api "$S/api/v1/federation"                       # file rules, then runtime ones
api "$S/api/v1/export/federation" > federation.yaml   # an auth: federation: block for the file
```

- **The file wins.** A runtime rule may not take a file rule's name, and
  file rules are read-only through the API. Rules are tried with the
  file's first, in file order, then the runtime ones by name, and the
  first match decides, so a runtime rule matching the same issuer,
  audience and claims as a file rule never adds to or weakens it. A
  stored rule that stops validating (the file has since taken its name,
  or names its issuer with another `jwks_url`, or two rules for one
  issuer were created at once with different `jwks_url`s) is listed with
  its `problem` and not applied. One the file shadows by name is listed
  with `shadowed: true`; delete it (`DELETE /api/v1/federation/<name>`
  with its version) so that it does not come back if the file rule is
  removed. Issuers match by exact string: a trailing slash makes another
  issuer.
- **Same validation, no files.** Runtime rules are validated by the code
  that validates the file, plus: they cannot set `jwks_file`, `ca_file` or
  `bearer_token_file`, which name files on the server and are the
  deployment's business. Their keys come from discovery or `jwks_url`. A
  rule for an issuer the file trusts must name the same `jwks_url` and
  shares the file's keys; to trust an in-cluster issuer that needs a CA or
  bearer token, put one rule for it in the file and add the others at
  runtime.
- **Internal addresses.** Unless `runtime_repositories.allow_private_upstreams`
  is set, the issuer and `jwks_url` of a rule for an issuer the file does
  not trust may not resolve to an internal address, checked when the rule
  is written and again for every connection, as for runtime repository
  upstreams. Those keys are fetched directly, never through
  `HTTPS_PROXY`, so the per-connection check always applies; if the
  issuer is reachable only through a proxy, trust it in the file.
- **Optimistic concurrency.** Replace and delete need `If-Match` with the
  rule's `ETag` (428 without, 412 when it changed), and every write is in
  the rule's history (`/api/v1/federation/{name}/history`) and the audit
  log (`federation_create`, `federation_update`, `federation_delete`, with
  the admin as principal and the rule's issuer, claims and grants).
- **Who.** Admins write, viewers read. An admin can be a workload too: a
  file rule with `scopes: [read, admin]` and `repositories: ["*"]` lets
  that workload's token call the admin API, so no stored token is needed
  even to manage the rules.

## Agent sandboxes

An agent sandbox or a CI runner has many package clients, and each one that is not
configured asks its public registry. A profile names the repository each is to
use, normally the group of its format, and one command configures them all.
Design: [ADR 0135](adr/0135-sandbox-profiles.md).

```yaml
profiles:
  - name: agents
    repositories: {npm: npm-all, pypi: pypi-all, go: go, cargo: cargo, maven: maven-all, oci: images}
```

```sh
export STOWHOUSE_URL=https://stowhouse.example.com
stowhouse sandbox setup -profile agents                          # the token is in STOWHOUSE_TOKEN
stowhouse sandbox setup -profile agents -token-file FILE         # or in a file, "-" for stdin
stowhouse sandbox setup -profile agents -id-token-file FILE      # or a workload's OIDC token, traded first
stowhouse sandbox setup -profile agents -dry-run                 # says what would be written
```

- **What it writes**, as far as the profile has the format: the user's files of npm,
  pip, uv, go, cargo, Maven, Gradle, NuGet, conda, RubyGems, Bundler, Composer, helm,
  Terraform and the container clients, and `~/.config/stowhouse/env`, which sets
  `STOWHOUSE_URL` and `STOWHOUSE_TOKEN` when a shell reads it. The files hold the token
  and have mode 0600. `-env-only` writes the last one alone. For Linux.
- **What it does not write** it lists as "not configured": apt, rpm and apk, whose files
  belong to root and need a signing key somebody verified, conan, pub, swift and generic. Do these
  in the image, with the repository's [client configuration](#client-configuration).
- **Files that are there.** One it did not write, or that was changed since, stops
  it before anything is written (exit status 1). `-move-aside` renames such files to
  `NAME.before-stowhouse`. Run again, also with a new token, it replaces its own.
- **The token** needs `read` on every repository of the profile, without path
  patterns. If one is missing the command stops, since that client would keep asking its public
  registry; `-allow-incomplete` goes on. It is never an argument and is not printed.
  Give a sandbox a token that lives as long as it does.
- **Environment variables** such as `PIP_INDEX_URL` or `GOPROXY` go before the files.
  The command warns of those that are set.
- **Go** sends credentials over https only, and **Terraform** takes a mirror over https only.
- **Java** finds the home directory in the user database, not in `HOME`.

`GET /api/v1/profiles/{name}/client-config` answers the same files as JSON, with
placeholders for the token. It takes the token that installs, not one of the admin API.
A repository the token may not read is left out and only `"complete": false` tells so.

### The network of a sandbox

Files are no barrier: a program can ignore them. Let the sandbox reach
**the host of `server.base_url` on its port, and nothing else**. No registry, mirror or CDN
has to be on the list, since stowhouse sends clients to its own address. The exception is
[Downloads from the object store](#downloads-from-the-object-store), which needs
the store's address too. A sandbox in the same cluster: [helm.md](helm.md#agent-sandboxes).

Hosted sandboxes have such a list in their settings. Add the host, and take off
presets for package registries, which would keep the public ones reachable. Checked in its
documentation in December 2026:
[Claude Code cloud environments](https://code.claude.com/docs/en/cloud-environments):
**Network access** *Limited*, the host in **Allowed domains**, and **Allow package managers**
cleared. GitHub stays reachable there, through a proxy of its own. For any other product see its
documentation.

### What gets past the files

Seen with the real clients in a network that reached stowhouse only. Each fails when the
network is closed as above.

- **Git dependencies** of npm, cargo and go (`GOPRIVATE`) are fetched from the git host.
  Publish them to a hosted repository.
- **Install scripts** of npm packages can download from anywhere. `ignore-scripts=true` in
  `.npmrc` stops them, and breaks packages that need theirs.
- **Images without a registry in the name** (`alpine`) go to Docker Hub. Write
  `stowhouse.example.com/images/library/alpine`.
- **Toolchains**: three have a setting for a mirror. Give the profile's `generic` repository, or
  one for each, a [generic proxy](#generic-proxy-repositories):

  | Client | `upstream.url` | Setting |
  |---|---|---|
  | `uv python install` | `https://github.com/astral-sh/python-build-standalone/releases/download`, `artifact_hosts: [release-assets.githubusercontent.com]` | `UV_PYTHON_INSTALL_MIRROR=https://token:$STOWHOUSE_TOKEN@stowhouse.example.com/repository/uv-python` |
  | `rustup` | `https://static.rust-lang.org` | `RUSTUP_DIST_SERVER=https://token:$STOWHOUSE_TOKEN@stowhouse.example.com/repository/rust` |
  | Gradle wrapper | `https://services.gradle.org/distributions`, and in `artifact_hosts` the hosts it redirects to | `distributionUrl=https\://stowhouse.example.com/repository/gradle/gradle-8.14.3-bin.zip` in `gradle-wrapper.properties`; `systemProp.gradle.wrapperUser=token` and `systemProp.gradle.wrapperPassword` in `gradle.properties` |

  Tested is that each then asks stowhouse, with the token, and no other host. The
  downloads themselves were not. A refused `artifact_hosts` host is in the server log.
  The go command gets its toolchains through `GOPROXY`.

Other clients and downloads were not looked at: a closed network is what finds them.

## Request rate limits

`server.rate_limits` keeps one client from taking a replica's capacity from the
others ([ADR 0128](adr/0128-opt-in-request-rate-limits.md)). It is off by default, and
only what it names is limited:

```yaml
server:
  rate_limits:
    per_principal: {requests_per_second: 50, burst: 3000}
    anonymous: {requests_per_second: 10, burst: 1000}
    per_agent_run: {requests_per_second: 20, burst: 2000}
    overrides:                         # the first that matches applies
      - {principals: [mirror], unlimited: true}
      - {principals: ["oidc:github:repo:acme/**"], requests_per_second: 200, burst: 10000}
```

`burst` requests may come at once; after that, `requests_per_second` (0.01 to
100000) of them. Both are required.

- **`per_principal`** limits each token and each workload identity by itself, and a
  user's personal tokens together. The names in `overrides` are those of the access
  log; patterns have the syntax of a token's `paths`. A name that no token has is
  logged as a warning at startup.
- **`anonymous`** limits each client address, or IPv6 /64, for requests served
  without credentials. Clients behind one NAT share it. Behind a reverse
  proxy it needs `server.trusted_proxies`: without it, everyone has the proxy's address and
  shares one limit. On Kubernetes, a Service of type `LoadBalancer` or `NodePort`
  may hide the address too, unless it has `externalTrafficPolicy: Local`.
- **`per_agent_run`** limits each [agent run](#tokens-for-agent-runs) by itself. A run past it
  takes nothing from the limit of the token that made it; that limit counts all its runs
  too.
- **Each replica counts for itself**, in memory. With N replicas a client gets up to
  N times the limit, and a restart begins anew.
- **Counted** are requests to repositories, `/v2/` and the API, uploads included. A
  request to a group counts once, and one answered with 401 not at all.
- **Never limited**: `/healthz`, `/readyz`, `/version`, `/metrics`, replication from
  this installation, the web UI and sign-in. [Failed
  authentication](#authentication) has its own limit, which stays as it is.
- **Memory is bounded.** Each limit tracks 65 536 principals or addresses. Beyond that,
  one that is dropped starts again with a full burst. So `anonymous` does not stop a
  client with very many addresses, for example a whole IPv6 /48. That is
  for a firewall or the proxy in front.

**Choosing values.** An install sends a request or more for each package, often hundreds
at once. Set `burst` above your largest build with an empty cache, times the
builds that share a token, and `requests_per_second` above what a token
needs on average. The access log has both: count the lines of a `principal`. Then watch
`stowhouse_rate_limited_requests_total`.

**What clients do.** A request past the limit is answered with 429, `Retry-After` in seconds
and a message in the form the client reads. Not every client waits. Tried with a
server that always answers 429 with `Retry-After: 3`:

| Client | On a 429 |
|---|---|
| pip 24.0 | Waits for `Retry-After`, 5 retries. Then it says that no version was found, not why |
| cargo 1.97, Maven 3.9 | Wait for `Retry-After`, 3 retries |
| skopeo 1.25, oras 1.3, helm 4.3 (OCI) | Wait for `Retry-After`, 4 or 5 retries |
| Conan 2 | Waits for `Retry-After`, 2 retries |
| npm 10 | 2 retries, after 10 s and 60 s whatever the header says (`fetch-retries`, `fetch-retry-mintimeout`) |
| uv 0.11 | 3 retries within 13 s, whatever the header says |
| crane 0.22 | 3 retries within a few seconds, whatever the header says |
| Gradle, NuGet (`dotnet restore`) | Retry about once a second, whatever the header says |
| docker 29, containerd 2 | 5 attempts at once, then the pull fails. Kubernetes tries the pull again later |
| go 1.27, gem, Composer | Fail at once |

So for the clients in the last lines a limit that is reached is a failed build.

**Another stowhouse as a client.** A proxy repository whose upstream answers 429 asks it
nothing until the time in `Retry-After` (its circuit breaker), for all of its
clients. Give the token of a downstream stowhouse an `unlimited` override.

## Policy plugins (WASM)

A rule of type `wasm` runs a WebAssembly module that judges each version
([ADR 0033](adr/0033-wasm-policy-plugins.md)). It is a rule like any
other: `on_error` decides when the plugin fails, `dry_run` trials it, and
its verdicts are cached and staged.

```yaml
policy:
  rules:
    - name: no-internal-names
      type: wasm
      on_error: fail-closed          # a trap, timeout or bad answer refuses
      wasm:
        module: /etc/stowhouse/plugins/deny-names.wasm   # absolute, on every node
        sha256: 3f0c...              # sha256sum of the file; required
        config:                      # handed to the plugin as JSON
          deny: ["internal-*", "@corp/*"]
        # timeout: 50ms              # per evaluation
        # max_memory_pages: 512      # 64 KiB pages: 32 MiB
        # max_instances: 0           # per repository; 0 = GOMAXPROCS
        # stage_invariant: false     # true: listings' decisions serve downloads
        # inputs: [scan]             # also hand the plugin the scan results
```

- **Only in the file.** The runtime rules API and the UI refuse a `wasm`
  rule: it would let an admin make every node read a file they name.
- **Loaded at startup.** Each node reads the module when it builds the
  repository's policy (at startup and when the configuration changes),
  refuses it if its SHA-256 is not `sha256`, and checks it is an ABI v1
  plugin. A failure stops the node from starting, naming the rule, rather
  than failing requests. Ship the file with the image or mount it (a
  ConfigMap or a volume) at the same path on every replica; change
  `sha256` with the file.
- **No capabilities.** A plugin cannot read files, use the network or see
  the real clock, environment or randomness. A module that imports any
  host function beyond the inert WASI stubs listed in ADR 0033 (for
  example, Go code that calls `os.ReadFile`) is refused at load. The
  plugin's clock reads `now` from the input and its random stream is the
  same fixed sequence on every call.
- **Instances.** Each repository's copy of the rule has its own pool of
  instances (never shared with another repository or config), at most
  `max_instances` of them; further evaluations wait for one, and the wait
  counts against `timeout`. An instance whose call failed is discarded,
  and the next evaluation that needs one waits for a new instance to
  start (a Go plugin starts its runtime: milliseconds), outside `timeout`
  but within a start-up budget of `timeout` and at least 5 s. So a cold
  evaluation can take `timeout` plus up to that budget, and holds one of
  the `max_instances` slots meanwhile.
- **Memory over time.** A pool lives while a repository's policy uses the
  rule. Changing or deleting a runtime repository closes its old pools
  (an unchanged rule keeps its warm pool across the change). The compiled
  code of each module and memory limit is kept while some repository's
  policy uses it, and freed (at the next garbage collection) once none
  does, so removing a plugin from the configuration gives its memory
  back without a restart.
- **Limits.** One evaluation gets `timeout` (default 50 ms) and the
  module's memory is capped at `max_memory_pages`. Exceeding either, a
  trap or panic, or an answer that is not valid ABI v1 output is a rule
  error, and its reason says what failed. What the plugin wrote to stderr
  (a panic's message) goes to the server log, never to the client. Errors
  are not cached; the next request runs the plugin again.
- **Caching.** A verdict is cached like any rule's, keyed by the module
  hash and its config, until `decision_cache_ttl` or the plugin's
  `valid_until`. A repository with a `wasm` rule caches listing and
  download decisions separately, since the plugin sees the stage, unless
  the rule sets `stage_invariant: true`.
- **`stage_invariant`.** Set it for a plugin whose answer does not depend
  on whether a version is being listed or downloaded (one that judges
  names, like the example). A listing's cached decision then serves the
  download that follows, as it does for `min-age` and `osv-malicious`,
  provided the repository's other rules are invariant too. To keep that
  true whatever the plugin does, stowhouse judges such a rule at download
  as at listing: its input says `"stage": "metadata"` and carries no scan
  results. Publishes and promotions still see their own stage.

### Writing a plugin

`examples/policy-plugin` is a complete plugin in Go. `main.go` is the ABI
glue to copy unchanged; `policy.go` is the policy. Build it with the
standard Go toolchain (no TinyGo):

```sh
cd examples/policy-plugin
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o deny-names.wasm .
sha256sum deny-names.wasm
```

`-buildmode=c-shared` makes a reactor: the Go runtime starts once per
instance, and instances are reused, one evaluation at a time.

**A plugin must be stateless:** its output must depend on its input alone.
Its globals and memory persist between evaluations on one instance, and
stowhouse caches verdicts on the assumption that they do not matter, so a
plugin that counts calls or caches answers gives results that depend on
which instance served the request. For the same reason, do not rely on
timers or on `time.Since` across evaluations: the plugin's clocks are set
afresh at the start of each one.

Any language that compiles to WebAssembly works if the module follows ABI
v1:

- export `stowhouse_abi_v1` (a function with no parameters or results;
  never called), `memory`, `alloc(len i32) i32` and
  `evaluate(ptr i32, len i32) i64`. stowhouse calls `alloc` for the input,
  writes it there and calls `evaluate`, which returns the output's address
  in the high 32 bits and its length in the low 32 bits. The output must
  stay in place until the next call. `_initialize`, if exported, runs once
  per instance.
- The input is one JSON object:

  ```json
  {"stage": "artifact", "now": "2026-11-26T12:00:00Z",
   "coordinates": {"ecosystem": "npm", "name": "left-pad", "version": "1.3.0"},
   "published": "2026-11-24T12:00:00Z", "licences": ["MIT"],
   "attestation": {"hint": "present"}, "scan": {}, "config": {"deny": ["internal-*"]}}
  ```

  `stage` is `metadata`, `artifact`, `publish` or `promote`; `published`
  and `licences` are null when unknown, and `version` is empty for a
  generic file at publish. `attestation.hint` is `unknown`, `none` or
  `present`: what the registry's metadata says about the version's
  attestations. It is never verified, so do not treat `present` as proof;
  put a `provenance` or `signature` rule beside the plugin for that.
  `scan` is an empty object unless the rule sets `inputs: [scan]` (see
  below). Later releases add fields to the input without a new ABI
  version, so decode only the fields you use.
- **Scan results.** With `inputs: [scan]` (and `scan.enabled`; a node
  without scanning refuses the rule at startup), the plugin gets the
  version's latest scan results at download, publish and promotion, never
  on a listing (that would cost a lookup per version listed):

  ```json
  "scan": {"results": [{"scanner": "trivy", "db_version": "2",
    "artifact_digest": "sha256:...", "scanned_at": "2026-11-26T11:00:00Z",
    "findings": [{"id": "CVE-2024-1", "aliases": ["GHSA-..."],
      "package": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20",
      "severity": "critical", "fixed_versions": ["4.17.21"]}]}]}
  ```

  One entry per SBOM of the version (of the file downloaded, when its
  digest is known) and configured scanner, from its last successful
  scan. `"results": []` means nothing has been scanned yet. Such a rule's
  cached decisions are dropped within 30 s of a scan that changes
  findings, as the `vulnerability` rule's are; a rule without the input
  keeps its decisions across scans. A rule with `stage_invariant: true`
  gets scan results only at publish and promotion.
- The output is one JSON object, at most 64 KiB:
  `{"verdict": "deny", "reason": "...", "valid_until": "<RFC 3339>"}`.
  `verdict` is `allow`, `deny` or `hold`; `reason` (at most 1024 bytes,
  no control characters and no Unicode format characters such as
  bidirectional overrides or zero-width spaces) and `valid_until` (when
  the verdict would change on its own) are optional. Unknown fields are
  refused.

## Sigstore trusted root

Signatures and provenance attestations (npm provenance, PEP 740, cosign)
are verified with sigstore against a *trusted root*: the Fulcio
certificate authorities, Rekor transparency logs, CT logs and timestamp
authorities a signature may chain to (ADR 0025). The `provenance` and
`signature` policy rules verify against it (see
[Provenance and signature rules](#provenance-and-signature-rules)); the
root is loaded, and checked, at startup.

- **Default: the embedded public-good snapshot.** The binary carries the
  sigstore public-good `trusted_root.json` as of its release, so
  verification needs no network and works air-gapped. The startup log
  line `sigstore: trusted root loaded` names its ID (`sha256:` of the
  JSON). Upgrade stowhouse to pick up public-good key rotations; releases
  refresh the snapshot with `make sigstore-trusted-root`, which fetches it
  through TUF and verifies it from the TUF root sigstore-go ships.
- **A file.** `supply_chain.sigstore.trusted_root_file` names a
  `trusted_root.json` to use instead: a private sigstore deployment, or a
  newer public-good root (`go run ./internal/sigstore/cmd/fetch-trusted-root
  -out trusted_root.json` from a checkout fetches it through TUF). A file that
  cannot be read or parsed stops the node at startup. In Kubernetes, mount
  it from a ConfigMap.
- **TUF refresh (opt-in).** `tuf_refresh: true` fetches the root from
  `tuf_url` (default `https://tuf-repo-cdn.sigstore.dev`) at startup and
  every `tuf_refresh_interval` (24h), verifying the TUF metadata from
  `tuf_root_file` (default: the public-good TUF root, which signs only the
  public-good repository, so `tuf_root_file` is required with any other
  `tuf_url`). Nothing is cached on disk. If the repository is unreachable
  at startup the node starts on the file or embedded root and logs
  `sigstore: TUF refresh failed`; later failures keep the current root.
  Each node remembers, in memory, the newest TUF metadata it has accepted
  and refuses older metadata (a rolled-back or replaying mirror), and it
  refuses a refreshed root that names no CT log or no Rekor log when the
  current one does; both keep the current root and log an error
  (`sigstore: TUF refresh failed or was refused`). A restart starts again
  from `tuf_root_file`. The node needs egress to the TUF host (add it to
  the NetworkPolicy and any proxy allowlist).
- **Roots without logs.** A root that names no CT log or no Rekor log (a
  private sigstore with only a timestamp authority, say) turns the SCT or
  transparency-log check off for keyless signatures. The node logs
  `sigstore: the trusted root names no CT log` (or `no Rekor log`) as a
  warning at startup so this is never silent.

Every verification result stores the ID of the root it used, so changing
the root (a new file, an upgrade, a TUF refresh) makes earlier results
stale and they are verified again. Keyless signatures must be logged in
Rekor and carry an SCT whenever the root names a transparency or CT log,
and the certificate must be valid at a time the log or a timestamp
authority vouches for, never merely "now". Identity is always explicit: a
rule names the OIDC issuer and the certificate subject (or a key) it
trusts; a valid signature from anyone else is not "verified".

Bundles (attestations and signatures) are kept as blobs, referenced from
the `attestations` table (migration 0009) with the artifact digest they
cover and the last verification's outcome, for export and audit. Garbage
collection treats them as referenced. As safety bounds (not product
limits), a bundle is at most 4 MiB and each artifact of a package version
holds at most 64 attestations; a write beyond either is refused.

Key-based (cosign key pair) signatures have no expiry and no revocation:
a key named in a rule verifies anything it ever signed until the rule
stops naming it. Rotate by changing the rule.

## SBOMs

stowhouse stores the software bills of materials builders attach to what
they publish (ADR 0036). It generates them itself only with
[content inspection](#content-inspection) on. Each document is kept
as a blob, as received, and its components (name, version, purl,
licences) are indexed in the `sboms` and `sbom_components` tables for
licence rules and rescans. These are read, each under its own
`Content-Type`:

| Document | `Content-Type` | `format`, `spec_version` |
|---|---|---|
| SPDX 2.2 and 2.3 JSON | `application/spdx+json` | `spdx`, `2.2` or `2.3` |
| SPDX 3.0 JSON-LD (3.0.0, 3.0.1) | `application/spdx+json` | `spdx`, `3.0.0` or `3.0.1` |
| SPDX 2.2 and 2.3 tag-value | `text/spdx` | `spdx`, `2.2` or `2.3` |
| SPDX 2.2 and 2.3 RDF/XML | `application/rdf+xml` | `spdx`, `2.2` or `2.3` |
| CycloneDX 1.2 to 1.7 JSON | `application/vnd.cyclonedx+json` | `cyclonedx`, `1.2` to `1.7` |
| CycloneDX 1.2 to 1.7 XML | `application/vnd.cyclonedx+xml` | `cyclonedx`, `1.2` to `1.7` |

The API's `media_type` says which serialisation a stored document is in.
SPDX 2 JSON and SPDX 3 JSON-LD share a media type; the document says
which it is. Anything else (SPDX YAML or spreadsheets, CycloneDX
Protobuf, a plain `application/xml` or `text/plain`) is refused with 415.

What each of the newer serialisations must look like:

- **SPDX 3.** One `@context`, the SPDX context of the document's
  `specVersion` (`https://spdx.org/rdf/3.0.1/spdx-context.jsonld`), and a
  flat `@graph`, as the specification serialises it. stowhouse does not
  fetch or apply a JSON-LD context, so a document with another context,
  or several, is refused rather than read wrongly. Components are the
  `software_Package` elements (and its AI and dataset subclasses). A
  package's licences are the `simplelicensing_LicenseExpression` elements,
  or listed licences named by `https://spdx.org/licenses/<id>`, that a
  `hasDeclaredLicense` relationship points to from it, else those of
  `hasConcludedLicense`; a licence of the expanded licensing model (a
  custom licence, a licence set) is not indexed.
- **Tag-value.** Every line is blank, a `#` comment or `Tag: value`. A
  `<text>...</text>` value may span lines for the tags stowhouse does not
  read; outside one a line may be at most 64 KiB.
- **RDF/XML.** Typed node elements (`<spdx:Package>`), nested or at the
  top level, as the SPDX tools write RDF/XML. A package or document
  written as an `<rdf:Description>` with an `rdf:type` is refused (400)
  rather than stored without its components; rewrite it in the abbreviated
  form. Licence sets, `+` and `WITH` are indexed as one expression; a
  licence that is only a reference to a node defined elsewhere in the
  file (`rdf:nodeID`) is not indexed.
- **XML, both formats.** UTF-8 only. A `<!DOCTYPE>` or any other
  declaration is refused, so there are no entities to expand and nothing
  external is ever resolved; an attribute may be given once and a tag may
  be at most 64 KiB.

The bounds are the same for every serialisation: 32 MiB, 50,000
components, 32 licences per component, 4 KiB per indexed string, nesting
64 deep.

Upload from CI with the token that publishes the package (scope `write`
on the repository and package path), after the publish:

```sh
syft dir:. -o cyclonedx-json=sbom.cdx.json
printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -X PUT -H @- \
  -H 'Content-Type: application/vnd.cyclonedx+json' --data-binary @sbom.cdx.json \
  "https://stowhouse.example.com/api/v1/hosted/npm-internal/sboms/@acme%2Fwidget/1.4.0"
# SPDX: -H 'Content-Type: application/spdx+json'; see the table above for
# tag-value (syft -o spdx-tag-value), RDF/XML and CycloneDX XML (-o cyclonedx-xml)
# PyPI, several files per version: ...?file=widget/1.4.0/widget-1.4.0-py3-none-any.whl
# oci: the version is the manifest digest, .../sboms/acme%2Fapp/sha256:...
```

The route is served whatever `ui.enabled` says. The repository must be
hosted and hold the version (and the file, or the manifest for oci); a
version with more than one file needs `?file=` with the file's path. The
answer is 201 with a summary for a new document, 200 for one already
stored. Errors: 401/403 as for a publish, 404 for an unknown repository,
version or file, 415 for another Content-Type or an unsupported format
version, 413 for a document over 32 MiB or with more than 50,000
components, 400 for a malformed document or a version that already has 32
SBOMs, and 503 with `Retry-After` while the node is already parsing 4
uploads, or while garbage collection is deleting the same document's
blob (retry). PyPI names are matched in their normalized form, as for
a publish. Each new document is audited as `sbom_upload`. Deleting a
hosted version hides its SBOMs; their rows stay, and with them the
documents (garbage collection never deletes a stored document).

**Attached SBOMs** are indexed as they arrive, with no second upload. For
an image, push the SBOM to its hosted oci repository with the tool that
made it:

```sh
IMAGE=stowhouse.example.com/images/acme/app@sha256:...
cosign attest --type cyclonedx --predicate sbom.cdx.json "$IMAGE"   # or --type spdxjson; keyless or --key
oras attach --artifact-type application/vnd.cyclonedx+json "$IMAGE" sbom.cdx.json
docker buildx build --sbom=true --push -t stowhouse.example.com/images/acme/app:1.4.0 .
```

`cosign attach sbom` (deprecated by cosign) works too. For npm and PyPI, an
SPDX or CycloneDX attestation is indexed when it comes with the publish or
through the attestation upload API ("Provenance and signature rules").
Each is stored for the version and the sha256 it is attached to, once: the
source shows how it arrived (`attestation` or `oci-referrer`), **not that
anyone verified it**. An image's SBOM needs no signature, or may be signed
with a key stowhouse does not know: whoever may push the image may say what
is in it, as with the upload API. To require a trusted signer, use a
provenance rule.

An attached SBOM that cannot be indexed (malformed, too large, a 33rd for
the version) never fails the push. The log has a warning with the
coordinates; upload the document through the API to see the full error.
Not indexed: attestations over 16 MiB unsigned or 4 MiB signed (attach
the document itself instead, up to 32 MiB), layers after the eighth of one
attached manifest, attachments of images pulled through a proxy (except
keyless attestations that a signature or provenance rule reads, and those of
[SBOMs of upstream images](#sboms-of-upstream-images)), and
anything pushed before the release that added this. To index those, push
the attachment (for BuildKit, the image's index) again.

Read them in the admin API (`GET /api/v1/packages/{repo}/{name}/{version}/sbom`,
with components) or on a package's versions page in the web UI. A
repository lists an SBOM only when it holds the bytes the SBOM describes,
by sha256. Garbage collection treats the documents as referenced.

The *SBOMs* page of the web UI (`/ui/sboms`) and `GET /api/v1/sboms` list
every stored SBOM across the repositories you can read, filtered by
repository, format and source. `GET /api/v1/sboms/coverage`, and the table
at the top of the page, say how many of each repository's stored versions
have at least one SBOM:

```sh
printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -H @- \
  "https://stowhouse.example.com/api/v1/sboms/coverage?repo=npm-internal"
```

A version counts as covered when an SBOM describes bytes the repository
holds for it. In a hosted oci repository the versions are the manifests
that are not attached to another (no `subject` and no cosign fallback
tag), so an image index and its platform manifests count separately. An
oci proxy's versions are the manifests it has cached; signatures or
attestations pulled through the proxy count among them, because the proxy
does not record what a cached manifest is attached to. Coverage is computed on each request from the
repository's rows; nothing is cached or stored for it.

To find **which stored versions contain a component**, use the search box
of the *SBOMs* page (`/ui/sboms/components`) or `GET /api/v1/components`:

```console
curl -H "Authorization: Bearer $STOWHOUSE_VIEWER_TOKEN" --get \
  --data-urlencode 'purl=pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1' \
  "https://stowhouse.example.com/api/v1/components"
```

Give `name` or `purl`, and optionally `version` and `repo`; all must
match, ignoring ASCII case. `name` is the component's whole name, or its
start followed by `*` (at least 3 bytes: `log4j*`). A `purl` is compared by
type, namespace, name and version after normalising its spelling;
qualifiers and subpath are ignored, and leaving the version out finds every
version. Prefer the purl for scoped npm packages and Maven artifacts: a
CycloneDX document may give only `core` as the name of `@babel/core`.
`version` is exact, not a range.

**An empty result does not prove that nothing contains the component.**
Only versions with a stored SBOM are searched, and an SBOM lists only what
its builder found. Check the coverage first. A search that runs longer than
10 seconds is given up with 400; give a whole name, a version or one
repository.

### SBOMs of upstream images

Many images on Docker Hub and ghcr come with an SBOM that BuildKit attached to
them (`docker buildx build --sbom=true`). An oci proxy indexes them when told to
([ADR 0131](adr/0131-upstream-image-sboms.md)); it is off by default:

```yaml
repositories:
  - name: dockerhub
    format: oci
    type: proxy
    upstream: {url: "https://registry-1.docker.io", token_realm_hosts: [auth.docker.io], timeout: 10m}
    oci: {index_upstream_sboms: true}
```

- **Whoever made the image wrote the SBOM.** It can have an image refused and
  never lets one through that would be refused without it. An image with no other
  SBOM stays unscanned for a `vulnerability` rule (`on_unscanned`) and of unknown
  licence for a `licence` rule (`on_unknown`), even when the upstream's SBOM lists
  nothing bad; what it does list that the rule refuses, refuses the image. WASM
  plugins are not given it. To have an SBOM count in full, check it and
  upload it yourself.
- **Other SBOMs go first**: one that you upload, or that a signature or provenance
  rule read. With one there, no look-up is made, and a later one decides alone
  (for a `vulnerability` rule, once it is scanned).
- **When.** After a pull of a platform's manifest, in the background: the pull does
  not wait for it, does not fail because of it, and is not judged by it. Later
  pulls are, for vulnerabilities once the SBOM is scanned. Images cached before the
  setting was turned on are looked at when they are pulled again.
- **What it costs the upstream.** For each platform image that has an SBOM, one
  manifest `GET` and one blob `GET` for each SBOM (usually one, at most four), plus
  the redirect to its blob host. **Docker Hub counts the manifest `GET` as a pull**,
  so the first pull of such an image counts one more. An image without a BuildKit
  attestation costs nothing: its index says so. One with only a provenance
  attestation costs the manifest `GET`. Every replica may ask once where the
  metadata and blobs are not cached yet.
- **What is not found.** SBOMs that are only in the referrers API or under cosign's
  `.sbom` and `.att` tags, since looking for them costs requests for every image;
  images without an index; and an image pulled by its platform's digest when nobody
  has pulled its index through the repository.
- **Trouble upstream.** Nothing is looked up while the circuit breaker is open or
  the repository is `offline`. A failed look-up does not count towards opening the
  breaker. It stops the repository's look-ups for a minute, and pulls of the image
  try again after 5, 10, 20 and 40 minutes and then after a day. Each replica runs
  two look-ups at a time and keeps 256 waiting; more are dropped, and a later pull
  asks again.
- **Following it.** `stowhouse_upstream_sbom_lookups_total` counts the look-ups by
  result: `indexed`, `none` (no usable SBOM), `present` (the image had one),
  `failed` and `dropped`. The SBOMs have the source `oci-upstream`, by which the
  *SBOMs* page and `GET /api/v1/sboms` filter. They count in the coverage.
- **Turning it off** stops the look-ups; the SBOMs stay and still count against
  their images, in every repository that has the same image name and digest. Delete
  them with `DELETE FROM sboms WHERE source = 'oci-upstream'`.
- Bundles and replication leave these SBOMs out. The proxy of the other site can
  look for itself.

## Content inspection

With `inspect.enabled` ([ADR 0140](adr/0140-content-inspection.md)) stowhouse
reads what it stores and writes an SBOM of it itself, so that an image or an
archive nobody uploaded an SBOM for can still be searched, reported on and
scanned. It also looks for secrets left in the files. It is off by default.

```yaml
inspect:
  enabled: true
  repositories: []          # empty: every hosted repository and oci proxy
  secrets: true
osv:
  vulnerabilities: true
  ecosystems: [npm, PyPI, Go, Maven, "Debian:12", "Ubuntu:24.04:LTS", "Alpine:v3.21"]
scan:
  enabled: true
  scanners:
    - {name: osv, driver: osv}    # no program to install
```

**What is inspected.** The files of hosted versions (a wheel, a jar, an npm
tarball, a generic archive), the images of hosted oci repositories, and the
images an oci proxy has cached. Not the caches of proxies of other formats, which
the `osv-vulnerability` rule judges by coordinates; not image indexes (their
platform images are); not artifacts that are no image, such as Helm charts and
signatures.

**What is found.** In images, the packages of dpkg (Debian, Ubuntu, distroless)
and apk (Alpine; those of Wolfi and Chainguard images are listed, and the `osv`
driver matches none of them), named for the release in `/etc/os-release`.
In images and archives: Python (`dist-info`, `egg-info`), npm (`node_modules`),
Java (jars, wars and ears, nested ones too), Go binaries, Ruby gems, .NET
(`deps.json`) and PHP (Composer). Archives are tar and zip, bare or under gzip,
zstd or bzip2. **rpm databases are not read**: an image of RHEL, Fedora, SUSE or
Amazon Linux gets an inventory of its language packages only, and needs Trivy or
Grype on an SBOM that you upload for the rest. xz archives are not read either.

**The SBOM.** A CycloneDX 1.5 document with the source `generated` and the tool
`stowhouse`, beside any SBOM that was uploaded: the *SBOMs* page and
`GET /api/v1/sboms?source=generated` list them, marked "generated by stowhouse".
Component search, the licence report, a `licence` rule with `sbom` in `sources`,
every configured scanner and the VEX export read it like any other. Each
component says the path it was found at and, in an image, the layer. Inspecting
the same bytes again stores nothing new. A generated SBOM counts for a
`vulnerability` rule as an uploaded one does. **An image with no package
database yields an almost empty SBOM, and a scan of that finds little**: it says
what stowhouse could read, not that the image is clean.

**The `osv` scan driver.** `{name: osv, driver: osv}` in `scan.scanners` matches
the components of every SBOM, uploaded or generated, against the OSV records
that the sync keeps (`osv.vulnerabilities: true`), without running a program.
Its findings are a scanner's: the *Vulnerabilities* page, the exports,
`finding.detected`, waivers and the `vulnerability` rule. A sync that changed
records rescans everything once. Until an ecosystem has synced, its scans fail
and versions stay unscanned.

- **Add the distributions you run to `osv.ecosystems`**, by OSV's names:
  `Debian:12`, `Ubuntu:24.04:LTS`, `Alpine:v3.21`. Without them the operating
  system packages of an image are listed and matched against nothing. Each is a
  download of up to some hundred MB per sync.
- Debian's records often have no severity. Such a finding is `unknown`; a rule
  with `max_severity` treats it as it treats every unrated finding.
- **With Trivy or Grype as well**, list them all in `scan.scanners`. Each scans
  every SBOM and reports under its own name; a version is scanned when all of
  them have scanned all of its SBOMs, and the rule refuses on a finding of any.
  Their databases and OSV's differ in both directions, so two scanners find more
  and cost more to triage.

**Secrets.** With `inspect.secrets` (on by default with inspection) the first
1 MiB of every file is checked for: private keys in PEM (`private-key`), an AWS
access key id with its secret access key beside it (`aws-access-key`), GitHub
tokens (`github-token`, `github-fine-grained-token`), GitLab tokens
(`gitlab-token`), Slack tokens and webhook URLs (`slack-token`,
`slack-webhook`) and npm tokens (`npm-token`, `npm-legacy-token`). The rules
are few and strict on purpose; there is none on entropy or on names like
`password`.

- **The value is never stored, logged, audited or sent.** A finding has the
  rule, the path, the layer of an image, the line and an excerpt that is the
  kind's fixed prefix and a description. To see the secret, pull the artifact.
- It is listed beside the vulnerabilities as a finding of the scanner
  `stowhouse-secrets` with `kind: secret`, the id `secret:<rule>`, the path as
  its package and the severity `high`: on `/ui/vulnerabilities` (the *Secrets*
  count, and *secrets* under *Kind*), in `GET /api/v1/vulnerabilities?kind=secret`,
  in the CSV (columns `kind`, `layer`, `line`, `excerpt`, at the end), in SARIF
  and in `finding.detected`.
- **No rule refuses an artifact for one.** Revoke the secret, then publish
  without it; deleting the version does not un-leak it. The gate of such a
  finding is always `open`.
- `inspect.secrets: false` stops looking and hides them from the listings.

**When.** One replica at a time inspects (lock `content-inspect`), every
`poll_interval` (1m), `concurrency` artifacts at once (1). Neither a publish nor
a pull waits. **Between a publish and its scan a version is unscanned**: the
SBOM follows within a poll and the time to read the bytes, the scan within
`scan.poll_interval` after that, and until then `on_unscanned` of a
`vulnerability` rule decides. With `on_unscanned: deny` a fresh image cannot be
pulled for that long. Content stored before the setting was turned on is
inspected oldest first, at the same pace; a failover carries on where the other
replica was, since what is done is in the database.

**Limits.** An artifact over `max_artifact_bytes` stored (4 GiB; an image: its
layers together) or `max_unpacked_bytes` unpacked (8 GiB), with more than
2,000,000 entries, expanding more than 500 times, or taking longer than
`timeout` (15m) is recorded as `skipped` with the reason, and has no SBOM:
never half of one. Archives are opened four deep. Nested archives over 512 MiB
are left out. Files are spooled under `temp_dir` (default: the system's) and
removed; give it room for the largest nested archive times `concurrency`.

**Following it.**

```sh
api "$S/api/v1/inspections"                 # counts by state, and the latest
api "$S/api/v1/inspections?state=skipped"   # or failed
api "$S/api/v1/jobs/content-inspect"
```

- `done`: inspected; `components` and `secrets` say what was found.
- `skipped`: the bytes cannot be inspected (over a limit, damaged, not an
  image). Not tried again until a release with a newer extractor.
- `failed`: it could not be done then (a layer of a proxied image that is not
  cached yet, the blob store unreachable). Tried again after 5 minutes,
  doubling, nine times.
- Metrics: `stowhouse_inspect_artifacts_total{state}`,
  `stowhouse_inspect_duration_seconds{state}`,
  `stowhouse_inspect_secrets_total{rule}`,
  `stowhouse_inspect_rounds_total{result}` and
  `stowhouse_inspect_last_round_timestamp_seconds`. Alert when the last is old
  while inspection is on.
- Audit: `sbom_generate` for each SBOM stored and `secret_detect` for each
  artifact with secrets (the rules and the count, no value), by the principal
  `system`.

**Turning it off** stops the job. The generated SBOMs, their scans and the
secret findings stay; `DELETE FROM sboms WHERE source = 'generated'` removes
them, and `DELETE FROM inspections` has everything inspected again when it is
turned back on.

## Vulnerability rescans

With `scan.enabled` (ADR 0042), stowhouse scans every stored SBOM with
the configured scanners, Trivy (`trivy sbom --format json`), Grype
(`grype sbom:<file> -o json`) or its own matching against OSV's records
(the `osv` driver, which runs no program: see
[content inspection](#content-inspection)), and keeps the latest findings per SBOM and
scanner in `scan_results`. It never embeds or downloads a scanner or its
database: install the binary (see helm.md for the chart) and let it
update its database as you would in CI, or pass `--skip-db-update` in
`args` and update it on your own schedule.

One replica at a time scans (advisory lock `scan-rescan`). Every
`poll_interval` it reads each scanner's database version (`trivy version
--format json`, `grype db status -o json`) and scans, `concurrency` at a
time: SBOMs the scanner has never attempted first, then those attempted
against another database version, then those last attempted more than
`interval` ago. So a new SBOM is scanned within a poll, a database update
rescans everything once, and every SBOM is rescanned at least daily by
default. A failed scan (timeout, exit status, a report over
`max_output_bytes`, output that does not parse) is logged, counted and
recorded with its error, and keeps the previous findings. An SBOM that
has been scanned successfully is retried on the next database change or
interval; one that never has backs off from `poll_interval`, doubling per
failure up to `interval`. A database version that cannot be read (Grype
before its first download) falls back to the last one read, or counts as
unknown, which is no change: SBOMs are then rescanned by age alone. A
Trivy client in server mode (`args: [--server, ...]`) always reports an
unknown database, so it rescans on `interval` alone.

Each scan runs without a shell, in a directory of its own (0700, under
`temp_dir`, removed afterwards) holding the document (0600), in its own
process group (killed whole on timeout), and with an environment of
`PATH`, `TMPDIR`, its own `TRIVY_`/`GRYPE_` variables and the names in
`env`: the database and blob store credentials never reach it. `HOME` is the
scan's own directory, and `XDG_CONFIG_HOME`, `XDG_CACHE_HOME` and
`XDG_DATA_HOME` lie beneath it (unless `env` names one of them), so
nothing in the service account's home is read and a database or cache
kept there is not found: keep a persistent one with `TRIVY_CACHE_DIR`
or `GRYPE_DB_CACHE_DIR`, which win over those defaults.
Variables that would change the output, configuration file, exit code or
ignore list (`TRIVY_FORMAT`, `TRIVY_CONFIG`, `GRYPE_OUTPUT`,
`GRYPE_CONFIG` and their kin) are stripped, and `args` may not set the
output, a configuration file, the exit code, `--vex`, `--ignorefile`,
`--ignore-policy`, `--ignore-states`, `--exclude`, `--only-fixed` or
`--only-notfixed` (nor `-f`, `-o`, `-t` or `-c`, alone or combined), and
`TRIVY_IGNORE_POLICY`, `GRYPE_ONLY_FIXED`, `GRYPE_IGNORE*` and
`GRYPE_EXCLUDE*` are stripped too. A `~/.grype.yaml` or `~/.trivy/` of the
service account is not read. Matches
Grype ignored (its built-in rules, a configuration's) count as findings;
only the rule's `ignore` list drops one. A Trivy report that recognises
none of an SBOM's components fails the scan. The scanner is given each
document as it was received, whatever its serialisation, so a scanner
that cannot read one (check its documentation for SPDX 3, RDF/XML,
tag-value and CycloneDX XML) fails that scan: the SBOM shows the error,
and the `vulnerability` rule treats the version as `on_unscanned` says,
never as clean. Upload a JSON SBOM beside it if the version must be
scanned. Output
is parsed strictly: a report with duplicated keys, invalid UTF-8, an
unknown severity or values over the bounds (100,000 findings, 32 MiB of
findings) fails the scan.

The scanner is trusted as much as stowhouse (it runs in the same
container, as the same user), but the SBOMs it parses are not, so each
run is confined (ADR 0051, `scan.sandbox`). On Linux stowhouse runs its
own binary as a hidden helper, `stowhouse __scan-sandbox`, which sets
no_new_privs, disables core dumps, restricts itself with Landlock, gives
up its capabilities and executes the scanner in its place (same pid and process group, so the
timeout still kills it). The scanner may then read and execute beneath
the system directories (`/usr`, `/lib`, `/bin`, the CA bundles, name
resolution files, `/proc`), its own directory and
`scan.sandbox_allow_read`; write beneath its run's directory (also its
`TMPDIR` when sandboxed), `/dev/null`, `TRIVY_CACHE_DIR`,
`GRYPE_DB_CACHE_DIR`, an `XDG_CACHE_HOME` or `XDG_DATA_HOME` named in
`env`, and `scan.sandbox_allow_write`; and nothing else, so not the
configuration, token files, secrets or a filesystem blob store. Landlock
also denies it stowhouse's ptrace-guarded `/proc` files (`environ`,
`mem`). On Linux 6.7 and later it may not listen on TCP and may connect
only to `scan.sandbox_allow_connect_ports` (default 443), and on 6.12 and
later it may not signal stowhouse or reach its abstract unix sockets.
With `sandbox: auto` (the default) a host without Landlock logs one
warning at startup (`scanners run without a file system and network
sandbox`, with the reason) and scans unconfined; `required` fails
startup instead, and is the setting for production where nodes allow
it; `off` runs the scanner directly. A run the helper cannot confine as
configured fails with exit status 126 and the reason in the scan error.

The `vulnerability` rule refuses a version when the latest findings of
every configured scanner over its SBOMs include one above `max_severity`,
or one that meets another of the
[conditions](#conditions-cvss-kev-epss-and-a-grace-period), less `ignore`d IDs (or aliases) and, with `fixable_only`, findings without
a fixed version:

```yaml
policy:
  rules:
    - name: vulnerabilities
      type: vulnerability
      on_error: fail-open
      vulnerability: {max_severity: high, ignore: [CVE-2023-4911], on_unscanned: warn}
```

It is judged at download, publish and promotion (a promotion is judged by
the target's rules), not on metadata listings, so a refused version can
still be listed. A version with no SBOM, or where some SBOM has not been
scanned successfully by every configured scanner and the scans that did
succeed found nothing to refuse, gets `on_unscanned` (`warn` by default:
allowed, and the decision's reason says how many scans are missing). A
finding that meets a condition refuses whatever the coverage. When the
handler knows the artifact's sha256 the SBOMs of those bytes count;
otherwise every SBOM stored for the version does. A cached decision is
keyed by the scan generation, which moves only when some result's
findings change or a result is deleted with its SBOM, and by the
configured scanners, so new findings take effect within 30 seconds and
an unchanged nightly rescan invalidates nothing.

An SBOM that a proxy read from its upstream unasked is not one that counts here:
its findings can refuse a version that `on_unscanned` lets through, and it leaves
the version unscanned ([SBOMs of upstream images](#sboms-of-upstream-images)).

### VEX documents

A VEX document says which vulnerabilities a version is or is not affected by
([ADR 0101](adr/0101-vulnerability-waivers-and-vex.md)). Whoever may publish a
package can send one about a version of it:

```sh
printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -X PUT -H @- \
  -H 'Content-Type: application/json' --data-binary @app.openvex.json \
  "https://stowhouse.example.com/api/v1/hosted/npm-internal/vex/@acme%2Fwidget/1.4.0"
# PyPI, several files per version: ...?file=widget/1.4.0/widget-1.4.0-py3-none-any.whl
# oci: .../vex/acme%2Fapp/sha256:..., or attach it to the image:
cosign attest --type openvex --predicate app.openvex.json "$IMAGE"
oras attach --artifact-type application/openvex+json "$IMAGE" app.openvex.json
```

**By itself a document changes no decision.** It is only listed with its
version (`GET /api/v1/packages/{repo}/{name}/{version}/vex`): otherwise whoever
publishes a package could silence the findings about it. A `vulnerability` rule
follows the documents of the senders it names:

```yaml
    - name: vulnerabilities
      type: vulnerability
      vulnerability: {max_severity: high, vex_from: [security-team]}
```

- **`vex_from`** lists principals as the audit log shows them: the name of a
  token, or `oidc:<rule>:<subject>` for CI that signs in with OIDC. It is who
  sent the document, not the author it names or who signed it. Do not name the
  token that publishes the package.
- **Create the token before you name it here, and take the name out before you
  delete it.** Whoever may create service tokens could otherwise create one of
  that name. Documents sent with a personal token never count, whatever its
  name.
- **If the token leaks,** take its name out of the rule and give the new token
  another name. Revoking the token alone leaves the documents it sent in
  force.
- **Trust covers every repository.** A statement is about a name, a version and
  bytes. A trusted sender who may publish to one repository can publish the same
  bytes there and state something about them, and it counts wherever they are.
- **What it clears.** The rule leaves a finding out that the document calls
  `not_affected` or `fixed` (CycloneDX: also `false_positive` and `resolved`),
  a known exploited one too. `affected` and `under_investigation` clear
  nothing. The reason of the decision names the findings cleared.
- **The newest counts.** A new upload replaces the same sender's earlier one
  about the same file, so take a statement back by sending a document without
  it, or one that says `affected`. There is no delete. It takes effect within
  30 seconds. Of documents attached to an image the newest 32 are kept.
- **What is read.** OpenVEX 0.2.x and CycloneDX 1.4 to 1.7 as JSON, at most
  1 MiB and 5,000 statements. The product must be this version, by its package
  URL or its sha256, and a sha256 that is another file's rules it out. Components must have package URLs. stowhouse keeps what
  the document says about the version and its digest, not the document.
- **Attached to an image,** only OpenVEX is read: a CycloneDX document there is
  an SBOM. One that cannot be read never fails the push; the log says why.
- A statement belongs to the bytes, so it counts after a promotion too, if the
  target's rule names the sender. Exports to a bundle and replication leave
  documents behind.

The answer to an upload is 201, or 200 for the document already stored, with
the errors of an SBOM upload. Each new document is audited as `vex_upload`.
Statements that count are shown with the findings and in their exports.

### Findings

Results are shown per SBOM in the web UI and the admin API's SBOM
endpoint; a failed scan's error (which ends with the scanner's standard
error) is shown to admins only.

The *Vulnerabilities* page of the web UI (`/ui/vulnerabilities`) and
`GET /api/v1/vulnerabilities` list the findings of the latest successful
scans, by the configured scanners, across the repositories you can read,
most severe first (ADR 0055). Filter with `repo`, `severity`, `package`
(the package the SBOM describes, exactly), `advisory` (an identifier or
alias, in any case) and `fixable=true`; page with `limit` (at most 500)
and `offset` (at most 100,000: narrow the filters to read further). A
finding in an SBOM whose bytes several repositories hold is listed under
each. `GET /api/v1/vulnerabilities/summary` counts findings by severity
(each SBOM once), the repositories affected, the SBOMs every scanner has
scanned, and the promotions a `vulnerability` or `osv-vulnerability` rule
refused in the last 30 days.

Each finding has a gate status. `blocked` means the repository's latest
recorded decision on that version is a refusal by a vulnerability rule
which, as configured now, refuses this finding; the rule and the time are
given. `open` means no such refusal is on record. Rules decide when a
version is requested, published or promoted, not when it is scanned, so
a finding nobody has asked for since the scan is `open` even where a
rule will refuse it. Detection time is when a scan of that SBOM by that
scanner first reported the finding, kept for as long as every later
successful scan reports it.

`GET /api/v1/vulnerabilities.sarif` exports the same filtered set as
SARIF 2.1.0, for a code-scanning service or an auditor:

```sh
printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -H @- -D headers.txt -o findings.sarif \
  "https://stowhouse.example.com/api/v1/vulnerabilities.sarif?severity=critical&fixable=true"
```

One response holds at most `limit` results (default 5,000, at most
25,000). When more remain, the `Stowhouse-Next-Offset` header and the
run's `properties.next_offset` give the `offset` of the next page. Each
advisory is a rule with a `security-severity` (9.5 critical, 8.0 high,
5.5 medium, 2.0 low, 0.1 negligible, 0.0 unknown); each result names the
artifact as `<repository>/<path>` and the affected component as a
logical location.

`GET /api/v1/vulnerabilities?format=csv` (**Export CSV** on the page) has the
same findings for a spreadsheet, all of them in one answer, a row for each;
see [Licence report](#licence-report) for the form. Without scanning it is a
400, not an empty file.

With [content inspection](#content-inspection) looking for secrets, those
are listed with the vulnerabilities, also where `scan.enabled` is off:
`kind=secret` or `kind=vulnerability` narrows the listing, the CSV and the
SARIF log to one of them, the answers have `secrets_enabled`, and the summary
counts them apart as `secrets`, not in the counts by severity. A secret has
`kind`, `layer`, `line` and `excerpt`; its gate is always `open`.

An administrator can ask for a full rescan with the page's *Run full
scan* button or `POST /api/v1/vulnerabilities/rescan` (answers 202). The
rescan loop then treats every result last attempted before the request
as due, on whichever replica holds the lock, and the summary's `rescan`
says when it finished; it starts within `poll_interval` and costs what a
scanner database update costs. One request is taken at a time: another
while it is pending answers 409 `busy`, and without `scan.enabled` the
answer is 409 `disabled`. The request is audited as `scan_rescan` with
the administrator as principal. A request made just after a replica with
a faster clock scanned some SBOMs can leave those to the next database
change or `interval`; keep the replicas' clocks synchronised. Metrics: `stowhouse_scan_scans_total{scanner,result}`,
`stowhouse_scan_duration_seconds{scanner}`,
`stowhouse_scan_rounds_total{scanner,result}` and
`stowhouse_scan_last_round_timestamp_seconds{scanner}` (set on the
replica that ran the round; alert when the newest across replicas is
older than a few intervals).

## Known vulnerabilities of proxied packages

The `vulnerability` rule above needs an SBOM, which a proxied version does
not have. The `osv-vulnerability` rule
([ADR 0072](adr/0072-known-vulnerabilities-of-proxied-versions.md)) judges a
version by its own name and number against the vulnerability records of
[OSV](https://osv.dev): GitHub's advisories, PYSEC, the Go vulnerability
database, RUSTSEC and others. It needs no scanner. Turn the records on, then
name the rule in a repository's policy:

```yaml
osv:
  vulnerabilities: true          # also keep these records at each sync
policy:
  rules:
    - name: known-vulnerabilities
      type: osv-vulnerability
      on_error: fail-closed
      dry_run: true              # first see what it would refuse
      osv_vulnerability: {max_severity: high, fixable_only: true, ignore: [CVE-2024-0001]}
repositories:
  - {name: npm, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"},
     policy: [osv-malicious, known-vulnerabilities]}
```

- **What it judges.** npm, PyPI, Go, Cargo, Maven and Composer repositories, on
  listings, downloads and promotions, not at a publish. A refused version is
  left out of the listing, so a client with a range settles on one that is
  not affected; a pin on it gets a 403 that names the advisories and the
  versions that fix them. A version's dependencies are not looked at: each is
  judged when a client asks for it.
- **`max_severity`** is the highest severity allowed: `none`, `unknown`,
  `negligible`, `low`, `medium` or `high`. A severity is the database's own
  rating, or else follows from the CVSS vector (v2.0, v3.x or v4.0). An
  advisory with neither is `unknown`, the lowest: only `none` refuses it. The
  decision's reason counts those let through.
- **`min_cvss`, `kev`, `epss_above` and `grace`** are the
  [other conditions](#conditions-cvss-kev-epss-and-a-grace-period).
- **`ignore`** takes any identifier of an advisory (CVE, GHSA, PYSEC, GO,
  RUSTSEC), in any case. **`fixable_only`** counts only advisories with a
  fixed version.
- **To let one version through,** add an [approval](#policy-approvals) that
  lists it exactly. An approval by name alone does not get past this rule.
  **To accept one vulnerability,** add a [waiver](#waivers-of-one-advisory).
- **When it cannot decide,** `on_error` does (`fail-closed` by default):
  before the ecosystem's first sync with the records, when the store cannot
  be read, or for a version or record that the ecosystem's version order
  cannot place. Failed syncs later keep the last good records in use; alert
  on `stowhouse_osv_last_success_timestamp_seconds`.
- **When it changes.** New and withdrawn records apply within 30 seconds of
  the sync that brings them, also to versions already cached. A build that
  pins a version can so start to fail on the day its advisory is published.

`osv.sync_interval` (default `1h`, must be positive) is the time between
syncs. An export that has not changed is not downloaded again.

Turning `osv.vulnerabilities` on makes the next sync download each export
again and store both kinds of record; in the exports of December 2026 that
is about 50,000 records in 36 MB of Postgres, and up to 330 MB of memory
during the npm sync. Turning it off stops the sync from storing them and
leaves the stored ones, which nothing then reads. A mirror behind `osv.url`
must have the whole export: one with no vulnerability in it fails the sync.

*Known vulnerabilities of proxied versions* (`/ui/vulnerabilities/proxied`,
linked from *Vulnerabilities*) and `GET /api/v1/vulnerabilities/proxied`
list the versions the proxies you can read have cached that a record covers,
rule or no rule, so they also show what a rule would refuse. Filter with
`repo`, `severity`, `package`, `advisory` and `fixable=true` as above. Each
finding has the gate status described above, and is marked `undetermined`
when a record could not be evaluated. A page ends after 1,000 cached
versions examined, whatever it found, so follow `next_offset` until there is
none:

```sh
printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -H @- \
  "https://stowhouse.example.com/api/v1/vulnerabilities/proxied?severity=critical&fixable=true"
```

With `format=csv` (**Export CSV** on the page) it answers with all of them in
one file, a row for each version and finding, in the form of the [licence
report](#licence-report)'s.

`GET /api/v1/osv` and the UI's overview show when the records of each
ecosystem were last synced and the last error.

## Conditions: CVSS, KEV, EPSS and a grace period

The `vulnerability` and `osv-vulnerability` rules take the same conditions
([ADR 0099](adr/0099-vulnerability-rule-conditions.md)). A finding that meets
**any** of them refuses the version; at least one is needed.

```yaml
exploit_feeds:
  kev: {enabled: true}           # needed by kev
  epss: {enabled: true}          # needed by epss_above
policy:
  rules:
    - name: dangerous
      type: osv-vulnerability    # or vulnerability, with its own block
      on_error: fail-closed
      dry_run: true              # first see what it would refuse
      osv_vulnerability:
        min_cvss: 9
        kev: true
        epss_above: 0.1
        grace: 7d
```

| Parameter | Refuses a finding | When it is not known |
|---|---|---|
| `max_severity` | rated above it | an unrated finding is `unknown`, the lowest |
| `min_cvss` | with this CVSS score or a higher one, above 0 to 10 | counts as the top of its severity: critical 10, high 8.9, medium 6.9, low 3.9; without a severity too it passes |
| `kev` | on CISA's list of Known Exploited Vulnerabilities | no CVE: passes |
| `epss_above` | whose EPSS score, the probability that it is exploited within 30 days, is above this; above 0, below 1 | no CVE or no score: passes |

What passes because something is not known is counted in the decision's reason.
`ignore` and `fixable_only` come first: what they take out meets no condition,
not even `kev`. So does a [waiver](#waivers-of-one-advisory), which gives way to
`kev` unless it says otherwise, and for a `vulnerability` rule a [VEX
document](#vex-documents) of a sender it names.

- **The score.** Of several CVSS scores the newest version counts (4.0, then
  3.x, then 2.0), and of that version the highest. Scores come from the
  scanners' reports and the OSV records. Those stored before this version of
  stowhouse get them with their next scan or changed export.
- **The CVE.** KEV and EPSS know CVEs only. stowhouse looks up the finding's
  identifier and all its aliases, so a GHSA with a CVE among its aliases is
  found.
- **`grace`** is how long after stowhouse first knew of an advisory it is only
  reported. The reason of the decision then says since when it is known and
  from when it refuses, and `policy explain` says so before anybody
  downloads. The clock is the advisory's, not the version's, and one for all
  replicas; rescans, restarts and new aliases do not start it again. A known
  exploited vulnerability has no grace when `kev` is set.
- **On a new installation every advisory is new,** and also when you first turn
  on scanning or `osv.vulnerabilities`: for the length of `grace` the rule then
  refuses by `kev` alone. To avoid that, add `grace` later.
- **To see it work**, look at the *Vulnerabilities* pages: each finding shows
  its CVSS score, *Known exploited* and its EPSS score. The API and the CSV
  export have them too, with `known_since`.

**The feeds.** `exploit_feeds.kev` downloads CISA's catalog every hour and
`exploit_feeds.epss` the EPSS scores every 6 hours (they are published once a
day), one replica at a time, unchanged files not again. Both are off by
default; a rule that needs one that is off is a configuration error.
`sync_interval` of a feed (`exploit_feeds.kev.sync_interval`,
`exploit_feeds.epss.sync_interval`; must be positive) changes how often it
is downloaded.

- **Before the first sync** a rule cannot say whether a finding is on the list.
  A version that another condition refuses is refused; otherwise one with a
  finding that has a CVE goes to `on_error`, with a reason that names the
  feed. Other versions are served.
- **When later syncs fail** the last good data stays in use, however old.
  The reason of each decision that used it has the time of the last sync.
  Alert on `stowhouse_exploit_feed_last_success_timestamp_seconds`; the
  overview page and `exploit_feeds` in `GET /api/v1/osv` have the last error.
- **A redirect is followed only within the host of `url`.** One to another host,
  which a mirror or a proxy may answer with, fails the sync: set `url` to where
  the file is. Until a feed's first sync succeeds, no node is ready that has an
  enforced `fail-closed` rule with `kev` or `epss_above`, unless
  `exploit_feeds.readiness_grace` is above its default of `0`
  ([Readiness](#readiness)).
- **A shorter file is believed,** as an OSV export is, if it is complete: only one
  that is cut short, does not parse or has no entries is refused. From a mirror
  of your own, watch `stowhouse_exploit_feed_records` for a sudden drop: without
  its score or entry a finding passes `epss_above` and `kev`.
- **A changed feed** applies within 30 seconds of its sync, also to decisions
  already cached.
- **Without internet access,** copy the two files to a web server and set each
  `url` to its copy: `known_exploited_vulnerabilities.json` as CISA publishes
  it (also in its GitHub repository `cisagov/kev-data`), and the current EPSS
  file, compressed or not. A bundle (`stowhouse export`) does not have them.
  A copy that is no longer refreshed looks like a feed that has not changed,
  so watch the job that copies it.

## Provenance and signature rules

Two rule types judge the sigstore bundles stowhouse holds for an artifact
([ADR 0034](adr/0034-provenance-and-signature-rules.md)). A `provenance`
rule allows a version only with a verified provenance attestation; a
`signature` rule with any verified signature or attestation by a signer
it names. For OCI images a `signature` rule can also accept Notary
Project signatures (`notation sign`) under a trust policy written in the
rule; see "Notary Project signatures" under
[OCI signatures and attestations](#oci-signatures-and-attestations). For
Maven files and npm versions it can accept the signatures those ecosystems
already publish; see
[Maven OpenPGP and npm registry signatures](#maven-openpgp-and-npm-registry-signatures).

```yaml
policy:
  rules:
    - name: prod-provenance
      type: provenance
      on_error: fail-closed
      provenance:
        identities:
          - issuer: https://token.actions.githubusercontent.com
            subject: https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main
        # Optional:
        # subject_regex / issuer_regex instead, matching the whole value
        # keys: ["-----BEGIN PUBLIC KEY-----\n..."]   # cosign attest --key
        # predicate_types: [https://slsa.dev/provenance/v1]
        # source_repositories: [https://github.com/acme/app]
        # builder_ids: [https://github.com/acme/app/.github/workflows/release.yml]   # keyless: the signing workflow
        # index_covers_children: true   # OCI: an index's attestation covers its platform manifests
        # refusal_ttl: 30s      # remember a refused download this long (0 to 5m; default 0, off)
        # signing_grace: 10m    # hosted OCI: the pusher may read its unsigned image this long (0 to 1h; default 0, off)
        # require: present      # NO signature check; trials with dry_run only
    - name: signed
      type: signature
      signature:
        keys:
          - |
            -----BEGIN PUBLIC KEY-----
            ...
            -----END PUBLIC KEY-----
        # source_repositories: [https://github.com/acme/app]   # keyless signers only
        # index_covers_children: true
        # refusal_ttl: 30s
        # signing_grace: 10m
```

- **Verified** means: the bundle verifies against the trusted root above;
  its signer is an identity or key the rule names (a valid signature from
  anyone else is not enough); it covers the digest of the very bytes being
  served, published or promoted; and, for `provenance`, it is an in-toto
  attestation whose predicate type the rule allows (default SLSA v1, SLSA
  v0.2, the npm publish attestation and PyPI's publish attestation) and
  whose source repository and builder match `source_repositories` and
  `builder_ids` when set. For a keyless signer the source repository is
  only the one its certificate certifies (Fulcio's source repository URI
  extension, which GitHub Actions and GitLab certificates carry), never
  the predicate's claim or the identity: a reusable workflow's identity
  names the workflow's own repository, not the caller's. A keyless
  certificate without the extension (an email identity such as
  `dev@example.com`, or a certificate issued before Fulcio added it)
  cannot satisfy `source_repositories`, whatever its predicate says. For
  a key signer (`cosign attest --key`) the predicate's source repository
  counts, since the rule trusts the key. In the same way, for a keyless
  signer `builder_ids` match the certificate's Build Signer URI (the
  workflow that signed), exactly or without its `@ref`, never the
  predicate's `builder.id`; a value such as
  `https://github.com/actions/runner/github-hosted` refuses every keyless
  bundle and should be replaced by the signing workflow (ADR 0034, SIG-6).
  A key signer's `builder_ids` match the predicate. A PyPI publish attestation
  names no build of its own, so its source repository and build signer
  are only ever the certificate's. A `signature` rule's `source_repositories` applies to
  keyless signers only; a key signature is accepted on the key.
- **When they run.** In a metadata listing (packument, simple index) only
  the document's hint counts: a version the registry says has no
  attestation is left out, every other is listed. The full check runs
  when a version is downloaded, published to a hosted repository, or
  promoted. A version whose bundle fails verification is therefore listed
  and refused at download (403 naming the rule and reason). A refusal is
  not cached, so a bundle added later counts at once; an allow is cached
  for `decision_cache_ttl` or until the trusted root changes.
- **Repeated refused downloads (`refusal_ttl`).** By default every
  download of a refused artifact reads and verifies its bundles again (and
  a proxy may ask its upstream for them again). If clients retrying a
  refused version make that a load problem, set `refusal_ttl` on the rule
  (for example `30s`; at most `5m`, and never longer than
  `decision_cache_ttl`): the refusal is then answered from the decision
  cache, shared by all replicas, until it expires. A bundle stored here after the
  refusal (an attestation upload, a publish with provenance) still counts
  at the next download: storing it drops the version's cached decisions.
  The price is for npm and PyPI proxies: a bundle the upstream
  publishes after the refusal does not let the download through until
  the refusal expires. `refusal_ttl` has no effect on OCI repositories:
  a refused pull is judged again each time, so a `cosign sign` after it
  counts at the next pull.
  Publishes and promotions are not affected and always see every bundle
  at once. Only a refusal with all the
  evidence read is remembered, not one where an upstream could not be
  asked or answered from a stale copy (`max_stale`), and not an
  `on_error` outcome. Changing the rule or the trusted
  root drops remembered refusals like every other cached decision.
- **Digests.** npm attestations are over a tarball's SHA-512, everything
  else over SHA-256; bundles are matched on that digest.
- **What feeds them today.** Bundles uploaded to hosted npm and PyPI
  repositories (below); for npm, the bundle `npm publish --provenance`
  sends and the bundles an npm proxy reads from its upstream (see
  [npm provenance](#npm-provenance)); for PyPI, the PEP 740 attestations
  `uv publish` and `twine upload --attestations` send and those a PyPI
  proxy reads from its upstream's Integrity API (see
  [PyPI attestations](#pypi-attestations-pep-740)); for OCI, cosign
  signatures and attestations in the registry (see
  [OCI signatures and attestations](#oci-signatures-and-attestations)).
  npm repositories give the rules the tarball's SHA-512 at download, PyPI
  repositories the file's SHA-256, OCI repositories the manifest digest
  at pull. Until a format gives the rules its artifact digest at
  download, a repository enforcing these rules refuses downloads through
  `on_error` (`artifact digest unknown`). An `npm publish` to a hosted repository enforcing
  `provenance` is judged on the tarball's SHA-512, so it is allowed when
  it carries its own bundle or once a bundle for those bytes has been
  uploaded (to that repository or another, such as staging). A generic
  file has no version and can carry no attestation, so a generic
  repository enforcing these rules refuses every upload.
- **Use `on_error: fail-closed`.** A provenance or signature rule that
  cannot judge (an upstream that is down, a format that gives no digest)
  goes to `on_error`; `fail-open` then serves the version unverified.
  Refusals on the merits (no bundle, none verifies, an npm version
  without a SHA-512) are never turned into allows, but outages are.
- **`require: present` gives no assurance at all.** It performs no
  signature check: any bundle that claims the right digest (and, for a
  PyPI file, its name) satisfies it, whoever made it, and the identity,
  source repository and builder it matches are whatever the bundle
  claims, so anyone can produce one that passes. It is not a security
  control. Use it only with `dry_run: true`, to measure before
  enforcing.
- **Trialling.** `require: present` with `dry_run: true` reports, in the
  audit log and metrics, which versions would be refused for lacking a
  bundle, without verifying or refusing anything.

### Maven OpenPGP and npm registry signatures

Off by default ([ADR 0115](adr/0115-maven-pgp-and-npm-registry-signatures.md)).
A `signature` rule with a `pgp` block checks the `<file>.asc` beside each
file of a Maven repository, and one with an `npm_registry` block checks the
registry's signature (`dist.signatures`) of each version of an npm
repository:

```yaml
policy:
  rules:
    - name: maven-signed
      type: signature
      on_error: fail-closed
      signature:
        pgp:
          trusted_keys:
            - groups: [org.apache.commons]      # this groupId
              keys:
                - |
                  -----BEGIN PGP PUBLIC KEY BLOCK-----
                  ...
                  -----END PGP PUBLIC KEY BLOCK-----
            - groups: ["com.acme.*", com.acme]  # below com.acme, and com.acme itself
              keys: ["-----BEGIN PGP PUBLIC KEY BLOCK-----\n..."]
          # missing: refuse           # a file without an .asc: refuse (default) or allow
          # unlisted_groups: refuse   # a groupId with no entry: refuse (default) or allow, unchecked
    - name: npm-signed
      type: signature
      on_error: fail-closed
      signature:
        npm_registry:
          keys:                       # from https://registry.npmjs.org/-/npm/v1/keys
            - key: MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEY6Ya7W++7aUPzvMTrezH6Ycx3c+HOKYCcNGybJZSCJq/fd7Qa8uuAKtdIkUQtQiEKERhAmE5lMMJhP8OkDOa2g==
            - key: MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1Olb3zMAFFxXKHiIkQO5cJ3Yhl5i6UPp+IhuteBJbuHcA5UogKo0EWtlWwW6KSaKoTNEYL7JlCQiVnkhBktUgg==
              expires: "2025-01-29T00:00:00Z"
              # keyid: ...            # default: computed from the key, as npm does
          # fetch_keys: true          # instead of keys: trust what the upstream lists
          # missing: refuse           # a version without a signature: refuse (default) or allow
```

- **A wrong signature is always refused**: one that does not verify, is
  malformed, or is by a key the rule does not trust, whatever `missing` and
  `on_error` say. `on_error` decides when nobody can say whether there is a
  signature, for example because upstream is down.
- **`missing: allow` does not stop an attacker**, who can remove a signature
  as easily as change a file. Use it to find out what is unsigned.
- **Where npm's keys come from matters.** Pinned `keys` protect against
  anyone without the registry's signing key, a compromised upstream or mirror
  included. With `fetch_keys` the keys come from the same upstream as the
  packages: whoever controls it can replace the keys, the signatures and the
  tarballs together, and the rule notices nothing. Prefer `keys`, compare them
  with npm's own over another connection, and add a new key when the registry
  announces one: versions signed only by a key that is not listed are refused.
- **An npm registry signature says which registry published a version**, not
  who wrote it. Use a `provenance` rule for that.
- **A key's `expires`** limits it to versions published before that time. The
  publish time comes from the packument and is not signed; leave an expired
  key out to refuse everything it signed.
- **Maven keys** are matched by groupId. The most specific pattern decides
  alone: the groupId itself, then the longest `prefix.*`, then `*`. Take a
  publisher's key from the project's own site (Apache projects have a `KEYS`
  file), not from a key server. Signatures with SHA-1, MD5 or DSA, common on
  old artifacts, are refused, and so are keys of less than RSA 2048. A key that
  has expired still verifies what it signed before.
- **Everything a build resolves needs a key**: plugins, parents and
  transitive dependencies too. Start with `dry_run: true` and read the audit
  log, or set `unlisted_groups: allow`.
- **Maven deploys.** `mvn deploy` uploads a file before its signature, so a
  hosted repository accepts the file and answers 403 to downloads of it until
  its `.asc` is there. A wrong `.asc` is refused at the upload, and the deploy
  fails. With `missing: allow` that file is then served as unsigned.
  So do not leave `download` out of the `stages` of a rule with `pgp`: a file
  without a signature would never be refused.
- **Promotion and import** judge every file with the `.asc` that comes with
  it. A promotion out of a proxy's cache takes the signatures the cache holds:
  give the proxy the rule too, or fetch the `.asc` files through it first.
- **Hosted npm repositories** have no registry signatures, so every version
  follows `missing`. Use the block on proxies.
- Listings show unsigned versions; the refusal comes at the download.

### Uploading an attestation

A CI job attaches a bundle to a version it published to a hosted npm or
PyPI repository with a token that may publish that package:

```sh
printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -X PUT -H @- \
  -H "Content-Type: application/json" --data-binary @attestation.sigstore.json \
  "https://stowhouse.example.com/api/v1/hosted/npm-staging/attestations/@acme%2Flib/1.0.0"
```

The answer is 201 with the coordinates, the bundle digest and the file
digests it was filed under (200 when the same bundle was already there).
The version must exist (404), the body must be a sigstore bundle of at
most 4 MiB (400, 413) that names one of the version's files by its
SHA-512 (npm) or SHA-256 (PyPI) as a statement subject or signed digest
(422 otherwise) and is a genuine keyless sigstore signature over it under
the trusted root, by any signer (422 otherwise; key-signed bundles are
refused here), and a file holds at most 64 attestations (422). While
garbage collection is deleting the same bundle's blob the upload is 503
with `Retry-After`; retry it. A scoped npm name's `/` is sent as `%2F`; a PyPI name may be spelled as
clients spell it, and so may a PyPI version: `1.0.0` and `1` are the same
release, and the attestation is filed under the release. The bundle is stored as received, unverified: rules
verify it when they judge the version, against their own identities. It
is audited as `hosted_attestation`. Attestations belong to the bytes, not
the repository, so one uploaded in staging counts for the same version
promoted to prod. The endpoint works with the UI and admin API off.

### npm provenance

npm repositories of every type serve
`GET /repository/<repo>/-/npm/v1/attestations/<pkg>@<version>` (a scoped
name as `@scope/pkg` or `@scope%2fpkg`), the npm registry's attestations
document, and point each version's `dist.attestations.url` at it, so
`npm audit signatures` and other clients fetch bundles through
stowhouse:

- **Proxy.** A version's manifest lists its attestations in
  `dist.attestations`; with a `provenance` or `signature` rule, a version
  without it is left out of the packument (the metadata hint) and the
  others are verified at download against the bundles upstream publishes,
  read from the url the manifest names when it is on the upstream's
  origin (else the conventional path) and cached like a packument
  (`metadata_ttl`). Bundles that are genuine sigstore signatures over the
  tarball are recorded as attestations of the version (source
  `upstream`), with the signer's issuer and identity and the source
  repository, workflow and builder the provenance names, at most 8 per
  tarball. Recording is best effort; the rules verify each bundle
  themselves. A version whose manifest lists attestations but whose
  packument gives no SHA-512 (`dist.integrity`) is refused: nothing can
  be checked.
- **Hosted.** `npm publish --provenance` (and `--provenance-file`) sends
  the bundle as the `<pkg>-<version>.sigstore` attachment. It must be a
  genuine keyless sigstore signature over the tarball's SHA-512 under the
  trusted root, by any signer: a malformed bundle is 400, any other 422,
  and the publish stores nothing. The repository's rules judge the
  publish with the bundle it carries, so a `provenance` rule is satisfied
  by it; a refused publish stores nothing. An allowed publish stores the
  bundle (source `npm-publish`) before the version, and finishes that
  even if the client disconnects, so a version is never stored without
  its bundle. If the bundle cannot be stored (the tarball already holds
  64 attestations: 422; garbage collection is deleting its blob: 503
  with `Retry-After`) the publish fails and the version is not stored or
  changed. The stored manifest gets
  `dist.attestations` (a client-sent one is never kept). A bundle
  uploaded later through the API is served at the endpoint but not
  listed in `dist.attestations`.
- **Group.** The endpoint is answered by the first member that has the
  version, as tarballs are, and `dist.attestations.url` points at the
  group. A hosted member that holds the version answers with its own
  bundles, an empty list when it has none, never another member's.

The endpoint judges the version with the repository's rules first, as a
tarball download does: a refused version is 403 and its bundles are not
fetched or served.

Fetching a version's attestations counts as a use of the version for
retention's `unused_for`, as a tarball download does.

`npm audit signatures` verifies bundles against the public-good sigstore
trust root itself; a bundle stowhouse accepted under a private trusted
root does not verify there.

### PyPI attestations (PEP 740)

PyPI repositories of every type serve PEP 740's Integrity API,
`GET /repository/<repo>/integrity/<project>/<version>/<file>/provenance`
(`application/vnd.pypi.integrity.v1+json`), and point each file's
`provenance` (JSON pages) or `data-provenance` (HTML pages) at it. A file
the source says has no attestation keeps `"provenance": null`; a file it
says nothing about has no member.

- **Proxy.** With a `provenance` or `signature` rule, a version none of
  whose files lists provenance (every file `null`) is left out of the
  project page (the metadata hint); a version an index without PEP 740
  says nothing about is listed. At download the file's SHA-256 from the
  page is checked against the attestations upstream publishes for it,
  read from the file's provenance URL when it is on the upstream's origin
  (else `/integrity/...` under the upstream URL) and cached like a
  project page (`metadata_ttl`). Attestations that are genuine sigstore
  signatures over the file are recorded (source `upstream`) with the
  Trusted Publisher upstream names (kind, repository, workflow,
  environment), at most 8 per file. A file whose page gives no SHA-256
  is refused, even with `on_error: fail-open`: PyPI attestations are
  bound to the SHA-256, so nothing could be checked. An attestation must
  name the file it is served for (its subject's file name, compared after
  PEP 427/625 normalisation, as well as its SHA-256): the same bytes
  listed under another release's file name are refused.
- **Hosted.** `uv publish` uploads the attestations it finds beside each
  file it publishes (`<file>.<name>.attestation`, which
  `pypa/gh-action-pypi-publish` writes) in the upload's `attestations`
  field, as does `twine upload --attestations`. uv does this when it
  finds the files itself (`uv publish` or `uv publish 'dist/*'`), not for
  a file named on the command line. Each attestation must be a genuine
  keyless sigstore signature over the uploaded file's SHA-256 and name
  under the trusted root, by any signer: a malformed field or attestation
  is 400, one that is not such a signature (or names another file) 422,
  and the upload stores nothing. At most 8 attestations,
  within the 1 MiB field bound. The repository's rules judge the upload
  with the attestations it carries; an allowed upload stores them (source
  `pypi-upload`, with the publisher the certificate names: GitHub or
  GitLab repository and workflow, or a Google service account) before the
  file, and finishes that even if the client disconnects. If they cannot
  be stored (64 attestations already: 422; garbage collection deleting
  the blob: 503 with `Retry-After`) the upload fails and the file is not
  stored. The project page lists provenance for every file with a stored
  attestation; if the attestations cannot be listed the page is served
  without provenance links (logged), and the Integrity API still
  answers.

A rule's `source_repositories` match the repository the signing
certificate certifies (Fulcio's source repository URI extension), not
the certificate's subject: a release workflow that calls a reusable
workflow in another repository (an organisation's shared publish
workflow) is matched by the calling repository, and a repository that
calls your reusable workflow is not you. Match identities by issuer and
a subject pattern for the workflow you trust, and the repository with
`source_repositories`. A certificate without that extension (an email
identity, an older certificate) cannot satisfy `source_repositories`.
- **Group.** The Integrity API is answered by the first member that has
  the file, as files are, and provenance URLs point at the group. A
  hosted member that holds the file answers with its own attestations, an
  empty provenance object when it has none, never another member's.

The Integrity API judges the file with the repository's rules first, as
its download does: a refused file is 403 and its provenance is not
fetched or served. Fetching it counts as a use of the version for
retention's `unused_for`.

pip and uv do not verify attestations at install time yet; the Integrity
API is for tools that do (`pypi-attestations verify`), which check them
against the public-good sigstore trust root: attestations stowhouse
accepted under a private trusted root do not verify there.

### OCI signatures and attestations

`provenance` and `signature` rules on oci hosted and proxy repositories
read what cosign stores in the registry, for the manifest digest being
pulled: sigstore bundles attached as referrers (cosign v3's default, and
v2 with `--new-bundle-format`, through the referrers API or the
`sha256-<hex>` tag schema) and cosign's legacy `sha256-<hex>.sig` and
`.att` tags. Keyless and key-based (`cosign sign --key`) signatures both
verify; a `signature` rule accepts `cosign sign` signatures and any
attestation by a signer it names, a `provenance` rule only a SLSA
provenance attestation (`cosign attest --type slsaprovenance1`), not a
plain signature.

```sh
cosign sign --key cosign.key stowhouse.example.com/staging/app@sha256:...
cosign attest --key cosign.key --type slsaprovenance1 --predicate provenance.json \
  stowhouse.example.com/staging/app@sha256:...
cosign verify --key cosign.pub stowhouse.example.com/prod/app:1.0
```

- **Judged at pull.** Pushes are never refused by these rules (an image
  is pushed before it can be signed); manifest pulls by tag or digest,
  HEADs and referrers listings are. A refused pull is 403 `DENIED` with
  the rule and reason, audited, and does not count as a use for
  retention's `unused_for`. Signature and attestation pushes count
  against the repository's quota like any manifest.
- **Multi-platform images.** `cosign sign` of a multi-platform tag signs
  the index; its signature also covers each platform manifest the index
  lists in the same image of the same repository, so a client that pulls
  the tag and then its platform by digest is allowed. Set
  `index_covers_children: false` on the rule to require each platform
  manifest to be signed itself (`cosign sign --recursive`). The first 4
  indexes listing the manifest that carry signatures are read, so indexes
  without signatures cannot crowd out the signed one. Someone who can
  push to the image can still fill those 4 with unverifiable signatures,
  which refuses the platform pull (it fails closed); where that matters,
  sign each platform and set `index_covers_children: false`.
- **Signatures follow their image.** A signature or attestation manifest
  is served when the image it signs is, so `cosign verify` and
  `cosign tree` work on allowed images and an image's signatures are
  not served where the image is refused. It must be one by content: at
  most 8 layers, each of at most 4 MiB that parses as a sigstore bundle,
  simple-signing payload or DSSE envelope, and a config that cannot
  start a process (the OCI empty config, or cosign's). Anything else is
  judged as itself. In a hosted repository the referrers tag schema's
  `sha256-<hex>` index, read by that tag, follows the image the tag
  names too; the index must list nothing but signatures and attestations
  (at most 16). Read any other way, or listing anything else (an image,
  an SBOM), the index is judged as itself and refused under a signature
  rule, and so is a signature without a `subject` field read by digest.
  A proxy judges the upstream's index as itself; read referrers through
  the referrers API.
- **Bound to the digest.** A signature counts for the digest it signs,
  under any image name: the repository name cosign records in the
  payload (`docker-reference`) is not checked, so an image signed in
  staging stays signed through a proxy or a copy.
- **Notary Project signatures (`notation`).** A `signature` rule with a
  `notation` block also accepts what `notation sign` stores: a referrer
  of artifact type `application/vnd.cncf.notary.signature` holding a JWS
  or COSE signature envelope, found through the referrers API or the tag
  schema (notation's default) in hosted repositories and proxies
  ([ADR 0056](adr/0056-notation-signatures.md)). The block is a Notary
  Project trust policy with its trust stores:

  ```yaml
  - name: notary
    type: signature
    on_error: fail-closed
    signature:
      notation:
        ca_certificates:        # trust store "ca": PEM, at least one
          - |
            -----BEGIN CERTIFICATE-----
            ...
            -----END CERTIFICATE-----
        trusted_identities:     # at least one, or the one value "*"
          - "x509.subject: C=US, ST=WA, O=acme"
        # tsa_certificates: []        # trust store "tsa": timestamp authority roots (PEM)
        # verify_timestamp: always    # or after_cert_expiry; only with tsa_certificates
        # revocation: enforce         # or skip
      # identities / keys: cosign signers the rule accepts as well
      # index_covers_children: true
  ```

  - A signature is accepted when notation would verify it at its
    `strict` level: the envelope's signature and certificate chain are
    valid, a certificate of the chain is in `ca_certificates` (a root
    CA, an intermediate, or the signing certificate itself), the signing
    certificate's subject has every attribute of one
    `trusted_identities` entry (an entry needs `C`, `ST` and `O` at
    least; `"*"` accepts every certificate the trust store vouches for),
    the signature has not expired, and it names the digest, media type
    and size of the manifest being pulled.
  - **Expiry and timestamps.** Without `tsa_certificates` a signature
    counts only while every certificate of its chain is valid, so it
    stops counting when the signing certificate expires. With
    `tsa_certificates` the RFC 3161 timestamp in the signature is
    verified against them and the certificates must have been valid at
    that time; a signature without a timestamp is then refused, unless
    `verify_timestamp: after_cert_expiry` asks for the timestamp only
    once a certificate has expired. Sign with `notation sign
    --timestamp-url ... --timestamp-root-cert ...`.
  - **Revocation.** With `revocation: enforce` (the default) the server
    asks the OCSP responder named in each certificate, or downloads its
    CRL when there is no responder or it does not answer (2 and 5
    seconds at most; a CRL is kept in memory until its next update), and
    refuses a signature whose certificate is revoked or whose status it
    cannot learn. The server therefore needs a route to those URLs; they
    are requested only for chains the trust store already vouches for.
    A certificate that names neither is not checked. Set `revocation:
    skip` where the server cannot reach the CA.
  - `notation sign` of a tag of a multi-platform image signs the index;
    `index_covers_children` applies as above. Notation signatures are
    read from content each time and are not listed by the attestation
    API. A `provenance` rule does not accept them, `source_repositories`
    does not apply to them, and a signature that needs a verification
    plugin is refused. Signature manifests follow their image and must
    be one by content, as cosign's: an envelope layer of at most 1 MiB
    and an empty config.
  - `notation sign` reads the image first, so sign in a repository
    without the rule and promote or copy, as with cosign below. `notation
    verify` works through hosted repositories, proxies and groups for
    images the rule allows.
- **Evidence that cannot be read refuses.** When a signature is listed
  but cannot be read (a missing referrer or layer, a layer over 4 MiB,
  more than 32 MiB of signatures for one image, a read that fails) the
  pull is refused, even with `on_error: fail-open`. A registry that
  cannot be asked at all goes to `on_error`.
- **Proxies** read the upstream's referrers API (or its tag schema) and
  legacy tags from the upstream's own origin, through the repository's
  cache, at most 16 signature manifests of 8 layers each per image, each
  layer blob once, and at most 32 signatures. Several signers of one
  image (a CI key and a release key) are each counted, even though their
  legacy `.sig` layers share a payload.
  Genuine keyless signatures are recorded as attestations (source
  `upstream`, at most 8 per manifest); a hosted push records them as
  source `oci-push`.
- **Groups.** When a hosted member holds the image, the group's
  referrers and cosign tags for it come from that member only, never
  from a proxy.
- **Signing grace (`signing_grace`).** `cosign sign`, `cosign attest`
  and `oras copy -r` read an image back before they push its signature,
  and a hosted repository that enforces a `signature` or `provenance`
  rule refuses that read. Promote signed images into such a repository
  where you can ([supply-chain.md](supply-chain.md#oci)). To sign in
  place instead, set `signing_grace` on the rule (for example `10m`; at
  most `1h`; default 0, off). The principal that pushed a manifest may
  then read it, and list its referrers, until that long after the push,
  while the rule's only complaint is that no accepted signature or
  attestation exists yet. Nothing else changes:
  - Every other principal gets the 403, including another token that may
    push to the repository and an anonymous reader. Once the window is
    over the pusher gets it too, until the image is signed.
  - The window counts from the first push of the manifest. Pushing the
    same manifest again does not renew it.
  - With a `signature` and a `provenance` rule on the repository, set it
    on both: each rule waives only its own refusal, and `cosign attest`
    reads the image after `cosign sign`.
  - Other rules (min-age, scans, plugins), unreadable evidence, proxies,
    publishes and promotions are judged as without it.
  - A pull served this way is in the audit log as a `serve` event whose
    reason says `signing grace:` and until when.

  For the length of the grace the pushing token can pull an unverified
  image from the enforcing repository, so give CI a token of its own, do
  not deploy with it, and keep the grace as short as the signing step
  needs (ADR 0034, "Signing grace").
- **Signing into an enforcing hosted repository.** cosign reads the image
  before signing it, and that read is refused where a `signature` rule is
  enforced without `signing_grace`. Sign in a repository without the rule (staging) and serve
  prod through an enforcing proxy of it, or copy its signature and
  attestation manifests and then the image into the enforcing repository
  by digest (`crane cp`). Referrers first: crane lists the subject's
  referrers after pushing each one, and that listing is refused for a
  held image that does not yet satisfy every rule (signed but not yet
  attested under a signature and a provenance rule), not for one the
  repository does not hold yet. `oras copy -r` reads the image back
  before pushing its referrers and is refused. See
  [supply-chain.md](supply-chain.md#oci).
- **Promotion** copies an image with its signatures
  ([supply-chain.md](supply-chain.md#oci)). A promotion is 409 (retry)
  when the image changed in the source or the target while it was
  judged, or when the promotions in flight already hold 256 MiB of
  manifests between them.

## Blob garbage collection

Blobs no metadata references any more (a refreshed proxy document, a
deleted hosted version, an unlinked OCI blob, an abandoned upload) stay in
the blob store until garbage collection deletes them (ADR 0038). GC is
**off by default**, and when on it is a **dry run** until you choose
delete mode. GC itself cannot undo a delete (see "Recovery" below), so read
this section before turning it on. A blob that an entry of the
[trash can](#trash-can) names is referenced: GC keeps it until the entry is
restored or purged.

**How it works.** Every run lists the blob store and marks each blob
older than `gc.min_age` that no row references, no write has pinned and
that is not a static root (the readiness probe blob). A delete run
deletes a marked blob only once it has stayed continuously unreferenced
for `gc.sweep_delay` (default 7 days), and records each digest in
`gc_deleted` before it sends the delete. Every write pins its blob before
it becomes visible and proves it in the same transaction that adds the
reference, so a write and a delete of the same digest never interleave
badly: a write that meets a delete in progress waits, then uploads the
bytes again. A run holds the cluster lock `blob-gc`, so one replica runs
at a time.

**Configuration** (`gc:` block, file only, applied on restart; see
`examples/stowhouse.yaml` for every key and its default):

```yaml
gc:
  enabled: true      # scheduled runs every interval (default 24h)
  mode: dry-run      # dry-run (default) or delete
```

The block is validated even when `enabled` is false, because `stowhouse
gc` run by hand uses the same values.

**Rollout rule.** Turn on delete mode only in this order:

1. Finish the rollout of this release on **every** replica. Every
   connection now sets `application_name` to `stowhouse/<version>/.../gc-guard`
   (overriding one in the connection string). A delete run refuses while
   any session whose `application_name` starts with `stowhouse` lacks the
   tag: an older replica neither pins nor guards its writes. With different
   database roles per replica, the role GC runs as needs
   `pg_read_all_stats` to see the others' sessions.
2. Run `stowhouse gc check -config FILE` and get it clean: it Stats every
   referenced blob and lists any that are already missing.
3. Run dry runs (`stowhouse gc -config FILE`, or scheduled with
   `mode: dry-run`) and read their reports.
4. Switch to `mode: delete`, or run `stowhouse gc -config FILE -delete`.

**The first delete run deletes nothing and restarts the marks.** A dry
run writes `marked` rows and its report, and never deletes a blob, writes
a pin or touches a deletion in progress. The first delete run drops every
`marked` row, because marks taken while writers without the guard may
have been connected prove nothing, then switches on blob reference
enforcement (see "Rolling back") and waits up to
`gc.enforce_drain_timeout` (default 2m) for transactions that began
before the switch to end. A run that fails before the switch does both
again the next time. If some transactions are still open, the run fails with
nothing deleted, enforcement stays on, and the next run proceeds. Blobs
are first deleted `sweep_delay` after that first delete run; from then on
each delete run sweeps what has been unreferenced for `sweep_delay`, and
the dry run just before it reports exactly that count (`eligible`). A
run deletes only what it counted when it started: a mark that matures
during the run waits for the next one, so `-force N` and
`max_delete_bytes` hold exactly.

**Safety brake.** A delete run refuses when the blobs eligible at sweep
time exceed `max_delete_fraction` (default 0.25) of the blobs the last
completed listing saw, or `max_delete_bytes` when set, or when the deletes
within `brake_window` (7 days) plus this run's exceed
`max_window_fraction` (0.40). The refusal is recorded and counted in
`stowhouse_blob_gc_brake_total`. To override it, check a dry run's report,
then pass its eligible count: `stowhouse gc -config FILE -delete
-force N` (API: `{"mode": "delete", "force": N}`). Any other N is refused.

**Running GC by hand.**

```sh
stowhouse gc -config FILE                       # dry run; prints the report as JSON
stowhouse gc -config FILE -report gc.ndjson     # also one JSON line per digest it would delete
stowhouse gc -config FILE -delete [-force N]    # delete run
stowhouse gc explain -config FILE sha256:...    # references, pins, root and candidate state of one blob
stowhouse gc check -config FILE                 # full scan for dangling references
stowhouse gc check -config FILE -verify         # also read every blob; see "Blob integrity scrub"
stowhouse gc reset-marker -config FILE          # see "Ownership marker"
stowhouse gc reset-enforce -config FILE         # see "Rolling back"
```

A run exits with status 3 when another replica holds the lock. The admin
API (with the web UI enabled) has `POST /api/v1/gc/runs` (admin; body
`{"mode": "dry-run"|"delete", "force": N}`; answers 202 with the run's id,
409 while a run is in progress), `GET /api/v1/gc/runs` and
`GET /api/v1/gc/runs/{id}`. Every run is audited (action `blob-gc`, the
principal or `system`, the mode, counts and `force`), and every deleted
digest is logged and kept in `gc_deleted` for `gc.history` (30 days).

**Post-delete check.** After every delete run, GC Stats every digest it
deleted, attempted or saw taken over within `gc.history` that a row now
references. A missing one is a **dangling reference**: it raises
`stowhouse_blob_gc_dangling` (alert on any non-zero value), is logged at
error level and audited, and blocks delete runs until `stowhouse gc check`
is clean again. Dry runs still work while blocked. A check clears only the
block that was there when it began: one that was already running when the
block was set may have passed the digest too early, so it leaves the block,
fails, and says to check again.

**Ownership marker.** The blob store holds a small marker (S3, Azure, GCS:
`<prefix>stowhouse-gc-owner`; FS: `<root>/gc-owner`) naming the
installation, the Postgres cluster's system identifier, the database and
schema, and an epoch every delete run increments. A delete run refuses
when the marker belongs to another installation or database, when its
epoch is ahead of the database's (a point-in-time restore or a clone), or
when it has vanished after one was written. After checking why (run
`stowhouse gc check`, restore any missing blobs), `stowhouse gc
reset-marker` rewrites it for this database; it is audited. **Never point
a clone of the database (`pg_basebackup`, a storage snapshot) at the
original's blob store in delete mode**: the marker cannot tell a physical
clone from the original until one of them runs.

**Requirements for delete mode.**

- **The role must read the cluster's system identifier.** The marker
  records `pg_control_system().system_identifier` so that a copy of the
  database restored elsewhere (from `pg_dump`, into another cluster) is
  never taken for the original. A delete run refuses, and no marker is
  written, when the role may not call it. As a superuser:
  `GRANT EXECUTE ON FUNCTION pg_control_system() TO <stowhouse role>;`
- **Blob mtimes.** A blob whose store reports no modification time (an S3
  listing without `LastModified`) is treated as younger than `min_age`
  and never deleted.
- **Grant `s3:ListBucket` and `s3:DeleteObject`** (S3). Listing is not
  optional for GC. On Azure "Storage Blob Data Contributor" covers both; on
  Google Cloud `storage.objects.list` and `storage.objects.delete` do.
- **The blob store must be strongly consistent for a single key** (AWS S3,
  Azure Blob Storage, Google Cloud Storage, MinIO and the FS backend are).
  **Multi-site or replicated buckets**
  (cross-region replication, active-active MinIO sites) are **unsupported
  in delete mode.**
- **Failover must not lose committed transactions.** With synchronous
  standbys configured, GC commits each decision to delete with
  `synchronous_commit = remote_apply`. Without them, delete mode needs a
  failover that never loses a committed transaction.
- **Clocks:** a run refuses when this process's clock and the database's
  differ by more than a minute. Keep replicas and the database on NTP.
- **Connection pooling:** writers may connect through PgBouncer in session
  or transaction mode (every GC lock a write takes is transaction-scoped);
  the replica that runs GC needs a real session for its `blob-gc` lock.
  Statement pooling is unsupported.
- **`max_locks_per_transaction`:** a mark transaction locks at most 200
  digests, well inside the default (64 per connection, shared across the
  lock table); raise it only if Postgres logs "out of shared memory" during
  a run.
- **The schema must be this binary's:** a delete run refuses while the
  database is migrated past (or not yet up to) this release's latest
  migration, in a mixed-version rollout for example.

**Rolling back.** The first delete run switches on a database trigger that
refuses any new blob reference not proven by the guard, so an older
release cannot add references to blobs GC might delete. Before rolling back
to a release without GC: set `mode: dry-run` (and restart), then run
`stowhouse gc reset-enforce -config FILE`, which is audited and refuses
while a run holds the lock.

**Recovery.** GC undoes nothing itself. What was deleted from a hosted
repository with the [trash can](#trash-can) on is restored from there, for
as long as its entry is kept; that is the first thing to look at. For
everything else (the trash off, an oci repository, a proxy, an entry already
purged):

- Within `sweep_delay` of a reference's removal, restore the rows (from a
  database backup, by re-publishing or re-promoting); the blob is still
  there.
- Proxy-cached content comes back from upstream on the next request.
- Hosted, OCI, attestation and SBOM content that is not in the trash is
  lost unless the platform kept a copy. Turn on **S3 bucket versioning** with noncurrent versions
  expiring after some days, or **soft delete** on Azure and Google Cloud, or
  take **filesystem snapshots**. To recover,
  restore exactly the keys listed in `gc_deleted` (`sha256/<xx>/<hex>`),
  then run `stowhouse gc check`.
- After a database restore, follow
  [Backup and restore](#backup-and-restore): `gc check`, bring back any
  dangling digests, then `stowhouse gc reset-marker`.

**The delete fence.** While a delete run removes a blob, a `deleting` row
keeps new references to its digest out for `gc.delete_fence` (default `1h`,
at least `2m`). The run sends no delete request later than
`gc.fence_margin` (default `10m`, positive and at most half of
`delete_fence`) before that row expires, so a slow clock or a paused
process cannot delete a blob that a write has taken again. The defaults
suit almost every installation. A write to a digest that is being deleted
waits at most `delete_fence`, so a shorter fence shortens that wait; keep
the margin above the worst clock difference between the replicas and the
database.

**Pins.** Expired pins are purged hourly (cluster lock `blob-pin-gc`),
whether or not GC is enabled, because every write takes one. A write that
GC refuses (`ErrBlobUnpinned`: its blob is being deleted, or its pin
expired after `gc.pin_ttl`) answers **503 with `Retry-After: 5`**; the
retry stores and pins the blob anew. An OCI cross-repository mount whose
source blob is being deleted answers "cannot mount", and the client uploads
the blob instead.

Jobs release their pins once they no longer need them, so what they
supersede is collectable at once rather than after `gc.pin_ttl`: a
replication round once its page and cursor commit (owner
`replication:<repository>`; the records the target refused keep theirs,
as `replication:<repository>:retry:<id>`, until admitted), a bundle import
after each batch it commits and when it ends (`import:<bundle id>`), and an
export when it ends (`export:<bundle id>`). A job that was killed leaves its
pins to expire; an admin can release them at once with
`DELETE /api/v1/gc/pins?owner=<owner>`, which answers with the count and is
audited (action `blob-gc`, `release-pins`). Do not release the pins of a
job still running: its next write fails with a retryable error, and GC may
collect a blob it has not referenced yet. Client writes' pins have no owner
and cannot be released.

## Background jobs

Garbage collection, feed syncs, clean-ups and other periodic work are listed
in one place ([ADR 0116](adr/0116-background-jobs.md)): on the page
`/ui/jobs` and with

```sh
api "$S/api/v1/jobs"                             # api and S as in docs/ui.md
api "$S/api/v1/jobs/osv-sync:npm"
api -X POST "$S/api/v1/jobs/osv-sync:npm/run"    # admin only
```

The answer is about all replicas together, whichever one you ask. Each job has
its configuration key and interval, whether it is enabled (and if not, which
setting says so), whether it runs now, its last run with the outcome, its last
success, and `next_run_by`.

- `next_run_by` is the latest time the next run is due while the servers stay
  up. A restart can delay it by up to one interval.
- `running` is true while any database session holds the job's lock, a command
  such as `stowhouse gc` included. It is null for the jobs that need no lock.
- `interrupted` means that a server stopped in the middle of the run. The next
  run starts over or carries on; nothing needs repair.
- A failed run says what kind of failure it was. The error itself is in the log
  of the server that ran it, at warning or error level.

Running a job now is the run its schedule would start, only earlier: in the
configured mode, with the same limits, under the same lock. With `gc.mode:
dry-run` it is a dry run. A disabled job cannot be started; enable it in the
configuration file. Each start is audited as `job_run` with the job's id as the
name.

## Blob integrity scrub

A blob is stored under the SHA-256 of its content, and every full read checks
it. Without a scrub, damage in the store (a bad disk, a truncated copy, an
object somebody overwrote) shows only when a client's download fails. The scrub
([ADR 0080](adr/0080-blob-integrity-scrub.md)) reads every referenced blob back
and reports the damaged ones. **It never writes or deletes a blob.**

**On demand:**

```sh
stowhouse gc check -config FILE -verify                        # every referenced blob
stowhouse gc check -config FILE -verify -bytes-per-second 0    # with no rate limit
stowhouse gc check -config FILE -verify sha256:... sha256:...  # these alone, after a repair
stowhouse gc scrub-status -config FILE                         # the background scrub and all open findings
```

`-verify` reads at most `gc.scrub.bytes_per_second` unless told otherwise. It
starts at the first blob each time and may run beside the background scrub and
beside garbage collection. It prints one JSON line per problem:

```json
{"digest":"sha256:...","problem":"mismatch","detail":"...","cached_only":false,"used_by":[{"source":"hosted_files.digest","repo":"files","name":"tools/app.tgz"}],"used_by_more":false}
```

| `problem` | Meaning |
|---|---|
| `mismatch` | the stored bytes are not the content the digest names: damage |
| `missing` | the store does not have the blob. As with a plain `gc check`, delete runs are blocked until a check of everything finds none missing |
| `unreadable` | the store returned an error twice, so nothing is known about the bytes: look at the disk, or at the S3 permissions |

`used_by` names at most ten users of the blob; `used_by_more` says there are
others. The exit status is 0 when every blob is sound, 1 when any is not or
the check could not finish (stderr says which), 2 for wrong usage.

**In the background:**

```yaml
gc:
  scrub:
    enabled: true
    interval: 720h              # from the start of one cycle to the next (default)
    bytes_per_second: 10485760  # 10 MiB/s (default); at least 1048576
```

One replica scrubs at a time (cluster lock `blob-scrub`). The position is in
the database, so a restart, or another replica, goes on from it; a blob being
read at that moment is read again from its start. It works whether or not
`gc.enabled` is set. The rate is a hard limit: 10 MiB/s is about 26 TB in 30
days. If a cycle takes longer than `interval`, the next starts at once and the
log says so; raise the rate.

Each damaged blob is logged once at error level with what uses it
(`gc: scrub: damaged blob`) and stays an open finding until it is sound or
nothing uses it. Open findings are read again a day after their last check, so
an alert ends within about a day of the repair, or at once after `gc check
-verify DIGEST`. At most 1000 findings are kept; further problems are counted,
not named. A missing blob found in the background does not block delete runs.
When ten blobs in a row are unreadable, the store is taken to be down: the
scrub records nothing, logs an error and tries again from there every minute.

**Cost.** On S3 a cycle is one `GetObject` request per referenced blob and the
transfer of all their bytes, and nothing else. Transfer within a region is
free on AWS; across regions, through a NAT gateway or to the internet it is
billed by the byte, and infrequent-access classes bill retrieval. A store of
5 TB in 2 million blobs is 2 million GETs and 5 TB of transfer per cycle: work
out what your provider charges for that before you choose `interval`. On a
filesystem it is disk reads. The credentials need no permission beyond
`s3:GetObject`; without `s3:ListBucket`, S3 answers 403 for a missing object and
it is reported as `unreadable`.

**Repairing a damaged blob.** The file is `sha256/<first two hex digits>/<hex>`
below the blob directory, the object that key below the prefix.

- **Restore it** from a filesystem snapshot or backup, or in a versioned bucket
  copy the last good version over it. This is always right, and for hosted
  content usually the only way.
- **`cached_only` is true:** delete the damaged file or object. The proxy
  fetches a missing artifact again, checked as the first time, when a client
  next asks. It does not do so while the damaged copy is there: until then
  each download of it fails. Where the upstream cannot be reached (an air-gapped
  installation) or no longer has the version, restore it instead.
- **A replicated repository:** delete the damaged file or object on the target,
  then run `stowhouse replication reseed -config FILE -apply REPO` there. A
  target can serve as the backup of its source: copy the file from the target's
  store to the source's.
- **Hosted content with no copy** can be published again from the original
  build. Keep the damaged file until then. On S3, delete the object before you
  publish: an upload of content whose object exists with the same size is
  skipped.

Then run `gc check -verify` with the digests.

## Offline bundles

A bundle moves hosted packages, images and the facts about them
(attestations, the promotions log, the proxy cache, runtime configuration
and the OSV snapshot) from a connected installation to an air-gapped one
in one signed file (ADR 0039). `stowhouse export` writes it, reading the
database and the blob store directly as `stowhouse gc` does, while the
replicas keep serving; `stowhouse bundle verify` checks one;
`stowhouse import` applies one to the air-gapped installation. The manifest's
`source.changes_seq` is the replication cursor of the export's snapshot
(see [Replication](#replication)).

**Signing key.** Bundles are signed with an Ed25519 key. Generate one on
the connected side and keep the private key where your other secrets
live:

```sh
openssl genpkey -algorithm ed25519 -out bundle.key      # PKCS#8 PEM
openssl pkey -in bundle.key -pubout -out bundle.pub     # copy this one to the air-gapped side
```

Export reads the private key from the environment variable you name with
`-signing-key-env`, never from a file or the command line, and never logs
it. Repeat the flag to sign with an old and a new key while the
air-gapped side moves its trusted keys over. A bundle without a signature
needs `-unsigned`, and the reader then needs `-allow-unsigned`.

**Keyless signing (Sigstore).** Instead of, or besides, a key, export can
sign the manifest with a Fulcio certificate and a Rekor entry for your
CI's or your own OIDC identity (ADR 0039, amendment of 2026-12-21). Put
an identity token in an environment variable and name it:

```sh
STOWHOUSE_OIDC_TOKEN="$(…)" stowhouse export -config FILE -out monthly.tar \
  -sigstore-token-env STOWHOUSE_OIDC_TOKEN [-fulcio-url URL] [-rekor-url URL]
```

Export needs the network to Fulcio and Rekor (the public-good instances
unless you name others) and nothing else; the token is never logged. The
air-gapped side names who may have signed, always explicitly, and checks
offline against its trusted root:

```sh
stowhouse bundle verify \
  -trusted-identity https://token.actions.githubusercontent.com=https://github.com/acme/mirror/.github/workflows/export.yml@refs/heads/main \
  [-trusted-identities identities.json] [-sigstore-trusted-root trusted_root.json] monthly.tar
```

`-trusted-identity` is `ISSUER=SUBJECT`, exact, repeatable;
`-trusted-identities` is a JSON list of `{"issuer" | "issuer_regex",
"subject" | "subject_regex"}` (an expression matches the whole value).
`stowhouse import` takes the same two flags and verifies against the
`supply_chain.sigstore` trusted root of its configuration; `bundle verify`
against `-sigstore-trusted-root` or the public-good root embedded in the
build. An air-gapped trusted root goes stale: a signature made under a
certificate authority or log key the root lacks is refused, so carry a
current `trusted_root.json` across (or also sign with a key while you
do). The signer is shown, and audited, as `sigstore:<subject> (<issuer>)`.
Builds older than this feature refuse a bundle with a keyless signature
(they do not know the algorithm), even if it also carries a key signature:
upgrade the air-gapped side first.

**Export.**

```sh
STOWHOUSE_BUNDLE_KEY="$(cat bundle.key)" \
stowhouse export -config FILE -out monthly.tar [-force] -signing-key-env STOWHOUSE_BUNDLE_KEY \
  [-repos npm-internal,images] [-include-config] [-include-cache] [-include-osv] [-skip-missing-cache] \
  [-since earlier.tar ...]
```

- `-repos` names repositories from the file or runtime ones; without it,
  every repository. Naming a group exports its members (a group holds
  nothing); the command prints what each group expanded to, and the
  manifest's selection lists the members. The bundle carries the selected repositories'
  hosted versions with their files, generic files, dist-tags, claims, OCI
  images (links, manifests with their referrers, tags), the promotions
  either side of which is selected, and the attestations and SBOMs (with
  their documents) of every version
  selected.
- `-include-config` adds every runtime repository, runtime rule and
  federation rule (never the configuration file, and never robot tokens:
  the air-gapped side mints its own).
- `-include-cache` adds the selected proxies' cached documents and
  artifacts. Cached documents keep their `fetched_at`, so set `max_stale`
  on the air-gapped proxies to at least your bundle cadence, or they stop
  serving them once stale.
- `-include-osv` adds the whole OSV snapshot of malicious packages. The
  vulnerability records of `osv.vulnerabilities` are not in a bundle: for
  those, point `osv.url` on the air-gapped side at a mirror of the exports.
  The KEV and EPSS feeds are not in it either: set `exploit_feeds.kev.url` and
  `exploit_feeds.epss.url` to copies of the two files.
- `-out FILE` writes a new temporary file beside `FILE` (mode 0600: a
  bundle may hold private packages), syncs it and moves it to `FILE` once
  complete, so a failed export never leaves a file that looks complete
  and two exports never write the same file. An existing `FILE` is
  refused unless you pass `-force`. On media without hard links (FAT and
  exFAT sticks, some SMB and NFS mounts) the final move is a rename after
  a fresh check. If the move fails, the complete bundle is kept under its
  temporary name, which the error prints. `-out -` streams to stdout (for
  `ssh`, `split`), and a failed stream ends without a manifest, which
  every reader refuses. Verify accepts at most 1 MiB of zero padding
  after the archive's end.
- Cached artifacts' upstream URLs are exported without their query,
  fragment and user information, so a presigned URL's token stays on the
  connected side.
- `-since earlier.tar` writes an **incremental bundle**: only the records
  that differ from those in `earlier.tar` (new ones, and ones whose line
  changed) and only the blobs `earlier.tar` did not carry. Repeat it for
  a chain (`-since full.tar -since week1.tar`): the smallest increment is
  made against the whole chain, and one against the latest alone is larger
  but correct. An OCI image and an OSV ecosystem that changed are written
  whole. The earlier file must come from this installation; it is read,
  not verified (it only says what to leave out), and its blob contents are
  skipped, so a large file is cheap to read, and about 100 bytes of
  memory per record it holds. The manifest lists the blobs the increment
  leaves to the target (`incremental.expected_blobs`), which `bundle
  verify` proves complete; builds older than this feature refuse an
  incremental bundle. Import the earlier bundles first, then the
  increment with `-on-conflict replace` (a moved tag or a newly deprecated
  version is a record the target holds differently, a conflict under the
  default `fail`). Deletions are never carried. `replication seed` refuses
  an incremental bundle: seed from a complete one.

Rows are read in one snapshot, so the bundle is consistent even while
clients publish. Each blob is pinned (as a write pins it, for
`gc.pin_ttl`) as soon as a row naming it is read, so garbage collection
cannot delete it before export copies it, even if the row is deleted
meanwhile. A blob already missing fails the export, naming it and the
row; `-skip-missing-cache` drops cache records whose blob is gone and
lists them instead. Hosted, OCI and attestation records are never
dropped. Pins are taken up to 500 digests per transaction and renewed
while the export runs, so a pin never lapses however long it takes.
Export holds about 100 bytes per blob in memory, plus one record part (at
most 64 MiB); there is no limit on the bundle's size.

**Database cost of an export.** The record pass is one read-only
REPEATABLE READ transaction. While it is open (minutes for a large
installation; it ends before the blobs are copied):

- It holds back the database's xmin horizon, so VACUUM cannot remove
  rows deleted or updated after the export began, in any table. On a
  busy database, run exports off-peak and watch
  `pg_stat_activity.backend_xmin` and table bloat during long ones.
- Each of its queries streams for as long as export takes to write the
  records it returns (and to pin their blobs), so `statement_timeout`
  bounds that whole time, not just the query. If the server's
  connection string sets a short `statement_timeout`, give export a
  configuration whose `storage.metadata` URL sets `statement_timeout=0`
  (or a bound longer than your largest export's record pass).
  `idle_in_transaction_session_timeout` does not fire: the session is
  never idle inside the transaction.
- It needs two connections at once: the snapshot's, and one for the
  pins, which commit on their own so garbage collection sees them while
  the snapshot is still open. Keep `max_conns` at 2 or more for the
  export command (the default is 16) and leave room for them in
  Postgres `max_connections`.
- Each pin batch holds up to 500 advisory locks in one transaction.
  Postgres sizes its lock table as `max_locks_per_transaction` (default
  64) × (`max_connections` + `max_prepared_transactions`). If you run
  several exports at once, raise `max_locks_per_transaction` so that
  500 × the number of concurrent exports fits beside the server's own
  locks.
- Pins are also renewed in the background (every eighth of
  `gc.pin_ttl`), so they stay alive while a stdout consumer stalls.

**Verify.**

```sh
stowhouse bundle verify -trusted-key bundle.pub monthly.tar     # or - for stdin
```

It reads the whole file and refuses, before anything trusts it, a bundle
whose layout, record parts, blob contents, manifest or signature do not
check out, whose records reference a blob it does not carry, whose OCI
tags or manifests name a manifest or blob link it does not carry, or
that has anything but zero padding after the end of the archive. A
bundle carrying a signature by a trusted key is accepted even if other
signatures in it fail (an old key's, for instance). Verify
needs no configuration or database, so it can run on the transfer
station. It prints the bundle id, source and signer and the record counts,
and exits 1 when it refuses.

**Import.**

```sh
stowhouse import -config FILE -trusted-key bundle.pub [-trusted-key old.pub] \
  [-on-conflict fail|skip|replace] [-skip-publish-policy] [-ignore-quota] \
  [-import-config [-import-federation]] [-map src=dst ...] monthly.tar
```

Import runs against the air-gapped installation's database and blob
store directly, as `stowhouse gc` does, while its replicas keep serving.
One import runs at a time across the cluster: a second one exits with
status 3. The file must be a regular, seekable file (copy a stream to
disk first).

1. **Verify.** The whole file is checked first, exactly as `bundle
   verify` does, and import also notes where each blob sits in the file
   (an index in a temporary file, 48 bytes per blob). Nothing is written
   if anything fails. Each record part read later is checked against
   the verified manifest again: a file changed after verification stops
   the import rather than applying what was not verified.
2. **Preflight.** Every repository the bundle names must exist in the
   target (in its file, among its runtime repositories, or in the
   bundle's own configuration records) with the same format: hosted
   records into a hosted repository, cache records into a proxy.
   Runtime repositories and rules from the bundle must validate merged
   with the target's file. Every file of a hosted version must lie where
   the target repository's format keeps the files of that version of
   that package (a Maven file in its coordinates' directory under a name
   starting with `<artifactId>-<version>`, an npm tarball, a PyPI file
   under `<project>/<version>/`, a `.deb` at its pool path, an `.rpm`
   under `Packages/` named for the package): a file elsewhere would be
   served as another package. Nothing is written if anything fails.
   A runtime repository is validated once more when it is written; if an
   admin changed the target in between and the bundle's no longer
   validates, the run fails there and can be run again.

   **Renaming (`-map src=dst`).** `-map` imports the records of the bundle's
   repository `src` into the target's repository `dst`, for a target whose
   repositories are named differently: it is repeatable, and each
   destination takes one source. Everything is judged and written as the
   target's `dst`: its policy, its quota, its names. The target's `dst` must
   exist with the type and format the records need, and `src` must be in the
   bundle; promotions are renamed on both ends. The preflight refuses
   (writing nothing) a bundle that carries runtime repositories, rules or
   federation rules, which name repositories inside their specifications:
   export those separately and import them without `-map`. `stowhouse
   replication seed` refuses a bundle imported with `-map`, since a seed's
   cursor belongs to the source's names; use `replication reseed`.

   **Incremental bundles.** The preflight checks that the target holds every
   blob an incremental bundle leaves out, and refuses (writing nothing)
   when it does not, naming some: import the earlier bundle first. The
   report says which bundle it builds on, and warns when this installation
   has no finished import of it.

   **Runtime configuration is opt-in.** Runtime rules and repositories
   decide what proxies fetch from and which rules judge, and federation
   rules let outside identities read and write. A bundle exported with
   `-include-config` is refused unless you pass `-import-config`, and if
   it carries federation rules, `-import-federation` too. Configuration
   from an unsigned bundle is never imported. Each rule or repository
   written is audited.
3. **Apply,** kind by kind (configuration first, then attestations and
   SBOMs, then names, versions, files, tags, images, promotions, cache,
   OSV), in batches of 500. Blobs the target already holds are not
   copied again.

**Conflicts.** A record identical to the target's row is skipped, so
importing the same bundle twice writes nothing. One that differs is
handled by `-on-conflict`:

- `fail` (default): the run stops before writing the batch and names the
  record and the fields that differ. Earlier batches stay; decide, then
  re-run.
- `skip`: the target keeps its row; the record is listed in the report,
  and the bundle's dist-tags naming a version the target kept as its own
  are left out (they meant the bundle's bytes).
- `replace`: the bundle's row wins (moved dist-tags and OCI tags, changed
  runtime repositories, redeployed versions).

Nothing is ever deleted: a row the target has and the bundle does not is
left alone.

**Policy and quota.** Hosted versions, generic files and OCI manifests
are judged by the target's own rules, as a client's publish would be
(promote-stage rules for hosted versions, publish-stage rules for
images), after the bundle's attestations and SBOMs are in place, so a
provenance rule sees them. A refused unit is handled like a conflict
the bundle loses: `fail` stops, `skip` and `replace` leave it out and
list it; an OCI index, referrer or tag naming a refused manifest, and a
dist-tag naming a refused version, are left out with it. A package
name's claim is imported only with a version of it: a claim whose every
version was refused is refused too. The claims of an oci image name and
of a generic file's path are the exception: they are imported as the source
holds them, also with nothing under the name, since that is what keeps a
deleted name internal
(a target of the previous release refuses such a bundle; see Upgrades).
When the target already claims the name, `-on-conflict replace` sets
the claim's writer and time to the bundle's, and `fail` and `skip` keep
the target's.
`-skip-publish-policy` imports
without judging, and `-ignore-quota` without the quota check; both are
recorded on the run and in the audit log. A hosted repository's
`quota.max_bytes` is checked per unit against its usage plus what the
batch has already admitted, and again in each write's own transaction,
so content published meanwhile still stops an import that no longer
fits; an OCI layer counts with its size, and a manifest whose layer was
refused is left out with it. A unit that such a write refuses gives the
room the batch had set aside for it back, so under `skip` and `replace`
the units of the same batch that fit without it are still imported, and
an index whose child was refused that way is left out with it.
`quota.namespaces` is checked the same way.
Attestations arrive without the source's verification result: the
target's provenance rules verify them against its own trusted root.

**Resuming.** Every run is recorded (`bundle_imports`: bundle id,
manifest digest, signer, options, progress, counts, state). If a run
stops (a crash, Ctrl-C, a database error), running the same command
again (same bundle, same flags) continues after the last batch it
committed; with other flags it starts over. Either way every record is
planned again and whatever is already there is found identical. Imported runtime repositories and
rules reach every replica within one poll, and their history shows the
change as `import` by `import:<bundle id>`.

**Clocks.** Imported versions keep their publish times and actors, cached
documents keep their `fetched_at` (set `max_stale` on the air-gapped
proxies to at least your bundle cadence), and an OCI tag is pushed at
the import. Retention counts everything imported as no older than the
import (`min_age`, `older_than`) and as used at the import
(`unused_for`), so the next retention run does not delete content that
only just arrived, however old it is on the connected side. The import
marks a batch's units before it writes them, so this also holds for a
retention run that works while the import does.

**Report.** Import prints, per kind, how many records were written, found
identical, in conflict, refused or resumed, then each conflict and
refusal, and exits 1 if it refused the bundle or stopped. The audit log
gets one `import` event for the run, one per version, file, image, tag,
name claim and configuration row written, and an `import_refuse` event
per refused unit.

## Replication

A hosted repository of any format can be mirrored into another
installation, an interval behind (or seconds, with notifications), for a
second region, a disaster-recovery
site or an edge that must keep serving when the link is down (ADR 0045).
The **target** pulls; the **source** keeps no state per target and needs
no route to it. A source that does have a route can tell its targets of
changes so that they pull at once
([Change notifications](#change-notifications), ADR 0143); what each
format carries is under
[What replication carries](#what-replication-carries).

Upgrade targets before their sources: a target on an older release can
refuse records its source's release added (see Upgrades for the ones
that do).

**On the source**, set `replication: {source: true}` at the top level of
the configuration file (without it the feed and blob endpoints answer
`404` and the installation records no changes) and give a credential the
`replicate` scope on the repository. Prefer workload identity (no stored
secret): a federation rule admitting the target's service account token,
for example

```yaml
auth:
  federation:
    - name: eu-replica
      issuer: https://kubernetes.eu.example.com        # the target cluster's --service-account-issuer
      audience: https://stowhouse.us.example.com
      jwks_file: /etc/stowhouse/eu-cluster-jwks.json   # kubectl get --raw /openid/v1/jwks, there
      claims: {sub: "system:serviceaccount:stowhouse:stowhouse"}
      repositories: [npm-internal, images]
      scopes: [replicate]
```

or a token with `scopes: [replicate]` in `auth.tokens`. `replicate` does
not imply `read` and `read` does not imply `replicate`: the feed returns
every stored version, including those the source's read-time rules
refuse to serve, so grant it to replicas only. A replicate token may have
no `paths`. Anonymous read never grants it. The UI's token form does not
offer it: grant it with a token or federation rule in the configuration
file, or with a robot token or federation rule made through the admin
API, which checks scopes as the file does.

The source records nothing until a target first reads its feed. That
first request turns the feed on and records every existing key once, in
batches of 1000 (one short transaction each); until it has finished the
feed answers `503` with `Retry-After` and the target retries next
interval. The feed also answers `503` when a long commit keeps it from
fixing its snapshot within two seconds: it gives up rather than make
every writer queue behind it. Expect a few seconds per hundred thousand versions, tags and
manifests.

**On the target**, a hosted repository of the same format with a
`replication` block (configuration file only, not a runtime
repository):

```yaml
- name: npm-internal
  format: npm
  type: hosted
  policy: [osv-malicious]                 # the target judges reads with its own rules
  replication:
    source_url: https://stowhouse.us.example.com   # https whenever a token is set (http only for a loopback host)
    source_repo: npm-internal             # default: this repository's name
    token_file: /var/run/secrets/stowhouse/replication/token   # re-read on every request
    # token_env: STOWHOUSE_REPLICATION_TOKEN                   # or a token in a variable
    interval: 30s                         # default 30s; a page that leaves it behind is followed at once
    page_size: 500                        # changes per request, at most 5000
    # skip_publish_policy: true           # admin switch: do not judge replicated versions at publish
```

- **Start with an empty repository.** The first pull starts from cursor
  0 and is sent the source's current state: every key the source holds,
  and no delete for anything else. A repository that already held
  content would keep whatever the source does not hold: what the source
  never had, and, once the source prunes tombstones
  (`tombstone_retention` below), what it deleted. So the puller **refuses
  a first pull into a repository that holds content**: nothing is
  applied, the round fails with
  `stowhouse_replication_errors_total{reason="not_empty"}` on every
  round, and the refusal is kept in `replication_state.last_error` (in a
  row with an empty `source_install_id`, which is no state: the next
  round checks again) and shown on the repository's page. It does not
  clear by itself. Either make the repository its source's copy in place
  (`stowhouse replication reseed`, "Re-seeding" below), or, for a
  repository imported from a bundle of the source, install the bundle's
  cursor (`stowhouse replication seed`, "Seeding from a bundle" below).
  A repository with no content, and one that already has a state, is
  never refused.
- The repository is read-only for clients: `hosted.deployment` defaults
  to `read_only` and may not be anything else, promotions into it are
  refused, and it may have no `retention` block (the source's retention
  arrives as deletes).
- Every replica of the target runs the loop; the cluster lock
  `replication:<repo>` lets one pull at a time.
- Replicated versions are written through the bundle import path (ADR
  0039): the target's promote- and publish-stage rules and quota judge
  each one unless `skip_publish_policy` is set, and reads are judged by
  the target's own rules, OSV snapshot and trusted root as always.
  Attestations and SBOMs travel with their versions.
- A version the target's rules or quota refuse (with the dist-tags that
  name it, and its name claim while no version of the name is admitted)
  is skipped, logged and audited, and replication carries on. The puller
  retries refused records every round, so a `min-age` rule admits a
  version once it is old enough; at most 1000 are kept
  (`stowhouse_replication_retry_records`,
  `stowhouse_replication_retry_dropped_total`), in the
  `replication_refusals` table with the cursor, so a restart or another
  replica carries on with them.
- A page is read up to about 50 MiB, a blob up to the size its record
  declares, and a response that stops for two minutes is abandoned. The
  source never sends a larger page: a single change that would need one
  (an image index with an enormous number of manifests) answers `500`
  with the change named, logs it and counts
  `stowhouse_replication_feed_too_large_total`; that repository's feed
  waits until the change is superseded.
- Each page is applied by bundle import's apply path in replace mode
  (`bundle.ApplyPage`): its deletes first, each through the same store
  delete as an unpublish, a tag or manifest delete or a claim release
  (a key the target does not hold is skipped), then its puts. Writes are
  audited as `import` and deletes as `hosted_delete`, with the actor
  `replication:<source_url>#<source_repo>`; refusals as `import_refuse`.
  A put of a version is the version as the source holds it: files the
  target holds under it that the source no longer lists (a SNAPSHOT build
  its retention trimmed, one file deleted there) are removed with the
  write, each audited as `hosted_delete`.
  A delete the target cannot apply because something of its own still
  refers to the key (a claim whose name still has versions there) is
  logged, counted (`stowhouse_replication_deletes_kept_total`) and
  skipped; a rising count means the target holds content its source no
  longer does.
- An SBOM is written only once its version or manifest is: an SBOM of a
  version the target refuses waits in the retry list with it. A manifest
  whose child the target does not hold is refused with its tag and
  retried.
- A refused record whose blob the source no longer serves (it was
  deleted there; the delete is on a later page) is kept in the retry list
  with the reason "not on the source (404)" and not applied, and the
  round carries on; once the delete arrives it is dropped. A blob of the
  new page that answers 404 still fails the round (`reason="blob"`), and
  the next round reads the current state.
- The target's state (its cursor into the source's feed, the source's
  installation id, the last success and error) is the `replication_state`
  table. If the source answers as another installation (`source_url` now
  points elsewhere, or the source started over on a new database) the loop
  stops for that repository and reports `source_changed`: re-seed it (see
  "Re-seeding" below). A source restored from a database backup keeps its
  installation id, so it is **not** reported: re-seed its targets yourself
  ("Backup and restore"). Deleting only the repository's row (`DELETE FROM
  replication_state WHERE repo = 'npm-internal'`) no longer starts a
  replica that holds content again from the beginning: its first pull is
  refused as `not_empty` (above), because it would replay the source's
  current state and be sent no delete for what it holds and the source
  does not. Only an empty replica starts over that way.

**Deletes.** Every removal on the source (unpublish, the admin API,
retention, a tag or manifest delete) reaches the target as a delete. The
feed keeps only the latest change of each key, so content deleted on the
source is never sent again, and the blob endpoint only serves blobs the
repository references now.

**Tombstones and the re-seed horizon.** The feed keeps the change of a
deleted key (a tombstone) so that every target learns of the delete. By
default it keeps them forever. Set `tombstone_retention` on the source
to prune them:

```yaml
replication:
  source: true
  tombstone_retention: 2160h   # 90 days; at least 24h; 0 or unset keeps them forever
```

- Every hour one replica of the source (cluster lock `replication-prune`)
  removes the tombstones last changed longer ago than the period, in
  batches of 1000, and counts them in
  `stowhouse_replication_tombstones_pruned_total`. The period is counted
  on the database's clock, which timed the changes, not the replica's: a
  host whose clock runs ahead prunes nothing early. A run reads each
  change of the feed once: it stores the sequence number it reached
  (table `replication_prune_state`, migration 0040) and carries on from
  there, so a live key is not probed again every hour. One run removes
  at most 20 batches (20000 tombstones, and examines at most 10000
  changes per batch); if work is left the next run may start half an
  hour later, so the first runs after the period is set work a backlog
  off over some hours. The row also holds the next-run time shared by
  all replicas: every run, one that removes nothing too, moves it to
  nine tenths of an interval after the run began, so together the
  replicas make one run an hour, however many they are. It records, per
  repository, the highest sequence number it removed: the **horizon**
  (table `repository_change_horizons`, header `Stowhouse-Feed-Horizon` on
  every page).
- Choose a period longer than any target may stay offline or stuck. A
  target whose cursor is at or above the horizon has applied every pruned
  delete and carries on. A target whose cursor is below it may have missed
  one: the feed answers `410` with `"code": "reseed_required"`
  (`stowhouse_replication_feed_reseed_required_total` on the source), and
  the target applies nothing, keeps its cursor and reports it in
  `replication_state.last_error` and
  `stowhouse_replication_errors_total{reason="reseed_required"}` on every
  round, rather than keep versions the source deleted. Waiting does not
  help: the target must be re-seeded.
- **The initial sync** of a pruned repository reads below the horizon:
  the target stores the horizon its first page reports
  (`replication_state.bootstrap_horizon`) before it applies that page and
  sends it with every later request (`?bootstrap=`). While the source's
  horizon is still that one, the feed serves it; if the source prunes
  again before the initial sync has passed the horizon, the target gets
  `reseed_required` and is re-seeded (below). An initial
  sync that takes longer than the pruner's hourly run can therefore need
  a second attempt on a source with many old deletes; a bundle seed avoids
  it.
- **Re-seeding.** A target that reports `reseed_required`,
  `source_changed` or `not_empty` is re-seeded in place, with the
  target's replicas running and serving:

  ```sh
  stowhouse replication reseed -config /etc/stowhouse/stowhouse.yaml npm-internal          # a dry run
  stowhouse replication reseed -config /etc/stowhouse/stowhouse.yaml -apply npm-internal
  ```

  Run it where `stowhouse import` runs: a host or pod with the target's
  configuration file, its database and blob store, the replication token
  and a route to the source. It takes the repository's cluster lock
  (`replication:<repo>`, waiting up to `-lock-wait`, default 30s, for a
  puller's round to end; exit status 3 if it does not get it), so the
  pullers skip their rounds while it works. It reads the source's whole
  feed from cursor 0. Without `-apply` it fetches no blob, writes nothing
  and lists the keys the target holds and the source does not (the first
  200; the count is exact): read that list before the real run, since a
  `source_url` that points at the wrong or an empty installation lists
  everything. With `-apply` it applies every page as a round does (same
  apply path, policy, quota and audit; blobs the target already holds are
  not fetched again), then deletes those keys, dependants first, each
  audited as `hosted_delete` by `replication:<source_url>#<source_repo>`,
  and only then stores the state: the cursor the feed was read up to, the
  source's installation and no error. The pullers carry on from there.
  Records the target's policy or quota refuses are stored for the puller
  to retry, as in a round; a version the target keeps loses the files the
  source no longer lists under it; attestations and SBOMs are never
  deleted. A re-seed that fails (the source unreachable, a blob missing,
  the source pruning again while its feed is read) has deleted nothing and
  stored no state: what it applied is the source's content, and it is run
  again. It holds the set of the source's keys in memory, about 100 bytes
  a key. `DELETE FROM replication_state` is no longer a way to re-seed: a
  replica that holds content and has no state is refused (`not_empty`).
- **Seeding from a bundle.** Import does not write `replication_state`,
  so a replica imported from a bundle and then started has content and no
  state, and its first pull is refused (`not_empty`). Install the
  bundle's cursor so that it replicates from the export on instead of
  reading the whole feed:

  ```sh
  stowhouse import -config /etc/stowhouse/stowhouse.yaml -trusted-key source.pub bundle.tar
  # bundle "0190...", signed by ..., run 12; ...
  stowhouse replication seed -config /etc/stowhouse/stowhouse.yaml npm-internal 0190...
  ```

  The command takes the bundle id the import report names, reads the
  manifest that import kept (verified when it was imported) and writes
  the state the `INSERT` of earlier releases wrote by hand
  (`source.install_id`, `source.changes_seq`, and the `source_url` and
  `source_repo` of the configuration file), under the repository's
  cluster lock. It refuses, writing nothing, unless the cursor is right
  for what the repository holds. Each refusal names its cause; when one
  applies, `stowhouse replication reseed` is always correct instead. The
  conditions:

  - **The bundle holds the source repository, under the target's name.**
    `source.changes_seq` is the installation's highest sequence number
    whatever the export selected, and import writes each repository
    under the name it has in the bundle: it does not rename. A bundle
    exported with `-repos` naming other repositories, or one whose
    repository is called something else than the target's, fills another
    repository or none, and the cursor would then move the empty replica
    past everything the source holds. The command refuses unless
    `selection.repos` is empty (every repository) or lists `source_repo`,
    the target repository's name equals `source_repo`, and the repository
    holds content.

  - **The source was already recording changes when the bundle was
    exported.** `source: true` only serves the endpoints; recording starts
    with the first successful feed request (see "On the source" above). A
    version exported before that and deleted before it leaves no change at
    all, so the target would keep it for good. Make one authenticated feed
    request first (the `curl` below; wait for `200`, not the `503` of the
    backfill), then export; export again any bundle made earlier. A
    manifest whose `source.changes_seq` is 0 was made before recording
    began: the command refuses it.
  - **The import left nothing out.** With `-on-conflict skip` or `replace`
    an import succeeds while leaving out what the target's policy or quota
    refused, and skipped conflicts keep the target's own row. Those are
    not in `replication_refusals`, so the puller never retries them, and
    the cursor would move past them for good. The command refuses unless
    the last import of the bundle on this installation finished (`done`)
    and counted no refusal and no conflict in any kind (the counts are the
    whole bundle's, so a refusal in another repository of the same bundle
    refuses too); fix the cause and import again, or re-seed in place.
  - **The repository has not started replicating.** A state the puller
    wrote is replaced only by a re-seed.

  One condition the command cannot check: **the repository held nothing
  before the import.** Import deletes nothing, so content from before it
  stays; import into an empty repository, or re-seed in place instead.

  A cursor exported after the source's last prune is never below a
  horizon. One exported **before** a prune may be: the target gets
  `reseed_required` on its first round and nothing is applied; re-seed it
  in place.
- **Turn pruning on only after the whole source and every target run
  this release.** A target of the previous release never sends
  `bootstrap` and stores no bootstrap horizon: its initial sync of a
  pruned repository is refused on the second page, which it reports as
  `reason="fetch"`, not `reseed_required` (the alert below does not
  fire), and never gets further; and it has no stored first-page state to
  resume from after a crash. The source names it: a request with a cursor
  below the horizon and no `bootstrap` can only come from such a target,
  so the `410` answer starts with "upgrade this replication target, then
  re-seed it" (the old target keeps that text in its log and
  `replication_state.last_error`), the source logs a warning with the
  repository and the remote address, and counts
  `stowhouse_replication_feed_old_target_total`. Alert on that counter on
  the source. So upgrade every replica of every target
  before setting `tombstone_retention` on the source, and do not roll a
  target back afterwards: a rolled-back target that is still in its
  initial sync stalls the same way, until it is upgraded again. On the
  source, the
  horizon is checked by the replica that serves the feed request. During
  a rolling upgrade of the source, a replica of the previous release
  serves any cursor; if pruning had already begun, a stale target reaching
  it would move past a pruned delete and keep the content. The pruner
  therefore waits for them: on every run, before it removes anything, it
  lists the stowhouse sessions connected to the database whose
  `application_name` lacks the `/hz1/ret1/gc-guard` suffix (a server or a
  command of a release without the horizon check), and while there is one
  it prunes nothing, logs `a stowhouse release that does not check the
  re-seed horizon is connected to the database` with their names every
  hour and sets `stowhouse_replication_prune_blocked` to 1. Pruning starts
  by itself on the first run after the last of them disconnects. The gate
  sees sessions, not intentions: a replica of the previous release started
  **after** pruning began (a rollback) serves any cursor again. So still upgrade
  every source replica first and set `tombstone_retention` in a later
  rollout; the previous release refuses to start with the key, so a
  rollback after pruning began means removing the key and accepting that
  targets behind the horizon at that moment are no longer refused: check
  `replication_state.cursor` on the targets against
  `repository_change_horizons` first.
- Shortening the period takes effect at the next run; pruning cannot be
  undone, and a horizon never moves back.

**Through a relay the target does not trust.** TLS and the token protect
the feed while the target's connection ends at the source. When
something else ends it (a gateway or reverse proxy another party runs, a
TLS-inspecting proxy at a boundary), that relay could change a page, hold
back deletes or answer with an older page. Signed pages close that (ADR
0058):

```sh
openssl genpkey -algorithm ed25519 -out feed-signing.key      # stays on the source
openssl pkey -in feed-signing.key -pubout -out feed-signing.pub   # goes to the targets
```

```yaml
# source
replication:
  source: true
  signing_key_envs: [STOWHOUSE_FEED_SIGNING_KEY]   # variables holding PKCS#8 PEM Ed25519 keys; at most 8

# target
- name: npm-internal
  format: npm
  type: hosted
  replication:
    source_url: https://relay.partner.example/stowhouse
    trusted_keys: [/etc/stowhouse/feed-signing.pub]   # PKIX PEM files; at most 8; read at start
```

- The source adds `Stowhouse-Feed-Signature` to every page: Ed25519
  signatures, one per key, over a statement of the request it received
  (repository, `after`, `limit`, `bootstrap`, `nonce`), the page's install
  id, next cursor, head and horizon, and the SHA-256 of the body. It logs
  the key ids once at start, never the keys. A variable that is unset or
  holds no key stops the server at start. The keys are of the kind
  `stowhouse export -signing-key-env` takes, and one key may serve both.
- A target with `trusted_keys` sends a fresh `nonce` with every feed
  request and applies a page only when one of its keys signed a statement
  with that nonce, that cursor and that body. It takes the install id and
  the cursors from the statement, not from the headers. Anything else (no
  signature, a key it does not trust, a changed body, an earlier answer
  sent again, an answer to another cursor) fails the round with
  `stowhouse_replication_errors_total{reason="signature"}` and the cause
  in `replication_state.last_error`; nothing is applied and the cursor
  stays. A missing or unreadable key file stops the server at start.
- Blobs need no signature: the target stores a blob only under a digest a
  signed page names, and checks it.
- **Order.** Give every replica of the source the key first, then set
  `trusted_keys` on the targets: a source replica without the key answers
  unsigned pages, which a verifying target refuses. A target without
  `trusted_keys` ignores the signature, so signing on the source breaks no
  target, of this release or an earlier one.
- **Rotation.** Add the new variable beside the old in
  `signing_key_envs` and roll the source (pages now carry both
  signatures); replace or extend `trusted_keys` on the targets and roll
  them; remove the old variable from the source.
- **What the relay must do:** pass on the query string and the
  `Stowhouse-Feed-Signature` response header, and leave the body's bytes
  alone. It cannot store pages and deliver them later, since each answer
  is for one request; for a link that only carries files, use a bundle
  (`stowhouse export`), which is signed as a whole.
- **What signing does not give.** The relay still reads every record and
  blob, and it sees the credential the target sends: use one that grants
  `replicate` on the relayed repositories only (it grants no write). The
  relay can still fail any round, which shows as lag. Error answers are
  not signed: all of them make the target apply nothing. One asks for
  action, `reseed_required`; on a verifying target its message says the
  answer was not signed, so check the source's
  `stowhouse_replication_feed_reseed_required_total` or its horizon before
  emptying a replica.

**Downloads by replicas are not use.** The feed and blob endpoints record
no access on the source, so `unused_for` retention on the source sees only
its own clients. If clients use the target instead, either do not set
`unused_for` on the source, or carry the target's downloads back:

```yaml
# on the source
replication: {source: true, accept_access: true}   # both need access.enabled
# on the target, in the repository
replication: {source_url: ..., source_repo: ..., report_access: true}
```

After each round the target sends the last download time of each version,
file or manifest its clients fetched since its previous report
(`stowhouse_replication_access_reported_total` on the source,
`stowhouse_replication_access_sent_total` and
`stowhouse_replication_access_errors_total` on the target; a failed
report never fails the round). The source records only what the
repository holds and never a time in the future, and the `replicate`
scope on the repository then also lets the holder move last-access times
forward. Off by default.

**Endpoints**, for debugging with a replicate credential:

```sh
printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -H @- \
  'https://stowhouse.us.example.com/api/v1/replication/npm-internal/feed?after=0&limit=10'
# headers Stowhouse-Install-Id, Stowhouse-Feed-Next, Stowhouse-Feed-Head; a body of NDJSON record lines
# and, from a source that signs, Stowhouse-Feed-Signature: base64 -d shows the statement (base64 again) and its signatures
printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -H @- -o blob \
  'https://stowhouse.us.example.com/api/v1/blobs/sha256:<hex>?repo=npm-internal'
```

**Postgres.** Migration 0030 adds `repository_change_horizons` (one row
per pruned repository; no lock on any other table). Migration 0040 adds
an index on `repository_changes (seq)` (one more index entry per change)
and the one-row `replication_prune_state`. The pruner's statement reads
the feed above the stored position, at most 10000 changes a batch, 20
batches a run and one run an hour across all replicas, and takes no feed lock: writers
and feed requests do not wait for it. Migration 0022 adds the feed's table and triggers. Creating
the triggers takes a `SHARE ROW EXCLUSIVE` lock on each hosted and OCI
table for the migration's transaction (writes wait for it, reads do
not); the migration writes no rows, so it takes moments whatever the
data. On an installation that is not a source the triggers record
nothing: each changed row costs a deferred trigger call at commit that
takes a shared advisory lock and reads a one-row table. On a source each
changed row also writes its key's row in `repository_changes`
(`stowhouse_replication_feed_keys` shows the table's size: one row per
key ever written, deleted keys included until `tombstone_retention`
prunes them). Writers share the lock and
never wait for each other; a feed request or an export takes it
exclusively for one statement while it fixes its snapshot, so commits in
flight at that moment wait for it, and it waits for them.

**In the UI**, the page of a replica (`/ui/repositories/<name>`) has a
Replication section: its source, whether it is replicating, its cursor,
the last success, the number of refused records, and for
`reseed_required`, `not_empty` and `source_changed` what happened and the
command that fixes it; the last error's text, which quotes the source, is
shown to admins only. On a source, the page of each hosted repository
shows whether tombstones are pruned and the repository's re-seed horizon
with the time it last moved.

**Alerts:** `stowhouse_replication_lag_seconds` above a few intervals;
any `stowhouse_replication_errors_total{reason="source_changed"}`,
`{reason="reseed_required"}` or `{reason="not_empty"}` (none clears by
itself) and `{reason="signature"}` on a target with `trusted_keys` (a relay
changing or replaying pages, a source replica without its signing key, or a
key the target does not trust); on a source, any `stowhouse_replication_feed_old_target_total`
and a `stowhouse_replication_prune_blocked` that stays 1 after a rollout
has finished; a
steady rise of `stowhouse_replication_errors_total`; any
`stowhouse_replication_retry_dropped_total`.

### Change notifications

Without anything more a target learns of a change at its next `interval`.
With change notifications (ADR 0143, off by default) the source tells the
target that there is news and the target pulls at once: a publish is on the
mirror in about the time one pull takes. **The target still pulls.** A
notification says "the feed of repository R has reached position N" and
nothing else; no package content, metadata or name travels in it, and what
the target applies is what the source's feed answers to the target's own
credential, judged by the target's rules as before. A notification that is
lost, late, repeated or forged therefore costs time, or one cursor read,
and never changes what a target holds; the `interval` stays the safety net
and can be made long.

**On the source**, list the targets beside `source: true`:

```yaml
replication:
  source: true
  notify:
    - name: eu                                # for logs, metrics and the UI
      url: https://stowhouse.eu.example.com   # the target's base URL
      repositories: [npm-internal, images]    # this installation's names
      secret_env: STOWHOUSE_REPLICATION_NOTIFY_SECRET   # or secret_file
      # allow_private_addresses: false
      # timeout: 10s          # of one notification; 1s to 1m
      # check_interval: 5s    # 1s to 10m, see below
```

**On the target**, give each replicated repository the same secret:

```yaml
repositories:
  - name: npm-mirror
    format: npm
    type: hosted
    replication:
      source_url: https://stowhouse.us.example.com
      source_repo: npm-internal
      token_file: /var/run/secrets/stowhouse/replication/token
      interval: 15m
      notify_secret_env: STOWHOUSE_REPLICATION_NOTIFY_SECRET   # or notify_secret_file
```

With a secret on at least one repository the target serves
`POST /api/v1/replication/notify`. The source keeps no state about its
targets: the list is in the file, and each replica remembers in memory what
it last told each one. Both keys are in the configuration file only.

**The secret** is one you generate (`openssl rand -base64 32`), at least 24
bytes, or `whsec_` followed by base64 as a webhook's; it is never written
into the file, only the name of a variable or a file (the file is read for
every notification, so rotating it needs no restart on the target). A
notification is signed as a webhook is (HMAC-SHA256 over an id, the time
and the body, the Standard Webhooks headers). The target answers `401`
with one message to a notification that is unsigned, signed with another
secret, more than five minutes old, or that names a repository it does not
replicate, so the endpoint does not tell an outsider which repositories
exist. Give each target, or each repository, a secret of its own if one
target must not be able to make another pull. To rotate, set the new secret
on the target and then on the source; notifications in between are refused
and the interval carries the changes.

**What a forged or replayed notification can do** is make the target ask
its source for the feed once. A notification whose position the target has
reached is answered `current` and starts nothing, so replaying one is a
cursor read. The endpoint takes no token and is outside
`server.rate_limits`, as the feed is: a refused notification costs the
target reading at most 4 KiB and one HMAC, before any database access, and
one log line.

**The outbound call** from the source goes only to the URL in the file,
follows no redirect, and is refused when the name resolves to a loopback,
private, link-local or metadata address, as a webhook's is; set
`allow_private_addresses: true` for a target inside your network (in the
same cluster, or over a private link). It needs a route from the source to
the target, which pull replication alone does not: where the source cannot
reach the target, leave notifications off.

**Bursts and replicas.** A burst of publishes is told of once: the source
waits 100 ms after a change and sends the newest position, and the target
keeps one pending notification per repository. Each source replica runs a
notifier. The replica that served a package client's publish or delete
tells the targets at once; the others notice the new position at their
`check_interval` and tell again, which a target that has pulled answers
with `current`. A change that did not come through a repository's own
routes (the admin API or the UI, a promotion, retention, a restore from the
trash) is noticed at `check_interval` too, so it is told of within that
time. A target that runs
several replicas receives the notification on one of them; that one pulls,
or, when another replica holds the repository's lock (its round may have
asked the source before the change), waits and looks again until the
cursor is there. A notified pull that fails is tried again at a growing
distance (up to 30 s apart) for at most one `interval`. A target that
cannot be reached is tried again after `check_interval`, then at doubling
distances up to five minutes, and logged once per outage. A source replica
that starts tells every target its current positions once, so a
notification lost to a restart is made good.

**Replicate now.** `POST /api/v1/replication/push` on the source (admin
scope) notifies the targets whether or not they were told before, and
answers with each target's cursor:

```sh
stowhouse replication push -wait 30s npm-internal
# eu  npm-internal  head 4182  caught up: npm-mirror at 4182 (current)
```

Without a repository it tells of every repository in `replication.notify`.
`-wait` asks again until every target has applied the feed up to that
position and exits 1 if one has not (or could not be told), which a release
pipeline can gate on. The body is `{"repositories": [...], "wait_seconds":
N}` with at most 20 seconds a request; the command makes several requests
for a longer wait. A target that is down is a result with an `error`, not a
failed request. Nothing but positions is sent here either: this is a
convenience over the pull, not a push of content.

**Lag.** `GET /api/v1/replication/status` (read scope; `stowhouse
replication status`) lists, on a target, each replicated repository with
its cursor, the source's head when it last asked, how many changes it was
behind, `caught_up_at` (when a round last left it with everything the
source's feed had) and `lag_seconds` since then, and on a source the
targets it notifies. The values come from the row each round stores, so
every replica answers the same, where `stowhouse_replication_lag_seconds`
is each replica's own view. The repository's page in the UI shows the same
under Replication ("Lag", "Pulls"), and a source's page whom it notifies.
The last error's text is shown to admins only.

Metrics: on a target `stowhouse_replication_notifications_received_total`
(`repo`, `result`: `pulling`, `current`, `ignored`),
`stowhouse_replication_notifications_rejected_total` (`reason`:
`malformed`, `too_large`, `unknown_repository`, `unsigned`, `signature`,
`stale`, `secret`), and the histograms
`stowhouse_replication_notified_pull_seconds` (from a notification's
arrival to the target holding that position) and
`stowhouse_replication_propagation_seconds` (from the source recording the
change to the target holding it; it includes the difference of the two
clocks); on a source `stowhouse_replication_notifications_sent_total`
(`target`, `result`: `delivered`, `failed`, `blocked`). Alert on a steady
`failed` or `blocked` on a source, and on `signature` or `secret` on a
target (the two sides hold different secrets, or the target cannot read
its own); `unknown_repository` and `unsigned` from outside are noise.

### What replication carries

Every hosted format replicates. The feed and the applier work on the
tables all hosted formats share (names, versions, files, dist-tags) and on
the OCI tables, and every format generates what its clients read (indexes,
metadata documents) from them, so a target serves a replicated repository
as it serves one published to directly.

| Format | Carried | Generated on the target |
|---|---|---|
| npm | versions, tarballs, dist-tags, attestations | packuments |
| PyPI | releases, files, attestations | simple index pages |
| Go | module versions and their files | version lists |
| Cargo | crates | the sparse index |
| generic | files and their custom properties | listings |
| OCI | manifests, blobs, tags, attached attestations and SBOMs | tag lists |
| Maven | release and SNAPSHOT files (poms, jars, classifiers) | `maven-metadata.xml` of artifacts and of SNAPSHOT versions, checksums |
| apt | `.deb` files with their distribution and component | `Packages`, `Release`, `InRelease`, `Release.gpg`, by-hash |
| rpm | `.rpm` files, uploaded `updateinfo` and `comps` | `repodata/` and `repomd.xml.asc` |
| apk | `.apk` files by architecture | `APKINDEX.tar.gz` and its signature |
| pub | archives with their pubspecs | the lists of versions |
| Swift | source archives with their manifests, metadata and signatures | the lists of releases |
| Ansible | collection tarballs with what their `MANIFEST.json` says | the collection and version documents |
| CRAN | package files with what their `DESCRIPTION` says | `PACKAGES` and `PACKAGES.gz` |
| NuGet | `.nupkg` files | the registration and flat container documents |
| Helm | charts and `.prov` files | `index.yaml` |
| conda | packages by subdir | `repodata.json` |
| RubyGems | gems | `versions`, `info/` |
| Composer | dist archives | `packages.json`, `p2/` metadata (with the target's own dist URLs) |
| Conan | the files of recipe revisions and of their binaries | `latest`, search |
| Terraform | provider archives, module archives | version lists, download documents, `SHA256SUMS` and its signature |

Each row has a test that publishes on a source and fetches from a target
through the format's protocol (`TestReplicationFormats` and the older
replication tests in `test/e2e`), with `mvn`, `gem`, `composer`, `conan`,
`npm`, `uv`, `cargo`, `go`, `crane` and `apt-get` where the test machine
has them.

**Signed indexes are the target's own.** apt, rpm, apk and Terraform sign
what they generate. A target generates and signs with **its own key**
(`apt.signing_key_env`, `rpm.signing_key_env`, `apk.signing_key`,
`terraform.signing_key_env` on the target); the source's signatures are not
mirrored, and a target without a key serves unsigned indexes as any hosted
repository without one does. The reasons: the index is derived data that
the target builds from what *it* holds, which can differ from the source's
(a version its policy refuses, a record still on the retry list, a page not
yet applied), so the source's signature would cover an index the target
does not serve; and mirroring would need the source's private key on every
mirror, or byte-identical index generation across releases for ever.
Clients of a mirror therefore trust the mirror's public key
(`…/repository/<name>/…` serves it as for any hosted repository). To give
all sites one key, configure the same key on each: that is your decision
about where the private key lives, not something replication does. What is
signed *inside* a package (an rpm's or apk's own signature, a Helm `.prov`,
npm and PyPI provenance, cosign signatures of an image) is content and
arrives unchanged.

**Not carried**, on purpose: credentials, tokens (robot and personal),
users, groups, roles and role bindings, sessions, workload identity rules
and signing keys, in any form; each installation decides who may read its
mirror. Also not: the trash (a delete the feed brings is final on the
target, and a target has no trash of its own), scan findings and SBOMs
generated by content inspection (the target makes its own from the same
content), approvals, quotas, the audit log, download counts (except
`report_access`), and build records and releases (ADR 0112, 0127). A
release's *content* does reach the mirror when the repositories it was
promoted into are replicated, since a promotion is an ordinary publish
there; the release record, its manifest and signature stay on the source,
where `stowhouse release manifest` saves them for `stowhouse release
verify` anywhere. Replication is one-way: a replicated repository is
read-only, and two installations that both accept publishes to the same
repository ("federated" repositories) are not supported (ADR 0143 says
what a correct design would need).

### Taking over the runtime configuration

A target can also take over what admins created at the source through the API and
the UI: runtime policy rules, proxy repositories and group repositories (ADR 0125).
It asks for all of it every `interval`, creates, changes and deletes its own copies,
and never writes to the source.

```yaml
# source
replication: {source: true, serve_config: true}
auth:
  tokens:
    - {name: eu-replica, sha256: "...", repositories: ["*"], scopes: [replicate]}
```

```yaml
# target
runtime_repositories: {enabled: true}
replication:
  config:
    source_url: https://stowhouse.us.example.com
    token_env: STOWHOUSE_SOURCE_TOKEN        # or token_file
    trusted_keys: [/etc/stowhouse/feed-signing.pub]   # when the source signs
    interval: 1m
    rules: ["*"]
    repositories: ["npm-*", "all"]
    required_policy: [osv-malicious, min-age]
    upstream_hosts: [registry.npmjs.org]
    allow: []
```

`replicate` on `"*"` also reads the content of every hosted repository, so treat this
credential like one for a backup.

**What is not taken:** users, passwords, second factors, tokens, sessions and keys
never leave the source. Workload identity rules, role bindings, approvals, held names
and VEX documents are not replicated either: set them up at each site. The answer
does hold the names of credentials, signing keys and environment variables, and
upstream URLs. The names of the people who made an object stay at the source.

**What the target decides:**

- `rules` and `repositories` are name patterns, and nothing is taken by default.
- `upstream_hosts` are the only hosts a repository taken over may fetch from, its
  artifact, token and checksum database hosts included.
- `required_policy` names rules of the target's file that come before the source's
  in every proxy taken over. The source cannot remove or weaken them. A rule you add
  here reaches the copies you already have with the next round that succeeds.
  Everything else about the policy is the source's to change, so list what you rely
  on. Where a policy of the source names a rule that your file has too, yours applies.
- `allow` lets a repository do more: `anonymous_read` (open itself),
  `dry_run` (refuse nothing), `credentials` (name a credential of the target, to be
  sent to any of `upstream_hosts` that the credential's own host list has),
  `signing_keys` (sign with a key of the target), `unverified` (use http, or turn off
  a check of the upstream's data).
- A repository that sets no `anonymous_read` follows `auth.anonymous_read` of the
  target, not of the source.
- A token of the target for `"*"` covers the repositories taken over.
- An `oci` proxy with `redirect_downloads` redirects to the target's own object
  store, so it needs [`signed_urls`](#downloads-from-the-object-store) in the
  target's file. Without them it is refused as `invalid`.

**Refusals.** An object that is refused does not stop the others, and a refused change
leaves the version that was let in before, also after you made `allow` stricter. They
are in `GET /api/v1/replication/config/status`, on the settings page (**Usage &
export**) and in `stowhouse_replication_config_refused{reason}`:

| Reason | What it means | What to do |
|---|---|---|
| `file` | The target's configuration file has the name | Nothing, or remove it from the file |
| `local` | An admin made it at the target | Delete it there to take the source's |
| `hosted` | A hosted repository | Declare it in the target's file with a `replication` block. One that the file mirrors from this source under the same name is not reported |
| `not_allowed` | `upstream_hosts` or `allow` does not let it in | Add what the message names, if you want it |
| `member` | A group has a member that does not come from the source | List the member's name in `repositories` too |
| `invalid` | It does not validate here: a rule, credential or key is missing, the upstream is on a private address, or this release does not know a setting | See the message |
| `in_use` | The source changed or deleted it, and a repository or group made at the target uses it | Change what uses it |

**At the target, a copy is read-only** (`409`, `read_only`) and shown as `replicated`.
If the source deletes a repository, the copy goes too, with the role bindings on it.
To keep a copy, or to run the target on its own when the source is lost, take its
name out of the patterns (or remove `replication.config`) and restart: from then on it
is an ordinary runtime object.

A copy is not passed on: a third site takes it from the first.

**When a round fails** nothing is applied, or, if it failed while writing, the rest
is done by the next one. The status and the log have the error, and
`stowhouse_replication_config_errors_total{reason}` counts it:

- `fetch`: the source cannot be reached, refuses the credential, or does not serve its
  configuration.
- `decode`: the answer is not whole, or from a newer release. `signature`: it is not
  signed by one of `trusted_keys`.
- `source_changed` and `rolled_back`: another installation answers, or the source was
  restored from an older backup. Neither clears by itself. If it is meant, let the
  target start again, which deletes no copy that the source still has:

  ```sql
  DELETE FROM config_replication;
  ```

**Audit:** every change is an `import` event and every new refusal an `import_refuse`
event, by `replication:config:<source_url>`, with the ecosystem `runtime` and the name
`rule/<name>` or `repository/<name>`. The change is also in the object's history.

**Alerts:** `stowhouse_replication_config_last_success_timestamp_seconds` older than a
few intervals; any `source_changed`, `rolled_back` or `signature` error;
`stowhouse_replication_config_refused` above 0 for a reason you do not expect. Only
the replica that did the last round updates the first and the last of these: take the
maximum of the first, and look at the status for the refusals.

## Retention policies

Retention deletes what a repository's `retention:` block selects: old
versions of hosted npm and PyPI packages, files of a hosted generic
repository, cached versions a proxy has not served for a while, and OCI
tags and the manifests no kept tag reaches (ADR 0040). It deletes metadata
rows only. The bytes stay in the blob store until garbage collection
(above) finds them unreferenced and deletes them after `gc.sweep_delay`.
With the [trash can](#trash-can) on for a hosted repository, what retention
deletes there goes to the trash and one request restores it. Without it, a
mistaken retention delete can still be undone by re-publishing,
re-promoting or restoring the rows within that window. Retention is **off
by default**, and when on it is a **dry run** until you choose delete mode.

**What can be selected.** Every criterion set in a block must agree before
a unit is deleted; any protection keeps it.

| Repository | Unit | Criteria |
| --- | --- | --- |
| hosted npm, PyPI | a version and its files | `keep_last` (newest N by publish time, or by version with `order: version`), `older_than`, `unused_for` (at least 7d) |
| hosted Go, Cargo, Helm, terraform, composer, pub, swift, ansible, cran (a binary package is a version of its own), conan (a version is a recipe revision with its binaries), NuGet, conda, RubyGems, apk (a version of the last three is one build for one platform, so `keep_last` counts those of all platforms together) | a version and its files | `keep_last` (newest N by publish time), `older_than`, `unused_for` (at least 7d) |
| hosted generic | a file | `keep_last` (newest N per directory), `older_than`, `unused_for` (at least 7d) |
| hosted Maven | a version and its files; with `keep_snapshot_builds`, also a timestamped build of a SNAPSHOT version | `keep_last` (newest N by first deploy), `older_than`, `unused_for` (at least 7d); `keep_snapshot_builds` (newest N builds per SNAPSHOT version, N at most 100) |
| hosted OCI | a tag, then an unreachable manifest | `keep_last_tags`, `untagged_after` |
| proxy (any format) | a cached version and its files | `unused_for` (at least 24h) |

Always kept: anything younger than `retention.min_age` (default 24h, at
least 1h); the newest version of each package. Kept by default:
dist-tagged npm versions (`protect.dist_tags: all`, or a list), the version
npm resolves as latest when no `latest` tag exists, and versions promoted
into the repository (`protect.promoted: true`); a promoted version's age
counts from its promotion, and so does a promoted generic file's, which is not
protected otherwise. Also: `protect.packages` patterns, exact `protect.versions`,
`protect.builds: N` (below), OCI `protect.tags` and `protect.digests`, and every tag matching
the repository's `oci.immutable_tags`. `packages:` limits a block to the
packages it names, and `versions:` (below) to versions. A group has no block: its members' blocks apply.

**Builds.** On a hosted repository, `protect.builds: N` (at most 1000) keeps
what the last N [recorded builds](#build-records) of every build name published
to it: versions, files of a generic repository, images by digest and the tags
that name these.

```yaml
    retention: {keep_last: 1, older_than: 30d, protect: {builds: 10}}
```

deletes what is older than 30 days and in none of the last ten builds of any
name, except the newest version of each package. The last N are counted among
the builds that recorded something in this repository. A version that no build
recorded is not protected by it, and neither is one whose record was deleted. It
does not keep single timestamped builds of a SNAPSHOT from
`keep_snapshot_builds`.

**Order.** On hosted npm and PyPI, `order: version` ranks a package's
versions by Semantic Versioning (npm) or PEP 440 (PyPI) instead of by
publish time, for `keep_last` and for the newest version that is always
kept: `keep_last: 5, order: version` keeps the five highest versions, and a
backport `1.4.9` published after `2.0.0` ranks below it. A version that
does not parse ranks below every one that does; versions that compare
equal (`1.0.0+a`, `1.0.0+b`) rank by publish time. The default,
`order: publish`, is what "the last 20 CI builds" means.

**Release type.** On hosted npm, PyPI, Go, Cargo, Helm and Maven,
`release_type: prerelease` limits a block to pre-releases, and
`release_type: release` to releases. The versions of the other type are kept,
and `keep_last` does not count them:

```yaml
    retention: {release_type: prerelease, keep_last: 3, older_than: 30d}
```

deletes a pre-release that is older than 30 days and not among the package's
newest three pre-releases, and never deletes a release. Without `keep_last`
the newest version of the type is kept. `release_type` narrows the other
criteria and is none by itself: a block needs `keep_last`, `older_than` or
`unused_for` with it.

| Format | Pre-release | Neither, so always kept |
| --- | --- | --- |
| npm, Go, Cargo, Helm | a Semantic Versioning pre-release (`1.0.0-rc.1`), Go pseudo-versions included | a version that does not parse |
| PyPI | a PEP 440 pre-release or development release (`1.0a1`, `1.0rc1`, `1.0.dev3`); `1.0.post1` is a release | a version that does not parse |
| Maven | a SNAPSHOT, or an alpha, beta, milestone (`M1`) or rc (`CR1`) qualifier | a version with a qualifier Maven does not define (`33.0-jre`, `1.0-dev`, `1.0-jdk8-rc1`), or with a commit hash or build number (`1.4.2-3b9d1f0`, `2.3.0-b170127`) |

Every other version is a release. A version that is neither is kept under
both values and never counts toward `keep_last`; `stowhouse retention
explain` says so as the `reason` of the kept version. All protections apply
as without the key. A repository has one block, so pre-releases and releases
cannot have different rules in the same repository. A SNAPSHOT version's age
counts from its first deploy, so with `older_than` alone a SNAPSHOT that is
still being deployed can go: add `unused_for`, or trim its builds instead.
`release_type: prerelease` can be combined with `keep_snapshot_builds`
(below), which then works as without it; `release_type: release` cannot, since
the builds of a SNAPSHOT are pre-releases. OCI, generic, apt, rpm and apk
repositories and proxies refuse the key.

**Version patterns.** On every hosted format but generic, `versions` limits a
block to the versions that match one of its patterns, on OCI to the tags. The
others are kept, and `keep_last` (OCI: `keep_last_tags`) does not count them:

```yaml
    retention: {versions: ["*-nightly*", "*-dev"], keep_last: 3, older_than: 14d}
```

deletes a nightly or `-dev` version that is older than 14 days and not among
the package's newest three such versions, and no other version. The patterns of
one block count together. Without `keep_last` the newest matching version is
kept. `versions` only narrows: a block needs a criterion with it, on OCI
`keep_last_tags`. With `packages` and `release_type` a version must pass all of
them. All protections apply as without the key, and `explain` gives the reason
for a version that is left out.

A pattern is one of `packages`: `*`, `?` and `[...]` match within a `/` segment,
and `**` is a whole segment that spans several. It must match the whole version,
as the web UI and `explain` show it, in the same case:

| Format | What a pattern is compared with |
| --- | --- |
| npm, Go, Cargo, Helm, NuGet, Maven, terraform, apt | the version; Go with its `v` |
| PyPI | the version without trailing `.0`: `2.0.0.dev5` is `2.dev5`, so `2.0.*` does not match it and `*.dev*` does |
| Composer | the version; a branch may have slashes, which `*` does not match: `dev-feature/**` |
| rpm, apk, conda, RubyGems, conan | the version with what else tells builds apart: rpm `1.0-1.x86_64`, apk `1.0-r0.x86_64`, conda `1.0-py311_0.linux-64`, a gem's platform, a recipe's revision. End the pattern in `*` |
| OCI | the tag, never a digest |

- **Maven SNAPSHOTs** match by the version (`1.0-SNAPSHOT`), not by the
  timestamp of a build. `keep_snapshot_builds` then trims only the builds of
  matching SNAPSHOT versions, and may be the only criterion.
- **OCI manifests** have no version. `untagged_after` goes on for the whole
  image: it deletes a manifest that no remaining tag reaches, whatever tag it
  once had. Tags that no pattern matches stay, with all they reach.
- Generic repositories refuse the key, since `packages` matches their paths, and
  so do proxies.
- There are no regular expressions, and no patterns for the files of a version:
  retention deletes a version whole. `protect.versions` still takes exact
  versions, not patterns.

Read a dry run before you switch to delete mode: `1*` also matches `10.0.0`.

**SNAPSHOT builds.** On a hosted Maven repository,
`keep_snapshot_builds: N` keeps the newest N timestamped builds of every
SNAPSHOT version and deletes the files of the older ones (POM, jar,
classifier jars, signatures: every file whose name spells the same
`<timestamp>-<build number>`). Builds rank as the version's metadata ranks
them, by build number and then timestamp, so `mvn -U` keeps resolving the
newest. It is a criterion of its own, not ANDed with the others: `keep_last`,
`older_than` and `unused_for` decide whole versions (a SNAPSHOT version is
still one unit to them, and one they delete goes with all its builds), and
`keep_snapshot_builds` trims the builds inside the SNAPSHOT versions that
stay. A block may set it alone, which deletes no version. A build is
deleted only once every file of it is older than `retention.min_age`, so
right after a burst of deploys more than N builds remain until they age.
N is at most 100: a run checks every build it deletes against the files of
the N builds kept, with the version locked, so a deploy to the version
waits for that check (0.4 ms at 100 against 10,000 builds, 21 ms at 5000).
A build whose newest file arrived within the last hour is kept without
counting toward N, so a deploy in progress never pushes out the last
complete build. Nor does a build count that is not complete by its own
POM: it must hold the POM and the file its `<packaging>` names (a `.jar`
for `jar`, `maven-plugin`, `ejb` and `bundle`, a `.war`, `.ear` or `.rar`,
nothing more for `pom`; for any other packaging, some file without a
classifier beside the POM). A build whose POM is missing, is not a POM or
gives its packaging as a property counts for nothing, so if no build of a
version is ever deleted, look at the POMs of its newest builds. The
`stowhouse retention` commands open the blob store to read them. N is
counted per file kind (classifier and extension, what
the version's metadata resolves): a build goes only when each of its files
has N newer builds holding a file of the same kind. So a deploy that
stopped after its POM does not stand in for the last build with a jar, and
when newer builds drop a classifier the newest N builds that have it stay,
whole. A SNAPSHOT version holding more than 100,000 files is
skipped whole. A replicated repository takes no block of its own
(validation refuses one): it loses a build when its source does, with the
version's next replicated change, audited there as `hosted_delete` (ADR
0045). A bundle import never removes a build from its target, which can
take its own block.
Downloads do not protect a build (access is tracked per version), files
named with the plain SNAPSHOT version (`lib-1.0-SNAPSHOT.jar`) belong to no
build and stay, and `protect.packages` keeps a package's builds. Runs
report each build as a unit of kind `snapshot_build`, its version the
build's (`1.0-20261127.120000-3`), and audit it with the files it held.

```yaml
  - name: maven-snapshots
    format: maven
    type: hosted
    retention: {keep_snapshot_builds: 5}
```

An OCI run first removes tags beyond `keep_last_tags` of each image, then,
when `untagged_after` is set, deletes manifests that no kept tag reaches
(through image indexes) and that were neither pushed nor pulled within
`untagged_after`, with the referrers (signatures, SBOMs) whose subject goes,
and the image's blob links no kept manifest uses. An OCI proxy keeps an
image's cached content while any of it was pulled within `unused_for`.

**Last use** is tracked per version, file and manifest from downloads
(answers 200 and 206, a 304 revalidation, and for OCI a manifest HEAD).
`unused_for` and `untagged_after` need `access.enabled: true`, and turning
tracking back on restarts the tracking clock. Each replica buffers the
touches and writes them in batches every `access.flush_interval`; a unit's
last use is written at most once per `access.resolution` (default 1h). Before
tracking existed nothing was recorded, so the time tracking started counts
as a use: `unused_for` selects nothing until it has run that long. When the
buffer is full and the database is failing, new touches are dropped
(`stowhouse_access_dropped_total`); the download never waits.

**Download counts** ([ADR 0081](adr/0081-download-counts.md)) are kept beside
the last use, per version, generic file and OCI manifest, and shown in the
web UI and by the API:

```sh
curl -H "Authorization: Bearer $VIEWER_TOKEN" \
  'https://stowhouse.example.com/api/v1/repositories/images/downloads?package=team/app'
```

- One download is a GET answered with the content to its end. HEAD, 304,
  refused and broken-off requests, metadata, checksums and signatures do not
  count, nor do promotion, replication and bundles. A file fetched in ranges
  counts once, with its last byte.
- A Maven version counts its artifacts, not the POM: one that is only a POM
  stays at zero. An image counts GETs of the manifest, not layers; a
  multi-platform pull counts the index and one platform's manifest.
- A download through a group counts in the member that served it.
- Counts are a lower bound. A replica that crashes loses up to
  `access.flush_interval` (default 30s) of them. They start when the
  database was upgraded, or when `access.enabled` was last turned back on
  (`downloads_since`); with it off, none are shown.
- Redeploying keeps a version's count, deleting it drops it, and a promoted
  version starts at zero in its target. Database backups have the counts;
  bundles and replication do not carry them.
- Who downloaded is in the audit log only.

**Configuration** (file only, applied on restart; `examples/stowhouse.yaml`
has every key and its default):

```yaml
retention:
  enabled: true      # scheduled runs every interval (default 24h)
  mode: dry-run      # dry-run (default) or delete
repositories:
  - name: npm-staging
    format: npm
    type: hosted
    retention: {keep_last: 20, older_than: 30d}
  - name: npmjs
    format: npm
    type: proxy
    upstream: {url: "https://registry.npmjs.org"}
    retention: {unused_for: 90d, audit: per_package}
```

A runtime repository's block is set in its JSON (`"retention": {...}`) and
validated as the file's are.

**Safeguards.**

- **Arming:** a delete run applies a repository's block only once the
  block has been unchanged for `retention.arm_after` (default 24h, at
  least `interval`). A change to the block, to the repository's type or
  format, to `retention.min_age` or to its `oci.immutable_tags` re-arms
  it, and so does removing the block and adding it back. Until then, delete
  runs only report on that repository, so a typo meets at least one
  dry-run report first.
- **Brake:** a delete run reports instead of deleting in a repository where
  it would delete more than `max_delete_fraction` (default 0.5) of the
  units it considered, or more than `max_delete_units` when set
  (`stowhouse_retention_brake_total`). A proxy with `upstream.offline` is
  only reported on too, whatever the counts and `-force`: what is deleted
  there could not be fetched again.
- **`-force`** (API `"force": true`) overrides both, for that run only, and
  is audited.
- **Recheck:** each delete re-reads its unit under a row lock and keeps it
  if it was downloaded, tagged, promoted in, republished or pushed since
  the plan (`kept_on_recheck` in the report). A run holds the cluster lock
  `retention`, so one replica runs at a time; a run that loses the lock
  stops before its next delete.
- **Older replicas:** like GC, a delete run refuses (and reports only)
  while any stowhouse database session lacks the `/ret1/gc-guard`
  application name suffix: a replica of a release before retention is
  connected, which neither records downloads nor keeps
  `oci_tags.updated_at` current. Finish the rollout first.

**Before delete mode**, also check:

- **No transaction pooler.** Retention's conditional deletes take row
  locks, and a run holds the session-level `retention` lock: put no
  PgBouncer in transaction or statement mode in front of stowhouse while
  retention's delete mode is on (session mode is fine).
- **One `access:` setting for every replica.** A replica with
  `access.enabled: false` records no downloads, and each replica that
  starts records whether tracking is on; replicas that disagree make last
  use look older than it is. Roll a change to `access:` out to all
  replicas before relying on `unused_for` or `untagged_after` again.
- **Arming and short removals.** A full run drops the arming of a
  repository without a block, but a block removed and added back between
  two runs (within one `interval`) is never seen as removed and keeps its
  arming. To force re-arming, change the block.

**Running retention by hand.**

```sh
stowhouse retention -config FILE                          # dry run; prints the report as JSON
stowhouse retention -config FILE -report ret.ndjson       # also one JSON line per unit
stowhouse retention -config FILE -delete [-force] [-repo npm-staging]
stowhouse retention explain -config FILE npm-staging @acme/app [1.2.3]
```

`explain` prints, for each version (or file, tag and manifest) of a
package, what the next run would decide and why: its rank, age, last use
and the protection, criteria, `release_type` or `versions` that decide. The command exits 3 while
another replica holds the lock. The admin API has the same: `POST
/api/v1/retention/runs` (admin; body `{"dry_run": false, "force": false,
"repo": ""}`, a dry run by default) answers 202 with the run's id; `GET
/api/v1/retention/runs[/{id}]` returns reports and `GET
/api/v1/retention/runs/{id}/items?repo=&action=&after=&limit=` pages through
one run's units (`action` is `deleted`, `would_delete`, `protected` or
`kept_on_recheck`). The repository page in the web UI shows the block, its
arming state and the last report.

**Audit and metrics.** Each deleted unit is a `retention_delete` event
(`retention_untag` for an OCI tag) with its reason; a proxy block with
`audit: per_package` writes one event per package instead. Each run is a
`retention_run` event. A run also deletes access rows of units that no
longer exist and attestations and SBOMs of versions no repository holds
any more, whatever deleted them (retention, an admin delete, an
unpublish), once they are older than `facts_grace` (and, for an
attestation a proxy re-verifies, last verified longer ago than that). A
deployment without retention enabled never sweeps them. The
search entry of a hosted package left with nothing is removed. Metrics:
`stowhouse_retention_runs_total`, `..._run_duration_seconds`,
`..._last_success_timestamp_seconds`, `..._deleted_units_total`,
`..._released_bytes_total` (references released, not space freed),
`..._kept_on_recheck_total`, `..._brake_total`, `..._unarmed_total`, and
`stowhouse_access_pending`, `..._flushed_rows_total`,
`..._flush_errors_total`, `..._dropped_total`.

**Rollout.** Add blocks, enable retention in dry-run mode and read a few
reports (or `explain`); then switch to `mode: delete`. Turn GC on (it is
what frees the space) once its own rollout rules above are met.

## Trash can

A delete in a hosted repository is final unless the trash can is on
([ADR 0137](adr/0137-trash-can.md)). With it on, the deleted version or file
leaves the repository at once, as before: clients get 404, indexes and
listings no longer name it, and its bytes no longer count toward the
repository's usage or quota. But it is kept as a **trash entry**, and one
request puts it back exactly as it was published. An entry is deleted for
good (**purged**) when its retention has passed, or by hand.

```yaml
trash:
  enabled: true         # default false
  retention: 14d        # how long an entry is kept; 1h to 3650d
  purge_interval: 1h    # how often expired entries are purged; at least 1m
repositories:
  - name: npm-internal
    format: npm
    type: hosted
    trash: {retention: 30d}    # this repository's own time
  - name: scratch
    format: generic
    type: hosted
    trash: {enabled: false}    # a delete here is final
```

The top-level block is read at startup. A repository's own block overrides it
for that repository, in the file or through the API
(`"trash": {"enabled": true, "retention": "30d"}`), and can turn the trash on
for one repository while the installation has it off.

**What goes to the trash.** Deletes in hosted repositories of every format
except `oci`:

| Delete | `cause` |
| --- | --- |
| By a package client with the `delete` scope: `npm unpublish` (a version or the whole package), `DELETE` of a PyPI file, of a generic file, of a Maven artifact, and the delete request of every other format | `client` |
| By an administrator or a repository's maintainer: `DELETE /api/v1/hosted/{repo}/...`, `stowhouse artifact rm`, the delete buttons of the UI | `admin` |
| By [retention](#retention-policies): versions, generic files and Maven snapshot builds, in scheduled runs and in `stowhouse retention -delete` | `retention` |

One entry is one version with the files deleted with it (and the npm dist-tags
that named it), or one file that belongs to no version. Deleting a package
whole makes one entry for each version.

**What does not, and is final as before:**

- **`oci` repositories**: manifests, tags and blob links. `trash.enabled: true`
  on one is refused, and the installation's switch skips them.
- **Proxy caches.** They come back from the upstream.
- **Replication targets**, and every delete that replication or a bundle import
  applies. A target mirrors its source: restore at the source, and the target
  gets the version again as a publish.
- **A publish that replaces** a file or version in a repository with
  `hosted.deployment: allow_redeploy`. The replaced content is not kept.
- **The source of a promotion with `move`.** The version is in the target.
- Deleting a repository (it keeps its content anyway), a dist-tag, a claim, a
  build record, a release, an attestation or an SBOM.

For these the advice under
[Blob garbage collection](#blob-garbage-collection), "Recovery", still holds:
bucket versioning or soft delete, filesystem snapshots, and database backups.
They are also the recovery from what the trash cannot help with: a lost
database or a damaged blob store.

**Looking and restoring.** On the page `/ui/trash`, or:

```sh
stowhouse trash ls -repo npm-internal                 # newest first; -package, -deleted-by, -cause, -since, -until, -limit, -json
stowhouse trash show npm-internal 42                  # the entry's files, digests and dist-tags
stowhouse trash restore npm-internal 42
stowhouse trash purge npm-internal 42                 # for good
stowhouse trash empty -yes npm-internal               # every entry of the repository, for good

api "$S/api/v1/trash?repo=npm-internal&cause=retention&since=2026-12-01"    # api and S as in docs/ui.md
api -X POST "$S/api/v1/trash/npm-internal/42/restore"
api -X DELETE "$S/api/v1/trash/npm-internal/42"
api -X DELETE "$S/api/v1/trash/npm-internal"
```

The commands talk to a running server (`STOWHOUSE_URL`, `STOWHOUSE_TOKEN`, as
`stowhouse artifact` does). The trash is for administrators and for users who
are maintainer of the repository. **A repository token cannot list, restore or
purge**, even with the `delete` scope: whoever deleted by mistake asks an
administrator, and a client that may delete cannot make its delete final.

**What a restore does.**

- The version or file is back as it was: the same bytes and digests, publish
  time and publisher, metadata, deprecation and custom properties. Lockfiles
  and checksums that named it are valid again. The entry is gone.
- **It replaces nothing.** If the same version number or path was published
  again since, the restore answers 409 (`exists`) and the entry stays: delete
  the newer one first, or purge the entry. `hosted.deployment` is not asked,
  since nothing new is published.
- An npm dist-tag that went with the version is set again unless the package
  has a tag of that name now. Tags left alone are listed in
  `skipped_dist_tags`; move them with `npm dist-tag` if you want them back.
- **It counts against the quota** of the repository and its namespace. Over
  it, the restore answers 409 and the entry stays.
- **Policy judges it as it judges a version that was never deleted.** The
  cached decisions of the restored version are dropped, so the rules that
  judge downloads (`osv-malicious` and the like), as they are today, decide
  at the next request. Rules that judge only a publish (`provenance`,
  `signature`) are not asked again.
- **Retention counts its age from the restore** for `min_age`, `older_than`
  and `unused_for`, so the next run does not delete it again at once. A block
  that deleted it by `keep_last` does so again once `retention.min_age` has
  passed since the restore: protect the version (`retention.protect.versions`)
  or change the block before then.
- Replication targets and webhooks see a publish (`package.published`), and
  search finds the package again.

**Publishing while a copy is in the trash** is allowed. The trash reserves no
version number and no path, so the trash may hold several entries for the same
coordinates, each restorable only while nothing live is in its place.

**Quotas and space.** What is in the trash counts toward **no quota and no
usage figure**: deleting frees quota at once. It does occupy the blob store,
because an entry keeps its blobs from garbage collection. Space comes back
after the entry is purged and `gc.sweep_delay` has passed, as for any other
unreferenced blob. To free space now, purge or empty, then let GC run.
`stowhouse_trash_bytes`, the page and `usage` in the list's answer say how
much each repository holds; a blob that live content also uses, or two entries
share, is counted in each, so the figure is an upper bound of what a purge
frees.

**Deleting for good.** With the trash on, a delete alone removes nothing from
storage. Content that must go (a published secret, a legal request) needs the
delete, then a purge of its entry, then garbage collection; until the last of
them the bytes are in the blob store.

**Expiry.** An entry's `expires_at` is fixed when it is made: the delete time
plus the retention that applied to the repository then. Changing `retention`
affects later deletes only. The background job `trash-purge` (see
[Background jobs](#background-jobs)) purges expired entries every
`purge_interval`, on one replica at a time. It runs whether or not the trash
is on, so entries made before it was turned off, or in a repository that was
removed since, still expire. Such entries can be listed and purged; one of a
removed repository can be restored once a hosted repository of that name
exists again.

**Audit and metrics.** A delete that went to the trash writes `trash_move`
beside its own event (`hosted_delete`, `retention_delete`), with the cause, the
files, their bytes and the expiry. `trash_restore` and `trash_purge` name who
did it; a purge by the job has the principal `system`, and its reason says
`expired`, `manual` or `emptied`. Metrics: `stowhouse_trash_entries` and
`stowhouse_trash_bytes` by `repo` (each replica reads them from the database
after its own changes and every `purge_interval`),
`stowhouse_trash_moved_total` by `cause`, `stowhouse_trash_restored_total`
and `stowhouse_trash_purged_total` by `reason`.

**Backups.** The entries are rows in the database and are in its backups. They
are in no [bundle](#offline-bundles) and are not replicated: each site has
its own trash.

## Storage quotas

Quotas are opt-in operator limits, off by default (ADR 0044). Usage is the
logical bytes and files a repository references: hosted files, cached
artifacts, OCI manifests and blob links. Each repository counts a blob it
references, so two repositories sharing one layer both count it; the
blob store holds it once. Documents (packuments, index pages),
attestations and SBOMs are not counted.

```yaml
usage:
  reconcile_interval: 24h     # at least 1m
repositories:
  - name: npm-internal
    format: npm
    type: hosted
    quota: {max_bytes: 53687091200}     # hard: hosted only
  - name: npm
    format: npm
    type: proxy
    upstream: {url: "https://registry.npmjs.org"}
    cache: {max_bytes: 107374182400}    # soft: proxies only
    # cache: {max_bytes: 107374182400, evict_interval: 5m}   # evict without retention
```

**Hard quota (`quota.max_bytes`, hosted).** On PostgreSQL, triggers keep
the `repo_usage` row of each repository in the same transaction as the
write, and a write that increases usage past the quota is refused inside
that transaction: concurrent publishes on any number of replicas serialize
on the row, so the quota cannot be overshot and no update is lost. A
write that frees space (a delete, a redeploy with a smaller file) is never
refused. Before reading a body, an upload whose size is known (generic
PUT, an OCI blob's Content-Length) is refused early when it would not fit,
and npm and PyPI uploads are refused early once the repository is full.
A repository that allows redeploys is never refused early, and a request
that adds nothing (a mount) never is. What a client sees:

| Format | Status | Body |
|---|---|---|
| npm | 403 | `{"error":"repository R is over its storage quota (quota.max_bytes): U bytes used of M; this publish adds N bytes"}`; npm prints it |
| PyPI | 403 | the same text; twine prints it, uv and pip print the status |
| OCI | 403 | `{"errors":[{"code":"DENIED","message":"..."}]}` |
| generic | 403 | the same text |
| Maven | 403 | the same text; Maven prints the status |
| cargo, go | - | proxy-only formats here: no quota; see `cache.max_bytes` |

A promotion into a repository it would take over its quota is a 409
conflict with the same message. Refusals are audited as `hosted_refuse`
and counted in `stowhouse_hosted_uploads_total{result="over_quota"}`.

**Namespace quotas (`quota.namespaces`, hosted).** A hosted npm, OCI,
generic or Maven repository can also cap single namespaces, with or
without `quota.max_bytes`:

```yaml
repositories:
  - name: npm-internal
    format: npm
    type: hosted
    quota:
      max_bytes: 53687091200
      namespaces:
        "@acme": 10737418240      # the scope @acme may hold 10 GiB
        "@tools": 1073741824
```

What a namespace is depends on the format and cannot be configured:

| Format | Namespace | Key |
|---|---|---|
| npm | the scope; unscoped packages are in none | `"@acme"` (quote it: `@` starts no plain YAML scalar) |
| OCI | the first path segment of the image name; an image without a slash is its own | `team` for `team/app` and `team/tools/cli` |
| generic | the first directory of the file's path; files at the root are in none | `releases` |
| Maven | the groupId, whole | `com.example` (not `com.example.sub`) |
| PyPI, apt, rpm, apk, Helm, NuGet, conda, RubyGems, terraform, composer, conan, pub, swift, ansible, cran | none: the configuration is refused | |

A namespace that is not listed has no limit of its own, and content in no
namespace counts against `quota.max_bytes` only. Both limits bind; the
refusal names the one that refused, with the same status as above and the
text `namespace N of repository R is over its storage quota
(quota.namespaces): U bytes used of M; this publish adds N bytes`. On
PostgreSQL the per-namespace counters (`repo_namespace_usage`, migration
0029) are kept by triggers in the writing transaction and the limit is
checked there, so a scope at its limit refuses a publish on every replica
while other scopes publish, and a delete or a smaller redeploy is never
refused. Before a body is read, a generic or Maven PUT, an npm publish and an OCI
blob upload whose size is known are refused early when the namespace is
full, as for `quota.max_bytes`. Bundle import applies the limits to
its writes unless `-ignore-quota`, and checks them when it plans a batch:
under `-on-conflict fail` a batch over a namespace limit stops before any
of it is written. An import refuses, as invalid and before applying
anything, a bundle whose records declare a size their blob does not have
or place a Maven or npm file elsewhere than under its own coordinates.

**The limits judge a publish's net change.** Both limits are checked when
the transaction commits, on what it adds in net: a redeploy that replaces
several files (Maven files of 1 and 9 bytes by 9 and 1 under a 10-byte
limit) is admitted when its result fits, whatever it passed through. The
refusal is the same, 403 or 409, but it arrives at the end of the publish.

**Unmeasured OCI blob links.** A blob link written before sizes were
recorded has no size until the usage reconcile job measures it, and is
counted as zero meanwhile. A repository or namespace that has a limit and
holds one refuses writes that add bytes (403, `DENIED` for OCI: `holds OCI
blob links whose size is not measured yet`), because its limit could not be
checked. Deletes, smaller redeploys, reads and repositories without a limit
are unaffected. It ends when the reconcile has measured the links: it runs every
`usage.reconcile_interval`, so after an upgrade a repository that predates
sizes admits growth again within that interval.

**Reading namespace usage.** `GET /api/v1/repositories/NAME/usage` lists the
namespaces of a repository with `bytes`, `files` and `limit_bytes`;
`GET /api/v1/usage` lists those that have a limit. The repository page of
the UI shows them in a table, and the metrics
`stowhouse_repository_namespace_usage_bytes`,
`stowhouse_repository_namespace_usage_files` and
`stowhouse_repository_namespace_quota_bytes` (labels `repo`, `namespace`;
only namespaces with a limit) export them. The reconcile below also
recomputes the namespace counters.

**Cache budget (`cache.max_bytes`, proxies).** A proxy over its budget is
not refused: retention evicts its least recently used cached versions,
oldest last use first, down to 90% of the budget. Eviction is part of a
retention run: it needs `retention.enabled` (or `stowhouse retention`),
follows `retention.mode`, arming (the budget is part of the armed block),
`min_age`, protections and the brake, and deletes with the same
conditional deletes, so a unit used since it was planned is kept. Items
carry the reason `cache.max_bytes N: least recently used, last used T`.
A proxy with only `cache:` and no `retention:` block is still run, and
`stowhouse retention explain` shows its versions with their last use.

**Eviction on its own schedule (`cache.evict_interval`, proxies).** Set it
(at least `1m`) next to `cache.max_bytes` and the proxy no longer waits
for retention: every replica compares its usage with the budget every
interval, and within about 10 seconds of a cache fill on that replica,
and a proxy over its budget gets an eviction run. This works with
`retention.enabled: false` and whatever `retention.mode` is; the key
itself is the decision to delete from that cache. An eviction run:

- holds the cluster lock `cache-evict`, so it neither waits for a
  retention run nor blocks one. Only one run at a time evicts a given
  proxy: a delete-mode run of either kind holds `cache-evict/<repo>`
  while it plans and applies that proxy's eviction, and a run that finds
  it held leaves the eviction to the holder;
- is listed with the retention runs (`stowhouse retention runs`, the API,
  the UI) with trigger `evict` (interval) or `fill`, and writes the same
  items and audit events (`retention_delete`, `retention_run`). It is
  counted in `stowhouse_cache_eviction_runs_total{trigger,result}`, not
  in `stowhouse_retention_runs_total` or
  `stowhouse_retention_last_success_timestamp_seconds`, so an alert on
  retention's last success still tells you whether retention runs; the
  per-repository counters (`..._deleted_units_total` and so on) include
  what eviction runs delete;
- evicts only: the proxy's own `retention:` criteria stay with retention
  runs, while its `protect` lists, `dry_run: true`, `retention.min_age`
  and the brake (`retention.max_delete_fraction`, `max_delete_units`)
  apply;
- is armed like retention, but separately from the proxy's `retention:`
  block (eviction runs show nothing of the block's criteria, so they do
  not arm it, and retention runs do not arm eviction): a new or changed
  budget, or an `evict_interval` set again after it was removed, is first
  seen by the proxy's first check and evicts only `retention.arm_after`
  (default 24h) later. Until then one run reports
  what it would evict (`would_delete`) and deletes nothing. Lower
  `retention.arm_after` (it must stay at least `retention.interval`) to
  shorten the wait; nothing on the schedule can force. A repository page
  shows eviction's arming and last run in a section of its own, under
  the block's.

Removing `evict_interval` (or the `cache` block) drops the proxy's
eviction arming: each replica removes the eviction arming of proxies
that are no longer scheduled, before its first check after a start and
whenever it sees one leave the schedule. Until that has succeeded the
replica evicts nothing (a warning `cleaning up eviction arming` is logged
when it fails), and with runtime repositories it first waits for their
first load.

A check that finds the proxy under its budget records nothing. A proxy
gets at most one eviction run a minute from a replica, and a unit is
evicted only while the proxy is still over its target when its turn
comes (`kept_on_recheck`, reason `cache at its target`), so a retention
run deleting from the same proxy at the same time does not make the two
overshoot. A run that
deletes nothing (unarmed, braked, `dry_run`, or everything is younger than
`min_age` or protected) is not repeated for an hour on that replica, so
the run list is not flooded; alert on
`stowhouse_repository_usage_bytes / ignoring(kind) stowhouse_repository_quota_bytes{kind="cache"}`
staying above 1 to catch a cache that cannot shrink. Blob garbage
collection still frees the bytes afterwards (ADR 0038): eviction lowers
the repository's usage at once and the disk after the next GC run. During
an upgrade set the key only once every replica runs a release that knows
it: an older one refuses the configuration.

**Reconcile.** When no reconcile is stored within
`usage.reconcile_interval` (checked every minute, and soon after start, so
restarts do not postpone it), one replica (the cluster lock
`usage-reconcile`) measures OCI blob links not yet sized, recomputes each
repository's usage from its rows and corrects any drift, logging and
counting each correction. Run it now with `POST /api/v1/usage/reconcile`
(admin). The in-memory store computes usage on each read. A repository
removed from the configuration is still listed while it holds content.

**API, UI and metrics.** `GET /api/v1/usage` lists each repository's bytes,
files and limit; `GET /api/v1/repositories/{name}/usage` reads one. A
repository page shows a Storage row with the percentage used. Metrics:
`stowhouse_repository_usage_bytes`, `..._usage_files`,
`stowhouse_repository_quota_bytes{kind="quota"|"cache"}`,
`stowhouse_usage_reconcile_runs_total`,
`stowhouse_usage_reconcile_corrections_total`. Alert on usage over 90% of
the quota bytes.

## Webhooks

Stowhouse can send signed events to other systems over HTTP
([ADR 0068](adr/0068-webhooks.md)). Webhooks are defined in the configuration
file and read at startup, or [made at runtime](#webhooks-made-at-runtime);
[mail](#email-notifications) goes the same way:

```yaml
webhooks:
  endpoints:
    - name: ci
      url: "https://ci.example.com/hooks/stowhouse"
      events: [package.published, package.promoted]
      repositories: [npm-internal]     # default: every repository
      secret_env: STOWHOUSE_WEBHOOK_CI_SECRET
```

`examples/stowhouse.yaml` lists every key with its default. Create a secret
with `echo "whsec_$(openssl rand -base64 32)"` and give the same value to the
receiver. `secret_file` names a file instead of a variable, and is read for
every delivery. The server does not start when a secret is missing or shorter
than 24 bytes. On Helm, feed the variable with `extraEnv` from a Secret, and
allow the receiver in `networkPolicy.egress.extra`.

| Event | Sent when |
|---|---|
| `package.published` | A client publishes to a hosted repository or pushes an image. PyPI and Maven publish file by file: one event for each |
| `package.deleted` | A version, file, package, image or tag is deleted; `data.reason` is `retention` when a retention rule did it |
| `package.promoted` | A version or generic file is promoted (one event for each file, whose `source_path` is its old path where that differs); `data.moved` says whether it left its source. A `repositories` filter matches the source or the target |
| `release.promoted` | All versions of a [release](#releases) are in their targets, after the `package.promoted` events of those that were copied; `data` has its `name` and `version`. A `repositories` filter matches any source or target, and `repositories` in the body has only those that match |
| `package.refused` | Policy refuses or holds a version, or a publish, promotion or import is refused. **One event per package, rule and repository in `refusal_window`** (1h), however often it is asked for; read the audit log for every refusal |
| `finding.detected` | A scan reports findings for the first time, at least one of `min_severity` (default `high`) or worse. A secret that [content inspection](#content-inspection) found is one of them: its item has `kind: "secret"`, `layer`, `line` and `excerpt`, never the value |

A body:

```json
{"version": 1, "id": "evt_...", "type": "package.published", "time": "2026-12-01T10:00:00Z",
 "repositories": ["npm-internal"], "actor": "ci-publisher",
 "data": {"ecosystem": "npm", "name": "@acme/lib", "version": "1.4.0", "tags": ["latest"],
          "files": [{"path": "@acme/lib/-/lib-1.4.0.tgz", "sha256": "...", "size": 5120}], "file_count": 1}}
```

Ignore fields you do not know: more may be added within `version` 1.

**What a receiver must do.** Verify the signature, answer 2xx within
`timeout` (10s) and do slow work afterwards. Expect an event **more than
once**: remember `id`. Expect events **in any order**. The signature is that
of [Standard Webhooks](https://www.standardwebhooks.com/), whose libraries
verify it. By hand, with nothing but Python:

```python
import base64, hashlib, hmac, json, os, time
from http.server import BaseHTTPRequestHandler, HTTPServer

secret = os.environ["WEBHOOK_SECRET"]
key = base64.b64decode(secret[6:]) if secret.startswith("whsec_") else secret.encode()
seen = set()  # use a store that survives a restart


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(min(int(self.headers["Content-Length"]), 64 << 10))
        self.send_response(204 if self.accept(body) else 400)
        self.end_headers()

    def accept(self, body):
        event_id = self.headers.get("webhook-id", "")
        stamp = self.headers.get("webhook-timestamp", "")
        if not stamp.isdigit() or abs(time.time() - int(stamp)) > 300:
            return False  # a replay, or a clock that is wrong
        mac = hmac.new(key, f"{event_id}.{stamp}.".encode() + body, hashlib.sha256)
        want = "v1," + base64.b64encode(mac.digest()).decode()
        got = self.headers.get("webhook-signature", "").split(" ")
        if not any(hmac.compare_digest(want, g) for g in got):
            return False
        if event_id not in seen:
            seen.add(event_id)
            event = json.loads(body)
            print(event["type"], event["repositories"], event["data"])
        return True


HTTPServer(("127.0.0.1", 9000), Receiver).serve_forever()
```

**To rotate a secret**, let the receiver accept the old and the new one, then
change the file, or the variable and restart, then drop the old one.

**Retries.** An answer other than 2xx, a redirect included, or none in time is
a failure. The next attempt comes after 30 seconds, then twice as long each
time up to 4 hours. After `max_attempts` (12, about 12 hours) the delivery is
**dead**. Fix the receiver, then send it again on the Webhooks page or with
`POST /api/v1/webhook-deliveries/{id}/redeliver`. Finished deliveries are kept
for `webhooks.retention` (7 days). `POST /api/v1/webhooks/{name}/test` sends a
test event.

**Receivers on your own network.** An address that is loopback, private or
link-local is refused, and the delivery's error says so. Set
`allow_private_addresses: true` on that webhook if it is meant to be; `http` is
then allowed too. Behind an HTTP proxy, the proxy decides what it connects to.

**What to watch.** Alert on `stowhouse_webhook_dropped_total` (events lost,
because `max_pending` deliveries were waiting) and on
`max by (webhook) (stowhouse_webhook_dead)`. A growing
`stowhouse_webhook_oldest_pending_age_seconds` is a receiver that is down.

What sends nothing: caching and cache eviction, dist-tag changes,
`stowhouse import` run as a command, and replicas of a release without
webhooks. Remove a webhook and its waiting deliveries are not sent; they are
deleted after the retention.

### More events

More types exist since [ADR 0146](adr/0146-events-notifications-and-audit-chain.md).
The body is the same envelope, still `version` 1: `data` differs by type. An
event about no repository (a token, a user, a group) has `"repositories": []`
and goes only to webhooks **without** a `repositories` filter. No body ever
holds a token, a token's digest, a password, a secret or the value of a
property.

`repositories` of a webhook takes patterns now: `*` is any run of characters
and `?` one, as in `["npm-*", "docker-prod"]`. A pattern of only wildcards is
refused: leave the list out for every repository.

| Event | Sent when | `data` |
|---|---|---|
| `repository.created`, `repository.changed`, `repository.deleted` | A [runtime repository](#web-ui-and-runtime-repositories) is written; `repositories` names it | `name`, `change` (`created`, `updated`, `deleted`), `config_version`, `restored_from` when an older version was restored, `replicated` when configuration replication wrote it |
| `policy.rule_changed` | A policy rule made at runtime is written | as above |
| `approval.granted`, `approval.revoked`, `approval.expired` | An approval or waiver is made, revoked, or found expired (within a minute or so of its time). A change of its note or expiry sends nothing | `id`, `kind` (`approval` or `waiver`), `ecosystem`, `package`, `versions`, `rules`, `advisory`, `reason`, `expires`, `note` |
| `package.properties_changed` | Properties of a hosted version are set or removed | `name`, `version`, `set` and `removed`: the **keys** only |
| `trash.moved`, `trash.restored`, `trash.purged` | A deleted version or file goes to the [trash](#trash-can), comes back (with the `package.published` event of the restore), or is deleted for good | `entry`, `kind`, `name`, `version`, `cause`, `deleted_by`, `deleted_at`, `expires_at`, `files`, `size` |
| `build.recorded` | Build info is published | `name`, `number`, `revision`, `artifacts`, `replaced` |
| `release.created` | A [release](#releases) is defined | `name`, `version`, `units` |
| `token.created`, `token.rotated`, `token.revoked` | A token of the admin API or a personal token is made, rotated or revoked; deleting a user revokes theirs, one event each | `name`, `owner_user_id`, `repositories`, `scopes`, `expires`, `previous_expires`, `reason` |
| `token.expiring` | A token expires within 7 days. Once per token and expiry | as above |
| `user.created`, `user.disabled`, `user.enabled`, `user.deleted` | A local user is made, an SSO user signs in for the first time or SCIM provisions one; a user is disabled, enabled or deleted, by an admin or by SCIM | `id`, `username`, `source` (`local`, `sso`, `scim`), `role` |
| `user.locked_out` | Failed sign-ins lock a local user, or make the lock longer | `id`, `username`, `locked_until`, `failed_attempts` |
| `group.members_changed` | Members are added to or removed from a group, by an admin or by SCIM | `group_id`, `added` and `removed` (user ids), `source` |
| `role_binding.changed` | A role binding is made, changed or deleted; `repositories` names its repository when it has one | `id`, `change`, `subject_kind` (`user`, `group`, `claim`), `subject`, `repository`, `role`, `previous_role` |
| `retention.finished` | A [retention](#retention-policies) run ends; `repositories` are those it ran on | `run`, `mode`, `trigger`, `state`, `error`, `considered`, `nominated`, `protected`, `deleted`, and the same counts for each repository in `repositories` |
| `inspection.finished` | [Content inspection](#content-inspection) of a version ends | `ecosystem`, `name`, `version`, `sha256`, `state`, `detail`, `components`, `secrets` (how many), `secret_found` |
| `upstream.breaker_opened`, `upstream.breaker_closed` | The circuit breaker of a proxy's upstream opens or closes **on one replica**: every replica has its own, so expect one event from each | `repository`, `replica`, `from`, `to` |
| `quota.threshold_crossed` | A repository's stored bytes reach 80% or 100% of its quota. Once per crossing: again only after it fell below and rose again, or the next day | `repository`, `threshold_percent`, `bytes`, `max_bytes` |

Examples:

```json
{"version": 1, "id": "evt_...", "type": "token.created", "time": "2026-12-01T10:00:00Z",
 "repositories": [], "actor": "local:alice",
 "data": {"name": "ci-deploy", "owner_user_id": 12, "repositories": ["npm-internal"], "scopes": ["read", "write"],
          "expires": "2027-03-01T00:00:00Z"}}

{"version": 1, "id": "evt_...", "type": "trash.moved", "time": "2026-12-01T10:00:00Z",
 "repositories": ["npm-internal"], "actor": "local:alice",
 "data": {"entry": 41, "kind": "version", "name": "@acme/lib", "version": "1.4.0", "cause": "delete",
          "deleted_by": "local:alice", "deleted_at": "2026-12-01T10:00:00Z", "expires_at": "2026-12-31T10:00:00Z",
          "files": 1, "size": 5120}}

{"version": 1, "id": "evt_...", "type": "role_binding.changed", "time": "2026-12-01T10:00:00Z",
 "repositories": ["npm-internal"], "actor": "local:alice",
 "data": {"id": 7, "change": "updated", "subject_kind": "group", "subject": "3", "repository": "npm-internal",
          "role": "maintainer", "previous_role": "reader"}}

{"version": 1, "id": "evt_...", "type": "retention.finished", "time": "2026-12-01T03:00:09Z",
 "repositories": ["npm-internal"], "actor": "system",
 "data": {"run": 88, "mode": "delete", "trigger": "schedule", "state": "done", "repository_count": 1,
          "considered": 412, "nominated": 9, "protected": 2, "deleted": 9,
          "repositories": [{"repository": "npm-internal", "dry_run": false, "considered": 412, "nominated": 9,
                            "protected": 2, "deleted": 9}]}}

{"version": 1, "id": "evt_...", "type": "inspection.finished", "time": "2026-12-01T10:00:00Z",
 "repositories": ["docker-prod"], "actor": "system",
 "data": {"ecosystem": "oci", "name": "acme/api", "version": "sha256:...", "sha256": "...", "state": "done",
          "components": 184, "secrets": 1, "secret_found": true}}

{"version": 1, "id": "evt_...", "type": "quota.threshold_crossed", "time": "2026-12-01T10:00:00Z",
 "repositories": ["npm-internal"], "actor": "system",
 "data": {"repository": "npm-internal", "threshold_percent": 80, "bytes": 8700000000, "max_bytes": 10737418240}}
```

Most of these are written in the transaction of the change they report, as
the first six are: a change that happened has its event, and one that was
rolled back has none. Three are **noticed** instead, by a sweep that runs
every ten minutes on every replica: `token.expiring`,
`quota.threshold_crossed` and the breaker events. Their ids are derived from
what they report, so two replicas that notice the same thing write one
delivery. They can be up to ten minutes late, and a quota that rises above a
threshold and falls back between two sweeps sends nothing.

Not sent: replication lag (the lag is a metric, see
[Replication](#replication)), SSO users that are deprovisioned at the
provider without SCIM (stowhouse is not told), and changes of repositories
and rules in the configuration file (they are in your version control).

### Webhooks made at runtime

With `webhooks.runtime.enabled`, an admin makes, changes and deletes webhooks
on the Webhooks page of the UI or through `POST /api/v1/webhooks`,
`PUT /api/v1/webhooks/{name}` and `DELETE /api/v1/webhooks/{name}?version=N`,
beside those of the file, without a restart. At most 50.

```yaml
webhooks:
  runtime:
    enabled: true
    key_envs: [STOWHOUSE_WEBHOOK_KEY]   # openssl rand -base64 32
```

```sh
curl -H "Authorization: Bearer $STOWHOUSE_ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "chat", "url": "https://hooks.example.com/in/...", "events": ["finding.detected"]}' \
  https://stowhouse.example.com/api/v1/webhooks
```

- **The signing secret is shown once.** Leave `secret` out and the answer
  holds one that stowhouse made; it is never returned again, by any route or
  page. Send your own (at least 24 bytes, or `whsec_` and base64) and it is
  not echoed at all. To rotate, update with `"rotate_secret": true`.
- **The URL is write-only too.** Its path often is the credential. Lists show
  the scheme and host; an update without `url` keeps it.
- **Where the secret is.** In the database, sealed with AES-256-GCM under the
  first key of `key_envs`, bound to the webhook's name. Somebody who reads the
  database and not the environment cannot sign. To rotate the key, put the
  new one first and keep the old one in the list until every webhook's secret
  was rotated or the webhook saved again. A replica without the key logs an
  error and leaves that webhook out. A backup holds the sealed secrets: keep
  the key elsewhere.
- **Only https, never an internal address.** `allow_private_addresses` does
  not exist for these: a name that resolves to a loopback, private,
  link-local or metadata address is refused when the webhook is saved **and**
  again at every delivery, on the address that is connected to. A receiver on
  your own network belongs in the file.
- **Every write is in the audit log** (`webhook_create`, `webhook_update`,
  `webhook_delete`), without the URL or the secret. There is no history of
  versions and no restore, unlike runtime repositories: write the webhook
  again. `version` is only there so that two admins do not overwrite each
  other; a write with a stale one is a 409.
- The other replicas see a change within 5 seconds.
- A name of the file cannot be taken, and a file that later takes the name of
  a runtime webhook wins: the runtime one is ignored, with an error in the log.

The Webhooks page has **Send test event** for every webhook, of either kind:
it sends `webhook.test` through the same queue, signing and guard as any
event (`POST /api/v1/webhooks/{name}/test`).

### Chat receivers and body templates

An incoming webhook of Slack, Microsoft Teams, Mattermost or Google Chat
takes JSON of its own form at a URL that is the credential. `body_template`
makes that body: a Go `text/template` over the event (`.type`, `.id`,
`.time`, `.actor`, `.repositories`, `.data`), with one function, `json`,
which writes a value as JSON. Always pass text through it.

```yaml
    - name: chat
      url: "https://hooks.example.com/in/..."     # from the chat's own settings
      events: [finding.detected, quota.threshold_crossed]
      secret_env: STOWHOUSE_WEBHOOK_CHAT_SECRET    # still signs; the chat ignores the headers
      body_template: '{"text": {{json (printf "%s in %v by %s" .type .repositories .actor)}}}'
```

The template is at most 4 KiB, cannot define or call other templates, and
its output must be valid JSON of at most 64 KiB: an event whose output is
not is dropped and counted in `stowhouse_webhook_dropped_total{reason="template"}`.
A chat does not verify the signature, so whoever has the URL can post there:
that is the chat's model, not ours. There is no native Slack or Teams
integration, and no formatting helpers beyond `json` and the template
language's own `printf`, `index`, `len`, `range` and `if`.

## Email notifications

Notification rules send mail for the same events, through the same queue,
with the same retries, dead deliveries and redelivery as webhooks
([ADR 0146](adr/0146-events-notifications-and-audit-chain.md)). They need
`server.base_url`, for the link in the mail, and Postgres.

```yaml
notifications:
  smtp:
    host: smtp.example.com
    port: 587
    tls: starttls                 # or implicit (port 465)
    username: stowhouse
    password_env: STOWHOUSE_SMTP_PASSWORD   # or password_file
    from: "stowhouse <stowhouse@example.com>"
  rules:
    - name: findings
      events: [finding.detected, inspection.finished]
      repositories: ["npm-*"]
      min_severity: critical
      to: [security@example.com]
      roles: [maintainer]
    - name: my-publishes
      events: [package.refused, trash.moved]
      actor: true
    - name: daily
      events: [token.expiring, quota.threshold_crossed, retention.finished]
      to: [platform@example.com]
      digest: 24h
```

**Who gets it.** `to` are fixed addresses. `roles` are the users who hold one
of the roles on a repository of the event, directly or through a group, and
have an email address. `actor: true` adds the user whose action it was: the
publisher of a refused publish, the owner of the token that did it. A rule
shows on the Webhooks page as `mail:<name>`, with its deliveries.

**What is sent.** Plain text, one subject line, the event's fields and a link
to the UI. Never a secret, and never the other recipients: every address is
an envelope recipient and the `To` header says `undisclosed-recipients`.
Nothing a client chose (a package name, a reason) can add a header or a
recipient.

**Digest.** With `digest` (1m to 24h) a rule's events wait and go as one mail
per interval, at most 1,000 events each; the rest follow in the next.

**Limits.** `rate_limit` (30) is the most mails one address gets per hour
from one replica; more are dropped and counted
(`stowhouse_notification_mails_total{result="rate_limited"}`, whose `webhook` label is `mail:<rule>`). With three
replicas an address can get three times that.

**TLS and the password.** `starttls` fails when the server does not offer it;
it never falls back to clear text. `tls: none` sends a password only to
loopback. AUTH PLAIN and LOGIN are supported. The password is read at
startup, and the server does not start without it.

**What a user is subscribed to.** `/ui/notifications` shows every signed-in
user the rules that would send them mail, and why (their address, a role).
Users cannot opt out themselves: remove the address or change the rule.

**Limits of this.** A recipient is resolved when the mail is sent, not when
the event happened. `actor` does not find SSO users from a token that is not
theirs. A server that accepts the mail and loses it later is not noticed:
there is no bounce handling. HTML mail, templates for mail and per-user
preferences are not built.

## Audit log

Each event is written to two places:

- **A JSON line** on `audit.output` (stderr, stdout or an absolute file path,
  opened for append with mode 0600). It has `"msg":"audit"` and the fields
  `action` (`decision` or `serve`), `repo`, `coords`, `decision` (`allow`,
  `deny`, `hold`), `rule`, `reason`, `dry_run`, `client_ip` and `principal`
  (the token name, or `anonymous`; never the token). A request made with a
  personal token (one a user owns, ADR 0062) also has `owner`, the owner's
  user id, right after `principal`; the principal stays the token's name.
  Lines of service tokens, sessions and federated workloads have no
  `owner`. A request with the token of an [agent run](#tokens-for-agent-runs) has
  `agent_run`, `agent_name` and `run_id` at the end. The line is written before the response is sent. It is the
  record of truth.
- **A row** in the `audit_log` table (with a `principal` column, empty in
  rows written before M2, an `owner_user_id` column, NULL where the line
  has no `owner` and in rows written before migration 0042, and a `listed`
  column, for a `decision` whether the version was judged in a listing), written asynchronously in batches
  through a bounded queue, so a slow database never blocks installs. If the
  queue is full, the row (not the line) is dropped and counted in
  `stowhouse_audit_dropped_total`. Failed writes are counted in
  `stowhouse_audit_store_errors_total`. Shutdown flushes the queue; rows
  still unwritten when its 10 s deadline passes, including a batch whose
  write the deadline cut off, count as dropped.

`GET /api/v1/audit` and the audit page show the row's owner, the API as
`owner` and only when there is one. The id is the owner at the time of the
event; it is not a foreign key. These events have no owner although a
person may stand behind them:

- What a session does: its principal is the person already.
- What a replication target applies, promotions included: its puller acts,
  not a caller, and the source's user ids mean nothing there. A source
  records no audit events for the feed requests it answers.
- The expiry of an approval, and any other work stowhouse does as `system`.

Role bindings are audited as `role_binding_create`, `role_binding_update` and
`role_binding_delete`, with the admin as `principal`, the repository in
`coords` (`rolebinding:<repository>`) and `binding`, `role`, `was` (a
change's previous role) and the user or claim value in `reason`. `repo` is
empty. Admins and viewers find them with `GET /api/v1/audit?package=<repository>`.
A runtime repository's delete removes its bindings without an event for each.
A binding with a scope has its repository patterns, joined by commas, in
`coords`, and `repositories`, `paths` and `exclude_paths` in `reason`; one on
a user group has `group_id`.

Custom roles and user groups (ADR 0139) are audited as `custom_role_create`,
`custom_role_update` and `custom_role_delete` (`coords` `customrole:<name>`,
`actions` and a change's `was` in `reason`), and `user_group_create`,
`user_group_update`, `user_group_delete`, `user_group_member_add` and
`user_group_member_remove` (`coords` `usergroup:<name>`; `group`, the
mappings and for members `user_id` in `reason`; a delete also says how many
members and `role_bindings` went with it). The admin is the `principal`.

Provisioning over SCIM (ADR 0141) is audited as `user_provision` (a client
made or adopted a user; `client`, `user_name`, `external_id` and `adopted` in
`reason`) and `user_provision_update`, and as the same `user_disable`,
`user_enable`, `user_delete`, `token_revoke` and `user_group_*` events an
admin's change writes. The `principal` is `scim:<client>`.

What is recorded:

- Every artifact request (npm tarball, PyPI file) records exactly one event:
  `serve` when allowed, `decision` with the refusing rule and reason when
  refused.
- A download that was [redirected to the object
  store](#downloads-from-the-object-store) is a `serve` too. Its line has
  `"redirected":true` and `size` 0, and its reason is `redirected to the blob store`
  unless policy gave one. Whether the client fetched the file is not known.
- Metadata requests (packuments, simple index pages) record a `decision`
  only for versions or files that are refused, or that a dry-run rule would
  have refused, never for plain allows. A popular package has thousands of
  versions.
- npm prints the 403 body (`... is refused by stowhouse policy rule ...`).
  **pip and uv print only the status code**. For them, the reason is in the
  audit log. Find it by `coords` (for example `pypi:six@1.17.0`) and read
  `rule` and `reason`.

When `audit.output` is stderr, audit lines are mixed with the operational
logs. Both are JSON, and audit lines have `"msg":"audit"`.

### Tamper-evident audit log

`audit.chain` makes the rows of the audit log a hash chain with signed
checkpoints ([ADR 0146](adr/0146-events-notifications-and-audit-chain.md)).
Somebody who can write to the database can then no longer change, remove or
reorder a row without `stowhouse audit verify` naming the first place where
it happened. Off by default; needs Postgres.

```sh
openssl genpkey -algorithm ed25519 -out audit-chain.pem      # keep it out of the database's reach
openssl pkey -in audit-chain.pem -pubout -out audit-chain.pub
```

```yaml
audit:
  chain:
    enabled: true
    signing_key_envs: [STOWHOUSE_AUDIT_CHAIN_KEY]   # the PEM itself; the first signs
    trusted_keys: []                 # files with public keys of retired signing keys
    checkpoint_interval: 10m
```

**How it works.** Every replica writes audit rows, in batches, as before:
nothing is added to a request. One replica at a time (lock `audit-chain`)
then gives the rows it finds a link, every two seconds: a number `seq` that
counts from 1 without a gap, and a hash, the SHA-256 of the previous link's
hash (32 bytes; zeros before the first) followed by the row as one line of
JSON:

```json
{"seq":1,"id":7,"time":"2026-12-01T10:00:00.000000Z","repo":"npm","action":"serve","ecosystem":"npm","name":"left-pad","version":"1.3.0","decision":"allow","rule":"","reason":"","dry_run":false,"client_ip":"192.0.2.7","principal":"ci","owner":0,"asked":"","agent_run":0,"agent_name":"","run_id":""}
```

The fields are in this order, the time is UTC with six decimals, and `<`, `>`
and `&` are not escaped. Every `checkpoint_interval` it signs the last link
(Ed25519 over `stowhouse audit checkpoint v1`, `seq`, hash, the largest row
id and the time, one per line) and writes an `audit_checkpoint` event whose
reason is the checkpoint. A row is chained seconds after it is written; a
replica that dies leaves rows that the next one chains.

**Verify.**

```sh
stowhouse audit verify -config /etc/stowhouse/stowhouse.yaml
# ok: 1284311 links from the first link to the head at 1284311 hold; 912 checkpoint signatures verified
# head: 1284311 9d83...

stowhouse audit verify -config /etc/stowhouse/stowhouse.yaml -expect 1284000:5f0c...
```

It reads the database directly and needs no running server; exit status 4
when the chain does not hold, with the first broken link:

| `kind` | What happened |
|---|---|
| `hash` | The row was changed, or rows were swapped or their hashes rewritten |
| `missing_row` | The row of a link was deleted |
| `gap` | A link is missing: a row was removed together with its link |
| `checkpoint` | A checkpoint is not signed by a trusted key, or was signed for another hash: the chain was rewritten after it |
| `truncated` | The chain ends before its recorded head, or before a checkpoint |
| `anchor` | The checkpoint that retention left as the start is gone or not trusted |
| `expected` | A link does not have the hash given with `-expect` |

`GET /api/v1/audit/chain` gives an admin or viewer the same report from the
running server. A host that only verifies needs no private key: list the
public keys in `trusted_keys`.

**Keep checkpoints outside.** Somebody who controls the database can cut the
**end** of the log together with its checkpoints, and what is left still
holds. The signature stops them from making new history, not from removing
the newest. So forward the log (below): every forwarded line carries
`chain_seq` and `chain_hash`, the `audit_checkpoint` events arrive there too,
and `-expect SEQ:HASH` with a value your SIEM kept finds the cut. Without
forwarding, note the `head:` line of a verification somewhere else from time
to time.

**Retention.** With `audit.retention`, rows are only deleted behind a
checkpoint that is itself older than the retention, which becomes the
**anchor**: the chain is then verified from that checkpoint's signature
instead of from the first link. Rows therefore live up to one
`checkpoint_interval` longer. The latest decisions that retention keeps from
before the anchor (see above) stay readable and are no longer covered.
`verify` warns when the anchor is newer than the retention allows, which
means rows were removed early, or that the retention was shorter before.

**Turning it on and off.** On an existing log the first run chains every
row there is, oldest first, in batches of 2,000; rows are protected from
when they get their link, not from when they were written. Turn it off and
rows are no longer chained and retention is no longer held to the anchor;
what was chained still verifies. Turn it on again and the chain goes on
with the rows that were written meanwhile.

**What it does not do.** It does not stop somebody with the signing key, nor
somebody who can write audit rows as stowhouse does: a row that was never
written cannot be missed, and a forged row put in is chained like any other
(`verify` counts rows that appeared behind the sealer as `unchained`). The
JSON lines on `audit.output` are not chained. Losing every signing key and
its public key makes the checkpoints unverifiable: keep the public keys.

Watch `stowhouse_audit_chain_errors_total` and that
`max(stowhouse_audit_chain_head_seq)` rises;
`stowhouse_audit_chain_sealed_total` and
`stowhouse_audit_chain_checkpoints_total` count the work.

### Refused versions

`/ui/refused` and `GET /api/v1/refused` add the refusals up by version
([ADR 0105](adr/0105-refused-versions.md)): which rules refused it, how often,
when last and why.

- **Requests** are refusals of the version itself. **Listings** left it out of
  a package's versions for a client that may never have wanted it. Versions
  that were only listed are hidden unless you ask for them. A client that
  resolves from the listing, as `npm install left-pad@1.3.0` and pip do, does
  not find the version there and never requests it: when someone reports such a
  failure, look for the package with the listed versions shown. An install from
  a lockfile (`npm ci`) requests it.
- **Names outside a proxy's `upstream.include` and `exclude`** are hidden too,
  because a client may ask for any number of them. Filter by the rule
  `upstream:patterns` to see them.
- It counts the last 7 days, or from the date you give, and reads at most the
  500,000 newest events of the log. The page says when that was not enough for
  the time you asked for.
- **Open a version** to see whether it is refused now. stowhouse evaluates it
  from what is cached, as [Asking policy](#asking-policy) does without `-fetch`,
  and proposes the approval that would let it through: that version only, past
  every rule that refuses it. If one advisory is all that refuses it, a waiver
  comes first. An admin goes to the filled-in form and adds a reason, an id and
  the expiry.
- **No approval is proposed** where one would not help or would hide a problem:
  a checksum mismatch, the upstream patterns, a rule that could not decide (fix
  the cause: a feed that does not sync, missing metadata), or a held name, which
  has [its own queue](ui.md).

```sh
curl -H "Authorization: Bearer $STOWHOUSE_ADMIN_TOKEN" \
  "https://stowhouse.example.com/api/v1/refused?repo=npm&since=2026-12-01"
```

### Sign-ins in the audit log

People signing in to the web UI
([ADR 0085](adr/0085-sign-in-audit-events.md)); `repo` is empty:

| `action` | When |
|---|---|
| `user_sign_in` | Someone signed in, locally, through single sign-on, with a directory account or through a reverse proxy; `reason` says which, and the role |
| `user_sign_in_refuse` | A sign-in was refused; `reason` says why, such as `local sign-in: wrong password`, `local sign-in: wrong code` (the password was right) or `single sign-on: no role`, with the name of an entry of `ui.oidc_providers` as in `single sign-on (partner): no role`. `reverse proxy sign-in: wrong proxy secret` and the like are headers that did not come from the proxy |
| `user_lockout` | A wrong password locked a local account, wrong codes locked its two-step sign-in, or was the last one passed on to the directory for that person; `reason` says for how long |
| `user_sign_out` | Someone signed out, or the reverse proxy named somebody else than the session was of. A session that expires has no event |
| `user_session_end` | Someone ended sessions of their own, or an admin those of a user. `reason` ends with `sessions=` and the session's number, `all` or `others` |
| `user_password_change` | Someone changed their password, by choice or because it was a one-time or an expired one, which ends their other sessions |
| `user_password_change_refuse` | The current password they gave for it was wrong |
| `user_mfa_key_add`, `user_mfa_key_remove` | A local user added or removed a security key ([ADR 0142](adr/0142-client-certificates-and-webauthn.md)); the reason has the name they gave it. A refused registration is `user_mfa_refuse`, a refused answer at sign-in `user_sign_in_refuse`. |
| `user_mfa_enrol`, `user_mfa_disable`, `user_mfa_recovery_codes` | A local user set up an authenticator app (or another one), turned two-step sign-in off, or got new recovery codes |
| `user_mfa_refuse` | The password or code they gave for that was wrong |

`coords` is `user:` and who it is about: `local:<username>`, the user ID of an
SSO user (`/ui/users/<id>`), or `unknown` if stowhouse has no such user.
`principal` is who proved to be somebody, so it is `anonymous` for a wrong
password. What was typed is never recorded.

**One event can stand for many refusals.** Each replica records the first of a
kind at once and counts the others for 10 minutes. Then one event has the
number: `local sign-in: wrong password: 41 more since 2026-12-23T10:00:00Z, from
3 addresses`. In the lines on `audit.output`, `attempts` is that number, so add
it up instead of counting lines. In a flood, what goes beyond 50 kinds is
one number under `others, not listed one by one`. The operational log has each
refused password with its address (`"msg":"local sign-in: refused"`). A
replica that is killed loses the numbers it had not written.

To see who is being guessed at:

```sql
SELECT occurred_at, action, name, client_ip, reason FROM audit_log
WHERE action IN ('user_sign_in_refuse', 'user_lockout') AND occurred_at > now() - interval '1 day'
ORDER BY id DESC;
```

or, for one account, `GET /api/v1/audit?package=local:root`.

### Retention

```yaml
audit:
  retention: 400d   # at least 30d; 0, the default, keeps every row
```

Rows older than this are deleted at start and every 6 hours, by one replica
at a time, 1000 rows per statement. **There is no preview, and no way back
but a backup.** To see what would go:

```sql
SELECT count(*), min(occurred_at) FROM audit_log WHERE occurred_at < now() - interval '400 days';
```

- **Two kinds of old rows stay**, because pages show them as the state of a
  version: a package's newest decision, and a version's latest decision while
  it is a refusal. Their principal, client address and owner are taken out.
  An old `allow` goes, and the versions page then shows no decision for that
  version. What clients get does not depend on the rows.
- **Each run that deletes is audited** as `audit_prune` by `system`: a
  `started` event before the first row goes and one with the number at the
  end. `GET /api/v1/audit?action=audit_prune` lists them.
- **The lines on `audit.output` are not touched.** Rotate them yourself.
- Postgres reuses the space after autovacuum but does not return it. After a
  first run that deleted most of a large table, `VACUUM FULL audit_log` does,
  and blocks the table meanwhile (rows queue, then are dropped); `pg_repack`
  does not block.
- A run that fails logs a warning and goes on at the next one. Alert on
  `time() - stowhouse_audit_prune_last_success_timestamp_seconds`; the
  replica that ran has it.

### Forwarding

```yaml
audit:
  forward:
    - name: siem
      url: https://siem.example.com/ingest/stowhouse
      authorization_env: STOWHOUSE_AUDIT_SIEM_AUTHORIZATION   # the whole header: "Bearer ...", "Splunk ..."
    - name: syslog
      url: syslog+tls://logs.example.com:6514
      ca_file: /etc/stowhouse/logs-ca.pem      # instead of the system's authorities
```

Each sink (at most 10) gets every row of the table from its first start on,
in order. `timeout` (default `10s`, 1s to 1m) bounds one attempt.

- **`https`**: a `POST` of JSON lines (`application/x-ndjson`), up to 500
  events or about 1 MiB. Any 2xx means that the receiver has them all.
  Redirects are not followed. A receiver with a format of its own, such as
  Splunk's `/services/collector/event`, needs its raw endpoint or a collector
  (Vector, Fluent Bit, the OpenTelemetry Collector) in between.
- **`syslog+tls`**: RFC 5424 messages with octet counting (RFC 5425), port
  6514 by default. Facility `log audit` (13); severity `warning` for an
  enforced `deny` or `hold`, else `informational`. APP-NAME is `stowhouse`,
  MSGID the action, and the message is the event as JSON in ASCII, at most
  8192 bytes; a `reason` cut for that comes with `"truncated":true`.
- `http` and `syslog+tcp` (port 601), and any receiver on a loopback, private
  or otherwise internal address, need `allow_private_addresses: true`.
- The JSON has the line's fields except those only a line has, and `id`, the
  row's. **It has client addresses and user names**: treat the receiver
  accordingly.

What to expect:

- Events arrive 10 to 25 seconds late. Requests never wait for a sink.
- **At least once**: a crash or a lost answer sends up to one batch again.
  Tell events apart by `id` and `time`.
- **An outage loses nothing until the retention deletes the rows.** Attempts
  go on for ever, at most about 5 minutes apart. A wrong credential counts as
  an outage. Syslog is weaker: it acknowledges nothing, so a receiver that
  crashes can lose what it had just been sent.
- Rows dropped before they reached the database
  (`stowhouse_audit_dropped_total`, `stowhouse_audit_store_errors_total`) are
  not forwarded. Ship the lines as well if you need every event.
- A sink's position is stored under its name. A renamed sink starts anew,
  with now; one that was removed and comes back continues where it was. To
  forget one: `DELETE FROM audit_forwards WHERE sink = '...'`.

### Export

```sh
curl -fH "Authorization: Bearer $TOKEN" \
  "$S/api/v1/audit?format=csv&repo=npm&since=2026-01-01&until=2026-04-01" -o audit.csv
```

or **Export CSV** on the audit page, with its filters. Dates are UTC and
`until` is exclusive. It holds every selected event, newest first, as of its
start; if the retention runs meanwhile, rows it deletes may be missing. A
connection that breaks is an incomplete export (`curl` exits with 18): start
again. At most 4 run at once on a replica; more get 429.

A value that a spreadsheet would run as a formula has an apostrophe in front,
so `@types/node` is `'@types/node`. Use the JSON for programs.

## Metrics

`metrics.path` (default `/metrics`) serves the Prometheus text format on the
main listener, unauthenticated by default. Anything that routes `/` to
stowhouse (a reverse proxy, Ingress or Gateway route) exposes it, so route
only the client-facing prefixes (`/repository/`, `/v2/`, `/api/v1/`, and
`/ui/` with the web UI) or block the path at your proxy, and in production
set `metrics.require_token: true` and scrape with a token whose
repositories are `["*"]` and whose scope is `read` (the default; `admin`
also passes, but Prometheus needs no more than `read`), with Prometheus
`authorization: {credentials_file: ...}`. That token can read every
repository, so give Prometheus a token of its own. Over plain http the
token crosses the network unencrypted. The Helm chart's production
example does all of this (docs/helm.md, "Metrics"). Label
values come only from configuration and small fixed sets, never package
names or client addresses. The main families:

| Metric | Labels |
|---|---|
| `stowhouse_http_requests_total`, `stowhouse_http_request_duration_seconds` | `repo` (empty for built-in endpoints), `code_class`, `method` |
| `stowhouse_policy_verdicts_total` | `repo`, `rule`, `verdict` |
| `stowhouse_policy_decisions_total`, `stowhouse_policy_rule_errors_total` | `repo`, `rule`, ... |
| `stowhouse_policy_cache_total` | `repo`, `result` |
| `stowhouse_policy_dry_run` | `repo` (1 in policy dry-run, never refuses; 0 enforcing) |
| `stowhouse_upstream_requests_total`, `stowhouse_upstream_request_duration_seconds` | `repo` (a go repository's checksum database is `<repo>/sumdb`), `kind` (`metadata`, `artifact`, `token` for a bearer token request, or `query` for an npm or Composer audit), ... |
| `stowhouse_upstream_breaker_state` | `repo` (as above; 0 closed, 1 open, 2 half-open) |
| `stowhouse_upstream_offline` | `repo` (1 with `upstream.offline`, 0 otherwise; proxies only) |
| `stowhouse_cache_results_total` | `repo`, `kind`, `result` (hit, miss, stale, offline, ...) |
| `stowhouse_osv_sync_total`, `stowhouse_osv_records`, `stowhouse_osv_last_success_timestamp_seconds` (the last success this replica knows of: set from the shared feed state at start, then by its own syncs) | `ecosystem` |
| `stowhouse_osv_vulnerability_records` (absent without `osv.vulnerabilities`, with which the last success above is the older of the two feeds') | `ecosystem` |
| `stowhouse_exploit_feed_sync_total`, `stowhouse_exploit_feed_records`, `stowhouse_exploit_feed_last_success_timestamp_seconds` (as for OSV above; absent without `exploit_feeds`) | `feed` (`kev`, `epss`), and `outcome` on the counter |
| `stowhouse_osv_dropped_affected_total` (advisory entries left out as unstorable, so not blocked) | `ecosystem` |
| `stowhouse_blob_gc_runs_total`, `stowhouse_blob_gc_last_success_timestamp_seconds`, `stowhouse_blob_gc_run_duration_seconds` | `mode` (`dry-run`, `delete`), and `result` on the runs counter |
| `stowhouse_scan_scans_total`, `stowhouse_scan_duration_seconds`, `stowhouse_scan_rounds_total`, `stowhouse_scan_last_round_timestamp_seconds` | `scanner`, and `result` (`success`, `error`) on the counters (ADR 0042) |
| `stowhouse_blob_gc_listed_blobs`, `stowhouse_blob_gc_listed_bytes`, `stowhouse_blob_gc_candidates`, `stowhouse_blob_gc_deleted_blobs_total`, `stowhouse_blob_gc_deleted_bytes_total`, `stowhouse_blob_gc_brake_total`, `stowhouse_blob_gc_pins`, `stowhouse_blob_gc_put_waits_total` (writes that waited for a deletion of the same digest) | none |
| `stowhouse_webhook_events_total`, `stowhouse_webhook_dropped_total`, `stowhouse_webhook_deliveries_total`, `stowhouse_webhook_delivery_duration_seconds` | `webhook`, and `event`, `reason` (`outbox_full`, `buffer_full`, `too_large`) or `result` (`delivered`, `retry`, `dead`) on the counters |
| `stowhouse_webhook_pending`, `stowhouse_webhook_dead`, `stowhouse_webhook_oldest_pending_age_seconds` (every replica reports the same outbox: use `max`, not `sum`) | `webhook` |
| `stowhouse_webhook_refusals_coalesced_total` | none |
| `stowhouse_metadata_retries_total` (metadata reads sent again after their connection failed), `stowhouse_s3_retries_total` (S3 requests sent again) | none |
| `stowhouse_blob_store_retries_total` (requests to a remote blob store sent again; for `s3` the same count as `stowhouse_s3_retries_total`) | `store` (`s3`, `azure`, `gcs`) |
| `stowhouse_blob_fallback_reads_total` (reads during a [move of the blobs](#moving-the-blobs-to-another-store) that found nothing in `storage.blob` and asked the other store) | `result` (`found`, `missing`) |
| `stowhouse_blob_redirects_total` (blob downloads of repositories with [`oci.redirect_downloads`](#downloads-from-the-object-store) that were redirected, or could not be because signing failed; alert on `failed`) | `repo`, `result` (`redirected`, `failed`) |
| `stowhouse_inspect_artifacts_total`, `stowhouse_inspect_duration_seconds`, `stowhouse_inspect_secrets_total`, `stowhouse_inspect_rounds_total`, `stowhouse_inspect_last_round_timestamp_seconds` ([content inspection](#content-inspection)) | `state` (`done`, `skipped`, `failed`) on the first two, `rule` on the secrets, `result` (`success`, `error`) on the rounds |
| `stowhouse_upstream_sbom_lookups_total` (look-ups of oci proxies with [`oci.index_upstream_sboms`](#sboms-of-upstream-images)) | `repo`, `result` (`indexed`, `none`, `present`, `failed`, `dropped`) |
| `stowhouse_blob_gc_skipped_total` | `reason` (`referenced`, `pinned`, `young`, `busy`, `root`, `changed`, `deadline`, `missing`, `failed`) |
| `stowhouse_retention_runs_total`, `stowhouse_retention_last_success_timestamp_seconds`, `stowhouse_retention_run_duration_seconds` | `mode` (`dry-run`, `delete`), and `result` on the runs counter |
| `stowhouse_retention_deleted_units_total` | `repo`, `kind` (`version`, `file`, `cached`, `tag`, `manifest`, `blob_link`, `snapshot_build`) |
| `stowhouse_retention_released_bytes_total`, `stowhouse_retention_brake_total`, `stowhouse_retention_unarmed_total` | `repo` |
| `stowhouse_cache_eviction_runs_total` (eviction runs of proxies with `cache.evict_interval`; they are not counted in the retention run metrics above) | `trigger` (`evict`, `fill`), `result` |
| `stowhouse_retention_kept_on_recheck_total` | `repo`, `reason` (`changed`, `tagged`, `promoted`, `young`, `used`, `rank`, `referenced`, `latest`, `immutable`) |
| `stowhouse_trash_entries`, `stowhouse_trash_bytes` (what the [trash can](#trash-can) holds; the bytes count toward no quota) | `repo` |
| `stowhouse_trash_moved_total` (deletes that went to the trash) | `cause` (`admin`, `client`, `retention`) |
| `stowhouse_trash_restored_total` | none |
| `stowhouse_trash_purged_total` | `reason` (`expired`, `manual`, `emptied`) |
| `stowhouse_replication_lag_seconds` (since the target last reached its source's head), `stowhouse_replication_lag_changes` (source changes not yet applied), `stowhouse_replication_blob_bytes_total`, `stowhouse_replication_last_success_timestamp_seconds` | `repo` (the target repository) |
| `stowhouse_replication_records_total` | `repo`, `op` (`put`, `delete`) |
| `stowhouse_replication_notifications_received_total` (change notifications a target accepted) | `repo`, `result` (`pulling`, `current`, `ignored`) |
| `stowhouse_replication_notifications_rejected_total` (notifications a target refused) | `reason` (`malformed`, `too_large`, `unknown_repository`, `unsigned`, `signature`, `stale`, `secret`) |
| `stowhouse_replication_notified_pull_seconds` (histogram: a notification's arrival to the target holding that position), `stowhouse_replication_propagation_seconds` (histogram: the source recording a change to the target holding it, across two clocks) | `repo` (the target repository) |
| `stowhouse_replication_notifications_sent_total` (on a source: notifications to the targets of `replication.notify`) | `target`, `result` (`delivered`, `failed`, `blocked`) |
| `stowhouse_replication_errors_total` | `repo`, `reason` (`fetch`, `decode`, `blob`, `apply`, `source_changed`, `reseed_required`, `not_empty`, `state`) |
| `stowhouse_replication_retry_records` (refused records retried each round), `stowhouse_replication_retry_dropped_total` (refusals the full retry list could not keep), `stowhouse_replication_deletes_kept_total` (source deletes the target kept because something of its own refers to the key) | `repo` (the target repository) |
| `stowhouse_replication_access_sent_total` (downloads a target reported to its source), `stowhouse_replication_access_errors_total` (reports that failed), on a source `stowhouse_replication_access_reported_total` | `repo`; on a source also `result` (`recorded`, `skipped`) |
| `stowhouse_replication_feed_keys` (keys in the source's change feed, as of the last feed request; an estimate on Postgres) | none |
| `stowhouse_replication_feed_too_large_total` (feed requests refused because a change does not fit in a page) | `repo` (the source repository) |
| `stowhouse_replication_feed_reseed_required_total` (feed requests refused because their cursor is below the re-seed horizon) | `repo` (the source repository) |
| `stowhouse_replication_feed_old_target_total` (feed requests refused below the re-seed horizon that name no bootstrap horizon: a target of a release from before tombstone pruning, which must be upgraded and re-seeded) | `repo` (the source repository) |
| `stowhouse_replication_tombstones_pruned_total` (tombstones pruned from the source's change feed) | none |
| `stowhouse_replication_prune_blocked` (1 while the tombstone pruner waits for database sessions of a release without the re-seed horizon check to disconnect, as of its last run) | none |
| `stowhouse_access_pending`, `stowhouse_access_flushed_rows_total`, `stowhouse_access_flush_errors_total`, `stowhouse_access_dropped_total` | none |
| `stowhouse_blob_gc_dangling` (referenced blobs found missing; alert on any non-zero value) | none |
| `stowhouse_blob_scrub_findings` (damaged blobs not yet repaired, at most 1000; every replica reports the same: use `max`, not `sum`; alert on any non-zero value) | `problem` (`mismatch`, `missing`, `unreadable`) |
| `stowhouse_blob_scrub_problems_total` (problems found by scrub cycles on this replica) | `problem` |
| `stowhouse_blob_scrub_blobs_total`, `stowhouse_blob_scrub_bytes_total` (read by this replica's scrub), `stowhouse_blob_scrub_errors_total` (times it stopped because the blob store or the database failed) | none |
| `stowhouse_blob_scrub_last_completed_timestamp_seconds` (absent until a cycle finishes), `stowhouse_blob_scrub_cycle_progress_ratio` (about the share of the blobs done; 0 when no cycle runs), the same on every replica | none |
| `stowhouse_blob_bytes_served_total` (without what clients fetched from the object store) | `repo` |
| `stowhouse_hosted_uploads_total` (publish requests to hosted repositories) | `repo`, `format`, `result` (`created`, `replaced`, `conflict`, `read_only`, `too_large`, `invalid`, `denied`, `refused` (a policy rule refused the publish), `error`) |
| `stowhouse_hosted_upload_bytes_total` (bytes stored by successful publishes) | `repo` |
| `stowhouse_group_member_requests_total` (requests groups handed their members) | `group`, `member`, `result` (`hit`; `miss`: next member asked; `refused`: final; `error`: next member asked) |
| `stowhouse_integrity_failures_total` (fetched content refused for not matching its published digest: Go checksum database) | `repo` |
| `stowhouse_search_index_work_total` (proxy documents the package search indexer did not index at once) | `repo`, `result` (`skipped`: every indexer slot busy, kept to retry; `retried`: indexing started again on a 304; `dropped`: given up because the retry list was full, or, for a maven, oci, apt or rpm package, because too many waited: the hourly backfill indexes it) |
| `stowhouse_search_index_pending` (skipped documents waiting for a retry) | |
| `stowhouse_audit_dropped_total`, `stowhouse_audit_store_errors_total` | |
| `stowhouse_audit_pruned_total` (audit rows deleted by `audit.retention`), `stowhouse_audit_prune_last_success_timestamp_seconds` (on the replica that ran) | |
| `stowhouse_audit_prune_runs_total` | `result` (`success`, `error`) |
| `stowhouse_audit_forwarded_total` (events a sink took, repeated ones included), `stowhouse_audit_forward_errors_total` (failed attempts) | `sink` |
| `stowhouse_audit_forward_lost_total` (events a sink will never get) | `sink`, `reason` (`pruned`: deleted by the retention first; `too_large`: refused for its size) |
| `stowhouse_audit_forward_lag_seconds` (age of the oldest event a sink has not got; the same on every replica) | `sink` |
| `stowhouse_audit_chain_sealed_total` (audit rows given a link of the hash chain), `stowhouse_audit_chain_checkpoints_total` (checkpoints signed), `stowhouse_audit_chain_errors_total` (failed attempts, repeated), `stowhouse_audit_chain_head_seq` (the last link; use max) | none |
| `stowhouse_notification_mails_total` (recipients of notification mails) | `webhook` (`mail:<rule>`), `result` (`sent`, `refused`, `rate_limited`, `over_recipient_bound`, `no_recipient`) |
| `stowhouse_auth_failures_total` | `repo` (empty for `/metrics`), `reason` (`missing`, `malformed`, `invalid`, `address`: a valid token from outside its [`allowed_cidrs`](#address-ranges-of-tokens), `forbidden`, `rate_limited`) |
| `stowhouse_rate_limited_requests_total` (requests refused by [`server.rate_limits`](#request-rate-limits)) | `repo` (empty for an endpoint of no repository), `kind` (`principal`, `anonymous`, `agent_run`) |
| `stowhouse_auth_tokens_file_reloads_total` | `outcome` (`ok`, `error`: the previous tokens stay active) |
| `stowhouse_tls_certificate_expiry_timestamp_seconds` (end of the certificate in use; absent without `server.tls`) | |
| `stowhouse_tls_client_ca_reloads_total` (readings of `server.tls.client_auth` files that changed; absent without it) | `outcome` (`ok`; `error`: the previous content stays in force; counted every 10 s while it lasts) |
| `stowhouse_auth_client_certificates_total` (requests decided by a [client certificate](#client-certificates)) | `result` (`accepted`: a rule matched; `unmatched`: verified, no rule; `refused`: no longer verifies; `address`: outside the rule's `allowed_cidrs`) |
| `stowhouse_tls_certificate_reloads_total` (readings of a certificate or key that changed) | `outcome` (`ok`; `error`: the previous pair stays in use; counted every 10 s while it lasts) |
| `stowhouse_kms_requests_total` (requests to the Vault that holds a [signing key](#a-signing-key-that-stays-in-vault); absent without one) | `key` (the name in `signing_keys`), `operation` (`public_key`, `sign`), `outcome` (`ok`; `unavailable`: no answer or a server that cannot serve now; `error`: refused) |
| `stowhouse_kms_request_duration_seconds` (how long such a request took) | `operation` |
| `stowhouse_signed_index_stale` (1 while a hosted apt or rpm repository serves the index it signed last because Vault is unavailable) | `repo` |
| `stowhouse_upstream_credentials` (files in `upstream_credentials.dir`) | `state` (`usable`: with its present or its previous content; `invalid`: the present content cannot be used) |
| `stowhouse_upstream_credentials_reloads_total` (readings of that directory) | `outcome` (`ok`: something changed; `error`: the directory or a file cannot be used) |
| `stowhouse_runtime_repositories` (runtime repositories this replica serves) | |
| `stowhouse_runtime_repository_invalid` (1 for a stored runtime repository that no longer validates and is not served) | `repo` |
| `stowhouse_runtime_repository_loads_total` (loads after a change) | `outcome` (`ok`, `error`: the previous set stays served) |
| `stowhouse_runtime_rule_invalid` (1 for a stored runtime policy rule that no longer validates and is not applied; runtime repositories naming it are not served) | `rule` |
| `stowhouse_repository_info` (always 1 per served repository; join on `repo` to group any per-repository family by type or format) | `repo`, `type` (`proxy`, `hosted`, `group`), `format` |
| `stowhouse_ready` (1 when this replica's last readiness check passed, 0 when it failed or the replica is draining; see [Readiness](#readiness)) | |
| `stowhouse_readiness_check_failures_total` (failed readiness checks; every check's series starts at 0. Checks run every 10 s plus one per `/readyz` request, so a metadata store outage counts at least 6 a minute) | `check` (`metadata_store`, `blob_store`, `osv`, `exploit_feeds`) |
| `stowhouse_build_info`, `go_*`, `process_start_time_seconds` | |

Useful alerts: the breaker open for a long time; no OSV success in several
sync intervals (`time() - stowhouse_osv_last_success_timestamp_seconds`,
the newest across replicas: each starts from the shared feed state's last
success and then counts its own syncs), and the same of
`stowhouse_exploit_feed_last_success_timestamp_seconds`; audit drops or store errors above zero;
`stowhouse_audit_forward_lag_seconds` above half an hour, or any
`stowhouse_audit_forward_lost_total` increase; a rising
`stowhouse_auth_failures_total{reason=~"invalid|rate_limited"}` (guessing,
or a revoked token still in use); any increase with the reason `address` (a token
used from where it should not be); any tokens file reload error; with
`server.tls`, `stowhouse_tls_certificate_expiry_timestamp_seconds - time()`
below the time you need to renew by hand, and any
`stowhouse_tls_certificate_reloads_total{outcome="error"}` increase that lasts; any
`stowhouse_integrity_failures_total` increase; with the scrub on, any
`stowhouse_blob_scrub_findings` above zero, and
`time() - stowhouse_blob_scrub_last_completed_timestamp_seconds` over two
intervals; OSV dropped affected
entries above zero; `stowhouse_policy_dry_run == 1` once dogfooding is meant
to be over; any `stowhouse_runtime_repository_invalid` or
`stowhouse_runtime_rule_invalid` series, or a
`stowhouse_runtime_repository_loads_total{outcome="error"}` increase (a
runtime repository or rule is not being applied as stored).

For example, requests by format and status class, and the share served
without asking upstream:

```promql
sum by (format, code_class) (
  rate(stowhouse_http_requests_total[5m])
  * on (instance, repo) group_left (format) stowhouse_repository_info)

sum by (repo) (rate(stowhouse_cache_results_total{result=~"hit|negative_hit|revalidated|stale"}[1h]))
  / sum by (repo) (rate(stowhouse_cache_results_total[1h]))
```

The chart can install these alerts as a PrometheusRule
(`prometheusRule.enabled`, see [helm.md](helm.md#metrics)).

Each proxy repository's integrity-failure, stale-answer and upstream-error
(no response, 5xx) counters start at 0 when it is built, so the first such
event shows as an `increase()`. Repositories added at runtime get the same
per-repository series as file ones; a deleted runtime repository's gauges (breaker state, dry-run) and the
counters created at 0 are removed, while its other counters stay until the process restarts (every family
is capped; series past the cap fold into one overflow series, counted by
`stowhouse_metrics_series_overflow_total`).

## Dogfooding in dry-run

To run stowhouse beside an existing proxy (Nexus, Artifactory) before it
enforces anything, put repositories in policy dry-run:

```yaml
policy:
  dry_run: true          # default for every repository
repositories:
  - name: npm
    # ...
    dry_run: false       # this one enforces anyway; omit to inherit
```

A repository's effective setting is its own `dry_run` when set, otherwise
`policy.dry_run` (default `false`). In dry-run every rule is evaluated as if
its own `dry_run` were true: nothing is refused, including by a
`fail-closed` rule that cannot decide (an OSV feed that never synced), and
every would-refuse is visible:

- **Audit log**: a `decision` line with `"decision":"allow"`,
  `"dry_run":true`, `dry_run_rules` naming the rules and a reason starting
  `allowed; dry-run rule <rule> would deny`. The artifact's `serve` line has
  `"dry_run":true` too.
- **Metrics**: `stowhouse_policy_decisions_total{dry_run="true",verdict="deny"}`
  counts would-refuse outcomes per rule, and `stowhouse_policy_dry_run{repo}`
  is 1 for every repository that is not enforcing.
- **Startup log**: one WARN per repository in dry-run.
- **Response header**: metadata responses (packuments, project pages) carry
  `Stowhouse-Policy: dry-run would-refuse <count>` (versions with a finding)
  and artifact downloads `Stowhouse-Policy: dry-run would-refuse <rule>[,<rule>]`.
  Use `npm --loglevel http` or `curl -I` to see it. The metadata ETag covers
  the would-refuse set, so a revalidation never confirms a stale header.
  The artifact header is informational: a shared cache in front of
  stowhouse may keep the one it first saw.

Readiness ignores repositories in dry-run. The setting is part of the
decision cache key, so switching a repository to enforcing takes effect on
the next request on every replica (after the config is rolled out), without
waiting for `decision_cache_ttl`. Before switching, review the would-refuse
lines: each one is an install that enforcement will break.

## Logs

Operational logs are JSON lines on stderr (log/slog). They never contain
the Postgres connection string, blob store credentials, tokens or `Authorization`
headers. Connection errors may
name the database host, user and database, never the password.

`log.level` (`debug`, `info`, `warn`, `error`; default `info`) is the least
severe level written. It is read at startup and can be overridden while the
server runs ([below](#changing-the-log-level-without-a-restart)). `warn` and `error` also drop the
access log, whose lines are `INFO`; the audit log is not affected. `debug`
adds a line per request to an upstream (`"msg":"upstream request"` with the
repository, host, status and duration; status 0 is a request that failed).

### Changing the log level without a restart

An admin can change the level while the server runs
([ADR 0155](adr/0155-operations-and-packaging-depth.md)), on the settings
page of the web UI (**Global settings**, section **Log level**) or through
the admin API:

```sh
# Debug everywhere for 15 minutes, then back to the file's level by itself.
curl -X PUT https://stowhouse.example.com/api/v1/log-level \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"level": "debug", "expires_in_seconds": 900}'

# Only the upstream requests at debug, until changed.
curl -X PUT .../api/v1/log-level ... -d '{"components": {"upstream": "debug"}}'

# What this replica logs at, and why.
curl https://stowhouse.example.com/api/v1/log-level -H "Authorization: Bearer $TOKEN"

# Remove the override.
curl -X DELETE .../api/v1/log-level -H "Authorization: Bearer $ADMIN_TOKEN"
```

- `log.level` of the file stays the default: it is what a replica logs at
  when no override is set, after an override expired, and when the database
  cannot be read at startup. An override survives a restart until it
  expires or is removed.
- The override is one row in PostgreSQL. The replica that takes the change
  applies it at once; every other replica reads the row each
  `runtime_repositories.poll_interval`, 30 seconds at most, and logs
  `log level: changed at runtime` when it applies one. `GET` answers for the
  replica that happens to serve the request.
- `expires_in_seconds` is at most 604800 (7 days); the UI offers 15 minutes
  to 24 hours and "until changed". At the expiry every replica goes back to
  its file's level by its own clock, without a write, and logs
  `log level: the runtime override expired` once. The expiry itself is not
  an audit event.
- `components` (at most 16) gives single components a level of their own,
  which replaces the general level for their lines, so it can also quieten
  one. A component is the text before the first colon of a line's `msg`
  (`"oidc: key set refresh failed"` is of `oidc`), or its first word when it
  has no colon (`"upstream request"` is of `upstream`), in lower case. The
  names are not a fixed list: read them off the log. The access log's lines
  (`"http request"`) are of component `http`.
- Every change is in the audit log as `log_level_set`, with who made it and
  what it set. The audit log itself is never affected by the level.
- A viewer can read the level; only an admin changes it. Without the web UI
  (`ui.enabled: false`) there is no admin API and so no way to change the
  level but the file.

Debug lines can name repositories, upstream hosts, package coordinates and
principals. They never hold credentials, but they are more than the default
log tells: prefer an expiry.

### Request IDs and traces

Every response has an `X-Request-Id` header, and every log line about the
request has the same value as `request_id`
([ADR 0117](adr/0117-observability.md)). Ask a user for it, then search the
log. A client or a proxy in front can send its own `X-Request-Id`: 1 to 64
letters, digits, `-`, `_` and `.`. Anything else is replaced. Clients choose
the value, so do not rely on it as evidence.

A valid W3C `traceparent` header adds `trace_id`. stowhouse records no spans.
To let an upstream of your own join the trace:

```yaml
repositories:
  - name: npm-internal
    # ...
    upstream:
      url: https://npm.corp.example.com
      forward_traceparent: true   # default false; repositories in the file only
```

The header then goes to that upstream's own host as the client sent it, not
to artifact hosts, redirects elsewhere or token realms. Leave it off for
public registries: they would learn which requests belong to one build.
`tracestate` and `baggage` are never passed on. When several requests wait
for one upstream fetch, it carries the trace of the first.

### Access log

With `server.access_log: true` (the default) every HTTP request is logged
once it completes, as one INFO line with `"msg":"http request"`:

```json
{"time":"...","level":"INFO","msg":"http request","method":"GET","repo":"go","path":"/repository/go/sumdb/sum.golang.org/lookup/github.com/spf13/pflag@v1.0.5","status":200,"bytes":402,"duration_ms":38,"principal":"ci","client_ip":"10.42.3.17","user_agent":"Go-http-client/1.1","request_id":"9f3c2f0c7f8e4b8a90c5b7a1d2e3f405"}
```

| Field | Meaning |
|---|---|
| `method`, `path` | The request line; the path without its query string (truncated at 1 KiB) |
| `repo` | The repository, or empty for `/metrics`, `/version` and unknown paths |
| `status`, `bytes` | Response status and body bytes written (a client that disconnects mid-download shows the bytes sent) |
| `duration_ms` | From the request reaching stowhouse to the handler returning |
| `principal` | The token name or `anonymous`; empty when authentication refused the request (401, or 429 after too many failures) |
| `client_ip` | As in the audit log: the peer, or the forwarded address from a `server.trusted_proxies` peer |
| `user_agent` | Truncated at 256 bytes |
| `aborted` | `true` when stowhouse cut the response off, such as a download whose upstream failed midway; absent otherwise. `status` is then what was sent before that, 0 for nothing |
| `request_id`, `trace_id` | See [Request IDs and traces](#request-ids-and-traces); `trace_id` only with a valid `traceparent` |

It never records the `Authorization` header or query strings. Probe
requests (`/healthz`, `/readyz`) are left out unless
`server.access_log_probes: true`. At a few thousand requests per second the
access log dominates log volume; set `access_log: false` to rely on the
audit log (refusals and artifacts served) and the metrics instead.

## Profiles

To find out where a running server spends CPU or memory, turn on the Go
profiles ([ADR 0117](adr/0117-observability.md)):

```yaml
profiling:
  listen: "127.0.0.1:6060"   # a loopback IP address; default: off
```

```sh
go tool pprof http://127.0.0.1:6060/debug/pprof/profile?seconds=30   # CPU
go tool pprof http://127.0.0.1:6060/debug/pprof/heap
curl -s 'http://127.0.0.1:6060/debug/pprof/goroutine?debug=1'        # what it waits for
```

- Any address that is not loopback is refused, and the main listener never
  serves profiles. In Kubernetes use `kubectl port-forward POD 6060`; other
  containers of the pod can reach it too.
- Anyone who can connect can read the profiles, and taking one costs CPU.
  Turn it off again afterwards.
- The listener does not start twice on one address: replicas on one machine
  need a port each.

## Support bundle

`stowhouse support-bundle` collects what someone who helps you asks for first
into one ZIP file ([ADR 0117](adr/0117-observability.md)):

```sh
stowhouse support-bundle -config FILE -out support.zip
kubectl exec POD -- stowhouse support-bundle -config FILE -out - > support.zip
```

Run it where the server runs, with the server's configuration and environment.
It changes nothing and can run beside a serving replica.

| File | Content |
|---|---|
| `manifest.json` | The version of stowhouse, when it was made, and which parts are included |
| `config.yaml` | The effective configuration, with `(withheld)` for all but what is known to be harmless |
| `schema.json` | The schema migrations, as `stowhouse migrate status -json` prints them |
| `jobs.json` | What the database records of garbage collection, retention, the scrub, OSV and exploit feed syncs, scans, replication, webhooks, audit forwarding, usage and imports |
| `metrics.txt` | The metrics of the running server |

- **It holds no secrets**: no tokens or their digests, connection strings,
  names of secret variables (only whether each is set), or paths and queries of
  URLs. Of a job's error it says only that there is one. **It does name your
  repositories, hosts, rules, webhooks and audit sinks**: read it before you
  send it.
- A part that cannot be read is left out, with the reason on stderr. The
  command still succeeds, so it works while the database or the server is down.
- The metrics come from `server.listen` on this machine. Name another address
  with `-server URL`, for example after `serve -listen`. With `server.tls` they
  are read over https; the certificate must be for the host of
  `server.base_url`, or for the one in `-server`. With
  `metrics.require_token`, put a token that may read them in a variable and
  name it with `-metrics-token-env NAME`; it is sent only over https or to
  loopback.
- With several replicas, the metrics are those of the one asked. The log is
  not included: add the lines around the problem yourself.
- The file has mode 0600. An existing file is never replaced.
