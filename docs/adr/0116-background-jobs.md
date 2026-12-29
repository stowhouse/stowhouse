# 0116 One list of the background jobs, and a way to run one now

Date: 2026-12-24
Status: Accepted (issue #399). Builds on ADR 0004 (stateless nodes), ADR 0007
(the configuration file), ADR 0028 (cluster locks), ADR 0038 and 0040 (garbage
collection and retention runs) and ADR 0063 (roles per repository).

## Context

stowhouse does a good deal by itself. Each piece has its own interval; only
garbage collection, retention and the usage recount could be seen and started
in the UI or through the API. Of most of the others nobody could say whether
they had ever run: there was a log line on one of the replicas, if that.

What there is, how it is kept to one replica, and what was on record before
this decision:

| Job | Schedule | Cluster lock | On record before |
|---|---|---|---|
| `blob-gc` | `gc.interval`, with `gc.enabled` | `blob-gc` | `gc_runs`, every run |
| `retention` | `retention.interval`, with `retention.enabled` | `retention` | `retention_runs`, every run |
| `cache-eviction` | each proxy's `cache.evict_interval`, and after it stored files | `cache-evict` | `retention_runs`, when something was over budget |
| `usage-reconcile` | `usage.reconcile_interval` | `usage-reconcile` | a time per repository; no failures |
| `blob-scrub` | `gc.scrub.interval`, with `gc.scrub.enabled`; looks each minute | `blob-scrub` | `blob_scrub`: the cycle and the last complete one; no failures |
| `blob-pin-purge` | hourly | `blob-pin-gc` | nothing |
| `osv-sync:<ecosystem>` | `osv.sync_interval`, with `osv.enabled` | `osv-sync:<ecosystem>` | feed state: last attempt, success and error |
| `exploit-sync:<feed>` | `exploit_feeds.<feed>.sync_interval`, with its `enabled` | `exploit-sync:<feed>` | feed state, as for OSV |
| `vulnerability-rescan` | `scan.poll_interval`, with `scan.enabled` | `scan-rescan` | scan results; not the rounds |
| `replication:<repository>` | `replication.interval` of the repository | `replication:<repository>` | replication state; no failure before the first contact |
| `replication-config` | `replication.config.interval` | `replication-config` | the state of taking over the runtime configuration ([0125](0125-replicated-runtime-configuration.md)) |
| `replication-tombstone-prune` | hourly, with `replication.source` and `tombstone_retention` | `replication-prune` | the time of the next run |
| `audit-retention` | every 6 hours, with `audit.retention` | `audit-retention` | an audit event, when it deleted something |
| `audit-forward:<sink>` | all the time | `audit-forward:<sink>` | the position of the sink |
| `webhook-delivery` | all the time | none: rows are leased | each delivery |
| `webhook-delivery-prune` | hourly | none: rows are skipped when locked | nothing |
| `search-backfill` | hourly | `search-backfill` | nothing |
| `decision-cache-gc` | `policy.gc_interval` | `decision-gc` | nothing |
| `negative-cache-gc` | `policy.gc_interval` | `document-gc` | nothing |
| `session-gc` | `policy.gc_interval` | `session-gc` | nothing |
| `agent-run-gc` | `policy.gc_interval` | `agent-run-gc` | nothing ([0134](0134-agent-runs.md)) |
| `oci-upload-sweep` | `policy.gc_interval` | none: deleting twice is harmless | nothing |

Not in the list are the loops that only refresh one node's memory (tokens,
federation rules, runtime repositories, held names, approvals, credentials,
the Sigstore root, readiness) or write it out (the audit writer, last
downloads). They have no state for the cluster, and starting one on one
replica would mean nothing.

## Decision

### 1. One list, read from the database

`GET /api/v1/jobs`, `GET /api/v1/jobs/{id}` and the page `/ui/jobs` show every
job above, also those that are off, with the reason. Every replica answers the
same, because nothing comes from the replica's memory:

- **Last run**: from the job's own history or state where it has one, else
  from the new table `job_runs`.
- **Running**: whether a session holds the job's lock, read from `pg_locks`.
  Reading takes no lock, so looking at the page never makes a replica skip its
  work. A job without a lock has `running: null`: it is not known.
- **Next run**: `next_run_by`, a latest time and not an appointment. Every
  replica has a timer of its own, counted from its start, so the next run
  comes at most one interval after the last while the replicas stay up. After
  a restart it can be later. It is null when there is no last run.

It assumes that the replicas have the same configuration file, as ADR 0028
does: schedules, and what is disabled, come from the file of the replica that
answers.

### 2. `job_runs`: the last run, and only that

The last run of about half the jobs, and the failures of three more, could not be known without a new record. `job_runs`
has one row per job (trigger, start, end, last success, reason of a failure),
replaced by each run and stamped by the database's clock. It is not a history:
a job that runs each minute would fill one, and the jobs whose history matters
have theirs. Names are from a fixed list, or a replicated repository's, so the
table stays small. The row is written while the job still holds its lock, so
rows are never out of order. A run cut short because its server stops is not
recorded: it says nothing about the job, which another replica runs next.

A failure to write the row is logged and does not fail the job.

### 3. Run now is the schedule's run, earlier

`POST /api/v1/jobs/{id}/run` starts a job on the replica that is asked, in the
background, and answers 202. It calls the function the timer calls:

- It has no parameters. Garbage collection and retention run in the mode of
  the configuration file and are never forced, so a dry run stays one and the
  brakes hold. Who wants another mode uses their own endpoints.
- A job that is off in the configuration cannot be started: 409 `disabled`.
- It takes the job's own lock. While a run goes on the answer is 409 `busy`. If
  another replica takes the lock between the answer and the run, that
  replica's run is the one that happens.
- The jobs that run all the time, and cache eviction, which decides by itself
  every ten seconds, cannot be started: 409 `unsupported`.
- Some jobs normally look at a stored time first to see whether a run is due,
  and skip that look here: the OSV sync, the usage recount, the scrub (a cycle
  that was stopped goes on; otherwise a new one starts, at the configured
  rate) and the tombstone prune (which still deletes only what is older than
  `tombstone_retention`).

Only administrators may (`ActionJobs`); viewers may read the list, and people
with roles on single repositories see none of it (ADR 0063). Each start is
audited as `job_run` with who asked. In the UI the form has the CSRF token as
every form, and a job that deletes content or audit events by a rule of its
own asks once more: garbage collection and retention in delete mode, the trash
purge and audit retention. Replication does not ask. It repeats what its source
did, deletes among it, and a run started by hand does only what the next one
would within `replication.interval`, so a second question would protect nothing.

### 4. What a failure shows

An error's text can name internal hosts, database sessions and paths. The list
says only which kind of failure it was (timed out, lost its lock, failed), from
a fixed set of sentences, and that the log has the rest. That also goes for
errors that garbage collection, retention, the OSV sync and replication store:
their own pages decide who may read those.

### 5. Schedules stay in the file

The list names the configuration key of each schedule and does not edit it
(ADR 0007).

## Not done

- **Which replica runs a job.** Replicas have no name that means something to
  a reader, and a host name or address is internal. The list says that a job
  runs, not where.
- **A history** of the jobs that have none, and metrics per job beyond those
  that exist.
- **Pausing a job.** That is the configuration's `enabled`.
- Runs of the command line are not recorded, except garbage collection's and
  retention's, which have always been.

## Consequences

- Migration `job_runs`, additive. During a rolling upgrade the runs of replicas
  of the previous release are not in the table, so a job can look older than it
  is until they are gone.
- Each run of a job writes one more row; the most frequent is the rescan, once
  per `scan.poll_interval`.
- A new job must be added to `backgroundJobs` in `internal/server/jobs.go`.
- Database backups contain `job_runs`; bundles and replication never carry it.
