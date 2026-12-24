# 0009 PostgreSQL is the only metadata store

Date: 2026-11-21
Status: Accepted. Amends ADR 0004: replaces its "SQLite for a single node or
Postgres for several" with Postgres only.

## Context

ADR 0004 put metadata in SQLite for a single node or Postgres for several,
and required every store to have both. The plan was SQLite in M1 and Postgres
in M5. stowhouse is meant for production from its first release, and a
proxy that sits in front of every install has to survive losing a node. So
M1 has to run as several replicas, which SQLite cannot serve.

Keeping both backends would double the store code and its tests, and the
backend that only works on one node would get the less exercised code paths.

## Decision

- PostgreSQL is the only metadata store from M1 on. SQLite is removed.
- The driver is `github.com/jackc/pgx/v5` with its `pgxpool` pool. It is pure
  Go, so ADR 0006 still holds.
- The connection string is never in the configuration file:
  `storage.metadata.postgres.dsn_env` names the environment variable that
  holds it (default `STOWHOUSE_POSTGRES_DSN`), as the S3 credentials do.
  Errors name the variable, never its value.
- Several replicas share one database and one schema
  (`storage.metadata.postgres.schema`, default `public`), so nothing may
  assume a single process:
  - Schema migrations are embedded SQL files, applied in order, each in its
    own transaction and recorded in `schema_migrations`, under a Postgres
    advisory lock, so replicas that start together migrate once. A database
    newer than the binary is refused, never migrated down.
  - Writes are upserts or single transactions that stay correct when
    replicas race.
  - Work that must run once per cluster at a time (the OSV sync, decision
    cache garbage collection) takes a session advisory lock through
    `meta.Locker.TryLock`. The lock prevents duplicate work, not damage, so
    work under it must stay safe to repeat.
- Tests that need Postgres read `STOWHOUSE_TEST_POSTGRES_DSN` and skip when it
  is unset. Each test creates and drops its own schema. CI runs them against
  a Postgres service container.

## Consequences

- A deployment needs a Postgres server even for one node. A small or test
  install can use any Postgres, for example a container next to stowhouse.
- `storage.metadata.type: sqlite` configurations stop working. No release
  shipped SQLite, so there is no data to migrate.
- The Postgres integration tests do not run on macOS CI runners, which have
  no service containers, or locally without a database. The interfaces have
  fakes so that the rest of the code is tested without Postgres.
- Session advisory locks need a session per client. Put a connection pooler
  such as PgBouncer only in session mode in front of stowhouse. Transaction
  mode breaks the locks.
- Audit log retention (time-based deletion, or monthly partitions) is M5
  work. Until then the audit table only grows.

## Amendment (2026-12-24): `stowhouse migrate status` (issue #393)

Migrations run at startup, so an operator learnt what an upgrade does to the
database from the release notes only. `stowhouse migrate status`, run with the
new binary, reports it from the database itself.

- **It never writes.** It does not open the store, since that migrates. It
  uses one read-only transaction with short timeouts and takes no advisory
  lock, so it runs beside serving replicas. While a migration holds a table
  exclusively it gives up after two seconds and says so.
- **What blocks writes is derived from the SQL**, by a small classifier that
  knows the statements migrations use (`internal/meta/migrationsql.go`).
  A list or a header kept by hand was rejected: released files are pinned by
  hash and cannot get a header, and a list would have to be edited with every
  migration and could be wrong unnoticed. What the classifier does not
  recognise is reported as unknown, never as harmless.
  `TestClassifierSeesEveryLock` applies every migration and fails if Postgres
  holds a lock that writes wait for and the classifier neither reports it nor
  says unknown. A new migration needs no entry anywhere.
- **It is stricter than the server about the recorded versions.** The server
  checks only that the database is not newer. The command also refuses gaps
  and other names, and says that the server would start.
- **Exit status 4 is "pending"**: 1 and 2 are errors as everywhere, and 3 is
  "another run holds the lock" in every other command.
- **The name** is shared with `stowhouse migrate nexus|artifactory` (ADR
  0074), which imports from other registries; the usage texts tell them apart.
