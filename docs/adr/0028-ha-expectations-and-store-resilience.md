# 0028 HA expectations and store resilience

Date: 2026-11-26
Status: Accepted

## Context

Replicas are stateless (ADR 0004) and share one Postgres (ADR 0009) and one
blob store, so "high availability" comes down to what one replica does when
something it depends on fails for a moment: a Postgres failover, a database
restart, a peer node that dies without closing its sockets, an S3 endpoint
that throttles or answers 503, or the replica's own shutdown. Before this
decision a replica handled none of these beyond failing the request:

- the pgx pool handed out connections the database had already dropped,
  and the request that drew one failed;
- with a multi-host connection string, nothing kept stowhouse off a standby;
- pgx's defaults left a black-holed primary to the kernel's TCP timeouts
  (no connect timeout, 2.5 minutes of keepalive) and checked idle
  connections once a minute;
- a cluster job (ADR 0009's advisory locks, `meta.Locker`) whose session
  died kept working until it finished, alongside the replica that took the
  lock over;
- every S3 request was sent once, and a stalled endpoint held a request
  until the client gave up.

The M5 plan (M5-HA-1) asks for this hardening first, and for a node-loss
exit test later (three replicas, one SIGKILLed under load, behind an
in-test load balancer). The coordinator decided the exit test is an in-CI
simulation and a real node drain is a manual runbook item; that test is a
separate change. The plan numbered this ADR 0036; it is 0028 because
numbers are taken in merge order.

## Decision

**What a replica guarantees.** No request outcome is ambiguous to the
replica: a write is one statement or one transaction (ADR 0009), so it
either committed or did not, and a failure the replica cannot classify is
returned to the client as an error rather than retried behind its back.
Reads that fail because their connection failed are retried once. A
replica that cannot reach Postgres or the blob store reports not ready on
its next `/readyz` check (each check is bounded by 3 s), and keeps serving
requests already in flight while it drains on SIGTERM.

**What stowhouse requires from the platform.** A Postgres whose primary
can fail over behind one address or a multi-host connection string
(CloudNativePG's `-rw` Service, Patroni, a managed service); a durable S3
with read-after-write consistency; and a load balancer (Service, Ingress,
Gateway) that ejects replicas on failed readiness and retries an idempotent
GET once on a connection error, as ingress-nginx's `proxy_next_upstream`
and Envoy's retry policies do. stowhouse does not retry on the client's
behalf across replicas.

**Postgres connections** (`internal/meta/postgres_pool.go`):

- `target_session_attrs=read-write` is the default. A connection string or
  `PGTARGETSESSIONATTRS` that sets it keeps its own value; `any` opts out.
  The connection string is parsed (the query of a URL, including the
  multi-host form `postgres://h1:5432,h2:5432/db?...` that `url.Parse`
  refuses, or libpq keyword/value pairs) to find the keyword, so a
  password containing the text does not count.
- A connection attempt is bounded by 10 s unless `connect_timeout` is set.
  TCP keepalives detect a silent peer after about 30 s (15 s idle, then
  three 5 s probes). The pool checks idle connections every 15 s instead of
  every minute.
- `statement_timeout` and `idle_in_transaction_session_timeout` are not set
  by stowhouse: a value right for request queries would cut off a large OSV
  import. Operators set them as connection string parameters (pgx sends
  unknown keywords as session parameters), and operations.md recommends
  values.
- **Reads are retried once.** The store's pool is wrapped so that
  `QueryRow` and `Query` send a statement again, once, on a fresh
  connection, when it starts with `SELECT`, takes no row lock, and failed
  on its connection: class 08, 57P01 to 57P03, a reset, an EOF, a closed
  connection. A query error, `ErrNoRows`, a decoding error or the caller's
  context ending is never retried. Writes are never retried: a write whose
  connection died may have committed, and only the caller knows whether
  repeating it is safe. `Query` is retried until the first row arrives;
  with pgx's statement cache a dead connection is often reported only by
  the first `Next`, which is why the retry covers it. Wrapping the pool,
  instead of editing every read, keeps the many store files (and the other
  slices adding to them) unchanged; the rule a store author must follow is
  that a `SELECT` sent through the pool has no side effects. Advisory locks
  use held connections, not the pool. The classifier blanks out string
  literals, quoted identifiers and comments first, and then refuses any row
  lock clause however it is spaced, `SELECT ... INTO`, a second statement,
  and calls to functions that change state (`nextval`, `setval`, the
  advisory lock functions, `pg_notify`, `set_config` and the large-object
  functions), matched with quoted identifiers kept so `pg_catalog."nextval"`
  is caught too; a test parses the
  store's source and checks every pool query literal is classified as
  expected, so a new query it gets wrong fails CI. An explicit opt-in per
  call (a `ReadRow` helper) cannot misclassify, but it means editing every
  read in files several in-flight slices are also changing; the classifier
  plus that test was chosen instead.

**Lost cluster locks.** `meta.TryLockContext` takes a `Locker` lock and
returns a context for the work under it. With a store that implements the
new `meta.LockWatcher` (Postgres), the context is canceled with
`meta.ErrLockLost` as soon as the lock's session is found dead: the
connection holding the lock is pinged every 5 s, and a session advisory
lock lives exactly as long as its session, so a failed ping means another
replica may already hold it. The OSV sync, the only long cluster job, runs
under it and stops without recording feed state. The garbage collectors
(decisions, negative cache, sessions) are one idempotent statement each,
so they keep plain `TryLock`. `Locker`'s rule that work under a lock must
be safe to overlap (ADR 0009) still holds; this makes the overlap short.

**S3** (`internal/blob/s3retry.go`). Every request the store sends is
idempotent: content-addressed PUTs, HEAD, GET, DELETE, and multipart steps
keyed by upload id and part number. A request that got no complete
response, a 5xx, a 429, or one of S3's transient codes (`SlowDown`,
`InternalError`, `RequestTimeout`, ...) is retried up to 3 times with full
jitter exponential backoff from 100 ms, capped at 5 s, or the response's
`Retry-After` (capped at 10 s) when that is longer. A
`CompleteMultipartUpload` that answers 200 with an error document is
retried the same way. A retried completion that finds no upload
(`NoSuchUpload`) may mean an earlier attempt completed it and lost the
answer: the key is the content's digest, so a HEAD that finds an object of
the expected size there makes the Put a success; otherwise the Put fails
and the upload is aborted. `CompleteMultipartUpload` is exempt from the
response header timeout, since the service assembles the parts before it
answers (minutes on MinIO or Ceph for a large object); only the caller's
context bounds it. `GetObject` is retried until its response starts; a
body cut short later fails the read, as the verifying reader requires.
The default HTTP client waits at most 60 s for response headers after a
request is sent, so a stalled endpoint fails the attempt and is retried.
The retry count and the header timeout are `S3Options` fields, not
configuration keys: nothing so far needs them tuned.

**Shutdown.** The existing drain (readiness 503 while requests are still
served for `server.shutdown_drain_delay`, then up to 10 s for in-flight
requests) is unchanged; a test now checks it under load, with a download in
flight across the drain.

**Chart** (chart 0.3.0): the default `topologySpreadConstraints` spread over
zones as well as nodes; soft pod anti-affinity on the hostname
(`podAntiAffinity: soft|hard|""`) when `affinity` is empty; an optional
`preStopSleepSeconds` hook, counted in the termination grace check; and a
readiness probe every 5 s that ejects after 2 failures (about 10 s, down
from 30 s). `examples/production.yaml` runs 3 replicas with a PDB of
`minAvailable: 2`.

## Consequences

- A failover costs in-flight writes on the old primary (returned as errors)
  and nothing else: reads retry, new connections go to the new primary, and
  dead idle connections are found within 15 s.
- A `SELECT` with side effects sent through the pool would be retried. None
  exists; a future one goes through `Exec` or a transaction.
- A cluster job loses at most about 10 s of overlap with its successor
  after its session dies, instead of running to the end.
- S3 throttling adds latency (seconds at most) instead of failing requests.
  A persistent outage now takes up to four attempts to fail.
- Retries are counted: `stowhouse_metadata_retries_total` (a read sent again
  on a live connection) and `stowhouse_s3_retries_total` (an S3 request sent
  again), both without labels.
- `internal/policy`'s decision GC still uses plain `TryLock`, which is
  right for a single statement.
- The node-loss exit test is `test/e2e/ha_test.go`, with the load generator
  and in-test load balancer in `test/load`; see "Notes" below.

## Notes

2026-11-27, the node-loss exit test. `test/e2e/ha_test.go` (Postgres only)
runs three `stowhouse serve` processes on one schema and blob directory
behind `load.Balancer` (round robin, ejection on failed `/readyz`, one retry
of an idempotent request on a connection error, with the response buffered
so a body cut short is retried too), under 32 workers of npm, PyPI and OCI
reads, hosted npm publishes (unique versions and one contended version) and
runtime repository edits. It SIGKILLs the replica that holds the OSV sync
lock (its download is stalled so that it does), starts a replacement, and
then terminates every stowhouse session with `pg_terminate_backend`. It
asserts no failed idempotent request, publishes either complete on every
live replica or cleanly refused, one winner for the contended version, the
sync resumed on a survivor within an interval, the replacement serving a
new runtime repository within the poll interval, and a stated p99 bound.

Writing it found that "retried once on a fresh connection" did not hold:
the retry drew the next idle connection, which after a restart or
`pg_terminate_backend` is just as dead when it was used within the last
second (pgx pings only connections idle longer), so reads failed until the
dead connections were used up, two per request. The retry now asks the
pool to ping every connection it is handed (`ShouldPing`), so dead ones are
dropped and a new one is dialled; a first attempt still pays no ping.

What "retried once" does not cover, as the test's Postgres phase showed:
a read can still fail while sessions are being killed one after another
(`pg_terminate_backend` over every session, or a slow shutdown), when its
first connection is killed and the live one its retry pinged is killed
next, before the query reaches it. That is the guarantee as stated: one
retry, not a promise across an outage still in progress. The request
answers 500 and the client (or its retry policy) tries again; the replica
itself is ready again within a second. The test allows such failures only
for reads in flight between the terminate and two seconds after it, at
most one per worker, and none at any other time.
