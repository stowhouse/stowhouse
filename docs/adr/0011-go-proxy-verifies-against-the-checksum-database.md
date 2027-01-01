# 0011 The Go proxy verifies every module against the checksum database

Date: 2026-11-22
Status: Accepted

## Context

M2 adds a Go module proxy (the GOPROXY protocol). Two properties of the Go
ecosystem shape it:

- The go command verifies every module it downloads against go.sum and,
  for modules not in go.sum, against the checksum database (sum.golang.org
  by default), a transparency log of `h1:` hashes (dirhash) signed with a
  key built into the go command. The hashes cover file names and contents,
  not zip bytes, so there is no digest of the artifact bytes in the
  protocol for `upstream.ArtifactRequest.Expect` or `Integrity` to check.
- Whatever stowhouse caches is served to every client and every replica
  afterwards. The production bar (never serve unverified bytes when the
  ecosystem provides a digest) applies: the checksum database is that
  digest.

Clients point GOPROXY at stowhouse alone. A client that also trusts a
database itself would catch tampering, but only after stowhouse had cached
the bad bytes, and clients with `GONOSUMDB`, `GOFLAGS=-insecure` or a
pre-populated go.sum entry for a tampered version would not.

## Decision

- Before a module zip or go.mod is indexed, stowhouse looks up its hash in
  the configured checksum database (`go.sumdb`, default sum.golang.org with
  the go command's key) through `golang.org/x/mod/sumdb.Client`: the record
  must be in a tree head signed by the configured key, and every tree head
  must be consistent with the latest one seen (fork detection). The
  fetched bytes are hashed exactly as the go command hashes them
  (`dirhash.Hash1`, over the zip's central directory, so the zip is spooled
  to a temporary file; `upstream.ArtifactRequest.Verify`). A mismatch, a
  database answer that does not verify, or a version the database does not
  know is 502, never cached, audited as a refusal by the built-in rule
  `go-checksum-database` and counted in
  `stowhouse_integrity_failures_total`.
- Cached artifacts are not looked up again: they were verified when
  fetched, and the blob store verifies their SHA-256 on every read. A
  database outage therefore blocks only modules not yet cached.
- The database's records and tiles are fetched through a second
  `upstream.Client` (its own breaker, `<repo>/sumdb` in metrics) and cached
  in the shared stores: lookups and full tiles as immutable documents,
  partial tiles for `metadata_ttl`, `/latest` for one minute. stowhouse
  serves the same documents at `/repository/<repo>/sumdb/<name>/`, so
  clients with the default GOSUMDB verify through stowhouse instead of
  reaching sum.golang.org. Only the configured database is proxied.
- The latest verified tree head is held in memory per process; a restarted
  replica trusts the first signed head it is served and checks every later
  one against it. Each `sumdb.Client` is replaced after 4096 lookups, an
  hour, or any error, because it caches every record, tile and error in
  memory for its lifetime.
- Modules matching `go.private_patterns` (GONOSUMDB syntax) are neither
  proxied nor looked up, so their names never leave the cluster: 404.
- `golang.org/x/mod` (v0.42.0, 2026-10-09) is a dependency, as ADR 0006
  allows for security-relevant work: the note signature and tlog proof
  verification, dirhash and module path rules are exactly what the go
  command runs, and getting any of them subtly wrong would let tampered
  modules through or reject good ones. It has no dependencies of its own.

## Consequences

- stowhouse never caches or serves module content the checksum database
  does not vouch for, independent of client settings.
- Private modules cannot come through stowhouse; clients set GOPRIVATE (or
  GONOPROXY and GONOSUMDB) for them and fetch them directly.
- Each replica needs egress to the database (sum.golang.org by default) as
  well as the proxy, and temporary disk for one module zip (up to 500 MiB)
  per concurrent download being verified.
- Policy's publish time for Go is the `.info` Time from upstream, which is
  the version's commit time. The module author controls it, so a min-age
  rule delays versions with honest commit dates but can be bypassed by a
  backdated commit. The amendment below closes that with stowhouse's own
  first-seen time.

## Amendment: min-age counts from the first-seen time (2026-12-17)

A Go version's `.info` Time is the commit time, which the module author
sets: a pseudo-version or a tag on a backdated commit passes `min-age` the
moment it appears. apt has the opposite gap: Packages stanzas carry no
time at all, so `min-age` was refused on apt (ADR 0037). Issue #149 closes
both with a time stowhouse records itself.

- **The clock.** A format whose publish time the upstream does not vouch
  for marks its version facts `CountFromFirstSeen`: Go (author-set commit
  time) and apt (no time). For those, `min-age` counts from the later of
  the claimed publish time and the time the repository first saw the
  version upstream, so a version is held for the full age after stowhouse
  first sees it, however its time was set. The other formats keep the
  registry's own timestamp (npm's `time`, PyPI's `upload_time`, crates.io's
  `created_at`, a Maven repository's `Last-Modified`, an rpm primary's file
  time), which the publisher cannot backdate; holding every first fetch
  for the full age there would refuse years-old versions on a new node
  for no gain. OCI already counts from the first fetch of the digest
  (ADR 0030) and is unchanged.
- **Where it is kept.** A table `version_first_seen` (repo, ecosystem,
  name, version, first_seen; migration 0026), in Postgres, so every
  replica reads one clock. The rule records it the first time it asks
  for a version (`meta.FirstSeen`): an insert that keeps an existing row,
  so the first replica to see a version sets the time and every later
  request, on any replica, reads it. It is written at the metadata stage
  too (a Go `@v/list` judges each version it lists), and when the rule
  refuses, as for OCI (ADR 0030): a refusal starts the clock, and the
  version is served once old enough without another request first.
  Nothing is written for a repository without `min-age`.
- **Versions cached before the row existed.** The artifact index was the
  only first-seen evidence until now (ADR 0030's approach: an entry's
  `created_at` is the first time any replica fetched and verified the
  bytes). A version with no row yet whose artifact the repository already
  indexed takes the earliest such `created_at` instead of now. So an
  upgrade, or adding `min-age` to an existing repository, does not hold
  back versions clients already download, and a version that was never
  downloaded starts its clock when first judged. The artifact index alone
  does not serve as the clock: a refused Go or apt version is never
  fetched, so it would never age, and an index entry is evicted by
  retention.
- **Retention and GC** (ADR 0038, ADR 0040) do not delete first-seen rows:
  a row is one small record per version judged, and keeping it after the
  artifact is evicted means a refetch does not restart the clock (which
  would only hold the version longer). Deleting a repository leaves its
  rows, so a repository recreated under the same name inherits its
  clocks.
- **Bundles and replication** (ADR 0039, ADR 0045) do not carry the
  table. A bundle carries proxy caches only with `--include-cache`, and
  then their `artifact` records keep the source's `created_at`, so the
  target's first judgement seeds the row from it (the rule above): the
  target counts from when the source first fetched the version. Without
  the cache the target has nothing of the version and starts its own
  clock. Replication carries hosted and OCI content, never proxy caches,
  so it has no first-seen time to carry; a proxy on the target judges
  with its own.
- **What it is not.** It is not index.golang.org's time: that would add an
  upstream every replica must reach, and it is the public proxy's first
  sight, not this repository's (a private GOPROXY upstream has no index).
  WASM plugins (ADR 0033) still see only the claimed publish time.

Tests: `meta` conformance (`FirstSeen`: first write wins, concurrent
callers agree, seeded from the artifact index, validation), the policy
rule (`TestMinAgeFirstSeen`), the go and apt handlers, and
`TestGoFirstSeenAcrossReplicas` in `test/e2e`: a real `go` client is
refused a version with a commit time two years old through one replica,
then served it through a second replica that never saw it once the age
has passed since the first saw it.

## Amendment: records that lack the second signature are renewed (2026-12-31)

sum.golang.org signs its tree notes with an ML-DSA-44 key besides the Ed25519
one, and Go 1.27.5 and 1.26.12 refuse a note without both signatures. A lookup
record comes with a tree note, so a record cached before the second key was in
use fails in those clients. Only the record's number and hashes never change;
its tree note does.

- When a client reads a cached `/lookup/` record of `sum.golang.org` whose note
  does not name the second key, stowhouse fetches the record again. The answer
  replaces the cached record only if it has the same number and hashes, the
  configured key signed its tree, and it names the second key. Every replica
  then serves it from the shared stores, as an immutable document again.
- On any other answer, or none within 10 seconds, the cached record stays and is
  served with `Cache-Control: no-cache`. The replica does not ask for that
  record again for 10 minutes. It keeps this in memory, so a restart forgets it.
- The key's hash is a constant that applies to the name `sum.golang.org` alone,
  mirrors of it included. A database with another name is never asked again.
- stowhouse's own verification is unchanged: it reads the records as they are
  cached and checks the configured key's signature. It does not verify the
  second signature, which the go command does.
- Requesting the record with a TTL instead was rejected: a 404 would replace the
  good record, as would any 200, and a record older than `max_stale` would not
  be served while the database is down.
- Bundles (ADR 0039) carry records as they are cached. An offline target cannot
  renew one.

Tests: `internal/format/goproxy/renew_test.go`, which runs the real go command
against recorded answers of sum.golang.org from before and after the change.
