# 0080 A blob integrity scrub

Date: 2026-12-23
Status: Accepted (issue #358). Builds on ADR 0004 (content-addressed blobs),
ADR 0028 (cluster locks) and ADR 0038 (garbage collection and `gc check`).
During a move between blob stores (ADR 0121) the scrub reads the copy a
client would be served.

## Context

A blob's key is the SHA-256 of its content, and every read through
`blob.Store.Get` checks it. So damage (a bad disk sector, a truncated copy, an
object somebody overwrote) is found when a client reads the blob, by a failed
download. `stowhouse gc check` looks only for blobs that are missing. For
hosted content that is late: by the time a client asks, the backup that still
had the bytes may have expired.

What a read does about damage today is less than one might expect:

- An OCI proxy repairs a cached **tag**: it forgets the copy and fetches it
  again with `blob.WithRewrite`.
- A cached **artifact** (an npm tarball, a wheel) and other cached documents
  are not repaired. The index still names the blob and the blob is there, so
  every read fails at its end. Only a *missing* artifact blob is fetched again.
- Hosted content has no other source.

## Decision

**One reader, started in two ways.** `stowhouse gc check -verify` is `gc check`
that also reads every referenced blob back through the verifying reader. An
opt-in background scrub (`gc.scrub`) does the same at a limited rate. Both are
`internal/gc`, share the code that judges a blob, and keep the same list of
open findings.

| Key | Default | Meaning |
|---|---|---|
| `gc.scrub.enabled` | `false` | run in the background |
| `gc.scrub.interval` | `720h` | least time from the start of one cycle to the next; at least 1h |
| `gc.scrub.bytes_per_second` | `10485760` | most bytes read per second, on average; at least 1 MiB |

Off by default, so an upgrade reads nothing and costs nothing. The keys only
add to the schema (ADR 0061).

**It reports and does nothing else.** No scrub writes, deletes or marks a blob.
- *Repair from upstream* was considered as a separate, opt-in setting and left
  out. The one repair that exists belongs to the OCI proxy handler and needs a
  request: the image name, the tag, the caller's upstream credentials. For an
  artifact, what the upstream must send is known only to its format (the
  checksum database, a sidecar file, the packument's integrity), and a fetch
  outside a request would pass by the policy rules. There is a safe repair
  without code: a proxy fetches a *missing* artifact again, with all its
  checks, so an operator deletes the damaged copy. Each finding says whether
  only caches use the blob (`cached_only`), which is when that is right.
- *Deleting the damaged copy ourselves* was rejected. A wrong verdict would
  then destroy content, and the damaged bytes of hosted content may be the
  best copy left.

**Three problems, kept apart.** `mismatch`: the bytes do not hash to the
digest, or are fewer or more than the store says. `missing`: the store does not
have the blob. `unreadable`: the store failed, so nothing is known about the
bytes. Only the first is corruption.

**A failed read is not yet a problem.** The list of digests is minutes or hours
old when a blob is read. Garbage collection may have deleted it, a proxy may be
storing it anew, the connection may have dropped. So after a failed read:

1. If nothing references the blob now, it is garbage, and no problem.
2. Otherwise it is read a second time, after a pause. If that works, it is
   sound.
3. If nothing references it after that, it is no problem either.

The order matters. A reference commits only while its blob is present (ADR
0038), so a blob referenced in step 1 was there, and a second read that finds it
missing is not a write in progress. Reading twice first and looking at the
references last would call a blob missing that was collected, and then stored
and referenced again, in between. For that to happen between steps 1 and 3 the
blob would have to be unreferenced for all of `gc.sweep_delay`, which is an
hour at the least. A replacement cannot be read half: a write is a rename on
a filesystem and one atomic object on S3. No lock or pin is taken, so a scrub
never holds up a write or a collection.

**A failing store is not a thousand findings.** Ten blobs in a row that cannot
be read stop the walk with an error. Nothing is recorded for them, and the
position stays before the first, so the next attempt (a minute later in the
background) starts there. Fewer than ten, followed by a blob that reads well,
are recorded as `unreadable`. A read that gets no data for five minutes counts
as failed.

**One replica at a time, from where the last one stopped.** The scrub holds the
cluster lock `blob-scrub`, not `blob-gc`: a cycle takes days, and collection
must run meanwhile. The position, the counts and the last completed cycle are
one row in Postgres (migration `blob_scrub`), saved every 30 seconds and at
shutdown. Digests are read in ascending order; one that is added behind the
position waits for the next cycle. `check -verify` always starts at the
beginning, takes no lock and leaves the position alone, so an operator is not
kept waiting for a cycle to end.

A blob is read whole or not at all. One so large that it takes longer than a
replica lives would never be finished: at 10 MiB/s that is 100 GiB in under
three hours.

**A rate and an interval instead of a target.** The rate is a hard limit and
the interval a least time between starts. If a cycle takes longer than the
interval, the next starts at once and a warning names the setting to raise.
Computing the rate from a target would need the size of the store, which only
a listing knows, and would exceed what an operator allowed when it falls
behind.

**Findings stay until the blob is sound.** A finding is a row: digest, problem,
the store's error, when it was found and last checked. The scrub reads open
findings again a day after their last check, so an alert ends within about a
day of a repair; `check -verify DIGEST` ends it at once. At most 1000 are kept.
Beyond that problems are counted and not named. Up to ten names (repository and
path, version or image) go into the log line and the report of each blob; a
base layer can be in thousands of images, so there is a flag for "and others".

**Missing blobs and delete runs.** `check -verify` sets and clears the block on
delete runs as `check` does, except that it clears nothing when a blob was
unreadable. The background scrub does not set it: only a full `gc check`
clears the block, and a missing cache entry, which the next request brings
back, would stop collection until somebody ran one.

**Reporting.** Every replica reports the shared findings and the last completed
cycle as gauges, so a change of the scrubbing replica leaves no stale series;
what a replica read itself is counted. The chart gains one alert,
`StowhouseDamagedBlobs`. `stowhouse gc scrub-status` prints the state and the
findings. `check -verify` exits as `check` does: 0 when all is well, 1 for any
problem or when it could not finish, 2 for wrong usage.

## Cost

Per cycle, for *n* referenced blobs of *b* bytes in total:

- **S3**: *n* `GetObject` requests and *b* bytes of transfer. No `HeadObject`,
  no listing (`TestScrubS3` holds it to that). Transfer to the same region is
  free on AWS; across regions, through a NAT gateway or out to the internet it
  is charged by the byte, and storage classes for rarely read data charge for
  retrieval. A damaged blob is read twice in a cycle and again every day.
- **Filesystem**: *b* bytes of reads, through the page cache.
- **Postgres**: one scan of the reference columns per 10,000 blobs, one small
  update every 30 seconds.
- One CPU core hashes far more than the default rate.

## Consequences

- Damage to content that nobody downloads is found within about an interval
  plus a cycle, while a backup may still have it.
- A new digest column needs the name of what it belongs to in
  `meta.BlobRefColumns`, or the conformance suite fails.
- The scrub finds damage in the blob store only. A row that names the wrong
  digest is not seen.
- Not done: repair from upstream or from a replication peer; an admin API and
  a UI page for the findings; reading blobs in parallel; blobs that nothing
  references.
