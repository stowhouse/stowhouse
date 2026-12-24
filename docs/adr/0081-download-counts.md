# 0081 Download counts per version

Date: 2026-12-23
Status: Accepted (issue #361). Extends ADR 0040 (access tracking: a flush now
also writes counts, and a unit downloaded within `access.resolution` is
written again for them).

## Context

People ask which versions are still in use, and how much. Access tracking
(ADR 0040) stores one time per unit, for retention. It says nothing of how
often, and it moves for uses that are no download: a 304, an image promoted, a
bundle imported, a replication target's report. The audit log has every
download, but counting it is a scan of the largest table, and its rows are
pruned.

## Decision

**A count and a last download beside the last use.** The `access` table gets
`downloads` and `last_downloaded`, and `access_state` gets `counting_since`
(the download_counts migration). `last_accessed` keeps its meaning and its
writes, so retention, eviction and replication decide as before.

**One download is one GET answered with the content to its end.**

- Not counted: HEAD, 304, refusals and errors, a stream that broke off,
  metadata, checksums, signatures and attestations. Promotion, replication,
  bundle export and stowhouse's own reads never count.
- A ranged answer counts when it includes the file's last byte. A file
  fetched in parts, or resumed, is therefore one download.
- A version of several files counts those of which a client takes one to use
  it: a Maven artifact but not the POM, Gradle module file, signatures or
  sources and javadoc jars; a Go zip; a Python distribution but not its core
  metadata; a chart but not its `.prov`; a `.deb` or `.dsc`; an `.rpm`. A
  client that takes two such files (a jar and its classifier jar, wheels for
  two platforms) counts twice.
- An OCI version is a manifest digest, and a GET of the manifest counts, not
  its layers, which images share and clients hold already. A multi-platform
  pull counts the index once and the platform's manifest once. They are
  separate versions, so neither is inflated. Tools that only read the
  manifest, such as cosign, count too: the server cannot tell them apart.

A Maven version with only a POM (a parent, a BOM) stays at zero. Counting POMs
would count every resolution of every dependent.

**Reads through a group count in the member that served them.** The group
holds nothing, and a count for it would be the same download twice. Hosted
and cached versions count alike.

**Batched, best effort, added.** A download is a map write in memory, as
before. Each replica writes what it buffered every `access.flush_interval`
(30s), and at shutdown. No new setting.

- The statement adds to the stored count, so replicas never overwrite each
  other. The tracker sends the store chunks that are each written whole or
  not at all, and keeps only those not written, so a retry does not count a
  chunk twice. The one exception is a commit whose answer was lost.
- A crash loses at most one flush interval. A full buffer while the database
  fails drops new downloads (`stowhouse_access_dropped_total`). Neither
  slows or fails a download.
- Cost: at most one row per unit downloaded, replica and flush interval,
  where it was one per `access.resolution`. No index holds a column a flush
  writes and the table has a fillfactor of 70, so these are HOT updates that
  autovacuum and page pruning keep small. An operator to whom they are too
  many raises `access.flush_interval`.

**Counts say since when.** Existing versions start at zero and not at an
unknown value, so every listing has `downloads_since`: the later of the
migration and the last time tracking was turned back on. The UI adds "since
<date>" for a version stored before then. With `access.enabled: false` the
fields are absent: a stored count that no longer grows would mislead.

**Lifecycle.**

| Event | Count |
|---|---|
| Redeploy or overwrite of a version | kept |
| Promotion | the target starts at zero, the source keeps its own; a move drops it |
| Deletion, by anyone or by retention or eviction | dropped with the version |
| Database backup and restore | kept, as of the backup |
| Air-gap bundle | not carried: another installation's downloads are not the target's |
| Replication | each installation counts its own clients; `report_access` still carries times only |

Downloads buffered when a version is deleted can write its row again. A
version republished within that flush interval starts with them, and
retention sweeps the row otherwise.

**Not by whom.** Artifactory shows the last downloader. That is personal data,
kept per version for as long as the version, and shown to every reader. The
audit log already has the principal of each download, with its own access
rule and retention. The issue's question, whether a version is in use, does
not need it.

**Whoever may read the version sees its counts.** They are in the existing
listings of versions and files, and in `GET
/api/v1/repositories/{name}/downloads?package=`, under the same check. The
latter is the only listing for a hosted image, which has no version listing.
All of it is additive (ADR 0046).

**Rolling upgrade.** The previous release's flush names its columns, so it
works on the new schema and leaves counts alone. What it serves is not
counted, so counts are complete once the rollout is.

## Rejected

- **Count from the audit log.** A scan per page, and pruning would lower it.
- **One row per download or per day.** Trends would be possible, at the cost
  of a table that grows with use. It can be added later beside the total.
- **Reuse `last_accessed` as the last download.** Wrong after a revalidation,
  a promotion or an import, and up to `access.resolution` old.
- **Write counts once per resolution.** An hour's counts lost in a crash
  instead of half a minute's.
- **Exact counts in the request.** A write per download, contended on the
  most popular version, on the path that must not fail.
