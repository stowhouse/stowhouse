# 0075 Search by checksum and coordinates, and an index of every proxy cache

Date: 2026-12-23
Status: Accepted. Amends ADR 0026 (package search), which it adds a second
search to and whose index it extends to maven, oci, apt and rpm proxies.

## Context

Package search (ADR 0026) answers "is there a widget library?". It does not
answer what an incident or a build asks (#348): which repository holds the
file with this checksum, do we have version 2.14.1 of that artifact, what is
there of this Maven group. Every answer is in the tables that serve the
files. And package search never found what maven, oci, apt and rpm proxies
had cached, because their upstream documents do not describe one package.

ADR 0026 refused an external search engine and a query language. Both stay
refused.

## Decision

- **A second search, over files.** `GET /api/v1/search/assets` and the page
  `/ui/search/assets` read the content tables themselves: `hosted_files`,
  `artifacts`, `oci_manifests` and `oci_blob_links`. There is no second copy
  to fall behind. One of `sha256`, `sha1`, `name` and `group` is required,
  and what is given must all match. The only pattern is a `*` at the end of
  a name, group or version, for how it starts. A prefix has at least 3 bytes,
  as in the component search (ADR 0036).
- **One rule for the group.** Every ecosystem with namespaces writes them
  before a `/` or a `:`: an npm scope, a Maven groupId, an image's path, a
  module's host and owner. So the group is what comes before the last of
  them, and a name is found whole or by the part after it. It needs no
  column per format. Other coordinates (a Maven classifier, an
  architecture) are in the version or the file name of each result.
- **A version is text.** Versions sort by bytes, `10` before `9`: a page of
  several formats has no one order of versions, and Postgres would have to
  know each. An image's version is its digest, which nobody types, so a whole
  version also finds the manifest that a tag of that name points at.
- **SHA-1 is recorded for finding, not for checking.** Maven's tools and old
  build records name files by it. Hosted files had it. A proxy now takes it
  while it stores a file, and the column is NULL when it is not known: for
  files cached before, by a replica of the previous release, or brought by a
  bundle, and for image manifests and the blobs of hosted images. Reading every cached blob again to fill it in was
  refused: it would read the whole cache from S3 once. A trigger clears it
  when a replica of the previous release changes the content under it.
- **Only what the caller may read, decided before counting.** The search
  starts from the repositories the caller may read, as package search does,
  so rows of others are neither returned nor counted by the limit. With a
  role on a group only (ADR 0063) the caller finds what the group serves,
  under the group's name: of a file two members have, the first one's;
  nothing a proxy cached under a name a hosted member has or claimed, one of
  `group.exclusive`, or one the upstream patterns of the member, or of one
  before it, refuse (ADR 0064); and no member's apt or rpm indexes. When a
  page has rows left out it is filled up from the next ones, so its length
  tells nothing.
- **No total, and a cursor.** The answer gives `next` and no count. An offset
  shifts when a file is stored between two pages. The cursor is the place of
  the last file shown, holds only what the page shows, and is not signed: a
  made-up one starts the caller's own search elsewhere. It is refused for
  another order.
- **What a cached file reveals** is what the versions page of its repository
  shows its readers already: that someone fetched it, and when. The answer
  leaves out who, and the upstream URL.
- **Policy is not asked.** A search by checksum is often for a file that a
  rule now refuses. The answer lists files, and says of none that it would be
  served.
- **The admin API's callers only.** Repository tokens, with or without path
  patterns, and anonymous readers get 403 and 401, as for every other search
  across repositories. `anonymous_read` (ADR 0070) opens a repository's
  registry URL and not this.
- **Bounded.** Indexes serve every lookup: `digest` was indexed, and
  migration 0052 adds the SHA-1 and expression indexes on the folded name
  and group. A search is given up after 10 seconds, with 400.
- **Packages described from cached files.** A format may implement
  `format.CacheDescriber`: from the files a proxy has cached of a package it
  gives the version and the description. Maven takes the newest version
  cached and the description of its POM; apt the synopsis in the .deb and
  rpm the summary in the header, of the file cached last; oci the image
  annotations for description and version. So a package is found once a file
  of it is cached, not when its metadata is read: an apt index names tens of
  thousands of packages nobody asked for.
- **In the background, and again hourly.** The server describes a package
  after a file of it is cached, two at a time, at most 4096 waiting. A
  backfill, one replica at a time, starts 10 seconds after the start and then
  hourly, and describes the cached packages that have no entry: those cached
  before the upgrade, by a replica of the previous release, by an import, or
  while too many waited.

## Consequences

- Storing a file updates two or three more indexes, and a proxy computes one
  more hash.
- An image's layers are found by checksum only, and a tag is found but not
  listed in the answer.
- The hosted oci repositories stay out of package search: a push writes no
  entry. The file search finds their images by name.
- An entry of a proxy stays when its files are evicted, as ADR 0026 has it
  for the other formats, and the version shown is then no longer cached.
- The version shown for an apt or rpm package is the one cached last, which
  can be the older of two: neither format's version order is implemented.
- The backfill looks at the cached indexes of an apt or rpm repository each
  hour and finds that they are no packages.
