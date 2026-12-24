# 0037 apt proxy: signature-verified indexes and SHA256-verified packages

Date: 2026-11-26
Status: Accepted; amended below (xz and zstd Packages, 2026-11-27; min-age from the first-seen time, 2026-12-17; Range requests, 2026-12-18; flat repositories, source packages and path dates, 2026-12-19)

## Context

An apt archive (Debian, Ubuntu, and third-party archives laid out the same
way) is a tree of `dists/<distribution>/` indexes and `pool/` files. Its
trust chain starts at one signed file per distribution: `InRelease`
(clearsigned) or `Release` with a detached `Release.gpg`. The Release lists
the SHA256 and size of every index file (`Packages`, `Sources`,
`Translation-*`, `Contents-*`, each in several compressions); each
`Packages` stanza lists the SHA256 and size of one `.deb`. apt verifies the
whole chain with the archive key the user trusts (`signed-by=`).

Many archives are still served over plain http, and mirrors are run by third
parties. A caching proxy that stored what upstream sent and served it later
would turn a one-time tampered response (or a compromised mirror) into
content every client gets, and the clients' own verification would then be
the only defence. stowhouse's job (ADR 0003) is to never serve or cache
anything it has not checked, and to apply policy to every version it
serves.

Verifying OpenPGP signatures needs an OpenPGP implementation. The standard
library has none. `golang.org/x/crypto/openpgp` is deprecated and frozen; its
maintained fork is `github.com/ProtonMail/go-crypto`, already in stowhouse's
module graph (an indirect dependency of sigstore-go, ADR 0025). rpm
repositories (`repomd.xml.asc`) need the same verification later.

## Decision

- **A new format `apt`, proxy only** (`internal/format/apt`). A repository
  names the archive (`upstream.url`), the keys its releases must be signed
  by (`apt.keyring_files`, binary or armored, and/or inline armored
  `apt.keys`), the distributions it serves (`apt.distributions`) and, for
  architecture-independent packages, the architectures whose indexes are
  searched besides `binary-all` (`apt.architectures`, default `[amd64]`).
  Only `dists/<configured distribution>/` and `pool/` are served. A runtime
  repository may use only inline keys: it cannot name files on the server.

- **OpenPGP verification lives in `internal/pgp`**, a thin, strict layer over
  ProtonMail/go-crypto's `openpgp/v2` API, so APT-2 (hosted, signing) and the
  rpm format reuse it. The v2 API enforces an algorithm policy the v1 API
  does not: no SHA-1, MD5 or RIPEMD-160 message signatures, no DSA or ElGamal
  keys, RSA at least 2048 bits, and a signing key valid (not expired, not
  revoked) when it signed. On top, the package refuses secret keys in a
  keyring, refuses a clearsigned message with any text before its header or
  after its signature (so unsigned text cannot ride along with signed text to
  a parser that reads the whole file), accepts a message when at least one of
  its signatures verifies (archives sign with two keys during a rollover),
  and turns a parser panic into an error.
  go-crypto is pinned at v1.5.2 (2026-09-25), up from the v1.4.1 the graph
  already had: the fuzz targets of this change found that v1.4.1 panics on
  an empty exportable-certification subpacket (an index out of range in
  `packet.parseSignatureSubpacket`), reachable from any upstream signature;
  v1.5.2 checks the length. The bump adds no module to the graph.

- **Nothing is served before it is verified, and releases are passed through
  byte for byte.**
  - `InRelease` is served only when its signature verifies against the
    keyring; `Release` and `Release.gpg` only when the detached signature
    verifies over the Release. A release past its `Valid-Until` is refused
    too (`apt.check_valid_until`, default true; off only for a frozen archive
    such as snapshot.debian.org). Refused releases are answered 502, logged
    as errors and counted in `stowhouse_integrity_failures_total`.
  - A verified Release must be the requested distribution's: the
    distribution path, or for a nested one such as `bookworm/updates` its
    first segment, must equal the Release's `Suite` or `Codename`, the rule
    behind apt's "Conflicting distribution" check. So `bookworm-updates`
    needs `Codename: bookworm-updates` (or that Suite), and the old
    `buster/updates` security layout (`Codename: buster`) passes. Otherwise a
    validly signed Release of another, older distribution served under
    `dists/<dist>/` would authorize its indexes and `.debs`; it is refused as
    unverified.
  - A Release whose `Date` (RFC 2822, as Debian writes it) is older than
    the newest Release the handler has accepted for that distribution is
    refused as a replay or roll-back, as apt refuses a Release older than
    the one it already has. The newest Date is kept per process, so a
    restarted replica accepts the first Release it sees. With
    `check_valid_until: false` this is the only freshness guard.
  - A keyring that cannot verify anything (every key expired, revoked, not
    signing-capable or refused by the algorithm policy) fails config
    validation (inline keys) or the repository's start-up (keyring files),
    instead of answering 502 to every request.
  - Any other file below `dists/<dist>/` is served only when the verified
    Release lists it, by path or by hash (`by-hash/SHA256/<hex>`, and
    `by-hash/SHA512/<hex>` when the Release lists SHA512, which apt then
    prefers), and only once its bytes match the listed SHA256 and size. With
    `Acquire-By-Hash: yes` stowhouse fetches it from upstream by hash, so an
    archive publishing a new release mid-request cannot hand it a file of the
    next one. The bytes go through `upstream.Artifact` with the expected
    digest, so mismatching bytes are never indexed.
  - A `.deb` (`.udeb`, `.ddeb`) is served only when a verified `Packages`
    index of a configured distribution lists its path, and only once its
    bytes match the stanza's SHA256 and size. A mismatch is audited as a
    refusal by the built-in rule `apt-checksum` (reserved like
    `cargo-checksum`). Its cache (and single-flight) key holds the pool path
    and the expected SHA256, so two pool files of one package version and
    base name neither replace each other's cache entry nor fail each other's
    concurrent fetch.
  - stowhouse re-signs nothing: apt verifies the same upstream signature with
    the archive's own key, so clients keep their existing `signed-by`
    keyring, and a compromised stowhouse cannot make apt accept an index the
    archive did not sign.

- **Finding a .deb's stanza.** A pool path names no distribution, so
  stowhouse looks it up in the `Packages` indexes of the configured
  distributions, in order: for `<pkg>_<ver>_<arch>.deb` the
  `<component>[/debian-installer]/binary-<arch>` indexes, for an `_all` (or
  unparseable) name `binary-all` and then `apt.architectures`. Parsed indexes
  are kept in memory per repository, keyed by the index file's SHA256, least
  recently used out after 16 (a Debian `main/binary-amd64` one takes some
  tens of MiB), and concurrent loads of one index coalesce. The index read is
  the `.gz`, `.bz2` or plain variant: the standard library has no xz or zstd,
  and adding a decompression dependency for files apt fetches in a
  compression stowhouse can still pass through verified is not worth it. A
  component whose Release lists only `.xz` Packages can serve its indexes
  but not its `.debs`; Debian and Ubuntu publish `.gz` beside `.xz`.
  Decompression is bounded by the uncompressed size the Release lists, or,
  when it lists only the `.gz` or `.bz2` variant, by `maxPackagesBytes`
  (256 MiB; Debian's largest Packages is about 50 MiB), and fails, rather
  than truncates, past it.
  No metadata table is needed, so there is no migration; the index lookup is
  per replica and costs one index parse per replica per index change.

- **Policy runs on `.deb` downloads only, with coordinates
  `apt:<Package>@<Version>`** from the verified stanza (the version keeps its
  epoch). The coordinates' ecosystem is the format name, as for every format
  (`config.Repository.Ecosystem`), rather than the `deb:` the plan
  suggested. Indexes are signed upstream and passed through unchanged, so a
  refused version stays listed: apt fails on the 403 for it instead of
  resolving another version. This departs from ADR 0003's "refused versions
  disappear", and is the price of not re-signing. Packages stanzas carry no
  publish time, so `min-age` cannot judge apt versions, and OSV has no feed of
  malicious Debian packages; config validation refuses both rules on apt
  repositories instead of letting `on_error` refuse (or allow) everything.

## Consequences

- An operator configures the same keyring apt clients trust (for Debian,
  `/usr/share/keyrings/debian-archive-keyring.gpg` from the
  `debian-archive-keyring` package) and the distributions to serve; clients
  change only the URL in `sources.list`.
- A tampered or replayed release, index or package is refused at the proxy,
  logged and counted, and never cached, whether or not the client would have
  caught it.
- Policy can refuse a version only at download time. Rewriting indexes so
  refused versions disappear needs a stowhouse signing key that clients
  trust instead of the archive's; APT-2 brings the signing key for hosted
  repositories, and an opt-in re-signing proxy can follow on it.
- `min-age` needs a publish time apt indexes do not have. A first-seen time
  recorded per version (a table and a migration) provides one since the
  amendment below; the rule is still refused on apt hosted repositories.
- Not served yet: flat repositories (no `dists/`), source packages from
  `pool/` (`.dsc` and tarballs, which need a `Sources` lookup) and group
  repositories. HTTP Range requests on `.deb` downloads are served since
  the amendment below.
- The replay guard is per replica and in memory: replicas restarted at
  the same time as an upstream roll-back would accept the rolled-back
  Release once; `Valid-Until` bounds how old it can be.
- `Release` and `Release.gpg` are separate cached documents with separate
  expiry; if they are refreshed out of step, verification fails (502) until
  both are refreshed, at most `metadata_ttl` later. Archives with `InRelease`,
  which all current Debian and Ubuntu ones have, are not affected.
- Index files are cached as artifacts with coordinates
  `apt:dists/<dist>/<path>@sha256:<hex>`, one per content version. Retention
  and garbage collection (M5) reclaim superseded ones.

## Amendment: xz and zstd Packages (2026-11-27)

With a zstd decoder added for rpm metadata (ADR 0047's amendment,
`github.com/klauspost/compress` v1.20.4) and the xz check shared in
`internal/decompress`, the index read is the first of the `.gz`, `.xz`,
`.zst`, `.bz2` or plain variant the Release lists that upstream has. An xz
index passes the dictionary and block check before it is decoded (it is read
twice); a zstd one decodes with the 64 MiB
window cap. Decompression stays bounded by the listed uncompressed size or
`maxPackagesBytes`. A component whose Release lists only `.xz` or `.zst`
Packages now serves its `.debs`; only lz4 stays unread.


## Amendment: min-age from the first-seen time (2026-12-17)

ADR 0011's amendment records the time an apt proxy first judges each
version (`apt:<Package>@<Version>`, any architecture) in
`version_first_seen`, and `min-age` counts from it. Config validation
now accepts `min-age` on an apt proxy; it still refuses it on an apt
hosted repository, whose publish path supplies no publish time. Policy
still runs on `.deb` downloads only, so a version under the age stays
listed and `apt-get` fails on its 403 until the age has passed since the
first request for it.


## Amendment: Range requests on .deb downloads (2026-12-18)

apt resumes a partial download with `Range: bytes=N-` and an `If-Range`
carrying the `Last-Modified` date of the response the partial bytes came
from; without both it starts again from byte 0. A `.deb` response now
carries `Accept-Ranges: bytes` and a `Last-Modified` (the time this
stowhouse cached the file, `meta.Artifact.CreatedAt`), and a `GET` honours
one range of the form `bytes=N-` or `bytes=N-M`:

- The range is honoured when there is no `If-Range`, or it is the
  response's `ETag` (the file's SHA256), or it is a date equal to
  `Last-Modified` to the second. Any other `If-Range`, and any other
  `Range` (several ranges, a suffix range, another unit), gets the whole
  file with 200, as RFC 9110 allows. A cache entry that was collected and
  fetched again has a new date, so a resume against it restarts; apt
  checks the finished file against its `Packages` SHA256 in every case.
- A range that starts at or past the file's end is answered 416 with
  `Content-Range: bytes */<size>`; apt takes that, for a partial file
  already of the full size, as complete.
- Nothing before the bytes changes: the file must be listed in a verified
  `Packages` index, policy judges the version, and the bytes are fetched
  and verified against the stanza's SHA256 before anything is served. The
  range is cut from the same verified stream, read to its end
  (`format.RangeReader`), so the store's digest check still guards a
  partial answer, and a ranged request costs a read of the whole file from
  the store. Seeking in the store instead is a later change (it needs
  ranged reads in `blob.Store`).
- The `serve` audit event of a ranged download records the bytes sent.
- `If-Match` is judged before the range: a tag list without the file's
  `ETag` is answered 412, with or without a `Range`.
- The read of the file stops when the request's context ends, in the
  skip before the range and the drain after it too, so a client that has
  gone does not leave a whole-file read running.
- `Last-Modified` is the stored time of the artifact row. A fetch that
  finds a row already there (another replica's, or a blob fetched again)
  reports that row's time (`upstream.Client.Artifact` reads it back after
  the upsert), so the first response and later cache hits agree.
- A date is a strong validator only when the file did not change twice
  within its second (RFC 9110 section 8.8.2.2). Two contents of one pool
  path have separate cache rows (the key carries the SHA256), which two
  replicas may cache within one second. Before a date `If-Range` is
  honoured the handler lists the package's cache rows
  (`upstream.Client.PackageArtifacts`): when another row of the pool path
  has the same second, the whole file is sent with 200. The same answer is
  given when that cannot be established: the index cannot be read, or the
  package has as many rows as one listing returns (1000). An `ETag`
  `If-Range` needs no lookup. The lookup is one index query, made only for
  a ranged request with a matching date.
- Known limits of that check: a row of the earlier content that was
  deleted since (retention) is not seen, and neither is one cached under
  another package name (the pool path kept while the stanza's `Package`
  changed). Both also need the two contents cached within one second. apt
  then fails the finished file on its SHA256 and downloads it again;
  nothing wrong is installed.

Index files and release files are not ranged: they are small and apt
fetches them whole. The helper (`format.ParseByteRange`, `format.IfRange`,
`format.RangeReader`) is the OCI registry's range handling (ADR 0021, its
resumed blob downloads) made shareable, plus date `If-Range`; the OCI
handlers keep their own copy for now.


## Amendment: flat repositories, source packages and path dates (2026-12-19)

This amendment finishes what the Range amendment and the Consequences
above left open (issue #270). Where it contradicts them, it replaces them:
the "known limits" of the date check, "a ranged request costs a read of
the whole file", "the OCI handlers keep their own copy" and "not served
yet: flat repositories, source packages" no longer hold.

### Flat repositories

A flat repository has no `dists/` and no `pool/`: a directory holds
`InRelease` (or `Release` and `Release.gpg`), the `Packages` and `Sources`
files that Release lists beside it, and usually the packages themselves.
apt names the directory with a trailing slash (`deb <url> ./`,
`deb <url> stable/`).

- `apt.flat` lists the directories, relative to `upstream.url`, `.` for
  the URL itself. It is set instead of `apt.distributions`: a repository is
  one layout or the other, and validation refuses both, and `flat` on a
  hosted repository. Two layouts under one URL are two repositories.
- A request is routed by the longest directory its path is in. A release
  file directly in a directory is verified and passed through as a
  distribution's is. A path ending in `.deb`, `.udeb` or `.ddeb` anywhere
  is a package. Any other path in a directory is an index when the
  verified Release lists it (by path or `by-hash/`), else a file of a
  source package.
- A package is looked up by its `Filename` in the one `Packages` file of
  each directory, in order. `Filename` is relative to `upstream.url`, as
  apt resolves it, with a leading `./` dropped (dpkg-scanpackages writes
  `./hello_1.0_amd64.deb`). `apt.architectures` plays no part.
- The Release of a flat directory is not required to name it. A
  distribution's Release must carry the distribution as `Suite` or
  `Codename`; a flat directory is not a distribution, its Release
  commonly has neither field, and apt compares nothing for `./`. What
  binds a flat Release is the keyring, the `Date` replay guard (kept per
  directory) and `Valid-Until`. An operator who proxies a flat directory
  of an archive that signs several suites with one key relies on that key
  for all of them, as an apt client with that `signed-by` does.
- apt requests `<url>/./InRelease`. The server's mux redirects a path
  with a `.` segment to the clean path before the handler sees it, and
  apt follows the redirect.

### Source packages

- A file below `pool/` that is not a binary package, and in a flat
  repository any file that is neither a release file, a package nor
  listed in the Release, is a file of a source package. It is served only
  when a verified `Sources` index lists it: `<component>/source/Sources`
  of a configured distribution (every component, in byte order), or the
  `Sources` of a flat directory, read in the compressions `Packages` is
  read in and bounded the same way.
- A `Sources` stanza is one version of a source package. Its
  `Checksums-Sha256` list gives each file's SHA256, size and name; the
  file's path is the stanza's `Directory` and the name (the name alone
  without a `Directory` or with `.`). `Files` (MD5) and `Checksums-Sha1`
  are not read: a file listed only there is not served. A stanza without
  a usable `Package` and `Version`, and a line that does not parse or
  whose name is not one safe segment, is skipped.
- The bytes are fetched and verified against the listed SHA256 and size
  before anything is served or cached; a mismatch is refused with 502 and
  audited under `apt-checksum`.
- **Policy coordinates are `apt:<Package>@<Version>` of the `Sources`
  stanza**, the same coordinates as the binary package of that name and
  version. A rule, a pin or a `min-age` clock on `apt:hello@2.10-3` then
  covers `hello_2.10-3_amd64.deb` and `hello_2.10-3.dsc` alike, which is
  what the package URL convention does too (`pkg:deb/debian/hello@2.10-3`,
  with `arch=source` as a qualifier, not another name). A source package
  whose binaries have other names or versions simply has coordinates of
  its own.
- An upstream tarball is listed, with one SHA256, by every Debian
  revision of an upstream version. Such a file belongs to each version
  listing it (at most 32 are kept): it is served when policy allows any
  of them, judged in index order and audited under the first that is
  allowed, because its bytes are those of an allowed version; it is
  refused with the first version's verdict when policy refuses them all.
  A path listed with two different contents is a conflict and is served
  as neither, as for `Packages`. A conflict now stays a conflict when the
  path is listed a third time (it used to be forgotten then).

### A date names one content of a pool path

The Range amendment dated a package file by its cache row's `created_at`
and, before honouring a date `If-Range`, listed the package's cache rows
to see whether another content of the pool path had the same second. That
check missed a row deleted since and a row under another package name,
and gave up at 1000 rows.

- The date of a content at a path is now a record of its own: table
  `path_dates` (`repo`, `path`, `modified`, `digest`), migration 0034,
  with at most one content per second of a path (primary key `repo`,
  `path`, `modified`) and one date per content. `meta.PathDates.PathDate`
  returns the recorded date of a content, or records a candidate second
  for it, moving to the next free second when another content of the path
  holds the candidate (64 tries, then an error). The first record is
  kept, on every replica.
- `Last-Modified` of a package file is that date. Because no two contents
  of a path share one, the date is a strong validator in the sense of RFC
  9110 section 8.8.2.2 without any further lookup: `If-Range` is honoured
  when it is the `ETag` or equals `Last-Modified`. The row listing, its
  1000-row limit and both known limits are gone. The record does not
  depend on the cache row: it is keyed by the path, not the package name,
  and stays when retention removes the artifact.
- The candidate is the upstream's own `Last-Modified` of the file, when
  the fetch brought a parseable date that is not in the future
  (`upstream.Artifact.UpstreamModified`), else the time the file was
  cached. It is kept in `path_dates`, not in the artifact row. A file
  collected and fetched again therefore keeps its date and a download
  begun before resumes. A file cached before this change gets its
  `created_at` when it is next served: the date it already had.
- The migration closes (a row with a NULL digest) every second that two
  contents of one apt pool path already shared as their `created_at`, so
  each of them is given a later second when next served and the shared
  date resumes nothing.
- The record is looked up once per content per replica and then kept in
  memory (it never changes). When the store cannot be asked, or has no
  free second, the response carries no `Last-Modified`, a date `If-Range`
  gets the whole file and `If-Unmodified-Since` gets 412.
- `path_dates` is not pruned with the cache. A date that was sent must
  stay taken, or a later content of the path whose upstream date is the
  same second would be given it. It holds one row of some 150 bytes per
  content ever served at a pool path, and is not carried by bundles or
  replication: each installation dates what it serves.

### Preconditions

`If-Unmodified-Since` is evaluated against `Last-Modified`, before the
range and only when the request has no `If-Match` (RFC 9110 section
13.2.2): 412 when the file is newer than the date or has no date; a value
that is not an HTTP date is ignored.

### Ranged reads

- A range is read from the blob store as a range when the store can
  (`blob.RangeGetter`: the filesystem and S3 stores), after the whole-file
  reader is closed, so a resume costs the bytes it sends. As for OCI blobs
  (ADR 0021), those bytes are not checked against the SHA256, which
  covers the whole file; apt checks the finished file against its index.
  A blob whose size is not the indexed size is refused before any byte is
  sent. A failed ranged read, and a store without ranged reads, fall back
  to a read of the whole file, checked, with the range cut from it.
- The lookup, the policy verdict and the verification of the bytes when
  they are first fetched are unchanged.
- The OCI handlers use the same helper now (`format.ParseByteRange`,
  `format.StoreRange`, `format.WholeRange`, `format.RangeOfOpen`,
  `format.RangeReader`); their own copy, whose skip and drain did not
  check the request's context, is removed. Every read of a range, ranged
  or whole, stops when the request's context ends.

### Still open

Re-signing filtered proxy indexes, and with it apt groups (GRP-2, #132):
apt groups are built (ADR 0059); the proxy still passes its indexes through
unfiltered, and a group lists what its members list.
lz4 indexes stay unread.
