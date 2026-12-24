# 0047 rpm proxy: verified metadata, filtered primary, SHA-256-verified packages

Date: 2026-11-27
Status: Accepted; amended below (zstd metadata, 2026-11-27; paths, deltas, mirrorlists, SHA-1, Range and audit memory, 2026-12-19)

## Context

An rpm (yum/dnf) repository is a directory holding `repodata/` and the
packages. Its trust chain starts at `repodata/repomd.xml`, which lists the
SHA-256 (and size) of every metadata file: `primary` (one `<package>`
element per .rpm with its name, epoch, version, release, arch, location and
SHA-256), `filelists`, `other`, `updateinfo`, `comps`, and often sqlite
(`*_db`) and zchunk (`*_zck`) variants. A repository may sign repomd.xml
with a detached OpenPGP signature, `repomd.xml.asc`, which dnf checks with
`repo_gpgcheck=1`. Many do not: Fedora's and RHEL's official repositories
publish no repomd.xml.asc, and their `.repo` files ship `repo_gpgcheck=0`.
What every distribution does sign is each package (`gpgcheck=1`), which dnf
verifies with the distribution key after download.

stowhouse's job (ADR 0003) is to never serve or cache anything it has not
checked, and to keep refused versions out of the metadata clients resolve
from. ADR 0037 built the apt proxy on the same chain and put OpenPGP
verification in `internal/pgp` for rpm to reuse.

## Decision

- **A new format `rpm`, proxy only** (`internal/format/rpm`). One stowhouse
  repository proxies one rpm repository: `upstream.url` is the directory
  holding `repodata/`. The `rpm` block holds `keyring_files` and/or
  inline armored `keys` (as apt's), `verify_repomd` (default true) and
  `filter_metadata` (default true).
  A runtime repository may use only inline keys.

- **repomd.xml is verified before anything is served.** As for apt, a
  keyring is required: repomd.xml is served (and its listed files trusted) only once
  repomd.xml.asc verifies over it through `internal/pgp` (the same
  algorithm policy as apt: no SHA-1, no DSA, RSA at least 2048 bits, key
  valid when it signed); a missing, bad or wrongly signed signature is
  answered 502, logged and counted in `stowhouse_integrity_failures_total`,
  fail closed. Because so many repositories are unsigned at this level, a
  repository may opt out explicitly with `verify_repomd: false`: repomd.xml
  is then trusted as the upstream connection delivers it, so validation
  requires an https upstream and refuses keys that would be ignored, and a
  warning is logged at startup. Omitting the keyring without the opt-out is
  a validation error, never a silent downgrade. A keyring with no usable
  key fails startup or validation.
  repomd.xml and repomd.xml.asc are separate cached documents; refreshed out
  of step they fail verification until both are refreshed, at most
  `metadata_ttl` later, as apt's Release and Release.gpg.

- **Replay guard.** A repomd.xml whose newest `<data><timestamp>` is older
  than the newest one the handler has accepted is refused as a replay or
  roll-back, as apt's Release `Date` is (ADR 0037). A newest timestamp more
  than 24 hours in the future is refused and not recorded, so one
  far-future repomd.xml cannot lock every later one out until a restart. It
  is per replica and in memory. repomd.xml names no repository, so unlike apt's Suite check a
  validly signed repomd.xml of another repository signed by the same key
  (a vendor's stable and testing channels, typically) cannot be told apart;
  https to the upstream and the timestamp order are the defences.

- **Metadata files are served only by checksum.** A file is served only when
  the served repomd.xml lists its location, and only once its bytes match
  the listed SHA-256 and size (`upstream.Artifact` with the expected
  digest, so mismatching bytes are never indexed). An entry listed with a
  sha1 or md5 checksum only, or with an `xml:base` elsewhere, is not served.
  Files are cached as artifacts with coordinates
  `rpm:<location>@sha256:<hex>`, one per content version, like apt's
  indexes, and so go through retention, GC, bundles and replication as
  every proxied artifact does.

- **An .rpm is served only when the verified primary lists its location**,
  and only once its bytes match the entry's SHA-256 and size; a mismatch
  (or bytes past the size) is audited as a refusal by the built-in rule
  `rpm-checksum`, reserved like `apt-checksum`. Its cache key holds the
  location and the expected SHA-256. An entry without a SHA-256 checksum,
  with an `xml:base`, or whose location is not a safe relative `.rpm` path
  is not served. A location listed twice with different content is served
  neither way. Parsed primary indexes are kept in memory per repository,
  keyed by the primary's SHA-256, least recently used out after 4.

- **Reading primary means decompressing it: gzip, bzip2, xz and plain are
  read; zstd is refused** with a 502 naming the problem
  (`errUnsupported`). gzip and bzip2 are in the standard library; xz uses
  `github.com/ulikunitz/xz` v0.5.15, already in stowhouse's module graph
  (go.mod gains a direct requirement, the graph no module). No zstd
  decoder is in the module graph, and the rule for this slice is not to add
  one; Fedora 39+ and EPEL publish zstd primary metadata, so they cannot be
  served until one is (an owner decision: `klauspost/compress/zstd`).
  Decompression is bounded by the listed `open-size` (or 4 GiB when not
  listed), checked against the listed `open-checksum`, and fails rather
  than truncates. The xz decoder allocates the dictionary each block
  declares (its configured capacity is a floor, not a cap: up to 4 GiB), so
  before decoding stowhouse reads the file's index from its end, then every
  block header, and refuses an LZMA2 dictionary over 64 MiB (`xz -9`'s) and
  anything but a single unpadded stream. This check is fuzzed; the decoder
  itself is not, for the allocation it would make.

- **Coordinates `rpm:<name>@[<epoch>:]<version>-<release>.<arch>`**, from
  the verified entry, the epoch normalised and only when not 0, as rpm
  prints an EVR (`rpm:openssl@1:3.2.2-3.fc40.x86_64`). An entry with a '-' in
  its version or release (rpm forbids it) is not served, so one EVR has one
  spelling. A version listed twice with different content (digest, publish
  time or licence) is dropped from the listing and not served, because
  policy judges a version once. The arch is part of the version
  because one NEVR's x86_64 and aarch64 builds are different files with
  different digests. The ecosystem is the format name. OSV's rpm-family
  ecosystems (Red Hat, AlmaLinux, Rocky Linux, SUSE) are vulnerability
  advisories keyed by source package and distribution release, not a
  malicious-package feed, so there is no OSV mapping and config validation
  refuses `osv-malicious`. The entry's `<time file>` is the publish time for
  `min-age` (when the package entered the repository) and `<rpm:license>`
  its licence.

- **With `filter_metadata` (the default) refused versions disappear.**
  stowhouse serves its own primary, gzip-compressed, at
  `repodata/<sha256>-primary.xml.gz`, with the `<package>` elements of
  refused versions (and of entries it cannot verify or judge) left out and
  the `packages` count corrected, and a repomd.xml rewritten to list it,
  with the `*_db` and `*_zck` entries left out (they would still list the
  refused versions, and dnf prefers zchunk). Everything else in repomd.xml,
  filelists and other pass through; their entries for dropped packages are
  orphans dnf ignores.
  - The rewrite is streaming and bounded: the XML is tokenised from the
    decompressing reader and the document's own bytes are copied, one
    `<package>` element held at a time (at most 16 MiB), never the whole
    primary. Every version is judged with one `policy.EvaluateMany`; the
    verdicts (a bit per package) are kept per primary and rule set for 10
    minutes, and refusals are audited when evaluated.
  - The output is generated once per distinct source and drop set into a
    temporary file under `TMPDIR` (the chart's `/tmp` volume), at most 4
    per repository, least recently used deleted; concurrent requests share
    one generation and at most 2 run at once per repository. Primary
    requests are served from that file (with Range and conditional
    requests). The same source and drop set give the same bytes (Go's gzip
    with a zero header is deterministic), so an evicted file is generated
    again and checked against the digest repomd.xml listed. Those bytes
    depend on Go's `compress/flate`: during a rolling upgrade to a Go
    release that changes it, replicas list different hrefs for the same
    drop set.
  - A replica that has not evaluated the requested drop set evaluates its
    own; when its verdicts differ (a rule changed between the two requests)
    the old location is 404 and dnf retries on its next metadata refresh.
  - stowhouse holds no signing key and cannot re-sign upstream metadata, so
    this repomd.xml is unsigned and repomd.xml.asc is 404 with a message
    saying to set `repo_gpgcheck=0`. This is what apt (ADR 0037) could not
    do, because apt has no unsigned mode for a signed archive; dnf's default
    is `repo_gpgcheck=0`, and package signatures (`gpgcheck=1`) pass through
    untouched, so the guarantee clients actually use is kept. stowhouse
    still verifies upstream's signature itself before rewriting.
  - With `filter_metadata: false`, repomd.xml and repomd.xml.asc pass
    through byte for byte (for clients with `repo_gpgcheck=1`), as apt's
    indexes do, and a refused version stays listed and fails with a 403 at
    download.

- No metadata table is needed, so there is no migration.

## Consequences

- An operator configures one stowhouse repository per rpm repository (per
  release and architecture for Fedora: dnf's `$releasever`/`$basearch` go in
  the repository name, not the path), the keyring when the repository signs
  repomd.xml, and policy as for any format. Clients change only `baseurl`.
- A tampered or replayed repomd.xml, metadata file or package is refused at
  the proxy, logged and counted, and never cached.
- Refused versions are absent from what dnf resolves, so it picks another
  version instead of failing, at the cost of an unsigned repomd.xml. An
  opt-in stowhouse signing key (with the hosted rpm slice) would let
  filtered metadata be signed for `repo_gpgcheck=1` clients.
- Not served yet: several rpm
  repositories below one stowhouse repository, delta rpms (`prestodelta`),
  metalink/mirrorlist, group repositories, sha1-only (EL5/6-era)
  repositories, and HTTP Range requests.
- The replay guard is per replica and in memory, as apt's.
- Follow-up: every 10-minute evaluation re-audits the refusals it finds,
  so a busy repository logs the same refusals once per bucket and replica;
  deduplicating them needs a per-version audit memory.

## Amendment: zstd and a shared xz check (2026-11-27)

Fedora 39+ and EPEL publish zstd primary metadata, so refusing it left the
proxy unusable for them. The owner decided to add a zstd decoder, which
ADR 0006 allows when it saves real work: a zstd decoder is thousands of
lines of format and entropy-coding code with its own fuzzing history.

- **Dependency: `github.com/klauspost/compress` v1.20.4** (released
  2026-11-09, 18 days old when adopted), the `zstd` package only. It is
  pure Go, already in the module graph as an indirect dependency (go.mod
  gains a direct requirement at a newer patch, the graph no module), and
  is the decoder most of the Go ecosystem uses.
- **Package `internal/decompress`** holds the bounded decoders every format
  shares (rpm metadata here, apt Packages in ADR 0037, uploaded .deb control
  archives in ADR 0048). zstd decodes with concurrency 1 (in the calling
  goroutine, no background workers), low-memory mode, and a 64 MiB cap on
  both the window and the decoder memory (`WithDecoderMaxWindow`,
  `WithDecoderMaxMemory`), matching the xz cap: a frame declaring a larger
  window is refused before its buffer is allocated. zstd's own window
  sizes stay below that short of `--ultra`/`--long`.
- **The xz check moves there** and is tightened. Besides each block
  header's dictionary, it now walks every block's LZMA2 chunk headers
  (without decoding) and refuses a block that does not end where the index
  says, and a filter chain that does not end in LZMA2. Before, a file whose
  index misstated a block's size could have put the decoder at a block
  header the check never read; the decoder ends each block at the same
  chunk, so it now reads only headers the check passed.
- Over-cap windows and dictionaries still surface as `errUnsupported`,
  malformed data as `errMalformed`; decompression stays bounded by the
  listed `open-size` and checked against the `open-checksum`. The rpm
  decompression fuzz target now covers xz (after the check, as
  `openPrimary` runs it) and zstd; the new package has its own targets for
  the xz check and the zstd decoder.

## Amendment: paths, delta rpms, mirrorlist and metalink, SHA-1, Range, audit memory (2026-12-19)

This amendment builds what "Not served yet" and "Follow-up" above left
open, except group repositories (GRP-2, built in ADR 0059). Nothing changes for a repository
that sets neither new key: its URLs, cache keys and audit events are the
ones above.

- **`rpm.paths`: several rpm repositories below one stowhouse
  repository, with `$releasever` and `$basearch`.** `rpm.paths` lists
  directories below `upstream.url`, each holding a `repodata/`
  (`9/BaseOS/x86_64/os`). A path segment may hold dnf's `$releasever`
  (one run of up to 16 letters, digits and dots) and `$basearch` (up to 16
  letters, digits and underscores), so a client's `baseurl` keeps its
  variables: with `upstream.url: https://dl.rockylinux.org/pub/rocky` and
  the path `$releasever/BaseOS/$basearch/os`, the request
  `/repository/rocky/9/BaseOS/x86_64/os/repodata/repomd.xml` is the rpm
  repository `9/BaseOS/x86_64/os`. A request below none of the paths is a
  404; of several matching paths the longest wins. Without `rpm.paths` the
  one repository is `upstream.url`, as before. This replaces "one stowhouse
  repository proxies one rpm repository" in the Decision and the
  `$releasever`/`$basearch` sentence in the Consequences.
  - Each rpm repository (a *site*) has its own verified repomd.xml, replay
    guard, parsed primaries (4), verdict sets and spooled filtered
    primaries (4); all sites share the keyring, the options, the limit of
    2 generations at once and the policy. Documents and metadata
    artifacts are cached under the site's path (`rpm:<path>/<location>`),
    packages under their coordinates with the site's path in the file
    name, so two sites never share a cache entry by accident.
  - Coordinates do not name the site: `rpm:bash@5.2.26-3.el9.x86_64` is
    one version to policy, audit and retention wherever it is listed, as a
    `noarch` package listed for every architecture should be. A decision
    made for one site is reused for the others (the decision cache key
    holds the artifact's digest, so the same version with different bytes
    in two sites is judged for each).
  - A variable can stand for any value, so the sites of one stowhouse
    repository are bounded at 64. A site is kept for the life of the
    process once its repomd.xml verified, because its replay guard must
    be; one that never verified (a path upstream does not have) gives way
    to a new one. When 64 have verified, a request for another is a 503
    that says to split `rpm.paths` over several repositories. Fail closed:
    never evict a replay guard to make room.
- **Delta rpms.** A `.drpm` is served only when the verified `prestodelta`
  metadata lists its location, with a size and a SHA-256, for a new
  version the verified primary lists; its bytes are verified against that
  checksum and cached under the new version's coordinates. A delta
  rebuilds the new version on the client, so policy judges that version,
  from its primary entry, exactly as for its `.rpm`: a refused version's
  deltas are a 403, and a served delta is audited as a serve of that
  version. `prestodelta` itself passes through verified like `filelists`;
  with `filter_metadata` its entries for dropped versions are orphans dnf
  never asks for, since the filtered primary does not list their versions.
  Parsed prestodeltas are kept per site, 2, least recently used out; one
  listing more than 1,048,576 deltas is refused.
- **Mirrorlist and metalink are answered, naming stowhouse.**
  `<path>/mirrorlist` is one line, the site's own URL, and
  `<path>/metalink` a metalink 3.0 document for `repomd.xml` with its
  size, SHA-256 and SHA-512 as the site serves it now and that one URL.
  A `.repo` file that uses `mirrorlist=` or `metalink=` then changes only
  its host. Both are answered only once the site's repomd.xml verified,
  from `server.base_url` or the request's host as other formats build
  URLs. stowhouse does not follow an upstream's mirrorlist or metalink:
  its upstream stays the one `upstream.url`, inside the egress and SSRF
  rules that apply to it.
- **`rpm.allow_sha1` for SHA-1-only repositories.** A repository whose
  metadata lists SHA-1 checksums only (type `sha1`, or `sha` as createrepo
  wrote for EL5) is served only with `allow_sha1: true`: metadata files,
  packages and deltas are then verified against the listed SHA-1 (and the
  size), cached under `…@sha1:<hex>` and `#sha1=<hex>`, and still stored
  and audited by the SHA-256 stowhouse computes. Default false, as before:
  such entries are not served, now with a message naming the key. SHA-1
  no longer resists collisions, so this does not protect against someone
  who chose part of a published file preparing a second file with the
  same checksum; it still detects a file changed after publication
  (second pre-image resistance holds), which is the tampering the
  checksum chain is for. The OpenPGP policy is unchanged: a SHA-1
  signature over repomd.xml is still refused. A warning is logged at
  startup. An entry that lists a SHA-256 is always held to it.
- **Range requests.** `.rpm`, `.drpm` and metadata files accept one range
  of the forms `bytes=N-` and `bytes=N-M` (what a resumed download
  sends) and answer 206, or 416 past the end; `If-Range` is honoured only
  as the strong ETag and `If-Match` is checked first. Anything else gets
  the whole file, as RFC 9110 allows. A range is read from the start of
  the cached file to its end, so the whole file's digest is still checked
  and corrupt content never completes a range (`format.RangeReader`, as
  the apt proxy does). A ranged download is audited as a serve with the
  bytes sent. The filtered primary already took ranges.
- **Refusals found while filtering are audited once a day.** Each handler
  remembers the refusals (and dry-run findings) it audited while
  filtering: the version, verdict, deciding rule and rule set. The
  evaluation every 10 minutes audits a refusal only when it is not
  remembered, and the memory of one lasts 24 hours, so a standing refusal
  is one audit event per day and replica instead of one per 10 minutes.
  Any change (another rule or verdict, a changed rule set) is audited at
  once. A refused download is always audited: it is a request for the
  version. The memory is in process, at most 524,288 entries of 24 bytes
  (cleared when full of live entries), and is not shared between
  replicas or kept over a restart: the cost of that is one extra event
  per refusal, replica and restart, against a database read and write per
  listed version every 10 minutes for a shared one.
