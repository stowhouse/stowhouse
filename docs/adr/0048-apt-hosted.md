# 0048 apt hosted repositories: uploaded .debs, generated and signed indexes

Date: 2026-11-27
Status: Accepted; amended below (xz and zstd control archives, 2026-11-27; by-hash indexes, 2026-12-17; several distributions and components and shared indexes, 2026-12-19, ADR 0054; two signing keys and named ones, 2026-12-24, ADR 0111)

## Context

ADR 0037 added apt as a proxy: stowhouse verifies an archive's signed
releases and passes them through unchanged. Teams also build their own
`.deb` packages and need somewhere to publish them that apt can install
from, with the same deployment policy, quotas, publish-stage rules, audit,
retention, bundles and replication every other hosted format has.

apt trusts an archive through one signed file per distribution: the
`InRelease` (clearsigned) or `Release` plus `Release.gpg`, which lists the
SHA256 of every `Packages` index, each of which lists the SHA256 of every
`.deb`. A hosted archive therefore needs stowhouse to generate those
indexes from what was uploaded and sign them with a key the clients trust.

A `.deb` is an `ar` archive: `debian-binary`, then `control.tar.*` (the
`control` file apt's index is built from), then `data.tar.*`. dpkg-deb
compresses the control archive with xz by default (zstd on recent Ubuntu);
the standard library reads neither, and go.mod has no decoder.

## Decision

- **Hosted apt repositories** (`type: hosted`, `format: apt`) serve one
  distribution (`apt.distributions`, exactly one, one path segment) with
  one component (`apt.component`, default `main`) and the binary
  architectures listed in `apt.architectures`. Groups stay refused (see
  below).

- **Upload is `PUT` of the `.deb`** to any path below the repository whose
  last segment is `<package>_<version without epoch>_<arch>.deb`. The file
  name gives the package before the body is read, so the write is
  authorized (path-scoped tokens match the package name), the deployment
  policy, size limit, quota and an existing file are checked first, as for
  generic and PyPI uploads (`internal/hosted`). The control file must then
  name the same package, version and architecture (400 otherwise), and the
  architecture must be configured or `all`. The package is stored at
  Debian's pool path, `pool/<component>/<prefix>/<package>/<file>`.
  Coordinates are `apt:<Package>@<Version>` with the epoch, as for the
  proxy; the publish is judged by the publish-stage rules
  (`CheckPublish`), then written as a hosted version (`Package`,
  `Version`) holding one file per architecture (`AddToVersion`, as PyPI
  adds a release's files). A re-upload of the same file is a 409 unless
  `hosted.deployment: allow_redeploy`; the same version under another
  epoch has the same file name and so conflicts too. `DELETE` of a pool
  path removes a package.

- **Control-file parsing** (`internal/format/apt/deb.go`) reads the stored
  blob sequentially and only up to the header of the member after the
  control archive: an ar reader (common format, GNU `/` names, odd-length
  padding), `debian-binary` 2.x, up to 8 reserved `_` members,
  `control.tar` or `control.tar.gz`, then `data.tar.*` must follow. Bounds:
  4 MiB for the control member, 16 MiB decompressed, 1 MiB for the
  `control` file, 256 fields. The control file must be one deb822
  paragraph of valid UTF-8 with valid `Package`, `Version` and
  `Architecture`; `Filename`, `Size` and the hash fields are dropped, since
  the index computes them. **xz and zstd control archives are refused**
  with an error telling the uploader to build with `dpkg-deb -Zgzip`:
  adding a decompression dependency (and bounding an xz dictionary, as rpm
  needs) is not worth it while gzip works with every apt. The ar reader,
  the control-file reader and the control parser are fuzzed.

- **Indexes are generated on request and cached per replica.** A request
  below `dists/` lists the repository's pool files (one paged query) and
  hashes their paths and digests; when that set changed since the last
  build, the handler rebuilds `Packages` and `Packages.gz` per
  architecture (an `all` package is listed in each, as Ubuntu does, so no
  `binary-all` index) and the `Release` listing the size and SHA256 of
  every index. Control files are reread from blobs only for packages new
  since the last build. Builds are serialized per handler and run detached
  from the request that started them (bounded at two minutes), so one
  client disconnecting does not cancel a build others wait on. A stored
  file that is not a valid `.deb` is left out and logged; any other
  failure to read a control file (a blob store error) fails the request
  with 500 and caches nothing, because a snapshot missing a package would
  be served until the pool next changed, and would differ from other
  replicas' (a hash mismatch for clients mixing them). The control text is not stored in the database: a file's blob is
  its source, and a version holds several architectures' files while its
  metadata is written once (it records the first file's control text, for
  readers such as a bundle).

- **Generated content is deterministic.** Entries are sorted by package,
  version, architecture and path; gzip has no name or time; the
  `Release` `Date` is the later of the newest stored file's creation time
  and the newest `hosted_delete` audit event of the repository (the Unix
  epoch for a repository with neither). Counting deletions keeps the Date
  from going back when the newest package is deleted: apt keeps a cached
  Release that is newer than the one served (so the deleted package stays
  listed), and stowhouse's own apt proxy (ADR 0037) refuses an older Date
  as a replay. Both inputs are shared state, so every replica dates
  alike; a DELETE flushes its audit event before answering, and the event
  time is part of the snapshot key. Every replica serves the same `Release`
  and `Packages` bytes, so a client mixing replicas between `InRelease`
  and an index never sees a hash mismatch. No `Valid-Until` is set, and
  `Acquire-By-Hash` is not offered: indexes change only with the pool.

- **Signing.** `internal/pgp` gains a `Signer` over the same
  ProtonMail/go-crypto v2 API: one unencrypted secret key (armored or
  binary) that can sign now under the verification policy (no DSA or
  ElGamal, RSA of at least 2048 bits), signing with SHA-256. Each build
  signs the Release twice: `InRelease` (clearsigned) and `Release.gpg`
  (armored detached). The key is read once, at repository start, from the
  environment variable `apt.signing_key_env` names (required for hosted,
  refused on proxies); the configuration never holds it, it is never
  logged (its fingerprint is), and parse errors never quote it. A key
  that has expired since start fails index requests with 500 rather than
  serving unsigned indexes. The public key is served at
  `archive-key.asc` below the repository for clients' `signed-by`.

- **Reads.** Indexes and the public key need read access to the
  repository; a `.deb` needs read access to its package, so a path-scoped
  token can download only its packages, but the signed indexes list every
  package (a per-principal index would need a signature per principal).
  Downloads are touched for retention and audited as serves.

- **How it plugs into the rest.** Everything is a hosted version with
  files, so retention (unit kind version, `keep_last`, `older_than`,
  `unused_for`), quotas, bundle export and import and replication handle
  apt hosted repositories through their generic hosted-version paths;
  their policy facts use `{apt, Package, Version}` and the file's SHA256.
  No migration is needed.

## Consequences

- `dpkg-deb --build` defaults must be overridden with `-Zgzip` (or the
  package built by a tool that writes gzip control archives) until a
  decoder is worth adding. The error says so.
- Operators manage one more secret: the armored signing key, mounted into
  the environment (the Helm chart's `extraEnv` with a `secretKeyRef`).
  Rotating it changes every client's `signed-by` key.
- Not done here, and refused or left out explicitly:
  - **apt groups** (hosted plus proxy behind one URL). A merged index
    must be re-signed with stowhouse's key, which turns the proxy's
    pass-through trust model (ADR 0037) into stowhouse-signed indexes of
    upstream packages; that needed its own decision, now made in ADR 0059
    (apt groups exist and sign with their own key).
  - **Claims and exclusive names**: without groups nothing read them, so
    apt publishes did not claim names (npm and PyPI do). Decided in ADR
    0060: they claim from now on, and groups read them (ADR 0059).
  - **Promotions** (ADR 0035) support npm and PyPI only.
  - Source packages, multiple distributions or components per repository,
    `by-hash`, `Contents` and `Translation` indexes, and per-component
    `Release` files. Source packages, the indexes and claims: ADR 0060.
- The Date relies on the audit log: an audit event dropped under
  backpressure, or pruned by audit retention while it is still the newest
  deletion, lets the Date fall back to the newest upload's.
- A redeploy that moves a file to the same version under another epoch
  (`1.0` to `1:1.0`, one file name) removes the version it emptied.
- Follow-ups: `by-hash` (`Acquire-By-Hash`), an optional `Valid-Until`
  (ADR 0060),
  and the race of a publish landing while a client fetches `InRelease`
  and then an index (without by-hash the client can see the next
  build's index and report a hash mismatch until its next update).
- Index requests list the whole pool every time; a repository with very
  many packages pays one paged scan per `apt-get update` file request.

## Amendment: xz and zstd control archives (2026-11-27)

With a zstd decoder added for rpm metadata (ADR 0047's amendment,
`github.com/klauspost/compress` v1.20.4) and the xz dictionary check moved
to `internal/decompress`, refusing dpkg-deb's default compressions no longer
saves anything. `control.tar.xz` and `control.tar.zst` are now read, with
the same bounds as gzip (4 MiB stored, 16 MiB decompressed) plus the shared
64 MiB cap on an xz dictionary or zstd window. The xz member is buffered
(at most 4 MiB) because the xz check reads it twice; zstd streams. An
over-cap or malformed archive is a 400 naming the problem. `dpkg-deb
-Zgzip` is no longer needed, and the control-file fuzz target has xz and
zstd seeds.


## Amendment: by-hash indexes (2026-12-17)

The first part of APT-3 (#128). The decision above did not offer
`Acquire-By-Hash` and recorded the race it leaves: a publish landing
between a client's `InRelease` and its index request serves the next
build's index, which apt reports as a hash mismatch.

- The `Release` now says `Acquire-By-Hash: yes`, and every index it lists
  is also served at `<component>/binary-<arch>/by-hash/SHA256/<hex>`, with
  the same read check as the index at its path. Only SHA256 is offered:
  the Release lists no other digest. `Release`, `InRelease` and
  `Release.gpg` have no by-hash path (apt does not ask for one).
- An index a later build replaced stays served by hash for one hour from
  the build that replaced it, so a client holding the earlier `InRelease`
  still gets the bytes it lists. The window is a constant, not a
  configuration key: nothing asked for a different one yet, and a key is
  schema that v1.0 would freeze.
- Superseded indexes are kept in the replica's memory, next to the
  current snapshot, not in the blob store or the database: no migration
  and nothing for garbage collection to learn. They are capped at 64 MiB
  per repository, counted by the memory each index retains; one that
  alone is over the cap is not kept, and over the cap the ones expiring
  first are dropped.
- A by-hash request path may be 71 bytes longer than the 1024-byte bound
  on request paths, so that an index whose own path fits (a long
  component) is reachable by hash. Configurations are not narrowed for
  it. stowhouse's apt proxy keeps the 1024-byte bound, so in front of
  such a repository it does not serve those indexes by hash.
- That makes the retention per replica. A replica serves by hash only
  the builds it made itself, so the race is closed on one replica and
  narrowed on several: a replica that never built the earlier state (it
  started, or first served this repository's indexes, after the publish)
  answers 404 for its hashes, and a restart forgets them. Closing that
  needs the superseded indexes in shared storage, which is left with the
  rest of APT-3.
- The `Release` bytes change (one more field), still a function of the
  stored packages and the last deletion alone. During a rolling upgrade
  an old and a new replica serve different `Release` files for the same
  packages, so a client mixing them between `InRelease` and an index can
  see a hash mismatch until the rollout ends.
- stowhouse's own apt proxy (ADR 0037) in front of a hosted repository
  now fetches its indexes by hash, as it does from any archive that
  announces by-hash.

Still open from APT-3: several distributions and components per
repository (a per-file distribution and component, so a migration, and
an upload path that names them) and superseded indexes shared between
replicas. A real `apt-get update` racing a publish is tested against one
handler (`internal/format/apt`, when apt-get is on PATH), not yet against
several replicas.

## Amendment: several distributions and components, shared indexes (2026-12-19)

The rest of APT-3 (#271) is decided in ADR 0054, which changes this
decision in four places:

- A hosted repository has one or more distributions
  (`apt.distributions`) and, with `apt.components`, several components.
  A repository with one of each behaves as described above, byte for
  byte.
- An upload names its distribution and component in its path
  (`dists/<dist>/<component>/.../<file>.deb`); only a repository with one
  of each takes it at any path. Packages of the first distribution stay at
  `pool/<component>/...`, those of the others are at
  `pool/<dist>/<component>/...`.
- Each distribution has its own `Release`, listing every component, and
  its indexes are built and cached on their own.
- The indexes a publish replaced are also kept in the database
  (`hosted_indexes`), so every replica serves them by hash; "per replica"
  above no longer limits the race to one replica. The memory of each
  replica is still asked first.

## Amendment: the Date is a stored revision marker (2026-12-19)

Part of #276. The decision dated the `Release` by the newest stored
file and the newest `hosted_delete` audit event, and the consequences
recorded what that leaves: an audit event dropped under backpressure or
pruned lets the Date fall back. A bundle import or replication was not
counted at all, though it keeps the times its files were first uploaded
at and can add or replace a package without moving the newest file's
time: the indexes changed under an unchanged Date.

The Date is now the repository's revision marker
(`meta.Hosted.HostedRevision`, `hosted.Repo.Revision`): one row per
repository in `hosted_revisions` (migration `0037`), advanced by
triggers on `hosted_files` in the transaction of every statement that
adds, replaces or removes a file. ADR 0050's amendment of the same date
has the design, the alternatives and their scores; hosted rpm shares it.
For apt it means:

- An upload, a deletion (retention's included), a promotion into or out
  of the repository and an import or replication each move the Date
  forward, to the database's clock at the write or the newest written
  file's time, whichever is later. It never goes back and no longer
  reads the audit log or the promotions log.
- A `DELETE` no longer waits for its audit event to be flushed before it
  answers.
- The Date of an upload is the database's clock at its commit rather
  than the publishing replica's at its start: the same second in
  practice, and never earlier than the file.
- The upgrade keeps every repository's Date: the migration backfills the
  marker from what the Date was computed from.
- The marker is the repository's, not a distribution's: a publish to one
  distribution dates every distribution's `Release` forward, so each is
  rebuilt on its next request (its packages are as they were).

## Amendment: source packages, Contents and Translation, claims, Valid-Until (2026-12-21)

Decided in ADR 0060, which changes this decision in four places:

- A repository stores source packages (a `.dsc` and the files it lists)
  and lists them in `<component>/source/Sources`.
- Every component has an `i18n/Translation-en`; `apt.contents: true`
  adds a `Contents-<arch>` per distribution.
- Publishes and promotions claim package and source names.
- `apt.valid_until` adds a `Valid-Until` to the `Release`, signed again
  before half of it has passed.

## Amendment: two signing keys, and named ones (2026-12-24)

Decided in ADR 0111: `apt.signing_key_envs` signs with two keys while one replaces
the other, and a repository created at runtime signs with a key of the
configuration file that it names in `apt.signing_key`.
