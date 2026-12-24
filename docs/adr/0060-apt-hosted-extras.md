# 0060 apt hosted repositories: source packages, Translation and Contents indexes, name claims, Valid-Until

Date: 2026-12-21
Status: Accepted

## Context

ADR 0048 and ADR 0054 left four things out of hosted apt repositories
(issue #164): source packages, the `Translation` and `Contents` indexes,
name claims (apt publishes claimed nothing, so a group could not keep a
hosted name exclusive, and a proxy's `hosted_claims` rule never saw one),
and an optional `Valid-Until` in the `Release`. Each had a real choice.
They were decided with the weighted matrices below (correctness and
safety 0.35, compatibility with existing deployments and contracts 0.25,
operating cost and performance 0.20, implementation risk and size 0.20;
scores 1 to 5).

## Decision

### 1. A source package is a hosted version: the .dsc first, then its files

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| A. Tarballs as files without a version | 2 | 3 | 4 | 4 | 3.05 |
| **B. Tarballs in the version of the .dsc that lists them** | 4 | 5 | 4 | 3 | **4.05** |
| C. One upload for the whole package (an archive or multipart body) | 4 | 3 | 4 | 2 | 3.35 |

- A: bundles, replication and retention work on versions
  (`record.HostedVersion` carries its files); a file with no version is
  in none of them, so a disaster-recovery import would lose every tarball.
- C: `dput`, `curl` and every CI tool upload a file per request; a new
  body format is a new protocol to document and for nobody to support.
- B: `PUT .../<source>_<version>.dsc` stores the `.dsc` as the file of
  version `<version>` (epoch included) of package `<source>`. Each file it
  lists (`.orig.tar.*`, `.debian.tar.*`, `.diff.gz`, `.tar.*`, a detached
  `.asc`) is then `PUT` by its name, and is accepted only when a `.dsc` of
  that source in the same distribution and component lists it with that
  size and SHA-256 (a 400 says "upload the .dsc first" or that the bytes
  differ). The file is stored in that `.dsc`'s version (the newest one
  when several revisions list it). Bytes already stored under the path
  are answered 200, whatever `hosted.deployment` says, because two
  revisions share their upstream tarball and each is uploaded for both.
  Different bytes under a stored path are a 409 (or replace it under
  `allow_redeploy`). The `.dsc` upload's answer lists the files still
  `missing`.
- Files are stored at `pool/<component>/<prefix>/<source>/<file>` (with
  the distribution after `pool/` for all but the first, as for `.deb`s),
  so bundles, replication and promotion check them with
  `apt.HostedFilePath`, which now accepts them.
- The index lists a source package once its `.dsc` and every file it
  lists are stored with the listed sizes and digests; until then it is
  left out. `<component>/source/Sources` and `Sources.gz` are generated
  for every component (empty without sources), listed in the `Release`
  and served by hash. The stanza is the `.dsc`'s fields in order, with
  `Source` as `Package`, `Directory`, and the `.dsc` itself first in
  `Files` and each `Checksums-*` field, as `dpkg-scansources` writes it.
  A `.dsc` must have `Source`, `Version`, `Format` and `Checksums-Sha256`;
  clearsigned ones are accepted and stored, and served, as uploaded.
- A tarball shared by two revisions belongs to the version that stored it.
  Deleting that version (retention, `DELETE`) leaves the other revision
  incomplete, so it drops out of `Sources` until the tarball is uploaded
  again, which attaches it to the revision that lists it.
- Source packages of a version number a binary package also has (the
  usual case) share its hosted version: `DELETE` of one file removes only
  that file, retention removes both.

### 2. Contents is opt in

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| A. Always | 4 | 2 | 1 | 4 | 2.90 |
| **B. `apt.contents: true`** | 4 | 5 | 3 | 3 | **3.85** |
| C. Not generated | 1 | 5 | 5 | 5 | 3.60 |

- A reads every package's data archive on the first request after an
  upgrade, and keeps every file name in memory.
- B: `Contents-<arch>` and `Contents-<arch>.gz` at the root of each
  distribution (`"<file>\t<section>/<package>"`, several packages
  comma-separated, sorted by file; the package alone when it has no
  `Section`), covering every component and the `all` packages, listed in
  the `Release` and served by hash. The data archive may be
  uncompressed, gzip, bzip2, xz or zstd, read as a stream within bounds:
  1 GiB stored, 4 GiB decompressed, 200,000 files, 1,024 bytes a name
  (xz dictionaries and zstd windows over 64 MiB are refused as for control
  archives). A package over a bound or in another format is logged and
  left out of `Contents` only. The listings are cached by blob in the
  replica's memory between builds, so a publish reads only the new
  package; the first build after a restart reads them all. A blob store
  error fails the build, as for control files.

### 3. Translation-en, Packages unchanged

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. `i18n/Translation-en`; Packages keep their descriptions** | 4 | 5 | 5 | 4 | **4.45** |
| B. Move long descriptions to Translation (`Description-md5`) | 3 | 2 | 4 | 2 | 2.75 |
| C. Not generated | 2 | 5 | 5 | 5 | 3.95 |

- A: every component gets `i18n/Translation-en` (and `.gz`), one entry per
  package and description with its `Description-md5`, listed in the
  `Release` and served by hash. Because `Packages` keeps `Description`
  inline, a client that never reads Translation sees what it saw before;
  one that does gets the index it asks for. Only English is generated.
- B changes `Packages` bytes and drops long descriptions for clients that
  skip Translation.

### 4. Publishes claim names, from now on

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. Claim on publish and promotion** | 4 | 5 | 5 | 5 | **4.65** |
| B. A, and claim the existing names at startup | 5 | 4 | 3 | 2 | 3.75 |

(A SQL backfill is not an option: the database does not record a
repository's format, so a migration cannot tell apt names from others.)

- A `.deb` upload claims its package name, a `.dsc` or source file its
  source name, and a promotion into an apt repository claims the name in
  the target as the other formats' do. A claim outlives the versions
  (ADR 0019) and is released only by an admin. Names stored before the
  upgrade are claimed by the next upload under them; until then a group or
  `hosted_claims` rule does not see them. An admin can claim nothing by
  hand: re-uploading the newest package of each name is how an operator
  closes the gap sooner.
- Claim records are now exported in bundles and replication feeds of apt
  repositories, and an import accepts them (`needClaim` lists apt). A
  target on the previous release refuses a bundle that carries them.
- Groups of apt repositories are still refused (GRP-2, #132); the claims
  are read by the `hosted_claims` policy rule of apt proxies today and by
  groups when they exist.

### 5. Valid-Until counts from signing

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| A. `Date` plus the validity | 2 | 4 | 5 | 5 | 3.70 |
| **B. Signing time plus the validity, signed again at half of it** | 5 | 4 | 4 | 3 | **4.15** |

- A is a function of the packages alone, like the rest of the `Release`,
  but an idle repository expires and every client refuses it.
- B: `apt.valid_until` (a duration, 1 hour to 366 days; default none)
  makes the `Release` carry `Valid-Until: <signing time + valid_until>`.
  When half of it has passed, the next request signs the `Release` again
  with a new `Valid-Until`: the indexes are not rebuilt, so they and their
  by-hash copies are unchanged and a client holding the earlier
  `InRelease` still matches them. The `Release` therefore differs between
  replicas and over time by this one field (and its signatures), which
  `Date` and the indexes do not. Clients need a clock within the
  validity; the proxy's `check_valid_until` (ADR 0037) honors it for
  stowhouse proxies of such a repository.

## Consequences

- Configuration gains `apt.contents` and `apt.valid_until`, hosted only,
  also in the admin API's repository schema (minor version, ADR 0046; the
  development version is not raised). No migration.
- The `Release` of every hosted repository now lists `Sources` and
  `Translation-en` per component, so its bytes change on upgrade: during
  a rolling upgrade a client mixing an old and a new replica between
  `InRelease` and an index can see a hash mismatch until the rollout ends
  (as at the by-hash amendment of ADR 0048). A by-hash path may be one
  byte longer than before (`Sources` is shorter than `Packages`).
- Retention does not know source tarballs by themselves; they leave with
  their version.
- Not done: source files of Format 1.0 native packages without a `.dsc`
  checksum list (a `.dsc` without `Checksums-Sha256` is refused), per-
  component `Release` files, other languages, `Contents` of `udeb`s, and a
  way to claim names of packages stored before the upgrade other than an
  upload.
