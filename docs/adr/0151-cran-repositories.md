# 0151. R package repositories in the layout of CRAN

Date: 2026-12-25
Status: Accepted

## Context

R installs packages with `install.packages`, which reads an index of a
repository and downloads the files it lists. A site that uses R takes them
from a CRAN mirror, or from Posit Package Manager, at install time: nothing
caches them, judges their age or licence, or keeps a public package from
taking the name of an internal one. Nexus (`r`) and Artifactory (`cran`) both
have the format.

The protocol is a directory layout, with no API. A repository root has
`src/contrib/` for source packages and `bin/windows/contrib/<R x.y>/`,
`bin/macosx/contrib/<R x.y>/` and `bin/macosx/<platform>/contrib/<R x.y>/`
for binary packages. Each of those directories has an index in three forms,
which R tries in this order: `PACKAGES.rds` (R's serialization of a matrix),
`PACKAGES.gz` and `PACKAGES`. The index is Debian control format: one entry
for each package, of its current version only, with `Package`, `Version`,
the dependency fields, `License`, `NeedsCompilation` and `MD5sum`. A package
file is `<Package>_<Version>.tar.gz` (`.zip`, `.tgz`) beside the index;
versions the index no longer lists are in
`src/contrib/Archive/<Package>/`. R checks a download against `MD5sum`.
There is no publish command and no publish time in the index. R sends the
user and password of the repository's URL as basic authentication.

## Decision

1. **`format: cran`** has proxy, hosted and group repositories. Coordinates
   are `cran:<Package>@<Version>`: the name as R spells it (letters, digits
   and '.', starting with a letter; case matters), the version at least two
   numbers separated by '.' or '-'. A binary package has the coordinates of
   its source package: policy is about the package, not about a build.
   Anything that is not one of the paths above is 404 before a rule, the
   upstream or the store is asked.

2. **The index is parsed and written anew**, never passed on. A proxy reads
   the upstream's `PACKAGES.gz` (`PACKAGES` where there is none), bounded in
   size as sent and as unpacked, judges every entry at the metadata stage,
   and writes `PACKAGES` and `PACKAGES.gz` with the entries policy allows and
   a fixed list of fields. Entries with `Path` or `File`, which move a file
   out of its directory, and entries whose name, version or `MD5sum` is
   malformed are left out. The judged index is kept per directory, keyed by
   the upstream's bytes, the rules and a period of ten minutes.

3. **`PACKAGES.rds` is answered 404.** Filtering it would need a reader and
   writer of R's serialization format; R falls back to `PACKAGES.gz`, at the
   cost of parsing text. Passing the upstream's file on would hand out the
   unfiltered index.

4. **A file is served as the index states it.** A file of an indexed
   directory is served only while the upstream's index lists that version,
   and its bytes must have the entry's `MD5sum`; otherwise the answer is 502,
   audited as a denial under `cran:integrity`, and nothing is stored. MD5 is
   what the ecosystem has: it finds damage and a mirror out of step, not an
   upstream that changes file and index together. The SHA-256 of the stored
   file is recorded as for every artifact. A file below `Archive` has no
   checksum anywhere upstream and is trusted on first fetch; it is still
   judged by policy, with no licence known. A binary package is cached under
   its path and `MD5sum`, because CRAN builds binaries again under the same
   version; a source package under its path alone.

5. **Policy facts.** The licence is the entry's `License`, mapped to SPDX
   for the names of R's licence database (`GPL-2`, `GPL (>= 2)`,
   `MIT + file LICENSE`, alternatives with `|`); other text is passed as
   written and matches no allow-list. No publish time is known: `min-age`
   counts from the first sight of a version, as it does for apt. OSV has an
   ecosystem `CRAN`; its versions are compared in R's order
   (`internal/version.CRAN`), which is also the scheme of `versions:` in a
   package list. Package URLs are `pkg:cran/<name>@<version>`.

6. **A hosted repository takes files by PUT** at the path they are served
   from, since R has no publish command, and from the web UI's upload form.
   The file's `DESCRIPTION` is read (bounded) and must name the package and
   version of the path; `Built` tells a binary from a source package, and
   each is refused in the other's directory. A gzip-compressed tar is
   unpacked to its end, within a bound, so that a truncated file is refused.
   The index of each directory is written from the stored DESCRIPTION fields
   and the MD5 computed at upload, and lists the highest allowed version of
   each package; every stored source version is also served below
   `Archive`. A binary is a hosted version of its own, named
   `<version>_<target>`, so that existing storage, retention and deletion
   need no change; rules see the plain version. The publish time is the
   upload's. `Date/Publication` is not used: it is the uploader's claim.

7. **A group** merges its members' indexes, a package from one member only,
   hosted members first; claimed and `group.exclusive` names never come from
   a proxy, and a package a member's policy withholds does not come from a
   later member. A file is streamed from the member
   that owns its package in that directory.

8. **Migration**: Nexus `r` and Artifactory `cran` repositories map to the
   format; the content of hosted ones is copied by path, since both keep
   CRAN's layout.

No migration, no new dependency, no new configuration key.

## Consequences

- When policy refuses the one version an upstream's index lists, the package
  is absent and R does not fall back to an older version, because CRAN's
  index never had one. Older versions are reachable below `Archive` by URL.
- Without `PACKAGES.rds`, `available.packages` parses the text index, which
  is slower for all of CRAN (a few megabytes compressed).
- Integrity upstream rests on MD5 and TLS. An operator who needs more must
  promote reviewed versions into a hosted repository.
- Linux binary repositories (Posit Package Manager's `__linux__` roots)
  work only where they keep the `src/contrib` layout under the configured
  URL; `bin/linux` is not served.
- Not verified with R: neither `Rscript` nor cloud.r-project.org was
  reachable where this was built. The tests speak the protocol against a
  stand-in mirror with entries in the form of CRAN's index; a test with
  `Rscript` exists and is skipped without it (`STOWHOUSE_REQUIRE_R=1` makes
  that a failure).
- Not done: `PACKAGES.rds`, `bin/linux`, the `Archive` listing pages and
  `src/contrib/Meta/archive.rds` (which `remotes::install_version` reads to
  find a version; a direct URL works), `Additional_repositories`, promotion
  of binaries out of a proxy's cache.

## Alternatives considered

- **Pass `PACKAGES.rds` through.** Rejected: it would list what policy
  refuses, and R prefers it over the filtered files.
- **Write `PACKAGES.rds`.** Deferred: a serializer for one matrix is small,
  but it could not be checked against R here.
- **Several versions of a package in a proxy's index**, taken from
  `Archive`, so that a refused newest version falls back. Rejected for now:
  it needs the archive's listing, which is not part of the protocol R reads.
- **One hosted version with source and binaries as its files.** Rejected:
  an upload of a binary would have to add to a published version, and
  deleting one build would delete all.
