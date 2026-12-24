# 0110 Conan (C/C++) repositories: proxy, hosted, groups

Date: 2026-12-24
Status: Accepted (issue #387)

## Context

Conan 2 reads a remote over a REST API below `v2/conans/`. A recipe
(`zlib/1.3.1`, or `zlib/1.3.1@user/channel`) has revisions, each with the
files of the recipe. A recipe revision has binaries, one for each package id
(a hash of settings and options), and a binary has revisions too. The client
asks for the newest recipe revision, then for the newest revision of the binary
it needs, and builds from source when there is none. A version range
(`zlib/[>=1.3]`) is resolved with a search for `zlib/*`.

The protocol was taken from the source of the client and of its
`conan_server`, version 2.35.0:

- A file has no checksum in the API. A revision has a `conanmanifest.txt`, the
  MD5 of every file in it. The id of a revision is by default the MD5 of the
  manifest's lines. With `revision_mode = "scm"` it is a git commit instead.
- The client does not compare what it downloads with the manifest.
- An upload is a `PUT` for each file, sorted, so that the manifest comes after
  the files it lists. Nothing says that the upload is complete.
- The licence of a recipe is an attribute of a Python class.
- `center2.conan.io`, the public repository (ConanCenter), could not be
  reached from where this was written. The tests use a fake remote. **Nothing
  here was checked against ConanCenter itself.**

## Decision

### Names, versions and rules

1. **Conan 2 only.** The v2 API with revisions, and the calls of v1 that a
   Conan 2 client makes: `v1/ping`. A Conan 1 client needs the v1 file API,
   which is another protocol, and is not served.
2. **Coordinates are `conan:<name>@<version>#<recipe revision>`.** With a user
   and channel the name is `<user>/<channel>/<name>`, with `_` for the one that
   is missing. A fork on a channel is another package than the original: a
   client asks for one or the other, never for either.
3. **The unit that is judged is the recipe revision.** A recipe can be changed
   under the same version, and ConanCenter does so often. A
   `package-list` range of `1.3.1` covers every revision of it. An approval of
   `1.3.1#<revision>` covers that one, with any rule. An approval of `1.3.1`
   says yes to revisions nobody has seen, so it bypasses only the rules that an
   approval without a version may, as for a Maven SNAPSHOT (ADR 0078).
4. **Refused revisions are not listed.** `latest` is the newest one that is
   allowed, and `revisions` has the allowed ones. When all are refused the
   answer is a 403 with the reason; Conan stops at a 403 and shows it. After a
   404 it would ask the next remote.
5. **A binary is judged by its recipe revision, then by its own upload time.**
   Somebody can add a binary to an old recipe today, so `min-age` holds for it
   as well. A refused binary is not in `latest` and `revisions`; when none is
   left the answer is a 404, and the client builds the recipe or says that the
   binary is missing. A revision without a usable time counts from when this
   repository first saw it.
6. **A search for one name is judged in full,** because that is how a range is
   resolved: a version without an allowed revision is left out. When it cannot
   be decided the answer is a 503, not a shorter list. A search over many names
   (`conan search "z*"`) would need a request upstream for each version found.
   It is judged by name and version only (`package-list`,
   `dependency-confusion`), so it can show a version that an install refuses.
7. **`conan list` of binaries** (`search` below a revision) is not judged
   binary by binary on a proxy: that needs a request for each package id. It
   can show one that `min-age` refuses. A hosted repository leaves it out.
8. **OSV has no data for Conan.** The OSV schema names an ecosystem
   `ConanCenter`, but osv.dev does not list it and its export
   (`ConanCenter/all.zip`) is a 404 in December 2026. Mapping it would let the
   sync fail, and then a rule that fails closed would refuse everything. The
   OSV rules are therefore a configuration error on a conan repository, as on
   the other formats without data. Vulnerabilities come from SBOMs and scans.
   The mapping is one line once osv.dev has records.
9. **Licences are read from `conanfile.py` without running it.** `license`,
   `description` and `topics` are taken when they are plain strings, or lists
   of them, in the body of the class. A value that is computed, or assigned
   twice, is unknown, and the `licence` rule treats it so.
10. **Package URLs** are `pkg:conan/<name>@<version>` with the qualifiers
    `rrev`, `user` and `channel`.

### Proxy: what integrity rests on

11. **Every file is checked against the manifest before it is cached,** and
    the manifest against the revision. The recipe and `conaninfo.txt` must have
    the MD5 listed. Archives are read to their end: they must hold the files
    listed with their MD5s, all of them, and nothing else but folders, and links
    to folders that stay inside. A failure is a 502, audited as a denial by
    `conan:manifest`. This also catches a proxy error page stored as a package.
12. **What that is worth.** For a revision that is an MD5 of its manifest, the
    revision that a lock file or an approval names fixes the content as well as
    MD5 does. Nobody can make a second file for a given MD5. Somebody who writes
    *both* files can make two with the same MD5, so the author of a recipe
    could serve one content to some and another to others under one revision.
    For an `scm` revision the id says nothing of the files: there only TLS and
    the upstream vouch for the manifest. In both cases the first download is
    what is cached, by SHA-256, and what every later client gets.
13. **The rule for the revision id is strict.** An upstream that computes
    32-digit revisions in another way would fail every download. The rule is
    from the client's source, which computes the id before it uploads.
14. **Revisions are immutable and cached for good;** the lists of revisions,
    files and binaries have `metadata_ttl`. A lock file that names a revision
    which the upstream has removed keeps working while it is cached; it is then
    judged by when it was first downloaded. Files in `metadata/` (logs, SBOMs,
    signatures) are in no manifest and can be added later. They are passed on
    as metadata with a TTL, unverified.

### Hosted

15. **An upload becomes visible with its manifest.** Files that come before are
    kept in the blob store and noted in the table of generated indexes, which
    every replica shares, for 24 hours or `gc.pin_ttl`, whichever is shorter.
    When the manifest comes, all is checked
    as in 11, judged at the publish stage, and stored in one transaction. So
    there is no half-uploaded revision, and no migration.
16. **Revisions do not change,** whatever `hosted.deployment` says: a changed
    recipe has another revision. The same revision may be uploaded again, as
    Conan does after an error; what is stored stays. `allow_redeploy` only lets
    a file in `metadata/` be replaced.
17. **Binaries belong to the version of their recipe revision.** They need it to
    be there, and they go with it. Removing one binary removes its files; the
    manifests go first, so that no client sees a binary with a part missing.
    Retention, quotas, properties, promotion and replication work on recipe
    revisions with all their binaries.
18. **Downloads are counted by `conanfile.py`,** which every install fetches
    once.
19. **References must be lowercase,** as Conan 2 demands.

### Groups

20. **A recipe comes from the first member that has it, hosted ones first.** A
    name that a hosted member has or had, or that `exclusive` matches, never
    comes from a proxy, in no version. Without that a range would take the
    highest version, whoever published it (ADR 0019).
21. **Only searches are merged.** For one name that is claimed or exclusive no
    proxy is asked. A pattern with a wildcard in the name goes to every proxy. When a member cannot answer, neither does the group: a
    range resolved without it would be another version. What an earlier proxy
    refuses is not taken from a later one.

## Consequences

- No migration, no new dependency.
- Conan has the remote `conancenter` from the start. Until it is disabled the
  client asks it for what stowhouse does not have.
- Checking an archive means unpacking it once while it is downloaded for the
  first time. An archive may unpack to 4 GiB, or 100 times its size.
- A recipe downloads its sources itself, from GitHub and elsewhere, when a
  binary is built. That is outside of this repository; Conan's
  `core.sources:download_urls` can point at a generic one.
- ConanCenter may redirect downloads to another host. If so, that host has to
  be in `upstream.artifact_hosts`; the 502 names it.
- The web UI has no upload form: a recipe is several files that `conan` makes.
- A recipe is promoted from a proxy's cache only when all its archives were
  pulled. `conan_sources.tgz` is fetched only by a build.
- Alternatives: judging `name/version` as a whole was rejected, because a
  changed recipe would inherit the age and the approval of the old one.
  Judging each binary as a version of its own was rejected, because a rule or
  an approval would have to name a hash that differs by compiler.
