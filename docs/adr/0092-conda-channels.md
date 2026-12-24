# 0092 Conda channels: proxy, hosted and group

Date: 2026-12-23
Status: Accepted (issue #373)

## Context

Data science and native toolchains install from conda channels, conda-forge
first. A channel is a directory for each platform (`linux-64`, `noarch`),
each with a `repodata.json` that lists every package file with its
dependencies and digests, and the `.conda` or `.tar.bz2` files.

The index is what makes the format hard. On the day of this decision
conda-forge's `linux-64/repodata.json` was 487 MB, 63 MB as zstd, with 842,000
packages, and it changes many times a day. Nothing is signed that a client
checks by default. OSV has no conda ecosystem.

## Decision

### Repositories and names

1. **A repository is one channel.** The channel URL a client configures is
   the repository's URL. A server with many channels
   (`conda.anaconda.org`) is one repository per channel, so each has its own
   rules and grants. A proxy also answers `label/<label>/<subdir>/`, as
   anaconda.org does. Hosted channels and groups have no labels: a
   repository per stage, and promotion between them, does what labels are
   used for.
2. **Coordinates are `conda:<name>@<version>-<build>.<subdir>`,** for
   example `conda:zlib@1.3.1-hb9d3cd8_2.linux-64`. Two builds of a version
   depend on different things, and are different code. With the build and the
   platform in the version they cannot collide, and approvals, retention,
   promotion, download counts and search work on them without a new column.
   The build number is in the record and in the package, not in the
   coordinates: the build string tells builds apart.
3. **The `.conda` and `.tar.bz2` file of a build are two files of one
   version.** They have the same content and one record's worth of
   metadata, and one verdict applies to both.
4. **Version ranges in `package-list` compare the version alone,** in
   conda's own order (epochs, `dev` before letters before numbers, `post`
   last), and match every build of it. A range that names a build is a
   validation error rather than a rule that matches less than it says.

### Documents served

5. **`repodata.json` and `repodata.json.zst`.** `current_repodata.json`,
   `repodata.json.bz2`, `channeldata.json`, `run_exports.json` and the
   sharded index (CEP 16) are 404. conda (with both of its solvers), micromamba
   and pixi were each run against that and read `repodata.json.zst`. Every further form would
   have to be filtered by the same policy; bzip2 also needs a compressor the
   standard library lacks. Shards would save clients the most, and can be
   added without changing anything here.
6. **A record is served as the upstream wrote it.** Channels patch their
   repodata: dependencies differ from the package's own `index.json`, and
   `removed` lists files that must no longer be chosen. Both are kept.
   Stowhouse adds nothing to records and takes none apart.
7. **Unknown top-level members are dropped, `signatures` among them.** A
   signature that nobody here checked should not look checked, and the
   document is no longer the one a channel signed. Content trust is out of
   scope.
8. **A record stowhouse cannot stand behind is left out and logged:** a file
   name that is not its name, version and build, no digest, capitals in the
   name. conda-forge has 11 of these in `linux-64`, with a `*` and spaces in
   their build string. A repodata whose structure cannot be read is a 502.

### Proxy

9. **The index is streamed, never held as a tree.** One pass reads the
   records and keeps the document in an unlinked temporary file and about a
   hundred bytes a record in memory. Policy judges 5000 builds at a time.
   A second pass writes the served document, compressed. Bounds: 1 GiB
   compressed, 4 GiB decompressed, 3 million records, 1 MiB for a record.
10. **The work is done once for each content of the upstream's index,** and
    the verdicts are kept for 10 minutes, since `min-age` changes with time
    alone. Requests at the same time share it. When a new index takes more
    than 10 seconds and one less than an hour old is at hand, that is
    served meanwhile. Two indexes at a time are read in one process, and
    hosted channels have two places of their own, so that they do not wait for
    a large public one. The gzip form, for clients that do not take zstd, is
    made once for each index too.
11. **Every package is checked against its record's SHA-256,** or its MD5
    where the record has nothing else. A mismatch is a 502, audited as a
    denial by the built-in rule `conda:digest`. A package its index does not
    list is 404, cached or not.
12. **`min-age` counts from the later of the record's `timestamp` and the
    first time this repository saw the build.** `timestamp` is what the
    build tool wrote: it can lie, it is missing from 33,000 records of
    conda-forge, and it is the time of the build, not of the upload. It can
    only make a build younger. As for Helm (ADR 0067) and apt, the cost is
    that a new proxy with `min-age` lists nothing until the age has passed.
    The clock is the build's, not that of its bytes: an upstream that replaces
    the file of a build already seen is not held back again, as with Helm and
    apt. The new bytes must match the upstream's new record.
13. **Verdicts on listed builds are not written to the decision cache** when
    the rules are `min-age`, `package-list` and `licence`, which cost less than
    reading a cached decision. They took 800 MB of the database for one
    platform of conda-forge. Downloads use the cache as in every format.
14. **An index that refuses more than 10,000 builds is logged with their
    number,** not one audit event each. A refused download is always
    audited.

### Rules that cannot apply

15. **Validation refuses `osv-malicious` and `osv-vulnerability`.** OSV has
    no conda ecosystem, so they would allow everything and look like
    protection. A conda package of a PyPI project is not matched against
    PyPI's advisories: the names differ often enough that a silent miss would be
    normal. `licence` reads the record's `license`. `vulnerability` works on
    SBOMs, as for apt and rpm. `provenance` and `signature` find no evidence
    and refuse every build.

### Hosted

16. **`PUT <subdir>/<file>`,** which is what `curl -T` sends and what
    `rattler-build upload artifactory` sends. anaconda.org's upload API is
    left out: it is an exchange of several requests of its own, and the two
    above cover the build tools.
17. **The package decides.** Its `info/index.json` must have the name,
    version and build string of the file name, and the platform of the path. The archive is read to its end, since of two files with one name
    clients extract the last, and a second `info/index.json` is refused, in
    either archive of a `.conda` too. Bounds: 1 GiB of tar in a `.tar.bz2`
    (a larger package has to be a `.conda`: bzip2 is read at some 20 MB/s),
    16 GiB of files and 512 MiB of `info` in a `.conda`, and just under 1 MiB of
    `index.json`, so that its record fits an index. Nothing is unpacked.
    The served record is that `index.json` with the digests and size added.
18. **Builds are immutable by default.** The second file of a build must have
    an equal `index.json`, which is checked in the transaction that stores it;
    otherwise it is a 409 that asks for a new build number. Under `allow_redeploy` it replaces the build whole.
19. **Every platform has an index,** empty if need be, because conda fails on
    a channel without `noarch`.

### Group

20. **Strict channel priority.** A package, with all its versions and builds,
    comes from the first member that has it, for the platform or for `noarch`.
    That is what conda does with `channel_priority: strict`, which conda-forge
    recommends, and it keeps a public package from adding versions to an
    internal one.
21. **Hosted members first.** A name that a hosted member holds or has
    claimed, or that `group.exclusive` matches, never comes from a proxy
    (ADR 0019). A member that has a package and refuses all of it still has
    it: the next member is not asked.
22. **A failing member fails the index,** as for Helm. A download asks only
    the members up to the one that answers it.

### Authentication

23. **Basic and Bearer, not `/t/<token>/`.** All clients tested take a token
    from `~/.netrc` or the URL's user information and send it in a header.
    A token in the path would be in the log of every proxy on the way, and in
    stowhouse's own.

## Consequences

- A question to policy (ADR 0091) about a package reads the catalog of the
  subdir and judges that one build. It shares no load with clients, and a
  group asks its members whether they have the package instead of reading
  their indexes, which would judge every build of them.
- No migration, and no new dependency: zstd was there, and the standard
  library reads bzip2.
- Measured with conda-forge's `linux-64` (842,000 builds) on a busy machine
  with 4 cores: 9 seconds for the first request without rules, 10 with
  `package-list`, 67 with `min-age` on a new repository, which records every
  build's first-seen time (18 after a restart), and 0.1 for the next. The
  process peaked at 247 MB. The first-seen times take 146 MB of the
  database per platform.
- Temporary files take about three times the compressed index for each
  platform in use, and a third more when a client asks for gzip: 16 platforms
  at most per proxy, and 8 of labels, which cannot push the channel's own out.
- A release without this format refuses a file with `format: conda`.
- Promotion out of a proxy's cache stores the package's own `index.json`: a
  channel's patches to its dependencies are not carried along.
- In a group, the `noarch` index does not know which packages another proxy
  has only for a platform. Such a package can be listed from two proxies; a
  hosted name never is.

## Alternatives rejected

- **Passing the index through and refusing downloads only,** as apt does. A
  solver would choose refused builds and fail at the download, with no
  other build tried.
- **The timestamp alone for `min-age`.** Whoever takes over a recipe could
  backdate a build past the rule.
- **A version of `<version>` with builds as files.** One approval would cover
  builds nobody looked at, and one malicious build would condemn all.
- **Merging versions of all members in a group,** as for Helm. Builds of
  different channels are compiled against different libraries, and mixing
  them is what strict priority exists to avoid.
