# 0049 Maven hosted and group repositories

Date: 2026-11-27
Status: Accepted; amended by [0078](0078-maven-version-policy.md) (`maven.version_policy`, SNAPSHOTs through a proxy)

## Context

ADR 0027 added the Maven proxy (MVN-1) and refused hosted and group Maven
repositories. This slice (MVN-2) adds them: `mvn deploy` and Gradle's
`maven-publish` into a hosted repository, and one URL serving hosted
artifacts beside Maven Central.

A Maven deploy is not one request. For each artifact the client:

- PUTs every file of the version (POM, jar, sources, signatures, Gradle
  `.module`), then a `.sha1` and `.md5` beside each (newer resolvers add
  `.sha256` and `.sha512`);
- for a SNAPSHOT version `1.0-SNAPSHOT`, first GETs the version's own
  `<g>/<a>/1.0-SNAPSHOT/maven-metadata.xml` to find the newest build
  number, then names every file of this build
  `<a>-1.0-<yyyyMMdd.HHmmss>-<build>[-classifier].<ext>`, and uploads the
  version metadata it computed;
- GETs the artifact's `maven-metadata.xml`, adds its version, and PUTs it
  back.

The client therefore computes metadata from what it read and overwrites the
repository's copy. Two concurrent deploys of different versions can lose one
of them, and the repository has to trust a document it did not write.
Nexus and Artifactory both regenerate metadata on the server.

The other hosted formats (npm, PyPI, generic; ADR 0018) share
`internal/hosted`: deployment policy, upload limits, quotas (ADR 0044),
publish-stage policy (ADR 0024), claims (ADR 0019), audit and metrics. They
store versions and files in the format-agnostic hosted tables. Bundle export
and import (ADR 0039), replication (ADR 0045) and retention (ADR 0040)
already handle any versioned hosted format.

## Decision

- **Hosted and group types for `format: maven`.** Validation now accepts
  them. A hosted repository has no `upstream` and no `maven` block (both are
  refused). No migration is needed: versions and files use the hosted
  tables.
- **Storage model.** The package name is `<groupId>:<artifactId>`, the same
  string as the policy coordinate's name and OSV's. A version is the version
  directory (`1.0`, `1.0-SNAPSHOT`). Each file is stored at its repository
  path and added to its version (`AddToVersion`), so the several requests
  of one deploy make one version. A version goes away with its last file.
  The first publish claims the name (`Claim`), as npm and PyPI publishes do.
- **Metadata is generated on the server, never stored from the client**
  (coordinator question: verify or ignore and regenerate). A client's PUT
  of any `maven-metadata.xml` or its checksums is authorized, read up to
  16 MiB and discarded with 201. The server renders:
  - the artifact's document from the stored versions, in Maven's version
    order. `<latest>` is the newest version and `<release>` the newest that
    is not a SNAPSHOT (passing over pre-releases unless all are). This is
    one function for proxy, hosted and group documents. `<lastUpdated>` is
    when the artifact's newest file was stored. Policy applies as it does
    for a proxy: refused versions are left out, and all refused is 403.
  - a SNAPSHOT version's document from its stored files: `<snapshot>`
    names the newest timestamped build (highest build number, then latest
    timestamp). `<snapshotVersions>` lists the newest build of each
    classifier and extension, sorted by extension and classifier, each with
    its file's store time as `<updated>`.
  Both depend on stored rows alone, so every replica renders the same bytes
  and a checksum from one replica matches a document from another. Their
  `.sha1`, `.md5`, `.sha256` and `.sha512` are computed over the rendered
  bytes.
- **Client checksums are verified, then discarded.** A PUT of a file's
  checksum must parse (the forms ADR 0027 accepts) and match the stored
  file's digest: 400 when it does not, 409 when the file is not stored yet
  (clients upload the file first). Checksums are never stored. SHA-256,
  SHA-1 and SHA-512 come from the stored digests, and MD5 is computed from
  the bytes when served or checked.
- **Redeploy rules.** A release file follows `hosted.deployment`: 409 when
  it exists under `disable_redeploy` (the default), replaced under
  `allow_redeploy`, 405 under `read_only`. Files of a SNAPSHOT version can
  always be replaced, whatever the deployment policy. Timestamped builds
  rarely collide, and a non-unique `<a>-1.0-SNAPSHOT.jar` exists to be
  overwritten. `hosted.Repo.Publish` now keeps a `Redeploy` the caller set,
  so a format can mark such content. A replaced file's cached policy
  decisions are dropped (`Forget`). A release's existing files are
  immutable, but new files can still be added to it (a classifier jar, a
  `.module`, an `.asc`): a deploy's files arrive in separate requests, and
  a later `-sources.jar` is a common addition.
- **Publish path as the other hosted formats.** The order is: authorize
  (`write` on the package name), `CheckWrite`, `CheckSize`, the early quota
  check and `CheckAbsent` (skipped when the file may replace one),
  `Upload`, `CheckPublish` (with the file's digest and name), then
  `Publish`. Audit events, metrics and the search index entry are the
  shared ones. `DELETE` of a file needs `delete`.
- **Reads** judge a file's version with the version's first deploy as its
  publish time, and with the file's digest and name for provenance rules.
  `min-age` on a SNAPSHOT version therefore counts from its first build.
  Put `min-age` on proxies, not on a snapshot repository: a SNAPSHOT
  version under the minimum age also refuses its version metadata, which
  the next deploy reads.
- **Authorization paths, claims and exclusive names use the package name.**
  A token scoped to `com.acme:*` deploys and reads every artifact of
  groupId `com.acme`. Claims are per artifact, as `npm` claims are per
  package. groupId-level exclusivity comes from the group's `exclusive`
  patterns: `["com.acme:*", "com.acme.*"]` keeps every artifact of
  `com.acme` and its subgroups off the proxies. A pattern's `*` does not
  stop at a dot, so `com.acme*` would also match `com.acmecorp` and
  `com.acmeevil`: as an exclusive pattern it hides other organizations'
  artifacts, and in a token's paths it grants writes to them. The docs
  name the pair, and a test pins both behaviours.
- **Groups.** An artifact's `maven-metadata.xml` is the members' documents
  merged with the shared `internal/group` rules. Hosted members are asked
  first. A hosted member that has or claims the artifact, or an exclusive
  name, keeps the proxies out (dependency confusion), and a refusal is
  final. The merge is the union of versions, minus those an earlier member
  refused (`Stowhouse-Refused-Versions`, which proxy and hosted members now
  set on a group's read), sorted in Maven's order. `<latest>` and
  `<release>` are computed again, and `<lastUpdated>` is the latest of the
  members'. Plugin-group documents merge plugins by prefix, earlier member
  first. Checksums are computed over the merged bytes. Files and SNAPSHOT
  version metadata come from the first member that has them, with hosted
  members probed for the artifact's metadata before a proxy is asked.
  `PUT` and `DELETE` go to `writable_member`.
- **Paths.** One parser (`parseRoute`) serves hosted and group requests. It
  adds the SNAPSHOT version-metadata route and timestamped build file names
  (`parseSnapshotFile`: a valid `yyyyMMdd.HHmmss` timestamp, build number 1
  to 9 digits without a leading zero, `.<ext>` or `-<classifier>.<ext>`). An
  artifactId may no longer end in `-SNAPSHOT`, so the two metadata routes
  never overlap. The proxy keeps refusing SNAPSHOT routes (404).
  `maven-metadata.xml` parsing now reads `<snapshot>` and
  `<snapshotVersions>`; the proxy still drops them from what it renders.
  Fuzz targets: `FuzzParseRoute`, `FuzzParseSnapshotFile`, and the
  extended `FuzzParseMetadata` round trip.
- **Bundles and replication.** Maven versions export and import as any
  hosted version does. Claim records (`hosted_name`) are accepted for maven
  repositories, and an imported maven version claims its name, as for npm
  and PyPI.
- **Proxy follow-ups from the MVN-1 review** (amending ADR 0027):
  - The rendering cache key now includes the upstream document's fetch
    time. A rendering whose `<lastUpdated>` carries that time is rendered
    again after the document is revalidated (a 304), as every other replica
    does, instead of serving the old stamp for up to 30 seconds.
  - A checksum request takes a rendering up to 30 seconds past its expiry
    rather than rendering again. A `.sha1` fetched just after its document's
    rendering expired still matches the document the client holds; a
    document request always renders anew after expiry.
  - Stored bytes that no longer match their own SHA-256 (a bare
    `blob.ErrDigestMismatch` on a cache read) are a storage fault: 500,
    logged. They are no longer audited as a `maven-checksum` refusal or
    counted in `stowhouse_integrity_failures_total`, which are for what
    upstream sent.

## Where this stops

- **Concurrent SNAPSHOT deploys** of one version in the same second (same
  timestamp, each having read the same build number) can mix their builds'
  files, as on every Maven server. `<snapshotVersions>` then names
  whichever file of each kind was stored last.
- **Metadata is judged without digests.** A listing evaluates versions
  without file digests, as the proxy does, so a provenance rule that judges
  a file's digest can list a version whose files are then refused (403) at
  download.
- **The group's HEAD probe re-audits refusals.** Probing a hosted member's
  artifact metadata before asking a proxy runs its policy again and audits
  any refusal once more (follow-up: a probe that skips auditing).
  Resolved by the amendment below.
- **Snapshot cleanup** needs a retention block (amendment of 2026-12-17
  below). Without `keep_snapshot_builds`, old timestamped builds stay until
  deleted (`DELETE` of a file) or until retention removes the whole SNAPSHOT
  version (`keep_last`, `older_than`, `unused_for`; a SNAPSHOT version is one
  retention unit to those).
- **Promotion** (ADR 0035) does not support maven repositories yet; its
  per-format name and version mapping has no maven entry.
- **Plugin prefixes.** A hosted repository does not generate groupId-level
  plugin metadata (`<g>/maven-metadata.xml` with `<plugins>`). A
  `maven-plugin` deployed here is used by its full coordinates; `mvn
  <prefix>:goal` resolves prefixes from Central's plugin groups through a
  group. Resolved by the amendment of 2026-12-19 below.
- **Non-unique SNAPSHOT files** are stored and served by name but listed in
  no `<snapshotVersions>`. A client that deploys them (Maven 2's
  `uniqueVersion=false`) resolves them by the plain name, as it does
  elsewhere.
- **Real clients.** As ADR 0027 records, the CI runner image has no JDK.
  `TestMavenHosted` emulates `mvn deploy` over HTTP (release, two
  timestamped builds through the group, release immutability, the hosted
  name hiding the proxy's). Where `mvn` is on `PATH` it runs `mvn validate`
  resolving a hosted parent by version range and a SNAPSHOT build
  extension through the group. Real `mvn deploy` needs the deploy plugin
  from Central, so it runs only in the online test (`TestMavenHostedOnline`,
  `STOWHOUSE_E2E_ONLINE=1`). Gradle is not exercised (it is now: see the
  amendment below).

## Amendment (2026-12-17): SNAPSHOT build cleanup (MVN-3)

A SNAPSHOT version grows by a set of files on every deploy, and retention
(ADR 0040) saw it as one unit. A hosted Maven repository's retention block
now takes `keep_snapshot_builds: N`.

- **The unit is a timestamped build**: every stored file of a SNAPSHOT
  version whose name spells the same `<timestamp>-<build number>`, parsed
  by the function that renders `<snapshotVersions>`. Builds rank as the
  version's metadata ranks them (build number, then timestamp), not by
  store time, so the builds kept are the ones `<snapshot>` and
  `<snapshotVersions>` can name and `mvn -U` gets the newest.
- **N is counted per file kind** (classifier and extension, one
  `<snapshotVersion>` each). A build is deleted only when each of its files
  has N newer settled builds holding a file of the same kind. With every
  deploy complete that is the newest N builds. It differs when one is not:
  a deploy abandoned after its POM would otherwise count as a build and
  push out the last one with a jar, which the metadata would then no longer
  name. The cost is that a file kind newer builds dropped (a classifier no
  longer published) keeps the newest N builds that have it, whole, since
  retention cannot tell a dropped kind from a missing file.
- **A criterion of its own.** ADR 0040's rule that every set criterion must
  agree holds among `keep_last`, `older_than` and `unused_for`, which judge
  versions. `keep_snapshot_builds` judges other units, as `untagged_after`
  does beside `keep_last_tags`: the builds of the SNAPSHOT versions the
  version criteria keep. A block with it alone judges no version. A
  version the run deletes whole has no build units.
- **Floors and protections.** A build is deleted only when every file of
  it is older than `retention.min_age`, counted from a bundle import when
  later. The newest N builds of each file kind are always kept, so a
  version never loses its last build this way and never goes with one. `protect.packages` keeps a
  package's builds. Access is recorded per version, so `unused_for` and
  downloads do not apply to a build. Files that are not named as a
  timestamped build (non-unique SNAPSHOT files) are never deleted by it.
- **Conditional delete.** `DeleteSnapshotBuildIf` locks the version's row,
  as a publish and a file delete do, and re-checks that every file of the
  build is stored with the digest the plan saw (else kept: changed) and is
  older than the floor (kept: young), and that every file the plan counted
  for it, the N newer files of each of its kinds, is still stored (kept:
  rank). Those are counted in the database, not fetched, so one delete
  reads the build's own rows only. The store does not parse file names:
  the plan names the files. It passes the conformance
  suite on both stores. A file added to an old build between plan and
  apply is left and planned as a build of its own by the next run.
- **Fail closed.** A build counts toward the N kept only once settled: its
  newest file stored at least an hour ago. A deploy uploads its files in
  separate requests, so a build still arriving is kept but does not push
  out the last complete one. One that never completes counts only for the
  kinds it holds. Only the version's own directory is listed;
  a version with more than 100,000 files there, or whose listing does not
  match its file rows, has no build planned at all.
- **Reporting.** Runs, items, `explain`, the audit event and
  `stowhouse_retention_deleted_units_total` name the unit kind `snapshot_build`,
  with the build's version (`1.0-20261127.120000-3`). No migration:
  `retention_items.kind` is free text. The dry run, arming and the brake
  apply as to every unit; each build counts as one considered unit.
- **Not done here:** plugin-prefix metadata (the other half of MVN-3), and
  a real `mvn -U` run against a cleaned repository in the e2e suite (both
  done since: the amendment of 2026-12-19 below). Two
  gaps this shares with what came before it: a bundle import marks its
  units imported only after the batch that wrote them (ADR 0039), so a
  run in between ages them from the source's times, as it does a whole
  version; and replication sends a version with its remaining files and
  the target keeps files the source dropped, as after a `DELETE` of one
  file. A bundle-import target can take its own retention block; a
  replicated repository cannot (ADR 0045 refuses one), so it keeps the
  builds its source trimmed until the version itself is deleted there.

## Amendment (2026-12-19): what SNAPSHOT build cleanup left (#280)

- **Replicas.** A replicated repository now loses the builds its source
  trimmed: a replicated version put removes the files the source no longer
  lists (ADR 0045, amendment of 2026-12-19). A replica still takes no
  retention block of its own.
- **A ceiling.** `keep_snapshot_builds` is at most 100
  (`config.MaxKeepSnapshotBuilds`); a larger value fails validation, in
  the file and for a runtime repository. `DeleteSnapshotBuildIf` counts,
  with the version locked, the files of the N kept builds for each file of
  the build it deletes, once per build. Measured on PostgreSQL 16 with
  10,000 three-file builds in one version, that check takes 0.05 ms at
  N = 5, 0.4 ms at 100, 4 ms at 1000 and 21 ms at 5000; trimming the
  version to N is then about 4 s, 36 s and 103 s of checks. The ceiling
  bounds the check; a batch delete of a version's builds in one
  transaction would have removed it, but holds the version's lock for the
  whole trim and changes how a run counts, brakes and audits units.
- **Completeness is read from the POM.** A build counts toward the N kept
  only when it is settled (as before) and complete: it holds its POM, and
  the file without a classifier that the POM's `<packaging>` names
  (`maven.PackagingOf`, `maven.SnapshotBuildComplete`): none for `pom`;
  `.jar` for `jar` (the default when the element is absent),
  `maven-plugin`, `ejb` and `bundle`; `.war`, `.ear`, `.rar` for those. A
  packaging Maven does not define comes from a build extension whose file
  extension only it knows, so such a build is complete with its POM and
  any file without a classifier beside it that is not a signature or
  Gradle's `.module`. This closes a hole the per-kind count left: a POM
  without its jar and a jar without its POM, from two abandoned deploys,
  each covered one kind of the last complete build, which was then
  deleted. It only ever keeps more: a build that is not complete counts
  for nothing, and is itself deleted once complete builds cover it.
- **Fail closed.** A build with no POM, or whose POM is not stored, is
  over 4 MiB, is not a POM, or spells its packaging as a property
  (`${...}`), is not complete. A run without a blob store counts no build
  and deletes none. The plan reads a POM only for a settled build that
  could still count, so about N POMs per file kind of a version, not one
  per build.
- **What the POM does not replace.** Attached artifacts (sources, javadoc,
  any classifier) are not in the POM, so the hour a build must be settled
  (`snapshotQuiet`) still covers a deploy whose classifiers are arriving,
  and N is still counted per file kind. When newer builds drop a
  classifier, the newest N builds that have it still stay, whole: nothing
  stored says the classifier was dropped rather than not yet uploaded.
- **Plugin-prefix metadata and the `mvn -U` run** in the e2e suite (#272)
  are the next amendment.

## Amendment (2026-12-19): plugin prefixes (MVN-3)

`mvn <prefix>:<goal>` finds the plugin a prefix names in the groupId-level
metadata of each plugin group: `<group path>/maven-metadata.xml` with
`<plugins>`. A hosted repository now generates that document, and a group
merges it with its proxies'.

- **Derived, not stored.** The document lists, for each artifact of the
  groupId, the goal prefix and name in `META-INF/maven/plugin.xml` of the
  main jar (no classifier) of its newest version in Maven's order; for a
  SNAPSHOT version, of its newest timestamped build. It is generated from
  the stored jars when read, like every other `maven-metadata.xml` here,
  and no row is written beside the jar. A replicated repository, a bundle
  import, a promotion, a file `DELETE` and retention therefore need
  nothing new: whoever has the jar lists the plugin, and whoever lost it
  does not. No migration, and the replication feed and the bundle format
  are unchanged. A client's own upload of the document is still discarded.
- **The jar is untrusted.** It is opened with ranged reads of the blob
  (`blob.RangeGetter`): the zip's end record, its central directory and
  the one entry, at most 4 MiB in all, and not at all when the jar is
  larger than 64 MiB. The jar must hold exactly one entry of that name.
  The descriptor is read to its top-level elements only, up to `<mojos>`
  (what follows can be megabytes), within 1 MiB and 32 levels of nesting;
  `<goalPrefix>` or `<name>` repeated or holding an element, a prefix that
  is not 1 to 255 letters, digits, `-`, `_` and `.`, or a document that is
  not well-formed UTF-8 XML makes the jar no plugin here. No DTD is read
  and no entity expanded. A name that cannot be listed (empty, over 255
  bytes, not printable) is replaced by the artifactId, as Maven names a
  plugin whose project has none. The descriptor's own groupId and
  artifactId are not read: the listed artifactId is the path's.
- **Cost.** What a jar says is kept in memory by its digest, so each jar
  is opened once per replica, a jar that is no plugin included. A groupId's
  list is reused for 5 seconds and dropped at once by a deploy or delete on
  the same replica. One document looks at the first 500 artifacts of the
  groupId by name, and at each one's newest 3 versions for a main jar.
- **One prefix, one plugin.** Two artifacts of a groupId with the same
  prefix list the first by artifactId. The prefix is the newest version's:
  a plugin that changes its prefix is found by the new one.
- **Policy is not asked.** The document maps prefixes to artifactIds and
  names no version. A plugin whose every version is refused is still
  listed, and resolving its version answers the 403 that says why.
- **The path names two things.** `<g>/<a>/maven-metadata.xml` is the
  version list of artifact `a` of group `g` and the plugin list of groupId
  `g.a`. A Maven repository keeps both in one file, and so does stowhouse:
  the document carries `<versioning>` when the artifact is stored,
  `<plugins>` when the groupId has plugins, both when both. A document of
  plugins alone has no `<groupId>` and `<artifactId>`, as Maven writes it.
- **Authorization** stays by package name. The plugins listed are those
  the principal may read, each as `<groupId>:<artifactId>`. A token scoped
  to `com.acme:*` may not read the artifact `com:acme`; it now gets
  `com/acme/maven-metadata.xml` with the plugins of `com.acme` it may read
  and no version of `com:acme`, where it got 403. With no plugin it may
  read, the answer is the refusal as before. The groupId's metadata that
  `mvn deploy` of a plugin uploads last (and its checksums) is accepted,
  and discarded, from a principal that may write a plugin stored under
  that groupId; a token scoped to the groupId's artifacts was refused it.
- **Groups.** The members' `<plugins>` are merged one per prefix, an
  earlier member's winning (hosted members are asked first), as the merge
  already did for proxies. A hosted member that has plugins of `g.a` but
  not the artifact `g:a` marks its answer (`Stowhouse-Maven-Plugin-Group`,
  stripped before the client), and the group still asks its proxies
  (`group.CollectOpen`): the plugins of a groupId do not make the artifact
  at the same path an internal name. A claim on `g:a`, an exclusive
  pattern matching it, or a hosted member that has the artifact keeps the
  proxies out as before. The group's probe (the amendment below) asks
  about the artifact alone, so hosted plugins of `g.a` never hide a
  proxy's files of `g:a`. A proxy's plugin whose artifact matches the
  group's exclusive patterns is left out: only hosted members serve that
  artifact, so a public document cannot point a prefix at an internal
  name. Exclusive patterns are matched against `<groupId>:<artifactId>`,
  so a pattern for a groupId does not keep the proxies from being asked
  for that groupId's plugin document; hosted prefixes still win.
- **Where this stops.** Ranged reads are not checked against the blob's
  digest (a digest covers the whole blob); the descriptor of a jar whose
  stored bytes rotted is whatever parses. A proxy's plugin-group document
  is not filtered by policy or by the reader's paths, as before. Another
  replica lists a new plugin up to 5 seconds after the deploy.
- **Tests.** `TestMavenHostedPlugin` (`test/e2e`) deploys a real plugin
  (one compiled goal, checked in with its source) and runs `mvn
  e2ehello:hello` through a group whose proxy lists another plugin under
  the same prefix. `TestMavenSnapshotRetention` deploys four builds of a
  SNAPSHOT version to a repository with `keep_snapshot_builds: 2`, runs
  retention, and checks with `mvn -U` that the newest build is fetched and
  the trimmed ones are gone: the real-client check the amendment of
  2026-12-17 left open. Both need no Maven Central.

## Consequences

- JVM teams can deploy releases and SNAPSHOTs to stowhouse and resolve
  them beside Maven Central from one group URL, with dependency-confusion
  protection per artifact and per groupId pattern.
- Clients never write metadata, so concurrent deploys cannot drop each
  other's versions, and a deploy cannot plant a `<latest>` or
  `<snapshotVersions>` entry naming a file that is not stored.
- Rendering artifact metadata reads every file row of the artifact (for
  `<lastUpdated>`), bounded at 100,000 rows. Artifacts with many SNAPSHOT
  builds should be cleaned up.
- Maven users who resolve SNAPSHOTs through a mirror need a settings
  profile that enables snapshots on the mirrored repository, as with any
  mirror (docs/operations.md).

## Amendment: a probe that audits nothing, and a Gradle test (2026-12-17)

- **The group's probe writes no decision audit event.** When no hosted
  member has a requested file, the group asks each of them, with a HEAD of
  the artifact's `maven-metadata.xml`, whether it has the artifact at all,
  so that an internal name never reaches a proxy. The member judges its
  versions to answer, and used to audit every refusal and dry-run finding
  again on each such request, for a document no client asked for.
  `internal/group` now marks that one request as a probe
  (`format.WithGroupProbe`, on the request's context, so no client can set
  or clear it), and a maven member that sees the mark
  (`format.GroupProbe`) judges as before and audits nothing. The answer is
  unchanged: the same status and headers, so the group decides as it did.
- **What is still audited, exactly as before:** a client's GET or HEAD of
  the metadata, to the member or through the group (the group's merge
  reads members with GET and is not a probe); a refused file or SNAPSHOT
  version metadata, where it is served; every proxy read. The probe only
  ever goes to hosted members, and never to the member that serves or
  refuses the file.
- **Other formats.** The mark is set for every format's group probe, and
  only the maven handlers read it. npm, PyPI and OCI members answer their
  probes as before; whether they should skip auditing too is not decided
  here.
- **Gradle is exercised.** `TestMavenGradle` (`test/e2e`) runs the real
  `gradle` with core plugins only (`java-library`, `maven-publish`), so it
  needs neither Maven Central nor the Gradle Plugin Portal and runs
  offline, unlike real `mvn deploy`. It publishes two releases and two
  builds of a SNAPSHOT through a group, with Gradle Module Metadata
  (`.module`) and the `.sha256` and `.sha512` files Gradle uploads beside
  `.sha1` and `.md5`. It then resolves through the group a dynamic version
  (`1.+`) of the hosted release, that release's dependency from the proxy,
  the newest SNAPSHOT build and a version range on the proxy that settles
  on the newest version old enough for `min-age`. A version under the
  minimum age fails the build with the refusal audited, and publishing a
  release a second time fails with the 409.
- **Where Gradle runs.** The test needs `gradle` and a JDK on `PATH` and
  skips without them; `STOWHOUSE_REQUIRE_GRADLE=1` makes that a failure,
  as `STOWHOUSE_REQUIRE_MAVEN=1` does for `mvn`. CI does not set it yet:
  whether the CI runner image carries Gradle
  was not checked. Until CI installs it and sets the switch, the
  Gradle steps run only where a developer has Gradle installed.
