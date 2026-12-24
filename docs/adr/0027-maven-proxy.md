# 0027 Maven proxy repositories

Date: 2026-11-26
Status: Accepted; amended by [0049](0049-maven-hosted-and-group.md) (hosted and group types, SNAPSHOTs, the rendering cache key and checksum grace, stored-copy corruption) [0078](0078-maven-version-policy.md) (SNAPSHOT versions through a proxy) and [0115](0115-maven-pgp-and-npm-registry-signatures.md) (OpenPGP signatures verified by the `signature` rule)

## Context

Maven is the first of the three M5 formats (owner decision: Maven, then apt,
then rpm). Maven, Gradle, sbt and the other JVM build tools all read the
same static repository layout:

- `<group path>/<artifactId>/maven-metadata.xml` lists an artifact's
  versions, with `<latest>` and `<release>`;
- `<group path>/<artifactId>/<version>/<artifactId>-<version>[-classifier].<ext>`
  are the files of a version (POM, jar, sources, Gradle `.module`,
  signatures), each with `.sha1` and `.md5` beside it (and `.sha256` and
  `.sha512` for recent uploads to Maven Central).

The layout differs from the formats stowhouse already proxies in ways that
shape the design:

- There is no per-version publish time. `maven-metadata.xml` has one
  `<lastUpdated>` for the whole artifact. The `min-age` rule needs a time
  for each version.
- A path does not say which segment is the groupId and which the
  artifactId on its own. The file name must start with
  `<artifactId>-<version>`, which fixes the split for version files.
  Metadata paths are split before the last directory.
- Maven Central's integrity data is a `.sha1` beside every file, served by
  the same origin. It protects against corruption and a tampering cache in
  between, not against Central itself.
- Clients ask for files that do not exist, as a matter of course: a
  `-sources.jar`, a Gradle `.module`, a `.asc`. Those must be plain 404s.

This slice (MVN-1) is the proxy. Hosted and group Maven repositories
(`mvn deploy`, server-side metadata and checksums, SNAPSHOT timestamped
versions) are MVN-2.

## Decision

- **A `maven` format, proxy only.** Its upstream URL defaults to
  `https://repo.maven.apache.org/maven2` and `max_artifact_bytes` to 2 GiB
  (zero would otherwise mean unbounded, ADR 0008; cargo has a default for
  the same reason). Hosted and group types are refused by validation until
  MVN-2. The handler serves only GET and HEAD.
- **Metadata is parsed and rendered again, never passed through** (ADR
  0003).
  - Refused versions are left out of `<versions>`. `<latest>` is the newest
    remaining version and `<release>` the newest remaining one without a
    pre-release qualifier (the newest when all have one), in Maven's
    version order. So version ranges, `LATEST` and `RELEASE` resolve to an
    allowed version. An artifact whose every version is refused is
    answered 403 with the reasons.
  - The document is rendered from the parsed model in a fixed layout, so
    stowhouse controls every byte. Elements Maven reads may not repeat, as
    Maven's strict reader refuses them, and more than 50,000 listed
    versions is refused as malformed. A document whose groupId or
    artifactId differs from its path is refused with 502, as cargo refuses
    an index file naming another crate; a version's own metadata, which
    the path grammar reads as an artifact, is 404. Snapshot elements and
    unknown elements are dropped.
  - When rendering changes the document, `<lastUpdated>` becomes the
    cached document's fetch time (when it was last confirmed upstream), if
    later than upstream's. Coordinator decision was "the render time"; the
    fetch time is used instead because it is stored in Postgres, so every
    replica renders the same bytes and a checksum fetched from one replica
    matches a document fetched from another.
  - Metadata checksums are computed over the same rendered bytes. Each
    replica keeps a rendering for 30 seconds, keyed by the upstream
    document's digest and the rule-set hash, so a client's document and
    checksum requests get matching bytes and the checksum costs no second
    policy evaluation.
- **Publish time is the POM's `Last-Modified`** (owner decision, recorded in
  the plan: Central's metadata has no per-version time). Central serves
  every file with the time it was stored, and a release is never deployed
  twice, so the POM's `Last-Modified` is the version's publish time. The
  POM is fetched as an immutable cached document only when a rule needs a
  publish time. For a metadata listing that is the policy `Provider`, which
  the engine calls lazily, concurrently, and only on a decision cache miss.
  - Cost is capped: a listing fetches POMs for its newest 500 versions
    only. Older versions are judged with an unknown publish time, so
    `min-age` applies its `on_error` (listed under `fail-open`, left out
    under `fail-closed`). The POMs stay cached and the decision cache
    answers later listings.
  - A POM that cannot be fetched, or has no parsable `Last-Modified`, gives
    no publish time for its own version only; `on_error` decides, and the
    rest of the listing is served.
  - The files of a version whose POM upstream does not have are 404 (the
    404 is negatively cached). Every release on Central has one, and
    without it there is no time to judge.
- **Every file is verified against the strongest checksum its upstream
  publishes** (coordinator decision): `.sha512`, then `.sha256`, then
  `.sha1`, the first that exists. It is fetched first as an immutable
  document and becomes the request's `Expect` (SHA-256) or `Integrity`
  (the others), checked as the bytes stream into the blob store. stowhouse
  then indexes and serves the file by its SHA-256. The algorithm used is
  logged at debug level and named in a refusal's reason.
  - A checksum file may be the bare hex, `<hex>  <file>` or BSD's
    `SHA1 (<file>) = <hex>`. One that does not parse is answered 502 and
    dropped from the cache again (`upstream.Client.Forget`), so a fixed
    upstream file is picked up on the next request.
  - A mismatch is answered 502, never cached, audited as a `deny` by the
    reserved built-in rule `maven-checksum` and counted in
    `stowhouse_integrity_failures_total`.
  - When upstream publishes no checksum, the request carries a `Verify`
    hook that refuses the file the same way, while
    `maven.require_checksums` is true (the default, fail-closed). A file
    that does not exist still fails first with a plain 404. An operator may
    set it false for an upstream that publishes no checksums; files are
    then stored unverified with a WARN log line, and a published checksum
    is still checked.
  - A detached signature (`.asc`) without a checksum is served unverified.
    Central does not publish checksums for signatures, and a tampered
    signature fails at the client anyway.
  - A file's own checksums are computed from the verified cached copy.
  - These checksums give integrity against the transport, not against the
    upstream; signature verification is M4's job.
- **Coordinates are `maven:<groupId>:<artifactId>@<version>`.** OSV's Maven
  ecosystem names packages `<groupId>:<artifactId>`, so `osv-malicious`
  matches without a translation, case-sensitively as Maven does.
  `ECOSYSTEM` ranges use Maven's version order (`version.CompareMaven`),
  implemented from the POM reference's Version Order Specification. Where
  the specification is silent, it follows Maven's `ComparableVersion`
  (`1.sp` is after `1`).
- **Strict paths.** No percent escapes, empty segments, `.` or `..`. Group
  segments are letters, digits, `-` and `_`. ArtifactIds and versions add
  `.` (and `+` for versions) and may not start with `.`. A version file's
  name must start with `<artifactId>-<version>` followed by `.` or `-`.
  SNAPSHOT versions are 404 (Central has none; MVN-2 adds them). Every
  segment is at most 255 bytes. The path parser, the metadata parser and
  the checksum parser have fuzz targets, and so does the version order.
- **Private upstreams use `upstream.credentials`** (ADR 0022) unchanged:
  HTTP Basic for Nexus, Artifactory or GitHub Packages.
- **Real clients (ADR 0005): the gap is recorded, not hidden.** `mvn` and
  Gradle need a JDK. At the time of this ADR, the CI runner image had
  none and could not install one at job time. A Maven Wrapper
  needs a JDK too. So no real Maven client ran in CI initially.
  - `test/e2e/maven_test.go` drives real `mvn` wherever it and `java` are on
    `PATH`. It runs `mvn -C validate` on a pom-packaging project with a
    parent version range and a build extension. That resolves the parent
    through `maven-metadata.xml` and downloads and checksum-verifies the
    extension jar and its dependency, with no plugin and so nothing needed
    from Central. A malicious extension version must fail the build.
  - Without `mvn`, the test still boots the same node and checks it over
    plain HTTP, including the Maven OSV feed. It skips the `mvn` steps with
    a message naming this ADR. `STOWHOUSE_REQUIRE_CLIENTS=1` does not cover
    Maven, so CI stays green. `STOWHOUSE_REQUIRE_MAVEN=1` makes a missing
    `mvn` a failure once the image has one.
  - The online variant (`TestMavenOnline`, weekly job) resolves from Maven
    Central (`repo.maven.apache.org`) when `mvn` is present.

## Consequences

- JVM builds can go through stowhouse with the same policy as the other
  formats. Version ranges and `RELEASE` resolve around refused versions,
  and a pinned refused version fails with the reason in Maven's error.
- Format handlers now include one whose policy facts come from a second
  upstream request per version. Its cost is bounded by caching and by the
  500-version cap. An operator who sees too many POM fetches can drop
  `min-age` for that repository.
- Until the CI runner carries a JDK and Maven, the
  Maven real-client test runs only on developer machines. The protocol-level
  e2e and the handler tests run in CI. This is a known deviation from ADR
  0005 and should be closed before MVN-2 lands.
- The weekly online job needs `repo.maven.apache.org` (and
  `repo1.maven.org`, which some clients and redirects use) on the egress
  allowlist once `mvn` is in the image.
- MVN-2 builds on this: hosted metadata and checksums generated server-side,
  SNAPSHOT versions, and group merge of `maven-metadata.xml` with this
  slice's renderer.
