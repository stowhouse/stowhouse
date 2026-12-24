# 0078 Maven proxies serve SNAPSHOT versions; `maven.version_policy`

Date: 2026-12-23
Status: Accepted (issue #354); amends [0027](0027-maven-proxy.md) (a proxy answered 404 for every SNAPSHOT) and [0049](0049-maven-hosted-and-group.md) (a hosted repository took both kinds)

## Context

A Maven proxy served releases only, so a team whose dependencies publish
SNAPSHOTs (an internal Nexus, a vendor's snapshot repository) had to go
around stowhouse for them. And no repository could be limited to one kind:
the usual split into a `releases` and a `snapshots` repository rested on
every build's `distributionManagement` being right.

A SNAPSHOT is not one artifact. The directory of `1.0-SNAPSHOT` holds:

- `maven-metadata.xml`, rewritten by every deploy, which names the newest
  build of each classifier and extension;
- the files of timestamped builds, `lib-1.0-20261127.120000-3.jar`, which
  never change;
- under some servers, `lib-1.0-SNAPSHOT.jar`: a name for the newest build
  (Nexus and Artifactory resolve it) or, from Maven 2's non-unique deploys
  and some other tools, a file overwritten in place.

stowhouse's proxy keeps artifacts as immutable content under their
coordinates, and its rules decide about coordinates and cache the decision.
Both are wrong for a name whose content moves.

## Decision

1. **`maven.version_policy: release | snapshot | mixed`**, for all three
   repository types. A version is a SNAPSHOT when it ends in `-SNAPSHOT`,
   as everywhere else in stowhouse.
2. **Omitted, each type does what it did before the key existed**: `release`
   for a proxy, `mixed` for a hosted repository and a group. No existing
   configuration serves or refuses anything new after an upgrade, and a
   proxy starts to serve SNAPSHOTs only when someone asks for it. The
   omitted value is stored and shown as omitted, not filled in, so stored
   runtime repositories stay readable by a replica of the previous release.
   `require_checksums` stays a proxy-only setting.
3. **The timestamped build is the unit of a proxied SNAPSHOT.** A build's
   file has the version its name spells (`1.0-20261127.120000-3`) as its
   coordinates, in policy, in the decision cache, in the artifact index, in
   usage and in the audit log. Its content and its POM's `Last-Modified`
   never change, so everything built for releases holds for it: immutable
   caching, checksum verification with `require_checksums`, one publish
   time, one cached decision. A decision about one build cannot answer for
   the next.
4. **The version's `maven-metadata.xml` is used for at most a minute**
   (`upstream.metadata_ttl` when that is shorter; there is no key for it).
   It is parsed, checked to name the artifact and version of its path, and
   rendered again: an entry that is not a build of this version is dropped,
   every build named is judged, and the checksums are of the rendered bytes.
   It may name 200 builds.
   - An older build that is refused is left out. **If the newest build is
     refused the document is 403 with the reason.** Upstream metadata names
     only the newest build of each file, so there is usually no older one to
     offer, and offering one as if it were the newest would hide the
     refusal from a developer who asked for the newest.
5. **`lib-1.0-SNAPSHOT.jar` is answered with the file of the build the
   metadata names**, judged, audited and cached as that build, with
   `Cache-Control: no-cache`. Nothing is ever stored under the moving name.
   When the metadata names no timestamped build (a file overwritten in
   place) the version is 404: its content could change under a cached
   decision and a cached copy, and its age could not be known.
6. **Policy fails closed on a build.**
   - `min-age` counts from the build's own POM. A project that publishes
     more often than `min_age` is therefore never served its newest build;
     that is what the rule says. Put such an upstream in a repository of its
     own without the rule, or approve it.
   - In Maven's order `1.0-20261127.120000-3` sorts after `1.0`, while
     `1.0-SNAPSHOT` sorts before it. An advisory or a deny entry for `< 1.0`
     must cover the build, so `osv-malicious`, `osv-vulnerability` and
     `package-list` refuse a build when either spelling is covered. An allow entry must hold the
     SNAPSHOT version: `>= 1.0` does not allow a build of `1.0-SNAPSHOT`.
   - **An approval that names `1.0-SNAPSHOT` covers its builds as a name
     approval does**, for `min-age` only (ADR 0052). It names content nobody
     has seen yet, so it cannot lift an advisory or a licence rule. An
     approval that names the build lifts any rule for that build.
   - A WASM rule sees the build's version.
7. **The artifact's version list** has the versions the policy serves, with
   `<latest>` and `<release>` computed over them. A listed SNAPSHOT version
   is judged under its own name with its newest build's publish time, when a
   rule asks for one. The decision cache may keep that answer for up to
   `policy.decision_cache_ttl` while a newer build arrives. The list is
   advice to a resolver; the version's metadata and files are what is
   enforced.
8. **A write of the wrong kind is 400**, for a file, its checksums and the
   version's metadata, after authorization and audited as `hosted_refuse`.
   400 is what Nexus answers and what Maven reports as a failed deploy; 403
   would read as a permission problem and 409 as an existing version. The
   artifact's own metadata is still accepted and discarded, since a client
   sends it for either kind.
9. **Reads apply the policy too.** A version of the other kind that is stored
   (from before the policy was set, or by replication or a bundle import,
   which do not check it) is 404 and unlisted, and can be deleted.
   Refusing it on import instead would stop a whole bundle for a setting of
   one repository. A 404 rather than a 403 lets a group ask its next member.
10. **A group's policy filters its merge**: other versions are 404, left out
    of `<versions>` before `<latest>` and `<release>` are computed, and 400
    when deployed to it. Each member applies its own. A group has one
    `writable_member`, so with split repositories one kind of deploy goes
    to its repository directly.
11. **Promotion** (ADR 0035) refuses a SNAPSHOT build read from a proxy's
    cache as it refuses a SNAPSHOT, and a target with `version_policy:
    snapshot`.
12. **Old builds leave a proxy's cache by its retention**, unchanged: each
    build is a cached version, so `unused_for` and `cache.max_bytes` remove
    the ones nothing asks for (ADR 0040, 0044). `keep_snapshot_builds` stays
    a hosted setting: upstream decides how many builds exist, and the cache
    only ever holds those a client asked for. `protect.versions` patterns
    match the build's version.

## Rejected

- **`mixed` as the proxy's default.** More useful out of the box, but an
  upgrade would then serve content a repository refused the day before.
- **Caching the literal `-SNAPSHOT` file for a short time** under coordinates
  of its own. It needs a mutable kind of artifact through the client, the
  index, eviction and the decision cache, for upstreams that are rare.
- **Judging the SNAPSHOT version as a whole.** Its publish time would move
  with every deploy; the decision cache would answer for new content.
- **Falling back to the newest allowed build.** See decision 4.
- **A `snapshot_metadata_ttl` key.** A minute is short for a person who has
  just deployed and long for an upstream; `mvn -U` or an invalidation of the
  package (ADR 0064) covers the rest. A key can be added later.

## Consequences

- A CI fleet asks for a SNAPSHOT's metadata often; each replica asks
  upstream at most once a minute per version, and a stale copy is served
  while upstream is down, as for any metadata (`max_stale`).
- Listing an artifact with many SNAPSHOT versions under `min-age` costs up to
  two small requests per version the first time (its metadata and a POM).
- An upstream that only has overwritten-in-place SNAPSHOT files is not
  supported. The 404 says that no timestamped build is named.
- A release whose version happens to look like a build
  (`1.0-20261127.120000-3` as a version directory) is served as before by a
  `release` proxy and is 404 on one that serves SNAPSHOTs, where its
  coordinates would be a build's. `osv-malicious` and `package-list` cannot
  tell the two apart, so they judge such a release as a build too: more is
  refused, never less.
- The previous release refuses a configuration file with
  `maven.version_policy`, and a runtime repository that sets it.
- No migration.

## Tests

`internal/format/maven/proxysnapshot_test.go` (policies, newer builds, both
names, `min-age` per build, malformed and hostile metadata, hosted and group
policies), the policy, promotion and configuration packages, and
`TestMavenSnapshotProxy` with the real `mvn`: a build, a newer one after the
TTL, a refused one, and a group with upstream and hosted SNAPSHOTs.
`TestMavenGradleVersionPolicy` has a real `gradle publish` of a SNAPSHOT
refused by a repository of releases, and `TestMavenVersionPolicyOnline` a
real `mvn deploy` (it needs the deploy plugin from Maven Central).
