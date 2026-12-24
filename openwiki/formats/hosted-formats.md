---
type: "Reference"
title: "Hosted formats: apt, rpm and Maven"
openwiki_generated: true
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-1601cc8892983bb7ce7cb869
    resource: repo://docs/adr/0048-apt-hosted.md
  - id: openwiki-source-66a0163277023e31f7cd298a
    resource: repo://docs/adr/0049-maven-hosted-and-group.md
  - id: openwiki-source-79599264f1c0016d50323e14
    resource: repo://docs/adr/0050-rpm-hosted.md
  - id: openwiki-source-93b43c8470d40d7945e459fd
    resource: repo://internal/config/apt.go
  - id: openwiki-source-14b8fe5071d0636927928d07
    resource: repo://internal/config/rpm.go
  - id: openwiki-source-c2d471eeed8c2d668cdfb998
    resource: repo://internal/format/apt/hosted.go
  - id: openwiki-source-ace97f2501a3502996066a1f
    resource: repo://internal/format/rpm/header.go
  - id: openwiki-source-8a3420e2e978fa56c985573a
    resource: repo://internal/format/rpm/hosted.go
generated: { by: "claude-code", at: "2026-11-28T00:29:42.251Z" }
---


# Hosted formats: apt, rpm and Maven

M5 added three hosted formats beside npm, PyPI, generic and OCI. They differ from the older ones in one way that shapes everything else: the client cannot be trusted to produce the repository's index, so **stowhouse generates the metadata from what was uploaded**, and for apt and rpm it signs that metadata with a key of its own. General rules for hosted repositories (deployment policy, upload size limit, quotas, publish-stage rules, audit, retention, bundles and replication) are on [Hosted and group repositories](../concepts/hosted-and-group-repositories.md).

## What the three share

- **The file name is read first.** An upload is a `PUT` of the file. The package name comes from the file name before the body is read, so authorization (path-scoped tokens match the package name), the deployment policy, the size limit, the quota and an existing file are checked before any bytes are accepted (`internal/hosted`).
- **The package's own metadata must agree with its file name.** The control file (apt) or the header (rpm) is parsed from the stored blob with strict limits, and a mismatch is a 400.
- **Coordinates match the proxy's.** `apt:<Package>@<Version>` and `rpm:<name>@[<epoch>:]<version>-<release>.<arch>` are built by the same code as the proxy, so policy decisions, attestations and OSV records line up whichever way a package arrives.
- **Generated documents are deterministic.** Everything is rendered from stored rows alone, so every replica serves the same bytes and a checksum from one replica matches a document from another. The snapshot is cached by the set of files, built detached from the request, and a transient blob read error answers 5xx and caches nothing, so a replica never serves an index missing a package.
- **Revision times only move forward.** The `Date` of an apt `Release` and the revision of rpm metadata are the later of the newest stored file and the newest hosted delete in the audit log, so deleting a package changes the metadata.
- **Shared helpers** live in `internal/hosted/files.go`: serving and deleting files, the time of the last delete, dropping a version a redeploy emptied, writing generated documents and a gzip writer.

## apt (ADR 0048)

- **Layout.** One distribution (`apt.distributions`, exactly one), one component (default `main`) and the architectures in `apt.architectures`. A package is stored at Debian's pool path.
- **Upload.** `PUT` a `.deb` named `<package>_<version without epoch>_<arch>.deb`. The control file must name the same package, version and architecture, and the architecture must be configured or `all`. A re-upload is 409 unless `hosted.deployment` allows redeploys.
- **Control parsing** (`internal/format/apt/deb.go`) reads the `ar` archive sequentially up to the member after the control archive, with bounds of 4 MiB for the control member, 16 MiB decompressed, 1 MiB for the control file and 256 fields. `control.tar` with gzip, xz or zstd compression is accepted; the xz and zstd decoders are the capped ones in `internal/decompress`, which `dpkg-deb` builds need by default.
- **Indexes and signing.** stowhouse writes `Packages` and `Release` (`InRelease`, `Release.gpg`) and signs them with an OpenPGP key read from the environment variable named by `apt.signing_key_env` (`internal/pgp`). Only the public key is served. A runtime repository may not set the key variable.
- **Not built:** groups, by-hash indexes and `Valid-Until`.

## rpm (ADR 0050)

- **Layout.** `Packages/<first letter>/<file>` and `repodata/`. `rpm.signing_key_env` is required; it is refused on proxies and in runtime repositories.
- **Upload.** `PUT` an `.rpm` named `<name>-<version>-<release>.<arch>.rpm`. Source packages are refused. The header's name, version, release and arch must equal the file name's.
- **Epoch.** The epoch is not in the file name, so two versions differing only in epoch are one file; a re-upload is 409 unless redeploys are allowed, and a redeploy that moves the file to another epoch removes the version it emptied.
- **Header parser** (`internal/format/rpm/header.go`) reads the lead, signature header and main header only, never the payload, with limits of 65535 entries, 16 MiB for the signature data and 64 MiB for header data. Because a writer controls the header, memory is bounded explicitly: each string is capped by kind (4 KiB for names, 64 KiB for texts), each package has a 16 MiB budget for everything the parse keeps (so tags pointing at one string cannot multiply it), more than 100000 files or an empty file name is refused, and the data store is read as it arrives rather than allocated from the size the header claims. The snapshot keeps each package without its full file list; a build re-reads headers to write `filelists`.
- **Metadata.** `repodata/repomd.xml` with checksums and sizes, and `primary`, `filelists` and `other` as gzip files, with a detached signature `repomd.xml.asc` and the public key at `repodata/repomd.xml.key`. A generated document over 1 GiB uncompressed fails the build.
- **Known limits.** The gzip bytes depend on Go's `compress/flate`, so a rolling Go upgrade can briefly serve a mismatched file and `repomd.xml` across replicas. Two uploads in the same second can keep one revision. Not built: groups, sqlite and zchunk metadata, `updateinfo` and `comps`.

## Maven (ADR 0049)

- **Types.** Hosted and group repositories for `format: maven`. A hosted repository has no `upstream` and no `maven` block.
- **Storage model.** The package name is `<groupId>:<artifactId>`, the same string as the policy coordinate and OSV. A version is the version directory, and each file is stored at its repository path and added to the version, so the several requests of one deploy make one version. A version goes away with its last file. The first publish claims the name.
- **Metadata is generated, not stored.** A client's `PUT` of any `maven-metadata.xml` or its checksums is authorized, read up to 16 MiB, discarded and answered 201. The server renders the artifact's document from stored versions in Maven's version order (`<latest>` is the newest, `<release>` the newest that is not a SNAPSHOT), and a SNAPSHOT version's document from its stored files, naming the newest timestamped build. Policy applies as for a proxy: refused versions are left out. An empty `<version/>` in a parsed document is dropped so that parsing and rendering are stable.
- **Checksums.** A client's checksum `PUT` must match the stored file's digest (400 if not, 409 if the file is not stored yet) and is then discarded. The `.sha1`, `.md5`, `.sha256` and `.sha512` served are computed over the rendered bytes, so one replica's checksum matches another's document.
- **Redeploy.** A release file follows `hosted.deployment`; SNAPSHOT files may be replaced.
- **Groups.** A Maven group merges its members' metadata through the same rendering function, and exclusive name patterns (also available for npm, PyPI and OCI groups) keep a name served by one member only. A `groupId` pattern's `*` does not stop at a dot, so `com.acme*` also matches `com.acmecorp`; the documented pair is `com.acme:*` and `com.acme.*`.
- **Not built:** Maven promotion and Gradle support.

## See also

- [Proxy formats](proxy-formats.md), which cover the matching proxies.
- [Supply-chain controls](../concepts/supply-chain-controls.md) for the rules that apply at publish.
