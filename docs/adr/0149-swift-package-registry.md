# 0149 Swift package registries: proxy, hosted, groups

Date: 2026-12-25
Status: Accepted

## Context

SwiftPM (5.7 and later) takes packages from a registry by identifier,
`<scope>.<name>`, beside its older way of cloning source repositories. The
registry API (SE-0292, with SE-0321 for publishing, SE-0378 for logging in and
SE-0391 for signatures) is, below the registry's URL:

- `GET /<scope>/<name>`: the releases, with `Link` headers for the latest.
- `GET /<scope>/<name>/<version>`: one release, with its metadata, the checksum
  of its source archive and, when it is signed, the signature.
- `GET /<scope>/<name>/<version>/Package.swift`, optionally with
  `?swift-version=`: a manifest, with `Link` headers for the others.
- `GET /<scope>/<name>/<version>.zip`: the source archive, with `Digest`.
- `GET /identifiers?url=`: the packages for the URL of a source repository.
- `PUT /<scope>/<name>/<version>`: a publish, one multipart request with
  `source-archive`, and optionally `metadata`, `source-archive-signature` and
  `metadata-signature`.
- `POST /login`: answers whether the credentials are good.

A client names the API's version in `Accept`,
`application/vnd.swift.registry.v1+json` (or `+zip`, `+swift`), every answer
carries `Content-Version: 1`, and errors are problem details (RFC 7807).
Scopes and names are compared without regard to case.

There is no public registry that SwiftPM uses by default, as there is for
most other formats.

No Swift toolchain could be installed where this was written (the download
host was not reachable). The API was built from the specification, and the
tests replay SwiftPM's requests; SwiftPM itself has not been run against it.

## Decision

`format: swift` is a repository format with the types proxy, hosted and group.
A package is named by its identifier in lowercase; policy coordinates are
`swift:<scope>.<name>@<version>`, and package lists, `upstream.include` and
`group.exclusive` match the identifier (`corp.*` for a scope).

### Paths and negotiation

A scope is up to 39 letters, digits and hyphens, a name up to 100 letters,
digits, hyphens and underscores, as the specification has them. A version is a
SemVer version. A version that ends in `.zip` or `.json` is refused: its path
would be another's. The paths of the releases and of a release may end in
`.json`.

`Accept` with a version of the API that is not a number is answered 400, with
another number, or with only another kind than the path serves, 415. A request
that names no registry media type is served: curl and a browser work.
Errors are `application/problem+json`, also those of the authentication in
front of the handler.

### Proxy

`upstream.url` is required: there is no default.

SwiftPM's releases document has no dates. For `min-age` the proxy fetches the
document of every release (cached for good, eight at a time, at most 5000
releases) and takes `publishedAt`; a release without one gets the time it was
first seen here. Releases that policy refuses, and those the upstream marks
with a problem, are left out.

The source archive must have the checksum the release's document states. A
release that states none is not served. An archive with another checksum is
neither served nor kept, and the refusal is audited under the rule
`swift:checksum`.

Manifests are read out of the verified archive, not asked of the upstream: a
manifest decides what SwiftPM resolves, and this way it is the one in the
archive whose checksum was compared. The first request for a manifest
therefore fetches the archive.

`identifiers` is passed to the upstream, and its answer is cut to the valid
identifiers that `upstream.include` and `upstream.exclude` let through.

The upstream's `Link` headers for a source repository (`canonical`,
`alternate`) are not passed on.

### Hosted

`swift package-registry publish` works against the repository and against a
group with a writable member. The publish is synchronous: 201 with `Location`;
`Prefer: respond-async` is ignored. The source archive is read once: a zip
with `Package.swift` at its root or in its single top directory, at most
100 000 entries and 4 GiB unpacked, manifests of 1 MiB together and at most 32
of them, no entry twice, no entry or link that leads out of it, no special
files. The manifests are stored with the release, so serving one does not
open the archive. Metadata is a JSON object of at most 1 MiB, stored as sent.

A PUT of `<scope>/<name>/<version>.zip` with the archive as the body publishes
without the client, and a DELETE of it deletes the release. Both are additions
of stowhouse.

A release is published once (`allow_redeploy` aside). Versions that differ
only in build metadata are one, as SwiftPM takes them.

`identifiers` is answered from the `repositoryURLs` in the metadata of the
releases, compared without scheme, user, `.git` and case. The lookup reads at
most 5000 packages and is kept until the repository changes.

### Signatures

A signature sent with a publish (`cms-1.0.0`, at most 64 KiB) is stored and
passed on, in the release's document and in the
`X-Swift-Package-Signature` headers of the archive, and so is one an upstream
states. **It is not verified.** Verifying means CMS with certificate chains
and trust roots, which is not built; SwiftPM verifies the signature itself,
against the trust roots configured for it. A metadata signature is stored and
served nowhere, because the API has no place for it.

### Groups

Nothing is merged. A package comes from the first member that has it, hosted
members first, and an identifier that was ever published in a hosted member,
or that `group.exclusive` names, never comes from a proxy. URLs in a member's
documents and in `Link` and `Location` are moved to the group. `identifiers`
is answered with what all members answer.

### What is not built

- **Licences.** The metadata has a `licenseURL` and no licence identifier, so
  the licence of a Swift package is unknown.
- **Vulnerabilities.** OSV has an ecosystem for Swift packages named by the
  URL of their source repository, not by a registry identifier. Nothing is
  matched, and the configuration refuses an OSV rule on a swift repository.
- **Package.resolved** is not read by the lock file check, and content
  inspection has no extractor.
- **Quota by namespace** is refused in the configuration; `quota.max_bytes`
  works.
- **Migration.** The migration tool reports Artifactory's Swift repositories
  as not migrated. Nexus has none.

## Consequences

- The first listing of a package with many releases makes one upstream request
  for each.
- A proxy cannot serve from a registry that states no checksums.
- A promoted release of a proxy carries its manifests, not the metadata or
  the signature its upstream stated: those are not kept with the cached
  archive.
- SwiftPM sends credentials only over https, and refuses an http registry
  without `--allow-insecure-http`.
- The end-to-end test's part that runs SwiftPM is skipped without `swift` on
  PATH, unless `STOWHOUSE_REQUIRE_SWIFT=1`. CI does not set it, and that part
  has never run.
- No new dependency.
