# 0150 Pub repositories for Dart and Flutter: proxy, hosted, groups

Date: 2026-12-25
Status: Accepted

## Context

`dart pub` and `flutter pub` read packages from pub.dev, or from any server
that speaks the hosted pub repository specification, version 2. A client is
pointed at another server with `PUB_HOSTED_URL`, or per dependency with
`hosted:` in the pubspec. The protocol was taken from the specification and
tried with Dart 3.14.3:

- **The listing** of a package is one JSON document at
  `api/packages/<name>`: every version with its pubspec, `published`,
  `archive_url` and `archive_sha256`, optionally `retracted`, and for the
  package `isDiscontinued`, `replacedBy` and `advisoriesUpdated`. The client
  asks with `Accept: application/vnd.pub.v2+json`.
- **The archive** is a gzipped tar with `pubspec.yaml` at its root. The client
  compares it with `archive_sha256` when the listing states one.
- **Advisories** are at `api/packages/<name>/advisories`, in the OSV format.
- **A publish** has three steps: `GET api/packages/versions/new` answers a URL
  and form fields, the client POSTs the archive there as a multipart form, and
  follows the redirect to a URL that answers `{"success": {"message": ...}}`.
  An error of the POST is read as XML, as Google Cloud Storage writes it.
- **Credentials** are a bearer token (`dart pub token add <url>`), sent to URLs
  below the one it was added for, and only over https or to localhost. A 401
  with `WWW-Authenticate: Bearer realm="pub", message="..."` makes the client
  print the message.

## Decision

`format: pub` is a repository format with the types proxy, hosted and group.
Policy coordinates are `pub:<name>@<version>`. Names are kept as spelled: pub
names are lowercase with underscores already, and the handlers refuse others.

### Proxy

`upstream.url` defaults to `https://pub.dev`. The listing is fetched, every
version is judged, and the versions policy refuses are left out, as is
`latest` when it is refused: the newest version left takes its place. A
version that is not a SemVer version is left out too. `archive_url` is
rewritten to this repository, so the upstream's host is never the client's.
`retracted`, `isDiscontinued`, `replacedBy` and `advisoriesUpdated` pass
through unchanged, as do the advisories.

An archive is cached under its version and is not fetched again. It must have
the SHA-256 the listing states; one that has not is neither served nor kept,
and the refusal is audited under the rule `pub:checksum`. An upstream that
states no `archive_sha256` is taken at its word: there is nothing to compare
with, and the client does not compare either.

`published` is the publish time, so `min-age` works. An upstream that does not
state it gets the time the version was first seen here.

### Hosted

`dart pub publish` works against the repository and against a group with a
writable member. The archive is read once: it must be a gzipped tar with a
`pubspec.yaml` whose name and version are valid, within bounds (256 MiB
unpacked, 100 000 entries, a pubspec of 1 MiB), without links and without
entries that lead out of it. The package's name is known only from the
pubspec, so a token restricted to some names is checked after the archive was
read and before anything is published; the upload itself needs the write
scope. A PUT of `packages/<name>/versions/<version>.tar.gz` publishes without
the client. A version is published once (`allow_redeploy` aside), and two
versions that differ only in build metadata are one.

A hosted repository has no way to retract a version or to mark a package
discontinued: a version is deleted, or stays. Its advisories document is
empty.

### Groups

Nothing is merged. A package comes from the first member that has it, hosted
members first, and a name that was ever published in a hosted member, or that
`group.exclusive` names, never comes from a proxy. A single version's document
is fetched from the member the listing comes from.

### What is not built

- **Licences.** A pubspec names no licence; the licence is the text of a
  `LICENSE` file. Nothing here matches licence texts, so the licence of a pub
  package is unknown and licence rules treat it as they treat any unknown.
- **pubspec.lock** is not read by the lock file check.
- **Content inspection** has no extractor for these archives.
- **Sandbox set-up** writes no files for dart: its settings are an environment
  variable and a token store, which the set-up snippets show.
- **Migration.** The migration tool reports Artifactory's pub repositories as
  not migrated. Nexus has none.

### Vulnerabilities

OSV's ecosystem is `Pub`.

### The client in tests

The Makefile pins the Dart SDK by version and SHA-256 (`make tools-dart`). The
end-to-end tests run `dart pub get` and `dart pub publish` with it and are
skipped without it, unless `STOWHOUSE_REQUIRE_DART=1`, which CI sets.

## Consequences

- A listing is filtered at every request from the cached document, so a
  package with thousands of versions costs that many policy evaluations.
- Clients that locked `pub.dev` URLs before keep to them until the lock file is
  written again.
- A token with a restriction to names lets its holder upload an archive that
  is then refused: the bytes are read, not kept.
- No new dependency. The pubspec is read with the YAML library already in
  use.
