# 0094 The latest version of a package, and its download

Date: 2026-12-23
Status: Accepted. Issue #375.

## Context

A script on a host with curl and no package manager wants "the newest
tool.deb" or "the newest wheel". Today it reads the format's own metadata,
sorts versions by itself and usually sorts them wrongly (`1.10` before `1.9`),
or somebody publishes every release a second time under a fixed name.
Nexus has a search with a sort and a redirect for this, Artifactory a
"latest version" call. The issue asks for both halves: which version is the
latest, and a download of it.

## Decision

### Two routes

1. **`GET /api/v1/hosted/{repo}/packages/{name}/latest`** answers the version
   and its files as JSON, and **`.../latest/download`** redirects to the one
   file. They continue the hosted routes that exist, with their convention for
   names: one path segment, a `/` sent as `%2F`. Like the attestation upload
   they are served whether or not the admin API is on.
2. **The credentials are the repository's**: any token or workload identity
   that may read the package, and none where the repository is open to
   anonymous reads, since this asks for less than the download it leads to. No
   session cookie, and a `viewer` token is not enough, as for a download.
3. **Who may not read learns nothing.** A refusal is answered, logged and
   counted by the `Authenticator`, as a repository's is; a repository that does
   not exist is counted under `repo=""`. The right to read the repository is
   checked before it is looked up, and the right to read the package before
   its versions are, so that a missing one and an unreadable one get the same
   401 or 403. A crate, whose paths are matched with the name as it was
   published, is 404 to a token that may read the name it asked for and not
   that one.
4. **Hosted repositories only.** Of a proxy's upstream only cached documents
   are known without asking it, and an answer from those would be wrong
   without saying so. A group would mix both. Both answer 404.

### What is the latest

5. **The newest in the format's own order**, never the last published: a
   `1.9.1` published after `1.10.0` is not the latest. Of two versions equal in
   that order the one stored last is taken.

   | Format | Order | Not counted by default |
   | --- | --- | --- |
   | npm | the `latest` dist-tag, which is what `npm install` takes; without it SemVer, deprecated versions last | prereleases |
   | PyPI | PEP 440 | pre and dev releases |
   | Go | SemVer | prereleases, pseudo-versions |
   | Cargo | SemVer | prereleases; yanked ones never count |
   | Helm | SemVer | prereleases |
   | NuGet | NuGet's | prereleases; unlisted ones never count |
   | Maven | Maven's | versions with a prerelease qualifier, SNAPSHOTs; what `maven.version_policy` does not serve never counts |
   | apt | dpkg's | |
   | rpm | rpm's, of epoch, version and release | |
   | conda | conda's, of the version without build and platform | |
   | terraform | SemVer | prereleases |
   | composer (ADR 0102) | Composer's | prereleases, branches |
   | apk (ADR 0118) | apk's, of the version without architecture | |
   | conan (ADR 0110) | Conan's, then the recipe revision uploaded last | prereleases |

   dpkg's and rpm's comparisons are new in `internal/version`. Neither has a
   notion of a prerelease: a `~rc1` only sorts before its release, and a
   distribution that carries it means it. Nor has conda, which installs a
   `2.0rc1` it finds.
6. **`prerelease=true` lets prereleases count**, and `latest` of npm is then
   not looked at. A package with prereleases only is a 404 that says so, and
   not a prerelease nobody asked for, though some clients fall back to one.
   Go's pseudo-versions come after every tagged version, as for the go
   command. A SNAPSHOT is its newest build, file by file, as its
   `maven-metadata.xml` has it.
7. **`prefix=` keeps to a line of versions**: `1` is `1.10.0` and not `10.0.0`.
   An epoch (`1:0.5-1` of apt and rpm, `1!0.5` of PyPI) is no part of the
   line unless the prefix has one: `0.5` finds `1:0.5-1` and `1` does not.
   It is text that ends where a number does, not a range: each format has a
   range syntax of its own, and this covers "the newest 1.x".
8. **Generic and OCI repositories answer 400.** A generic file has a path and
   no version; guessing one from a directory's name would be right until it is
   not. Tags have no order, and `latest` is a tag to pull.

### Which file

9. **An ambiguous download is an error that names the files**, not a choice:
   a wheel and an sdist, or two architectures. Selectors: `file=` (a pattern of
   the name, or of the path when it has a `/`), `arch=` for apt, rpm, conda
   and Terraform (the platform of the last two; falling back to `all` and `noarch`), `classifier=` and `extension=` for Maven,
   `distribution=` for apt, which is required when the repository has several,
   as each has a latest version of its own. One that means nothing to the
   format, or is misspelt, is a 400.
10. **What only accompanies a package is left out** until a selector asks for
    it: POMs and Gradle module files beside an artifact, files with a
    classifier, signatures, `go.mod` files, chart provenance, source packages,
    and the `.tar.bz2` of a conda build that has a `.conda`. Several builds of
    a conda version for one platform are several files, as nothing but the
    client's environment says which is meant.
11. **The version is the newest that has such a file**, as apt and pip have it:
    with `arch=arm64`, one that was built for amd64 only is passed over.

### Policy

12. **A version policy refuses is still named, and its download is refused.**
    The redirect leads to the file's own path, where the repository answers
    the client with the 403 and the reason it always gives. Hosted apt and rpm
    are the exception, here as for apt and dnf themselves: they run their rules
    when a package is uploaded or promoted and none on a download, so what was
    stored before a rule refused it is still served. The route does not fall
    back to an older version. Some clients do, because a listing leaves refused
    versions out: `npm install` of a package whose newest version is under a
    minimum age installs the one before. A script that downloads "the latest"
    has no lockfile or range by which to notice that it got something else, so
    it is told. `prefix=` or
    the exact URL gets the older one, and `policy/evaluate` (ADR 0091) tells
    beforehand.
13. **The download is a redirect, not the bytes**, so authorization, policy,
    ranges, download counts, last use and the audit log are those of every
    download, once, with no second implementation. The JSON answer is judged,
    counted and audited nowhere, as listings are not.
14. **The redirect is relative** (`../../…/repository/<repo>/<path>`). The
    client stays on the scheme, host and path prefix it came by, whatever
    `base_url` says, and curl keeps an `Authorization` header only for the same
    host. `files[].url` in the JSON is absolute and made of `base_url`, as in
    every other document.

### Cost

15. **One indexed query of the package's versions, without their metadata,
    and one of the files of the newest.** The metadata of an npm
    package with thousands of versions is megabytes; the new store method
    leaves it out. No migration. When the newest version lacks the file asked
    for, one more query reads the files of the whole package, and a 404 means
    that no version has it. Of a package with more than 20,000 files the 51
    newest versions are looked at one by one instead; when none has the file the
    answer is a 400 that says older ones were not looked at, and to narrow them
    with `prefix=`.
16. **`Cache-Control: private, no-cache` and an ETag** over the JSON, so a job
    that polls gets a 304. The redirect is not cached.

## Consequences

- A format added later needs an entry in `internal/latest`: its order and what
  its stored paths say of a file.
- A script gets a different file when a new version appears, by design. What
  has to be reproducible should name a version and its SHA-256, which the JSON
  answer gives.
- Behind a reverse proxy that decodes `%2F` in paths, names with a `/` do not
  reach the routes, as for the other hosted routes.

## Left out

Proxies and groups; other npm dist-tags; version ranges; the layout of a
generic repository as versions; Artifactory's `[RELEASE]` tokens in paths; a
link in the UI.
