# 0073 NuGet repositories: proxy, hosted and group

Date: 2026-12-23
Status: Accepted (issue #341)

## Context

.NET teams restore from nuget.org or a private feed. Every client since
NuGet 3 speaks the v3 API: a service index names resources, of which a
restore needs two, the registration (metadata) and the flat container
(version lists and packages).

The API has properties that matter to a policy proxy:

- An id has no letter case, and `1.0`, `1.0.0` and `1.0.0.0+x` are one
  version.
- The version list has no publish times, licences or hashes. The
  registration has the first two. The hash is in a third document, the
  catalog entry the registration names.
- nuget.org shows an unlisted version as published in the year 1900. Its
  catalog entry keeps the real time as `created`.
- Clients verify signatures inside the package, and otherwise trust what the
  feed sends: there is no hash a client checks on first restore.
- A client configured with two sources takes a package from whichever
  answers, which is the original dependency confusion.

## Decision

### Names and versions

1. **Format `nuget`, coordinates `nuget:<id>@<version>`, both in one form
   everywhere**: storage, policy, claims, token paths, approvals, OSV. The id
   is lowercase. The version has three parts, a fourth when it is not zero,
   no leading zeros, lowercase labels and no build metadata
   (`version.NuGet`), so that equal strings are equal versions. Requests
   are read in any spelling; metadata shows the publisher's.
2. **Ids are ASCII.** NuGet allows letters of any script. How they fold to
   lowercase depends on who does it, and one id must not be two packages, or
   look like another. The few that exist cannot be proxied.

### Proxy

3. **The registration is the one source of versions.** The version list is
   generated from it, so both show the same versions, judged by the same
   facts. Passing the upstream's list through would show versions nothing is
   known of.
4. **Served documents are generated from known fields.** URLs are always
   stowhouse's own. All pages of a registration are fetched, in parallel,
   and served inline. A page that cannot be read fails the package: a
   client would take a shorter list for the whole and resolve to another
   version. A download reads only the page its version is on. One hive
   answers every registration type; it lists SemVer 2 versions to old
   clients too.
5. **Metadata only from the host of `upstream.url`; packages also from
   `upstream.artifact_hosts`.** There is no default host: nuget.org needs
   none. The addresses in a service index are held to the same rules as any
   other URL an upstream names.
6. **A package must have the feed's SHA-512 and be the package it is asked
   for.** The hash is taken from the registration if it is there, else from
   the catalog entry, which is cached for good because its URL is a
   permalink. A mismatch, or a `.nuspec` of another id or version, is a 502
   audited under `nuget:integrity`. An unreachable catalog entry is an error,
   not "no hash": otherwise an attacker who can block one document turns the
   check off. A feed without hashes has its first download kept, as in ADR
   0067.
7. **`min-age` uses the publish time, and `created` for an unlisted
   version.** The time is the feed's, not the publisher's: nuget.org sets it
   on arrival. Taking 1900 at its word would let anyone pass `min-age` by
   unlisting a fresh version, which still restores when named or when it is
   a dependency. Only when no document has a time does the age count from
   the first time the repository saw the version (ADR 0011 as amended). The
   catalog is read for this only when a rule needs it.
8. **Unlisted versions stay, marked unlisted.** Hiding them would break
   projects that name them.
9. **Refused versions are left out; if none is left the answer is 403.** A
   404 would send the reader looking for a missing package. The reason is
   also sent as `X-NuGet-Warning`, the one part of an error that `dotnet`
   prints.
10. **Vulnerability data is passed on** and named in the service index only
    when the upstream has it. Without it, moving to stowhouse would silently
    end `dotnet restore`'s audit.
11. **A version's document is registration leaf and catalog entry in one**,
    with the hash and the true publish time, so that a stowhouse behind
    another keeps both checks.

### Packages as untrusted input

12. **One file is unpacked, the `.nuspec` at the root**, at most 1 MiB,
    after the zip's directory was found to be at most 32 MiB. There must be
    exactly one, with one id and one version: with two, the client and
    stowhouse could read different ones. The XML decoder reads no DTD and
    no external entity. Zip64 archives are refused; a package needs neither
    65,535 files nor 4 GiB.
13. **A push is checked further**, by the directory alone: no path that
    leaves the package on any system, no two names that differ in case, no
    links, at most 4 GiB unpacked. A proxied package is not refused for
    these: clients have guarded against them for years, and the bytes are
    what the feed's hash covers.
14. **The bytes are never changed.** Author and repository signatures stay
    valid. stowhouse does not verify them: that needs X.509 trust lists and
    revocation, and clients do it.

### Hosted

15. **`PUT api/v2/package`**, as a form or a plain body. Which package it is,
    is in the body, so it is spooled to a temporary file within
    `hosted.max_upload_bytes`, read, and then authorized by its id. A token
    that may write nothing is refused before the body is read.
16. **`X-NuGet-ApiKey` is a credential for writes only.** It becomes the
    bearer token when the request has no other, or when it is a stowhouse
    token or a workload's JWT. Any other key beside credentials is ignored,
    because scripts pass placeholders. Reads take credentials from
    `nuget.config`, as the client sends no key with them.
17. **`DELETE api/v2/package/<id>/<version>` unlists, `POST` relists**, with
    the `write` scope. The protocol leaves the meaning to the server;
    nuget.org unlists, and a command people run as routine housekeeping
    must not break builds. It is stored as the deprecation mark is for npm.
    **`DELETE` on the package's own path deletes**, with the `delete` scope,
    as in the other formats.
18. **An unlisted hosted version keeps its publish time.** 1900 is
    nuget.org's own convention, and `listed: false` says it already.
19. **Symbol packages are refused.** They need a symbol server to be of use.
    (They are taken and served since [ADR 0154](0154-format-depth.md).)

### Group

20. **Hosted members first; an id one of them has or has claimed, or that
    `exclusive` matches, never comes from a proxy**, in metadata, downloads,
    single-version documents and search. For other ids versions are merged
    and the first member that has one keeps it.
21. **A refusal is final and a failing member fails the package**, as in ADR
    0067.

## Consequences

- A package with many versions costs an upstream request per page (24 for
  the largest seen) each time its metadata expires.
- The first download of a version from nuget.org costs one more request, for
  its catalog entry.
- `osv-malicious`, `licence`, `package-list` ranges, retention, promotion
  (from a proxy's cache too), bundles and replication work as for npm.
  `provenance` and `signature` have no evidence and refuse everything.
- The e2e test runs the real `dotnet`, pinned in the Makefile by SHA-512.
- A release without this format refuses a file with `format: nuget`, and a
  replication target must be upgraded before its source sends packages.

## Alternatives rejected

- **Proxying documents byte for byte with URLs replaced.** Fields nobody
  looked at would reach clients, and refused versions would have to be cut
  out of JSON anyway.
- **Treating unlisted versions as first seen now.** A new proxy with
  `min-age` would refuse old unlisted versions that builds depend on.
- **Deleting on `dotnet nuget delete`.** See 17.
- **Verifying repository signatures against nuget.org's certificates.** The
  SHA-512 comes over TLS from the same feed that announces the
  certificates.
- **The autocomplete and repository-signature resources.** No restore or
  push needs them. Announcing nuget.org's `RepositorySignatures` for a
  group would make clients refuse its hosted packages.
