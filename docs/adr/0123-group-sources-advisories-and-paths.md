# 0123 apt and rpm groups: source packages, advisories, package groups, flat and multi-path members

Date: 2026-12-24
Status: Accepted (issue #408). Amends 0059 (sections 4, 6 and 7).

## Context

ADR 0059 left four things out of the groups of apt and rpm repositories: source
packages, `updateinfo` and `comps`, flat apt members and rpm members with
`rpm.paths`. Behind a group `apt-get source`, `dnf updateinfo`, `dnf upgrade
--security` and `dnf group` therefore found nothing, and an EL mirror, which is
several repositories below one URL, could not be a member.

The group's rules must hold for all of it: a hosted name is never a proxy's, the
first member wins, a path is answered by the member it is from, and the signed
index names nothing the group would not serve.

## Decision

### apt: source packages

1. **`Sources` is merged per component**, in member order, hosted first. The
   first entry of a source package and version stays.
2. **A source package is listed whole or not at all.** Its files are the `.dsc`
   and tarballs together. If a path of one is already another member's with other
   bytes, all of the later package is left out. The same bytes are no clash: two
   archives share an upstream tarball. A path now has one owner in all indexes of
   a distribution, for binary packages too.
3. **A proxy's source package is left out when its name, or a binary package it
   says it builds, is internal**: `apt-get source` finds a source package by
   either. Internal are the names of ADR 0059, the hosted source packages and
   their binaries, and the `Source` of hosted binaries: with a patched `libc6`
   hosted, the public `glibc` source is not the source of what is installed.
4. **Only well-formed entries**: one that gives a field twice, has a file without
   a SHA-256, no `.dsc`, or a path outside `pool/` is left out, since apt could
   read it otherwise than the group did. Binary entries that give a field twice
   are now left out too.
5. **Policy is asked at download**, by the coordinates of the source package, as
   for binaries (ADR 0037): a refused version stays listed and is 403.
6. **`Sources.gz` alone is served.** The Release lists the plain file as well,
   because apt looks for it there, but nothing serves it, as in Debian's archive.

### rpm: advisories and package groups

7. **An advisory keeps the packages the group lists**, by name, epoch, version,
   release and architecture, and is dropped without any. A proxy's advisory
   never names an internal package; a hosted one may name a proxy's.
8. **A package group keeps the names the group lists**; groups, categories and
   environments left empty are dropped, and so are mentions of dropped groups.
9. **One id in two members.** An id a hosted member uses is its own, whole. Of two
   proxies, or two hosted members, the first one's text stays and the later ones'
   packages are added: BaseOS and AppStream share advisory ids and groups, each
   naming its own packages.
10. **Written again, not copied.** Both are free-form XML and end in a document the
    group signs. The group writes what it parsed, escaped, without comments,
    declarations and foreign namespaces, and describes a package from its own
    index: the file name, and no checksum or source package.
11. `modules`, `prestodelta`, sqlite and zchunk stay out, as before. Merging
    `modules` means resolving streams of the same module between members, which is
    a decision of its own.

### Members

12. **An rpm proxy with `rpm.paths` counts as one member for each path**, in their
    order. Its packages are listed below the path, where the member serves them.
    Paths with `$releasever` or `$basearch` stay refused: the group has one
    `repodata/` and must know which repositories to merge.
13. **A flat apt repository is part of every distribution of the group**, in the
    component `main`: it has neither, and a client of any distribution uses it.
    Each package goes to the index of its architecture. The paths stay those of the
    member, outside `pool/`.

### Failures

14. A member that is down, or refuses, fails the request, as before. But a
    document of a **proxy** that is listed and missing, unreadable or too large is
    left out and logged: a group that worked must not stop because a mirror lacks
    its `Sources`. The same holds for unreadable `updateinfo` and `comps` of any
    member. A hosted `Sources` that cannot be read fails the request, since it
    says which names are internal.

## Alternatives

- **Advisories passed on unfiltered.** They would name versions the group does
  not serve, and a proxy could describe an internal package. The price of
  filtering is below.
- **Filter refused versions from the indexes.** apt would then resolve another
  version silently (ADR 0037).
- **Rewrite the paths of flat members into `pool/`.** Then the group's paths would
  not be the member's, which ADR 0059 decided against.
- **Substitute `$releasever` from the request.** It would make one group many
  repositories, with a snapshot each for any path a client asks for.

## Consequences

- **An advisory about a version the repository no longer holds is dropped.**
  Fedora keeps only the newest build in `updates`. When a security update was
  followed by a bug fix, the group lists only the advisory of the latter, and
  `dnf upgrade --security` does not offer it, while it would with the repository
  itself. Plain `dnf upgrade` is not affected. Clients that select updates by
  advisory should use the proxy.
- A build holds more memory: with Debian-sized indexes (64,000 binary and 38,000
  source packages) the peak rose from 181 to 315 MiB, and 19 MiB more stay. 6,000
  advisories (28 MiB) did not raise the peak of an rpm group. Each `Sources` has a
  merge buffer of its own, so that a group that fits today still fits.
- Listing two releases as paths of one member mixes them in one index, as listing
  two such members does.
- The group's rpm metadata is read only when a `repomd.xml` changed. It was read
  at every request for `repomd.xml`.
- `Contents` and `Translation` are still not merged.
