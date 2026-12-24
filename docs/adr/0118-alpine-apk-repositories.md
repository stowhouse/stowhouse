# 0118 Alpine apk repositories: proxy, hosted, groups

Date: 2026-12-24
Status: Accepted (issue #398)

## Context

An Alpine repository is a directory for each architecture with an
`APKINDEX.tar.gz` and the packages beside it. A client has a line for each
repository in `/etc/apk/repositories`, `<url>/v3.22/main` for example, and adds
`/<arch>/APKINDEX.tar.gz`. The formats were taken from the source of apk-tools
(2.6 to 3.0) and tried with apk 2.14.13 and 3.0.11:

- **A package** (`.apk`, version 2 of the format) is up to three gzip members
  after each other: a signature, the control segment with `.PKGINFO` and the
  install scripts, and the files. `.PKGINFO` has a `datahash`, the SHA-256 of
  everything after the control segment.
- **The index** is a signature member and one member with a text of records.
  `C:Q1...` of a record is the SHA-1 of the package's control segment, `S:` its
  size.
- **A signature** is PKCS#1 v1.5 with a raw RSA key, not OpenPGP, over the
  compressed bytes that follow. The entry is called
  `.SIGN.RSA.<key file>` (SHA-1, which Alpine uses), or `.SIGN.RSA256.` or
  `.SIGN.RSA512.`. The client looks for that file name in `/etc/apk/keys`. Of
  several signatures it uses the first whose key it has.
- A package from an index is checked against `C:` and not against its own
  signature.
- apk 3 has a second format, ADB (`Packages.adb` and v3 packages). It asks for
  it only when a repository line starts with `v3`; otherwise it reads the index
  above, as Alpine's own repositories have it.

## Decision

### Scope and paths

1. **Version 2 packages and `APKINDEX.tar.gz`,** which every apk from 2.7 on
   reads, version 3 included. Nothing of ADB is served: `Packages.adb` is a 404
   that says so, an ADB index from an upstream is a 502, and the upload of a v3
   package is a 400. Alpine publishes v2; when that changes, ADB is an addition.
2. **A proxy maps paths one to one.** `upstream.url` is the mirror
   (`https://dl-cdn.alpinelinux.org/alpine`) and
   `<repository>/v3.22/main/x86_64/...` is that path below it. So one proxy
   serves every branch, repository and architecture, and there is no list of
   them to keep up to date. A URL that ends in `/v3.22/main` works too.
3. **A hosted repository is one Alpine repository:** `<arch>/<file>`, no
   directories above. Several branches are several repositories, since a package
   built for one does not belong into another.
4. **Coordinates are `apk:<name>@<version>.<arch>`,** as rpm's. The
   architecture is that of the directory. Ranges in a `package-list` compare
   the version without it, in the order of apk 3.0. Package URLs are
   `pkg:apk/alpine/<name>@<version>?arch=<arch>`.

### What a proxy trusts

5. **The upstream's public keys are configured** (`apk.key_files`, or
   `apk.keys` inline) and required. No keys are built in, and nothing accepts an
   unsigned index. An index is good when any of the keys made any of its
   signatures; the file name in it is only a hint and is not trusted. SHA-1
   signatures are accepted, because Alpine makes no others.
6. **A package is checked before it is cached:**
   its control segment has the SHA-1 of the index; it holds only the files
   apk knows and one `.PKGINFO`, whose name, version and architecture are those
   of the record; the rest has the SHA-256 of `datahash`; the size is that of
   the record. A failure is a 502, audited as a denial by `apk:checksum`.
7. **What that proves.** `C:` covers the control segment alone. The files are
   covered because `datahash` is in it, which is why a package without one is
   refused. The chain rests on SHA-1 in one place: nobody can make another
   control segment for a SHA-1 that is there, but whoever writes the package
   could make two with one SHA-1, before Alpine signs one. An index has nothing
   stronger. What was downloaded first is kept by SHA-256, and every later
   client gets that. The package's own signature is not checked: the index
   vouches for it, and apk does the same.

### The filtered index

8. **Refused packages are left out, and the index is signed again** with a key
   of the repository, since the upstream's signature does not cover it any
   more. A signing key is therefore required. `filter_index: false` passes the
   upstream's index through byte for byte and needs none; apk then stops at the
   403 of a refused package. Records are copied as they are; only the
   architecture is set to that of the directory.
9. **Signatures are RSA with SHA-256.** apk 2.6 (Alpine 3.5, 2016) and older do not
   know them.
10. **Keys follow ADR 0111:** `signing_key_env`, `signing_key_envs` with two
    while one replaces the other, or `signing_key`, a name in `signing_keys`.
    An entry there holds OpenPGP or RSA keys, which is seen from the key, and a
    repository that names one of the wrong kind is refused. Both signatures are
    in the index, so clients with either key work; the order does not matter
    to apk.
11. **Public keys are at `keys/<name>`,** and `keys/` lists the names. The name
    is `stowhouse-<16 digits of the key's SHA-256>.rsa.pub`, which is also what
    the index names. It is the same on every replica, and a new key never has the
    name of an old one. Reading keys needs the same permission as the index.

### Rules

12. **`min-age` counts from the later of** the build time in the index (`t:`)
    and when this repository first saw the version. The build time alone is the
    word of whoever built it. **An Alpine index has only the newest version of
    a package:** while an update is held back the package is missing, and an
    install of it fails. That is said in the operations guide; keeping older
    records would mean an index Alpine never signed.
13. **The OSV rules are a configuration error.** OSV has data for Alpine, by
    branch and source package, which these coordinates do not have. SBOMs
    and scans cover vulnerabilities.
14. **A package can stand in for another.** `provides` makes apk take a package for
    a name that is not its own. So a proxied package that provides a name which
    a `dependency-confusion` rule refuses is left out and refused at download,
    under `apk:provides`; and a group leaves out proxied packages that provide a
    name a hosted member has claimed or `exclusive` matches.

### Hosted and groups

15. **`PUT <arch>/<name>-<version>.apk`** checks the package as in 6, without
    an index: `.PKGINFO` must say the name, version and architecture of the
    path, and `datahash` must be right. A package need not be signed.
    `noarch` packages may be at `noarch/`: they are then in every
    architecture's index. One for the architecture itself comes first.
16. **Every architecture has an index,** empty if there is nothing, so that a
    repository can be added before its first package.
17. **A group merges the records.** Hosted members come first, a name has one
    member, claimed and `exclusive` names never come from a proxy, and a member
    that cannot answer fails the index. A hosted member's packages are in the index
    of every directory of the proxies beside it, `v3.22/main` for example. The
    group signs what it merges.

### Bounds

18. An index may have 32 MiB compressed, 64 MiB of text and 200,000 packages; a
    record 1 MiB, 256 lines and 256 other names, all records 500,000 of those. A
    control segment may have 16 MiB. The largest of Alpine's (`edge/community`)
    is far below. The worst index within the bounds took 0.5 s and half a GB of
    allocations to read, the worst control segment 3 ms. A
    record that cannot be used is left out and logged.
19. At most 16 directories of a proxy are kept in memory, each about 20 MB for
    Alpine's largest.

## Consequences

- No migration and no new dependency.
- Clients have to be given a key once, from `keys/`.
- Nothing notices when an upstream serves an older index that is still signed. An
  APKINDEX has no date that could be checked, and apk does not check either.
- There is no `Last-Modified`, only an `ETag`, since a rule can change the index
  without anything new upstream. apk sends no `If-None-Match` and loads the
  index at every `apk update`.
- With `filter_index: false`, an index that says `A:noarch` makes apk look in
  `noarch/`, where Alpine has nothing.
- A version that was cached from two branches with different builds cannot be
  promoted: the target has one path for it.
- In a group, a package that is left out because of what it provides can still
  be downloaded by its name. apk does not do that, as it is not in the index.
- `make tools-apk` takes apk out of an Alpine image pinned by digest, which CI
  pulls from Docker Hub, and the end-to-end test uses it.
- Alternatives: a list of branches and architectures in the configuration, as
  apt has, was rejected, since every Alpine release would need a change and
  nothing is gained. Built-in Alpine keys were rejected: they are replaced now
  and then, and trust should be visible in the configuration. An own key for
  each repository, made by the server, was rejected as for apt (ADR 0048).
