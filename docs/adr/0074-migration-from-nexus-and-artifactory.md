# 0074 Migration from Nexus and Artifactory

Date: 2026-12-23
Status: Accepted (issue #339)

## Context

Teams that would use stowhouse have a Nexus or an Artifactory full of
packages nobody can build again. Until now they could put stowhouse in front
of it and promote what was pulled (ADR 0035), but not move the rest, nor the
repository definitions.

Both servers have a REST API that lists repositories and files with
checksums. Neither returns the passwords of upstreams or the hashes of
users' passwords. A real server was not available for this work: the shapes
below are from the vendors' documentation and general knowledge.

## Decision

### Shape

1. **A command, `stowhouse migrate nexus|artifactory`, and a runbook**
   ([migration.md](../migration.md)). The command works on the database and
   blob store directly, as `import` does, and takes import's cluster lock:
   the two write the same rows. There is no API or UI: it needs the
   credentials of another system and runs for hours.
2. **A plan unless `-apply` is given.** The plan reads both sides and writes
   nothing, and names everything that will not be migrated with the reason.
3. **Content goes through `bundle.ApplyPage`.** Policy, quota, name claims,
   deployment, audit, pins against garbage collection and the checks of a
   record's form are then those of an import (ADR 0039, 0045), and there is
   one place that writes them.

### Merged pages

4. **`ApplyPage` gains `Merge`.** A replication page is the whole truth about
   its repository, so it replaces and removes. A migration is not: clients
   may publish to the target already. In a merged page files beside the
   page's stay, equal bytes are identical whatever their times or metadata, a
   file missing from a version is added to it, and what differs follows
   `skip` or `replace`. Deletes are refused.

### Definitions

5. **Definitions become runtime repositories,** checked by the admin
   service's own validation (`admin.Check`) and created by it. What a runtime
   repository may not have (a signing key, an unlisted credential variable, a
   private upstream) is left to the configuration file, and written out for
   it.
6. **An existing repository is never changed.** One of the same name, type and
   format is used and its differences are noted. Any other is a reason to
   skip.
7. **A group is not created short of a member.** The missing member may be
   the hosted one whose names must not be asked of a proxy (ADR 0019).
   Nested groups are flattened.
8. **A proxy that logs in is not created without its variables' names.** It
   would answer 502 or, worse, serve only what is public.

### Content

9. **A file is found before it is fetched.** Its place in the target is known
   from its path, or guessed from its name for the formats whose archives
   name themselves (apt, rpm, helm). When the target holds the stated
   checksum there, it is done. That makes a run resumable without a state
   file that could disagree with the target.
10. **Bytes are checked before they are stored,** against size and every
    checksum stated, in the reader the blob store reads from. MD5 alone is
    not a checksum here: a file with nothing better is refused.
11. **Metadata is made from the bytes,** by the code that reads an upload or a
    cached version for promotion. What the bytes do not say comes from the
    format's own index on the source: the npm packument (deprecation,
    dist-tags, times) and the cargo index (yanked, features). Both are
    checked against the archive. The search results of the source are not
    trusted for it.
12. **Publish times are the source's,** never later than now. They cannot be
    verified: whoever administers the old server can make a version look
    old enough for `min-age`. The publisher is recorded as
    `migrate:<product>/<account>`, so it does not read as an account here.
13. **Images are read from their manifests down,** through the source's
    registry API, and one is written only when all of it is there.
14. **Bounded.** One page of the listing and one batch (100 versions or 4 GiB,
    8 images) are held at a time. Only the names of npm packages (for their
    dist-tags), of crates and of chart provenance files are kept for a whole
    repository.
15. **Artifactory is listed by keyset, not by offset:** each query asks for
    what sorts after the last file. An offset skips files when others are
    deleted meanwhile. Where queries or their sorting are not available the
    folders are walked, at a request per file.

### Trust

16. **Credentials are added below the redirect logic,** by origin, so no
    request to another host can carry them. Redirects to another host need
    the operator's leave.
17. **What the source says is input:** paths are refused if a server or proxy
    could clean them into another, names pass the format's own checks,
    answers have a size limit, and everything is quoted in the report.
18. **Users are reported, not created.** Without hashes they could not sign
    in, and turning another system's permissions into roles would grant
    rights nobody here decided on.

### Formats

19. All formats of stowhouse are replayed. A format needs an entry in the
    products' format tables and a `layout`; one without is reported with a
    reason. NuGet is reported until its format has landed (#341).

## Consequences

- `-on-conflict replace` is needed to follow tags that moved between two
  runs. The default does not guess which side is right.
- A deprecation or yank after the copy is not followed: equal bytes are
  identical.
- The tool must have direct access to the database, as import does.

## Alternatives

- **Write a bundle, then import it.** Needs the space twice and cannot
  resume by asking the target. A bundle also promises an origin the source
  cannot sign for.
- **Publish through the client protocols.** Loses publish times and
  publishers, needs one upload per file through the running servers, and is
  refused by `read_only` repositories.
- **Copy from the old server's blob store.** Its layout is not documented and
  differs between versions.

## Not done

- A run against a real Nexus or Artifactory. Their paths of cached index
  files, of images and of scoped npm tarballs differ between versions most.
- NuGet, and the formats stowhouse does not have.
- Debian source packages, and a package's distribution and component.
- Artifactory properties and build info.
- Following deprecations and yanks after the first copy.
