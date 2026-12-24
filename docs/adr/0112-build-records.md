# 0112 Build records

Date: 2026-12-24
Status: Accepted (issue #394)

## Context

One CI run often publishes several things: two npm packages, an image, a file
in a generic repository. stowhouse kept each on its own. Nothing said what
build 1432 of `web` produced or which build `@acme/web` 2.1.0 came from, and
promoting a build meant a promotion for each version, typed by a script that
had to know the list. Artifactory has Build Info for this.

What was there already covers parts. Custom properties (ADR 0098) put a build
number on a version, but anyone who may publish may change them, and nothing
lists or pins a set. SLSA provenance (ADR 0029) proves where one artifact
came from, for the CI systems that make it. Promotion (ADR 0035) and retention
(ADR 0040) work on versions.

## Decision

### The record

1. **`PUT /api/v1/builds/{name}/{number}`** records a build: `started_at`,
   `url`, `revision` (all optional) and `artifacts`, a list of
   `{"repository", "package", "version"}`, or `{"repository", "path"}` for a
   generic repository with an optional `sha256`. The job sends it after it has
   published.
2. **It is checked against what is stored, and pinned.** Every artifact must be
   in a hosted repository at that moment; the record keeps the path, SHA-256
   and size of each of its files (an image is its digest, and a tag is resolved
   to it). A `sha256` in the document that differs is a 409.
3. **A record never changes.** The same document again is answered 200 with
   what is there, so a job may retry; another one is a 409. A record that a
   later job can edit says nothing about the build it names. `DELETE` removes a
   record, not the artifacts.
4. **It outlives what it names.** There is no reference from a record to a
   version. Each read says of every artifact whether it is `present`, `changed`
   (other bytes, or other files) or `gone`. Digests in a record keep no blob
   alive, as those in the promotions log do not.
5. **Bounds.** 512 KiB of document, 500 artifacts, 5000 files; a name of 128
   bytes, a number of 64, a URL of 2048 (http or https, without a user in it),
   a revision of 256.

### Who may

6. **To record, `write` on every artifact named**, checked before anything is
   looked up: a token that may not write to a repository learns neither whether
   it exists nor what it holds.
7. **A build name belongs to a package, not to a token.** The first artifact of
   a name's first build claims the name. Whoever records another build under it
   needs `write` on that package too. So nobody without that right can add a
   build to another team's name, and the name survives a rotated token. The
   refusal does not name the package. That a name is taken cannot be hidden
   from who tries to take it. The claim goes with the last build of the name.
8. **To read, `read` on one of the artifacts.** The others are left out and
   counted (`hidden_artifacts`), and who recorded the build is shown only to a
   caller who may read all of it. A build of which the caller may read nothing
   is 404, as one that does not exist. Name, number, URL and revision are shown
   to every reader.
9. **To delete a record, `delete` on every artifact it names.**
10. **The credentials are those of repositories**, never a session and never
    none. The pages of the UI use the session, and only read.

### From a version to its builds

11. The list takes a version or path as a filter. It finds builds that recorded
    it, and builds that recorded the same content under the same name and
    version in another repository the caller may read. So a version promoted to
    `prod` leads to the build that published it to `staging`.
12. **`diff`** compares two builds of one name by repository and package:
    added, removed, changed (another version, or other bytes) and unchanged.

### Promoting a build

13. **`POST .../promotions`** takes `{"promotions": [{"from", "to"}], "skip":
    [...]}`. Every repository of the build must be in one of the two, so a
    forgotten repository is an error and not a build promoted by half.
14. **No other way round policy.** Each version goes through the code of a
    single promotion: the same rights, the same rules at the same stages, the
    same transaction and the same audit events. The build adds one check: what
    is promoted must be what was recorded, byte for byte. A caller who may not
    read all of the build cannot promote it.
15. **All or nothing in the checks, not in the writes.** First the rights and
    then the rules are checked for every version. If anything fails there,
    nothing is promoted and the answer lists all that stands in the way. Then
    the versions are promoted one after another, each judged again in full. If
    one fails now (a rule or a version changed in between, a quota is full, the
    database is gone), it stops there: what was promoted stays, and the answer
    says so for each version (`promoted`, `unchanged`, `failed`,
    `not_attempted`). Repeating the request goes on with the rest, since a
    version the target holds with the same bytes is `unchanged`. An image is
    promoted again instead, which changes nothing but the log.

    One transaction over all versions was considered. Each promotion locks its
    package, claims names, moves quota counters and tells other replicas; up
    to 500 of them would hold these locks for as long as verifying signatures
    takes. And a rollback cannot take back a version that a client installed.
16. **A quota is not checked beforehand.** It is exact only at the commit
    (ADR 0044).
17. No `move`, no `dist_tags` and no dry run. Files of generic repositories
    cannot be promoted (ADR 0035), so such a repository must be skipped. (Since
    [ADR 0119](0119-generic-file-promotion.md) they are promoted to the same path.)

### Retention

18. **`retention.protect.builds: N`** keeps what the last N builds of each
    build name recorded in that repository: versions, generic files, image
    digests and the tags that name them. It is a protection like the others in
    ADR 0040: any protection keeps a unit, dry run and brakes are as before, and
    the conditional delete checks it again under its lock. If the builds cannot
    be read, the repository's run fails and deletes nothing.
19. **Nothing is deleted by build.** A criterion "older than the last N builds"
    would need a rule for versions that no build recorded and for versions in
    several builds. `keep_last: 1` with `protect.builds: 10` already deletes
    what the last ten builds did not record, as every other protection allows.

### Storage

20. **Migration 0061** adds three tables and touches none that exist. Who
    writes builds of a name locks the row of the name first, so of two
    different documents sent for one build at the same moment one is recorded
    and the other is a 409. A replica of the previous release never reads the
    tables.

## Alternatives

- **Properties on versions.** They change, they carry no set, and only a search
  over every repository would find the build.
- **The record made from uploaded SLSA provenance.** It would be proof where a
  record is only a statement. But one attestation names the artifacts of one
  format, few CI systems and formats have them, and joining several of one run
  into a build means trusting a field of each builder's own. A record can be
  checked against attestations later without changing it.
- **Artifactory's Build Info document.** It is large, holds the environment
  variables and the dependency graph, and its artifacts are named by checksum
  alone. A CI job can make our document from it with `jq`.
- **A build that is open while the job runs, then closed.** Partial builds, and
  somebody has to close those of failed jobs. The job knows its list at the end.

## Consequences

- A record is a statement by who may publish the artifacts, not proof. For
  proof use attestations.
- Records are not in bundles and are not replicated. Bundle and feed formats
  are unchanged, so older importers and targets still read them. A target that
  is asked for the builds of a version answers from its own records.
- A build is readable by who may read any one artifact of it: the URL and the
  revision are no place for secrets.
- The previous release refuses a configuration with `protect.builds`.
- Deleting a hosted repository leaves its records, as it leaves the promotions
  log.
- The timestamped builds of a Maven SNAPSHOT are trimmed by
  `keep_snapshot_builds` whatever records name them.

## Not done

- Import of Build Info, and a dependency graph.
- A command of the CLI: `curl` sends the document.
- Promoting or deleting from the UI.
