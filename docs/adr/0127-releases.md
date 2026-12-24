# 0127 Releases

Date: 2026-12-24
Status: Accepted (issue #418). Amends 0068 (one more event). Uses 0035, 0039,
0112 and 0119.

## Context

A product version is several artifacts: two npm packages, an image, a chart.
They are tested together and belong into production together. stowhouse promoted
one version per call. A build (ADR 0112) can be promoted in one call, but it is
what one CI run published, and its versions are promoted one after another: a
quota that fills up half way leaves half of them in the target. Nothing could be
handed to an auditor that says, with a signature, what release 2.4 consists of.

Artifactory has Release Bundles for this, Nexus staging and tags.

## Decision

### The release

1. **`PUT /api/v1/releases/{name}/{version}`** makes a release of `entries`,
   named as a build's artifacts are: `{"repository", "package", "version"}`, or
   `{"repository", "path"}` for a generic file. All must be in hosted
   repositories at that moment. A version no promotion takes (a Maven SNAPSHOT)
   is refused here already.
2. **Each entry is pinned** by the path, SHA-256 and size of its files; an image
   by its manifest digest, to which a tag is resolved. A version without files is
   refused: there is nothing to pin.
3. **A release never changes and is never deleted.** The same entries again are
   answered 200 with what is there, others 409. A name and version that could
   come back with other contents would make every manifest handed out doubtful.
4. **Bounds.** 100 entries, 2000 files, a name of 128 bytes and a version of 64,
   by the rules for the name and number of a build.
5. **Rights as for builds.** To make one, `write` on every entry; the name
   belongs to the package of its first release's first entry, and later ones
   need `write` on that too. To read, `read` on one entry; the others are
   counted, and who made it is then not shown. The credentials are those of
   repositories. The pages of the UI use the session, and only read.

### The manifest

6. **A JSON document**: kind and version of the format, the installation's id,
   name, version, time, maker and the entries with their digests, sorted. Its
   bytes are stored with the release and always served the same. What the server
   writes for given rows must not change between releases of stowhouse (a test
   holds it); a new `schema_version` is the way to change it.
7. **Signed with `releases.signing_key_envs`**, Ed25519 keys as `export` and the
   replication feed take them, in the format of a bundle's signatures (ADR
   0039). The signed bytes begin with `stowhouse-release-v1\n`, so a key also used
   for bundles or feed pages never signs something that can be read as one of
   those. Several keys all sign, for a rotation. Without keys a release is made
   unsigned and says so; a variable that holds no key stops the start.
8. **Signed when it is made, never later.** A signature added later would say
   that the server vouches for the state of a database it did not see change.
   Releases made before the first key stay unsigned.
9. The manifest and its signatures are two files, `GET .../manifest` and
   `.../signature`, for who may read every entry. `stowhouse release verify`
   checks them with a public key and no server.

### Promoting it as one unit

10. **`POST .../promotions`** takes where each repository of the release goes. All
    must be named; there is no `skip`, since a part of a release is not the
    release.
11. **First everything is judged, by the code of a single promotion**: rights on
    source and target, format, deployment, held and internal names, the rules at
    the `promote` and `publish` stage with their approvals, versions that clients
    take for equal, immutable tags. For every version it must still be what the
    release pins. When anything stands in the way, the answer lists all of it.
12. **Then all of it is copied in one database transaction.** It locks every
    source and target, compares them with what was judged, and writes them all
    with one row for the promotion. Each quota counts the versions together, at
    the commit. So a client sees all of the release in the targets or none, a
    crash leaves none, and there is no half-done state to resume.

    ADR 0112 item 15 declined this for builds because locks would be held while
    signatures are verified. Here nothing is verified inside the transaction.
    What can change between the two is compared under the locks (source and target
    content, names, quotas, tags) or just before (the target's configuration and
    rules). As for a single promotion, an advisory published in the moment
    between applies from the next request on.
13. **"One unit" is about the metadata of one installation.** Blobs are shared
    and were there before. It is not a promise that a client installing two
    packages while the release is promoted gets both or none, that caches in
    front agree, nor can a promotion be undone by the database: to undo one,
    delete the versions from the target.
14. **Repeating it is safe.** What a target holds with the same content is
    `unchanged` and gets no new row or event; an image counts as used, for
    retention. Two replicas
    that promote one release at once take the same locks in the same order; the
    second finds it done, or is told to retry. A client that lost the answer
    sends the request again.
15. **Before promoting, the rows are written as a manifest again** and must give
    the stored bytes. So what is promoted is what was signed, also after somebody
    changed a row by hand.
16. **Copy only.** No `move`, no npm `dist-tags`, no dry run. Tags of images named
    by a tag go along, and so do an image's signatures and attestations, by the
    rules of ADR 0035; what the release pins is the image. npm deprecations and
    custom properties are copied as they are at that time.
17. **Bounds of one promotion.** One at a time per replica, 5 minutes to judge and
    1 to commit, 64 MiB of image manifests, and 2000 different blobs: each is an
    advisory lock, and Postgres keeps its locks in a table of fixed size
    (`max_locks_per_transaction` times `max_connections`).

### What was deleted since

18. **A release keeps nothing.** Its versions can be deleted, and retention
    deletes them, as if there were no release. A read says of each entry whether
    it is `present`, `changed` or `gone`. The promotion of a release with a
    `gone` version is a 404 and with a `changed` one a 409, whole; nothing else is
    ever promoted instead, such as the copy another target still holds.
    What was promoted before stays where it is.

    Keeping them would need a rule for how long, and a way to give a release up.
    The repository a release is promoted into has its own retention, and there
    the versions are.

### Recorded and told

19. **Audit**: `release_create` in each repository a release takes versions from,
    `release_promote` in each target, besides the `promote` events of each
    version, which name the release. A refusal is a `promote_refuse` event of the
    version it is about, or of the release (ecosystem `release`) when it is about
    all, such as a quota.
20. **Webhooks**: `package.promoted` for each version copied, then
    `release.promoted` with the name and version, all enqueued in the
    transaction. `repositories` has only those the webhook is for.
21. **Not in bundles and not replicated.** The versions are; the release belongs
    to the installation that made it, and its rows name repositories and
    promotions there. The signed manifest is the part that can travel.
22. **Migration 0065** adds four tables and touches none that exist.

## Alternatives

- **A list of versions in `POST /api/v1/promotions`.** It promotes a set, but
  nobody can say later what the set was, and there is nothing to sign.
- **Making builds do this.** A build is a statement of what one run published,
  has up to 500 artifacts and may be deleted. A release is chosen, often from
  several builds.
- **Staging repositories made for each release** (Nexus). Clients would have to be
  pointed at them, and the copies judged twice.
- **Sigstore signing.** A server has no identity to sign with unless it runs in
  a place that gives it one, and offline verification needs the trust root. The
  signature file has room for it.
- **Evidence and environments** (Artifactory's lifecycle). The repositories are
  the environments, and their rules the gates.

## Consequences

- The transaction of a large release holds locks on its packages in source and
  targets for as long as it writes; publishes of these packages wait.
- A quota is known to be too small only after everything else was judged.
- A release promoted while the target's rules change may be answered 409; the
  client repeats it.
- The previous release refuses a configuration with `releases` or the event
  `release.promoted`, and answers 404 at the new routes.
