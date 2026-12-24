# 0021 OCI registry

Date: 2026-11-26
Status: Accepted. Amended 2026-12-22 by ADR 0070: `GET /v2/` answers 200
without credentials only while every oci repository is open to anonymous
reads. Extended by ADR 0079: `/v2/_catalog`. Extended by ADR 0126: the GET of
a blob can be answered with a redirect to the object store.

## Context

M3 makes stowhouse an OCI registry: container images, Helm charts and the
signatures, attestations and SBOMs that M4 judges all travel as OCI
artifacts. The wire protocol is the OCI distribution spec, spoken by
docker, crane, oras, helm and cosign. The spec fixes the API at `/v2/` at
the root of the registry's host, so it cannot live under
`/repository/<name>/` like the other formats (`format.MountPath`).

A registry is a different storage shape from the package formats: content
is addressed by digest, a manifest references other content (config and
layers, or for an index child manifests, and since spec 1.1 a subject),
and a tag is a movable name for a manifest. The spec requires that content
pushed to one repository is not readable through another just because its
digest is known.

The work lands in slices (see the M3 plan): the first was storage,
routing and the pull side for hosted repositories; push, delete,
referrers and the conformance suite followed (M3-OCI-2, the "Push, delete
and referrers" section below), then a proxy of Docker Hub and ghcr
(M3-OCI-3) and groups (M3-OCI-4).

## Decision

- **Routing: `/v2/<repo>/<image>`, with `/v2/` reserved** (owner
  decision). The first path segment after `/v2/` names the stowhouse
  repository, the rest is the image name, so clients use path-based names
  as with Artifactory: `stowhouse.example.com/images/library/nginx:1.27`.
  The image needs at least one path component after the repository
  (`<host>/<repo>/<image>:<tag>`): `<host>/<repo>:<tag>` names no image
  and is answered `NAME_UNKNOWN`.
  The `/v2/` router picks the repository from the same route map as
  `/repository/` (file and runtime repositories alike) and hands the
  request to the repository's handler behind its authentication, which
  serves `/v2/<repo>/`. `/v2/` is a built-in route: validation refuses a
  `metrics.path` under it. A repository of format `oci` must have a name
  that is also a spec path component (lowercase letters and digits
  separated by `.`, `_`, `__` or runs of `-`), since clients refuse other
  references. The alternatives, a host or port per repository, need DNS or
  listener configuration per repository and do not fit runtime
  repositories. Because the spec fixes `/v2/` at the host root, stowhouse
  behind a reverse proxy must be at the root of its host for OCI clients
  (a `server.base_url` path prefix does not apply to them).
- **Hosted first.** Format `oci` is accepted for `type: hosted`;
  validation refuses an oci proxy or group until their slices land. This
  slice serves the pull side: `GET`/`HEAD` of manifests by tag or digest
  (with `Docker-Content-Digest`, the stored media type as Content-Type,
  and `If-None-Match` on the digest ETag), `GET`/`HEAD` of blobs (a
  `GET` honours one `Range` of the form `bytes=N-` or `bytes=N-M` with 206
  and `Content-Range`, or 416 past the end, so an interrupted layer
  download resumes; other range forms get the whole blob), and
  `GET <image>/tags/list` with `n`/`last` paging and a `Link` header for
  the next page (a listing without `n` returns at most 10 000 tags and
  links to the rest). The push side, deletes and the referrers API are in
  "Push, delete and referrers" below.
- **Storage model.** Every manifest and blob is a blob of the existing
  content-addressed store under its SHA-256. Other digest algorithms are
  refused: a malformed digest is `DIGEST_INVALID`; a well-formed one of
  another algorithm (`sha512:`) is `UNSUPPORTED` for a blob and
  `MANIFEST_UNKNOWN` (404) for a manifest reference, since no manifest
  stowhouse holds can have it.
- **Ranges keep the integrity check.** The blob store checks a blob's
  digest when its reader reaches the end. A range is served by reading
  the blob from its start, discarding what precedes the range, and reading
  and discarding what follows it before the response ends, so corrupt
  content still cuts the response short instead of being sent as valid. A
  range read therefore costs a read of the whole blob; a ranged `Get` on
  the blob store, which would skip that check for the bytes not read, is
  left for when it is needed. (The amendment "Ranged reads" below adds
  it, and a range is no longer checked.) Migration `0008_oci.sql`
  adds `oci_manifests` (repository, image, digest, media type, artifact
  type, subject, size, creator and time), `oci_tags`, `oci_blob_links`
  and `oci_manifest_refs` (a manifest's blobs and child manifests). Blob
  visibility is per repository and image through `oci_blob_links`, and a
  manifest is visible only under the image that holds it, so a digest
  known elsewhere does not leak. Storing a manifest checks, inside its
  transaction, that the image holds every blob and child manifest it
  references, with those rows locked `FOR SHARE` to the commit, so a
  concurrent delete (M3-OCI-2) cannot leave a manifest pointing at
  removed content; the store answers a missing reference with an error
  the push maps to `MANIFEST_BLOB_UNKNOWN`. A manifest stored again is no
  change (content addressing makes it the same manifest). The tables are
  in `DigestReferenced`, the reference check blob garbage collection
  (M5) relies on. The in-memory store passes the same conformance suite
  as Postgres.
- **Tags are mutable by default; immutability is opt-in per repository**
  (owner decision). Moving `latest` must work, so the default
  `deployment: disable_redeploy` does not freeze tags for oci: a manifest
  is content-addressed, so "redeploying" one is meaningless, and the
  setting that matters is the tag. An opt-in per-repository list of tag
  patterns (`["*"]` for every tag) makes matching tags immutable
  (`oci.immutable_tags`, M3-OCI-2). The store already decides it: a put
  that would move a tag fails with a conflict unless the caller allows
  the move, decided by the primary key so two racing pushes of one
  immutable tag have one winner. `deployment: read_only` refuses every
  write as for the other formats.
- **Manifests are parsed strictly.** The parser accepts OCI image
  manifests and indexes and Docker v2 manifests and manifest lists
  (schema 1 and the withdrawn OCI artifact manifest are refused), at most
  4 MiB. It decodes with `encoding/json/v2`'s defaults (member names
  match exactly, a duplicated member is refused) and also refuses a
  member that is a known one in another case (`Layers`, or `Digest` in a
  descriptor). Most container clients decode with `encoding/json` v1,
  which would take it for the known member. So stowhouse never indexes
  different references than a client reads from the same bytes. Other
  unknown members are ignored, as the OCI spec asks. A push of such a
  manifest is 400 `MANIFEST_INVALID`, and a proxy answers 502
  `MANIFEST_INVALID` for one its upstream sends, as for any manifest it
  cannot parse. One stored before this check can still be read, listed
  and deleted, but is judged as itself, never as signature evidence, and
  is not promoted.
  The media type comes from the Content-Type or the body's `mediaType`,
  which must agree when both are given. The artifact type is the
  manifest's `artifactType`, or for an image manifest its config's media
  type, as the referrers API reports it. `Accept` is not negotiated: a
  manifest is served as stored.
- **Policy.** Coordinates are `oci:<image>@<manifest digest>`; a tag read
  resolves to its digest before evaluation, so a rule judges content, not
  a movable name. A hosted manifest's publish time is the time it was
  stored, so `min-age` delays a fresh image as it does a fresh npm
  version. For the proxy (M3-OCI-3) the `min-age` time source is the
  first time stowhouse saw the digest upstream, recorded once (owner
  decision): the image config's `created` is set by the image's author
  and can claim any date. A refusal is 403 `DENIED` with the rule and
  reason in the message, and dry-run marks the manifest response with
  `Stowhouse-Policy`. **Manifests are the gate:** blobs are served
  without an evaluation, since a client finds them through a manifest,
  which policy has judged. **Tag listings are not filtered:**
  `tags/list` includes tags whose manifest policy would refuse (the pull
  of that manifest is what is refused), so a listing never costs one
  evaluation per tag. `osv-malicious` has no OCI data and is refused for
  oci repositories at validation, as for generic.
- **Authentication without a token server.** Clients are answered with
  the same Basic challenge as every other format (`WWW-Authenticate:
  Basic realm="stowhouse"`) and send a stowhouse token (and, once ADR
  0023 lands, a workload identity JWT) as the password; docker, crane,
  oras, helm and cosign all accept a Basic challenge, so there is no
  token-server round trip and no second credential to mint and replicate.
  `GET /v2/` answers 200 to a valid token, or to none with anonymous read
  on, and 401 otherwise. The anonymous 200 still carries the Basic
  challenge: containers/image (podman, skopeo, CRI-O) sends credentials
  only when this response named a challenge, so without it nothing it
  pushes authenticates. With no credentials of its own it answers the
  challenge with an empty username and password, which count as none
  (anonymous, and no failure against the client's budget). Reads need `read` with the image name as the
  path, so token path patterns (`acme/*`) scope images. The `/v2/` router
  rewrites the plain-text refusals of the authentication middleware into
  the spec's error body (`{"errors": [{"code", "message"}]}`), keeping
  `WWW-Authenticate` and `Retry-After`, and every response carries
  `Docker-Distribution-API-Version: registry/2.0`.
- **Real clients** (owner decision; ADR 0005 is amended to match): CI
  drives crane, oras, helm (OCI charts) and cosign, installed with `go
  install` at pinned versions, plus the distribution-spec conformance
  suite. Since OCI-C3 it also drives containerd's registry client as a
  library (`test/containerd`) and skopeo for containers/image. The docker CLI needs a daemon, which the CI runner pods do not
  have, so it is a manual runbook check. The first slice had no
  real-client test because nothing could push; M3-OCI-2 added push and
  those tests, which make hosted oci a supported format.
- **Upload size.** `hosted.max_upload_bytes` bounds one blob (and a
  manifest is at most 4 MiB). An oci repository's default is 10 GiB, not
  the 512 MiB of the package formats: a layer is one blob, and layers of
  several GiB (CUDA, model weights) are ordinary. The default applies
  when the hosted block leaves the limit out.
- **No new dependency.** The server is hand-written on `net/http`.
  `distribution/distribution` is a whole registry with its own storage
  drivers and configuration, far more than stowhouse needs and a large
  dependency against ADR 0006; go-containerregistry's registry package is
  a test server; `opencontainers/image-spec` and `go-digest` would save
  about a hundred lines of structs and grammar.

## Push, delete and referrers (M3-OCI-2)

- **Upload sessions live in Postgres, their bytes in the blob store.** A
  blob arrives monolithically (`POST ?digest=` with the body, 201), or
  through a session: `POST` opens one (202, `Location`
  `/v2/<repo>/<image>/blobs/uploads/<id>`), `PATCH` appends the body as
  one chunk (a stream without `Content-Range`, or a chunk whose
  `Content-Range` `<start>-<end>` must start where the session ends, 416
  with the session's `Range` otherwise), `GET` reports the `Range` held
  (204), `PUT ?digest=` finishes it with the last bytes or none (201) and
  `DELETE` cancels it (204). Migration `0010_oci_uploads.sql` adds
  `oci_uploads` (id, repository, image, bytes held, the chunk digests in
  order, creator, expiry, claim). Each chunk is stored as a blob of its
  own, so any replica can continue a session another opened, and the
  append is one compare-and-set on the bytes held, so a chunk lands once
  and in order. The final `PUT` claims the session for a 15-minute lease
  (a conditional update of `claim` and `claimed_until`): of two replicas
  finishing one session exactly one holds it, and the other answers 409
  `BLOB_UPLOAD_INVALID` (or `BLOB_UPLOAD_UNKNOWN` once the session is
  done). While claimed, a session refuses `PATCH` and `DELETE` (409) and
  cannot expire. The `PUT` then streams the chunks and its own body
  through one `blob.Store.Put` that checks the declared digest, links the
  blob, and only then deletes the session. A failure on the way (the blob
  store, a wrong digest, the link) releases the claim, leaving the
  session as it was, so the client can retry the `PUT`; a replica that
  dies holding the claim blocks the retry until the lease lapses. A lease
  outlived by a slow assembly lets a retry assemble the same blob beside
  it, which is harmless: blobs are content-addressed and links
  idempotent. A `Content-Range` on the final `PUT` must match its body's
  length (`SIZE_INVALID`), as on a `PATCH`, and an end of 2^63-1, whose
  length would overflow, is refused. A session of one streamed `PATCH`
  whose chunk already has that digest, the common docker and crane flow,
  is linked without being read again; other chunked uploads read their
  chunks twice, which the alternative (state on one replica, sticky
  sessions) would avoid at the cost of statelessness (ADR 0004). A
  session belongs to its repository, image and principal; anyone else is
  told it does not exist. An idle session expires after 24 hours, each
  `PATCH` moving its expiry; every replica sweeps expired rows at
  `policy.gc_interval` (an idempotent delete, so no lock). Chunks of a
  finished, cancelled or expired session stay in the blob store
  unreferenced for blob garbage collection (M5); while a session lives,
  claimed or not, its chunks are in `DigestReferenced`.
- **Upload limits.** So that one principal cannot grow the stores
  without bound: at most 256 open sessions a principal (429
  `TOOMANYREQUESTS`; the count is a subquery of the insert, so racing
  opens may overshoot it by a few), at most 10 000 chunks a session (400
  `BLOB_UPLOAD_INVALID`; the `PUT` can still finish it), every chunk but
  the last at least 1 MiB, advertised as `OCI-Chunk-Min-Length` (spec
  1.1.1), and `hosted.max_upload_bytes` in all. Only the last chunk may be
  shorter, and which chunk is last is known only at the `PUT`, so a
  `PATCH` after a short chunk is refused (416 `BLOB_UPLOAD_INVALID`) and
  the session can only be finished; checking it costs one `Stat` of the
  previous chunk. A chunk stored for a `PATCH` whose append then fails
  (another request appended first, the session went or was claimed) is
  deleted again unless `DigestReferenced` reports the same bytes in use.
  That check and the delete are not atomic with another request storing
  the same bytes, a narrow race left to garbage collection's grace
  period (M5) to make moot. The limits are constants for now.
- **Cross-repository mount.** `POST ?mount=<digest>&from=<repo>/<image>`
  links a blob the principal may read in a hosted oci repository (this
  one or another) without sending it (201). Anything else, including a
  mount without `from` (automatic content discovery), opens a session
  (202) as the spec asks, so a refused mount never tells the client
  whether the blob exists elsewhere. Blob publishes (monolithic, final
  `PUT`, mount) are audited as `hosted_publish` with the digest and size,
  a mount with `mounted_from`; a mount is counted as result `mounted`
  with no bytes, so `stowhouse_hosted_upload_bytes_total` counts only
  bytes clients sent.
- **Manifest push.** `PUT <image>/manifests/<tag or digest>` needs
  `write` on the image and a repository that is not `read_only`. The body
  is parsed as for pulls (strict JSON, the four media types, at most 4
  MiB); a by-digest push must have that digest (`DIGEST_INVALID`). The
  manifest is stored as a blob, then its row, references and tag in one
  transaction: a referenced blob or child manifest the image does not
  hold is `MANIFEST_BLOB_UNKNOWN`, a tag matching `oci.immutable_tags`
  that points elsewhere is 409 `DENIED`. A manifest with a `subject` is
  answered with `OCI-Subject`; the subject need not exist (a signature
  may come first). The manifest's annotations are kept with its row
  (`oci_manifests.annotations`) for the referrers API, unless they are
  over 16 KiB as JSON: then the referrers API lists the manifest without
  them (the manifest keeps them). A push is audited
  as `hosted_publish`, or `hosted_overwrite` when it moved a tag (with
  the previous digest), and counted in `stowhouse_hosted_uploads_total`
  with the blob uploads.
- **Deletes** need `delete` on the image. `DELETE <image>/manifests/<tag>`
  untags; `DELETE <image>/manifests/<digest>` deletes the manifest, its
  references and every tag on it; `DELETE <image>/blobs/<digest>` unlinks
  a blob (202 each). Content a manifest of the image still references (a
  blob of an image, an index's child) and an immutable tag are refused
  with 409 `DENIED`, naming the referencing manifest. The delete locks
  the row `FOR UPDATE` before it looks for references, against the put's
  `FOR SHARE`, so a racing push either sees the deletion
  (`MANIFEST_BLOB_UNKNOWN`, or a 409 asking to retry when it re-pushes
  the deleted manifest) or is seen by it. A manifest's referrers outlive
  it. Deletes are audited as `hosted_delete`.
- **Referrers API.** `GET <image>/referrers/<digest>` answers an image
  index of the image's manifests whose subject is the digest, with their
  media type, size, artifact type and annotations, optionally filtered by
  `artifactType` (`OCI-Filters-Applied: artifactType`). Anyone who may
  push to the image can add referrers, so the listing is paged: at most
  1 000 descriptors and about 4 MiB of them a page (at least one), each
  page with more after it carrying `Link: <...?last=<digest>>;
  rel="next"`, the spec's paging, whose opaque URL carries the last
  digest listed and the filter. A digest without referrers lists none
  (200). Like tag listings, referrers
  are not filtered by policy; pulling a refused one is refused. M4
  (signatures, attestations, SBOMs) reads this.
- **Conformance.** The distribution-spec conformance suite is pinned in
  `test/conformance`, a module of its own so that ginkgo, gomega and
  reggie stay out of stowhouse's `go.mod`, at the commit of spec release
  v1.1.1. `make e2e` (and `make oci-conformance` alone) builds it and runs
  pull, push, content discovery and content management against a booted
  server; no case is skipped because stowhouse is sha256-only (the suite
  pushes sha256 content), and the four the suite skips by its own design
  are listed in `test/e2e/oci_conformance_test.go`. The amendment "The
  redesigned conformance suite" below replaces this suite.
- **Policy at publish** (ADR 0024). A manifest push is judged by the
  repository's publish-stage rules before anything is stored, as
  `oci:<image>@<digest>` with the manifest digest as the artifact digest:
  the digest, not the tag, because a tag moves and pulls are judged by
  digest too. Blobs are not judged: alone they carry no package identity,
  and an image is reachable only through a manifest. A refusal is 403
  `DENIED` naming the rule, audited as `hosted_refuse` and counted as
  `refused`; it stores no manifest, row, reference or tag, so the blobs
  the client uploaded stay linked to the image but unreferenced, for a
  delete or garbage collection. In policy dry run the push is stored and
  its `hosted_publish` event carries `dry_run_findings` and
  `policy_reason`, as the other hosted formats' do.

## Consequences

- Images are addressed as `<host>/<repo>/<image>`. Moving a repository
  between stowhouse repositories changes its references, as it does in
  Artifactory; a group (M3-OCI-4) gives one stable name over several.
- `/v2/` belongs to stowhouse's OCI router on every node, whether or not
  an oci repository is configured.
- A deployment behind a path-prefixed reverse proxy cannot serve OCI
  clients until it gives stowhouse the root of a host.
- Blobs are not policy-gated on their own. A client that already knows a
  blob's digest and may read the image can fetch it even when every
  manifest referencing it is refused; the content is reachable only to a
  principal that may read the image anyway.
- Storing content per image means the same layer pushed to two images is
  linked twice (one row each) but stored once.
- A chunked upload (several `PATCH`es) costs a second read of its chunks
  at the final `PUT`, and its chunks stay in the blob store until garbage
  collection; streamed and monolithic uploads cost one pass.
- A failed final `PUT` (a wrong digest, a store error) has consumed the
  session; the client starts the blob again, as docker and crane do.

## Amendment: the redesigned conformance suite (OCI-C1, 2026-12-15)

OCI replaced the ginkgo conformance suite in April 2026 with a program
configured by `oci-conformance.yaml`. It adds out-of-order chunks, blob
ranges, nested indexes, invalid input and sha512 data, and reports every
failure instead of the first.

- **The pin.** `test/conformance` pins the program's `main` package with
  a `tool` line in its `go.mod` (main of opencontainers/distribution-spec
  at 2026-08-31; the spec has no release after v1.1.1). The module has no
  code. `make vuln` scans it with the `tool` pattern.
- **The runs.** `runOCIConformance` writes the configuration for the
  hosted and the group run: `version: "1.1"`, `tls: disabled`, `repo1`,
  `repo2`, `resultsDir`, and `apis.blobs.uploadCancel: true`, since
  stowhouse cancels a session on `DELETE` (and, since the amendment
  below, `apis.manifests.tagParam: true`). The program exits 1 on a `FAIL`
  or an `Error`, but 0 when it cannot load its configuration, so the test
  reads `results.yaml` and `junit.xml`. Every result that is not a pass is
  listed with its reason in `test/e2e/oci_conformance_test.go`, and an
  unlisted one fails the run. CI keeps `results.yaml`, `junit.xml` and
  `report.html`.
- **stowhouse stays sha256-only.** The spec's main branch adds the
  `digest-algorithm` parameter to an upload `POST`. The runs set
  `data.sha512: false`. A `POST` with `digest-algorithm=sha512` opens a
  session (202) as any `POST` does, and its final `PUT` with a `sha512:`
  digest is 400 `UNSUPPORTED`, as is any digest of another algorithm
  (`internal/format/oci/name.go`). That is what the main branch asks of a
  registry that does not support the algorithm. Answering the `POST`
  itself with 400 is allowed too, but stowhouse does not need to.
- **Manifests must reference held blobs.** The runs set
  `data.nondistributable: false`. The suite pushes an image whose
  non-distributable layers are never uploaded, and stowhouse refuses it
  with `MANIFEST_BLOB_UNKNOWN`, as "Storage model" above says. The spec
  allows that refusal, and image-spec 1.1 deprecates those layers.
- **The weekly job adds a report-only run** at `version: dev`, the spec's
  main branch, so that its next release is no surprise. The main branch
  already makes `Docker-Content-Digest` on a blob `GET` and
  `Content-Length` on a `HEAD` a MUST. That run never fails the job.
- The new suite found that a group of hosted members answered 404 to the
  referrers of a name no member holds. ADR 0041's amendment fixes it.

## Amendment: the tag parameter of a push by digest (2026-12-17)

The spec's main branch lets a client name tags on a push by digest,
`PUT <image>/manifests/<digest>?tag=<tag>&tag=<tag>`, and has the registry
answer with `OCI-Tag` naming each tag it set. A client that sees no
`OCI-Tag` pushes each tag itself. It saves a request per tag, and is the
only way to tag a manifest whose digest is not the registry's default
algorithm. The spec has no release with it (v1.1.1 is the latest), so the
text may still change; this follows the main branch as the pinned
conformance suite (2026-08-31) tests it, and nothing in v1.1 forbids it.

- **What a push with `tag` does.** The manifest is checked, judged by
  publish-stage policy and stored exactly as without the parameter, and
  each named tag is pointed at it in the same transaction as the
  manifest's row (`OCIManifestPut.Tags`). A put locks its tag rows in
  byte order, whichever field names them, and a delete of a manifest
  locks the tags pointing at it in that order before it deletes them, so
  a push moving several tags and a delete of the manifest they were on
  wait for each other instead of deadlocking. The delete locks the
  repository's usage row before those tags, as a put of a new manifest
  holds it before it sets a tag. A put that finds its tag's row and then,
  having waited for such a delete, finds it gone sets the tag again
  (four tries, then a 409 asking to retry). The
  answer is the 201 of a push by digest plus one `OCI-Tag` header per tag,
  in the order given, a repeated tag once.
- **All or nothing.** A value that is not a tag is 400 `MANIFEST_INVALID`,
  and so is a query that does not parse (a bad escape, a semicolon) on a
  push by digest, since a tag it hid would silently not be set.
  A tag matching `oci.immutable_tags` that points at another manifest is
  409 `DENIED` and refuses the push whole: no manifest row, and no other
  tag set or moved. So a client never has to work out which of its tags
  took.
- **At most 64 tags a push** (`MaxPushTags`), 400 `MANIFEST_INVALID` past
  that. They are set in one transaction, so the bound is on a request,
  like the 4 MiB of a manifest, not on what a repository may hold (ADR
  0008). The spec text was not available to check for a number of its own.
- **Only on a push by digest.** On a push by tag the parameter is ignored
  as any unknown parameter is and no `OCI-Tag` is sent, so a client falls
  back to pushing its tags.
- **Audit and evidence.** The push is one event, `hosted_publish`, or
  `hosted_overwrite` when it moved a tag, with `tags` and, for the moved
  ones, `previous_tags` (`<tag>=<digest it was at>`). A legacy cosign tag
  (`sha256-<hex>.sig`) among them records the signature as a push by that
  tag does; the manifest's layers are read once however many such tags
  there are, and a push is recorded for at most four subjects.
- **Groups and proxies.** A group forwards the push with its query to its
  writable member and the member's `OCI-Tag` headers back (ADR 0041). A
  proxy takes no pushes.
- **Conformance.** The hosted and group runs set
  `apis.manifests.tagParam: true`, which the suite leaves off at 1.1, so
  "Manifest put with tag params" and the "Tag Param" data must pass. "Tag
  Param sha512" stays disabled with `data.sha512: false`.
- stowhouse stays sha256-only, so the parameter adds convenience here and
  no new content.

## Amendment: ranged reads (2026-12-17)

"Ranges keep the integrity check" above made a range cost a read of the
whole blob. A client resuming a multi-gigabyte layer near its end, or
fetching a few bytes of one, paid for all of it in store I/O and, on S3,
in bytes transferred out of the object store. This amendment replaces
that decision.

- **The blob store reads ranges.** `blob.RangeGetter` is an optional
  interface with one method, `GetRange(ctx, digest, offset, length)`,
  implemented by both stores: the filesystem store reads the file from
  the offset, and the S3 store sends `GetObject` with a `Range` header
  (signed, like every header it sends). It is a separate interface rather
  than a method of `blob.Store` so that a wrapper of a store that does
  not forward it gets the old behaviour, not a broken one.
- **A range is not checked against the digest.** SHA-256 covers the whole
  blob and cannot be checked from part of it, so the reader `GetRange`
  returns does no digest check. This is the cost named when the decision
  was deferred, now accepted. What remains:
  - The client checks. A client resuming a layer verifies the digest of
    the bytes it assembled, as docker, containerd and crane do, so
    corrupt stored content is refused by the client where the whole read
    refused it in the registry.
  - A whole read (no `Range`, or a `Range` the registry does not honour)
    is checked as before, and so is every read stowhouse makes for
    itself (scans, replication, bundles, manifests).
  - The size is checked. `GetRange` reports the blob's size in the
    store, and the handler refuses a range (500, nothing sent) when it
    is not the size the response headers were computed from. A hosted
    repository also refuses a range (500) when the store's size is not
    the size the blob's link was stored with (ADR 0044), since the
    store's own size cannot tell a truncated blob from a sound one; a
    link not measured yet has no size to compare. A cross-repository
    mount of such a blob is not made (the client gets an upload session,
    and a warning is logged): the new link would otherwise record the
    store's size and hide the damage. For the same reason the final
    `PUT` of an upload whose one chunk already is the blob, which links
    it from the store's size without reading it, fails (500) when that
    is not the size uploaded: the S3 store leaves an existing object in
    place when the same digest is put again. A proxy repository
    compares with the size the artifact was indexed with, on the ranged
    read and on its whole-read fallback alike. The reader
    yields exactly the bytes asked for or fails with an unexpected end;
    a truncated blob is never passed off as a complete range.
- **The S3 store checks the answer.** It accepts a 206 only when
  `Content-Range` names the range it asked for (the unit in any case). A range that runs past
  the object, or a 416, is `blob.ErrInvalidRange`. A 200 means the
  object store ignored `Range`, which RFC 9110 allows: the store then
  discards what precedes the range and stops after it, so the request
  still succeeds, at the old cost. Transient failures are retried as for
  `GetObject` (ADR 0028).
- **Hosted and proxy repositories use it** for a blob `GET` with a
  `Range` they honour. A store without `GetRange` is read whole through
  the discarding reader, which keeps the check. A proxy repository opens
  the artifact as before (which fetches and stores it on a miss), closes
  that whole-blob reader unread, then reads the range from the store, or
  opens the blob whole again when the store has no `GetRange`. A
  blob that is not the size it was indexed with is a 500 with nothing
  sent, either way. If the ranged read fails for another reason, it logs a warning,
  opens the blob whole again and serves the range from that checked read. The first range of a blob the
  proxy does not hold still fetches the whole blob from the upstream.
- **Not changed:** which `Range` forms are honoured (one range,
  `bytes=N-` or `bytes=N-M`), `If-Range`, 416, and manifests, which have
  no ranges. Other formats do not serve ranges from the blob store yet.

## Amendment: damaged blobs behind uploads, ranges and mounts (2026-12-19)

The ranged-reads amendment left three gaps (issue #279). They are closed
as follows; where this text and that amendment differ, this one holds.

- **The trade-off of an unchecked range is confirmed** for a blob whose
  link has a size. A range is read from the store as a range and checked
  against the link's size, not the digest. A blob damaged without a
  change of size is therefore served on a range and refused by the client
  that assembles the layer; a whole read is cut off by stowhouse as
  before. Checking the digest for every range would cost a read of the
  whole blob per range, which is what ranged reads removed; checking it
  once per process would still delay the first byte of a resumed download
  by a read of the whole blob.
- **A link with no size gets the check.** A link not measured yet (size
  0: written before sizes were recorded, until the usage reconcile job
  measures it, ADR 0044) has nothing to compare, so its range is served
  from a read of the whole blob, which checks the digest: a damaged
  blob's range is cut off before its last bytes, as a whole read is. This
  costs a read of the whole blob for each range of such a link, and stops
  when the link is measured.
- **A mount from a link with no size reads the blob first.** The mount's
  link is stored with the store's size, which a range read then trusts,
  so the blob is read whole and its digest checked before the link is
  made. A blob that fails the check is not mounted: the client gets an
  upload session and a warning is logged, as for a source link whose
  size is not the store's. A source link with a size mounts without a
  read, as before.
- **An upload repairs an object of the wrong size in S3.** The S3 store's
  `Put` used to leave any object already stored under the digest in
  place. It now replaces one whose size is not the size of the content it
  has just hashed to that digest: content addressed by a digest has one
  size, so such an object is damaged, and the `HeadObject` that finds it
  also gives its size, at no further request. A push of a truncated
  blob's digest therefore succeeds and repairs it for every repository
  that links it, whichever upload flow the client uses; the final `PUT`
  of a one-chunk upload still fails when the store's size is not the size
  uploaded, which now means the blob was damaged after its chunk was put
  (or a store other than the two shipped kept a damaged one). An object
  of the right size is not uploaded again, so an upload does not repair
  damage that kept the size: that is found by a whole read and repaired
  by replacing the object, or by a writer that asks for it
  (`blob.WithRewrite`, which the proxy uses for a corrupt tag). Writing
  every verified upload over the stored object was rejected for its
  cost: each push of a layer the store already holds (the same base
  layer under another image name) would upload it to S3 again.
- The filesystem store is unchanged: its `Put` renames the new content
  over the old.
