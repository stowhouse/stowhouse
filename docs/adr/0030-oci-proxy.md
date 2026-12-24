# 0030 OCI proxy of Docker Hub and ghcr

Date: 2026-11-26
Status: Accepted. Extended by ADR 0126 (a stored blob can be answered with a
redirect to the object store). Extended by ADR 0079: `/v2/_catalog`, and credentials for
Amazon ECR, Google Artifact Registry and Azure ACR.

## Context

ADR 0021 made stowhouse an OCI registry for hosted content. Most images a
build pulls are not its own: they come from Docker Hub, ghcr.io and other
public registries, which have outages, rate limits (Docker Hub's anonymous
pull limit is per IP and low) and no policy of their own. M3-OCI-3 adds
`type: proxy` for oci, so `docker pull`, crane, helm and the other clients
go through stowhouse to those registries, under the caching and policy
rules every other proxy has.

A registry differs from the package formats stowhouse already proxies in
three ways that shape the design:

- Content is addressed by digest, and a tag is a movable pointer. A pull
  is a manifest by tag (or digest), then, for an index, a child manifest by
  digest per platform, then blobs by digest.
- Docker Hub and ghcr.io answer every anonymous request with a bearer
  challenge (ADR 0022), and Docker Hub redirects blob downloads to a CDN.
- An OCI registry reports no publish time it vouches for. The image
  config's `created` field is written by whoever built the image and can
  claim any date, so it cannot feed `min-age`.

## Decision

- **Manifests by tag are metadata documents.** A tag is fetched with
  `upstream.Document` under `metadata_ttl`, revalidated after it, served
  stale within `max_stale` when the upstream is down or its breaker is
  open, and an upstream 404 is cached for `negative_ttl`: the semantics of
  every other proxy's metadata. Its digest is the SHA-256 of the bytes
  stowhouse received, not a header the upstream sent.
- **Manifests by digest and blobs are immutable artifacts.** They are
  fetched once with `upstream.Artifact`, with the requested digest as
  `Expect`, stored by content and served from the store from then on
  without asking the upstream. Bytes that do not match the digest are
  never indexed or served: the client gets 502, the refusal is audited
  under the built-in rule `oci-digest` (reserved like `cargo-checksum`)
  and counted in `stowhouse_integrity_failures_total`. A manifest fetched
  by tag is indexed under its digest as well, so the pull's next request,
  the same manifest by digest, is answered from the store.
- **Every manifest request upstream asks for all four media types**
  (`Accept`: OCI index, Docker manifest list, OCI image manifest, Docker
  v2 manifest), indexes first, so an upstream serves its index or manifest
  list when it has one. The proxy caches one representation per tag and
  serves it as stored, as a hosted repository does (ADR 0021); it does not
  emulate the downgrade some registries offer clients that accept only a
  single-platform manifest, since every client stowhouse supports accepts
  indexes. A manifest's media type is read from its body (a body without
  `mediaType` is an OCI type, since Docker's types require the member), so
  an upstream's generic `Content-Type` does not matter. Schema 1 manifests
  are refused (502), as ADR 0021 refuses them at push.
- **`min-age` reads the first time stowhouse saw the digest upstream**
  (owner decision, recorded in ADR 0021), meaning the first time it
  fetched the digest's bytes from the upstream and verified them. That
  time is the `CreatedAt` of the manifest's artifact index entry, which is
  written only for bytes fetched for that key (a tag's document through
  `upstream.Client.IndexDocument`, a digest through `upstream.Artifact`):
  `PutArtifact` keeps an existing entry's `CreatedAt`, so every replica,
  and every later fetch, keeps the first time. A tag moved to new content
  starts a new clock for the new digest only. The first pull of a new
  image through a repository with `min-age` is therefore refused for the
  configured age; that is the rule's purpose. No migration is needed.
- **Nothing is recorded for a digest that was not fetched.** An artifact
  index entry always means "these bytes were fetched from this upstream
  for this image and verified". `upstream.Artifact` serves an indexed key
  from the shared blob store without asking the upstream, so an entry for
  a digest that was only named (say, listed by an index) would serve
  whatever the blob store holds under it, another repository's private
  manifest included. An earlier draft recorded index children that way;
  it was a disclosure and a `min-age` bypass, and it is gone.
- **Platform manifests count from their index, by digest only.** A client
  pulls an index, then its children by digest; a child first fetched
  after its index came of age must not wait again. When an index passes
  policy and is served, a link from each child to the first index
  served listing it is recorded (never for an index policy refuses, so
  children are not dated by an index no client received) (`upstream.Client.Link`, in the document
  cache under `via/<image>@<child>`, never in the artifact index). A
  manifest requested **by digest** counts from the earlier of its own
  first fetch and its linked index's first fetch. A manifest requested
  **by tag** counts from its own first fetch only, so an upstream cannot
  list a manifest in a decoy index, let it age unfetched and then move a
  tag to it (tested). What remains: a client that pins such a manifest by
  digest gets the index's age, since stowhouse cannot tell a pinned pull
  from the index flow; the content was published in an index that long.
- **A refused fetch still starts the clock.** The first fetch of a
  manifest from the upstream records its first-seen time whether or not
  policy then refuses it: a by-digest (or by-tag) pull of a manifest
  `min-age` blocks today dates that manifest from today, so it is served
  once it is old enough without another pull having to come first.
- **Policy judges manifests by digest only**, `oci:<image>@<digest>`, as
  for hosted content; blobs are served without an evaluation, and tag
  listings and referrers are not filtered (ADR 0021). OSV has no OCI data,
  so `osv-malicious` is refused at validation; `min-age` (and later
  attestation and scanner rules) are what applies to images.
- **Docker Hub's `library/` prefix.** When the upstream URL's host is
  Docker Hub's registry API (`registry-1.docker.io`, `index.docker.io`,
  `registry.hub.docker.com`), a one-component image name gets `library/`,
  as Docker clients add it for official images: `<host>/<repo>/alpine` and
  `<host>/<repo>/library/alpine` are the same image, fetched, cached and
  judged once, under the coordinates `oci:library/alpine@<digest>`. The
  rule is tied to the host rather than to a setting because it is Docker
  Hub's naming convention and nobody else's.
- **The bearer scope goes up front.** Each upstream request names its
  scope (`repository:<name>:pull`) to the upstream client as a hint
  (`DocumentRequest.Scope`, `ArtifactRequest.Scope`). A token that has
  succeeded for that scope is sent with the first request in a directory
  that has not met a 401 yet, so the blobs of an image do not each start
  with the 401 its manifests already answered. A wrong hint costs that 401
  and nothing else. This is the follow-up ADR 0022 anticipated.
- **Rate limits open the breaker until the upstream's Retry-After.** A 429
  or 503 with `Retry-After` (seconds or an HTTP date) opens the circuit
  breaker at once, until that time, capped at one hour, or `open_for`,
  whichever is later; no request goes upstream meanwhile, and cached
  documents are served stale. A 429 without the header counts as one
  failure, as before. This applies to every proxy format, since it is in
  the upstream client. The client is answered 429 `TOOMANYREQUESTS` for
  the rate-limited request when nothing is cached, and 503 while the
  breaker holds requests back.
- **Upstream refusals are 502.** An upstream 401 or 403 that survives the
  challenge flow (a private image without credentials, or a name that
  does not exist: Docker Hub answers both the same way) is 502 `DENIED`
  with a message saying so. It is not served stale (ADR 0022), and it is
  remembered per path in each process for 30 seconds, so clients retrying
  a private or missing image do not spend the upstream's rate limit.
- **Tag listings and referrers come from the upstream.** `tags/list`
  reads the upstream's listing in pages of 1000 (`n=1000`, `last` the
  previous page's last tag, each page a document under `metadata_ttl`)
  until it has one tag more than the client asked for (at most 10 000), a
  page is empty or 20 pages are read, so an upstream that caps its page
  size or ignores `n` still gives a complete answer. Tags outside the
  spec's grammar are dropped; when one is a page's last tag, paging stops
  there, since it is never sent upstream as `last`; the image is named as the
  client did; a `Link` to the next page is added when there are more. A
  client's `last` must be a valid tag (at most 128 bytes), so it cannot
  create cache rows or upstream requests of its choosing. The referrers API is the
  upstream's, with the `artifactType` filter applied by stowhouse (and
  announced in `OCI-Filters-Applied`); an upstream without the API
  answers 404, which is passed on, and the client falls back to the tag
  schema (`sha256-<hex>` tags), which goes through the tag path above.
- **Read-only.** Pushes are refused with 405 `UNSUPPORTED`; images are
  pushed to a hosted repository (and a group, M3-OCI-4, gives one name
  over both).
- **Blob visibility follows the upstream.** A cached blob is indexed per
  image, so a blob cached for one image is not served under another
  without asking the upstream for that image, which decides whether the
  caller may have it. The bytes are stored once.
- **Real clients.** The offline e2e test pulls a two-platform image with
  crane (pinned in the `Makefile`, installed with `go install`) through a
  proxy of a fake registry with a bearer realm and a blob redirect
  (`internal/testutil/fakeupstream`), and checks the pulled digests, the
  tag listing, stale serving with the registry down, and a `min-age`
  refusal. The weekly online job pulls `alpine` from Docker Hub by its
  short name and an image from ghcr.io; it needs `registry-1.docker.io`,
  `auth.docker.io`, `production.cloudflare.docker.com`, `ghcr.io` and
  `pkg-containers.githubusercontent.com` on the egress allowlist.
- **No new dependency.**

## Consequences

- A build that pulled an image an hour ago keeps pulling it while Docker
  Hub is down or rate-limiting, and repeated pulls cost one revalidation
  per `metadata_ttl` per tag instead of a pull each.
- A revalidation was a conditional GET of the tag's manifest, which
  Docker Hub may count against the pull limit. The amendment below
  replaces it with a `HEAD`.
- The first pull of an image through a `min-age` repository is refused,
  and the clock starts then, not at the image's publication: an image
  first pulled a month after its release still waits the full age. That
  errs on the side of caution; the alternative, trusting `created`, lets
  any image author skip the rule.
- `HEAD` of a blob that is not cached downloads and caches it, so the
  answer can carry a verified size. Clients `HEAD` blobs mostly when
  pushing, which a proxy refuses.
- The upstream `timeout` bounds a whole blob download; an oci proxy needs
  one that fits its largest layer (the examples use 10 minutes).

## Amendment: referrers of a subject the upstream does not hold (2026-12-17)

The proxy fetches and judges the subject before it lists its referrers,
and a subject the upstream does not hold was answered 404
`MANIFEST_UNKNOWN` without the upstream's referrers API being asked. Spec
v1.1 says a registry that supports the referrers API MUST NOT answer it
404: a subject that does not exist lists none (200, an empty image index).
The conformance runs through a proxy (OCI-C2) found it.

- **An unknown subject lists none when the upstream has the API.** When
  the upstream answers 404 for the subject's manifest, the proxy answers
  200 with an empty image index if the upstream has the referrers API,
  and the 404 `MANIFEST_UNKNOWN` it always gave if it has not, so a proxy
  supports the API exactly when its upstream does and a client of an
  upstream without it still falls back to the tag schema.
- **The upstream is asked once per image, not per digest.** Whether it
  has the API is read from its answer to the referrers of one fixed
  subject, the digest of no bytes: an image index means it has, 404 (or a
  200 that is not an image index) that it has not. So a client cannot
  create upstream referrers requests with digests of its choosing, as
  with `last` in a tag listing.
- **A 200 to the probe is remembered in memory, not in the document
  cache.** A registry with the API answers 200 for any image name, one
  that does not exist included, and a cached document that was found is
  never swept (only remembered 404s are). Kept as a document, the probe
  would let anyone who may read the repository add a row for every image
  name they make up. Each process therefore remembers the answer per
  image for one hour, for at most 1024 images (expired entries go first,
  then any, which costs a probe later), and the probe is fetched as a
  document that is not stored (`upstream.DocumentRequest.NoStore`): its
  200 is read from memory and writes neither a row nor a blob. Dropping
  the row after reading it would not do: a fetch outlives a client that
  disconnects, and would write the row with no request left to drop it.
  A 404 stays a remembered 404 like any other, for `negative_ttl`, and
  is swept. Each replica probes for
  itself, and a registry that gains or loses the API is seen within the
  hour.
- **The upstream's listing for such a subject is not passed on.** A
  registry may hold referrers of a manifest it does not hold. The proxy
  lists referrers only after policy judged their subject, and nothing can
  judge a subject that was not fetched, so the answer is always empty.
  The referrers show once the upstream holds the subject.
- Every other failure is unchanged: an upstream that refuses access (401
  or 403, which Docker Hub also answers for an image that does not exist)
  is 502 `DENIED`, an unreachable one 502 or 503, and the referrers of a
  subject policy refuses 403 `DENIED`.
- On a group's read the empty index carries an internal header saying
  the subject is unknown, so the group can tell it from the listing of a
  member that holds the subject; ADR 0041's amendment of the same day
  says what the group does with it.

## Amendment: tags are revalidated with HEAD (2026-12-17)

Docker Hub counts a manifest `GET` against the pull limit, a conditional
one included, and does not count a `HEAD`. A proxy that revalidates every
cached tag once per `metadata_ttl` with a `GET` therefore spends quota on
tags that have not moved, which is nearly all of them.

- **A cached tag is revalidated with a `HEAD`.** The request is the one
  the `GET` would be (same URL, `Accept`, validators, bearer flow, scope
  hint, breaker and timeout). When the answer is 200 and its
  `Docker-Content-Digest` is the SHA-256 of the cached bytes, or the
  answer is 304, the cached manifest is confirmed for another
  `metadata_ttl`, exactly as a 304 to the `GET` confirmed it. No `GET` is
  sent.
- **Anything else that is not an outage is followed by the conditional
  `GET`**, which decides as before: a different digest (the tag moved),
  no header or one that is not a canonical `sha256:` digest, a 404, a
  401 or 403, a 405 or 501 from an upstream without `HEAD`. A 501 to a
  `HEAD` is not a breaker failure, so such an upstream is not mistaken
  for one that is down. A `HEAD` that fails without being an outage (a
  redirect or a token realm stowhouse refuses) is followed by the `GET`
  too, which may not meet the same obstacle.
- **The `HEAD` and its `GET` are one request to the breaker.** The last
  request sent decides the outcome: an inconclusive `HEAD` neither
  clears the failure count nor closes a half-open breaker, so an
  upstream whose `GET`s fail behind a working `HEAD` still opens it at
  `failure_threshold`.
- **A token refused on a `HEAD` is not held against the realm.** An
  upstream that answers a `HEAD` 401 even with a fresh token does not
  evict the token or start the 30-second refusal window (ADR 0022); the
  `GET` that follows authenticates and decides whether the token is
  good.
  A `HEAD` refused with a token stowhouse already held does not ask
  the realm for another, and a token fetched for a `HEAD` that both the
  `HEAD` and its `GET` refuse starts the refusal window as if the `GET`
  had fetched it.
  The same holds when the `HEAD` carrying the new token says nothing
  about it at all, and
  when the `GET` sends that token unasked because the image's scope was
  already known: its refusal starts the window without the realm being
  asked for another token first. A request the upstream accepts with the
  token ends that state, whether it was the challenge's retry or sent the
  token unasked; a success with an older token does not, and once a token
  has been accepted nothing marks it unproven again while it is cached, so
  a `HEAD` that was still in flight cannot take the acceptance back.
- **Only a `HEAD` the upstream answered itself says anything about
  credentials.** A 2xx or a 304 is the upstream answering the request that
  carried them. A 405 or 501 is an upstream without the method, and a 403,
  404 or 503 may come from a proxy or middleware ahead of the
  authenticator that never read the `Authorization` header, so none of
  them proves a token, and none records Basic as working for the path (ADR
  0022) — a `HEAD` answered 405 after the Basic retry must not send Basic
  unasked into the `GET` that follows, where a bearer challenge is
  waiting. A redirect stowhouse refuses says nothing either.
- **The fetch's deadline is an outage.** Running out of the upstream
  `timeout` while the `HEAD` waits for a token is answered like a
  timed-out request: stale within `max_stale`, one breaker failure.
- **A cached tag whose stored bytes fail their digest is fetched
  again.** A `HEAD` naming the cached digest would otherwise confirm
  an unreadable copy for ever, where a `GET` from an upstream without
  validators used to rewrite it. The proxy forgets the tag's document
  when reading it reports a digest mismatch and fetches it once more.
  That fetch asks the blob store to write the bytes even though it
  holds a blob of that digest (`blob.WithRewrite`): the S3 store skips
  the upload of content it already has, which would leave the corrupt
  object in place. Readers of one tag share one repair in a process, and
  the repair reads the tag again before it forgets anything, so a reader
  that saw the corrupt copy just before another's repair finished does
  not delete the repaired document.
  The repair runs detached from the request that started it, bounded
  by twice the upstream `timeout` (its first read revalidates a copy
  past `metadata_ttl`, and the fetch after forgetting is the second
  upstream request) plus a minute for reading the cached copy and
  deleting its document, and a panic in it is an error for its readers
  rather than the end of the process. The handler behind the
  attestation source repairs the same way.
- **An outage answers as before.** A transport error, a 5xx other than
  that 501, or a 429 to the `HEAD` serves the cached manifest stale
  within `max_stale` and counts with the breaker (a `Retry-After` opens
  it); the `GET` is not tried.
- **The header confirms, it never identifies.** A tag's digest is still
  the SHA-256 of bytes stowhouse received. The upstream's header is only
  compared with the digest of the copy already cached, so an upstream
  that lies in it can do what one lying with a 304 could already do:
  keep a tag on content it served before, for as long as it keeps
  lying. It cannot introduce content.
- **The first fetch of a tag, and the fetch after it moved, are `GET`s.**
  Manifests by digest and blobs are never revalidated, so nothing
  changes for them. Tag listings and referrers keep the conditional
  `GET`: registries send no digest header for them, and Docker Hub's
  limit counts manifests only.
- **In the upstream client, per request.** `DocumentRequest.DigestHeader`
  names the header; only the OCI proxy's tag fetch sets it. Other formats
  are unaffected.

Consequences:

- An unchanged tag costs no Docker Hub pull quota however often it is
  revalidated. A moved tag costs one `HEAD` more than before.
- `stowhouse_upstream_requests_total` counts the `HEAD` like any other
  metadata request, and the cache result is `revalidated`.
- An upstream whose `HEAD` never carries the header costs two requests
  per revalidation instead of one. The registries the proxy is tested
  against (Docker Hub, ghcr.io) send it, as the distribution spec
  recommends.

## Amendment: Docker Hub's blob CDN is a default artifact host (2026-12-18)

Context: the weekly online job failed on `TestOCIProxyOnline/dockerhub`. The
manifest came through and every blob `GET` was answered 502 `UNKNOWN:
upstream pointed at a URL stowhouse does not fetch from`. Docker Hub answers
a blob request with a 307, and the `Location` is now on
`production.cloudfront.docker.com`; it was `production.cloudflare.docker.com`
when the e2e test and the documentation were written. A redirect for an
artifact may only go to the upstream's origin or to an https host in
`upstream.artifact_hosts` (ADR 0022), so the redirect was refused
before any request went to the new host. The guard worked as designed; the
host list that the test and the docs told the operator to write by hand had
gone stale. Docker Hub moves its blob CDN without notice, and the request
host is not something an operator can see in a client error.

Decision:

- **A default, as for PyPI and Cargo.** An oci proxy whose upstream URL is on
  one of Docker Hub's registry hosts (`registry-1.docker.io`,
  `index.docker.io`, `registry.hub.docker.com`, the same set that gets the
  `library/` prefix) and that omits `artifact_hosts` gets
  `production.cloudfront.docker.com` and `production.cloudflare.docker.com`.
  An explicit list, including an empty one, is used as written, so the
  default is additive and no existing configuration changes meaning.
- **The rule itself is unchanged.** A redirect target is still held to the
  allowlist, hop by hop: https on port 443 and a listed host, never an https
  to http hop, never an address that is not a listed name. The alternative
  of accepting any public https host after DNS resolution was rejected: it
  would be a denylist of private ranges applied at dial time, which the
  URL guard rejects by design (an allowlist, never a denylist), it is open to a rebinding race between the check and the
  dial, and it would let a hostile registry steer fetches to any public host.
- **Credentials stay on the origin.** The upstream client drops
  `Authorization` on a redirect that leaves the upstream's origin, so the
  bearer token Docker Hub issued is not sent to the CDN (the presigned URL
  carries its own signature). This is unchanged and has its own test.

Consequences:

- A new Docker Hub proxy needs no `artifact_hosts`; `token_realm_hosts:
  [auth.docker.io]` is still set by the operator, because a token realm
  receives credentials and is never defaulted.
- A configuration that lists only the old host keeps failing the same way
  until it adds the new one or drops the key. The documentation and the e2e
  test now show the key omitted.
- If Docker Hub moves its CDN again, the next default is a one-line change
  here; an operator can add the host at once with `artifact_hosts`.

## Amendment: a repair forgets only the copy it read (2026-12-19)

Context: the repair of a cached tag whose stored bytes fail their digest
(the amendment "tags are revalidated with HEAD") read the tag again and then
deleted its document by key. The repair is coalesced per handler, and three
writers of the same document pass through no such group: the handler behind
the repository's attestation source, which repairs on the same upstream
client; an ordinary request refreshing the tag; and another replica. A
document one of them stored between the repair's read and its delete was
deleted with the corrupt one. The repair then fetched the tag once more,
and if that fetch failed, the valid copy was missing as the stale fallback.
Separately, the fetch after the delete could be one another request had
already started, which the repair's read joined: that fetch did not ask the
blob store to rewrite, so on S3 the corrupt object stayed until the next
request repaired it with a second `GET`. No wrong content was served in
either case.

- **The delete is conditional on the copy read.** The metadata store has
  `DeleteDocumentIf`: it removes a document only if every stored field
  (validators, content type, fetch time to the microsecond, digest, size,
  the not-found mark) is what the caller read, in one statement. Every
  write of a document sets its fetch time, so a document written since
  differs even when its content is the same. `upstream.Client.ForgetCopy`
  is the client's form of it; `Forget`, the unconditional delete, stays
  for a handler that found a document's content unusable for what it is
  (a Maven checksum that does not parse), where any copy of the key is as
  bad. No schema change: the comparison uses the columns the table has.
- **A document stored since is read, not fetched.** When the conditional
  delete removes nothing, the repair reads the tag again and gets the other
  writer's document from the cache. It is served if its bytes verify.
- **The rewrite belongs to the document, not to the request.**
  `upstream.Client.Rewriting(key)` is held for the whole repair. While it
  is held, every fetch of that document by that client stores its body
  with `blob.WithRewrite`, whoever started it, including one already
  waiting for the upstream. Both handlers of a repository share the
  client, so they share this.
- **A repair forgets up to twice.** What the mark cannot reach leaves the
  tag corrupt after the first fetch: a fetch that was already storing its
  body, a revalidation the upstream answered by confirming the corrupt
  copy, a fetch by another replica. The repair then forgets that copy,
  again only as read, and reads once more. A fetch joined the second time
  began after the first ended, so under the mark. A tag still corrupt
  after two is an error for its readers, as a blob store that corrupts
  whatever is written must be.
- **The bound is unchanged**: twice the upstream `timeout` plus a minute.
  A second forget happens only after a fetch the repair joined or a
  document it found, neither of which it waited a whole timeout for; if
  the time is spent anyway the repair ends with its deadline and the
  tag's next reader starts another.

Consequences:

- A repair whose read joins a fetch another request started costs the
  one `GET` of that fetch. It costs a second only when that fetch was
  already storing its body or was a revalidation, or when another replica
  stored the copy; before, every such request cost a `GET` and left the
  tag corrupt for the next.
- Two documents of one key whose every stored field is equal cannot be
  told apart. That needs two writes of the same content in the same
  microsecond by the clocks of the writers, with an upstream round trip
  between them. The outcome is then the old one: the newer copy is
  deleted and fetched again.
- Measured against Docker Hub (`library/alpine:3.20`, anonymous, the
  `ratelimit-remaining` header of the responses themselves): the first
  fetch of a tag spends one pull, each of three later revalidations is a
  `HEAD` and spends none, and the fetch of a repair spends one.
