# 0041 OCI group repositories

Date: 2026-11-27
Status: Accepted. Extended by ADR 0126: a member's redirect to the object
store is passed on. Extends ADR 0019 to oci, and ADR 0021 and 0030 with
what an oci member answers a group. Amended 2026-12-17: image names are
claimed (see the amendment below, which replaces "Names are not claimed"
and the consequence that a deleted name goes back to the proxies). Extended
by ADR 0079: `/v2/_catalog`.

## Context

ADR 0021 made stowhouse an OCI registry for hosted images and ADR 0030
added oci proxies of Docker Hub, ghcr and other registries. A build that
pulls its own base images and public ones needs both behind one registry
prefix, `<host>/<group>/<image>`, as npm and PyPI builds have had with
groups since ADR 0019. Harbor calls this a proxy cache project, Nexus a
docker group and Artifactory a virtual docker repository.

ADR 0019 already decides most of what a group is: members called in
process, in order, hosted first; a refusal is final; a hosted member's
failure is final; hosted names are never asked of a proxy; writes go to
the writable member; reads are authorized on the group. This ADR decides
what is different for OCI:

- An oci repository is not mounted at `/repository/<name>/` but at
  `/v2/<name>/`, which the distribution spec fixes.
- OCI has no single metadata document per package to merge. A client
  resolves a tag to a manifest, the manifest to more manifests and blobs,
  each by digest, in separate requests, and lists tags and referrers.
- Content is addressed by digest, so the same bytes can come from any
  member; what differs between members is whether they have it and
  whether their policy allows it.
- Pushes are a multi-request protocol (upload sessions, then a manifest)
  whose Locations name the repository.

## Decision

- **Shape.** `type: group` is accepted for `format: oci`, with
  `group.members` (oci hosted and proxy repositories, file or runtime),
  `group.writable_member` and `group.exclusive` as for the other formats.
  The group is served under `/v2/<group>/` like every oci repository; the
  group helpers (`internal/group`) take the mount path as an option, so
  member requests are rewritten to `/v2/<member>/…`, and Locations the
  writable member answers are moved back below `/v2/<group>/`.
- **Image names are the package names.** Everything ADR 0019 decides per
  package name, OCI decides per image name (the path between
  `/v2/<repo>/` and `/manifests/`, `/blobs/`, `/tags/list` or
  `/referrers/`). Reads are authorized on the group with the image name as
  the path, so token path patterns scope images through every member.
- **Manifests and blobs: the first member that has them, in order.** A
  manifest (by tag or digest) or blob request goes to the hosted members
  first, in order, and the first 2xx or 304 is streamed to the client as
  it is written, never buffered, with its `Docker-Content-Digest`. A 404
  asks the next member. When every hosted member misses, the group asks
  them whether they hold the image name at all (`tags/list?n=0`, which a
  hosted repository answers 200 for a name holding any manifest or blob
  link, 404 `NAME_UNKNOWN` otherwise). If one does, the answer is 404 and
  no proxy is asked: a hosted image name is never completed from a public
  registry, so a public image cannot add a tag or digest to an internal
  name. Otherwise the proxies are asked in order. A HEAD answers what a
  GET would, without the body; a range request goes to the member as
  sent.
- **Tags: the union, by image name.** `tags/list` asks the hosted members
  first; if any has the image name, only hosted members contribute, as
  for a packument. The members' listings after the client's `last` are
  merged into one sorted, de-duplicated list, and the group pages it itself
  with `n`, `last` (a tag, as a proxy requires) and a `Link` below its own
  mount. A tag both members have appears once; a pull of it gets the first
  member's manifest, by the rule above, so a listing and a pull agree on
  which member a tag means.
- **Merged listings are exact across pages.** Members list in byte order
  (the spec's order for tags, and the hosted handler's for referrers by
  digest), and each is asked after the client's `last`. A member whose
  answer links a next page bounds the group's page at the last key it
  listed: nothing after it is answered yet, since that member's next page
  may hold keys before another member's, and the page carries a `Link`.
  So a member's later pages are never silently dropped, and junk referrers
  sorted before a real signature cannot hide it from a verifier reading
  through the group. A member that links a next page but lists nothing
  after `last` is not paging and is answered 502 rather than looped on.
- **Referrers: the union, by digest.** `referrers/<digest>` merges the
  members' image indexes, by the same hosted-first rule: descriptors by
  digest, an earlier member's winning, sorted by digest, filtered by
  `artifactType` by the group itself (with `OCI-Filters-Applied`); members
  are asked unfiltered, so the answer does not depend on whether a member
  or its upstream filters. On a group's read, a hosted member answers
  referrers of an image name it does not hold 404 rather than an empty
  index, and an empty tag page after `last` 404 too, so that it does not
  claim every name; a client reading it directly still gets the empty
  answers the spec allows. When no
  member has a listing (every proxy's upstream lacks the API and no hosted
  member has the name) the group answers 404, and clients fall back to the
  tag schema, which goes through the tag rule above.
- **Refusals are final, so no refused-digest list is needed.** For npm and
  PyPI a member lists the versions its policy refused
  (`Stowhouse-Refused-Versions`) because a merged document would otherwise
  advertise them from a later member. An oci group merges no document that
  carries a manifest digest it would then serve from another member: tag
  listings carry names, not digests, and referrers listings carry digests
  that are fetched back through the group, which asks the member that
  listed them first. Every manifest request walks the members in order,
  and a member's 403 (policy, as `DENIED` with the rule) ends it: the
  digest is never served from a later member in that request. A digest
  one member refuses is served by a later one only when every earlier
  member does not have it at all, which is ADR 0019's union of policy in
  member order. Oci members therefore set no refused-digest header.
- **Digest consistency.** Content is checked against its digest by the
  member that serves it (ADR 0021, 0030), and the group relays the member's
  bytes and digest unchanged, so a client always gets the bytes its digest
  names, whichever member had them. A tag can name different digests in
  different members; the group answers the first member's, always.
- **Pushes go to the writable member.** Every request under
  `<image>/blobs/uploads/`, and every `PUT` and `DELETE`, is handed to
  `group.writable_member` unmarked, which authorizes it against itself
  (`write` or `delete` on that member, as ADR 0019 and 0020). The upload
  session, its `Location` and the manifest's `Location` are the member's,
  moved below the group's mount, so `docker push <host>/<group>/app:1`
  lands in the hosted repository and the client keeps talking to the
  group. A cross-repository mount whose `from` is an image of the group
  (`<group>/<image>`) mounts from that image of the writable member, which
  holds what was pushed through the group; the member checks the token's
  read on itself, as for any mount. Without a writable member, writes are
  405 `UNSUPPORTED`. We
  considered refusing pushes to a group outright (Harbor does, for proxy
  cache projects): it is simpler, but it would make OCI the one format
  whose group URL cannot be the only registry URL a build is given, and it
  would differ from ADR 0019 for no security gain, since the member checks
  the token's grant on itself.
- **Auth per member.** As ADR 0019: a read is authorized once, on the
  group, and each member serves it as a read of the group; a proxy member
  uses its own upstream credentials; the writable member authorizes writes
  against itself. Authentication failures keep the spec's error body:
  `/v2/` translates the plain-text refusals of the guards.
- **Policy.** A group has no rules of its own (validation refuses
  `policy`); each member applies its own to the manifests it serves, by
  digest, as ADR 0021 and 0030 say.
- **Caching.** A group caches nothing. A proxy member caches what it
  fetches, under its own `metadata_ttl` and digest rules, whether a client
  reached it directly or through a group. Merged tag and referrers
  listings carry `Cache-Control: no-cache`; a relayed member failure
  carries `no-store`.
- **Exclusive names.** `group.exclusive` patterns are image-name patterns
  in token path syntax (`acme/**` is every image under `acme/`), lowercase,
  as OCI names are. A matching name is never asked of a proxy.
- **Names are not claimed.** ADR 0019's claims (`hosted_names`) cover npm
  and PyPI, whose names are published once and versions after. An oci
  image name exists in a hosted member while it holds any manifest or
  blob link; once every manifest and blob link under it is deleted, the
  name is no longer internal. A name is held from its first blob link,
  not from an open upload session, so the first push of a new name does
  not protect it until a blob lands. Internal namespaces belong in
  `group.exclusive`, which also covers names before their first push.
  Claims for oci names are a follow-up.
- **Garbage collection.** A group stores nothing and holds no blob
  references: no row is written for a group's reads or writes, and the
  writable member records what is pushed, with the blob guard of ADR
  0038, exactly as when it is pushed to directly. GC needs no knowledge of
  groups.

## Consequences

- One registry prefix serves internal and public images: `docker pull
  <host>/<group>/acme/app` and `<host>/<group>/library/alpine` reach the
  hosted and the Docker Hub member, and `docker push <host>/<group>/acme/app`
  publishes to the writable member.
- A public registry cannot add tags or digests to an image name a hosted
  member holds, nor serve a name matching `group.exclusive`.
- A deleted internal image name is served from the proxies again unless
  it matches `group.exclusive`.
- A pull by tag through a group costs one member request per member asked
  until a hit, plus one name probe per hosted member when all of them
  miss; nothing is buffered except tag and referrers listings, under the
  merge limits of ADR 0019.
- A listing page through a group can be shorter than the page size when a
  member has more; it always carries a `Link`, and following the pages
  lists everything.
- A push through the group lands in the writable member, but a pull walks
  the members in order: an earlier hosted member's tag of the same image
  name wins over the one just pushed.

## Amendment: referrers of a group of hosted members (2026-12-15)

The redesigned conformance suite (OCI-C1, ADR 0021) asks a group for the
referrers of an image name before anything is pushed. Spec v1.1.1 says a
registry that supports the referrers API MUST NOT answer it 404, and the
group did, because no member had a listing. The 404 is there so that a
client falls back to the tag schema, which only a proxy's upstream can
use. A group whose members are all hosted has no such upstream, so when no
member holds the name it now answers an empty image index (200), as a
hosted repository read directly does. A group with a proxy member still
answers 404 when no member has a listing, and a member's failure is still
the answer.

## Amendment: image names are claimed (2026-12-17)

"Names are not claimed" left two gaps, both of which `group.exclusive`
closed only for names an operator had listed. While the first push of a
new image name was uploading, a pull of that name through a group came
from a proxy, because a name was held from its first blob link. And once
everything under an internal name was deleted, the proxies served the
public image of that name. OCI-G2 closes both by claiming image names in
`hosted_names`, as ADR 0019 claims npm and PyPI names. This replaces that
decision and reverses the consequence "a deleted internal image name is
served from the proxies again".

- **Every write that makes a name exist claims it.** Opening an upload
  session (which a refused mount does too), linking a blob (an upload's
  last request, a mount, a monolithic upload) and storing a manifest each
  insert the claim of `(repository, image name)` in their own transaction,
  unless it exists. One push is not protected from its first request: a
  monolithic upload (`POST …/blobs/uploads/?digest=`, the whole blob in
  one request) opens no session, so its name is claimed only when the
  body has been stored and the blob is linked. When that is the first
  request of a new name, a pull of the name can come from a proxy while
  the body streams. Docker, containerd and crane open a session first;
  `group.exclusive` covers the clients that do not. The claim records the first writer and time and is
  not moved by later pushes. A refused write (the session cap, a manifest
  whose layers are missing, the quota) rolls its claim back with it.
- **A claimed name is the repository's.** A hosted repository answers
  `tags/list` 200 for a name it holds content of or has claimed, which is
  what a group asks before its proxies (the name probe above), and on a
  group's read it lists the referrers of such a name instead of answering
  404. So neither a name with only an open upload nor a deleted one is
  asked of a proxy. Read directly, a claimed name with nothing under it
  answers an empty tag list where it answered `NAME_UNKNOWN`; the spec
  allows both.
- **Only an admin releases a claim**, through the release ADR 0019
  defines (`DELETE /api/v1/hosted/{repo}/claims/{name}`), and only when
  the name has no manifest, no blob link and no upload session (409
  otherwise; an expired session counts until the sweep removes it).
  Cancelling an upload or deleting the image does not release the name.
- **Ordering with a release.** The write locks the claim row for share
  until it commits, and the release locks it for update before it looks
  for content. A release therefore either sees what the write committed
  and is refused, or commits first, and the write then finds no row and
  claims the name again. A share lock, not the no-op update npm and PyPI
  publishes use: the layers of one image are pushed in parallel and must
  not queue on the claim, and an update would write a change of the claim
  to the replication feed for every blob.
- **Existing names.** Migration `0027_oci_name_claims.sql` claims every
  name that has a manifest, a blob link or an upload session, for the
  writer and time of its oldest row. Migration
  `0028_oci_uploads_repo_name.sql` indexes upload sessions by name for
  the release check; it is a migration of its own so that the index's
  lock on `oci_uploads`, which blocks pushes, is not held through the
  backfill and the replication feed triggers it defers to commit. A replica of the previous release does not
  fail on either, but it does not know what an oci claim means. It reads
  the rows like any claim (for `hosted_claims` rules, bundle exports and
  the replication feed). Its release checks only hosted versions and
  files, so it releases an oci claim while manifests, blobs or upload
  sessions remain: no oci claim may be released until every replica runs
  this release. And it writes names without claiming them; a name first
  pushed there is claimed by the next push a replica of this release
  takes, and is held by its content meanwhile, as before.
- **Bundles and replication.** The claim is a `hosted_name` record, as
  for the other formats, and a hosted oci repository now accepts it. ADR
  0039 writes a claim only with a version of its name; an oci claim is
  written as the source holds it, also bare, because a bare claim is what
  keeps a deleted name internal, and it gives a bundle nothing that a
  blob link of the name, which needs no manifest, does not already give.
  The target also claims by itself each name it writes content under,
  for the writer and time of that content. `ImportHostedClaim` keeps an
  existing claim, so when content reaches a target before the source's
  claim record (the backfilled claims of migration 0027 follow the
  content already in the feed, and so does a target upgraded before its
  source), the target's claim keeps the content's writer and time rather
  than the source's. The name is internal either way; reconciling the
  attribution is open. A
  target of the previous release refuses a bundle or a feed page carrying
  an oci claim, so targets are upgraded before sources.
- **Dependency-confusion rules.** `hosted_claims: true` on an oci proxy
  (ADR 0032) reads the claims of the hosted oci repositories, which until
  now had none: it now refuses the claimed image names on that proxy,
  read directly or through a group. A Docker Hub proxy judges
  `<proxy>/alpine` as `library/alpine` (ADR 0030), while the hosted
  repository claims its own `alpine` under that one-component name, so
  for oci the rule also refuses `library/<name>` when `<name>` is
  claimed. It does so on every oci proxy, not only Docker Hub's, since
  the rule does not know the upstream: on another registry a claimed
  `<name>` refuses the unrelated `library/<name>` too, erring towards
  the internal name. The rule's similarity check (ADR 0032) compares
  `library/<name>` with the claimed names as `<name>` as well, so
  `library/alpinr` is one edit from a claimed `alpine`. Each replica's proxies reload the claims at once
  when that replica takes the first claiming write of a name (the
  server's claim generation moves, as for a publish); other replicas see
  it within the claim cache's 30 seconds. The server remembers which
  names it has claimed only to keep the layers of one push from each
  reloading the claims: at most 4096 names, emptied when full, and a
  write that overlaps a release is not remembered, so the next push of a
  released name always moves the generation.
- **`group.exclusive` stays** for names that must be internal before
  their first push, and for whole namespaces.

Considered: keeping the claim out of `hosted_names`, in a table of its
own. Repository names are unique across formats, the claim has the same
columns, and the admin listing, release, audit event, bundle record and
replication feed already exist for it. Considered also: claiming in the
handler, before the session is created. Two statements in two
transactions leave a window in which a release removes the claim of a
name whose session is about to exist; in the store's transaction the row
lock orders them.

Consequences: a registry that pushes many short-lived image names
(a name per branch or per build) keeps one small row per name until an
admin releases it. Retention does not release names. A name typed wrongly
in a push stays internal, and is released by an admin once its content is
deleted.

## Amendment: what the claims left open (2026-12-19)

Four statements of the amendment above are replaced. Everything else in
it stands.

- **The store reports a new claim.** The server kept a set of the names
  it had seen claimed, at most 4096 and emptied when full, to tell the
  first claiming write of a name from the layers that follow. The set is
  gone. A write that inserts the claim row says so through the request's
  context (`meta.WithClaimReport`, `meta.ReportClaimInserted`), in both
  stores, and the server moves its claim generation exactly then. A
  report is made when the row is inserted, also if the transaction is
  then retried or rolled back: one reload of the claims too many is
  harmless, one too few serves a public image under an internal name.
  The set could miss in one case: a name released on another replica and
  pushed again on this one was still in this replica's set, so its
  proxies kept serving the public image for the claim cache's 30
  seconds. The store knows. Other replicas still learn of a claim within
  those 30 seconds.
- **A monolithic upload claims the name before the body.** The handler
  claims the name (`OCIWrites.ClaimOCIName`, a transaction of its own)
  before it reads the body of `POST …/blobs/uploads/?digest=`. A push is
  therefore protected from its first request whatever that request is.
  The claim stays when the body is refused or the client goes away, as
  the claim of a cancelled session does; an admin releases it. The
  ordering with a release holds as before, because linking the blob
  claims again in its own transaction if the name was released while the
  body streamed.
- **`library/` is Docker Hub's.** The rule set of a proxy knows whether
  its upstream is Docker Hub (ADR 0030 decides that from the upstream's
  host). Only there is `library/<name>` another spelling of `<name>`, and
  there it is one in every comparison of the dependency-confusion rule:
  claimed names, `internal_names` patterns, `allow_similar`, and the
  similarity check against both. `internal_names: [alpine]` on a Docker
  Hub proxy refuses `<proxy>/alpine`, which it did not. On any other
  registry `library/<name>` is its own image and a claimed `<name>` no
  longer refuses it. The rule set's hash carries the flag, so cached
  decisions of a Docker Hub proxy are judged again once.
- **A target's claim follows the source's.** The feed writes the claim of
  an image name before the first `oci_blob_link`, `oci_manifest` or
  `oci_tag` record of that name in a page (ADR 0045, amendment of
  2026-12-19), and an import under `replace`, which replication always
  is, sets an existing oci claim's writer and time to the record's
  (`Imports.ReplaceHostedClaim`). A target that claimed a name by itself
  from content that arrived first is corrected when the name's claim or
  content is next sent, or by re-seeding. An import under `fail` or
  `skip` keeps the existing claim, as before.

Considered for the first: keeping the set with least-recently-used
eviction. It bounds the reloads of a registry with more than 4096 active
names better than emptying does, and leaves the other replica's release
unseen. Considered for the second: opening an upload session for a
monolithic upload. It claims through the existing write, and adds a
session row and its cap to a request that needs neither. Considered for
the fourth: a migration that sends every oci claim again. It corrects
every target at once, at the price of a feed row per image name on every
source, including those whose targets are already right.

| Predicate | Test |
|---|---|
| A write reports the claim it inserted and no other; a replaced claim reports what changed | `meta.TestInMemoryOCI/OCIClaimReport`, `meta.TestPostgresOCI/OCIClaimReport`, `meta.TestInMemoryImports/ReplaceHostedClaim`, `meta.TestPostgresImports/ReplaceHostedClaim` |
| The generation moves once per new name, and again after a release on another replica | `server.TestClaimNotifier*` |
| A warmed oci proxy refuses a name within the request that follows its first push | `server.TestOCIClaimReloadsWarmProxy` |
| A monolithic upload has claimed the name when its body is read | `oci.TestMonolithicUploadClaimsBeforeBody` |
| The alias holds on Docker Hub only, and for literal `internal_names` | `policy.TestDependencyConfusionOCIAliasDockerHubOnly`, `policy.TestDependencyConfusionOCIAliasInternalNames` |
| Real clients: a pushed name is refused on the proxy and through the group, a released one is served again | `e2e.TestOCINameClaims` |

## Amendment: referrers of an unknown subject through a proxy member (2026-12-17)

The 2026-12-15 amendment left a group with a proxy member answering 404
when no member has a listing, and until now a proxy member had none for a
subject its upstream does not hold, whether or not the upstream has the
referrers API. The conformance runs through a proxy (OCI-C2) showed that
a group in front of a registry with the API then breaks the spec's MUST
NOT.

ADR 0030's amendment of the same day has such a proxy answer an empty
image index (200). On a group's read the proxy marks that answer
(`Stowhouse-Oci-Subject-Unknown`, an internal header the group strips):
it is what a registry says of a subject nobody has, not the listing of a
member that holds the subject.

- **The group answers the empty index only when every proxy member gave
  it.** Then every upstream has the API and none holds the subject, so
  200 with an empty index is the spec's answer.
- **Beside a proxy with no listing, it is not an answer.** In a group of
  proxy A (upstream with the API, without the subject) and proxy B
  (upstream without the API, holding the subject and its signatures under
  the tag schema), A's empty index must not hide B's 404: the client
  would stop at the empty listing and never read B's `sha256-<hex>` tags.
  When every listing the group collected is a marked one and some member
  that is not hosted answered 404, the group answers 404 `NAME_UNKNOWN`,
  as it did before, and the client falls back to the tag schema.
- **It hides no refusal and no failure.** A marked listing counts as a
  miss when the group decides what a proxy's refusal or failure means
  (`group.CollectWeak`): a proxy whose policy refuses the subject (403)
  is the answer whether it comes before or after the proxy with the
  marked listing, and so is a proxy's failure when no member has a real
  listing, as both were when that proxy answered 404. Otherwise the
  answer would depend on the members' order, and a refused subject would
  be reported as unknown.
- **A real listing is merged as before.** A proxy's listing of a subject
  its upstream holds, empty or not, is not marked, and the marked empty
  ones add nothing to the merge. Hosted members are outside the rule: one
  that holds the name answers its own listing and the proxies are not
  asked, and one that does not answers 404 on a group's read.

So a group with a proxy member is conformant in front of upstreams that
all have the API, and keeps the tag-schema fallback wherever one of them
may need it. A member's refusal or failure with no real listing is still
the answer.
