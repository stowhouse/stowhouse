# 0019 Group repositories

Date: 2026-11-24
Status: Accepted. Amends ADR 0014: runtime repositories may also be
groups, and a runtime repository a runtime group names can be neither
deleted nor changed into something the group cannot serve.

## Context

Clients take one registry or index URL per format. Teams that publish
internal packages (ADR 0018) and install public ones need both behind that
one URL, which Nexus and Artifactory call a group (or virtual) repository.

Merging internal and public metadata naively is how dependency confusion
happens: an attacker publishes a public package under an internal name
with a higher version, and the merged metadata makes it `latest`. A group
must also not become a way around policy: if a proxy member refuses a
malicious version, the next member must not serve it.

Members can be runtime repositories (ADR 0014) that change while the
group serves, and several replicas apply changes independently.

## Decision

- **Shape.** `type: group` for `npm`, `pypi` and `generic`, with
  `group.members` (ordered, at least one, unique, each a proxy or hosted
  repository of the group's format; groups do not nest) and an optional
  `group.writable_member` (a hosted member). A group has no policy of its
  own (validation refuses `policy` on it): each member applies its rules.
  A group in the file names file repositories; a runtime group may also
  name runtime repositories, validated at write time against those that
  exist, as rule references are (ADR 0017).
- **Members resolved at request time, in process.** A group calls each
  member's complete handler (authentication and metrics included) with a
  clone of the request whose path is rewritten to the member's mount, and
  a recording response writer for metadata. No HTTP loop, no second
  connection. Members are looked up through the router on every request,
  so a member changed at runtime applies to its groups at once; a member
  not served at the moment answers 503 through the group.
- **Merge rules.** npm packuments merge `versions` and `time` (an earlier
  member wins a version both have) and `dist-tags` (an earlier member's
  tag wins); PyPI project pages merge files by filename (earlier wins),
  sorted as the proxy sorts them, and the project list is the union;
  generic directory listings are merged. Every URL in merged metadata
  points at the group. Artifacts come from the first member, in order,
  that has them, and are streamed, never buffered.
- **Member answers.** 2xx or 304 is a hit. 404 or 410 is a miss: ask the
  next member. Any other 4xx, in practice a policy 403, is **final**: no
  later member is asked, so a public proxy can never satisfy what a
  member's policy refused. A proxy's 5xx (or an aborted answer) is
  remembered and the next proxy asked; if none has the content, the first
  error is the answer. A hosted member's failure is final (below).
- **Effective policy is the union, in member order.** A member that
  answers metadata for a group read lists the versions its policy left
  out (npm and PyPI; PyPI also the files refused on their own) in an
  internal response header, `Stowhouse-Refused-Versions` /
  `Stowhouse-Refused-Files`. The merge leaves those versions out of every
  later member's contribution, and moves npm `latest` off one if the
  winning tag named it, so a version one member refuses is never
  advertised from another. Its artifact request is a refusal at that
  member, and refusals are final.
- **Dependency confusion: hosted names are exclusive.** Hosted members are
  always asked first, whatever their place in `members`. If a package or
  project name exists in any hosted member, proxy members are not asked
  about it at all: not for metadata, not for files. A public package that
  takes an internal name, at any version, never appears in the group or
  downloads through it. This is Nexus's and Artifactory's "exclusive"
  behaviour, and it holds for npm and PyPI.
- **Hosted names are claimed, and stay claimed.** The first npm or PyPI
  publish of a name records a claim (`hosted_names(repo, name,
  claimed_at, claimed_by)`, written in the publish transaction).
  Unpublishing or deleting every version, by a client or the admin
  component API, leaves the claim. A hosted member asked for the metadata
  of a claimed name with nothing published answers a group's read 404
  with the internal header `Stowhouse-Hosted-Claim: 1`, and the group
  treats that as "a hosted member has the name": the proxies are not
  asked, for metadata or artifacts. Otherwise unpublishing an internal
  package would hand its name to the public registry. Only an admin
  releases a name, explicitly and audited (`hosted_claim_release`):
  `DELETE /api/v1/hosted/{repo}/claims/{name}`, refused with 409 while
  anything is still published under it; `GET /api/v1/hosted/{repo}/claims`
  lists them. A release and a concurrent publish are ordered on the claim
  row: a publish that succeeds always leaves its name claimed. Generic
  repositories claimed nothing while a generic group had only hosted
  members; since ADR 0066 a publish claims its path.
- **Exclusive name patterns.** `group.exclusive` lists package name
  patterns (token path pattern syntax: '/'-separated segments, `*` and
  `?` within a segment, `**` for any number of segments) that only hosted
  members serve, the equivalent of Nexus routing rules and Artifactory
  include/exclude patterns: a matching name is never asked of a proxy, so
  it is 404 unless a hosted member has it. npm names match with their
  scope (`@acme/*`); PyPI names match normalized (`acme-*`, lowercase,
  validation refuses `_`, `.` and capitals). Generic groups refused the
  field until ADR 0066. This covers names before their first publish, which claims do
  not.
- **A failing hosted member is final, for the whole request.** This
  deviates from the 5xx rule above: when a hosted member fails, the group
  cannot tell an internal name from a public one, so falling through to a
  proxy is exactly the confusion the previous rules prevent, and a merge
  without that member could take a version from a later member that it
  would have answered differently. So any hosted member's failure (5xx,
  not served, aborted) ends the request with that failure, even when
  another hosted member had the name: metadata merges (npm packuments,
  PyPI project pages and the `/simple/` union, generic listings) and
  artifacts alike, where the group stops at the first failing hosted
  member and never streams a later one's bytes. Relayed failures carry
  `Cache-Control: no-store`. A member that is not served now counts as
  hosted for this rule, since its type is unknown.
- **Internal headers never reach clients.** Members set the internal
  headers only on a group's read; the group strips them from every
  answer it relays, streams or forwards.
- **Reads are authorized on the group.** The principal needs read on the
  group, with the group's path patterns; member reads are implied (the
  member request is marked read-authorized), as in Nexus. A token scoped
  to paths of the group sees only those paths through any member,
  listings included.
- **Writes go to the writable member.** `PUT`, `POST` and `DELETE` sent to
  the group are handed, unmarked, to `writable_member`, which checks the
  token's `write` or `delete` on itself, before reading the body (ADR
  0020); the group's own guard asks only for credentials, as the group
  takes no writes itself. Without a writable member they are 405. What npm reads in order to change a package (`npm publish`,
  `unpublish` and `deprecate`, recognised by the `Npm-Command` header and
  `?write=true`) is the writable member's own packument, not the merged
  one: otherwise the npm CLI refuses a first internal version that the
  public registry also has at a higher number.
- **Bounded merge.** A merge needs every member's document in memory at
  once. One group request buffers at most 128 MiB across all its members'
  answers (several times the largest public npm packument); beyond it the
  request answers 502. Every group of a server also shares one
  weighted semaphore on buffered bytes, `server.group_merge_memory`
  (default 1 GiB): a request reserves what it buffers (in chunks of at
  least 1 MiB) and holds it until it has answered; one that cannot
  reserve within 2 seconds answers 503 with `Retry-After: 5` and
  `Cache-Control: no-store`. A member answer with a Content-Length is
  buffered in one allocation, and member documents are dropped as soon
  as they are merged. These are the size limits groups add; ADR 0008 is
  about artificial limits on what is stored, and these bound transient
  buffers.
- **Membership is kept valid in the write transaction.** Deleting a
  runtime repository that a runtime group names, and updating it to
  another format, to a group, or (for the writable member) to anything but
  hosted, is refused with 409 naming the groups. The check runs inside the
  runtime write transaction, after the generation lock, in Postgres and in
  the in-memory store alike; likewise a group cannot be stored naming a
  runtime repository deleted meanwhile. No interleaving of replicas leaves
  a group naming a member it cannot serve.
- **Metrics.** `stowhouse_group_member_requests_total{group,member,
  result}` counts member answers (hit, miss, refused, error), so a group
  that falls through to its proxies more than expected shows up.

## Consequences

- One URL per format serves internal and public packages, and an internal
  name cannot be taken over from a public registry through the group.
- An internal name must be published to a hosted member, or match the
  group's `exclusive` patterns, before the group keeps it internal: until
  then the public package of that name is served. Declare internal scopes
  and prefixes in `exclusive`.
- Once published, a name stays internal through every unpublish and
  delete. Handing it back to the public registry is an explicit, audited
  admin release.
- When any hosted member is down, reads of every name through the group
  fail (503/5xx, not cached) rather than fall back to public content or
  merge without it.
- A merge costs memory per concurrent request, at most 128 MiB each and
  `server.group_merge_memory` for the server; under load beyond that,
  clients see 503 with Retry-After and retry.
- Policy across members is the union in member order: an earlier member's
  refusal hides the version from every later member. A later member's
  refusal does not hide a version an earlier member allows.
- Groups of groups, and groups that add policy of their own, are not
  supported.
