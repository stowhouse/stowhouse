# 0064 Proxy repositories: include and exclude patterns, cache invalidation

Date: 2026-12-22
Status: Accepted (issue #351). Builds on ADR 0014 (runtime repositories),
ADR 0019 (groups), ADR 0020 (path patterns), ADR 0030 (OCI proxies) and
ADR 0061 (configuration freeze).

## Context

An operator wants one proxy to serve only some of its upstream's packages,
or everything but some. `group.exclusive` keeps names away from every proxy
of a group, and a policy rule can deny a version, but neither says "this
upstream is for these names only", and policy asks the upstream for facts
before it decides.

The operator also has no way to make a proxy see a change upstream before
`metadata_ttl` or `negative_ttl` runs out: a package published a minute
after someone asked for it, or a version withdrawn in an emergency.

## Decision

### 1. `upstream.include` and `upstream.exclude`

Two optional lists of patterns on a proxy's upstream. A package is served
when no `exclude` pattern matches it and, with a non-empty `include`, some
`include` pattern does. Both default to empty, which changes nothing.

- **One syntax, one name.** The matcher is the one of token `paths`
  (`config.MatchPathPattern`), against the name that token `paths` and
  `group.exclusive` match, decoded and normalized by the format. A request
  path is not matched: it has several spellings, and one package has many.
- **Refused before anything else.** The proxy's handler asks as soon as it
  has parsed the request, before the cache and the upstream, so cached
  content is refused too, and a group, which asks its members through their
  handlers, needs no code. apt and rpm requests name a file: the package in
  its conventional file name is judged first, before any index is read, then
  the package the verified index lists it for. Both must pass.
- **403, audited as a denial** by the built-in rule `upstream:patterns`.
  The `:` cannot occur in a configured rule's name, so the name needs no
  reservation, which would break a configuration that uses it (ADR 0061).
- **Not policy.** The answer needs no facts, is not cached as a decision,
  cannot be approved (ADR 0052) and is enforced in dry-run.
- **Exclude is the stricter side.** It also matches with letter case
  ignored, because an upstream may ignore case (GitHub does, for Go
  modules). `include` matches exactly.
- **Through a group, 403 is final**, as ADR 0019 has it for policy. A proxy
  with a narrow `include` is therefore listed last.

Rejected: *404*, which would let a group take the name from the next
member, so a name excluded from one proxy would come from another with
nothing said; *a policy rule type*, which dry-run and approvals would
switch off and which runs after the upstream was asked; *matching raw
request paths*, as Nexus routing rules do, a second syntax with a bypass
per encoding.

### 2. `DELETE /api/v1/repositories/{name}/cache?package=`

An admin makes a proxy's cached upstream metadata expired: all of it, or
that of the packages `package` matches, a name or a pattern with the syntax
and names of section 1. It works for file and runtime repositories. apt and
rpm keep no metadata per package, so `package` is refused there.

- **Expire, do not delete.** Negative entries are deleted. Any other
  document only has its `fetched_at` moved back past `metadata_ttl`, so the
  next request on any replica sends the stored validators upstream, and
  while the upstream is down the document is still served stale within
  `max_stale`. Its blob keeps its reference; no blob is deleted.
- **In the shared database, no signal.** Every replica reads the document
  row on each request, and what it keeps in memory is keyed by that row.
- **Policy facts stay.** First-seen records, artifact index entries and
  path dates are other tables and are not touched. Three kinds of document
  are facts too and are skipped unless negative: a Maven POM (its
  Last-Modified is the publish time), a Go `.info` (its time is), and the
  record of the index an OCI manifest came through (ADR 0030). They, and
  checksum files and checksum database records, are never revalidated
  anyway, because their content cannot change.
- **A registry-wide admin action**, `ActionInvalidateCache`. A viewer and
  every repository role of ADR 0063 are refused: it puts load on an upstream
  for everyone. Each call is audited as `cache_invalidate` with the pattern
  (`**` for all) and the counts.

Limits: a fetch already under way when the call arrives may still store its
answer; an OCI proxy remembers an upstream's refusal for 30 seconds and that
it has no referrers API for an hour, per process.

Rejected: *deleting the documents*, which loses the stale answer during an
outage and the OCI records above; *a generation number per repository*, a
migration and a read on every request, for what one update does.
