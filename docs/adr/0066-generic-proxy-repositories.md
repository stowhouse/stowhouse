# 0066 Generic proxy repositories

Date: 2026-12-23
Status: Accepted (issue #342). Builds on ADR 0018 (hosted generic
repositories), ADR 0019 (groups), ADR 0044 (cache budgets), ADR 0061
(configuration freeze) and ADR 0064 (patterns, cache invalidation).

## Context

Builds download files that belong to no package format: release archives
from GitHub, compilers, installers. A generic repository could only be
hosted, so each file had to be uploaded by hand, and builds that did not
wait for that went around stowhouse.

A web server gives less than a package registry does. There is no index, no
version, no publish time and no checksum, and nothing says whether a file
may change.

## Decision

A `generic` repository may be a proxy. `/repository/<name>/<path>` serves
`<upstream.url>/<path>`. A generic group may have proxy members and
`exclusive`.

### 1. A file is revalidated unless the operator says it cannot change

A cached file is handled as metadata documents are in every format: used for
`metadata_ttl`, then revalidated with its `ETag` or `Last-Modified`, served
stale for `max_stale` while upstream is down, and a 404 is remembered for
`negative_ttl`. `generic.immutable` lists path patterns (the syntax of token
`paths`) of files that never change: they are cached for good. Treating every
file as immutable would serve an old `latest.tar.gz` for ever, with nothing
to show for it; guessing from the path would be wrong for somebody.

An upstream that sends no validator is downloaded from again after each TTL.
Serving the old copy instead would hide a change.

A file is also a row in the artifact index, with the constant version `-`,
so usage, `cache.max_bytes` and `unused_for` count and evict it. Evicting it
deletes its document.

### 2. Optional pinned checksums

`generic.checksums` maps a path to a SHA-256. Content that differs is
neither cached nor served: 502, an integrity failure in the metrics, and a
denial in the audit log by the built-in rule `generic:checksum` (the `:`
keeps it apart from configured rules, as in ADR 0064). A pin also applies to
a copy cached before it was set, stale copies included. A pinned file is
immutable. Checksum files next to a download (`SHA256SUMS`) are not read:
they come from the same server, and their names and formats vary.

### 3. Policy rules are refused

Every rule judges a version. On a hosted generic repository rules are
accepted and reads are not evaluated, with a warning at start. On a proxy
that would look like protection from the internet, so validation refuses
`policy` and names what does work: `include`, `exclude` and `checksums`.

### 4. One form of a path, no query string, no listing

The path is parsed by the hosted repository's parser, which refuses
traversal, encoded slashes, backslashes, empty segments and white space. The
upstream URL is then written from the decoded path, so all spellings are one
request upstream and one cache entry, and `include` and `exclude` match what
is fetched.

A query string is 400. Sent on, it would have to be part of the cache key,
and anyone could fill the cache with `?1`, `?2`. Ignored, the answer could be
another file than the one asked for.

A directory is 404. Upstream's index page is HTML with links of its own, and
a list of what is cached would look complete.

### 5. Redirects, credentials and sizes use what exists

A redirect may lead to the upstream's origin or, over https, to a host in
`artifact_hosts`; at most 5, never from https to http. For a repository made
at runtime `internal/netguard` also checks each connection. There is no
default host, not even for GitHub, whose release host serves everybody's
files: the operator names it. Credentials go to the upstream's own host only
(ADR 0022).

`max_artifact_bytes` defaults to 5 GiB for generic, because there is no
format to suggest a size. `upstream.timeout` covers the whole download, so
large files need more than the default minute.

### 6. Groups

A path is a package name, so the rules of ADR 0019 apply. Hosted members are
asked first, and a path that matches `group.exclusive` is never asked of a
proxy.

Generic repositories claimed no names so far, because a group had no proxy
to protect them from. Now a publish claims its path, in the same
transaction, as every other format does: after a deletion, by a client, an
admin or retention, the path stays internal until an admin releases the
claim. Migration 0046 claims the paths of the files that exist. Replication
and bundles carry the claims, bare ones too, as for image names (ADR 0041):
a bundle that may write a file at a path gains nothing by claiming it.
Claiming only the paths of repositories that share a group with a proxy
would leave a gap whenever a proxy is added to a group later.

A hosted file does not hold its directory: `acme/a.tgz` published internally
does not stop `acme/b.tgz` from coming from a proxy. Deriving that from
paths would block public files that happen to share a directory, so
`exclusive: ["acme/**"]` says it.

A checksum mismatch is a 502, and a group may then ask the next proxy, as it
does when a Maven checksum fails. The same pins therefore belong on every
proxy of a group.

## Consequences

- The configuration gains `generic.immutable` and `generic.checksums`, both
  optional. The API contract gains the same.
- An older replica does not accept a generic proxy, so the first one is
  created after every replica is upgraded. An older replication target
  refuses claims of generic paths, so targets are upgraded before sources.
- `hosted_names` keeps one row for every path ever published to a hosted
  generic repository, also when retention deletes the files.
- The first request for a file waits until the whole file has been fetched,
  as for documents of other formats, and `HEAD` fetches it too.
- A path with `@` after its first character is refused, as in a hosted
  repository. Release tags such as `pkg@1.0` cannot be fetched.
- A file that upstream deletes becomes 404 after `metadata_ttl`; its index
  row stays until the cache budget or `unused_for` evicts it.
