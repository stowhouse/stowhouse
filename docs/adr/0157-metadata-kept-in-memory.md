# 0157 npm and PyPI metadata kept in memory

Date: 2027-01-01
Status: Accepted. Builds on ADR 0003 (policy in the request path), 0004
(stateless nodes) and 0061 (the frozen configuration schema).

## Context

An npm or PyPI proxy needs a package's upstream document for every request: a
download takes the version's publish time and digests from it. The document was
read from the blob store and parsed each time, so a download of a small file
cost as much as the document is large. For typescript (16 MB of metadata) that
was about 60 ms of CPU for each tarball, and 200 ms for each packument.

## Decision

1. **Each replica keeps three things in memory**: what a pass over a document
   read, what it read of one version or file, and the document as written for
   clients. The blob store and Postgres stay the only state; a replica without
   an entry reads the document as before.
2. **Entries never go out of date.** The key holds the digest of the upstream's
   document and, for a written document, everything else that decides its bytes:
   the form, the public URL and the versions and files refused.
3. **Policy is evaluated for every request.** No verdict is kept here. A version
   refused a moment ago gives another key, so the document that lists it is not
   found.
4. **One bound for the server**, `server.metadata_cache_memory`, 64 MiB by
   default, 0 for none. The least recently used entries go first. A document
   counts from the moment it is collected, and one over half of the bound is not
   kept.
5. **Requests for what does not exist keep nothing**, so that made-up versions
   do not push out real ones.

## Consequences

- With typescript's document a tarball of 100 KB takes 0.3 ms instead of 59 ms,
  and a packument 4 ms instead of 196 ms (one machine, in-memory metadata
  store, filesystem blob store).
- A replica can use the bound, and about as much again until the Go runtime
  collects.
- The document's blob is still opened for every request, which with an object
  store is a request to it. Its absence is how a deleted document is noticed
  and fetched again.
- Hosted and group repositories, and other formats, are unchanged.
