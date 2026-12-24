# 0128 Opt-in request rate limits per principal and client address

Date: 2026-12-24
Status: Accepted (issue #421). Uses the clause of ADR 0008 on limits an operator
sets. Amends ADR 0012: 429 no longer means failed authentication only.

## Context

One client can take a replica's capacity from all others: a CI job in a loop, a
crawler on a repository that is open to everyone. stowhouse only limits failed
authentication. A reverse proxy can limit addresses, but it does not know tokens,
and many clients share an address.

ADR 0008 rules out limits that the project sets. It allows those that an operator
sets to protect shared infrastructure, off by default.

## Decision

1. **Off by default.** Without `server.rate_limits` nothing is counted and no
   handler is wrapped. With it, only what it names is limited. Rate and burst have
   no defaults, since a good value depends on the installation.
2. **Token buckets**: `requests_per_second` and `burst`, for `per_principal` and
   for `anonymous`. `overrides` give principals, by name or pattern, another limit
   or none; the first that matches applies.
3. **Counted after authentication**, in `internal/auth`, where every token is
   checked, and not in a middleware before it. A bucket is charged only by who has the
   token, so nobody can use up another's limit by its name. Wrong credentials
   count in the limiter of failures (ADR 0012), which is unchanged and separate.
   The cost is that a refused request is still authenticated: a hash and a lookup.
4. **A user's personal tokens share one bucket**, or a user could raise the limit
   by creating tokens. Every other token has its own, and so has every subject of a
   workload identity rule. A download link counts for the principal it was given to.
5. **Anonymous requests count by client address**, an IPv6 /64 as one, found as for
   the audit log (`server.trusted_proxies`). Only what is about to be served counts.
   A 401 does not: docker, pip, Maven and others ask without credentials first.
6. **What counts**: every endpoint that takes a token, the admin API included.
   There each token has its own bucket, so nobody can lock an admin out.
   **What does not**: `/healthz`, `/readyz`, `/version` and `/metrics`, since a
   refused probe or scrape makes an overload worse; the replication source, which
   only tokens with the scope `replicate` read and where a refusal only makes the
   target lag; the web UI and sign-in, which people use and which have limits of
   their own; and what stowhouse asks itself, such as a group its members.
   A client's request counts once.
7. **429 with `Retry-After`** in whole seconds, rounded up, at least 1. A refused
   request costs nothing, so waiting that long is enough. The body has the shape
   that npm, cargo and OCI clients show to people; others get plain text.
8. **In memory, for each replica.** N replicas allow up to N times the limit.
9. **Bounded memory.** Each limit tracks 65 536 principals or addresses. When it is full,
   full buckets go first, then any. Whoever is dropped starts again with a full
   burst, so a client with more addresses than that is not held back; it would
   not be with more memory either, as each new address has a burst.
   Principals and addresses are kept apart: a flood of addresses drops no principal.
10. **A counter, not a log line for each.** `stowhouse_rate_limited_requests_total`
    has the repository and the kind of limit, never the principal. The access log
    has a line for each request, with the principal. A warning is logged at most once a
    minute. The audit log has nothing: no decision about a package was made, and a
    flood would fill it.
11. **An override for a name that no token has is a warning at startup**, not an error:
    robot tokens are in the database and can be created later.

## Alternatives

- **Limits by default.** ADR 0008. An upgrade would also break large builds.
- **Shared counters in PostgreSQL.** A write for each request, and a new way for
  the database to slow every download. The aim is to protect a replica, not to bill.
- **Limiting by address before authentication.** Whole offices and clusters share
  one. The reverse proxy can do it where it fits.
- **Limiting bytes or concurrent downloads.** Another resource and another
  mechanism. Not asked for.
- **Limits for each repository.** More to configure, and a client that harms a
  replica does so whichever repository it uses.
- **Delaying requests instead of refusing them.** It holds connections and memory of
  the replica that the limit protects.

## Consequences

- Clients differ in what they do with a 429. Some wait, some fail the build at once
  (operations.md has the list), so a limit must be well above what a build needs.
- `anonymous` behind a proxy that is not in `server.trusted_proxies` puts everyone
  in one bucket.
- A stowhouse that is downstream of another stops asking for the whole repository for
  the time in `Retry-After`. Its token should be `unlimited`.
- A file with the block is refused by earlier releases, and by the chart with
  their tags.
