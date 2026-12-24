# 0003 Policy runs in the request path and rewrites metadata

Date: 2026-11-18
Status: Accepted

## Context

Supply-chain controls bolted on beside a package manager (a scanner that
runs after caching, or a blocklist that returns 403 for a tarball) leave a
window in which a malicious version is already served, and they fail
clients badly: a resolver that has already chosen a version and then gets
403 on its download aborts the whole install.

## Decision

Policy is a stage every request passes through, between the format handler
and the cache. A decision is made per package version and cached. The three
verdicts are allow, deny and hold, each with a reason.

A denied version is removed from the metadata document the client sees
(npm packument, PyPI index page, Cargo sparse-index entry, Go module list).
The client's resolver therefore never selects it and picks an allowed
version instead. A direct request for a denied artifact still fails, so the
rewrite is a convenience for resolvers, not the enforcement boundary.

## Consequences

- A format handler must be able to parse and rewrite its ecosystem's
  metadata, not only proxy bytes. "Serve the upstream document unchanged"
  is not a finished handler.
- Verdicts need a cache keyed by coordinates so policy does not add latency
  to every request.
- Policy failures must be observable per rule, and a dry-run mode must exist
  before any rule is enforced on a real workload (roadmap M2).
