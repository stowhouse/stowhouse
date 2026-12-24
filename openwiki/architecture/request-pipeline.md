---
type: architecture
title: Request pipeline and package map
description: How a request travels through a stowhouse node as implemented at v0.4.0 — router, authentication guard, format handler, policy engine, upstream client and the blob and metadata stores — the Format, HostedFormat and GroupFormat extension interfaces, package coordinates, and a map of every internal package to its job.
tags: [architecture, request-pipeline, format-handler, policy-engine, router, packages, extension-points]
generated: { by: "claude-code", at: "2026-12-06T03:02:30.900Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-d65c6e1aa43daf2abe5bdc92
    resource: repo://docs/ROADMAP.md
  - id: openwiki-source-c1e0278d6af2d33c16810a39
    resource: repo://internal/coord/coord.go
  - id: openwiki-source-9b910de1b95700a50e290126
    resource: repo://internal/format/format.go
  - id: openwiki-source-e27f7becaff01e793af9da78
    resource: repo://internal/hosted/hosted.go
  - id: openwiki-source-182018713d640f72e4f6c64f
    resource: repo://internal/policy/policy.go
  - id: openwiki-source-8196e5ddc54f9630bde23c24
    resource: repo://internal/server/router.go
  - id: openwiki-source-2c64b5b110988e56314ece89
    resource: repo://internal/server/search.go
  - id: openwiki-source-7d4ac4eaf17b216fdc5fd692
    resource: repo://internal/server/server.go
  - id: openwiki-source-74ae6173a09ef89b03247157
    resource: repo://internal/upstream/document.go
  - id: openwiki-source-e1148a0c445bf1228aaa4b47
    resource: repo://internal/upstream/upstream.go
---

# Request pipeline and package map

stowhouse is one Go binary (`cmd/stowhouse`) whose `serve` command builds a
node with `internal/server`. Every package format shares one request path;
only the format handler understands an ecosystem's wire protocol.

## The pipeline

The roadmap's architecture diagram (`docs/ROADMAP.md`, "Architecture") is
what the code implements:

```
client -> format handler -> policy engine -> cache/CAS -> upstream client
          (npm, pypi, ...)  (allow/deny/hold)  (fs | S3)   (stale-serve, breaker)
                              |
                         metadata store (Postgres), audit log, metrics
```

In the code, a request to `/repository/<name>/...` passes through:

1. **Router** (`internal/server/router.go`). The server's `http.ServeMux`
   mounts `/repository/` on a router that picks the repository by the first
   escaped path segment and dispatches through a name-to-route map held in an
   atomic pointer. The map is replaced whole when runtime repositories change,
   so in-flight requests finish on the old handler and no request sees half a
   change. File and runtime repositories share the map.
2. **Metrics and authentication guard** (`Server.mount` in
   `internal/server/server.go`). Each repository handler is wrapped in
   per-repository HTTP metrics and an `internal/auth` middleware: `Middleware`
   for proxies, `WritableMiddleware` for hosted repositories (which pre-checks
   write/delete permission before any body is read) and `GroupMiddleware` for
   groups. See [Authentication, scopes and robot tokens](../concepts/authentication-and-authorization.md).
3. **Format handler** (`internal/format/<format>`). Maps the request to
   coordinates, asks the policy engine for a verdict on every version it
   lists or serves, rewrites upstream metadata so refused versions disappear
   and artifact URLs point back at stowhouse, and streams artifacts.
4. **Policy engine** (`internal/policy`). Evaluates the repository's rules per
   version, with decisions cached in Postgres. See
   [Policy engine, OSV feed and dry-run](../concepts/policy-and-osv.md).
5. **Upstream client** (`internal/upstream`, proxies only). Fetches and
   caches metadata documents and artifacts: TTL plus conditional revalidation,
   stale-serve on failure, negative cache for 404s, a circuit breaker per
   client and request coalescing. See
   [Proxy formats](../formats/proxy-formats.md).
6. **Stores**. Artifact and document bytes go to the content-addressed blob
   store (`internal/blob`, filesystem or S3); everything else to Postgres
   (`internal/meta`). Refusals and serves are written to the audit log
   (`internal/audit`). See [Storage](storage-and-metadata.md).

Hosted repositories replace the upstream client with `internal/hosted`
(uploads into the blob store, metadata in hosted tables) and group
repositories call their members' complete handlers in process
(`internal/group`). See [Hosted and group repositories](../concepts/hosted-and-group-repositories.md).

### Conventions every handler follows

`internal/format/format.go` fixes behaviour clients and operators can see:

- A handler receives the full path including `/repository/<name>/` and
  answers 404 for anything outside it.
- URLs written into rewritten metadata come from `server.base_url` when set,
  otherwise from the request; forwarded headers are believed only from
  `server.trusted_proxies`.
- A refused version is answered 403 with the reason in the body, shaped for
  the client (npm prints a JSON `error`; pip and uv only print the status).
- Upstream failures with nothing cached are 502 (upstream answered wrongly)
  or 503 (unreachable or breaker open), never 500.
- In a repository in policy dry-run, a response policy would have refused
  carries the `Stowhouse-Policy` header.

## Extension seams

### Coordinates

`internal/coord` defines `Coordinates{Ecosystem, Name, Version}`, the
ecosystem-neutral identity of a package or package version. Format handlers
map requests to coordinates; the policy engine, cache, audit log and metrics
only see coordinates, which is why one rule applies to npm, PyPI, Go and Cargo
alike.

### Format interfaces

| Interface | Method | Used for |
|---|---|---|
| `format.Format` | `Name()`, `NewHandler(repo, deps)` | Proxy repositories |
| `format.HostedFormat` | `NewHostedHandler(repo, deps)` | Hosted repositories; found by type assertion, so a format gains hosting by implementing it |
| `format.GroupFormat` | `NewGroupHandler(repo, deps)` | Group repositories, also by type assertion |

`format.Deps` carries what a handler is built from, one per repository:
`Upstream` (proxies), `Hosted` (hosted), `Members` and `GroupMemory`
(groups), `SumDB` (go), `Blobs`, `Policy`, `Audit`, `Metrics`, `BaseURL`,
`TrustedProxies`, `Logger` and `Auth`. `Validate`, `ValidateHosted` and
`ValidateGroup` check the required ones for each kind.

Formats implemented: `npm`, `pypi`, `go` (`internal/format/goproxy`) and
`cargo` as proxies; `npm`, `pypi` and `generic` as hosted and group.

### Policy

Rules are built-in Go (`osv-malicious`, `min-age`); the engine combines rule
outcomes with Deny over Hold over Allow. `Hold` is reserved for quarantine and
manual approval and handlers treat it like Deny. WASM plugins via wazero are
roadmap M4 work and do not exist yet.

## Package map

| Package | Responsibility |
|---|---|
| `cmd/stowhouse` | CLI: `serve`, `check-config`, `token new`/`token hash`, `version` |
| `internal/server` | Assembles a node: stores, per-repository handlers, router, runtime reloader, background jobs, readiness, access log, shutdown |
| `internal/config` | YAML schema, defaults and validation (also of runtime repositories and rules), path patterns |
| `internal/coord` | Package coordinates |
| `internal/format` and `format/{npm,pypi,goproxy,cargo,generic}` | Format handlers, metadata rewrite, hosted and group protocol code |
| `internal/upstream` | Upstream fetch, caching, breaker, redirects, coalescing |
| `internal/urlguard` | Allowlist of URLs a repository may fetch (SSRF from upstream data) |
| `internal/netguard` | Denylist of internal addresses for runtime repository upstreams (SSRF by admin) |
| `internal/policy` | Policy engine, rules, decision cache, batch evaluation, cache GC |
| `internal/osv` | OSV malicious-package feed sync and matching |
| `internal/version` | SemVer and PEP 440 parsing and comparison |
| `internal/hosted` | Shared hosted-repository plumbing (deployment policy, uploads, audit) |
| `internal/group` | Shared group plumbing (member order, final answers, writes to the writable member) |
| `internal/blob` | Content-addressed blob store: filesystem and S3 (hand-written SigV4) |
| `internal/meta` | Postgres metadata store, migrations, advisory locks; an in-memory store for tests |
| `internal/audit` | Audit events: JSON line plus asynchronous Postgres rows |
| `internal/auth` | Tokens, robot tokens, scopes, path patterns, `Authorize`, rate limiter |
| `internal/metrics` | Hand-written Prometheus exposition |
| `internal/admin` | Service layer for runtime repositories, rules, tokens and hosted content |
| `internal/api` | JSON admin API under `/api/v1` with the single authorization point |
| `internal/ui` | Server-rendered web UI under `/ui/` |
| `internal/session`, `internal/oidc` | OIDC sign-in and Postgres-backed sessions |
| `internal/testutil` | Fakes: in-memory store, fake upstreams, fake OIDC provider, real-client helpers |

## Controls that join the pipeline after M3

The stages above are unchanged; later milestones add checks at the same seams rather than new stages.

- **Policy at publish, not only at read.** A hosted publish asks the policy rules (`CheckPublish`) after the body is read and before metadata is written, and the storage quota is checked twice: early, before the body is read, and again inside the publish transaction (`internal/hosted/hosted.go`). Both answer 403 with a message naming the cause.
- **Supply-chain rules.** Provenance, signature, licence, dependency-confusion and WASM plugin rules are policy rules evaluated by the same engine; see [Supply-chain controls](../concepts/supply-chain-controls.md).
- **Compressed metadata.** The apt and rpm proxies decode gzip, xz and zstd indexes through one capped decoder in `internal/decompress`; see [Proxy formats](../formats/proxy-formats.md).
- **Resilient reads.** A read that fails on a dead Postgres connection is retried once on a pinged connection; see [Replication and high availability](replication-and-ha.md).
- **Search indexing after the fetch.** A proxied document the upstream client stores is indexed for package search in the background, at most four at a time (`internal/server/search.go`). A document stored while every slot is busy is kept, up to 1024 server-wide with the oldest given up first, and indexed when upstream next answers 304 for it (the client's `OnRevalidated` hook) or at its next refresh. Only the newest stored record of a document is indexed, so an older digest never overwrites a newer entry.

## Related pages

- [Goal and design principles](../concepts/goal-and-principles.md)
- [Runtime configuration, admin API and web UI](runtime-config-admin-api-and-ui.md)
- [Storage: blobs, Postgres metadata and the audit log](storage-and-metadata.md)
- [Supply-chain controls](../concepts/supply-chain-controls.md)
- [Replication and high availability](replication-and-ha.md)
- [Quickstart](../quickstart.md)
