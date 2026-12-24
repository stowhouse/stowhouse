---
type: reference
title: "Proxy formats: npm, PyPI, Go and Cargo"
description: How each stowhouse proxy format handler serves and rewrites its ecosystem's metadata, verifies artifacts and takes publish times for policy — npm packuments, the PyPI simple API, the Go module proxy with checksum database verification and passthrough, the Cargo sparse index — plus the shared upstream client's caching, stale-serve, negative cache, circuit breaker and request coalescing, the urlguard SSRF allowlist and client configuration.
tags: [npm, pypi, goproxy, cargo, upstream, caching, circuit-breaker, ssrf, integrity, clients]
generated: { by: "claude-code", at: "2026-12-06T03:02:30.900Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-452c9bab155740d4521f4033
    resource: repo://docs/adr/0011-go-proxy-verifies-against-the-checksum-database.md
  - id: openwiki-source-628cb96bc2fbf186e7bb16d3
    resource: repo://docs/adr/0027-maven-proxy.md
  - id: openwiki-source-838f1e3bc98dba3f9d213203
    resource: repo://docs/adr/0037-apt-proxy.md
  - id: openwiki-source-63c3015aa7f195773840b643
    resource: repo://docs/adr/0047-rpm-proxy.md
  - id: openwiki-source-d1a506dbe5374546142e2cfd
    resource: repo://docs/operations.md
  - id: openwiki-source-2213af7640596247aa30a497
    resource: repo://examples/stowhouse.yaml
  - id: openwiki-source-4512a2b995b50ff34168e1ea
    resource: repo://internal/decompress/xz.go
  - id: openwiki-source-bd9d88b9ce4d27c2c9dfb800
    resource: repo://internal/decompress/zstd.go
  - id: openwiki-source-ef8e5050bf8582e4e67431dc
    resource: repo://internal/format/cargo/cargo.go
  - id: openwiki-source-4ee7abf9ba657244e0f7ac0b
    resource: repo://internal/format/goproxy/goproxy.go
  - id: openwiki-source-e0eb8f594c946450d73c2c7b
    resource: repo://internal/format/npm/keys.go
  - id: openwiki-source-a6b412cf0fb03e63b8c8b6af
    resource: repo://internal/format/npm/npm.go
  - id: openwiki-source-016bbaa48be27d9be36d7dad
    resource: repo://internal/format/pypi/pypi.go
  - id: openwiki-source-44728f1e10595da7c1c52867
    resource: repo://internal/upstream/flight.go
  - id: openwiki-source-3185ae86db0b2fd21aa05167
    resource: repo://internal/urlguard/urlguard.go
---

# Proxy formats: npm, PyPI, Go and Cargo

A proxy repository (`type: proxy`) caches an upstream registry and applies
policy on the way out. Every handler **rewrites** metadata rather than passing
it through (ADR 0003): refused versions disappear and artifact URLs point back
at stowhouse; a direct request for a refused artifact is 403 with the reason.

## Shared upstream client

`internal/upstream` (one `Client` per repository) treats upstream as
unreliable:

| Behaviour | Setting (default) |
|---|---|
| Metadata cached, then revalidated with a conditional GET | `upstream.metadata_ttl` (5m; 0 revalidates every request) |
| Serve a cached document past its TTL when upstream fails or the breaker is open | `upstream.max_stale` (24h) |
| Cache upstream 404s | `upstream.negative_ttl` (5m) |
| Circuit breaker per client | `breaker.failure_threshold` (5), `breaker.open_for` (30s) |
| Request timeout, including the body | `upstream.timeout` (60s) |
| Size limits | `max_metadata_bytes`, `max_artifact_bytes` (0 = none; cargo defaults to 50 MiB) |

Artifacts are immutable: fetched once, verified, stored by content in the blob
store, then served without asking upstream again. Concurrent requests for the
same key are coalesced into one fetch that runs detached from any single
caller's cancellation (`flight.go`, a singleflight without the dependency).
Expired negative-cache entries are deleted by the cluster GC every
`policy.gc_interval`.

### SSRF allowlist (`internal/urlguard`)

Artifact URLs come from upstream metadata, which stowhouse does not control.
It fetches only from the upstream URL's own scheme and host, or over https on
port 443 from hosts in `upstream.artifact_hosts` (PyPI default
`files.pythonhosted.org`, Cargo default `static.crates.io`, npm none).
Redirects are checked hop by hop (at most 5), metadata may only redirect
within its origin, and https never downgrades to http. A refused redirect is
502 and does not trip the breaker. Runtime repositories are additionally
behind `internal/netguard`'s denylist of internal addresses.

## npm (`internal/format/npm`)

- Serves full and abbreviated packuments and tarballs.
- The rewrite streams with `encoding/json/jsontext` in **two passes** over the
  cached document (one to collect versions and publish times, one to write),
  holding one version manifest at a time, so memory scales with the number of
  versions, not the document size. Refused versions leave `versions` and
  `time`; dist-tags pointing at them are repointed or dropped.
- Abbreviated packuments are derived from the cached full one (the registry's
  abbreviated form lacks `time`, which `min-age` needs).
- A tarball whose version has no usable `dist.integrity` or `dist.shasum` is
  refused with 502; a packument whose `name` is not exactly the requested
  name is 502.
- npm prints the 403 body, so users see the refusal reason.
- `GET /-/npm/v1/keys` returns the upstream registry's signing keys, cached
  as an upstream document (at most 1 MiB), parsed and written again; a
  malformed upstream document is 502. This lets `npm audit signatures` check
  `dist.signatures` of relayed packuments against the registry that signed
  them (`internal/format/npm/keys.go`; see
  [Supply-chain controls](../concepts/supply-chain-controls.md)).

## PyPI (`internal/format/pypi`)

- Serves the simple API (PEP 503 HTML and PEP 691 JSON by `Accept`),
  distribution files and PEP 658 metadata files.
- Upstream is asked only for PEP 691 JSON (api-version 1.x); HTML is rendered
  from it, so the upstream index must implement PEP 691.
- A version's publish time is the earliest PEP 700 `upload-time` of its files;
  each file of an allowed version is also judged by its own upload time
  (`EvaluateUpload`), so a wheel added later to an old release can still be
  held back by `min-age`.
- pip and uv print only the 403 status; the reason is in the audit log.

## Go (`internal/format/goproxy`, ADR 0011)

- Serves the GOPROXY protocol from `upstream.url` (default
  `https://proxy.golang.org`). `/@v/list` drops refused versions; `/@latest`
  answers the highest allowed version.
- **Checksum database verification.** Before a zip or go.mod is cached, its
  `h1:` dirhash is compared with the record in the configured checksum
  database (`go.sumdb`, default sum.golang.org with the go command's key),
  looked up and verified with `golang.org/x/mod/sumdb` (signed tree head,
  inclusion proof, fork detection). A mismatch, an unverifiable answer or an
  unknown version is 502, never cached, audited as a deny by rule
  `go-checksum-database` and counted in `stowhouse_integrity_failures_total`.
  Zips are spooled to `TMPDIR` (up to 500 MiB each) to hash.
- **Database passthrough.** The checksum database is proxied at
  `/repository/<repo>/sumdb/<name>/` through a second upstream client
  (metrics label `<repo>/sumdb`), so clients keep `GOSUMDB` on and verify
  through stowhouse.
- Cached modules are served without the database; an outage only blocks
  uncached modules.
- `go.private_patterns` (GONOSUMDB syntax) are never fetched or looked up:
  404, so their names never leave the cluster.
- Clients must set `GOPROXY` to stowhouse **alone** (no `,direct`), because
  the go command treats 404 as "try the next proxy". The go command sends
  credentials over https only, so TLS is required once anonymous read is off.

## Cargo (`internal/format/cargo`)

- Serves the sparse index protocol, read-only, from `upstream.url` (default
  `https://index.crates.io`). Each index file is rewritten line by line;
  allowed lines pass byte for byte. A crate whose every version is refused is
  403 with the reasons, which cargo prints.
- `config.json` is stowhouse's own: `dl` points at
  `/repository/<name>/api/v1/crates/{crate}/{version}/download`;
  `auth-required` is true unless anonymous read is on; there is no `api`, so
  `cargo publish`, `search`, `yank` and `login` do not work.
- Every index line must name the requested crate and list a version once, or
  the file is 502; lines over 2 MiB refuse the file.
- A download is looked up in the cached index (never taken from the request)
  and its SHA-256 must equal the line's `cksum`; a mismatch is 502, audited as
  a deny by `cargo-checksum`.
- Publish time is the line's `pubtime`. OSV matching treats crate names
  case-insensitively with `-` equal to `_`.
- Index responses carry a strong ETag that covers the verdicts and no
  `Last-Modified`.

## Maven (`internal/format/maven`, ADR 0027)

A `maven` proxy defaults its upstream to Maven Central and `max_artifact_bytes` to 2 GiB, and serves GET and HEAD only. Metadata is parsed and rendered again, never passed through: refused versions are left out of `<versions>`, `<latest>` and `<release>` are recomputed in Maven's version order so version ranges resolve to an allowed version, and an artifact whose every version is refused answers 403 with the reasons. A document naming another groupId or artifactId than its path is refused with 502. File checksums are checked against the `.sha1` the upstream publishes (`maven-checksum`). Hosted and group Maven repositories are on [Hosted formats](hosted-formats.md).

## apt (`internal/format/apt`, ADR 0037)

An `apt` proxy names the archive (`upstream.url`), the keys its releases must be signed by (`apt.keyring_files` or inline `apt.keys`; a runtime repository may use only inline keys), the distributions it serves and the architectures searched. Only `dists/<distribution>/` and `pool/` are served. `InRelease` or `Release` plus `Release.gpg` is verified through `internal/pgp` (a thin strict layer over ProtonMail/go-crypto's v2 OpenPGP API: no SHA-1, MD5 or DSA, RSA of at least 2048 bits, keys valid when they signed, no unsigned text before or after a clearsigned message), then indexes are checked against its hashes and each `.deb` against its index entry, with a refused `.deb` audited as `apt-checksum`. Packages indexes may be gzip, xz or zstd.

## rpm (`internal/format/rpm`, ADR 0047)

An `rpm` proxy mirrors one rpm repository whose `repodata/` sits under `upstream.url`. `repomd.xml` is served only after `repomd.xml.asc` verifies over it with the configured keyring; a bad signature is 502 and counted in `stowhouse_integrity_failures_total`. A repository may opt out of signature verification only with `verify_repomd: false` and an https upstream, never silently. The listed metadata files are checked against `repomd.xml`, and by default the primary metadata is filtered so refused packages disappear from it (`filter_metadata`, spooled with a bounded number of concurrent builds). Metadata may be gzip, xz or zstd (Fedora 39 and later and EPEL publish zstd).

## Decompression (`internal/decompress`)

The apt and rpm proxies and hosted apt read compressed data an outsider controls, so one package decodes it with explicit limits. zstd uses `klauspost/compress` with the window and memory capped at 64 MiB and one decoder thread; xz uses `ulikunitz/xz` behind a check that reads the stream's block headers and LZMA2 chunk headers and refuses a dictionary above 64 MiB before decoding. Output is limited with an error, never silent truncation, and every call site uses these constructors. Fuzz targets cover both.

## OCI

OCI proxies and groups are on [OCI registry](oci-registry.md).

## Client configuration in brief

| Client | Points at | Token |
|---|---|---|
| npm | `registry=https://host/repository/<npm>/` | `_authToken` (Bearer) |
| pip | `index-url = https://token:stw_...@host/repository/<pypi>/simple/` | Basic; or `~/.netrc` |
| uv | `UV_DEFAULT_INDEX` or a named `[[tool.uv.index]]` | Basic |
| go | `GOPROXY=https://host/repository/<go>` alone, `GOPRIVATE` for private modules | `.netrc` (https only) |
| cargo | `[registries]` sparse index URL in `~/.cargo/config.toml` | bare token in credentials |

Full examples are in `docs/operations.md`, "Client configuration".

## Related pages

- [Policy engine, OSV feed and dry-run](../concepts/policy-and-osv.md)
- [OCI registry](oci-registry.md)
- [Hosted formats: apt, rpm and Maven](hosted-formats.md)
- [Hosted and group repositories](../concepts/hosted-and-group-repositories.md)
- [Request pipeline and package map](../architecture/request-pipeline.md)
