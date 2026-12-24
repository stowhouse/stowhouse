---
type: format
title: "OCI registry: hosted, proxy and group"
description: How stowhouse serves container images through the OCI distribution API under /v2/, as hosted repositories that accept pushes, as proxies of upstream registries with digest verification, and as groups, and how policy, signatures and attestations apply to images.
tags: [oci, container-images, registry, proxy, group, referrers, cosign]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-b6d670c32be055c29aa18093
    resource: repo://docs/adr/0021-oci-registry.md
  - id: openwiki-source-60c644e31468e2df6ea7cf4c
    resource: repo://docs/adr/0030-oci-proxy.md
  - id: openwiki-source-bfb15cf20b9b078b7a468c70
    resource: repo://docs/adr/0041-oci-group-repositories.md
  - id: openwiki-source-d65c6e1aa43daf2abe5bdc92
    resource: repo://docs/ROADMAP.md
generated: { by: "claude-code", at: "2026-12-06T03:02:30.900Z" }
---

# OCI registry: hosted, proxy and group

stowhouse speaks the OCI distribution API at the host root under `/v2/`. It follows the same repository model as the package formats: a repository is `hosted`, `proxy` or `group`, and every request is judged by the repository's policy rules (see [Policy and OSV](../concepts/policy-and-osv.md)).

## Routing (ADR 0021)

- **Path-based names.** The first path segment after `/v2/` names the stowhouse repository and the rest is the image name, so an image is `stowhouse.example.com/images/library/nginx:1.27`. A reference with no image after the repository is answered `NAME_UNKNOWN`.
- **`/v2/` is a built-in route** and picks the repository from the same route map as `/repository/`, file and runtime repositories alike, behind the repository's authentication. The distribution spec fixes `/v2/` at the host root, so behind a reverse proxy stowhouse must own the root of its host for OCI clients; a `server.base_url` path prefix does not apply to them.
- **Repository names** must also be valid spec path components, since clients refuse other references.

## Hosted repositories

A hosted `oci` repository serves pulls (manifests by tag or digest with `Docker-Content-Digest` and ETag handling, blobs, tag lists) and accepts pushes of blobs (monolithic and chunked uploads, with upload sessions kept in Postgres so any replica can continue one) and manifests. The referrers API lists artifacts, such as signatures, SBOMs and attestations, that name an image as their subject. Pushed content passes the publish-stage policy rules and the storage quota like any hosted upload, and manifests are checked against the blobs and child manifests they reference. `make oci-conformance` runs the distribution-spec conformance suite, which is part of the M3 exit. Its coverage has known gaps the roadmap tracks as follow-ups: the pinned suite is the one OCI replaced in April 2026, it runs only against a hosted repository and a one-member group (never a proxy), no containerd or containers/image client is tested, and staying sha256-only is not yet recorded against the spec's `digest-algorithm` (`docs/ROADMAP.md`).

## Proxy repositories (ADR 0030)

- **Tags are metadata.** A manifest fetched by tag is a metadata document with `metadata_ttl`, revalidation, stale serving within `max_stale` when the upstream is down, and a cached negative answer. Its digest is the SHA-256 of the bytes stowhouse received, not a header the upstream sent.
- **Digests and blobs are immutable artifacts.** They are fetched once with the requested digest as the expected value, stored by content and served from the store afterwards. Bytes that do not match are never indexed or served: the client gets 502 and the refusal is audited under the reserved rule `oci-digest` and counted in `stowhouse_integrity_failures_total`.
- **Every manifest request asks upstream for all four media types**, indexes first, and the proxy caches one representation per tag and serves it as stored.
- **Upstream authentication** (bearer realms and credentials, ADR 0022) is handled by the shared upstream client. Docker Hub, ghcr.io and similar registries are the tested upstreams.

## Group repositories (ADR 0041)

A group of OCI repositories lists `members` (hosted and proxy), an optional `writable_member` and `exclusive` names, as for the other formats, and is served under `/v2/<group>/`. Image names play the role package names play elsewhere, and token path patterns scope images through every member.

- **First member that has it wins**, hosted members first, in order, and the answer is streamed, never buffered.
- **A hosted image name is never completed from a public registry.** When every hosted member misses, the group asks whether any of them holds the image name at all; if one does, the answer is 404 and no proxy is asked, so a public image cannot add a tag or digest to an internal name. This is the dependency-confusion defence for images.
- Writes go to the writable member, which authorizes them against itself.

## Signatures, attestations and SBOMs

Cosign signatures and attestations are stored beside an image as referrers. A `signature` or `provenance` rule can require them, verified by the sigstore adapter, and SBOM documents attached to an image are indexed and scanned like other SBOMs. See [Supply-chain controls](../concepts/supply-chain-controls.md). Promotion of OCI images between repositories, copying referrers before the image, is a documented follow-up and not yet built.

## Tests

`oci_test.go`, `oci_proxy_test.go`, `oci_group_test.go` and `oci_signatures_test.go` in `test/e2e` drive real clients (`crane` and cosign); the proxy test also has an online variant for Docker Hub and ghcr.io. See [Build, test and release](../development/build-test-and-release.md).

Related: [Proxy formats](proxy-formats.md), [Hosted formats](hosted-formats.md).
