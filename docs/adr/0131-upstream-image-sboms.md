# 0131 SBOMs attached to upstream images, indexed by an oci proxy on request

Date: 2026-12-24
Status: Accepted (issue #449). Amends 0036, which had proxies look for none,
0042 (what the `vulnerability` rule makes of such an SBOM) and 0090 (the same for
the `licence` rule).

## Context

Many images on Docker Hub and ghcr carry an SBOM that BuildKit made with them. An
oci proxy caches the image and says that it has none, unless somebody makes one
and uploads it. ADR 0036 left the look-up out for two reasons: it costs requests
that registries count, and the vulnerability rule treats a version with a scanned
SBOM better than one without. Whoever can push a bad image can attach an SBOM that
lists nothing.

## Decision

1. **`oci.index_upstream_sboms` of an oci proxy, off by default.** Without it a
   proxy sends no request that it did not send before. It is refused on hosted
   repositories, which index what is pushed anyway, and on groups.
2. **Such an SBOM never helps an image.** It is stored with a source of its own,
   `oci-upstream`. Rules judge an image as if it were not there, and only where
   that lets the image through do they look at it, for a reason to refuse:
   - `vulnerability`: without a full scan of an SBOM of any other source the
     version is unscanned and `on_unscanned` decides. If that allows it, a finding
     in the upstream's SBOM that the rule refuses, refuses it.
   - `licence` with `sbom` in `sources`: the licence stays unknown and
     `on_unknown` decides. If that allows it, a refused licence in the upstream's
     SBOM refuses it.
   - WASM plugins are not given it, nor its scans: they could not tell it apart.

   So turning the setting on refuses more or the same, never less.
3. **Any other SBOM goes first.** If the image has one, no look-up is made. One
   that comes later decides alone (for `vulnerability`, once it is scanned). The
   same document from an upload, a push or a verified attestation takes over the
   row, and then counts; the scan generation moves with it, so that no decision
   made before is reused. The other way round nothing changes. Upstream SBOMs have
   four places of their own per version, so they cannot use up the 32 others.
4. **Only BuildKit's attestation manifests.** The index that the client pulled
   names them, so an image without one costs nothing to find out. The referrers API
   and cosign's `.sbom` and `.att` tags would each cost one request or more for
   every image, nearly always to learn that there is nothing. Attestations that a
   signature or provenance rule reads are indexed as before (ADR 0036).
5. **Per platform, when its manifest is pulled.** Not for every platform an index
   lists: most are never pulled. The cost is one manifest `GET`, which Docker Hub
   counts as a pull, and one blob `GET` for each SBOM (usually one, at most four).
6. **In the background.** The pull queues a look-up and is answered. Two run at a
   time in a replica, 256 wait, and more are dropped and counted; each ends after
   two minutes, or when the server closes. A refused manifest is not looked up.
7. **It cannot harm pulls.** Its requests are sent only while the circuit breaker is
   closed. Their failures do not count towards opening it, and nor does a
   `Retry-After`. An offline repository looks for nothing.
8. **Each image once.** A stored SBOM settles it for good. Otherwise a replica
   remembers for a day what it looked at, 4096 images per repository, and what it
   read stays cached, so that looking again after that costs nothing. An outage is
   tried again by a pull after 5, 10, 20 and 40 minutes, and then after a day; it
   also stops the repository's look-ups for a minute. A 404, a refusal or content
   that is not what was named is an answer and is not asked for again that day.
9. **The content is untrusted.** The limits are those of a push: 16 MiB per
   statement, the first 8 layers, 50,000 components, 64 levels. The index
   must list the image that the attestation manifest is about, digests are verified,
   and the statement must name the image's digest as its subject.
10. **Reading is not seeing.** The attestation manifest is cached as a document, not
    as an artifact. As an artifact it would have a first-seen time, and an upstream
    could let any manifest come of age for `min-age` by calling it an attestation.
11. **They stay in this installation.** Bundles and replication leave them out. The
    other site's proxy can look for itself, and a release that does not know the
    source would count them as the operator's.
12. **A replication source may set the key** in a proxy that is taken over (ADR
    0125): it can only add refusals, and requests to an upstream that the target
    allows.

## Alternatives

- **Counting them as scanned**, by a second key. Left out: nobody has asked for it,
  and it hands the decision to whoever made the image. Who trusts an upstream's
  SBOM can download it and upload it, and then answers for it.
- **Only showing them.** Safe too, but a finding is a finding: an image whose own
  SBOM lists a vulnerable library is no better for having said so.
- **A mark in the database for each image looked at.** It would spare a second
  replica its look-up, and needs cleaning up. The cached document and the stored
  row do nearly the same.
- **Looking when the index is pulled**, for all platforms. More requests, for
  images that nobody runs.
- **VEX documents** in the same manifests. A VEX document clears findings, and only
  those of senders a rule names count (ADR 0101). They are not read.

## Consequences

- The first pull is not judged by the SBOM: it is found after it. Later pulls are,
  once it is scanned.
- An image that is pulled by its platform's digest, and whose index nobody has
  pulled through the repository, has no known index and is not looked at. With
  several indexes, the first one seen counts.
- An index has no SBOM of its own, as for hosted images.
- Rows are by image name and digest, not by repository, like all SBOMs. What one
  proxy found holds against the same image in other repositories too, and
  still does after the setting is turned off.
- An upstream can have its own images refused by listing vulnerable components. It
  could also just stop serving them.
- A release before this one refuses the key, and takes stored rows for the
  operator's. The upgrade note says what to do before a rollback.
- No migration: the source is a text column.

| Predicate | Test |
|---|---|
| No verdict gets better, for every combination of own SBOMs, `on_unscanned`, `on_error` and `on_unknown` | `scan.TestUpstreamSBOMNeverHelps`, `policy.TestLicenceUpstreamSBOM` |
| Plugins do not see it; an upload of the same document counts at once | `scan.TestFactsUpstreamSBOM`, `sbom.TestLicenceFactsUpstream` |
| Precedence, separate places, on PostgreSQL and in memory | `meta` conformance `SBOMUpstream` |
| Requests per image, once; other content is not indexed | `oci.TestProxyUpstreamSBOM`, `oci.TestProxyUpstreamSBOMRefused` |
| Outages, open breaker, full queue, closing server | `oci.TestProxyUpstreamSBOMOutage`, `…BreakerOpen`, `…Later`, `upstream.TestBackground`, `server.TestBackgroundPool` |
| No age from being called an attestation | `oci.TestProxyUpstreamSBOMDecoy` |
| Not exported, not replicated | `bundle.TestUpstreamSBOMs`, `replication.TestFeedUpstreamSBOM` |
| crane through a proxy: served, indexed, then refused; never let through | `e2e.TestOCIUpstreamSBOM` |
