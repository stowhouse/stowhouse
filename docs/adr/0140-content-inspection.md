# 0140 Content inspection: SBOMs stowhouse generates, native OSV matching, secrets

Date: 2026-12-25
Status: Accepted. Amends 0036 (a fourth way an SBOM arrives), 0042 (a scan
driver that runs no program, and findings that are not vulnerabilities) and 0072
(the OSV records are matched against SBOM components too, and in the version
order of dpkg and apk).

## Context

stowhouse knows what is inside an artifact only when somebody tells it: CI
uploads an SBOM, pushes one beside an image, or an attestation carries one (ADR
0036). The findings come from a Trivy or Grype binary the operator installs (ADR
0042). An installation without both sees nothing: an image pulled through a proxy
or pushed by a team that has no SBOM step is "unscanned", and the choice is
between refusing it and not looking. The bytes are in the blob store all the
while. Nexus and Artifactory sell looking at them as a separate product.

The same bytes hold another thing nobody uploads a document about: the private
key or token left in a layer.

## Decision

1. **`inspect.enabled`, off by default.** With it stowhouse reads the content it
   holds and writes down what it finds. `inspect.repositories` names the
   repositories; empty means every hosted repository and every oci proxy.
   Inspected are: the files of hosted versions, the image manifests of hosted oci
   repositories, and the image manifests an oci proxy has cached. Not inspected:
   the caches of proxies of other formats (ADR 0072 judges those by coordinates,
   which is exact where the upstream is the ecosystem's registry), image indexes
   (their platform images are), artifacts that are no image (a manifest with a
   subject, Helm charts and other artifact types), and Docker schema 1.
2. **A pure-Go extractor (`internal/inspect`), no new dependency.** It reads tar
   (bare, or under gzip, zstd or bzip2) and zip, applies the layers of an image lowest first with
   whiteouts and opaque directories, and recognises:
   - dpkg (`var/lib/dpkg/status`, and `status.d` of distroless images) and apk
     (`lib/apk/db/installed`), named for the release in `etc/os-release`;
   - Python (`*.dist-info/METADATA`, `*.egg-info/PKG-INFO`), npm
     (`package.json` under `node_modules` or at an archive's `package/`), Java
     (`pom.properties` in jars, wars and ears, nested ones too; the manifest
     where there is none), Go (the build information of binaries, by
     `debug/buildinfo`), Ruby (`specifications/*.gemspec`), .NET (`*.deps.json`)
     and PHP (`vendor/composer/installed.json`).

   Each component has a package URL, name, version, declared licence, the path it
   was found at and, in an image, the digest of the layer.
3. **Everything read is hostile.** Nothing is written under a name an archive
   chose, nothing is executed, no link is followed. One inspection is bounded:
   `inspect.max_artifact_bytes` stored (4 GiB), `inspect.max_unpacked_bytes`
   decompressed in all (8 GiB), 2,000,000 entries, archives four deep, 512 MiB
   for one file that is parsed or spooled, a ratio of 500 between a compressed
   stream and what comes out of it, 50,000 components, 1,000 secrets, and
   `inspect.timeout` (15m). Over a limit the whole inspection is recorded as
   `skipped` with the reason: half an inventory would read as a whole one. A
   malformed file inside is left out and the rest is read. A panic in a parser
   is that artifact's outcome, not the replica's end. Four fuzz targets run over
   the archive walker and the parsers.
4. **The inventory is a CycloneDX 1.5 SBOM with the source `generated`**, stored
   where uploaded SBOMs are (ADR 0036) and beside them. So component search, the
   licence report, the `licence` rule's `sbom` source, the scanners and the VEX
   export read it without a change. It is deterministic, so inspecting the same
   bytes twice stores one document; a newer extractor's document replaces the
   older one for the same bytes, and only generated ones are ever replaced.
5. **It counts like an uploaded SBOM, not like an upstream's (ADR 0131).** An
   upstream's SBOM is a claim by whoever made the image. This one is what
   stowhouse read in the bytes, which is all a scanner given the image would
   have. It can still be incomplete (see Consequences).
6. **A scan driver `osv` that runs no program.** `scan.scanners: [{name: osv,
   driver: osv}]` matches the indexed components of every SBOM, uploaded or
   generated, against the OSV records the sync already keeps
   (`osv.vulnerabilities`, ADR 0072). It is a scanner like the others: results
   per SBOM and scanner, the fleet page, JSON, CSV and SARIF, `finding.detected`,
   KEV and EPSS, waivers and VEX, and the `vulnerability` rule. Its database
   version is a digest of the feeds' state, so a sync that changed something
   rescans everything once, as a Trivy database update does. Before the first
   sync its scans fail and the version stays unscanned. It refuses to start
   without `osv.enabled` and `osv.vulnerabilities`.
7. **dpkg and apk version orders** join the orders of ADR 0072, for the
   `Debian:`, `Ubuntu:` and `Alpine:` ecosystems of OSV. A component is matched
   by its package URL: `pkg:deb/debian/…?distro=debian-12` in `Debian:12`, by
   its source package where the record names that. The operator adds those
   ecosystems to `osv.ecosystems`: stowhouse does not guess which distributions
   are worth 100 MB of records each.
8. **Secrets: few rules, each with a structure to check.** Private keys in PEM
   with a body; an AWS access key id with a secret access key within 512 bytes;
   GitHub tokens (with their checksum) and fine-grained tokens; GitLab, Slack and
   npm tokens; Slack webhook URLs. No rule on entropy or on a variable's name:
   a list nobody reads finds nothing. The first 1 MiB of each file is read.
   `inspect.secrets: false` turns it off.
9. **The value of a secret is never stored, logged, audited or sent.** A finding
   has the rule, the path, the layer, the line and an excerpt made of the fixed
   prefix that identifies the kind (`ghp_...`, `-----BEGIN RSA PRIVATE KEY-----`)
   and words. Nothing derived from the secret part is kept, not a hash either:
   a hash of a short token can be searched.
10. **A secret is a finding of a scanner named `stowhouse-secrets`**, on the
    generated SBOM, in the model of ADR 0042 with four fields added: `kind`
    (`secret`), `layer`, `line`, `excerpt`. No table changes. Its id is
    `secret:<rule>`, its package the file's path, its severity high. So it is on
    the vulnerabilities page and in the exports and webhook beside the
    vulnerabilities, and `kind=` filters either. The name is reserved: no
    configured scanner may have it.
11. **No rule judges secrets.** The `vulnerability` rule reads the configured
    scanners only. A leaked key is not fixed by refusing the artifact, the key
    has to be revoked, and a rule that blocked on a pattern match would be
    turned off after its first false positive. The API reports their gate as
    `open`, and the pages offer no waiver for them: one would change nothing.
12. **One replica inspects, in the job framework** (job `content-inspect`, lock
    `content-inspect`, `inspect.concurrency` artifacts at once, default 1). What
    is left to do is a query: content held, minus the rows of a table
    `inspections` (migration 0071) keyed by coordinates and digest. So it
    resumes on another replica after a failover, and content from before the
    setting was turned on is the backlog, oldest first. An outcome is `done`,
    `skipped` (what the bytes are; not tried again until the extractor changes)
    or `failed` (what the moment was: a layer not cached yet, the store down;
    tried again after 5 minutes, doubling, nine times).
13. **Publishing is not held for it.** A publish or a pull is answered at once;
    the SBOM follows within `inspect.poll_interval` (1m) plus the time to read,
    and its scan within `scan.poll_interval` after that. In that window the
    version is unscanned and `on_unscanned` of the `vulnerability` rule decides,
    as it does for an SBOM that CI uploads late.
14. **Followed by** `GET /api/v1/inspections`, metrics
    `stowhouse_inspect_*`, audit events `sbom_generate` and `secret_detect`
    (principal `system`), and the jobs page.

## Alternatives

- **Embed Trivy or Grype as a library.** Hundreds of dependencies, cgo in places,
  and a vulnerability database to distribute. ADR 0042 said no to that and this
  does not take it back.
- **Run the operator's Trivy on the image itself** (`trivy image`). It needs the
  scanner, which is the thing some installations lack, and gives a list of
  findings and no inventory to search or to scan again tomorrow.
- **Inspect at publish time, before answering.** A 2 GiB image would hold the
  push for minutes, and a bug in a parser would refuse publishes.
- **A table and pages of their own for secrets.** Everything a finding needs
  exists for vulnerabilities; a second model would repeat the exports, filters,
  webhook and rights.
- **Treat a generated SBOM like an upstream's.** Then inspection could never make
  an image "scanned", and an installation with `on_unscanned: deny` and no CI
  uploads, which is who this is for, would gain nothing.

## Consequences

- **An empty inventory is not a clean bill.** An image built from scratch, with
  its package database removed, or made of files no rule here recognises yields
  an SBOM with few components, and a scan of that finds little. For a
  `vulnerability` rule it is scanned all the same. Trivy and Grype given the
  same image have the same limit. Whoever must not rely on it keeps requiring an
  uploaded SBOM or provenance by another rule.
- **With Trivy or Grype configured as well**, each scans the generated SBOMs too
  and reports separately; a version is scanned when every configured scanner has
  scanned every SBOM of it, and the rule refuses on any of them. The `osv` driver
  knows what OSV publishes for the ecosystems listed; the scanners' own databases
  know distributions and advisories it does not, and the reverse.
- OSV's Debian records often carry no severity; such a finding is `unknown` and
  a rule with `max_severity` decides about it as about any unrated finding.
- Each poll reads the list of held content to find what is new. That is one
  query; on an installation with millions of files it is the cost of the
  feature and is why the poll interval is a setting.
- Turning `inspect.secrets` off hides the secret findings from the listings; the
  stored results stay with their SBOMs until those go.
- Generated SBOMs take one of a version's 32 SBOM places per file or image.

## Not built

- **rpm.** The package database of current RPM distributions is SQLite, and
  reading it needs a SQLite reader: none is in the dependency set, and the
  pure-Go ones are large. Images of RHEL, Fedora, SUSE and Amazon Linux get an
  inventory of their language packages only. Use Trivy or Grype on an uploaded
  SBOM for those.
- **xz archives**, Rust binaries (`cargo auditable`), Helm charts, and
  lockfiles as a source (they say what was meant to be installed, not what is
  there).
- **A package URL for a jar known by its manifest alone**: there is no groupId
  to make one of, so it is listed and matched against nothing.
- **Secrets by entropy, in files past their first 1 MiB, or verified against the
  service** that issued them (that would send the secret somewhere).
- **A page of its own for the inspection records**; the API and the jobs page
  have them.
- **Infrastructure-as-code scanning, static analysis, reachability analysis and
  proprietary vulnerability data** are out of scope.

## Tests

| What | Where |
|---|---|
| Layers, whiteouts, dpkg, apk, every language, nested archives, a jar by itself, the SBOM | `inspect.TestImage*`, `TestArchive*`, `TestCycloneDX` |
| Bombs, limits, traversal, truncation, cancellation | `inspect.TestLimits`, `TestMalformedAndCancelled`, `FuzzArchive`, `FuzzImage`, `FuzzParsers`, `FuzzSecrets` |
| Each secret rule, its near misses, and that no excerpt holds the value | `inspect.TestFindSecrets`, `TestImageSecrets` |
| dpkg and apk orders, package URL to ecosystem | `osv.TestDistributionOrders`, `TestFromPURL` |
| The osv driver, its database version and its configuration | `scan.TestOSVDriver`, `TestOSVDriverConfig` |
| Queue, outcomes, retries, secret findings, on PostgreSQL and in memory | `meta` conformance `Inspection*`, `SecretFindings` |
| The loop: scope, outcomes, replacement, timeout | `inspector.TestInspector*` |
| API, CSV, SARIF, rights, webhook payload | `api.TestSecretFindings`, `TestSecretsOff`, `TestInspectionsAPI`, `webhook.TestPlanSecretFinding`, `meta.TestWebhookSecretFindings` |
| Pages | `ui.TestVulnerabilitiesPageSecrets` |
| An image and a jar over HTTP to SBOM, findings, secret and refusal; the key in no answer or log | `e2e.TestContentInspection` |
