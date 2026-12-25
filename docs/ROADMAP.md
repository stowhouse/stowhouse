# Roadmap

## Name
To stow is to pack something away carefully, in its place, ready for use. stowhouse is the
house where packages are stowed: received from upstream or from your builds, checked, kept
and handed out on request.

## Goal
One Go binary that is a limit-free open-source alternative to Nexus and Artifactory: proxy,
host and group repositories with supply-chain policy built into the request path.

## Principles
- **Policy in the request path.** Decisions are per package version, cached. Denied
  versions are removed from the metadata the client sees, so resolvers choose an allowed
  version instead of failing on a 403 tarball.
- **Stateless nodes.** Blobs are content-addressed on a filesystem, S3, Azure Blob
  Storage or Google Cloud Storage; metadata is in Postgres from M1, so any node count
  shares one database. No embedded-only database.
- **A format ships only with real-client tests** (`npm`, `pip`, `uv`, `go`, `cargo`,
  `docker`) against recorded upstream fixtures. OCI must pass the conformance suite.
- **Pure Go, no cgo**, standard library first, few dependencies, each at least two weeks
  old. The project is a supply-chain target itself: signed releases, SLSA provenance,
  fuzzed parsers from M1.
- **Config is declarative** (one YAML file, then an API, the web UI and a Terraform provider
  on the same schema). The UI is a client of the admin API, not a second source of truth:
  every change it makes is a versioned, audited write that exports back to YAML, and
  repositories defined in the file are read-only in the UI. No hidden click-ops state.
- **No artificial limits** on components, requests or repositories.

## Architecture
```
client -> format handler -> policy engine -> cache/CAS -> upstream client
          (npm, pypi, ...)  (allow/deny/hold)  (fs | S3)   (stale-serve, breaker)
                              |
                         metadata store (Postgres), audit log, metrics
```
- `Format` interface: routes, metadata parse and rewrite, map request to coordinates
  (ecosystem, name, version).
- `Policy` interface: coordinates + upstream metadata -> allow, deny or hold, with a reason.
  Built-in rules in Go first; WASM plugins (wazero) in M4.
- Feeds: OSV malicious-package data synced in the background into the metadata store.

## Milestones
Each ends with an exit test. No dates until M1 gives a measured pace.

Status (2026-11-27): M0 done (`v0.0.1`). M1 done: its exit test is `make
e2e` (test/e2e); the offline variant gates every pull request in CI against
Postgres, and the online variant against the public registries runs weekly.
M2 is released as `v0.2.0` (Go and Cargo proxies, tokens, dry-run, Helm
chart; `make e2e` also runs real `go` and `cargo` through the server) and
runs on a test cluster. It is dogfooded in daily development instead of a
formal soak. M3 is in progress: its UI
slice (admin API, web UI, OIDC sign-in, runtime proxy repositories; exit
test part in `test/e2e/ui_test.go`) is released as `v0.3.0`. M4 and M5 are released as `v0.5.0`
(below), and the redesigned web UI, with pages for every admin API feature, as `v0.6.0`. Released as
`v0.4.0`: runtime policy rules with versioned restore (diff, restore,
changes log; ADR 0017) and the hosted, group and RBAC slice: hosted npm,
PyPI and generic repositories (ADR 0018), group repositories with
exclusive hosted names against dependency confusion (ADR 0019), `write`
and `delete` scopes, path patterns and runtime robot tokens (ADR 0020),
all also at runtime, with real-client exit tests (`npm publish`, `uv
publish`, installs through a group). The web UI pages for robot tokens
(list, create with the token shown once, revoke) have landed since, and later
rotation in place and a maximum lifetime (ADR 0083). Hosted OCI repositories (ADR 0021) serve `/v2/<repo>/<image>`: pull, push with
upload sessions that work across replicas, cross-repository mounts, deletes,
opt-in immutable tags and the referrers API, with crane, oras, helm and cosign
tests and the distribution-spec conformance suite passing in CI. Oci proxies
of Docker Hub and ghcr.io are in (ADR 0030: cached, digest-verified, `min-age`
from the first time stowhouse saw a digest, with a crane pull exit test), and
so are oci group repositories and runtime oci repositories in the API and UI
(ADR 0041: hosted-first, image names held by hosted members never taken from
proxies, refusals final, merged tags and referrers; the conformance suite
passes against a group, and read-only through a proxy of another node and a
group with a proxy member). `/v2/_catalog` lists what the caller may pull, and
oci proxies of Amazon ECR, Google Artifact Registry and Azure ACR use the
server's cloud identity (ADR 0079; tested against fakes, not a real cloud). Workload identity (GitHub Actions and Kubernetes
service account OIDC tokens verified against the issuer's keys and mapped to
scoped grants, ADR 0023) has landed, from the configuration file and as
runtime federation rules through the admin API, applied by every replica
within the poll interval. The M3 exit test's workload identity part
(`test/e2e/workload_exit_test.go`) runs offline in CI, with its oci part (push and pull with OIDC only);
the real GitHub Actions token variant runs in the weekly online job.

M4 is done. Its groundwork: policy rule types are registered with typed
parameter blocks, rules are evaluated per stage (metadata, artifact, publish,
promote), and hosted repositories judge every publish before storing it (ADR
0024). Sigstore bundle verification runs against an embedded public-good
trusted root (or a file, or opt-in TUF refresh) with attestation storage (ADR
0025). The `provenance` and `signature` rule types verify sigstore bundles
against the trusted root, a named signer and the digest of the bytes served,
published or promoted, using only the attestation hint in metadata listings,
and hosted npm and PyPI repositories accept attestation uploads (ADR 0034).
npm provenance (SIG-3: `dist.attestations`, `/-/npm/v1/attestations/<pkg>@<ver>`
on proxy, hosted and group repositories), PyPI attestations (SIG-4: PEP 740
through the Integrity API; `uv publish` uploads them) and OCI cosign
signatures and attestations (SIG-5: sigstore-bundle referrers and legacy
`.sig`/`.att` tags, hosted and proxy; keyless and key-based signatures verify
and an index's signature covers its platform manifests by default) feed those
rules; a keyless signer's source repository comes only from its Fulcio
certificate. A `signature` rule can also check the OpenPGP signatures beside
Maven files and the npm registry's signatures (ADR 0115). Also in: the `dependency-confusion` rule protects proxy
repositories on their own (internal name patterns, names claimed by any hosted
repository of the format, and typosquats one edit from an internal name, held
for review by default; ADR 0032); a `licence` rule with SPDX allow/deny lists,
`on_unknown` (default warn) and per-package exceptions, judging npm, PyPI,
Cargo and hosted licences against an embedded SPDX License List 3.29.0 (ADR
0031) and, on request, Maven POMs with their parents and stored SBOMs (ADR
0090); a `wasm` rule that runs WebAssembly plugins in wazero, pinned by SHA-256
and refused at load on mismatch, with no host capabilities, per-repository
instance pools, a per-evaluation timeout and memory cap, and a versioned JSON
ABI (ADR 0033; `examples/policy-plugin` is a Go plugin built with the standard
toolchain); SPDX 2.x (JSON, tag-value, RDF/XML), SPDX 3.0 (JSON-LD) and
CycloneDX (JSON, XML) SBOMs stored as received, uploaded
with a publish token through `PUT /api/v1/hosted/{repo}/sboms/{name}/{version}`,
indexed per component, shown per version and searched by component in the
admin API and web UI (ADR 0036); stored SBOMs rescanned out of process by an operator-provided Trivy or
Grype whenever its database changes, with a `vulnerability` rule that refuses
versions above a severity at download, publish and promotion (ADR 0042), a
page and API of the findings across repositories with their gate status, a
SARIF 2.1.0 export and a full rescan on an administrator's request (ADR 0055);
proxied versions judged by OSV's own vulnerability records, kept from the same
sync on request, with an `osv-vulnerability` rule and a listing of what the
proxies have cached (ADR 0072); both rules also by CVSS score, by CISA's KEV
catalog and by EPSS, with a grace period for new advisories (ADR 0099);
waivers of single advisories with a reason and an expiry, exported as OpenVEX or
CycloneDX VEX, and VEX documents attached to hosted versions, which a
`vulnerability` rule follows only from senders it names (ADR 0101); a report of the licences that hosted and cached
versions declare and SBOMs list, by repository, with CSV of it and of the
findings (ADR 0089); and
promotion between hosted repositories (`POST /api/v1/promotions` copies an npm
or PyPI version, or an OCI image with its index, referrers and cosign tags,
from staging into a read-only prod repository in one transaction, with no
bytes copied; the target's rules judge it at the promote
and publish stages, using the licence declared at publish; the caller needs
read on the source and write on the target, a CI token or workload identity
works, and every promotion is audited in both repositories; ADR 0035;
proxy-cache promotion and dist-tags are ADR 0035's "Promotion extras" amendment). The M4 exit test (`test/e2e/supplychain_test.go`)
passes: only provenance-verified npm and PyPI versions and signed and attested
OCI images are promoted to prod, prod's rules judge every pull as well, the example
WASM plugin refuses an internal npm name at promotion and at publish, every
refusal names its rule and reason in the audit log, and a trusted-root
rotation refuses what passed before; see [supply-chain.md](supply-chain.md).

M5 is in progress. Landed: full-text package search (ADR 0026: `npm search` on
hosted and group repositories, `GET /api/v1/search` and a web UI search page,
on Postgres full-text search; ADR 0075: stored files by checksum, name, group
and version at `GET /api/v1/search/assets`, and maven, oci, apt and rpm proxy
caches in the index); HA hardening (ADR 0028: Postgres reads retried
across a failover, lost cluster locks detected, S3 retries with backoff, chart
spread and anti-affinity); Azure Blob Storage and Google Cloud Storage blob
stores (ADR 0082: tested against fakes and emulators, not a real cloud); S3
server-side encryption with a KMS key (ADR 0086: tested against a fake and MinIO, not AWS);
online blob garbage collection (ADR 0038: pinned
writes, a per-digest guard and a fail-closed trigger close the write/delete
race; off by default, a dry run when enabled, behind a brake, an ownership
marker and a post-delete check; `stowhouse gc`, `/api/v1/gc/runs`); a blob
integrity scrub (ADR 0080: `stowhouse gc check -verify`, and an opt-in,
rate-limited background scrub that reports damaged blobs and changes none);
retention
policies (ADR 0040: old, unused or surplus versions, files, cached versions
and OCI tags and manifests deleted online, with dry runs, arming, a brake and
`stowhouse retention explain`; ADR 0129: a block limited to versions or tags
by pattern; GC then frees the blobs); a trash can (ADR 0137: off by default,
versions and files deleted from hosted repositories by a client, an administrator
or retention are kept restorable for a set time, outside every quota, with
`/api/v1/trash`, `/ui/trash` and `stowhouse trash`; oci repositories, proxy
caches, replication targets and what an overwrite replaces are not covered); the registry
token flow and hostnames for OCI repositories (ADR 0144: off by default, `GET /v2/token`
issues short tokens that are checked against the credential they were issued for at
every use, with `basic`, `bearer` or both challenges; `oci.hosts` maps a hostname or one
wildcard to a repository; no port per repository, and no trash for images); quotas (ADR 0044: an
opt-in hard `quota.max_bytes` per hosted repository, and `quota.namespaces` per npm scope, OCI or generic first path segment or Maven groupId, kept exact across replicas and judged on a publish's net change at its commit, served by `/api/v1/usage`, the UI and metrics
by Postgres triggers, and a `cache.max_bytes` budget per proxy that retention
evicts down to, least recently used first); the audit log's opt-in retention,
forwarding to HTTP and syslog receivers and CSV export (ADR 0077); asking
policy without downloading (ADR 0091: `POST /api/v1/policy/evaluate` and
`stowhouse policy explain` for coordinates and lockfiles); the nearest allowed version
and an MCP server with tools that only read, for agents (ADR 0133: `/mcp` and
`stowhouse mcp`); the versions clients
were refused, with the approval for one of them filled in (ADR 0105); the latest version of
a hosted package and its download for scripts (ADR 0094:
`GET /api/v1/hosted/{repo}/packages/{name}/latest` and `.../latest/download`); custom
properties of hosted versions and generic files, set by pipelines or in the UI
and searchable (ADR 0098); build records (ADR 0112: `/api/v1/builds` ties
together what one CI run published, to read, compare and promote in one call,
and `retention.protect.builds` keeps the last ones; ADR 0145 adds what a build
used, its source, CI system and chosen environment, `stowhouse build` and an
import of JFrog Build Info documents); a query language over stored files and
builds (ADR 0145: `POST /api/v1/query` behind `query.enabled`, `stowhouse artifact
query`, `get -query`, `rm -query` and `props`; retention rules driven by a query,
GraphQL and properties on cached artifacts are not built); releases (ADR 0127,
[#418](https://github.com/stowhouse/stowhouse/issues/418): `/api/v1/releases` and
`stowhouse release` pin versions by digest in a signed manifest and promote all of
them in one transaction; deleting a release, moving, `dist_tags`, a dry run and
carrying releases in bundles or replication are not built); hosted repositories browsed by folder in the UI and
the API (ADR 0103); air-gap bundles (ADR 0039:
`stowhouse export` writes a signed, streaming, deterministic bundle of hosted,
OCI, attestation, promotion, cache, runtime-config and OSV records with their
blobs, `stowhouse bundle verify` checks it, and `stowhouse import` verifies
before writing anything, imports under the target's own publish/promote rules,
a quota hook and `--on-conflict fail|skip|replace`, and resumes after a
crash; keyless Sigstore signatures beside Ed25519 keys, groups expanded to
their members, `-map src=dst` to import under another repository name and
incremental bundles with `-since`, a 2026-12-21 amendment); replication (ADR 0045: a source-side change feed with deletes, feed and
blob endpoints behind the `replicate` scope, and a target pull loop that
applies the feed through bundle import's apply path, judged by the target's
rules and quotas, with deletes propagated, refusals stored and retried, and a
record whose blob is gone from the source parked instead of stalling the
round; tombstone pruning with a re-seed horizon, an in-place re-seed and a
bundle cursor command, `stowhouse replication reseed` and `seed`, and a
first pull refused into a repository that holds content; ADR 0058: feed pages signed by the source and required by a target
with `trusted_keys`, for a feed relayed through a party it does not trust;
ADR 0125: a target can also take over the source's runtime rules, proxies and
groups, within limits its own file sets; workload identity rules, role bindings,
approvals, hosted repositories created at runtime and two-way repositories are not
replicated, #415; ADR 0143: a source that lists its targets tells them of changes with a
signed notification of the feed position, so a target pulls at once instead of at its
interval, with the pull still the only path content takes; replication lag in the admin
API, the UI and `stowhouse replication status`; "replicate now" as
`POST /api/v1/replication/push` and `stowhouse replication push`; every hosted format
tested end to end between two installations, signed indexes generated and signed by the
target with its own key; credentials, tokens, users, groups and role bindings, build
records and release records, and two-way ("federated") repositories are not replicated);
and the admin API contract (ADR 0046: an OpenAPI 3.1 document served
at `/api/v1/openapi.yaml` and enforced by tests, an additive-only `/api/v1`,
stable error codes, idempotent retried updates and `viewer`-scope tokens for
read-only automation), with Go, TypeScript and Python clients generated from it and
`sort` on the paged lists where it is cheap (ADR 0095). Formats: Maven proxy (ADR 0027), hosted and group Maven
(ADR 0049: `mvn deploy`, server-generated metadata and checksums, SNAPSHOT
builds, group metadata merge), SNAPSHOTs through a Maven proxy and
`maven.version_policy` (ADR 0078), apt proxy (ADR 0037: InRelease/Release verified
against a configured OpenPGP keyring, every index, `.deb` and source package
file checked against the verified SHA256s; flat repositories; resumed
downloads), hosted apt (ADR 0048: `.deb` upload by PUT, Packages and
Release generated deterministically and signed, with a key from the
environment; several distributions and components, and indexes shared
between replicas, ADR 0054; source packages, Translation and optional Contents
indexes, name claims and an optional Valid-Until, ADR 0060; apt and rpm groups, ADR 0059), rpm proxy (ADR 0047: `repomd.xml` verified
against an optional keyring with a replay guard, metadata and `.rpm` files
verified by SHA-256, primary filtered by policy; several rpm repositories
below one upstream with `$releasever`/`$basearch` paths, delta rpms, mirrorlist
and metalink answers, opt-in SHA-1-only repositories and Range requests) and hosted rpm (ADR 0050:
`.rpm` upload by PUT, createrepo-style repodata generated and signed, uploaded
`updateinfo` and `comps` listed in it, no sqlite metadata), and hosted Go and
Cargo (ADR 0053: module zips by PUT behind the GOPROXY protocol, `cargo
publish`, `cargo yank` and `cargo search` (ADR 0132) with a generated sparse index; no checksum database
for hosted modules; groups of both since ADR 0154); folders of a hosted generic repository as a zip or
tar, and listed and deleted recursively (ADR 0018, amendment); apt and rpm groups (ADR 0059: hosted and proxy members
behind one URL, indexes merged and signed with the group's own key, a public
package under an internal name never served; source packages, `updateinfo` and `comps`
merged too, flat and multi-path members, ADR 0123); Helm classic chart
repositories (ADR 0067: proxy, hosted and group); NuGet over the v3 API
(ADR 0073: proxy, hosted and group, with vulnerability data passed on for
`dotnet restore`'s audit; symbol packages pushed and served since ADR 0154, no symbol server); conda channels (ADR 0092:
proxy, hosted and group; no sharded repodata and no signatures); RubyGems repositories
(ADR 0100: proxy, hosted and group; compact index, `gem push` and `gem yank`);
Terraform and OpenTofu (ADR 0097: providers as proxy, hosted and group, modules hosted only);
Composer (ADR 0102: proxy, hosted and group, no Composer 1);
Conan 2 (ADR 0110: proxy, hosted and group, no Conan 1 client);
Alpine apk (ADR 0118: proxy, hosted and group, `APKINDEX.tar.gz` and no ADB);
Hugging Face models and datasets (ADR 0147: proxy by commit, hosted by PUT and group; no commit API, no Xet, no malicious-model rule);
Git LFS (ADR 0148: hosted only, the batch API with the basic adapter and file locking; no proxy);
pub for Dart and Flutter (ADR 0150: proxy, hosted and group; licence unknown, no retraction on hosted);
R package repositories in the layout of CRAN (ADR 0151: proxy, hosted and group with filtered `PACKAGES`; `PACKAGES.rds` not served, not yet run with R itself);
Hex repositories (ADR 0152: proxy, hosted and group, each signing its registry with its own key; the upstream's RSA signature verified, the root-key scheme not; not yet run with mix);
Ansible Galaxy collections (ADR 0153: proxy, hosted and group for `ansible-galaxy collection`; no roles, signatures passed on and not verified);
Swift package registries (ADR 0149: proxy, hosted and group; signatures stored and not verified, not yet run with SwiftPM itself); download counts and the
last download per version in the API and web UI (ADR 0081); audit events of
sign-ins, refused sign-ins, lockouts and sign-outs (ADR 0085); sign-in with an LDAP
or Active Directory account (ADR 0087) or by a header of a reverse proxy (ADR 0136) or with a SAML 2.0 identity provider (ADR 0138: no encrypted assertions, no single logout, not in the Helm chart yet); groups of
users, custom roles made of single actions, and role bindings on a group, on patterns of
repository names and on paths (ADR 0139); projects with members, a quota and an administrator of their own who
creates repositories within limits the file sets (ADR 0156: no project-level rules, no project webhooks); SCIM 2.0 provisioning of users and groups from an
identity provider (ADR 0141: no bulk, no sort, no ETags); more webhook
events, webhooks made at runtime, mail notifications and a signed hash chain
over the audit log (ADR 0146: all off by default; no HTML mail, no bounce
handling, no event-handler plugins, no event stream, the end of the chain
needs a receiver that keeps checkpoints); apt and
rpm read gzip, bzip2, xz and zstd metadata and control archives.

M5 exit: both halves are met. The air-gap half: `test/e2e/airgap_test.go`
installs with npm, uv, pip and crane from an imported target with no
upstream. The node-loss half: `test/e2e/ha_test.go` runs three `stowhouse
serve` processes on one Postgres schema behind an in-test load balancer under
a mixed load from 32 workers (`test/load`), SIGKILLs the replica holding the
OSV sync lock mid-run, starts a replacement, then terminates every stowhouse
session in Postgres, with no failed idempotent request after the balancer's
single retry (except reads in flight at the instant of the terminate, ADR
0028), every publish either complete everywhere or cleanly refused,
one winner for a contended version, the lock job resumed on a survivor within
an interval and the replacement serving runtime state within the poll
interval. A real node drain is a manual runbook item. Open items:
- the Terraform provider (last priority, after the core features): TF-1 and TF-2 live in
  `stowhouse/terraform-provider-stowhouse`: merged, not yet released.
  TF-3 (acceptance tests against a live stowhouse) no longer waits for CI
  runners in that repository: `test/e2e/terraform_test.go` runs the real
  `terraform` with the provider built from a checkout against a stowhouse
  built from this one, and then the provider's own acceptance tests
  (`make e2e-terraform`, weekly and on demand in
  `.github/workflows/terraform-acceptance.yml`, ADR 0046's amendment). Run by
  hand on 2026-12-22, `make e2e-terraform` passed with the provider's `main`
  (a62f1ed) against v0.10.0, and the provider's release build made every
  archive, unsigned. The provider's repository is
  public since 2026-12-24 (ADR 0046's amendment). What remains is its first
  release and its entry in the public registries
  ([#140](https://github.com/stowhouse/stowhouse/issues/140));
- Maven, apt and
  rpm promotion is built (PROMO-2, [#125](https://github.com/stowhouse/stowhouse/issues/125),
  ADR 0035's amendment).

Private upstreams: credentials can be added, rotated and revoked while the
server runs, from a directory of files such as a mounted Secret, each bound to
the hosts it may be sent to (ADR 0088,
[#369](https://github.com/stowhouse/stowhouse/issues/369)).

Signing keys of apt, rpm and apk repositories can be replaced without breaking
clients, with two signatures in between, and repositories created at runtime
can sign with a key the configuration file names (ADR 0111,
[#391](https://github.com/stowhouse/stowhouse/issues/391)). A key of
`signing_keys` can stay in a HashiCorp Vault Transit mount, which then makes
the signatures (ADR 0155: RSA keys, tested against a fake of the Transit API,
not a Vault server). AWS, Google Cloud and Azure key services are not built,
nor a KMS for the Ed25519 keys of releases, bundles, feeds and audit
checkpoints.

A policy rule can be for some stages (download, publish, promote) and some
packages, so that a licence can block a promotion and only warn on a download
(ADR 0113, [#397](https://github.com/stowhouse/stowhouse/issues/397)).

Generic files are copied and moved between hosted repositories by path, one or a
folder, with the target's rules applied (`POST /api/v1/promotions/files`, `artifact
promote -files`, the UI; ADR 0119,
[#401](https://github.com/stowhouse/stowhouse/issues/401)). Moving OCI images is
not built.

Local users can have a second factor: codes of an authenticator app and recovery
codes, which an operator can require of admins or of everybody (ADR 0120,
[#403](https://github.com/stowhouse/stowhouse/issues/403)). Security keys and
passkeys (WebAuthn) can be added beside the app and used in place of its code
(`ui.local_users.mfa.security_keys`, ADR 0142). Not built: a key without the app,
sign-in with a passkey alone, attestation.

People see their sessions of the web UI and end them, admins those of every user.
Local users' passwords can expire where a rule demands it (ADR 0122,
[#406](https://github.com/stowhouse/stowhouse/issues/406)).

The blobs move to another store while the server runs (`storage.blob_move`,
`stowhouse blobs copy`; ADR 0121,
[#404](https://github.com/stowhouse/stowhouse/issues/404)). Several stores at
once, chosen per repository, are not planned: the ADR says why.

Image layers can be downloaded from the object store itself: `redirect_downloads`
of an oci repository answers with a signed URL of S3, Azure or Google Cloud
Storage (ADR 0126, [#417](https://github.com/stowhouse/stowhouse/issues/417)). Other
formats, and signing with a workload identity on Google Cloud, are not built.

An oci proxy can index the SBOMs that BuildKit attached to the images pulled
through it, which can refuse an image and never let one through (ADR 0131,
[#449](https://github.com/stowhouse/stowhouse/issues/449)). Not built: counting them
as scanned, the referrers API, cosign's tags.

stowhouse can look inside what it stores (`inspect.enabled`, off by default; ADR
0140): it unpacks images and hosted archives, stores what it finds as an SBOM of
its own, matches SBOMs against OSV's records without a scanner program (the `osv`
scan driver, with dpkg's and apk's version order), and reports secrets left in
files without keeping their value. Not built: rpm package databases, xz archives,
secret rules by entropy, scanning of infrastructure code, static analysis and
reachability.

An operator can limit the requests of a token, or of an address without credentials
(`server.rate_limits`, off by default; ADR 0128,
[#421](https://github.com/stowhouse/stowhouse/issues/421)). Each replica counts for
itself; limits on bytes or shared between replicas are not built.

`cargo search` works on hosted cargo repositories and shows only what the index
would (ADR 0132, [#419](https://github.com/stowhouse/stowhouse/issues/419)). Not
built: search in a cargo proxy, `cargo owner`, the `cargo login` page.

A token or a workload identity rule can be limited to the addresses it is used from
(`allowed_cidrs`; ADR 0130, the first half of
[#420](https://github.com/stowhouse/stowhouse/issues/420)).

A TLS client certificate authenticates a registry client or the admin API, by
rules like those of workload identity, and can sign a person in to the web UI
(`server.tls.client_auth`, `auth.client_certificates`,
`ui.certificate_sign_in`; ADR 0142, the second half of #420). Not built: a
certificate passed on in a header by a proxy that ends TLS, OCSP, and tokens
bound to a certificate.

A build variant in FIPS 140-3 mode, with a frozen version of Go's cryptographic
module: `make build-fips` ([fips.md](fips.md), ADR 0124,
[#410](https://github.com/stowhouse/stowhouse/issues/410)). Releases do not have it
yet.

TLS without a proxy: `server.tls` gives the listener a certificate that is
replaced while the server runs, and `examples/reverse-proxy` has tested nginx
and Caddy configurations for a bare host (ADR 0093,
[#374](https://github.com/stowhouse/stowhouse/issues/374)). Client certificates
as a way to sign in are ADR 0142.

PyPI's JSON API (`/pypi/<name>/json`) on proxy, hosted and group repositories,
consistent with what policy lets the simple API show, and an optional list of
all projects on a proxy (ADR 0104,
[#386](https://github.com/stowhouse/stowhouse/issues/386)). Hosted PyPI
releases are yanked and unyanked (PEP 592) and stored wheels serve their core
metadata (PEP 658) since ADR 0154.

A command line client: `stowhouse artifact put|get|ls|rm|search|promote` over the
routes that were there, with patterns and checked digests (ADR 0106,
[#388](https://github.com/stowhouse/stowhouse/issues/388)). The release has a
Windows binary of the client commands since ADR 0155: cross-compiled and vetted in
CI, never run on Windows there. The server stays Linux and macOS: on Windows
`serve` and the commands that open the database refuse to start.

Publishing from the browser: an upload form for generic, Maven, PyPI, Helm,
conda, RubyGems, terraform, composer, apt, rpm and apk hosted repositories (ADR 0084,
[#365](https://github.com/stowhouse/stowhouse/issues/365)).

A title and a banner for the web UI: `ui.title` and `ui.banner`, plain text from
the configuration file on every page (ADR 0096,
[#379](https://github.com/stowhouse/stowhouse/issues/379)).

Moving in: `stowhouse migrate nexus|artifactory` copies repository definitions
and hosted content from an existing server ([migration.md](migration.md), ADR
0074, [#339](https://github.com/stowhouse/stowhouse/issues/339)); it has run only
against fake servers built from the vendors' documentation, not yet against a
real one, and NuGet repositories are reported, not copied.

| # | Scope | Exit test |
|---|---|---|
| **M0 Skeleton** | CI (lint, test, fuzz smoke), goreleaser + cosign, ADRs for the principles above | Signed `v0.0.1` binary and image from CI |
| **M1 Proxy core** | CAS blob store (fs, S3), metadata store, upstream client (serve stale, negative cache, circuit breaker), **npm + PyPI proxy**, rules: OSV malicious block + minimum release age, audit log, Prometheus metrics | A mid-size app installs through it with `npm` and `uv`; a known-malicious package and a version under the minimum age are both refused, with the reason in the log |
| **M2 Dogfood** | **Go + Cargo proxy** (incl. `sum.golang.org` passthrough), anonymous read + static tokens, Helm chart, dry-run mode for policy | Dogfooded in daily development; no formal soak, and no release until it is stable |
| **M3 Hosted + OCI + UI** | Hosted npm/PyPI/generic, OCI registry, group repositories, OIDC login, workload identity (GitHub Actions, Kubernetes SA), scoped robot tokens, RBAC per repo and path. **Admin API + web UI**: OIDC sign-in (any OIDC issuer; roles from group claims), add, edit and remove proxy remotes, hosted and group repositories at runtime with no restart (stored in Postgres, applied by every replica, exported as YAML); browse packages and versions with each policy decision and its reason; OSV feed state; audit log; manage robot tokens and RBAC | CI publishes a package and an image with OIDC only (no stored secret); OCI conformance passes; an admin signs in through OIDC, adds an npm remote in the UI and a client installs through it within a minute on every replica, while a read-only user cannot change it |
| **M4 Supply chain** | Verify sigstore signatures, SLSA and npm provenance, PyPI attestations; SBOM storage; Trivy/Grype rescans; licence and dependency-confusion rules; WASM policy plugins; promotion between repos | A policy "only provenance-verified packages reach `prod`" holds end to end |
| **M5 Scale + ops** | HA hardening (replicas share Postgres + S3 from M1), retention and online GC, quotas, replication, air-gap export/import, Terraform provider, full-text package search, apt/rpm/Maven | 3 replicas survive a node loss under load; an air-gap bundle restores on a clean install |

**v1.0** = M0-M3 stable, config schema frozen, upgrade path tested from the previous two
minor releases.

## Risks
| Risk | Control |
|---|---|
| Format sprawl | Four language formats until M2 exits; the real-client test rule |
| Registry protocol quirks (npm packument size, PyPI JSON vs simple API, Cargo sparse index) | Recorded fixtures of the top packages per ecosystem; streaming rewrite, never whole-document buffering |
| Few maintainers | Small core, ADRs, format handlers behind a stable interface |
| A policy bug blocks all installs | Dry-run mode, per-rule metrics, serve-stale on feed failure, fail-open/closed set per rule |
| Compromise of the project itself | Signed commits and releases, pinned actions, no install scripts, fuzzing |
| The web UI widens the attack surface (XSS, CSRF, session theft) and pulls in a JavaScript supply chain | Server-rendered `html/template` pages with assets embedded in the binary, no npm build step; strict CSP, no inline script; same-site, HttpOnly, Secure session cookies plus CSRF tokens on every write; the UI calls only the admin API, so RBAC is enforced in one place |
| Runtime config drifts from the YAML file | File-defined repositories are read-only in the UI; every runtime change is versioned and audited, with YAML export |

## Follow-ups
Known gaps from the M3 to M5 slices that no milestone owns yet; each ADR's "Not done" section has the detail.
[follow-ups-plan.md](follow-ups-plan.md) orders them into slices with exit tests. Each slice is a
GitHub issue labelled `wave-0` to `wave-4`
([open follow-ups](https://github.com/stowhouse/stowhouse/issues?q=is%3Aissue+label%3Awave-0%2Cwave-1%2Cwave-2%2Cwave-3%2Cwave-4)).
The items below that the plan leaves out, and the later work the ADRs record, are issues too
([#139](https://github.com/stowhouse/stowhouse/issues/139) to
[#170](https://github.com/stowhouse/stowhouse/issues/170), and [#264](https://github.com/stowhouse/stowhouse/issues/264) to
[#280](https://github.com/stowhouse/stowhouse/issues/280) for what delivered slices left; `deferred` marks work to do only when a
user, load or an upstream needs it). Milestone exits and the v1.0 criteria are tracked as
[GitHub milestones](https://github.com/stowhouse/stowhouse/milestones). An item leaves this list when its issue closes.
- **Formats**: online egress to `dl.rockylinux.org` for the rpm proxy's online test (CI-1, in the runner's repository).
- **OCI**: staying sha256-only is not recorded against the spec's `digest-algorithm`.
