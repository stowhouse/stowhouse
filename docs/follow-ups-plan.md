# Follow-ups plan

A plan, of 2026-11-28, for the known gaps the roadmap listed then. The roadmap is now a
[GitHub project](https://github.com/orgs/stowhouse/projects/1).
Each gap maps to one of 24 slices, in four waves behind one unblocker, then the v1.0 release. A slice is one pull
request with its own exit test.

Four of them (OCI-C1, OCI-C2, OCI-C3 and OCI-P2) were added on 2026-12-01, from a review of the
registry against distribution-spec v1.1.1, the spec's main branch and the conformance suite OCI
published in April 2026.

Sizes: **S** is a small pull request, **M** carries a migration or a configuration change,
**L** needs an ADR first.

Each slice is a GitHub issue, titled with its ID and labelled `wave-N` and `size-S`, `size-M` or
`size-L`; the issue is where its status is kept, and the Order table links them. Edit a slice's
scope here and in its issue together.

The Order table is the one ordered list of open work. It also places the follow-ups this plan
did not slice, issues #139 to #170, and what delivered slices left, issues #264 to #280; neither
has a section below, and their issues hold the scope. A slice whose issue is closed is delivered.
A wave starts when the one before it is done, apart from what the in-flight rule allows, and
within a wave the table lists slices in the order to start them.

## Order

| Wave | Slices | Why here |
|---|---|---|
| Last | Terraform provider ([#140](https://github.com/stowhouse/stowhouse/issues/140)) | Parked until the core features are done. Its release and acceptance work is tracked in `stowhouse/terraform-provider-stowhouse`, and nothing in this plan waits on it |
| Unscheduled | none | Labelled `deferred`: the ADRs leave them until a user, load or an upstream needs them |

## Wave 0

### CI-1 (S): real `mvn`, `dnf` and `rpm` in CI
- Ensure CI runners have a JDK, Maven, dnf and rpm available and can reach
  `repo.maven.apache.org`, `repo1.maven.org` and `dl.rockylinux.org`.
- Here, set `STOWHOUSE_REQUIRE_MAVEN=1` and `STOWHOUSE_REQUIRE_DNF=1` in
  `.github/workflows/ci.yml` and `e2e-online.yml`.
- Not checked: whether the runner's Debian base packages `dnf`.
- **Exit:** the `mvn` and `dnf` steps run instead of skipping, and a missing client fails the
  job.

## Wave 1

### DEC-1 (S): bound large decodes
- Add a semaphore in `internal/decompress`, sized from a memory budget in the configuration and
  taken only when the declared window is large. The zstd frame header and the xz block header
  state the window before anything is allocated.
- `NewZstdReader` frees its decoder only on a read error, so make it an `io.ReadCloser` that is
  closed at the three zstd call sites in `internal/format/apt` and `internal/format/rpm`.
  Otherwise an early stop leaks a slot.
- Add a fuzz target that fails when `checkBlockHeader` and the decoder disagree on the
  dictionary size.
- **Exit:** with a budget of N, N+1 concurrent 64 MiB decodes never hold more than N windows.

### API-2 (S): contract version check and error codes
- The OpenAPI test in `internal/api` checks only that `info.version` is a semantic version.
- Commit a lock file with the version and a hash of the paths and schemas, and fail when the
  hash moves and the version does not. This needs no git history, so it works on CI's checkout.
- Give the errors written by `internal/promote/http.go` and `internal/hosted/hosted.go` a
  `code`. That addition is the first bump the check enforces.
- **Exit:** an unbumped addition fails the test, and every documented promotion, attestation
  and SBOM upload error has a `code`.

### BUNDLE-3 (S): imported OCI tags keep their age
- `record.OCITag` (`internal/bundle/record/kinds.go`) has no timestamp, so import stamps the
  import time and retention treats the tag as new.
- Add `updated_at` as `oci_tag` version 2 and keep the version 1 decoder.
- Decode is strict about versions, so targets must be upgraded before sources.
- **Exit:** retention plans the same OCI deletions on an imported target as on its source.

### SIG-6 (S, ADR 0034 amendment): two provenance gaps
- `builder_ids` is compared with the predicate's `builder.id` (`internal/provenance`), which
  the signer writes itself. The certificate's Build Signer URI is parsed in
  `internal/sigstore/verify.go` but the rule does not use it. For keyless signers, match the
  certificate.
- The value in `docs/operations.md` (`https://github.com/actions/runner/github-hosted`) is not
  a Build Signer URI, so the amendment must give existing rules a migration path.
- A bundle uploaded through the API never reaches the stored `dist.attestations`, which is set
  only at publish (`internal/format/npm/hosted_write.go`). Write it in the upload's
  transaction.
- **Exit:** an allowed builder claimed under another workflow's certificate is refused, and a
  packument lists an API-uploaded bundle.

### REPL-4 (S): release pins early
- Pins only expire (`gc_pins.expires_at`); there is no release call.
- Add one to `meta.BlobGC`, have replication, import and export release their pins once the
  batch commits, and add `DELETE /api/v1/gc/pins` for operators.
- Pins get an owner column so that a caller releases only its own (a migration).
- **Exit:** a garbage collection run straight after a replication round frees a superseded
  blob without waiting out `gc.pin_ttl`, and ADR 0038's race tests still pass.

### REPL-5 (S, test only): federation e2e
- `test/e2e/replication_test.go` authenticates with `token_env` only. ADR 0045's recommended
  setup, a workload-identity token in `token_file` mapped to `replicate` by a federation rule,
  has no end-to-end test.
- **Exit:** publish, replicate, delete, replicate, with no stored secret on the target.

### OCI-C1 (S, ADR 0021 amendment): the redesigned conformance suite
- `test/conformance` pins the ginkgo suite at the commit of spec v1.1.1 (January 2025). OCI
  replaced it in April 2026 with a program configured by `oci-conformance.yaml`. It adds
  out-of-order chunks, blob range requests, nested indexes, invalid input and sha512 data, and
  it reports every failure instead of the first.
- Pin the new suite in the same module (it needs no ginkgo, gomega or reggie) and have
  `runOCIConformance` write its configuration for the hosted and the group run: `version: "1.1"`,
  `tls: disabled`, `repo1`, `repo2`, `resultsDir`. Set `apis.blobs.uploadCancel: true`, since
  stowhouse cancels a session on `DELETE`.
- The amendment records that stowhouse stays sha256-only: `data.sha512: false` in the
  configuration, and what an upload `POST` with `digest-algorithm=sha512` answers. A digest of
  another algorithm is 400 `UNSUPPORTED` today (`internal/format/oci/name.go`), which is what
  the spec's main branch asks for.
- Add a report-only run with `version: dev` to the weekly job, so that the spec's next release
  is no surprise. Main already makes `Docker-Content-Digest` on `GET` and `Content-Length` on
  `HEAD` a MUST.
- Not checked: whether the program exits non-zero on a `FAIL` (read `result.yaml` if not), and
  how a module with no code pins a `main` package (a `tool` line in `go.mod` is the candidate).
- **Exit:** both runs end with no `FAIL`, every `Skip` and `Disabled` is listed with its reason
  in `test/e2e/oci_conformance_test.go`, and CI keeps `result.yaml` and `junit.xml`.

### OCI-C3 (S, ADR 0005 amendment): containerd and containers/image clients
- CI drives crane, oras, helm and cosign, which are two client libraries (go-containerregistry
  and oras-go). Nothing drives containerd's resolver (docker, BuildKit, nerdctl and the
  kubelet's pulls) or containers/image (podman, skopeo, CRI-O).
- containerd: a test in a module of its own, as `test/conformance` is, so that its dependencies
  stay out of `go.mod` (ADR 0006). It drives containerd's resolver, fetcher and pusher as a
  library, with no daemon.
- containers/image: skopeo at a pinned version through `make tools-oci`.
- The docker CLI stays a manual runbook check (ADR 0021): the runner pods have no daemon.
- Not checked: whether skopeo builds without cgo under `install-tool`, which passes no build
  tags. If it does not, install it in the CI job directly.
- **Exit:** each client pushes a two-platform image to a hosted repository and through a group,
  and pulls it by tag and by digest from the hosted repository, a proxy and the group with the
  same digests. A missing client fails the job.

### OCI-P2 (S): the proxy sorts its tag listing
- `ProxyHandler.tags` (`internal/format/oci/proxy.go`) pages the upstream with `last` and keeps
  only the tags after its cursor. An upstream that does not list in byte order loses tags and
  ends the listing early, with no error. The spec's main branch allows case-insensitive order
  as well as byte order.
- Read the upstream's listing to its end in the upstream's own order (within `maxTagPages`,
  with a seen set against loops), sort it in byte order, then apply the client's `n` and
  `last`. Each upstream page is already a cached document, so a client's later pages cost no
  upstream request within `metadata_ttl`.
- Not checked: which public registries list out of byte order, and what to answer when a
  listing is longer than the page limit reads.
- **Exit:** a fake upstream that lists case-insensitively (`a` before `B`) over three pages is
  listed complete and in byte order, page by page.

## Wave 2

### PROMO-2 (M): Maven, apt and rpm promotion
- **Done** (ADR 0035's amendment). All three indexes are generated on read, so a promotion
  writes none; apt's `Release` Date and rpm's repomd.xml revision now also count the newest
  promotion, which kept them from going back after a move. Exit test:
  `test/e2e/promote_formats_test.go`.
- The `formats` table in `internal/promote/promote.go` now holds Maven, apt and rpm beside npm
  and PyPI, each with a name and version mapping and coordinates; rpm and the others that
  store a licence have a licence source too.
- SNAPSHOT versions are refused (`refuseSnapshot`).
- **Exit:** `mvn`, `apt-get` and `dnf` install from prod a version promoted from staging, and a
  refused promotion names its rule.

### PROMO-3 (L, ADR 0035 amendment): OCI promotion
- Copy the manifest (an index with its platform manifests), blob links, the referrer closure,
  legacy cosign tags and the tag in one transaction, with no bytes copied.
- Referrers go first, so the target's signature rules judge the image with its evidence.
- **Exit:** the M4 exit test's OCI half fills prod by promotion, `cosign verify` passes
  against prod, and both conformance runs still pass.

### SIG-7 (M, ADR 0034 amendment): `cosign sign` and `oras copy -r` into an enforcing repository
- Both read the manifest back before they push evidence, and are refused.
- Add an opt-in `signing_grace` on the `signature` and `provenance` rules: the principal that
  pushed a manifest (`oci_manifests.created_by`) may read it for that window while the only
  refusal is missing evidence.
- It follows PROMO-3 because promoting a signed image is the route to recommend; this is the
  fallback.
- **Exit:** both commands pass in `test/e2e/oci_signatures_test.go`; another principal gets 403
  in the window, and everyone does after it. Both conformance runs still pass.
- **Delivered** (ADR 0034, "Signing grace"): `signing_grace`, 0 to 1 hour, off by default.
  Nothing remains.

### SIG-8 (L, new ADR): Notation signatures
- Read `application/vnd.cncf.notary.signature` referrers and verify the JWS envelope against a
  configured trust store with the standard library, as a new signer kind of the `signature`
  rule.
- The COSE envelope needs a CBOR dependency; refuse it with a named reason until the ADR
  decides.
- Not checked: whether `notation` installs at a pinned version through `make tools`.
- **Exit:** an image signed with `notation sign` is served from an enforcing repository and an
  unsigned one is not.
- **Delivered** (ADR 0056): a `notation` block of the `signature` rule, verified with the Notary
  Project's own library rather than the standard library; COSE envelopes verify too; `notation`
  installs at a pinned version through `make tools-oci`. Nothing remains.

### OCI-C2 (S, test only): conformance for the proxy and a mixed group
- No conformance run reaches a proxy, the path most pulls take. The group run has one member,
  so a listing merged from two members never meets the suite.
- The suite of OCI-C1 tests a read-only registry: `apis.push: false`, the delete APIs off, and
  `roData.tags`, `manifests`, `blobs` and `referrers` naming content that is already there.
  Preload an upstream, then run it against a proxy of that upstream and against a group of an
  empty hosted member and that proxy.
- Run the full suite against a group of a writable hosted member and a proxy member as well:
  pushes land in the hosted member, and a miss on a name it does not hold walks on to the
  proxy.
- Not checked: whether a proxy can take another stowhouse node as its upstream with a token.
  If not, the upstream is the fake registry in `internal/testutil/fakeupstream`. It can: the
  node's token is the password of `upstream.credentials`, sent as Basic over loopback http, so
  `TestOCIProxyConformance` preloads a second node and no fake is needed.
- Found by the runs: the pinned suite writes no `results.yaml` or `junit.xml` with
  `apis.push: false` (it panics, and cannot encode the range API's `Unknown` status), so a
  read-only run reads its text report.
- **Exit:** the read-only run passes against the proxy and the mixed group, tag and referrer
  listings included, and the full run passes against the group with a proxy member.

## Wave 3

### MVN-3 (M): SNAPSHOT cleanup and plugin prefixes
- Done (ADR 0049, amendment of 2026-12-17): `retention.keep_snapshot_builds` keeps the newest N
  timestamped builds of each SNAPSHOT version. Done (amendments of 2026-12-19 to ADR 0045 and
  0049, #280): a replica loses the builds its source trimmed, N is at most 100, and a build
  counts toward N only when its POM's packaging says it is complete.
- Done (ADR 0049, amendment of 2026-12-19): a hosted repository serves
  `<groupId>/maven-metadata.xml` with `<plugins>`, the goal prefix read from
  `META-INF/maven/plugin.xml` of each plugin's newest jar when the document is read (nothing is
  stored beside the jar), merged by groups with their proxies' documents.
- **Exit:** `mvn <prefix>:<goal>` resolves a hosted plugin; after N+2 deploys N builds remain
  and `mvn -U` gets the newest. Both are checked with the real `mvn` in `test/e2e`
  (`TestMavenHostedPlugin`, `TestMavenSnapshotRetention`).

### APT-3 (M, ADR 0048 amendment, ADR 0054): several distributions and components, by-hash
Done ([#128](https://github.com/stowhouse/stowhouse/issues/128), [#271](https://github.com/stowhouse/stowhouse/issues/271)).
- A hosted repository takes one or more distributions and, with `apt.components`, several
  components. A package's distribution and component are its stored path, so no per-file
  column was needed; an upload names them in its path (`dists/<dist>/<component>/`).
- `by-hash/SHA256/<hex>` is served with `Acquire-By-Hash: yes`, and the indexes a publish
  replaced are kept for a window in each replica's memory and, shared between replicas, in
  the database (migration `hosted_indexes`).
- **Exit, met:** real `apt-get` installs from two distributions of one repository, also from
  a replication target, and an update racing a publish across two replicas reports no hash
  mismatch (`test/e2e/apt_hosted_dists_test.go`).
- Done after it: hosted source packages, Translation and Contents indexes, name claims and
  an optional Valid-Until ([#164](https://github.com/stowhouse/stowhouse/issues/164), ADR 0060).
- apt groups (GRP-2) were built on this distribution model (ADR 0059).

### RPM-3 (M, ADR 0050 amendment): updateinfo and comps, no sqlite
- Hosted: accept an uploaded `updateinfo.xml` and `comps.xml`, list them in `repomd.xml` and
  sign. Proxy: serve both, verified against `repomd.xml`.
- Do not generate sqlite metadata. It needs a pure-Go SQLite implementation, a large
  dependency against ADR 0006, and dnf reads the XML. A proxy passes `*_db` files through when
  it does not filter and drops them when it does.
- **Exit:** `dnf updateinfo list` and `dnf group list` work against a hosted repository.

### GRP-2 (L, new ADR): apt and rpm groups
- ADRs 0048 and 0050 leave one decision open: a merged index must be signed by stowhouse.
- Recommended: the group takes its own `signing_key_env`, proxy members keep verifying
  upstream before the merge, and clients trust the stowhouse key. Publishes claim names,
  hosted first.
- Filtered, signed proxy metadata (ADRs 0037 and 0047) falls out of the same code.
- **Exit, met (ADR 0059):** one URL serves an internal package from hosted and a public one
  from the proxy to `apt-get` and `dnf`; a public package under an internal name is not
  served (`test/e2e/aptrpm_group_test.go`). Not built: by-hash across
  replicas, apt proxy index filtering (see the ADR).
- Done after it: source packages, updateinfo and comps in a group, flat and multi-path
  members ([#408](https://github.com/stowhouse/stowhouse/issues/408), ADR 0123).

## Wave 4

### REPL-3 (M): tombstone pruning and a re-seed horizon
- Tombstones in `repository_changes` are kept forever. Add a retention period, a pruner under
  a cluster lock and a per-repository horizon.
- The feed answers a cursor below the horizon with a `reseed_required` code; the target stops
  and reports instead of keeping versions the source deleted.
- Re-seed from a bundle, or with a new command that lists the source and deletes what it no
  longer has.
- **Exit:** a target offline past the horizon gets the code and converges after re-seeding.
- **Status:** the retention period (`replication.tombstone_retention`), the pruner, the
  horizon (migration 0030), the `reseed_required` answer and the target's stop are done
  (ADR 0045 section 4). The in-place re-seed (`stowhouse replication reseed`), the bundle
  cursor command (`stowhouse replication seed`), the refusal of a first pull into a
  repository that holds content, the pruner's gate for rolling upgrades, the source naming a
  target of the previous release and the UI for the horizon and the refusals are done too
  ([#265](https://github.com/stowhouse/stowhouse/issues/265); ADR 0045, amendment "re-seed
  in place").

### QUOTA-2 (S): eviction on its own schedule
- Eviction is planned inside the retention run (`internal/retention/evict.go`). Give it
  `cache.evict_interval`, its own lock and a trigger when a fill crosses the budget, with
  retention's brake and arming.
- Built as ADR 0044's section 4a: the key is per proxy, next to `cache.max_bytes`, the lock is
  `cache-evict`, and arming means a new budget first evicts `retention.arm_after` after its
  first check.
- **Exit:** with retention off, a proxy cache over budget shrinks to its target within the
  interval.

### OCI-G2 (M, ADR 0041 amendment): OCI name claims
- Extend `hosted_names` to image names, claimed when the first upload session opens. A first
  push is then protected before a blob lands, and a deleted name stays internal until an admin
  releases it.
- This reverses a consequence ADR 0041 states: deleted names no longer go back to proxies.
- **Exit:** neither a name with only an open upload nor a deleted one is asked of a proxy, and
  conformance still passes against a group.
- Done: claims are written by the store with every write that makes a name exist, and
  migration 0027 claims the existing names (ADR 0041, amendment of 2026-12-17). What that
  left (the store reporting a new claim, claims before content in the feed, the `library/`
  alias on Docker Hub only, a monolithic upload claiming first) is done too (ADR 0041 and
  ADR 0045, amendments of 2026-12-19).

### OCI-G3 (S): follow member `Link` pages
- A member with more pages cuts the group's page short today (`internal/format/oci/group.go`).
  Follow its `rel="next"` up to the merge limits.
- **Exit:** a listing over a member with three pages returns full pages, and conformance still
  passes against a group, the mixed group of OCI-C2 included.

### QUOTA-3 (M, ADR 0044 amendment): per-namespace quotas
- Use a fixed namespace per format (npm scope, first OCI path segment, Maven groupId, generic
  prefix) and a counter per repository and namespace kept by the usage triggers of migration
  0020.
- `quota.namespaces` limits are passed with the write, as `max_bytes` is.
- ADR 0044 deferred this because no user asked, which is why it is last.
- **Exit:** a scope at its limit refuses a publish while other scopes publish, exact across
  replicas.
- **Done in #267:** the limits are checked on a transaction's net change at its commit, unmeasured
  OCI blob links refuse growth under a limit, namespace usage is in the usage API, the UI and the
  metrics, and the handlers refuse early for a full namespace (ADR 0044, "The check at the end of
  the transaction").

## Rules for the run
- **In flight:** up to three slices in wave 1, two in the later waves.
- **Migrations:** one migration-bearing slice in flight at a time, starting at 0024. They are
  REPL-4, APT-3, REPL-3, QUOTA-3 and possibly OCI-G2.
- **Record format:** BUNDLE-3 and OCI-G2 change bundle records. Ship them in one
  release so that "upgrade targets before sources" is said once. PROMO-3 needed no record
  change (ADR 0035's OCI amendment).
- **Configuration schema:** DEC-1, SIG-7, SIG-8, MVN-3, APT-3, GRP-2, REPL-3, QUOTA-2 and
  QUOTA-3 add configuration keys. They must land before v1.0 freezes the schema.

## Decisions to settle in an ADR before code
- GRP-2: merged apt and rpm indexes signed by stowhouse's own key (settled: ADR 0059).
- SIG-6: `builder_ids` matched against the certificate, and how existing values migrate.
- RPM-3: sqlite metadata is not built.
- OCI-C1: stowhouse stays sha256-only while the spec's main branch adds `digest-algorithm`.

## Not in this plan
A Gradle test, once left out here, is `test/e2e/maven_gradle_test.go`. It runs in CI with
the gradle of GitHub's runner image, and skips where gradle is not installed. The weekly online
jobs for npm provenance and for real trivy and grype, once left out here, are in
`e2e-online.yml` ([#143](https://github.com/stowhouse/stowhouse/issues/143)). "Federation e2e"
is read as replication authenticated by workload identity.

From the OCI review, also left out: `Accept` negotiation for manifests, which the spec does not
require (ADR 0021), and storing sha512 content. The optional `tag` query parameter and `OCI-Tag`
header of the spec's main branch were left out too and have since been built
([#147](https://github.com/stowhouse/stowhouse/issues/147), ADR 0021's amendment).
