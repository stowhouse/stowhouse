# 0034 Provenance and signature rules

Date: 2026-11-26
Status: Accepted. Builds on ADR 0024 (rule extensions) and ADR 0025
(sigstore verification and attestation storage). Amended 2026-11-27 by
M4-SIG-3: npm provenance (the "npm" section below). Amended 2026-11-27 by
M4-SIG-4: PyPI attestations (the "PyPI" section below). Amended 2026-11-27
by M4-SIG-5: OCI signatures and attestations with cosign, and the source
repository of keyless signers for every format (the "OCI" section
below). Amended 2026-12-17: an optional `refusal_ttl` remembers a refused
download (the "Refusal TTL" section below). Amended 2026-12-19 by SIG-7:
an optional `signing_grace` lets the principal that pushed an image sign
it in an enforcing hosted repository (the "Signing grace" section below).

## Context

M4's exit test is the policy "only provenance-verified packages reach
`prod`". ADR 0025 gave stowhouse a sigstore verifier, a trusted root and
an `attestations` table; ADR 0024 gave rules stages, typed parameter
blocks and a `Facts` seam for stored evidence. Neither decides anything:
no rule asks for an attestation yet, and the only way a bundle reaches the
table is code that does not exist yet (npm, PyPI and OCI publish and proxy
paths, M4-SIG-3 to SIG-5).

This change adds the two rule types that judge bundles, the evidence they
read, and an upload so that a CI pipeline can attach a bundle to a version
it already published (enough for promotion between hosted repositories,
M4-PROMO-1). Three questions had to be answered: what "verified" means,
what a rule costs per request, and how a cached decision stays honest
when bundles or the trusted root change.

## Decision

- **Two rule types, `provenance` and `signature`**, registered from
  `internal/provenance` with the configuration and the policy engine
  (ADR 0024), with parameter blocks of the same names:

  ```yaml
  - name: prod-provenance
    type: provenance
    on_error: fail-closed
    provenance:
      identities:
        - issuer: https://token.actions.githubusercontent.com
          subject: https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main
          # or issuer_regex / subject_regex, matching the whole value
      keys: []                 # PEM public keys (cosign attest --key)
      predicate_types: []      # default: SLSA v1, SLSA v0.2, npm publish v0.1,
                               # PyPI publish v1
      source_repositories: []  # e.g. https://github.com/acme/app
      builder_ids: []          # exact
      require: verified        # or present: no signature check, dry_run only
  - name: signed
    type: signature
    signature: {identities: [...], keys: [...], require: verified}
  ```

  A rule names at least one identity or key: a rule naming no signer would
  verify nothing, and ADR 0025 makes identity explicit. Both types take
  keys: `cosign attest --key` produces key-signed provenance, which the M4
  exit test promotes, so keys are not only for `signature` as the plan
  had it.

- **"Verified" is all of:** the bundle verifies against the node's
  current trusted root (`sigstore.Verifier`, ADR 0025: certificate chain
  at an observer time, SCT and log entry when the root names those logs);
  its signer is an identity or key the rule names; its subject digest (or
  message digest) is the digest of the artifact being judged; and, for
  `provenance`, it is a DSSE attestation, not a bare signature, whose
  predicate type the rule allows and whose source repository and builder
  ID match the rule when it names any. A `signature` rule accepts any
  verified bundle by a named signer, attestation or not.
  `source_repositories` compare the SLSA v1 workflow repository (else the
  first resolved dependency) or the v0.2 config source (else the first
  material), without a `git+` prefix, an `@ref`, a `#fragment`, a trailing
  `/` or `.git`, ignoring case (GitHub and GitLab names are
  case-insensitive). The predicate is signed by the identity the rule
  already trusts, so these are refinements of that trust, not a
  substitute for it.

- **`require: present` performs no signature check.** It asks only that
  a bundle claim to cover the artifact (and, for `provenance`, have an
  allowed predicate type and build claims). Nothing about who signed it,
  or whether it is signed at all, is checked, so anyone who can store a
  bundle claiming the right digest satisfies it: it is not a security
  control. It exists to measure, with `dry_run: true`, how much traffic
  carries attestations before a rule is enforced, and should always be
  paired with `dry_run`.

- **Stages.** The rules apply at every stage and are not stage
  invariant, so metadata and artifact decisions are cached apart
  (ADR 0024):
  - *metadata*: only the hint the format handler read from the document
    (`VersionInfo.AttestationHint`). `none` is refused; `present` and
    `unknown` are allowed and verified at download. Hosted repositories
    and formats that fill no hint therefore list every version. This is
    ADR 0024's accepted pre-filter limitation: a version with a bogus
    bundle is listed and refused at download.
  - *artifact, publish, promote*: full verification of every bundle the
    evidence holds for the artifact digest; the first one accepted
    allows. The digest comes from the format handler
    (`VersionInfo.ArtifactDigest`). Without it the rule cannot bind a
    bundle to bytes. When the facts still say whether attestations are
    listed (hint `present` or `none`: an upstream that dropped the
    digest) that is a refusal; only facts that say nothing (hint
    `unknown`) fail with `ErrNoDigest`, so `on_error` decides.
  - A version-less coordinate (a generic file) can carry no attestation
    (the store files attestations by version), so a publish of one to a
    repository enforcing the rule is refused, with that reason.

- **One digest per artifact, in the ecosystem's algorithm.**
  `provenance.DigestAlgorithm`: sha512 for npm (npm provenance and
  publish attestations are over the tarball's SHA-512, its integrity
  value), sha256 for PyPI, OCI and everything else. Attestations are
  stored under that digest and format handlers must give the rules the
  same one (`provenance.ArtifactDigest` computes it for a hosted file).
  One canonical digest keeps the lookup an equality and keeps the rule
  from accepting a bundle bound to a different representation of the
  bytes. The npm publish path passes the tarball's SHA-512 at the
  publish stage, so a bundle uploaded for those bytes (in another
  repository, say staging) lets the publish through; storing the bundle
  `npm publish --provenance` sends is M4-SIG-3's.

- **Evidence.** `provenance.Facts` implements `policy.Facts` for
  attestations: the stored rows of the version whose artifact digest
  matches (bundle bytes from the CAS, size checked against the row), then
  the bundles each `provenance.Source` fetches, deduplicated by content.
  A Source is the per-ecosystem hook M4-SIG-3 to SIG-5 implement
  (`Fetch(ctx, coords, digest)`). The plan's `Hint(VersionInfo)` method is
  not part of it: the hint is already a `VersionInfo` field the format
  handler fills from the document it parsed, so a method would have no
  caller. A Source that fails does not hide the others' bundles: the rule
  still allows on one that verifies. When every bundle that was read was
  refused on its merits (bad signature, unnamed signer, other digest),
  the rule refuses, naming the failed Source too: that is a decision, and
  `on_error: fail-open` must not turn it into an allow. Only when nothing
  conclusive was read does the failure go to `on_error` ("failures to
  fetch attestations follow on_error").
  The rules need the trusted root as well as the bundles. Rather than add
  a sigstore dependency to `policy.RuleDeps`, the facts source carries it
  (`provenance.Evidence`: `policy.Facts` plus `TrustedRoots()`), and a
  rule refuses to build on a facts source without one, so a misconfigured
  server fails at startup naming the rule. The server passes one Facts
  per repository engine.

- **Caching.** The state token is the trusted root's ID, so a root change
  (a file, an upgrade, a TUF refresh) misses every cached decision of
  these rules, and the next download re-verifies. The plan also put the
  version's attestation-set hash in the token. It is left out:
  `StateToken` runs for every version of every lookup, including the
  hundreds of a metadata listing, where it would cost one query per
  version and split the batch's one cache read into one per version,
  while the metadata decision does not depend on stored bundles at all.
  Instead a refusal at the artifact, publish or promote stage is never
  cached (its `ValidUntil` is the evaluation time), so a bundle uploaded
  after a refusal counts at the next request, and an allow is cached
  until the decision cache TTL or a root change. Bundles are never
  deleted, so a cached allow cannot outlive its evidence. The cost of a
  refused download is a re-verification on each attempt (milliseconds of
  local cryptography; no network unless a Source fetches).
  The decision cache is keyed by coordinates, and one version can have
  several artifacts (a PyPI release's sdist and wheels). So the engine
  (`policy.Engine.Evaluate`) folds the artifact digest the format gives
  into the artifact-stage cache key whenever a repository has a
  stage-sensitive rule, reading the version facts once before the
  lookup: an allow cached for an attested sdist never answers for an
  unattested wheel of the same version. Repositories with only
  stage-invariant rules (`min-age`, `osv-malicious`) are unchanged: their
  facts are still read only on a miss.

- **Hosted attestation upload.** `PUT /api/v1/hosted/{repo}/attestations/
  {name}/{version}` with the bundle JSON as the body. It is a repository
  write, authorized as a publish of that package (`write` on the
  repository and a path pattern matching the name; 401/403 as for a
  publish), not an admin API call: CI pipelines hold write tokens, not
  admin ones. So it is served by the server beside, not inside, the admin
  API (whose routes require an admin session or token, and exist only with
  the UI on); the plan put it in `internal/api/hosted.go`. The version
  must exist in the repository (404 otherwise), the bundle must parse (400)
  and claim to cover at least one of the version's files by its
  ecosystem digest (422). It must also be a genuine keyless sigstore
  signature over that file under the trusted root
  (`sigstore.Verifier.VerifyChain`: certificate chain, SCT and log entry,
  signature over the artifact or its statement), by any signer (422
  otherwise). An artifact's 64 attestations are a shared, safety-bounded
  slot set, and this keeps junk from filling it: every stored bundle went
  through the CA and the log. A key-signed bundle has no trust anchor
  without a rule's key, so uploads refuse it; key-signed attestations
  arrive with OCI (M4-SIG-5). The cap is enforced by the store atomically
  with the insert (an advisory lock per version in Postgres, ADR 0025).
  The bundle is then stored in the CAS and recorded, unverified, as an
  attestation of each file it covers: whether it satisfies a rule depends
  on who the rule trusts, which only a rule knows. The same bundle
  again is 200, a new one 201; the upload is audited as
  `hosted_attestation`. Attestations are facts about bytes, not about a
  repository: they are filed by coordinates and digest, so one uploaded
  in staging counts for the same bytes promoted to prod, and nobody can
  make a rule accept bytes no trusted signer covered. Only npm and PyPI
  repositories take uploads: generic files have no version, and OCI
  signatures and attestations arrive as referrers (M4-SIG-5). This
  departs from the plan's "enough for generic files".

## Consequences

- An operator can write the M4 exit test's rule today, and promotion
  (M4-PROMO-1) can gate on it with uploaded bundles. Read-time
  enforcement waits for the format slices: each must fill
  `ArtifactDigest` in its artifact-stage Provider (and `AttestationHint`
  at the metadata stage) and, for proxies, supply a Source. Until then a
  hosted or proxy repository enforcing these rules at read time fails the
  download through `on_error` (`artifact digest unknown`).
- The rule set hash covers every parameter (ADR 0024), so editing a rule's
  identities or keys misses the cache; changing the trusted root does too.
- A refused download is re-verified on every request. If that becomes a
  load problem, a short negative TTL can be added without changing what
  "verified" means. (Added 2026-12-17 as `refusal_ttl`, off by default:
  see "Refusal TTL" below.)
- Because a rule's metadata decision allows `unknown`, a hosted
  repository's listings are never filtered by these rules; the download,
  publish and promotion are.
- The UI's rule form edits the blocks as JSON (ADR 0024) with no code of
  its own; keys are PEM strings inside it.

## npm (M4-SIG-3, 2026-11-27)

npm publishes provenance as sigstore bundles: `npm publish --provenance`
signs a SLSA v1 statement over the tarball's SHA-512 in CI and sends it as
the `<pkg>-<version>.sigstore` attachment of the publish body (its data
the bundle JSON, not base64); the registry lists a version's bundles in
the manifest's `dist.attestations` (`{"url", "provenance":
{"predicateType"}}`) and serves them at
`/-/npm/v1/attestations/<pkg>@<version>` as `{"attestations":
[{"predicateType", "bundle"}]}`. Decisions:

- **One recorder, the existing verifier.** `provenance.Recorder` checks a
  bundle the way the upload does (`sigstore.Verifier.VerifyChain`: a
  genuine keyless signature over the artifact digest under the trusted
  root, by any signer; key-signed refused) and stores it: the blob through
  `blob.Store.Put`, the row with that Put's pin, so the blob guard (ADR
  0038) covers it and a refusal surfaces as `meta.ErrBlobUnpinned` (503
  `Retry-After` on a publish). Unlike an upload, the row records the check:
  `verified`, the trusted root, the time, and a result naming the
  signer's issuer and subject and the source repository, workflow path
  and builder the predicate states. That record is for audit, the UI and
  promotion; the rules still verify every bundle against their own
  identities and claims, so a record can never stand in for a rule's
  decision.
- **Hosted publish judges its bundle unstored, and stores it once the
  publish is allowed.** The bundle is checked against the stored
  tarball's SHA-512 (a bundle that does not parse is 400, one that is
  not such a signature 422) and handed to the rules as evidence carried
  by the request (`provenance.WithPending`, read by `provenance.Facts`
  beside the stored bundles; a publish is never answered from or into
  the decision cache), so a repository enforcing `provenance` accepts a
  publish that carries its own provenance. A refused publish stores
  nothing: storing the bundle before the rules, as the first cut of this
  change did, let a writer to any hosted npm repository fill a version's
  attestation slots with refused publishes. Once the rules allow, the
  bundle is saved before the version, under a context that outlives the
  request (`context.WithoutCancel`, bounded to 30 s); if the save fails
  (the artifact is at its cap: 422; garbage collection is deleting the
  blob: 503) the publish fails and nothing else changes. So a version is
  never stored without the bundle it was judged with, even when the
  client goes away mid-publish. A second cut stored the bundle after the
  version and deleted the version when that failed; that was wrong on
  three counts: a disconnect left the version without its bundle (a
  retry then refused as a republish, downloads refused where provenance
  is required), the delete by name and version could remove another
  publish's redeploy of the same version, and a failed redeploy lost the
  version it replaced. A bundle left by a publish whose version store
  then fails is harmless: it is bound to bytes that were not published,
  so it can never vouch for other bytes, and it counts only against those
  bytes' cap. The stored manifest's `dist.attestations` is written by
  stowhouse only, never taken from the client.
- **The attestation cap is per artifact.** `meta.MaxAttestationsPerArtifact`
  (64, renamed from `MaxAttestationsPerVersion`) counts the rows of one
  artifact digest of one version, not of the version, so bundles over
  other bytes under the same coordinates (another repository's, a
  hostile upstream's) cannot use up the slots of the bytes a repository
  serves. A proxy records at most 8 upstream bundles per artifact, across
  every document upstream serves for it; bundles beyond that still reach
  the rules, unrecorded.
- **The attachment filter accepts UTF-8.** Bundle JSON is text, not
  base64, and real Rekor checkpoints contain an em dash, so the
  streaming filter now passes any valid UTF-8 in a data string (refusing
  control characters, invalid UTF-8 and escaped surrogates) and leaves
  base64 checking to the tarball's decoder. The bundle is held in memory,
  bounded by `sigstore.MaxBundleBytes`.
- **Proxy: hint from the manifest, bundles from upstream.** At the
  metadata stage a proxy's hint is `present` when the version's
  `dist.attestations` is an object and `none` otherwise; hosted
  repositories leave it `unknown`, since a bundle may be uploaded after
  the publish. At download the proxy gives the rules the packument's
  SHA-512 (the bytes are verified against it as they stream) and an
  `attestationSource` (a `provenance.Source`, wired by the server through
  `format.AttestationFormat` before the policy engine is built) fetches
  the version's document only when the manifest lists one, from the url
  it names when that is on the upstream's origin and from the
  conventional path otherwise, cached like a packument. Genuine bundles
  are recorded (source `upstream`) on the way, up to the bound above;
  recording failures are logged and never hide a bundle from the rules.
  A version whose packument gives no SHA-512 is refused by the rules
  rather than handed to `on_error`, whether its manifest lists
  attestations or not: nothing can be bound, and `fail-open` must not
  turn an upstream that drops both the digest and `dist.attestations`
  into an allow.
- **Serving.** Every npm repository type serves the endpoint and rewrites
  `dist.attestations.url` to it under the repository's own URL: npm
  resolves that URL's path against the registry it uses, so the
  upstream's root-relative path would miss a repository mounted under
  `/repository/<name>/`. A proxy parses and re-encodes the upstream
  document (a fuzzed, bounded parser); a hosted repository serves its
  stored DSSE attestations of the tarball (npm reads every entry as a
  DSSE envelope, so message signatures are left out); a group answers
  from the first member that has the version and moves the url to
  itself. A hosted member holding the version answers a group's read
  even without bundles (an empty list), so a group never serves another
  member's bundles for that member's bytes. Each endpoint judges the
  version with the repository's policy first, as its tarball download
  does: a refused version is 403, its bundles are neither fetched nor
  served. Serving a version's attestations touches it for retention
  (ADR 0040), as a tarball download does.
- **Not done.** A bundle uploaded through the API after the publish is
  served at the endpoint but not added to the stored `dist.attestations`.
  The registry's signing keys are proxied: a proxy serves upstream's
  `/-/npm/v1/keys` (parsed and written again, cached like a packument),
  a hosted repository answers 404 and a group takes the first proxy
  member's, so the keys `npm audit signatures` reads belong to the
  registry that signed the packuments. Bundles under a private trusted
  root still do not verify there: npm checks attestations against the
  public-good root. `npm audit signatures` fetches that root from the
  network before it checks anything, and `npm publish --provenance-file`
  verifies the file against it over TUF before sending it, which a fake
  sigstore and an offline run cannot pass: the offline e2e test sends
  the publish body by hand and drives npm for the rest. The weekly
  online job runs both with the real client
  ([#142](https://github.com/stowhouse/stowhouse/issues/142),
  `TestNPMProvenanceOnline`): `npm audit signatures` through a proxy of
  registry.npmjs.org verifies a package's registry signature with the
  proxied keys and its attestations from the rewritten url, and
  `npm publish --provenance-file` sends that package's tarball with its
  public-good SLSA bundle (taken from the proxy's attestations endpoint,
  so re-encoded by stowhouse) to a hosted repository whose rule pins its
  publishing workflow, after the same publish without the file is
  refused.

## PyPI (M4-SIG-4, 2026-11-27)

PEP 740 attestations are sigstore DSSE attestations in their own JSON
shape: `{"version": 1, "verification_material": {"certificate",
"transparency_entries"}, "envelope": {"statement", "signature"}}`, the
certificate, statement and signature base64, the log entries Rekor's
`TransparencyLogEntry` JSON. The statement's subject is the distribution
file by name and SHA-256; a Trusted Publisher's workflow signs PyPI's
publish attestation (`https://docs.pypi.org/attestations/publish/v1`,
empty predicate), and PyPI groups a file's attestations by publisher in a
provenance object served by its Integrity API, which project pages link
per file (`provenance`, `data-provenance`). Uploads carry them in the
legacy API's `attestations` field, a JSON array. Decisions, beyond the npm
section's, which all hold:

- **Attestations are stored as bundles.** An attestation maps one to one
  onto a v0.3 sigstore bundle (certificate and log entries as its
  verification material, statement and signature as its DSSE envelope,
  the in-toto payload type), as `pypi-attestations` converts it, so the
  recorder, the verifier and the rules are npm's unchanged, and a PyPI
  attestation is promoted and exported like any other bundle. Serving
  converts back; a stored bundle PEP 740 cannot express (a message
  signature, a key-signed bundle, one without a log entry) is left out of
  the Integrity API. The parsers (attestation, provenance object, bundle
  to attestation) are bounded, reject duplicate members and invalid
  UTF-8 (`encoding/json/v2`), and are fuzzed, including the round trip.
- **Bound to the file's SHA-256 and its name.** A publish attestation
  must have one subject with both the file's SHA-256 and its file name,
  compared as `pypi-attestations` compares them (PEP 427 and PEP 625
  normalisation: the name PEP 503 normalised with `_`, the version
  PEP 440 normalised, wheel tags lowercased and sorted). Bytes alone are
  not enough: an upstream could otherwise list an old release's attested
  file as a new release's (a rollback), or an upload re-use another
  file's attestation for the same bytes under a new name. The upload
  check (`Recorder.CheckFile`, 422), the proxy's recording and the rule
  (`policy.VersionInfo.ArtifactName`, which also keys the decision cache)
  all compare it. Other predicate types stay bound to bytes alone, as in
  every other ecosystem.
- **The publisher's repository comes from the certificate's Fulcio
  extensions, never its subject.** The publish attestation's predicate
  says nothing about the build, so for that predicate type
  `source_repositories` match the certificate's source repository URI
  (OID 1.3.6.1.4.1.57264.1.12) and the workflow is the path of its build
  config URI (.1.18) below that repository, both of which Fulcio
  certifies from the CI's OIDC token as the repository whose run signed
  and its top-level workflow (`sigstore.Signer.SourceRepository`,
  `BuildConfig`, from the verified certificate). The subject is not used
  for this: on GitHub it is the job's `job_workflow_ref`, which for a run
  that calls a reusable workflow in another repository names that
  repository, so any repository calling acme/app's `workflow_call`
  workflow would get acme/app's subject, and acme's own releases through
  an organisation's shared workflow would be refused; on GitLab it is
  the CI config ref, which a project can point at another project's file.
  A certificate without the extensions names no source repository. The
  same holds for every predicate type: when the certificate certifies a
  source repository, the rule matches it rather than the one an SLSA
  predicate claims, since the predicate is whatever the signer wrote;
  npm's SLSA path never read the subject, but did trust the predicate's
  repository. (M4-SIG-5 closed the rest: a keyless signer's certificate
  without the extension no longer falls back to the predicate; see the
  OCI section.) It names no builder, so `builder_ids` refuse it. The publish attestation joins the default `predicate_types`: without
  it a default rule would refuse every PyPI file, since Trusted Publishing
  produces only that predicate by default. `require: present` reads the
  same identity from the unverified certificate, so a trial rule matches
  as the enforcing one would.
- **Publisher recorded, not trusted.** The Trusted Publisher (kind,
  repository, workflow, environment) is recorded with each attestation
  (`provenance.Checked.Publisher`): upstream's object for a proxy, and for
  an upload one derived from the certificate (GitHub, GitLab, Google; the
  deployment environment is not in the certificate, so it is absent). It
  is what the Integrity API groups by; the rules never read it, since an
  upstream's publisher object is that upstream's word, not a signature.
  The signer identity a rule matches is in the certificate, which the
  rules verify.
- **Metadata hint per file.** A file's `provenance` URL is `present`,
  `null` is `none` and an absent member (an index without PEP 740) is
  `unknown`. A version's hint is `present` when any file is, `none` when
  every file is, `unknown` otherwise, so a mirror that predates PEP 740
  is not emptied by a provenance rule's metadata stage. At download the
  file's own hint, SHA-256 and name are given; a file with no SHA-256 is
  refused whatever its hint, since a PyPI attestation can be bound to
  nothing else (an upstream giving only a SHA-512 cannot reach
  `on_error`). Hosted pages list provenance only for
  files with a stored attestation and leave the member out otherwise
  (never `null`), so their hint is never `none`: an attestation may still
  be uploaded through the API.
- **Uploads judge their attestations unstored, and store them first.**
  Exactly as an npm publish's bundle: each attestation is checked
  (`Recorder.CheckFile` against the stored file's SHA-256 and name; 400
  malformed, 422 not such a signature, 5xx for the server's own
  failures), all are carried as pending evidence
  (`provenance.WithPending` now chains, so a request can carry several),
  and once the rules allow they are saved before the file is published,
  under `context.WithoutCancel` bounded to 30 s. uv publish sends the
  field after the file, so it is read once the file is stored, before
  anything is judged. At most 8 per upload; the field is within the
  upload form's 1 MiB field bound (ADR 0018).
- **Proxy: attestations by digest.** The proxy's `provenance.Source`
  finds the version's file whose page SHA-256 is the digest being
  judged, and reads its provenance object from the URL the page names
  when that is on the upstream's origin (`urlguard.SameOrigin`; the
  upstream client then follows redirects only within that origin), else
  from `/integrity/<project>/<version>/<file>/provenance` under the
  upstream URL; bounded to 8 MiB and 64 attestations, cached as a
  document. Recording keeps npm's bound of 8 upstream attestations per
  file.
- **One version key per stored attestation, both looked up.** A PyPI
  release has two version keys: a hosted repository keys it by its
  release key (`canonicalize_version`, "1" for 1.0.0, as
  `hosted_versions` holds it), while policy judges each file at the
  PEP 440 version its name spells ("1.0.0", as a proxy's `artifacts`
  holds it). An attestation is filed under the key of the unit that
  holds its file: a hosted upload's (the upload form and the
  attestation API, whichever way the client spells the version) under
  the release key, a proxy's recorded upstream attestation under the
  file's version. That is what retention's facts sweep, bundle export
  and the cap match it by, with no PEP 440 logic in SQL. Readers (the
  rules' stored facts, the Integrity API) look under the file's version
  and its release key (`provenance.ReleaseCoordinates`); the binding is
  the digest and the file name, never the key. Bundle export also keeps
  a PyPI attestation filed under a version whose release key it
  exports, so one stored under the file's version still travels.
- **A page query per hosted project page.** Marking a hosted page's
  attested files needs the package's attestations, so
  `meta.Attestations` gains `ListPackageAttestations(ecosystem, name)`,
  one query on the existing unique index's prefix, rather than one query
  per version, selecting only the version, artifact digest and predicate
  type. No migration. The links are a hint, so a failed query is logged
  and the page served without them.
- **Client support.** `uv publish` (0.13) uploads PEP 740 attestations it
  finds beside the files it globs, `<file>.<name>.attestation`, as
  `pypa/gh-action-pypi-publish` writes them; the e2e test drives it with
  fake-sigstore attestations, and installs with uv through the rule.
  twine (`--attestations`) is not pinned in CI: uv covers the client
  path. pip and uv do not verify attestations at install.

## OCI (M4-SIG-5, 2026-11-27)

cosign stores an image's signatures and attestations in the registry, in
two shapes. cosign v3 (and v2 with `--new-bundle-format`) pushes a
sigstore bundle as an OCI 1.1 referrer: a manifest whose `subject` is the
image and whose layer is the bundle (artifact type
`application/vnd.dev.sigstore.bundle.v0.3+json`); `cosign sign` signs a
DSSE statement of predicate type `https://sigstore.dev/cosign/sign/v1`
over the manifest digest. Older cosign, and v3 with
`--new-bundle-format=false`, tags a manifest `sha256-<hex>.sig` (one
simple-signing layer per signature, the signature, certificate and Rekor
bundle in its annotations) or `sha256-<hex>.att` (one DSSE envelope layer
per attestation). A registry without the referrers API gets referrers
through the tag schema: an index tagged `sha256-<hex>`. Decisions:

- **Both shapes, one verifier.** `sigstore.CosignLayer` converts a legacy
  layer into a sigstore bundle (v0.1, with the Rekor entry built from the
  SET annotation); a simple signing payload travels in a stowhouse-only
  "cosign signature document" beside its bundle, which `ParseBundle`
  reads as `KindCosignSignature` and the verifier checks with the payload
  as the artifact, and only when the payload's
  `critical.image.docker-manifest-digest` is the digest being judged.
  Keyless and key-based bundles verify exactly as before; the rules gain
  nothing format-specific beyond that kind. The payload's
  `critical.identity.docker-reference` (the repository name it was
  signed under) is ignored: the signature is bound to the digest, which
  names the same bytes under any name, and a mirror or proxy serves
  them under another.
- **Evidence for a manifest digest.** The repository's
  `provenance.Source` (hosted: the metadata store and blob store; proxy:
  the upstream, through the repository's upstream client, so same-origin,
  cached and size-capped) reads, for the digest the rules judge: the
  referrers of artifact type sigstore bundle or cosign sig/att (at most
  16 manifests), the tag-schema index, and both legacy tags; at most 8
  layers per manifest. Reading is bounded per evaluation, its indexes'
  included, because a refusal is not cached and one small push (or a
  hostile upstream) can list a lot: each manifest and layer blob is read
  and charged once (by digest), reading stops at 32 bundles, and the
  manifests and layers read may total at most 32 MiB. Every layer naming
  a blob is still converted, and bundles are deduplicated on their own
  bytes, not the blob's digest: a legacy signature is its layer's bytes
  and its annotations, and every signer of one image signs the same
  simple signing payload, so two signers (CI's key, the release key)
  share a blob and differ only in annotations, and a junk layer reusing
  the payload with garbage annotations must not hide a genuine one. A layer over `sigstore.MaxBundleBytes`
  and evidence past the byte budget are listed and not read, so they
  are `provenance.ErrEvidenceUnreadable` (below), never skipped. The
  hosted Source is wired through the new
  `format.HostedAttestationFormat`; the proxy one through
  `format.AttestationFormat`, as npm's.
- **Indexes cover their children by default.** `cosign sign` of a
  multi-platform tag signs the index alone; clients then pull a platform
  manifest by digest. The Source also reads the evidence of up to 4
  indexes listing the manifest (hosted: `meta.OCI.ListOCIIndexes`, new,
  over the existing `oci_manifest_refs`; proxy: the index the proxy saw
  the child through): the first 4, in byte order, of up to 16 listing it
  that have any evidence, so indexes pushed only to list a manifest, with
  no signatures, cannot crowd out the one cosign signed (looking at one
  costs listings, not content). This reduces crowd-out; it does not close
  it: a writer can push 4 earlier indexes each carrying a parseable but
  unverifiable bundle, which fill the slots. That fails closed (the child
  pulled by digest is refused, the index itself still verifies), needs
  write access to the image, and is what `index_covers_children: false`
  plus `cosign sign --recursive` avoids. It marks those bundles with the index's digest
  (`provenance.Bundle.Digest`). A rule verifies such a bundle against the
  index's digest; the index's bytes name the child's digest, so the
  signature binds the child transitively. `index_covers_children: false`
  on either rule turns this off. The index must be in the same image name
  of the same repository: an index elsewhere naming the same digest does
  not count.
- **Source repository: the certificate's for keyless, the predicate's
  for keys (every format).** For a keyless signer, the rule matches
  `source_repositories` against the verified certificate's Fulcio source
  repository extension (1.3.6.1.4.1.57264.1.12) and nothing else: never
  the SAN (a reusable workflow's SAN names the called workflow's
  repository, not the caller's, so a SAN-derived repository lets any
  repository calling a trusted reusable workflow pass) and never the
  predicate, which the signer wrote. A keyless certificate without the
  extension (an email identity, or a certificate issued before Fulcio
  added it) therefore cannot satisfy `source_repositories`, and is
  refused with that reason, even when its predicate names an allowed
  repository: until this change (and in M4-SIG-4) such a certificate
  fell back to the predicate's claim, so anyone the rule trusted by an
  email identity could name any repository. For a key signer the
  predicate's repository counts: the rule trusts the key, and so what it
  signed. This applies to npm, PyPI and OCI alike
  (`provenance.statementBuildFacts`), and the recorder records the same
  (no source repository for such a keyless signer). The build config
  (`.1.18`, the caller's workflow) is recorded. `signature` rules gain
  `source_repositories` (keyless signers only; a key signature has no
  certificate, and its key is the trust anchor).
- **Pull-time only.** OCI pushes are allowed by both rules (the audit
  reason says they are judged at pull): an image is pushed
  before cosign can sign it, so a push-stage requirement could never be
  met. The rules judge manifest pulls (by tag or digest), HEADs and the
  referrers listing. A refused pull is 403 and is not a use for
  retention. Signature and attestation manifests count against the
  repository's quota like any push.
- **Evidence manifests are judged by their subject.** An evidence
  manifest is served when its subject (its `subject` field, or the
  manifest its cosign tag names) is: so `cosign verify` and
  `cosign tree` work on allowed images, and an image's signatures are not
  readable where the image is not. A manifest qualifies by its content,
  not its labels, since a runtime may pull layers whatever their media
  type says: at most 8 layers, each labelled a sigstore bundle, simple
  signing payload or DSSE envelope, each at most
  `sigstore.MaxBundleBytes`, and each read and parsed as a sigstore
  bundle (a tar does not parse); and a config that cannot start a
  process (the OCI empty config `{}`, or an image config with no os,
  architecture, entrypoint or command, which is what cosign writes for a
  legacy signature; its names are matched case-insensitively, as Docker
  and containerd read them, so `{"OS": "linux"}` names an os). Anything else, including one whose content cannot be
  read, is judged as itself, so a runnable image cannot claim a subject
  to borrow its verdict. The referrers tag schema's index (tagged
  `sha256-<hex>`) is an index, not evidence, so under a signature rule it
  is judged as itself and refused; clients read referrers through the
  API, which stowhouse serves.
- **Listed but unreadable is a refusal.** When evidence is listed but
  cannot be read (a referrer or layer missing, a layer over
  `sigstore.MaxBundleBytes`, evidence past the 32 MiB budget, a store or
  upstream error mid-read) the Source returns
  `provenance.ErrEvidenceUnreadable` and the rule denies, uncached, even
  under `on_error: fail-open`: the verifier knows evidence is there and
  must not allow without reading it. A failure to list anything goes to
  `on_error`, as for npm.
- **Referrers judge the subject first.** A hosted or proxied referrers
  listing of a subject the rules refuse is 403 and touches nothing; a
  proxy fetches the subject from its upstream to judge it (404 when the
  upstream lacks it).
- **Groups.** A hosted member holding the subject answers the group's
  referrers (marked with an internal header, stripped before the client),
  and a cosign tag (`sha256-<hex>.sig`, `.att`, `sha256-<hex>`) of a
  manifest a hosted member holds is served by that member, or refused
  with its subject; another member's listing or tag never stands in.
- **Recording.** A hosted push of an evidence manifest records each
  genuine keyless bundle over its subject (source `oci-push`); a proxy
  records genuine keyless bundles it reads upstream (source `upstream`, at
  most 8 per manifest), as npm does. Key-signed bundles are not recorded
  (the recorder's check is keyless only); the Source reads them from
  content each time. No table was added.
- **Hosted enforcement and signing.** cosign reads the manifest it signs,
  so `cosign sign` against a hosted repository that already enforces a
  `signature` rule is refused (unless the rule sets `signing_grace`,
  added by the "Signing grace" section below). Sign where the image is built (a staging
  repository without the rule) and pull through an enforcing proxy, or
  copy its signature and attestation manifests and then the image into the
  enforcing repository (`crane cp` by digest, referrers first; `oras copy -r`
  reads the image back before pushing its referrers and is refused).
- **Not done.** Promotion does not copy OCI images or their referrers.
  Notation signatures are not read. A Rekor entry is required for keyless
  signatures as before; key-based ones verify without one (`cosign sign
  --tlog-upload=false`).

## Builder IDs and uploaded bundles (SIG-6, 2026-12-15)

Two gaps in the provenance rule and the hosted upload.

- **`builder_ids` match the certificate for a keyless signer.** The rule
  compared `builder_ids` with the predicate's `builder.id`, which the
  signer writes itself: any workflow an `identities` entry admits (a
  `subject_regex` over an organization, say) could claim an allowed
  builder. For a keyless signer, `builder_ids` are now matched against the
  certificate's Build Signer URI (Fulcio OID 1.3.6.1.4.1.57264.1.9, the
  workflow that signed, which Fulcio certifies from the CI's token), as
  `source_repositories` already match its Source Repository URI. An entry
  matches the URI exactly, or the URI without its `@ref` suffix, so
  `https://github.com/acme/app/.github/workflows/release.yml` allows that
  workflow at any ref. A certificate without the extension (an email
  identity, an older certificate) cannot satisfy `builder_ids`. A key
  signer's predicate still counts, since the rule trusts the key.
- **Migration.** A value such as
  `https://github.com/actions/runner/github-hosted` (a SLSA `builder.id`,
  which `docs/operations.md` showed) is not a Build Signer URI and now
  refuses every keyless bundle. Nothing rewrites it: the refusal names
  the certificate's build signer and, when the predicate's `builder.id`
  is one the rule lists, says that `builder_ids` are no longer matched
  against it. Operators replace such values with the signing workflow,
  and can trial the change with `dry_run` first. A configuration key to
  keep the old match was considered and left out: it would keep the gap
  open by choice.
- **An uploaded bundle reaches `dist.attestations`.** An npm bundle
  uploaded through `PUT /api/v1/hosted/{repo}/attestations/...` was
  stored but never named in the packument, whose `dist.attestations` was
  set only at publish. The upload now sets it, as a publish with
  provenance writes it, in the attestation's transaction
  (`meta.Attestation.Metadata`), unless the version names one already.
  A bare signature (no predicate type) sets nothing, as at publish.

## Refusal TTL (2026-12-17)

The decision left a refused download uncached and named the way out: a
short negative TTL when the re-verification becomes a load problem (a
build farm retrying a pinned, refused version; for a proxy each attempt
may also ask the upstream for bundles). This adds it, off by default.

- **A rule parameter.** `refusal_ttl` in the `provenance:` and
  `signature:` blocks, a duration from 0 (the default: no refusal is
  cached, as before) to 5 minutes. With it, a refusal on the merits at the
  artifact stage carries `ValidUntil = now + refusal_ttl` instead of
  `now`, so the engine caches it like any decision: under the artifact
  digest key above, until that moment or `decision_cache_ttl`, whichever
  is first, and not at all when the decision cache is off. It is a rule
  parameter, not a `policy:` setting, because the cost and the staleness
  are the rule's: the rule set hash covers it (ADR 0024), runtime rules
  and the UI's JSON field take it with no code of their own, and an
  operator can set it on the one rule whose refusals are hot.
- **What is remembered.** Only a download refused with all the evidence
  read: no bundle covers the bytes, or none of those read was accepted.
  Not remembered: a refusal when a Source failed or said its evidence was
  unreadable (the next attempt may read it), a refusal judged on a
  document a proxy served past its TTL because the upstream failed
  (`max_stale`: the npm and PyPI Sources return their bundles with
  `provenance.ErrEvidenceStale`, which changes no verdict and only keeps
  the refusal out of the cache), a refusal for want of a
  digest or a version (nothing was verified, so nothing is saved), and
  an `on_error` outcome (never cached, ADR 0024). Publish and promote
  never use the decision cache, so a bundle uploaded to let a promotion
  through still counts at the next attempt.
- **A stored bundle still counts at once.** `PutAttestation` removes the
  version's cached decisions, under every rule set, in the transaction
  that stores a new attestation (not when it updates one it has), as a
  hosted publish and a promotion already do for the versions they
  replace. For PyPI that is the release's spellings
  (`meta.AttestedDecisionVersions`): a hosted file's attestations are
  filed under the release key (`1`) and a download is judged at the
  normalised version it names (`1.0.0`). The two differ only in trailing
  `.0` release segments, so the store spells them out (up to six beyond
  the key) and deletes by primary key; it reads no cached version of the
  project, whether or not any rule sets `refusal_ttl`. The delete is the
  transaction's last statement, after the `hosted_versions` row an
  upload's metadata changes: a publish and a promotion take a version's
  row before its decisions, and the other order would deadlock with
  them. So an upload, or a publish with provenance, after a remembered
  refusal is seen by the next download, as the decision above promised;
  the cached allows of the version's other files go too and are verified
  again once. A download judged while the bundle was being stored can
  still write its refusal after the delete: that one lasts `refusal_ttl`.
- **Not OCI.** A refusal of an OCI manifest is never remembered,
  whatever `refusal_ttl` says. A cosign signature or attestation is a
  manifest a Source reads, never an `attestations` row, so pushing one
  forgets no decision: `cosign sign` after a remembered refusal would
  not let the pull through until it expired. And the OCI Sources do not
  yet say when a proxy answered from a stale referrers list or tag
  (`max_stale`), so a refusal built on one could not be told apart.
  Remembering OCI refusals needs both: forgetting an image's decisions
  when a referrer of it is pushed, and `ErrEvidenceStale` from the OCI
  reader. Left for when someone needs it.
- **What it costs.** A bundle only a Source reads (an npm or PyPI
  upstream that attests after stowhouse refused the version) arrives
  with no event this invalidates on, so it does not let the download
  through until the refusal expires: at most `refusal_ttl`. The cache is
  the shared one, so that holds on every replica. That is why the bound
  is minutes and the default is off.
- **What "verified" means is unchanged.** An allow is still only ever
  the result of a verification; a remembered refusal can only refuse
  longer, never allow. A trusted root change misses it as it misses a
  cached allow (the state token), and so does any edit of the rule.

## Signing grace (SIG-7, 2026-12-19)

The OCI section accepted that `cosign sign` cannot sign in a hosted
repository that enforces a `signature` rule: a hosted push is not judged
by these rules (the evidence can only follow the image), but every read
is, and the signing clients read before they write. Measured against
cosign 3.1.4 and oras 1.3.6:

- `cosign sign` and `cosign attest` first `GET` the manifest they sign
  (`accessing image: GET …/manifests/sha256:…: DENIED`), and
  `--recursive` reads each platform manifest the same way.
- `oras copy -r` pushes the image, then at once reads it back
  (`PUT …/manifests/sha256:<image>` 201, `GET` of the same 403), before
  it pushes the signature that would let the read through.

Promotion (ADR 0035, PROMO-3) is the route to recommend, and the
`crane copy` order (referrers first) still works. This amendment adds the
fallback for signing in place.

- **A rule parameter, off by default.** `signing_grace` in the
  `signature:` and `provenance:` blocks, a duration from 0 (the default:
  no grace, as before) to 1 hour. It is a rule parameter for the reasons
  `refusal_ttl` is: the rule set hash covers it, and runtime rules and
  the UI's JSON field take it with no code of their own.
- **Who.** Only the principal that stored the manifest
  (`oci_manifests.created_by`), compared with the principal of the
  request. An anonymous request is never that principal. Write access to
  the repository is not enough: another token that may push there is
  refused like a reader.
- **When.** From the manifest's stored push time
  (`oci_manifests.created_at`) until that time plus the grace. A manifest
  is content-addressed and stored once, so pushing the same bytes again,
  by anyone, stores nothing and renews nothing; only deleting the
  manifest (the `delete` scope) and pushing it again starts a new
  window.
- **What is waived.** A refusal on the merits by the rule that sets the
  grace, with every source read: no bundle covers the manifest, or none
  of those read was accepted. The second matters under two rules:
  after `cosign sign` the provenance rule reads a signature it does not
  count, and `cosign attest` must still read the manifest. Not waived:
  evidence that is listed but unreadable (`ErrEvidenceUnreadable`), a
  failure to read at all (`on_error` decides, as before), and any other
  rule's verdict, a signature or provenance rule without the grace
  included. So min-age, a scan rule or a policy plugin refuses the
  pusher as it refuses everyone.
- **Which reads.** The hosted manifest read (by tag or digest, `GET` and
  `HEAD`) and the referrers listing, which are the two reads these rules
  judge. Evidence is judged by its subject, so the pusher of an image
  reads that image's signatures in the window whoever pushed them. Blob
  reads were never judged by policy. Publishes and promotions are judged
  as before, never waived, and a proxy has no pusher.
- **How.** The hosted handler tells the rules, with the version facts,
  when the principal asking stored the manifest itself
  (`policy.VersionInfo.OwnPush`, zero for anyone else). A rule about to
  refuse on the merits answers Allow instead while the grace lasts, with
  `ValidUntil = now`, so the evaluation is never written to the decision
  cache. That is what keeps the waiver the pusher's: the cache is keyed
  by the manifest's digest, not by who asks, so a remembered allow would
  have answered every other principal. The cache is read before the
  rules run, but it can then only hold a decision made for everyone: an
  allow on real evidence, or another rule's refusal, which the pusher
  gets like anyone. The reason names the grace and when it ends and
  keeps the refusal it waived, and the audit log's `serve` event
  carries it.
- **What it costs.** For the length of the grace, whoever holds the
  pushing credential can pull an image that nothing has verified, from
  the repository whose rule says nothing unverified is served. The
  credential's holder pushed those bytes, so it learns nothing; the
  exposure is a deployment that pulls with the credential that pushes.
  Hence the default of off, the upper bound, and the advice in
  docs/operations.md: give CI its own token and keep `signing_grace` as
  short as the signing step needs. A principal is its name, here as
  everywhere else in stowhouse.
- **Alternatives considered.** Deciding the grace in the handler from
  the rule results (it would have to parse reasons to tell a refusal on
  the merits from an unreadable one, and would need the rule's
  parameters outside the rule). A repository key instead of a rule
  parameter (it would waive whatever rule refused, not only missing
  evidence). Any principal with `write` (the issue's decision is the
  pusher, and a second writer is exactly who should not read an image
  it did not build). Counting the window from the latest push of the
  same bytes (a new column and a migration, to let a re-push extend a
  window that is meant to be short). Not judging the pusher's read at
  all, with no window (an unsigned image would stay readable by its
  pusher for ever).

## Amendment: referrers of evidence (2026-12-18)

A signature or attestation is judged by its subject's verdict (the OCI
section), but the referrers listing judged the manifest it was asked about
as itself. A client that walks the graph (`oras discover`) lists the
referrers of each signature it finds, so in an enforcing repository, where
the image passed, the listing of the signature's own referrers was refused:
no signature covers a signature. Both the hosted and the proxy referrers
handler now judge a proven evidence manifest (the same test a pull uses)
by its subject, so the evidence of a covered image is listable from the
repository that holds it. Any other manifest is still judged as itself, and
an unsigned image, or evidence whose subject is refused, stays refused.

## Amendment: the referrers tag schema in hosted repositories (2026-12-19)

The OCI section judged the referrers tag schema's index (the tag
`sha256-<hex>`) as itself, so an enforcing repository refused it, and
with it a signature that has no `subject` field and that only the index
ties to its image. A client that falls back to the tag schema, or a
copy made without the referrers API, leaves exactly that. Issue #264
changes it for hosted repositories:

- **The index.** An index read by the tag `sha256-<hex>` is judged by
  the manifest the tag names, when the repository holds that manifest
  and the index is a referrers index by its content
  (`provenReferrersIndex`): it has no `subject`, it lists at most 16
  manifests (the number the evidence reader reads), each is one the image
  holds that `provenEvidence` accepts, and their layers are within the
  32 MiB evidence budget together. Read by digest or by another tag it
  is judged as itself. So is an index that lists anything else: an image
  or an SBOM. A runtime given the tag therefore still gets nothing it
  could run on another manifest's verdict.
- **What it lists.** A signature with no `subject` field that the index
  lists has no tag of its own, so a client reads it by digest, and by
  digest it is still judged as itself, as a signature under a cosign tag
  is when read by digest. The rules read it from the store through the
  index (the evidence reader, unchanged), so the image it signs is
  allowed on it. Judging it by the image on a read by digest would add a
  listing of the indexes of every manifest pulled without a subject,
  which is every image; that is left for when a client needs it.
- **Proxies** are unchanged: the upstream's index is judged as itself.
- Promotion applies the same rule to what it copies (ADR 0035, amendment
  of the same date).

## Amendment: Notary Project signatures (SIG-8, 2026-12-19)

The OCI section's "Notation signatures are not read" no longer holds. A
`signature` rule takes a third signer kind, a `notation` block (a Notary
Project trust policy with its trust stores), and the OCI evidence Source
also reads `application/vnd.cncf.notary.signature` referrers and hands
their JWS or COSE envelopes to the rules, under the source `notation`. A
rule needs at least one of `identities`, `keys` and `notation`. A
`provenance` rule does not take the block and refuses a Notary Project
signature by name. Such signatures are not recorded as attestations.
[ADR 0056](0056-notation-signatures.md) has the decision and what is
verified.
