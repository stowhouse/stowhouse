# 0025 Sigstore verification and attestation storage

Date: 2026-11-26
Status: Accepted

## Context

M4's exit test is a policy, "only provenance-verified packages reach
`prod`", that holds end to end. The provenance it needs comes as sigstore
bundles: npm provenance (`npm publish --provenance`), PyPI attestations
(PEP 740), GitHub artifact attestations, and cosign signatures and
attestations on OCI images. Each is a certificate from Fulcio (or a
long-lived key), a signature over an artifact digest or over a DSSE
envelope carrying an in-toto statement, a Rekor transparency log entry
with a signed entry timestamp and an inclusion proof, and sometimes an
RFC 3161 timestamp.

Verifying one correctly means: X.509 path validation to a Fulcio root at a
time the log or a timestamp authority vouches for, embedded SCT checks
against the CT logs, Rekor SET and Merkle inclusion proof and checkpoint
checks, the DSSE pre-authentication encoding, the bundle's protobuf JSON
in three versions, and the identity in Fulcio's certificate extensions.
Getting any of it subtly wrong verifies a forgery. Trust in all of it comes
from a *trusted root* (the CAs, logs and timestamp authorities), which the
sigstore project distributes through TUF and rotates.

stowhouse runs in clusters that may have no egress (ADR 0004 nodes are
stateless; air-gapped installs are a goal of M5), so verification must not
depend on reaching sigstore's infrastructure at request time.

## Decision

- **sigstore-go does the verification** (`github.com/sigstore/sigstore-go`
  v1.4.0, `pkg/verify`, `pkg/bundle`, `pkg/root`), behind a thin adapter,
  `internal/sigstore`. This is the coordinator's chosen option over a
  hand-written verifier. It is the sigstore project's Go client library,
  used by cosign and by `gh attestation verify`, and it implements every
  check above.
  The alternative, a verifier for bundle v0.3 only, with no SCT or
  checkpoint support, was estimated at 2,000 lines plus fixtures, owned by
  this project forever and wrong in ways no one else would notice. ADR
  0006 allows a dependency that "saves substantial, security-relevant
  work"; this is the clearest such case in the project.
- **The cost is stated, not hidden.** The binary links 71 modules instead
  of 8 and grows from 25 MB to 37 MB (`CGO_ENABLED=0`, `-trimpath`). The
  tree is protobuf (`google.golang.org/protobuf`, `protobuf-specs`),
  sigstore's own modules (`sigstore`, `rekor`, `rekor-tiles`,
  `timestamp-authority`), in-toto, `go-securesystemslib`,
  `certificate-transparency-go`, transparency-dev, `go-tuf/v2`,
  go-openapi (Rekor's generated models), and through Rekor's packages
  grpc, OpenTelemetry and go-containerregistry, which are linked but not
  called on any path stowhouse uses. Everything is pure Go (ADR 0006 holds)
  and pinned at versions at least two weeks old; sigstore-go v1.4.1 was
  too new when this was written. Checked with `go list -m -json all`: all
  385 module versions this change adds or changes were published on or
  before 2026-11-12. govulncheck covers the whole graph.
- **Trusted root.** By default the sigstore public-good `trusted_root.json`
  embedded in the binary. `make sigstore-trusted-root` refreshes it at
  release time: it fetches the root through TUF, verifying the repository
  from the TUF root sigstore-go ships, so the committed file has the same
  provenance a TUF client would give it. `supply_chain.sigstore.
  trusted_root_file` replaces it (a private sigstore, a newer public-good
  root). A runtime TUF refresh (`tuf_refresh`) is opt-in and off by
  default: it fetches at startup and every `tuf_refresh_interval`, caches
  nothing on disk, and when the repository is unreachable keeps serving on
  the configured root with a warning, because a mirror outage must not
  stop a node whose operator already gave it a root. A node keeps, in
  memory, the newest TUF root and timestamp, snapshot and targets versions
  it has accepted: each refresh starts from that root and refuses older
  metadata, so a mirror replaying old but unexpired metadata cannot roll
  the trusted root back (go-tuf alone, with no local cache, would accept
  it). A refreshed root that names no CT log or no Rekor log where the
  current one does is refused too, since it would switch those checks off.
  Both refusals keep the current root and are logged as errors. A
  non-default `tuf_url` requires `tuf_root_file`: the built-in TUF root
  signs only the public-good repository. A loaded root without CT or Rekor
  logs is logged as a warning at startup.
- **Every result names its root.** A root's ID is the SHA-256 of its JSON
  as loaded. Results are stored with it, so a root change (a file, an
  upgrade, a TUF refresh) makes earlier results stale and they are
  verified again; the provenance rule's cache key includes it (ADR for
  M4-SIG-2).
- **Keyless verification policy.** The certificate must chain to a CA in
  the root at an *observer* time: a verified Rekor integrated time or an
  RFC 3161 timestamp, never the current time, so an expired Fulcio
  certificate verifies only with proof it was used while valid. When the
  root names a CT log, an embedded SCT is required; when it names a Rekor
  log, a verified log entry is required. A root with neither (a private
  sigstore with only a timestamp authority) then relies on timestamps.
- **Identity is always explicit.** A policy names OIDC issuers and
  certificate subjects (exact, or a regular expression), or public keys.
  A policy naming neither is refused, and a valid signature from an
  identity the policy does not name is "not verified", never "verified by
  someone". Regular expressions are anchored to match the whole value:
  sigstore-go matches substrings, so `acme/app` would otherwise accept
  `evil/acme/app-fork`.
- **A signature binds an artifact.** `Verify` takes the digest of the
  bytes stowhouse serves (sha256, sha384 or sha512: npm signs sha512) and
  requires the message signature, or a subject of the statement, to match
  it. `VerifyStatement` exists for callers that match subjects themselves,
  accepts DSSE bundles only and returns the statement for that match.
- **Keys.** Long-lived keys (cosign key pairs) are PEM PKIX ECDSA, Ed25519
  or RSA of 2048 bits or more. A key carries no validity period, so a
  key-signed bundle needs no timestamp. Ed25519 verifies DSSE envelopes
  only (it cannot verify a bare digest). Keyed bundles have no expiry and
  no revocation: a key a policy names verifies everything it ever signed,
  including after a compromise, until the policy stops naming it. That is
  the cosign key model; operators rotate by editing the rule.
- **Accepted input is narrow.** Bundles v0.1 to v0.3 (sigstore-go's
  structural checks: inclusion promise for v0.1, inclusion proof from
  v0.2, no certificate chain in v0.3), a DSSE envelope with exactly one
  signature over an in-toto payload, an in-toto v1 or v0.1 statement with
  at least one subject, lowercase hex digests and a predicate type. The
  parser refuses bundles over 4 MiB, a safety bound (real bundles are a
  few kilobytes), not a product limit (ADR 0008). Bundle and statement
  parsing are fuzzed.
- **Attestation storage.** `meta.Attestations`, table `attestations`
  (migration 0009): coordinates, the artifact digest the bundle covers,
  predicate type, the bundle's blob digest, a source, and the last
  verification's outcome (`verified`, a JSON `result`, `trusted_root_id`,
  `verified_at`). One row per bundle per artifact; storing it again
  updates the verification fields. The bundle bytes live in the CAS, as
  received, for export, audit and re-verification; `DigestReferenced`
  counts them, so garbage collection keeps them. The store enforces the
  parser's 4 MiB bound on the recorded bundle size and at most 64
  attestations per package version (under a per-version advisory lock in
  Postgres), so an uploader cannot grow one version without bound (since
  ADR 0034's npm section: 64 per artifact digest of a version); both
  are safety bounds under ADR 0008, not product limits.
- **Offline tests.** `internal/testutil/fakesigstore` is an in-memory
  sigstore: a Fulcio-like CA issuing certificates with URI or email SANs,
  the Fulcio issuer extension and an embedded SCT from a fake CT log; a
  fake Rekor that signs entry timestamps and checkpoints; a timestamp
  authority; long-lived keys; and a TUF repository server. It writes real
  bundle JSON, the same bytes `npm publish --provenance-file` or an upload
  would carry, so later slices and the e2e test can use it end to end. No
  unit test touches the network.

## Consequences

- The dependency tree is several times larger. Dependabot's 14-day
  cooldown, govulncheck and the pinned versions apply to it as to the rest;
  sigstore-go updates are reviewed with its changelog, since they move
  security-critical behaviour.
- The embedded root goes stale as sigstore rotates keys. Operators either
  upgrade (each release refreshes it), supply a file, or opt in to TUF
  refresh with egress to `tuf-repo-cdn.sigstore.dev`. A stale root fails
  closed: new signatures under rotated keys do not verify.
- Wiring verification into policy is separate (M4-SIG-2: the provenance
  and signature rule types, the attestation-source interface and the
  hosted attestation upload); this decision supplies the verifier, the
  trusted root and the storage they use. Legacy cosign signatures (the
  `.sig` tag's simple-signing payload, not a bundle) are M4-SIG-5's.
