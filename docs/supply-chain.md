# Supply chain

This guide shows how stowhouse's supply-chain features fit together into
one policy: **only provenance-verified packages reach `prod`**. It covers
the trusted root, the provenance and signature rules, promotion, SBOMs,
scans, licence rules and WASM plugins. Each feature's reference is in
[operations.md](operations.md) and its design in an ADR. This page links
to them and does not repeat them.

The M4 exit test, `test/e2e/supplychain_test.go` (`TestSupplyChain`), runs
this setup end to end with the real npm, uv, crane, oras and cosign
clients and a fake sigstore. Read it alongside this page.

## The model

- **Staging** is where CI publishes. Its hosted repositories have no
  provenance rule. CI uploads attestations, signatures and SBOMs here
  next to what it built.
- **Prod** is what deployments read. Its hosted repositories name the
  rules. A rule judges every way in (a publish, a promotion) and every
  read (a download, a pull). So a version that passed once and fails
  later, for example after a key rotation, stops being served.
- **Groups** in front of prod give deployments one URL for each format.
  Each member's rules still judge what it serves through the group
  ([ADR 0019](adr/0019-group-repositories.md),
  [ADR 0041](adr/0041-oci-group-repositories.md)).
- **Promotion** copies a version from staging to prod. It copies the
  bytes and the attestations the version already has. Prod's rules judge
  the copy on the way in ([ADR 0035](adr/0035-promotion.md)).

Rules run in the request path at explicit stages: `metadata`,
`artifact`, `publish` and `promote`
([ADR 0003](adr/0003-policy-in-the-request-path.md),
[ADR 0024](adr/0024-policy-rule-extensions.md)). Each refusal names the
rule and the reason, to the client and in the audit log.

## Configuration

This is the exit test's configuration with real identities filled in:

```yaml
supply_chain:
  sigstore: {}            # the embedded public-good root; or trusted_root_file
repositories:
  - {name: staging-npm,  format: npm,  type: hosted}
  - {name: staging-pypi, format: pypi, type: hosted}
  - {name: staging-oci,  format: oci,  type: hosted}
  - {name: prod-npm,  format: npm,  type: hosted, policy: [prod-provenance]}
  - {name: prod-pypi, format: pypi, type: hosted, policy: [prod-provenance]}
  - {name: prod-oci,  format: oci,  type: hosted, policy: [prod-signature, prod-provenance]}
  - {name: prod,        format: npm,  type: group, group: {members: [prod-npm]}}
  - {name: prod-py,     format: pypi, type: group, group: {members: [prod-pypi]}}
  - {name: prod-images, format: oci,  type: group, group: {members: [prod-oci]}}
policy:
  rules:
    - name: prod-provenance
      type: provenance
      on_error: fail-closed
      provenance:
        identities:
          - issuer: https://token.actions.githubusercontent.com
            subject: https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main
        keys: ["-----BEGIN PUBLIC KEY-----\n..."]   # the release cosign key, for OCI
        predicate_types:
          - https://slsa.dev/provenance/v1
          - https://docs.pypi.org/attestations/publish/v1
    - name: prod-signature
      type: signature
      on_error: fail-closed
      signature: {keys: ["-----BEGIN PUBLIC KEY-----\n..."]}
auth:
  tokens:
    - {name: ci,       sha256: ..., repositories: [staging-npm, staging-pypi, staging-oci], scopes: [read, write]}
    - {name: promoter, sha256: ..., repositories: [staging-npm, staging-pypi, staging-oci, prod-npm, prod-pypi, prod-oci], scopes: [read, write]}
    - {name: deployer, sha256: ..., repositories: [prod, prod-py, prod-images], scopes: [read]}
```

- `on_error: fail-closed` is important. If the evidence cannot be read,
  the version is refused. A version is never allowed because a check
  failed.
- To keep clients from publishing to prod at all, add
  `hosted: {deployment: read_only}` to a prod repository. Promotion still
  fills it ([Promotion](operations.md#promotion)). The exit test leaves
  prod writable to show that a direct publish is judged too.
- Give `write` on prod only to the release principal. Never give it to
  the tokens that builds use to publish to staging.

## Verification

| Piece | What it does | Reference |
| --- | --- | --- |
| Trusted root | The Fulcio CAs, Rekor logs, CT logs and TSAs that a keyless signature can chain to. Embedded public-good snapshot, a file, or TUF refresh. | [Sigstore trusted root](operations.md#sigstore-trusted-root), [ADR 0025](adr/0025-sigstore-verification-and-attestations.md) |
| `provenance` rule | Allows a version only with a verified provenance attestation (SLSA, npm publish, PEP 740) by an identity or key the rule names, over the digest of the bytes served. | [Provenance and signature rules](operations.md#provenance-and-signature-rules), [ADR 0034](adr/0034-provenance-and-signature-rules.md) |
| `signature` rule | Allows a version with any verified signature or attestation by a signer the rule names. Mostly for OCI; also Maven's `.asc` files and the npm registry's signatures. | same, and [Maven OpenPGP and npm registry signatures](operations.md#maven-openpgp-and-npm-registry-signatures), [ADR 0115](adr/0115-maven-pgp-and-npm-registry-signatures.md) |
| `licence` rule | Refuses declared licences its lists do not allow. Judged at publish and promotion from the version's stored metadata and, with `licence.sources`, from Maven POMs and stored SBOMs. | [Licence rules](operations.md#licence-rules), [ADR 0031](adr/0031-licence-rules.md), [ADR 0090](adr/0090-licences-from-poms-and-sboms.md) |
| `vulnerability` rule | Refuses versions whose SBOMs' latest scan findings are above a severity or a CVSS score, known to be exploited (KEV) or likely to be (EPSS), with a grace period for new advisories. | [Vulnerability rescans](operations.md#vulnerability-rescans), [ADR 0042](adr/0042-vulnerability-rescans.md), [ADR 0099](adr/0099-vulnerability-rule-conditions.md) |
| `osv-vulnerability` rule | Refuses versions OSV has a known vulnerability for that meets the same conditions, by their own name and version: proxied ones too, without an SBOM. | [Known vulnerabilities of proxied packages](operations.md#known-vulnerabilities-of-proxied-packages), [ADR 0072](adr/0072-known-vulnerabilities-of-proxied-versions.md) |
| Waivers | Accept one advisory for a package until a date, with a reason; the two rules above then leave it out. Exported as VEX. | [Waivers of one advisory](operations.md#waivers-of-one-advisory), [ADR 0101](adr/0101-vulnerability-waivers-and-vex.md) |
| VEX documents | Say which findings of a hosted version do not apply. Shown only, unless a `vulnerability` rule names who sent them. | [VEX documents](operations.md#vex-documents), [ADR 0101](adr/0101-vulnerability-waivers-and-vex.md) |
| `dependency-confusion` rule | Keeps internal names internal on proxies. | [Dependency confusion](operations.md#dependency-confusion-on-proxy-repositories), [ADR 0032](adr/0032-dependency-confusion-rules.md) |
| `package-list` rule | Refuses named packages and version ranges, or everything but the named ones. | [Package lists](operations.md#package-lists), [ADR 0065](adr/0065-package-list-rule.md) |
| `wasm` rule | Your own logic as a pinned WebAssembly module. | [Policy plugins (WASM)](operations.md#policy-plugins-wasm), [ADR 0033](adr/0033-wasm-policy-plugins.md) |

"Verified" means all of these are true:

- The bundle chains to the trusted root, with a Rekor entry and an SCT
  when the root names those logs.
- The signer is one that the rule names. A valid signature by anyone else
  does not count.
- The predicate type is one that the rule allows.
- The subject digest is the digest of the bytes stowhouse stores or
  serves.

A PEP 740 attestation must also name the file it covers.

### Intake checks

Staging checks what it takes in, before any rule runs:

- A provenance bundle published with an npm version, or uploaded with
  `PUT /api/v1/hosted/{repo}/attestations/{name}/{version}`, must be a
  genuine sigstore signature over one of the version's files under the
  trusted root.
- A bundle over other bytes is refused with 422 and audited as
  `hosted_refuse`. It never reaches the store.

Who signed is not checked at intake. That is for the rules to decide, so
staging stores a bundle signed by any identity under the root. Prod
refuses it with the rule's reason, for example
`expected SAN value "https://github.com/acme/app/..."`.

### Rotation

Every stored verification result records the ID of the trusted root it
used. If you change the root (a new file, a new release, a TUF refresh)
or a rule's identities or keys, the cached decisions become stale and
are judged again. The exit test restarts the node with a root that does
not contain the CA, and the version promoted earlier is then refused at
download. A key-signed signature has no expiry. To revoke a key, remove
it from the rule.

## Per format

### npm

1. CI runs `npm publish` to `staging-npm`.
2. CI gets provenance for the published version in one of two ways. It
   uploads the bundle with the attestation route, or it publishes with
   the `<pkg>-<version>.sigstore` attachment, which is what
   `npm publish --provenance` sends.
3. CI promotes the version to `prod-npm` with
   `POST /api/v1/promotions`.
4. Deployments run `npm install` through `prod`. Promotion is refused
   with 422 and a body like
   `{"rule":"prod-provenance","stage":"promote","reason":"no provenance attestation covers sha512:…"}`.
   A direct `npm publish` to `prod-npm` without provenance is refused
   with 403, and the rule's reason appears in npm's error.

[npm provenance](operations.md#npm-provenance) covers
`dist.attestations` and the attestations endpoint that stowhouse serves.

`npm publish --provenance-file` and `npm audit signatures` check against
the public-good trust root that npm fetches over TUF. So with a private
or fake sigstore they cannot be used, and the offline exit test sends
the publish body itself. The weekly online e2e job runs both with the
real npm client against a package signed under the public-good root.

### PyPI

1. CI runs `uv publish` to `staging-pypi` with the
   `<file>.publish.attestation` files next to the distributions in
   `dist/`. uv uploads them only when it finds the files itself, so do
   not name the files on its command line.
2. CI promotes as for npm. Each file is judged on its own.
3. Deployments run `uv pip install` through `prod-py`.

[PyPI attestations (PEP 740)](operations.md#pypi-attestations-pep-740)
covers the Integrity API.

### OCI

1. CI pushes to `staging-oci`, then runs `cosign sign --key` and
   `cosign attest --type slsaprovenance1 --key` there. `cosign sign`
   cannot sign directly in an enforcing repository, because cosign reads
   the image first and the rule refuses that read, unless the rule gives
   the pusher a `signing_grace` (below).
2. CI promotes the image to `prod-oci` with `POST /api/v1/promotions`,
   naming the image and a tag or digest:
   `{"from":"staging-oci","to":"prod-oci","package":"app","version":"1.0"}`.
   The promotion copies the image's closure in one transaction: the
   index and its platform manifests, their blob links, every referrer
   (signatures, attestations, SBOMs), cosign's legacy `.sig` and `.att`
   tags, and then the tag. It copies no bytes. Prod's rules judge the image
   with the evidence that comes with it, so an unsigned image, an
   unattested one, or one signed by another key is refused with 422,
   for example
   `{"rule":"prod-signature","stage":"promote","reason":"no signature covers sha256:…"}`,
   and prod holds nothing of it. A push to or delete from the image in
   either repository while the promotion runs is a 409: try it again
   ([ADR 0035](adr/0035-promotion.md#amendment-oci-promotion-promo-3-2026-12-16)).
3. Deployments pull through `prod-images`. Prod's rules judge every pull
   as well. `cosign verify` and `cosign verify-attestation` work through
   the group.

Outside stowhouse's promotion, for example from another registry, copy
into `prod-oci` by digest: the referrers first (the signature and
attestation manifests listed by `oras discover`), then the image:

```sh
for d in $(oras discover --format go-template \
    --template '{{range .referrers}}{{.digest}} {{end}}' "$STAGING/app@$DIGEST"); do
  crane copy "$STAGING/app@$d" "$PROD/app@$d"
done
crane copy "$STAGING/app@$DIGEST" "$PROD/app:1.0"
```

This order matters when prod has more than one rule. After crane pushes a
referrer, it lists the subject's referrers. Prod refuses to list
referrers for an image it holds that does not yet satisfy every rule, for
example when the signature is copied and the attestation is not. Prod
does list them for an image it does not hold yet. `oras copy -r` reads
the image back before it pushes the referrers, so it is refused.

To sign in place, or to use `oras copy -r`, set `signing_grace` on prod's
rules:

```yaml
- name: prod-signature
  type: signature
  signature:
    signing_grace: 10m   # at most 1h; default 0, off
    keys: [...]
```

The token that pushed an image may then read it for that long after the
push while it has no accepted signature yet, so
`cosign sign "$PROD/app@$DIGEST"` and
`oras copy -r "$STAGING/app@$DIGEST" "$PROD/app:1.0"` work with that
token. Everyone else is refused until the image is signed, and so is the
pusher once the grace is over. With a provenance rule as well, set it on
both rules. Promotion is still the route to prefer: it never serves an
unverified image to anyone
([Signing grace](operations.md#oci-signatures-and-attestations)).

Another option is an OCI proxy of staging with the rules
([OCI signatures and attestations](operations.md#oci-signatures-and-attestations)).

Images signed with `notation sign` instead of cosign take the same route.
Sign in `staging-oci`, give prod's `signature` rule a `notation` block
with the CA certificate and the signing certificate's subject, and promote
or copy: the signature manifest is a referrer and travels with the image.
`notation verify` works through `prod-images`
([ADR 0056](adr/0056-notation-signatures.md)).

## SBOMs and scans

- CI uploads SBOMs next to the publish
  ([SBOMs](operations.md#sboms), [ADR 0036](adr/0036-sboms.md)).
- Where CI does not, `inspect.enabled` has stowhouse read the images and
  hosted archives it stores and write the SBOM itself, and the `osv` scan
  driver matches SBOMs against OSV's records without a scanner to install
  ([content inspection](operations.md#content-inspection),
  [ADR 0140](adr/0140-content-inspection.md)). It also reports secrets left
  in the files: where, never what. An inventory read from bytes is as
  complete as the bytes are plain: an image without a package database
  yields little.
- A `vulnerability` rule on prod refuses versions with findings above
  its threshold at download, publish and promotion.
- Rescans pick up new advisories for versions already in prod. A `grace`
  period in the rule reports a new one for some days before it refuses, and
  `kev: true` refuses a known exploited one at once
  ([operations](operations.md#conditions-cvss-kev-epss-and-a-grace-period)).
- `on_unscanned` decides what happens to a version with no SBOM, or one
  that is not yet scanned.
- Proxied versions have no SBOM, except images of an oci proxy with content
  inspection on. An `osv-vulnerability` rule on a proxy
  judges them by OSV's records instead
  ([operations](operations.md#known-vulnerabilities-of-proxied-packages)).
- The weekly online e2e job runs the real Trivy and Grype against
  stored SBOMs, so a scanner release that changes its report shows up
  there; the pull-request gate uses fixtures of their reports.

## stowhouse's own releases

A release's archives and its deb and rpm packages are listed in
`checksums.txt`, which is signed with cosign (keyless, the release workflow's
identity). Each has an SPDX SBOM, `<file>.sbom.json`, listed there too. Check
the signature and then the file's checksum before you install it
([README](../README.md#releases), [packages.md](packages.md#install)). The
packages carry no OpenPGP signature of their own, so `rpm -K` reports digests
only: the signed checksum is the proof of origin.

## Audit

What one run of an agent installed, published and was refused is in the audit log under
its `agent_run`, when it had [a token of its own](operations.md#tokens-for-agent-runs). The
names of the agent and the run there are what the caller said, not proof.

Every refusal is an audit line with the rule and the reason
([Audit log](operations.md#audit-log)):

| Action | When |
| --- | --- |
| `hosted_refuse` | A publish or an intake check refused (the reason starts `refused by policy rule <rule>` for a rule). |
| `promote_refuse` | A refused promotion, in the target, with `rule` set. |
| `scan_rescan` | A full rescan an administrator asked for ([Vulnerability rescans](operations.md#vulnerability-rescans)). |
| `job_run` | A background job an administrator started ahead of its schedule ([Background jobs](operations.md#background-jobs)). |
| `promote` | A promotion, in both repositories. |
| `decision` | A refused download or pull, with `rule` and `decision`. |
| `hosted_attestation` | An uploaded attestation. |
| `vex_upload` | A new VEX document, uploaded through the API. |
| `approval_add`, `approval_change`, `approval_revoke`, `approval_expire` | A policy approval or a waiver ([Policy approvals](operations.md#policy-approvals)). |

The admin API ([ADR 0046](adr/0046-admin-api-contract.md)) lists
promotions (`GET /api/v1/promotions`), shows SBOMs and scan results
per version, and lists findings across repositories
(`GET /api/v1/vulnerabilities`, with a SARIF export; the
*Vulnerabilities* page of the web UI shows the same, with which findings
a `vulnerability` rule has refused). `GET /api/v1/vulnerabilities/proxied`
and a page linked from that one list the known vulnerabilities of what the
proxies have cached. `GET /api/v1/licences` and the *Licences* page count the
declared licences of versions and of SBOM components by repository
([Licence report](operations.md#licence-report), [ADR
0089](adr/0089-licence-report.md)). All of these also come as CSV
(`format=csv`).

## Trialling a rule

Set `dry_run: true` on the rule, or on the repository
([Dogfooding in dry-run](operations.md#dogfooding-in-dry-run)), to log
what the rule would refuse without refusing it. `require: present` on a
provenance or signature rule checks that bundles exist and have the
right claims, without verifying signatures. It gives no assurance, so
use it only with `dry_run: true`, to measure a rule on real traffic
before you enforce it.

`stowhouse policy explain` ([Asking policy](operations.md#asking-policy))
shows what each rule, dry-run ones included, makes of a version or of
everything in a lockfile, without a download. The signature and provenance
bundles that a rule needs are metadata, so pass `-fetch` for versions that
nobody has pulled yet.

Agents can ask the same, and for the nearest allowed version, with tools that only
read ([Agents (MCP)](operations.md#agents-mcp)). Installing through stowhouse is
still what enforces policy.

## Known gaps

- Policy rules do not judge generic files, which have no version. A generic
  proxy refuses rules; pin its files with `generic.checksums`
  ([Generic proxy repositories](operations.md#generic-proxy-repositories)).
- `npm audit signatures` and `npm publish --provenance-file` check
  against the public-good root only.
- Offline, only unit tests cover the proxy side of npm provenance (an
  upstream's `dist.attestations`): the exit test uses hosted
  repositories only. The weekly online job runs `npm audit signatures`
  through a proxy of registry.npmjs.org.
