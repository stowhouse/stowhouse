---
type: "Reference"
title: "Supply-chain controls"
openwiki_generated: true
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-c928463ac11788ac1c0a4df7
    resource: repo://docs/adr/0025-sigstore-verification-and-attestations.md
  - id: openwiki-source-6a53a2ec770db96b36aba5dc
    resource: repo://docs/adr/0032-dependency-confusion-rules.md
  - id: openwiki-source-b94ea15e18fed252aff76ad3
    resource: repo://docs/adr/0034-provenance-and-signature-rules.md
  - id: openwiki-source-9934858265f8fc0ef5619c63
    resource: repo://docs/adr/0035-promotion.md
  - id: openwiki-source-7cc0a1f99edc76e907f8743b
    resource: repo://docs/adr/0036-sboms.md
  - id: openwiki-source-21a419be454645c7de005612
    resource: repo://docs/adr/0042-vulnerability-rescans.md
  - id: openwiki-source-69f88ace19cc0042e14eb64a
    resource: repo://internal/format/npm/hosted.go
  - id: openwiki-source-e0eb8f594c946450d73c2c7b
    resource: repo://internal/format/npm/keys.go
  - id: openwiki-source-a6b412cf0fb03e63b8c8b6af
    resource: repo://internal/format/npm/npm.go
  - id: openwiki-source-27082e6a3012d39586ba24f2
    resource: repo://internal/scan/exec.go
generated: { by: "claude-code", at: "2026-12-06T03:02:30.900Z" }
---


# Supply-chain controls

M4 added controls that go beyond "is this version known malicious or too new". They are all policy rules or API operations that run in the existing request pipeline (see [Policy and OSV](policy-and-osv.md) and [Request pipeline](../architecture/request-pipeline.md)). The M4 exit test is a policy, "only provenance-verified packages reach `prod`", that holds end to end: `test/e2e/supplychain_test.go`.

## Verifying signatures and attestations

Provenance arrives as sigstore bundles: npm provenance (`npm publish --provenance`), PyPI attestations (PEP 740), GitHub artifact attestations, and cosign signatures and attestations on OCI images. Verifying one means checking a Fulcio certificate chain at a time a Rekor log entry or timestamp vouches for, SCTs, the Rekor inclusion proof, the DSSE envelope and the identity in the certificate (ADR 0025).

- **`sigstore-go` does the verification**, behind a thin adapter in `internal/sigstore`. The alternative, a hand-written verifier, would be owned forever and wrong in ways no one would notice. The cost is stated in the ADR: the binary links many more modules and grows from about 25 MB to 37 MB, all pure Go.
- **Verification needs no network at request time.** Trust comes from a *trusted root* (CAs, logs and timestamp authorities). By default it is the sigstore public-good root embedded in the binary, replaceable with a file for a private sigstore, and a runtime TUF refresh is opt-in and off by default, so air-gapped installs verify too.
- **Attestations are stored by package coordinates**, not by repository, so promotion and replication carry them with the version.
- **npm registry signing keys are proxied.** `npm audit signatures` asks the registry it is pointed at for `/-/npm/v1/keys` to check packuments' `dist.signatures`. An npm proxy serves its upstream's keys, parsed and written again so a client never gets bytes stowhouse did not read (`internal/format/npm/keys.go`); a hosted npm repository answers 404, and a group answers with its first proxy member's keys. Running the real npm client against it is still open (#142).

## Rules that use the evidence

Two policy rule types, `provenance` and `signature`, are registered by `internal/provenance` (ADR 0034).

- A `provenance` rule lists allowed identities (issuer and subject, or regular expressions that match the whole value), public keys, predicate types, source repositories and builder ids, and a `require` level: `verified`, or `present` (no signature check, dry-run only).
- A `signature` rule decides on a valid signature, for example a cosign signature on an OCI image.
- Both obey `on_error`, dry-run and the decision cache like every rule. A refused unit's facts are not trusted: an SBOM is held until its unit is written, and attestations of a refused unit stay stored but unverified.

## SBOMs and vulnerability rescans

- **stowhouse stores SBOMs; it does not generate them** (ADR 0036). It accepts SPDX 2.2 and 2.3 JSON and CycloneDX 1.2 to 1.7 JSON, indexes each component's name, version, purl and licences with hand-written, streaming, bounded parsers, and refuses other formats with 415.
- **Rescans run out of process** (ADR 0042). The operator provides a scanner binary (`trivy` or `grype`) under `scan.scanners[].path`. stowhouse copies the stored document, verified against its digest, to a private 0600 file in a fresh 0700 directory, runs the scanner there, and stores its findings. Nothing of either scanner is linked into stowhouse. A `vulnerability` rule can then refuse versions by severity, and the UI shows the latest scan per SBOM. The scanner's `HOME` is a directory inside that per-run directory, with `XDG_CONFIG_HOME`, `XDG_CACHE_HOME` and `XDG_DATA_HOME` beneath it, so nothing in the service account's home (`~/.grype.yaml`, `~/.trivy/`) is read; a cache the operator names explicitly (`TRIVY_CACHE_DIR`, `GRYPE_DB_CACHE_DIR`, or an `XDG_*` variable listed in `env`) still wins.

## Licence and dependency-confusion rules

- **`licence`** (ADR 0031) parses SPDX expressions itself (`internal/licence`), against an embedded, pinned SPDX License List, bounded to 4096 bytes and 32 levels of parentheses, and fuzzed. A typo in an identifier is an error, not a licence nobody lists.
- **`dependency-confusion`** (ADR 0032) applies to proxy repositories only. It never serves names matching `internal_names`, can refuse names a hosted repository of the same format has claimed (`hosted_claims`), and treats a name one edit away from an internal name as `hold`, `deny` or `off`, with an `allow_similar` list for public lookalikes. Names are compared in their normalised form per ecosystem.

## WASM policy plugins

A `wasm` rule runs a compiled module in `wazero`, a pure Go runtime (ADR 0033). The rule pins the module by SHA-256 and sets a per-evaluation timeout (default 50 ms), a memory limit (default 32 MiB) and a number of live instances. The module is read and compiled when the engine is built, so a wrong file never reaches the request path. Traps, timeouts and malformed output are rule errors decided by `on_error` and are not cached. A `wasm` rule may only be defined in the file, never at runtime, because a runtime admin could otherwise make every node read a path of their choosing. A sample plugin is in `examples/policy-plugin`.

## Promotion

`POST /api/v1/promotions {from, to, package, version, move?}` copies one version and its files between two hosted repositories of the same format (ADR 0035). The copy keeps the publish time and publisher, so a `min-age` rule on the target sees the real age. The copy, the optional removal from the source and a row in the `promotions` log are one transaction. The source version row is locked first and both repositories' rows in name order, so concurrent publishes, deletes and promotions cannot deadlock. The target's rules judge every file of the promotion, so a version the target would refuse cannot be promoted around its rules. Related: [OCI registry](../formats/oci-registry.md) handles image promotion differently, and promotion of OCI and Maven remains a follow-up.

## See also

- [Policy and OSV](policy-and-osv.md)
- [Hosted formats: apt, rpm and Maven](../formats/hosted-formats.md)
- `docs/supply-chain.md` for configuration, per-format behaviour and known gaps.
