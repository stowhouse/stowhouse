# 0056 Notation signatures

Date: 2026-12-19
Status: Accepted

## Context

`signature` rules (ADR 0034) read what cosign stores beside an image:
sigstore bundles and cosign's legacy tags. The other signer in common use
is the Notary Project's `notation`: `notation sign` stores a referrer of
artifact type `application/vnd.cncf.notary.signature` whose one layer is a
signature envelope, and `notation verify` checks it against a trust store
of X.509 certificates and a trust policy. Until now stowhouse did not read
these ("Notation signatures are not read", ADR 0034), so an organization
that signs with a certificate from its own CA could not enforce that
signature at the registry (SIG-8, issue #126).

A Notary Project signature is unlike a sigstore bundle in what verifying it
takes. There is no transparency log and no trusted root file. Trust comes
from the certificate chain in the envelope, a trust store the verifier
holds, the identities a trust policy names, an optional RFC 3161 timestamp
countersignature, and the revocation status of the certificates. The
envelope, its certificates and its timestamp are all written by whoever
pushed the signature, so every byte of it is untrusted input.

The specifications this decision follows are the Notary Project's, at
their 1.x text (github.com/notaryproject/specifications, `specs/`):

- **SIG**: `signature-specification.md`
- **JWS**: `signature-envelope-jws.md`
- **COSE**: `signature-envelope-cose.md`
- **TRUST**: `trust-store-trust-policy.md`

The plan asked for a JWS verifier written on the standard library, with
COSE refused "until the ADR decides". Both are decided here.

## Decision

1. **A `notation` block is a third signer kind of the `signature` rule**,
   beside `identities` and `keys`. A rule with the block accepts a Notary
   Project signature that verifies under it; a rule may name sigstore
   signers as well, and then any one verified signature is enough, as
   before. A `provenance` rule does not take the block: a Notary Project
   signature is a signature of the manifest and carries no predicate.

   ```yaml
   signature:
     notation:
       ca_certificates: ["-----BEGIN CERTIFICATE-----\n..."]   # trust store "ca"
       trusted_identities: ["x509.subject: C=US, ST=WA, O=acme"]
       # tsa_certificates: []               # trust store "tsa"
       # verify_timestamp: always           # or after_cert_expiry
       # revocation: enforce                # or skip
   ```

   The keys are the specification's, in this file's snake case: TRUST
   "Trust Store" has the store types `ca` and `tsa`, and TRUST "Trust
   Policy" the properties `trustedIdentities` and
   `signatureVerification.verifyTimestamp`. The certificates are PEM in the
   rule, as `keys` are, so a rule is whole in one place and applies the same
   on every replica (ADR 0007). The block is one trust policy statement with
   the global scope `*`: a rule already applies to the repositories that
   name it, which is what `registryScopes` is for.

2. **Verification is the Notary Project's reference library**
   (`github.com/notaryproject/notation-go` v1.3.2 with `notation-core-go`
   v1.3.0), the code `notation verify` runs, behind
   `internal/notation`. Matrix 1 below. Under it, in the specification's
   terms:

   - *Envelope.* JWS JSON serialization (media type
     `application/jose+json`) and COSE_Sign1 (`application/cose`), with the
     protected and unprotected headers each format defines (JWS "Protected
     Headers", "Unprotected Headers"; COSE "Protected Header",
     "Unprotected Headers"). Matrix 2: COSE is verified, not refused.
   - *Integrity.* The signature verifies with the leaf certificate's key
     under one of the algorithms of SIG "Signature Algorithm Requirements"
     (RSASSA-PSS and ECDSA with SHA-256, 384 or 512; JWS "Supported alg
     header values"), and the algorithm matches the key (SIG "Algorithm
     Selection").
   - *Certificates.* The chain is ordered, complete to a root, and meets
     SIG "Certificate Requirements": basic constraints and key usage for
     CA certificates, the `digitalSignature` key usage and, when extended
     key usage is present, `codeSigning` for the leaf (`timeStamping` for a
     TSA's), and the key sizes the specification allows.
   - *Authenticity.* One certificate of the chain is in `ca_certificates`,
     and the leaf's subject has every attribute a `trusted_identities`
     entry names (TRUST "Trusted Identities Constraints": `x509.subject`
     with at least country, state or province, and organization; `*` alone
     for any certificate the store vouches for; no two overlapping
     entries). The block is refused at load when it breaks these.
   - *Expiry and time.* The signature's own `expiry`, when it has one, is
     in the future. Every certificate of the chain is valid at the time
     trusted: the timestamp's when a countersignature is verified, the
     current time otherwise (TRUST "Signature Verification details",
     "Timestamp Countersignature Verification details").
   - *Authentic timestamp.* With `tsa_certificates` the RFC 3161
     countersignature in the envelope's unsigned attributes (SIG "Unsigned
     Attributes") must verify against that store, cover the signature, and
     fall inside the validity of the signing chain. Matrix 5:
     `verify_timestamp` is `always` by default, the specification's default,
     so a signature without a timestamp is refused when the rule names a
     TSA; `after_cert_expiry` asks for it only once a certificate has
     expired. Without `tsa_certificates` a timestamp is not trusted and a
     signature stands only while its certificates are valid.
   - *Revocation.* Matrix 3: `revocation: enforce` is the default. The
     signing chain, and the TSA's when verified, are checked by OCSP and,
     where a certificate has no responder or the responder cannot be
     reached, by CRL (TRUST "Certificate Revocation Evaluation"), with the
     specification's timeouts (2 seconds for an OCSP response, 5 for a CRL
     download). A revoked certificate refuses the signature, and so does a
     status that cannot be determined, which is the strict level's
     behaviour. `skip` is the specification's override
     (`"override": {"revocation": "skip"}`, TRUST "Custom Verification
     Level") for a server that cannot reach its CA.
   - *The payload.* The signed payload is
     `application/vnd.cncf.notary.payload.v1+json` and its `targetArtifact`
     names the manifest being judged by digest, media type and size, all
     three (SIG "Payload"; TRUST "Signature Verification", "Steps": the
     descriptor "MUST" match). Matrix 6.
   - *Critical attributes.* "Unknown critical attributes MUST cause
     signature verification to fail" (SIG "Signed Attributes", "Extended
     attributes"). stowhouse processes none, so a signature with any
     critical extended attribute is refused, and so is one that asks for a
     verification plugin (`io.cncf.notary.verificationPlugin`): no plugin
     manager is configured.

3. **The verification level is `strict` and cannot be lowered** except for
   the revocation override (matrix 4). TRUST "Signature Verification
   details" also defines `permissive`, `audit` and `skip`, which log what
   they do not enforce. A rule that should only report has `dry_run`
   already (ADR 0013), and `require: present` already means "a signature
   is there, unchecked" for a trial.

4. **Where signatures are read.** The OCI evidence Source of ADR 0034
   reads them where it reads cosign's: the referrers of the manifest being
   judged, through the referrers API or the tag schema (`notation sign`
   writes the tag schema unless told not to), hosted and proxied, within
   the same limits. A signature manifest is the form of SIG "OCI
   Signatures": artifact type `application/vnd.cncf.notary.signature` (or,
   for a registry without OCI 1.1, that media type on the config), one
   layer of an envelope media type, an empty JSON object as config.
   Each envelope is handed to the rules with the descriptor of the manifest
   it was found attached to (matrix 7 for how).

5. **Evidence passes through like cosign's.** A signature manifest is
   itself a manifest a rule would refuse (nothing signs it). It is served
   and accepted as evidence when its content proves it inert: the config
   is `{}` and the layer parses as an envelope whose payload names a
   target. That is syntax only; whether the signature counts is decided
   when its subject is judged. A promotion copies it with its subject's
   closure (ADR 0035), and the target's rule judges the image with it.

6. **`index_covers_children` applies.** `notation sign` on a tag of a
   multi-platform image signs the index alone. With the parameter a
   signature of the index covers the platform manifests the index lists,
   as a cosign signature does (ADR 0034).

7. **Notary Project signatures are not recorded as attestations**
   (matrix 8). A recorded attestation is one the recorder verified against
   the instance's trusted root. A Notary Project signature has no anchor
   outside a rule's trust store, exactly as a key-signed bundle has none
   outside a rule's key, and those are not recorded either. The Source
   reads them from content at each evaluation.

8. **The real client is pinned** (`NOTATION_VERSION` in the Makefile,
   installed by `make tools-oci` with `go install`, as cosign is), and
   `test/e2e` signs with `notation sign` and verifies with `notation
   verify` through a proxy and a hosted repository (ADR 0005).

## Decisions by matrix

Criteria and weights: correctness and safety 0.35 (C), compatibility with
existing deployments and contracts 0.25 (K), operating cost and
performance 0.20 (O), implementation risk and size 0.20 (R). Scores are 1
to 5.

### 1. Who verifies, and the dependency

| Option | C | K | O | R | Total |
|---|---|---|---|---|---|
| A. JWS verifier written on the standard library | 2 | 4 | 5 | 1 | 2.90 |
| B. `notation-core-go` envelopes, own trust policy, timestamp and revocation logic | 3 | 4 | 4 | 3 | 3.45 |
| **C. `notation-go`'s verifier** | 5 | 5 | 3 | 4 | **4.40** |

- A: the standard library verifies a JWS signature and builds a chain,
  but SIG "Certificate Requirements", the RFC 3161 countersignature (CMS
  SignedData), OCSP with CRL fallback and the trusted identity matching
  would each be new security code here, over attacker-written input, with
  nothing to compare against. No COSE.
- B: the envelope and certificate code is the reference one, but the order
  of the validations and what each failure means (TRUST "Signature
  Verification", "Steps") would be written again.
- C: the steps are the ones `notation verify` runs, so a signature
  notation accepts under a trust policy is accepted here under the same
  one, and the reverse. Cost: the binary grows by 1.6 MB (56.7 to 58.3 MB,
  linux/amd64), and the module graph by twelve modules.

The dependency row (ADR 0006): `notation-go` v1.3.2 (2025-04-18) and
`notation-core-go` v1.3.0 (2025-04-16) are pure Go and over two weeks old.
With them come `tspclient-go` v1.0.0, `notation-plugin-framework-go`
v1.0.0, `fxamacker/cbor/v2` v2.9.1, `veraison/go-cose` v1.3.0,
`golang-jwt/jwt/v4` v4.5.2, `go-ldap/ldap/v3` v3.4.10 (distinguished name
parsing), `go-asn1-ber/asn1-ber` v1.5.7, `Azure/go-ntlmssp`,
`x448/float16` v0.8.4 and `oras.land/oras-go/v2` v2.5.0;
`opencontainers/go-digest` and `opencontainers/image-spec` were in the
graph already. Licences: Apache-2.0 (the Notary Project modules, oras-go,
opencontainers), MIT (cbor, jwt, ldap, asn1-ber, ntlmssp, float16) and
MPL-2.0 (go-cose, used unmodified). The library's registry client, plugin
manager and file-system trust store are linked but not used: stowhouse
gives the verifier an in-memory trust store and a trust policy document
built from the rule, reads signatures through its own evidence Source, and
passes no plugin manager.

### 2. COSE envelopes

| Option | C | K | O | R | Total |
|---|---|---|---|---|---|
| Refuse COSE with a named reason | 4 | 2 | 5 | 5 | 3.90 |
| **Verify COSE** | 5 | 5 | 4 | 4 | **4.60** |

- Refusing is safe but turns away images signed with `notation sign
  --signature-format cose`, which verify with notation.
- The plan refused COSE because a hand-written verifier would need a CBOR
  dependency for it alone. With matrix 1's choice the library brings its
  COSE envelope either way, the verifier is the same code after the
  envelope is parsed, and the tests run every case over both formats.

### 3. Revocation

| Option | C | K | O | R | Total |
|---|---|---|---|---|---|
| Never checked | 2 | 3 | 5 | 5 | 3.45 |
| Always enforced | 5 | 2 | 2 | 4 | 3.45 |
| Configurable, default `skip` | 3 | 4 | 4 | 3 | 3.45 |
| **Configurable, default `enforce`** | 5 | 5 | 3 | 3 | **4.20** |

- Never: a signature by a revoked certificate would be served, which the
  specification's default level does not allow.
- Always: a server with no route to the CA's responder (an air-gapped
  site, ADR 0039) could not use the rule at all.
- Default `skip` differs from what `notation verify` does with a default
  trust policy, and the unsafe value would be the one nobody chose.
- Default `enforce`: the safe value is the default and the other is
  written in the rule. The cost is outbound requests in the request path,
  bounded by the specification's timeouts; CRLs are kept in memory until
  their `nextUpdate`, at most 16 per rule.

There is no `log` value: it would serve a signature by a revoked
certificate, and `dry_run` reports without refusing already.

The requests go to the URLs in certificates (authority information
access, CRL distribution points). They are made only after the chain has
been found to contain a certificate of the trust store, so the pusher of a
signature cannot make the server fetch a URL of their choosing: a test
pushes a signature whose untrusted chain names a listener and checks that
nothing reaches it.

| Option | C | K | O | R | Total |
|---|---|---|---|---|---|
| **Plain HTTP client, URLs only from chains the trust store vouches for** | 4 | 5 | 4 | 4 | **4.25** |
| The upstream guard that refuses private addresses (`netguard`) | 4 | 2 | 4 | 4 | 3.50 |

- A private CA's responder and CRL distribution point are usually on a
  private network, which the guard refuses, so the usual deployment of
  this feature would fail every verification. The guard exists for URLs an
  outsider can choose; these come from certificates issued under a CA the
  operator put in the rule.

### 4. Verification levels

| Option | C | K | O | R | Total |
|---|---|---|---|---|---|
| **`strict`, with the revocation override only** | 5 | 4 | 5 | 5 | **4.75** |
| All four levels and every override | 2 | 5 | 4 | 3 | 3.35 |

- `audit` and `skip` make a rule that passes anything; `permissive` serves
  on an unknown revocation status and an unverifiable timestamp. `dry_run`
  and `require: present` cover reporting and trials with one meaning for
  every rule type.

### 5. Timestamp default

| Option | C | K | O | R | Total |
|---|---|---|---|---|---|
| **`always` when the rule names a TSA** | 5 | 5 | 3 | 5 | **4.60** |
| `after_cert_expiry` | 4 | 3 | 4 | 5 | 3.95 |

- `always` is the specification's default, so the rule and `notation
  verify` with the same stores agree; it costs a countersignature check
  per evaluation.

### 6. What of the payload must match

| Option | C | K | O | R | Total |
|---|---|---|---|---|---|
| **Digest, media type and size** | 5 | 4 | 4 | 4 | **4.35** |
| Digest only | 3 | 5 | 5 | 5 | 4.30 |

- The digest alone binds the bytes, but the specification says the whole
  descriptor must match, and a media type in the signed payload is what
  stops the same bytes being presented as another kind of manifest.
- Checking all three takes the subject's media type and size, one read of
  the subject per evaluation.
- The totals are within 0.2, so the choice is the one easier to reverse:
  relaxing to the digest later refuses nothing that was served, while
  tightening later would.

The media type is the one in the manifest's own `mediaType` field (for a
manifest without the field, the OCI image manifest or index type its shape
gives), and the size is the length of its bytes. A signature whose payload
names another media type for those bytes is refused.

### 7. How an envelope reaches the rule

| Option | C | K | O | R | Total |
|---|---|---|---|---|---|
| A typed field on `provenance.Bundle` and `Facts` | 4 | 2 | 4 | 2 | 3.10 |
| A second evidence interface for Notary Project signatures | 4 | 2 | 3 | 1 | 2.70 |
| **A document in `Bundle.Data`, marked by `Source: notation`** | 4 | 5 | 4 | 4 | **4.25** |

- The Source hands a rule `Facts.Bundles`. A document
  `{"stowhouseNotationSignature": {mediaType, envelope, subject}}` under
  the source `notation` rides the existing path: per-digest facts,
  `index_covers_children`, the promotion closure and the signing grace
  window of SIG-7 need no change. The rule tells the two kinds apart by
  the source, which only the Source sets, and a sigstore bundle is never
  parsed as an envelope or the reverse.
- The other two change the `Facts` contract every format and the
  promotion code use.

### 8. Recording

| Option | C | K | O | R | Total |
|---|---|---|---|---|---|
| **Not recorded** | 5 | 5 | 4 | 5 | **4.80** |
| Recorded in `attestations` | 3 | 3 | 4 | 2 | 3.00 |

- The table holds bundles verified against the instance's trusted root,
  and the attestation API serves them as such. A Notary Project signature
  verifies only under some rule's trust store, which the recorder does not
  have.

### 9. A block of `signature`, or a rule type

| Option | C | K | O | R | Total |
|---|---|---|---|---|---|
| **`signature.notation`** | 4 | 5 | 5 | 4 | **4.45** |
| A new rule type `notation` | 4 | 3 | 4 | 3 | 3.55 |

- One rule can say "signed by this cosign key or under this trust
  policy". Two rule types would each have to pass, which is "and".

## Consequences

- An image signed with `notation sign` is served from an enforcing
  repository, hosted or proxy, and an unsigned one, or one signed by a
  certificate outside the rule's trust store or identities, is refused
  with the verifier's reason in the audit log.
- The decision reason names the signer: `verified Notary Project
  signature (JWS, timestamped) signed by "CN=…,O=…" under notation trust
  policy <id>`. The id changes when the block does.
- With `revocation: enforce` an evaluation may wait for an OCSP responder
  or a CRL download, and a CA whose responder and CRL are both out of
  reach refuses its signatures until one answers.
- A signature valid today stops verifying when its certificate expires
  unless it carries a timestamp and the rule names the TSA. Operators who
  sign with short-lived certificates need `tsa_certificates`.
- Signing into an enforcing hosted repository meets the same refusal
  cosign does (ADR 0034): `notation sign` reads the image first. Sign in
  staging and promote or copy.
- The configuration key is new and optional. No stored data, migration or
  API contract changes.

## Limits

- **Signing schemes.** A signature of the `notary.x509.signingAuthority`
  scheme needs a trust store of type `signingAuthority`, which the block
  does not have, so it is refused. Only `notary.x509` signatures verify.
- **Plugins.** A signature that requires a verification plugin is
  refused.
- **The library and critical attributes.** notation-go v1.3.2 passes over
  an unknown critical extended attribute when the signature names no
  plugin. `internal/notation` refuses it itself, with a test.
- **The clock.** The current time is the system clock's, as the library
  reads it; it cannot be injected. Tests use certificates valid now, or
  expired ones with a timestamp.
- **One statement.** Different trust stores for different repositories
  are different rules.
- **No blob signatures.** Only OCI manifests are judged.
