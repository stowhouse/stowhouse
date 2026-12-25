# 0138 SAML 2.0 single sign-on for the web UI

Date: 2026-12-25
Status: Accepted. Builds on ADR 0006 (dependencies), 0016 (sessions), 0061
(the frozen configuration schema), 0062 (users), 0063 (role bindings), 0085
(sign-in audit events) and 0114 (several identity providers).

## Context

Some companies have an identity provider that speaks SAML 2.0 and not OpenID
Connect, or will only register SAML applications. They could not sign in to
the web UI with it.

SAML sign-in is where service providers get broken. The answer is XML that a
browser carries from another site, signed with XML Signature, and nearly every
known break is a gap between what was verified and what was read: signature
wrapping (a signed element is moved and a forged one put where the reader
looks), a comment inside a NameID that one parser reads past and another stops
at, an unsigned assertion beside a signed one, a signature whose reference
points somewhere else, document types that define entities, and SHA-1.

## Decision

`ui.saml_providers`, a list, empty by default. Each entry is a provider on the
sign-in page beside those of ADR 0114 and ends in the same session. This is
the service-provider side of the Web Browser SSO profile: the request by
HTTP-Redirect, the answer by HTTP-POST.

### One library, for one thing

ADR 0006 allows a dependency "only when it saves substantial,
security-relevant work". Exclusive XML canonicalization is that: it is where
hand-written verifiers go wrong, and it cannot be tested against anything but
other implementations.

`github.com/russellhaering/goxmldsig` v1.6.1 (Apache-2.0, released 2026-08-04)
verifies signatures and does nothing else. It brings two modules that were
not in the build before: `github.com/beevik/etree` v1.8.1 (BSD-2-Clause,
2026-09-23), the XML tree it works on, which `internal/saml` uses directly
too, and `github.com/jonboulle/clockwork` v0.5.0 (Apache-2.0, 2024-11-29), a
clock interface. Pure Go, no cgo, nothing else comes with them. All are older
than fourteen days.

Its record, from the Go vulnerability database: GO-2020-0046 (a nil
dereference, fixed in 1.1.1), GO-2020-0050 (a signature bypass, fixed in
1.1.0), GO-2026-4753 (a signature bypass by a loop variable, fixed in 1.6.0)
and GO-2026-6821 (quadratic memory in inclusive canonicalization, fixed in
1.6.1). etree: GO-2026-6814 to 6816 (fixed in 1.7.0) and GO-2026-6817 (fixed
in 1.7.1). The versions pinned have all of these fixes. Two signature bypasses
in six years is the reason for the next section, not a reason to write
canonicalization here.

The SAML profile itself is written here (`internal/saml`), as OpenID Connect
is in `internal/oidc`. The two Go SAML libraries were looked at and left:
`crewjam/saml` and `russellhaering/gosaml2` each do much more than is needed
(identity provider side, encryption, logout), each has a longer record of
advisories in exactly the profile logic, including a NameID read without
regard to namespaces and several assertions in one answer, and the current
release of the first was two days old.

### The library is given one shape of signature, and only its answer is read

The library accepts more than an identity provider writes. So before it sees
a signature, the document and the signature are pinned:

- **The document.** At most 512 KiB, UTF-8, one root. No document type (so no
  entities and no external ones), no processing instruction, **no comment**,
  no attribute twice, at most 32 levels and 940 elements. A document with a
  comment is refused whole instead of being read around it. The scan is of the
  bytes, before any XML parser has them.
- **The layout.** The root is a `Response` with exactly one `Assertion` as its
  child. Any other `Assertion`, anywhere, refuses the answer, as does an
  `EncryptedAssertion`. Every `ID` is there once. A `Signature` is the child
  of the `Response` or of the `Assertion` and nowhere else.
- **The signature.** One `SignedInfo`, one `SignatureValue`, at most one
  `KeyInfo`, and nothing else: no `Object`. Exclusive canonicalization without
  comments. One `Reference`, whose URI is `#` and the ID of the element the
  signature is the child of. Its transforms are the enveloped signature and
  exclusive canonicalization, exactly. RSA or ECDSA with SHA-256, SHA-384 or
  SHA-512; SHA-1, DSA and HMAC are refused by name.
- **The keys.** Only certificates from the provider's metadata, each tried by
  itself, and only while it is valid. An RSA key under 2048 bits, or a curve
  other than P-256, P-384 and P-521, is dropped when the metadata is read. A
  certificate inside the answer is never believed.

The assertion must be signed, or the response around it. Where both are, both
must verify. **Everything about the person is then read from the bytes the
library says it hashed, parsed again**, and never from the document that
arrived. A panic inside the library is a refusal.

On the verified assertion: version 2.0; the issuer is the provider's entity
ID; a bearer confirmation whose `Recipient` is this assertion consumer
service, in time, and whose `InResponseTo` is the request of this sign-in;
conditions in time with an audience restriction that names this service
provider, and no condition that is not understood; an authentication
statement whose session has not ended. The response's own `Destination`,
`InResponseTo` and `Issuer` must agree where present. Times allow
`clock_skew`, one minute by default, 1s to 5m.

The signature library gives up on an element of about a thousand elements, so
an answer with more than 940 is refused here with a message that says so.
Some 900 groups fit.

### Tied to the browser

The identity provider's page posts the answer from another site, so a
`SameSite=Lax` cookie does not come with it. The sign-in therefore has a
cookie of its own, `__Host-stowhouse-saml`, `SameSite=None; Secure;
HttpOnly`, that lives ten minutes and holds only the random `RelayState`. The
answer must come with that cookie and the same `RelayState`, which must be a
stored sign-in (in `login_states`, as for OpenID Connect, taken once), and
must answer that sign-in's request ID. So an answer signs in only the browser
that asked for it. The session cookie stays `Lax`.

The assertion consumer service is the one form in the server that another
site may post. It changes nothing for a signed-in user: all it can do is start
a session for whom a verified assertion names.

### Once, on every replica

The assertion's ID is stored, hashed with the provider's name, as a row of
`login_states` whose insert fails if it is there. Two replicas that get the
same answer at once sign in one. The row goes with the expired sessions, once
the assertion could not be accepted for its age anyway. No new table and no
migration: the key is derived so that it cannot be an OpenID Connect state.

### Who they are

Issuer `saml:<name>`, the name of the entry and not the entity ID, so that an
identity provider can move. In the audit log `saml:<name>:<subject>`. The
subject is the `NameID`, or the one value of `subject_attribute`. A transient
`NameID` is refused, since it would make a new user at every sign-in.
Somebody of another provider whose subject starts with `saml:<name>:` is
refused, as for the reverse proxy.

Roles are as for OpenID Connect: `admin_groups` and `viewer_groups` against
the values of `groups_attribute`, and role bindings with
`"issuer": "saml:<name>"`. Neither at a sign-in disables the user and revokes
their tokens. Sign-ins and refusals are audited as the others are, with
`SAML sign-in (<name>)`; a refused answer's reason in the audit log is general
and the server log has the particular one, since the particular one quotes
what an unauthenticated sender wrote.

### Sign-in started at the identity provider: off

`allow_idp_initiated` takes an answer to no request. It is off by default
because nothing ties such an answer to a browser. Whoever has a valid one,
their own included, can make another person's browser post it and so sign
that person in as somebody else (login CSRF), and a stolen answer is stopped
only by the replay cache and its few minutes of life. With the setting, such
an answer must have no `InResponseTo` at all, counts against the sign-in rate
limit, and its `RelayState` is followed only if it is a path of this server.

### Requests

`AuthnRequest` by HTTP-Redirect, with the assertion consumer service's
address. With `request_signing_key_env` or `request_signing_key_file` (an RSA
key of 2048 bits or more, PEM, as other keys are given) the request is signed
with RSA-SHA256 and the metadata carries a certificate made from the key.
Unsigned otherwise: the answer goes only to the address the identity provider
has registered.

### The metadata

`idp_metadata_file`, read at start, or `idp_metadata_url`, or both. The URL
must be https, redirects are not followed, the answer is at most 1 MiB, and it
is read again every hour; if that fails the last good one serves. It is not
held to `internal/netguard`: like `ui.oidc.issuer` it is an address in the
operator's own file and not something an API caller can set, and identity
providers are commonly on private addresses. The metadata's own signature is
not checked; TLS and the file's owner vouch for it.

`GET /ui/auth/saml/<name>/metadata` serves this service provider's metadata.

## What is not built

- **Encrypted assertions.** The library does not decrypt, XML Encryption with
  CBC has its own history of attacks, and the answer already travels by TLS.
  An answer with one is refused, and there is no setting that says otherwise.
- **Single logout.** Signing out ends the session here and nothing at the
  identity provider.
- **The POST binding for requests, and artifact binding.**
- **A certificate of the operator's choosing for signed requests**, and
  rotation of that key without telling the identity provider.
- **Validation of the metadata's signature.**
- **Ending the session at `SessionNotOnOrAfter`.** It is checked at sign-in;
  the session then lives by `ui.session_ttl`, as with OpenID Connect.
- **The Helm chart.** Its values schema does not know `ui.saml_providers`
  yet, nor a Secret for the request signing key.
- **SCIM, groups as objects of their own, custom roles.** Separate work
  (since done: ADR 0139 and 0141).

## Decisions for the owner

1. Comments refuse the whole answer. No identity provider is known to send
   them; one that does would need this loosened to "no comment inside what is
   signed", which is weaker.
2. Inclusive canonicalization is refused. Every provider looked at uses the
   exclusive one.
3. The cross-site cookie. Browsers that block `SameSite=None` cookies for
   sites they consider third parties do not do so for a top-level POST, which
   this is; if that changes, the fallback is a page that reposts the form to
   itself, which is not built.
4. A metadata URL that is down at the first sign-in after a start, with no
   file beside it, fails that sign-in. Giving both avoids it.

## Consequences

- A new direct dependency that verifies signatures. Its advisories are ours.
- Whoever controls the identity provider's signing key, or the metadata file
  or URL, is anybody they like, as with any single sign-on.
- A session goes on after the identity provider has shut somebody out, until
  its idle timeout or lifetime.
- The previous release refuses a file with the key.

## Alternatives

- **A full SAML library.** See above.
- **Canonicalization written here.** The one part with no way to test it but
  against other implementations.
- **A table for seen assertions.** `login_states` has the same shape: a key
  that can be inserted once, and an expiry.
- **Tell people to put a SAML-to-OIDC bridge in front** (Keycloak, Dex). It
  works today and stays the answer for encrypted assertions and logout.
