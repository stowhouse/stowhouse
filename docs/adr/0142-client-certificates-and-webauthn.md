# 0142 TLS client certificates, and security keys for local users

Date: 2026-12-25
Status: Accepted (issue #420, the second half; issue #403, WebAuthn). Builds on
ADR 0006 (dependencies), 0015 (the web UI without a build step), 0016
(sessions), 0018 (workload identity), 0061 (the frozen configuration schema),
0085 (sign-in audit events), 0093 (the TLS listener), 0120 (the second factor of
local users), 0130 (address ranges of tokens) and 0136 (sign-in by a reverse
proxy).

Two ways to authenticate that are stronger than a shared secret, decided
together: a certificate for machines and for people with a smart card, and a
security key as a second factor of local users.

## Context

Workloads increasingly have an X.509 identity before they have anything else:
a SPIFFE SVID from the mesh, a device certificate, a certificate of the
company's authority on a smart card. Nexus and Artifactory both take a client
certificate at their reverse proxy and map it to a user. stowhouse could present
a certificate (ADR 0093) and never asked for one, so such a workload had to be
given a stored token as well, which is the secret workload identity (ADR 0018)
set out to remove.

The known failures of this kind of sign-in are: trusting a certificate header
that a client can send itself; an authority bundle that holds a public
authority, so that everybody with any certificate is a client; a certificate
that verifies taken for one that is authorised; revocation that fails open; and
a connection, or a resumed TLS session, that outlives the trust it was opened
under.

## Decision

All of it is off by default.

### The listener

`server.tls.client_auth` has `mode` (`off`, `request`, `require`), `ca_file` and
`crl_file`. With `request` the handshake asks for a certificate and verifies one
that comes; with `require` a client without one gets no connection, probes and
`/metrics` included. Both files are read again every 10 s, as the server's own
certificate is, through `GetConfigForClient`; content that cannot be used leaves
the previous in force and is counted
(`stowhouse_tls_client_ca_reloads_total`). The server does not start with files
it cannot use.

Only the standard library is used (`crypto/tls`, `crypto/x509`).

### Verification is repeated at each request

The handshake keeps strangers off the port. It does not decide a request: an
HTTP/2 connection lives for hours and a TLS session is resumed without a new
verification. `clientcert.Authority.Verify` therefore verifies the connection's
certificate for each request, against the authorities and lists as they are
then and the time. A good result is kept for 5 minutes at most, never past the
certificate's end or a list's next update, and all are dropped when the files
change.

A certificate verifies when it chains to an authority of `ca_file`, is within
its dates, is not itself an authority, and has no extended key usage or one that
includes client authentication. Accepting a certificate without the extension
follows RFC 5280 and what SPIFFE and many private authorities issue; a
certificate for servers only is refused.

### Revocation

With `crl_file`, every certificate of a chain below the trust anchor needs a
list in the file that its issuer signed and whose next update has not passed.
No list, or a stale one, refuses the certificate: a list that says nothing is
not read as "not revoked". Delta lists, lists with an issuing distribution point
and lists or entries with unknown critical extensions cannot be evaluated
correctly with what is built here, so a file with one is refused. There is no
OCSP and no fetching of distribution points: the server makes no request on
behalf of a certificate somebody presents. Without `crl_file`, revocation is by
short lifetimes, by the rules, or by removing an authority.

### Rules

`auth.client_certificates` is a list of rules in the manner of
`auth.federation`: `match` (an authority of the verified chain by the SHA-256 of
its public key or by its subject; common name, DNS, URI and email names with the
claim patterns), and `repositories`, `scopes`, `paths` and `allowed_cidrs`, which
mean what they mean on a token. The first match decides. The principal is
`cert:<rule>:<name>`.

A verified certificate that no rule matches is the principal
`cert::<SHA-256>` with no grants. It is answered 403 where a token is needed
and is not counted as a failed sign-in, since the client proved who it is. A
certificate that no longer verifies at a request is answered 401 and counts
against the client's address like a wrong token.

A request with an `Authorization` header is the token's alone. Two credentials
on one request would otherwise need a rule for which wins on each route, and a
wrong token must not be rescued.

A certificate principal uses repositories, `/api/v1` and `/metrics` as a token
with the same grants. It cannot start an agent run (ADR 0134) and is not
exchanged for a token.

### Audit and metrics

`client_certificate` events (ecosystem `certificate`) say which certificate
became which principal: rule, subject, serial number and SHA-256, the result,
at most once in 5 minutes for each certificate and result on each replica.
Every other event of the client has the principal.
`stowhouse_auth_client_certificates_total{result}` counts requests a
certificate decided.

### Sign-in to the web UI

`ui.certificate_sign_in` is built like `ui.proxy_sign_in` (ADR 0136): a page,
`/ui/auth/certificate`, with a button and a pre-session CSRF token, which starts
an ordinary session for a user of the issuer `cert:<name>`. The user name is the
common name or the single email address, lower-cased; groups are the subject's
organization or organizational unit values and give roles through
`admin_groups`, `viewer_groups` and role bindings. The certificate is not a
session: `/ui/` and the routes that change something keep to the cookie and its
CSRF token, because a browser sends a certificate to every request by itself,
as it does a cookie without SameSite.

### Security keys (WebAuthn) for local users

ADR 0120 gave local users codes of an authenticator app. A code can be phished:
a look-alike site asks for it and uses it within its half minute. A WebAuthn
authenticator signs the origin the browser shows, so its answer is of no use
to another site.

`ui.local_users.mfa.security_keys` (`enabled`, `user_verification`), off by
default.

- **Beside the app, not in its place.** A user who has the app adds up to 10
  keys, each after proving the password and a code again. At sign-in the page
  that asks for the code also offers the key. The recovery codes are those of
  ADR 0120, `required_for` is met by the app as before, and turning the second
  factor off or an admin's reset removes the keys with it. That keeps one
  enrolment state (`mfa_enrolled_at`) and one recovery path, and a user is
  never left with a key as the only factor and no codes.
- **Verification is written here**, in `internal/webauthn`, about 350 lines
  over `crypto/*` and a CBOR decoder: client data (type, challenge, exact
  origin, no cross-origin frame), authenticator data (relying party hash, user
  present, user verified where required, nothing left over), the key
  (ES256 on P-256, Ed25519, RS256 of 2048 bits or more), the signature, and
  the counter. `github.com/go-webauthn/webauthn` was the alternative. It is
  maintained and BSD-3-Clause, and it would bring a TPM library, a JWT
  library, a metadata service client and their dependencies for attestation
  formats that are not used here; what is needed without attestation is small
  enough to read in a review and is fuzzed. CBOR is not written here:
  `github.com/fxamacker/cbor/v2` v2.9.1 (MIT, released 2026-03-30, no
  dependencies outside the standard library but `x448/float16`) was already
  in the build through the Notation signatures of ADR 0056 and is now a
  direct dependency, used with duplicate keys, indefinite lengths and tags
  refused.
- **No attestation.** The browser is asked for `none`. `none` and packed self
  attestation are accepted, the second verified with the new key; anything
  with a certificate is refused. Nothing here needs to know the make of a
  key, and trusting a make means keeping the FIDO metadata current, which is
  a service of its own. So `aaguid` is not stored and no key is restricted
  by model.
- **Challenges are not stored.** 32 random bytes, sealed with the key of
  `mfa.key_envs` into the form for a purpose, the user, and either the
  sign-in that waits (which its first good answer ends) or the session and
  the set of keys the user has (so that adding or removing a key ends it),
  with an expiry. Any replica opens it, as with the enrolment of ADR 0120,
  and nothing is kept for who does not finish.
- **The counter** is checked and stored in one transaction with the row
  locked, so of two answers with one counter one is taken. One that did not
  rise is refused and audited as a possible copy, unless both are 0, which
  is what synced passkeys send.
- **One script**, `internal/session/webauthn.js`, about 70 lines, served at
  `/ui/auth/webauthn.js` under the existing `script-src 'self'`: it turns the
  options of a `data-` attribute into the browser's call and the answer into
  a hidden field. No inline script, no third-party code, no build step
  (ADR 0015). Its button is disabled in the HTML, so without script the code
  form is what there is.
- **Storage**: `user_security_keys` (migration 0072): credential ID, public
  key, algorithm, counter, backup eligibility, a name, and when it was added
  and last used. Not carried by export and import, as the other factors are
  not: the keys answer for one host name.
- **Audit**: `user_mfa_key_add`, `user_mfa_key_remove`; a refused registration
  is `user_mfa_refuse` and a refused answer `user_sign_in_refuse`, with the
  reason. `user_sign_in` names the key. A session of such a sign-in has
  `mfa: webauthn`.

## Consequences

- A workload with a certificate needs no stored secret. The operator has to run
  an authority that issues client certificates only; the documentation says so
  first.
- With `crl_file`, an operator who lets a list go stale shuts out everybody
  below that authority. That is the intended direction of failure.
- Behind a proxy that ends TLS none of this works. The documentation says to
  pass TLS through.
- A web session started with a certificate goes on without it, as one started
  at an identity provider does.

- The relying party is the host name of `server.base_url`. Renaming the host
  makes every key useless; the app and the recovery codes get people back in.
- A replica of the release before does not accept a session with
  `mfa: webauthn`, so the setting is turned on after the rollout.
- A refused key does not lock anything: a signature cannot be guessed, and a
  lockout would let whoever has the password lock the user's keys.

### Deliberately not built

- **Certificates in headers from a proxy** (`X-Forwarded-Client-Cert`,
  `ssl-client-cert`). It is the proxy sign-in of ADR 0136 again, with a larger
  header to get wrong, and deserves its own decision with the same two proofs.
- **Tokens bound to a certificate** (RFC 8705 style). `allowed_cidrs` is
  resolved at three places (a request's token, a linked token, an exchange) and
  is inherited by download links and exchanged tokens; a second binding would
  have to follow all of them and be stored and shown for robot tokens, whose
  storage another change is rewriting now. A rule with `allowed_cidrs` covers
  "this workload from these addresses" without a token.
- **OCSP, CRL distribution points, delta lists.**
- **A per-event certificate column** in the audit log. The principal and the
  admission event tie an action to a certificate.
- **Rules at runtime** through the admin API. They are in the file, as
  `auth.federation` first was.
- **A key as the only second factor, and sign-in with a passkey alone.** Both
  need a recovery path and an enrolment state that do not hang on the app, and
  the second makes the key the whole credential: `required_for`, lockout and
  the password rules would each need a second meaning. Discoverable
  credentials are asked not to be made (`residentKey: discouraged`).
- **Attestation and the FIDO metadata service**, and so any rule about which
  keys are allowed.
- **A list of a user's keys for admins** in the API and on the user's page. The
  reset removes them, and the audit log says when each was added.
- **Related origins**, and a relying party ID other than the host name.
