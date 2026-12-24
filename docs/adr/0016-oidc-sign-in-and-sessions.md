# 0016 OIDC sign-in and server-side sessions

Date: 2026-11-23
Status: Accepted; amended by ADR 0087 (sign-in with an LDAP account beside or instead of OIDC),
ADR 0114 (several issuers) and [0122](0122-sessions-and-password-expiry.md) (sessions are listed and ended by a number; they keep the address and browser of the sign-in)

## Context

The web UI (ADR 0015) needs people to sign in with the identity provider
they already use (Microsoft Entra ID, Keycloak, Authentik, Dex, Google),
and their role should come from groups that provider manages, not from a
user list in stowhouse. Replicas share nothing but Postgres (ADR 0009), so
a sign-in started on one replica may finish on another, and signing out on
one must end the session everywhere.

The usual OIDC libraries pull in JOSE and OAuth2 modules. ADR 0010 already
chose to hand-write small, stable protocol surfaces over adding
dependencies, and the part of OIDC a confidential web client needs is
small.

## Decision

- **Authorization code flow** with PKCE (S256), `state` and `nonce`,
  hand-written on `net/http`. stowhouse is a confidential client: the
  secret is read from the variable `ui.oidc.client_secret_env` names
  (default `STOWHOUSE_OIDC_CLIENT_SECRET`), never from the file, and sent
  with `client_secret_basic`, or `client_secret_post` when discovery's
  `token_endpoint_auth_methods_supported` lists only that. The discovery
  document (`<issuer>/.well-known/openid-configuration`) is cached and
  refreshed hourly. The redirect URI is `<server.base_url>/ui/auth/callback`.
- **ID token checks.** The ID token comes straight from the token endpoint
  over TLS, so by OpenID Connect Core 1.0 section 3.1.3.7 item 6 the TLS
  server certificate authenticates the issuer, and this slice does not
  verify the JWS signature. It does check that `alg` is not `none`, `iss`
  equals `ui.oidc.issuer` exactly, `aud` contains the client ID (and `azp`
  equals it when there are several audiences), `exp` is in the future and
  `iat` is not, with 60 s of skew, and `nonce` matches. The issuer and
  token endpoint must be https; plain http is accepted only for a loopback
  host, for tests. JWKS signature verification arrives with workload
  identity, whose tokens do not come from the token endpoint. (It has
  arrived: see the amendment below.)
- **Roles from one claim.** `ui.oidc.groups_claim` (default `groups`; a
  string or an array of strings) is matched against `admin_groups`, then
  `viewer_groups`. A person matching neither is refused with a 403 "not
  authorised" page and gets no session. Entra group overage (`_claim_names`
  present, no groups) counts as no groups and logs a warning naming the fix:
  use app roles and `groups_claim: roles`. The role is derived only at
  sign-in; a group change takes effect at the next sign-in.
- **Login state in Postgres.** The state hash, nonce, PKCE verifier and
  return path are stored for 10 minutes and used once, so the callback may
  land on any replica. The return path must be a same-origin relative path,
  so the flow cannot be used as an open redirect.
  The state is also bound to the browser that started the sign-in: a
  login cookie (`__Host-stowhouse-login`, or `stowhouse-login` for an http
  loopback base URL; same attributes as the session cookie, 10 minutes)
  holds it, and the callback refuses a state the cookie does not match.
  Without it, someone could start a sign-in as themselves and hand the
  callback URL to a victim, signing the victim in as them (login CSRF,
  RFC 6749 section 10.12).
- **Sessions in Postgres.** A session ID is 32 random bytes; only its
  SHA-256 is stored, with subject, display name, email, role, a CSRF token
  and created, last-seen and expiry times. The cookie is
  `__Host-stowhouse-session`, `Secure`, `HttpOnly`, `SameSite=Lax`,
  `Path=/`. For an http loopback `server.base_url` (tests only) it is
  `stowhouse-session` without `Secure`. `ui.session_idle_timeout` (default
  1h) and the absolute `ui.session_ttl` (default 12h) are enforced on the
  server; last-seen is written at most once a minute. Signing out deletes
  the row. Expired sessions and login states are deleted by a garbage
  collection loop under an advisory lock, like the decision cache.
- **CSRF.** Every state-changing request that carries the session cookie
  needs the session's CSRF token (form field `csrf` or header
  `X-CSRF-Token`, compared in constant time) and an `Origin` (or `Referer`)
  matching `server.base_url`. Bearer-token requests carry no cookie and
  skip it.
- **base_url is fixed.** With the UI on, `server.base_url` is required and
  must be https (loopback http excepted), so the redirect URI, cookie and
  origin check never depend on a Host header a client chooses.

## Consequences

- No new module dependency. We own the OIDC client and must keep it to the
  specification; the fake provider in `internal/testutil` tests each check
  above, including the ones that must fail.
- Until JWKS verification exists (it does now, see the amendment, which
  also says why this consequence stands), a TLS interception proxy whose CA the
  node trusts could substitute the ID token. Such a proxy already sees the
  client secret and every authorization code, so the node's CA bundle is
  part of the sign-in trust boundary: keep interception proxies off the
  path to the issuer.
- A session survives a group removal until it expires (at most
  `ui.session_ttl`) or the person signs out. Shorten the TTL where that
  matters.
- Every UI request reads the session from Postgres. That is one indexed
  lookup, and it is what makes sign-out and expiry take effect on every
  replica at once.

## Amendment: ID token signatures are verified (#150, 2026-12-17)

The decision above left the JWS signature of the ID token unverified,
relying on OpenID Connect Core 1.0 section 3.1.3.7 item 6. That is sound
only while `ValidateIDToken` sees nothing but tokens from the token
endpoint, an invariant kept by a comment. ADR 0023 has since added
everything verification needs, so the signature is now verified too, as
defence in depth.

- **Same verifier as workload tokens.** The ID token goes through the
  parser, algorithm allowlist, `JWT.Verify` and `oidc.KeySet` of ADR 0023:
  RS256, RS384, RS512, ES256, ES384 or EdDSA, the algorithm agreeing with
  the key's type and curve; `none`, the HMAC algorithms and `crit` are
  refused, and a key in the token's header is never used. The form checks
  are the workload token's (unpadded base64url, one JSON object per
  segment), except the length: an ID token is bounded by the 1 MiB bound of
  the token response, not by 8 KiB, because a person in many groups has a
  long token.
- **Keys** come from the `jwks_uri` of the issuer's discovery document
  (https, loopback http excepted), fetched with the HTTP client of the
  other sign-in requests, lazily: a provider outage still never keeps a
  node from starting. `KeySet`'s rules apply unchanged: an hour's cache, a
  refetch for an unknown `kid` at most once a minute, no trust in keys
  last fetched more than 24 hours ago, and a refresh that fails keeps the
  keys at hand, so a key set outage only fails sign-ins that have no
  usable key. One rule is added, as `KeySet.Refresh`: when the keys at
  hand lack the key a token names or do not verify it, the sign-in waits
  for a fetch another request is making, the set is fetched again and the
  signature tried once more with the keys then at hand, because an issuer
  may add a key, or replace one under its `kid` (or publish one key and no
  `kid`), while other sign-ins are refreshing the set. A sign-in whose
  code is spent must not fail for a key that is a moment away. That refetch shares the once-a-minute
  bound, so tokens that never verify cannot make the node fetch more
  often. Workload tokens (ADR 0023) do not use it. The wait for a fetch
  ends with the 15 s of the code exchange: the fetch runs on for the
  requests behind it, and the sign-in fails with a 502. There is no
  configuration: no
  `jwks_url`, `jwks_file` or `ca_file` for `ui.oidc`, and no switch to turn
  verification off.
- **Fail closed.** A token whose signature cannot be verified is refused
  with `ErrIDToken`, whatever the reason: an unknown `kid`, no `kid` when
  the issuer publishes several keys for the algorithm, an algorithm
  outside the allowlist, a key of another type, a signature that does not
  verify, a key set that cannot be fetched or parsed. No claim is read
  before the signature verifies. The person sees the 401 "did not pass
  verification" page; the reason is logged.
- **HS256 is not supported.** A provider configured to sign ID tokens
  with the client secret (HS256) could sign in before and cannot now. The
  HMAC algorithms stay out of the allowlist for the reason ADR 0023 gives,
  and RS256 is what every provider in `docs/ui.md` uses by default.

Consequences:

- The invariant "only tokens from the token endpoint" no longer carries
  the security of `ValidateIDToken` alone.
- This does not remove the TLS interception consequence above. The keys
  are fetched over the same TLS, with the same roots, as the token: a
  proxy that can replace the token can replace the key set. What
  verification adds is that a token must be signed by a key served at the
  issuer's `jwks_uri`, so a fault that puts another token in the token
  response (a bug here, a confused provider, a cache in between) is no
  longer enough. Pinned keys or roots for `ui.oidc` would close the rest
  and are not part of this change.
- Sign-in needs one more endpoint of the provider, which may be on another
  host than the issuer: an egress policy must allow it. A key set that is
  unreachable when the first sign-in after a start arrives fails that
  sign-in (and those of the next minute), where it used to succeed.
- The fake provider in `internal/testutil` now signs its ID tokens with
  the keys it serves, so every sign-in test verifies a real signature.
