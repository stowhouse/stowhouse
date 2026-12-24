# 0023 Workload identity federation

Date: 2026-11-26
Status: Accepted

## Context

CI jobs and pods are the main writers and readers of stowhouse, and today
each needs a static or robot token (ADR 0012, ADR 0020): a long-lived
bearer secret that someone creates, stores in a CI secret store or a
Kubernetes Secret, rotates and, when it leaks, revokes. Both platforms
already issue their workloads short-lived OpenID Connect tokens signed by
a key they publish: GitHub Actions (`token.actions.githubusercontent.com`,
with `permissions: id-token: write`) and every Kubernetes API server (a
projected service account token). Artifactory, Nexus, PyPI trusted
publishing, AWS, GCP and Azure accept these tokens instead of a stored
secret. M3's exit test is "CI publishes a package and an image with OIDC
only".

Such a token arrives from the client, not from a token endpoint over TLS,
so unlike the UI sign-in ID token (ADR 0016) its signature is the only
thing that makes it trustworthy. JWT verification has a long history of
bypasses: `alg: none`, HMAC keyed with the issuer's public key, keys
fetched from URLs in the token header, claims checked by substring, and
an audience nobody checks. A GitHub Actions token is also minted for any
repository on github.com, with whatever audience the workflow asks for, so
issuer plus audience identifies nobody.

## Decision

- **The JWT is the credential.** A client sends the platform token itself
  wherever a token is accepted: npm `_authToken` (Bearer), Basic password
  with any username (uv, pip, twine, crane with user `oidc`), or bare
  (cargo). By default there is no exchange endpoint and no minted
  stowhouse token: nothing has to be stored or reach other replicas
  (unlike robot tokens' poll delay, ADR 0020), and every replica verifies
  on its own. This is the owner decision for M3; the opt-in exchange
  added since is under "Token exchange" below. A
  credential is looked up as a configuration or robot token first, and
  only one shaped like a JWT (three base64url segments, the header `{"`)
  that matches no token goes to federation, so a `stw_` token never pays
  for JWT parsing and a JWT-shaped static token keeps working.
- **Trust rules in the file.** `auth.federation` is a list of rules, each
  with `name`, `issuer` (exact, https), `audience` (required),
  `max_token_lifetime` (default 1h, at most 24h), `claims` and the grants a
  token has: `repositories`, `scopes`, `paths`, validated by the same code
  as tokens and decided by the same `auth.Authorize`. Rules can also be
  created at runtime through the admin API (see "Runtime rules" below).
- **Hand-written JOSE, standard library crypto** (as ADR 0010 and ADR 0016
  chose for small protocol surfaces): `internal/oidc` parses the compact
  JWS and verifies it with `crypto/rsa`, `crypto/ecdsa` and
  `crypto/ed25519`. No go-jose or jwx: they are large, have had their own
  algorithm-confusion bugs, and stowhouse needs one verification path.
  - **Algorithm allowlist:** RS256, RS384, RS512, ES256, ES384 and EdDSA.
    `none` and every HMAC algorithm are refused before a key is looked up;
    a key verifies only the algorithms its type and curve (and its own
    `alg` member, when present) allow, so neither an RSA key used as an
    HMAC secret nor a P-384 key under ES256 can verify anything. ECDSA
    signatures must be the fixed-size R||S of RFC 7518, not DER.
  - **Header:** `crit` is refused (no extension is understood); `jwk`,
    `jku`, `x5u` and `x5c` are never used. Header and payload must each be
    exactly one JSON object in unpadded base64url; a token over 8 KiB is
    refused before decoding.
  - **Claims:** `iss` must equal the rule's issuer byte for byte; `aud`
    (string or array) must hold the rule's audience; `exp` and `iat` are
    required and `nbf` honoured, each with 60 s of skew (the skew ADR 0016
    uses); `exp - iat` must not exceed the rule's `max_token_lifetime`;
    `sub` must be a printable string of at most 255 bytes.
  - **Keys:** the issuer's JWKS, found through
    `<issuer>/.well-known/openid-configuration` (whose `issuer` must equal
    the configured one and whose `jwks_uri` must be https), or a configured
    `jwks_url`, or a static `jwks_file` for an issuer stowhouse cannot reach.
    The set is fetched lazily, used for an hour, and fetched again when a
    token names a `kid` it lacks, at most once a minute per issuer however
    many tokens do: an unknown `kid` flood costs one request a minute. A
    failed fetch keeps the previous keys, for at most 24 hours after the
    last fetch that succeeded, so an unreachable issuer cannot keep a
    removed key trusted for good. Only a request with no usable key waits
    for a fetch in flight; the others are answered from the keys at hand,
    so a hanging issuer stalls no request whose key is known. Redirects are
    not followed;
    bodies are capped at 1 MiB; keys that are symmetric, for encryption,
    RSA under 2048 bits or EC points off their curve are dropped. A token
    without `kid` is accepted only when exactly one key fits its algorithm.
- **Kubernetes issuers** (owner decision: discovery, `jwks_file` and
  `ca_file`): a public issuer such as AKS's works by discovery. The
  in-cluster API server is reached with `jwks_url:
  https://kubernetes.default.svc/openid/v1/jwks`, `ca_file` (the only roots
  trusted for that issuer) and `bearer_token_file` (stowhouse's own
  projected token, re-read at every fetch, since the API server serves its
  keys only to authenticated callers). The bearer token is sent only to a
  `jwks_url` named in the file, never to a URL discovery returned.
- **Claim matching cannot be widened by the token.** Every claim a rule
  lists must be present as a JSON string (an array or number never
  matches) and match one of its patterns over the whole value, byte for
  byte and case-sensitively: no substring, prefix or Unicode folding. A
  pattern's `*` matches within one `/`-separated segment and `**` across
  them; nothing else is special. So `repository: acme/*` admits
  `acme/app` but not `acme-evil/app` or `acme/app/x`. Values with control
  characters or invalid UTF-8, or longer than 1 KiB, match nothing. The
  matcher is linear-time (no backtracking) and fuzzed against a regular
  expression oracle.
- **Configurations that would admit strangers are refused.** A rule needs
  at least one claim, and a pattern that is more than wildcards. A rule
  for GitHub Actions must pin the owner: `repository_owner`,
  `repository_owner_id` or `repository_id` without wildcards, or
  `repository` or `sub` literal up to the first `/`. Audiences that tokens
  for other parties carry (the issuer URL, `https://kubernetes.default.svc*`,
  GitHub's default `https://github.com/<owner>`) are refused. All rules for
  one issuer share its key source. Validation knows only GitHub as a
  shared issuer: a rule for another multi-tenant issuer (gitlab.com,
  Bitbucket, a cloud provider's) must pin the tenant with its claims
  itself, as the operations guide says.
- **First match decides; no match is 403.** Rules for the token's issuer
  are tried in file order; the first whose audience the token carries,
  whose lifetime cap it meets and whose claims match grants its scopes as
  the principal `oidc:<rule>:<sub>` (token names cannot contain `:`, so
  the two never collide). A token whose signature, times, audience and
  lifetime are good but whose claims match no rule is authenticated with
  no grants under the first such rule's name: it gets 403, logged with the
  rule, not 401. Because any account of a shared issuer can mint such a
  token, it also charges the client's failure limiter, is never cached,
  and is logged at most once a minute with a count of the rest. With
  anonymous read on it reads as anyone may and writes nothing; it is
  never better than no token. Everything else (unknown issuer, bad
  signature, expired, wrong audience, lifetime over the cap) is 401 and
  charges the failure limiter, like an unknown token. A `sub` must be
  graphic: control and format characters (bidi overrides, zero-width
  characters) are refused, so a principal cannot be disguised.
- **A verified token that matches a rule is cached** in process by its
  SHA-256 until it expires, for at most 5 minutes, in an LRU of 4096
  entries, so a busy push does not verify every request.
- **Runtime rules** (amended for M3-WI-2). Admins create, replace and
  delete federation rules through the admin API (`/api/v1/federation`,
  `/api/v1/export/federation`), shaped like runtime policy rules (ADR
  0017) and propagated like robot tokens (ADR 0020):
  - **Storage.** `federation_rules` holds each rule as the JSON form of a
    `config.FederationRule` (the file's field names), with a version;
    `federation_rule_changes` the history; `federation_rule_generation`
    one counter bumped by every write in the same transaction, whose row
    lock serialises writers. The generation is federation's own, not the
    runtime repositories' or the robot tokens': a rule change makes no
    replica reload repositories, and a repository change no verifier.
    A rule's version is the generation of its last write, so it never
    repeats for a name and replace and delete carry it as `If-Match` (428
    without, 412 stale), as for runtime rules.
  - **Propagation by polling.** Every replica reads the generation every
    `runtime_repositories.poll_interval` (one single-row query) and, when
    it changed, lists the rules and swaps in a new verifier: the file's
    rules in file order, then the runtime ones by name. The writing
    replica applies at once. The new verifier starts with an empty token
    cache, so deleting or narrowing a rule takes effect within one poll
    interval on every replica, not after the 5-minute cache; key sets are
    kept per issuer across swaps, so a rule change does not refetch keys.
    Nothing is stored for a token, exchanged ones included (see "Token
    exchange"): only the rules travel.
  - **The file wins.** A runtime rule may not take a file rule's name, and
    file rules are read-only through the API. Each stored rule is
    validated again at every load, by the code that validates the file,
    against the file's rules and the runtime rules before it; one that no
    longer validates (the file took its name, or names its issuer with
    another key source) is logged, shown with its `problem`, and not
    applied. One the file shadows by name is listed with `shadowed: true`
    and can still be deleted (only replacing it is refused), so a broad
    runtime rule cannot silently come back when the file rule that
    shadowed it is removed.
  - **Precedence cannot weaken the file.** The first matching rule
    decides and the file's rules are tried first, so a runtime rule that
    matches the same issuer, audience and claims as a file rule never adds
    to or narrows what the file rule grants; it only admits tokens no file
    rule matches. Issuers match by exact string: `https://issuer` and
    `https://issuer/` are two issuers (a trailing slash matters), as for
    file rules.
  - **Concurrent creates.** Two rules written at once for one issuer with
    different key sources can both pass validation (each validated
    against the rules stored before it). Every load validates them again
    in name order; the one that conflicts is skipped and shown with its
    `problem` until it is fixed or deleted.
  - **No files, guarded addresses.** Runtime rules may not set
    `jwks_file`, `ca_file` or `bearer_token_file`: an admin account must
    not make the server read or present files from its disk, which are the
    deployment's choice. Their keys come from discovery or `jwks_url`; a
    rule for an issuer the file trusts must name the same key source and
    shares the file's key set. For an issuer only runtime rules name, the
    issuer and `jwks_url` are SSRF-checked when the rule is written and
    the keys are fetched through the dial-time guard (internal/netguard),
    as runtime repository upstreams are (ADR 0014), unless
    `runtime_repositories.allow_private_upstreams` is set. That fetch
    never goes through an HTTP proxy (`HTTPS_PROXY` is ignored for it):
    behind a proxy the guard could only check the connection to the proxy,
    not where the proxy connects, so the dial-time check would not apply.
    A deployment whose egress only works through a proxy must trust such
    an issuer in the file instead.
  - **Who and audit.** Reading is any admin API caller; writing is an
    admin (a new `api.ActionFederation`); export is an admin, like the
    other exports. Every write is audited (`federation_create`,
    `federation_update`, `federation_delete`) with the admin as principal
    and the rule's issuer, audience, claims and grants. A file rule
    granting `scopes: [read, admin]` on `"*"` makes a workload an admin,
    so even the rules can be managed with no stored secret (the M3 exit
    test does).
  - No UI page yet: the robot token pages are the model for one.
- **Token exchange** (amended for #154). A platform token lives minutes
  and a client sends the same credential on every request, so a long
  publish can outlive it. With `auth.token_exchange.key_file` set, `POST
  /auth/workload-token` trades a platform token for a short stowhouse
  token; without it the route does not exist.
  - **One verification path.** The platform token is the request's
    credential, in any shape a client sends one, and is verified by the
    code that verifies it on a repository: issuer, algorithm and
    signature, `exp`, `iat` and `nbf`, audience, lifetime cap, `sub` and a
    rule's claims, without the verified-token cache. Unknown issuer, bad
    signature, expired, wrong audience or lifetime over the cap is 401; a
    verified token no rule's claims match is 403; both charge the failure
    limiter, as on a repository, and a blocked client gets 429.
  - **Only a platform token is exchanged.** A configuration, robot or
    exchanged token is answered 400. An exchanged token cannot be traded
    for another, so a workload's access ends at most one token lifetime
    after its platform stops issuing it tokens.
  - **Short.** The token works for `auth.token_exchange.token_lifetime`
    (default 15m, 1m to 1h) from the exchange, whatever the platform
    token's expiry: outliving it is the purpose. A job longer than that
    exchanges again with a fresh platform token.
  - **Stateless, signed with a shared secret.** The token is `stwx_`, the
    base64url of a JSON object (rule name, rule fingerprint, `sub`, `iat`,
    `exp`, a random `jti`), a dot and an HMAC-SHA256 over a fixed context
    string and the encoded object. Nothing is stored and every replica
    verifies on its own, in constant time, before it reads the object;
    unknown fields, another version, a lifetime over an hour or trailing
    base64 bits are refused. HMAC is safe here, where it is refused for
    platform tokens: issuer and verifier are the same party and no public
    key is involved, so there is no algorithm to confuse.
  - **The key is a file, not a row.** This ADR first sketched "a key
    shared through Postgres". The key is instead a file every replica
    mounts (a Kubernetes Secret, like `tokens_file`): at least 32 bytes,
    read at startup, never logged. A key in the metadata store would be in
    every database backup and readable by every database role, and would
    need a migration and a rotation protocol; a mounted secret is how the
    deployment already distributes token digests. Rotating it is a rollout:
    tokens signed with the old key get 401 and the client exchanges again.
  - **Never broader than the rule.** The token carries no grants. Each
    request takes them from the rule it names, as that rule is now, so
    narrowing a rule's grants narrows its exchanged tokens at once on the
    replica that loaded the change. The fingerprint is a hash of what the
    rule admits (issuer, audience, lifetime cap, claims) and its
    configured key source (`jwks_url`, `jwks_file`, `ca_file`,
    `bearer_token_file`, so pointing a rule at other keys ends the tokens
    exchanged under the old ones; keys the issuer rotates behind the same
    source do not, and such a token lasts until it expires), chained with the
    fingerprint of the issuer's rule before it: a token whose rule is
    gone, or admits something else under the same name, is 401, and so is
    one whose rule has other rules of its issuer ahead of it than when it
    was issued. The first match decides for a platform token, so a rule
    added, removed or changed ahead (a file rule put before a runtime
    rule, say) can make another rule, with fewer grants, the workload's;
    the token holds no claims to match again, so every such change ends
    it, even one that would not have moved this workload, and the client
    exchanges again. Rules behind it and other issuers' rules do not.
    Deleting a rule therefore cuts off its exchanged tokens within one
    poll interval, as it does its platform tokens. The principal is the
    platform token's, `oidc:<rule>:<sub>`.
  - **Not revocable one by one.** There is no list of issued tokens. To
    cut one workload off before its token expires, delete or change its
    rule; to cut all off, replace the key.
  - A verified token no rule's claims match is logged for every refusal
    with the client (beside the once-a-minute line that names the token),
    charged once; a blocked client is answered 429 without a log line, so
    the line cannot be driven faster than the failure budget refills.
  - A valid credential that is no platform token, and a subject too long
    for a token, are 400, logged with the client and principal, and do
    not charge the failure limiter.
  - **Logged, not stored.** Each exchange is logged at INFO with the rule,
    `iss`, `sub`, the platform token's `jti`, the exchanged token's `jti`
    and its expiry; each refusal with its reason. Neither token, nor the
    key, is ever logged or echoed in a response to a refused request.
  - The endpoint is outside `/api/v1`: it authenticates a platform token
    itself, not an admin API identity, and works with the UI and admin API
    off.
- **Audit.** The principal (`oidc:<rule>:<sub>`) is on every audit event.
  Each verification is logged at INFO with the rule, `iss`, `sub` and
  `jti`; each refusal with its reason, client-chosen values (issuer, kid,
  audience, jti) cut to 64 printable characters. The token is never
  logged. `ParseJWT` checks the base64url charset itself (Go's decoders
  skip CR and LF), whoever calls it.

## Consequences

- No secret is stored for CI or pods, and nothing needs rotating: a leaked
  GitHub token is useless within minutes, a projected token within its
  `expirationSeconds`.
- **Lifetime caveat.** A GitHub Actions ID token lives a few minutes
  (Kubernetes: what the projected volume asks, at least ten). A client
  sends the same credential on every request, so an `npm publish`, `uv
  publish` or image push that outlives the token fails part-way. Mint the
  token immediately before the step that uses it, or, with token exchange
  on, trade it for a stowhouse token that lasts the step (see "Token
  exchange"). Exchange adds one secret to the deployment, the signing key:
  whoever reads it can mint a token for any subject under any rule, so it
  is guarded like the tokens file and exchange stays off by default.
- An issuer outage stops new workload tokens from verifying once the cached
  keys are gone (and before the first fetch): 401 until the issuer is back
  and a minute has passed since the last attempt. Static and robot tokens
  are unaffected.
- Revocation lag: a key the issuer removes (rotation after compromise)
  stops verifying new tokens at the next fetch, within the hourly
  `KeysTTL`; tokens already verified keep working for up to 5 minutes from
  the cache; an unreachable issuer's last keys stay trusted for at most
  24 hours. GitHub rules should pin `repository_owner_id` or
  `repository_id`: names can be re-registered after a rename or deletion.
- File rules change with a configuration rollout; runtime rules change
  through the admin API and reach every replica within the poll interval,
  which also bounds how long a deleted runtime rule keeps admitting
  tokens. A replica that cannot read the store keeps the rules it last
  loaded (logged once per distinct error), as for robot tokens.
- Runtime rules cannot use a CA file or a bearer token, so an in-cluster
  issuer needs at least one rule in the file; further rules for it can be
  added at runtime.
- `docs/operations.md` describes the GitHub Actions and Kubernetes setups;
  the Helm chart can mount a projected token for an in-cluster issuer.
- UI sign-in (ADR 0016) did not verify ID token signatures when this was
  written; it now reuses `oidc.KeySet` to do so (ADR 0016, amendment of
  2026-12-17).
