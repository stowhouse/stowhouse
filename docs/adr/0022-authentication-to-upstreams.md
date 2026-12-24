# 0022 Authentication to upstreams

Date: 2026-11-26
Status: Accepted. Extended by ADR 0079: credentials for the registries of
cloud providers, fetched with the server's own identity. Amended by
[ADR 0088](0088-upstream-credentials-from-a-directory.md): credentials from a
directory of files, changed without a restart and bound to their hosts.

## Context

Until now a proxy repository fetched from its upstream anonymously. That is
enough for the public npm registry, PyPI, the Go module proxy and crates.io,
but not for:

- private upstreams of any format: an npm registry that needs an
  `_authToken`, a PyPI index behind HTTP Basic, an internal mirror;
- OCI registries (M3-OCI-3). Docker Hub and ghcr.io answer every anonymous
  request with `401` and a challenge, `WWW-Authenticate: Bearer
  realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull"`.
  The client must fetch a short-lived token from the realm, anonymously or
  with credentials, and repeat the request with it. Docker Hub's pull rate
  limit is also much lower for anonymous clients than for authenticated
  ones.

Credentials are secrets, and the realm URL comes from the upstream, so it is
upstream-controlled data, like an artifact URL in a packument. A credential
must not reach a host other than the one it is for. A realm must not become a
way to make stowhouse request an internal address.

## Decision

- **Credentials come from the environment.** `upstream.credentials` holds
  either `username_env` and `password_env`, or `token_env` alone. Each field
  names an environment variable, as `client_secret_env`, `dsn_env` and the S3
  `*_env` fields do (ADR 0007, ADR 0016). The secret itself never goes in the
  file: a literal field such as `password:` is an unknown field and is
  refused. New reads the variables once, when the repository's handler is
  built. A variable that is unset or empty stops the node from starting, and
  the error names the variable, never a value. `check-config` reports each
  variable as set or unset. stowhouse never logs a credential or a token:
  errors name the variable or the realm URL without its query.
- **A runtime repository may name only the variables the file lists.** A
  runtime repository (ADR 0014) with a `credentials` block is refused,
  unless every variable it names is in
  `runtime_repositories.credential_env` (see the amendment below; the
  list is empty by default). Otherwise an admin could set `token_env:
  STOWHOUSE_POSTGRES_DSN` and an upstream URL of their own, and stowhouse
  would send them any variable in its environment. Operators who list
  nothing declare a private upstream in the file.
- **Https only.** Credentials need an https upstream URL. Plain http is
  allowed only for a loopback host, which tests use. Validation refuses
  other http URLs with credentials, and `upstream.New` checks the same rule
  again.
- **Credentials go to the upstream's origin and the listed realms only.**
  A static token is sent as `Authorization: Bearer` and a username and
  password as HTTP Basic, on requests to the upstream URL's scheme and host.
  Basic is sent without waiting for a challenge, because some private npm
  and PyPI registries answer an anonymous request with 404, not 401. Nothing
  is sent to an `artifact_hosts` host. When a redirect leaves the origin, the
  `Authorization` header is removed, also for a subdomain, which net/http
  itself would keep. This also matters for Docker Hub: its blob redirects
  go to presigned CDN URLs, which refuse a request that carries the header.
  A 401 is answered only when both the request and the response are on the
  upstream's origin, so a redirect from an artifact host to the upstream
  cannot make the retry carry credentials to the artifact host.
- **Bearer challenges are answered once, with or without credentials.** A
  401 from the upstream's origin with a `Bearer` challenge that names a
  `realm` causes a token request to the realm, `GET
  realm?service=…&scope=…` in the form of the Docker token specification.
  The username and password go with it as Basic when they are configured.
  The response's `token` or `access_token` is used, and stowhouse sends the
  request again with it, once. With a static token configured, a challenge
  is not answered: the upstream has refused the token the operator chose.
- **Realms are an explicit list.** A realm must be on the upstream's own
  origin, or https on port 443 to a host in `upstream.token_realm_hosts`.
  For Docker Hub this is `auth.docker.io`; ghcr.io's realm is on its own
  origin. Any other realm is refused. `artifact_hosts` is not reused for
  realms: those are often shared CDNs or object stores, and a hostile
  upstream naming one as its realm would otherwise receive the password.
  The rule refuses any https-to-http downgrade, and together with the
  https-only rule it keeps credentials off plain http. A runtime
  repository's `token_realm_hosts` are resolved at write time like
  `artifact_hosts`, and its token requests use its transport, so the
  dial-time private-address guard (ADR 0014) covers the realm as well.
  Token requests follow no redirect.
- **Mixed upstreams work, and what is learned is per path.** One upstream
  may serve `/v2/` through a token service and other paths behind Basic,
  or offer both schemes in one 401. When a bearer token succeeds on a path,
  Basic stops being sent unasked under that path's first segment below the
  upstream URL, and only there. When a 401 offers Basic and no bearer token
  succeeded (there was no usable bearer challenge, its realm was refused,
  the token request was refused, or the upstream refused the token), the
  request is sent once more with Basic, if it did not already carry it. A
  Basic success under a segment sends Basic unasked there again. An
  upstream that lies about its scheme therefore costs a round trip, not the
  request.
- **Tokens are cached per process, per realm, service and scope.** A token
  is cached until 90% of its `expires_in`. A number, a fraction or a numeric
  string is accepted; anything else counts as absent, and the default is 60
  seconds, as the Docker token specification prescribes. The cap is 24
  hours. Concurrent challenges for one scope share one token request. The
  token a request directory needed last (the manifests or blobs of one
  image) goes along with the next request in that directory, so alternating
  requests for two images do not swap one token for the other and do not
  meet a 401 each time. If the upstream refuses a cached token, it is
  dropped (unless another request has cached a newer one meanwhile) and the
  next request fetches a fresh one. If it refuses a freshly issued one, that
  realm, service and scope is not asked again for 30 seconds for requests
  in the same directory: the 401 is answered as is, rather than costing a
  token request each time. The window is per directory because a challenge
  without a scope gives every path one token, and a path the credentials
  cannot read must not deny the others. Each cache (tokens, directories, path segments, refusals) holds
  at most 1024 entries and evicts expired entries first, then the least
  recently used.
- **Failures are classified like upstream failures.** A token request
  that fails at the transport, or gets 5xx or 429, wraps `ErrUnavailable`.
  It counts toward the circuit breaker, and a cached document is served stale
  instead. A refused realm or redirect wraps `ErrURLRefused`, and a token
  endpoint's 401 or 403 (wrong credentials) is a `StatusError`. Neither
  counts toward the breaker, because the upstream is not down. Token
  requests are reported to the Observer with kind `token`, which gives them
  a `kind="token"` series in `stowhouse_upstream_requests_total`.
- **A go repository's checksum database gets no credentials.** It is a
  second upstream client built from the same block, and its credentials are
  cleared.
- **No new dependency.** The `WWW-Authenticate` parser (RFC 9110 section
  11.6.1: several challenges per field, auth-params, quoted strings,
  token68) is about 200 lines and has a fuzz target.

## Consequences

- An OCI proxy of Docker Hub or ghcr (M3-OCI-3) works anonymously or with
  an account, and private npm and PyPI upstreams work. The format handlers
  do not change.
- Docker Hub needs `token_realm_hosts: [auth.docker.io]`, as well as the
  CDN host its blob redirects use in `artifact_hosts`.
- Credentials and tokens are per process, as the circuit breaker is. Each
  replica fetches its own tokens. For the default 60-second Docker Hub
  token, that is about one token request per replica and scope per minute
  of use.
- If a credential changes, the pods must restart, because the variables are
  read once, when the handler is built. This is the same as for the other
  `*_env` secrets.
- An admin who needs a private upstream can add it at runtime only with
  a variable the operator listed in `runtime_repositories.credential_env`
  (the amendment below).
- The first request in a directory costs one 401 round trip, but no extra
  token request when its scope is cached. If that cost shows, M3-OCI-3 can
  give the request its scope in advance.
- A persistent authentication failure (wrong credentials, a refused token)
  is answered 502, not with a stale cached document: stale serving covers an
  upstream that is down, not one that refuses stowhouse. An operator who
  rotates a credential wrongly sees errors at once rather than silently
  aging metadata. If that proves too strict, the fallback can be widened.
- A hostile or compromised upstream already receives the credentials meant
  for it. A realm only adds a host that the operator listed for that
  purpose.

## Amendment: an allow-list of variables for runtime repositories

Date: 2026-12-17

The decision above refused every `credentials` block on a runtime
repository, and named an allow-list in the file as the follow-up. This is
that follow-up (issue #153).

- **The file lists the variables.** `runtime_repositories.credential_env`
  is a list of environment variable names. A runtime repository's
  `upstream.credentials` may name those and no others, in `username_env`,
  `password_env` or `token_env`. The list is empty by default, which is
  the rule as it was: no runtime repository authenticates to its upstream.
  The list is part of the file, so only the operator changes it, and a
  change needs a restart, like every other file setting.
- **A name outside the list is refused before anything is read.**
  `MergeRuntimeRepository` compares the names with the list, exactly and
  case-sensitively, and never reads the environment. The error names the
  field and the variable the admin wrote, and it is the same whether that
  variable is set, so a refusal is no oracle for the server's environment.
  The same check runs when a replica loads a stored repository: one that
  names a variable no longer listed is not served, is logged and counted
  as invalid (ADR 0014), and reports the problem through the API.
- **The server gives runtime repositories no other variable.** The
  upstream client of a runtime repository is built with a view of the
  environment that holds the listed variables only, so a specification
  that reached the build without the check above would find the variable
  empty, and the repository would not be served.
- **Other secrets cannot be listed.** Validation refuses a list entry that
  the file reads another secret from: the Postgres connection string, the
  S3 keys, the OIDC client secret, an apt or rpm signing key or a
  replication token. A variable a file repository's own
  `upstream.credentials` names may be listed: sharing one upstream
  credential between the file and runtime repositories is the operator's
  choice.
- **Every admin can use every listed variable, against any upstream.**
  The list is of names, not of names per host. An admin (or an `admin`
  token) can create a repository whose upstream is a host of their own
  and receive a listed credential there. This is inherent in letting
  admins choose upstreams: list only credentials that every admin may
  hold. The rules of the decision still apply: https only, the upstream's
  origin and its `token_realm_hosts` only, and the private-address guard
  of ADR 0014. Binding a variable to hosts in the file would narrow this
  and is left open.
- **Values stay out of everything stowhouse writes.** The stored
  specification, the API, the exports, the audit records and the change
  history hold the block as the admin wrote it: names of variables. A
  failure names the variable or says set or unset, as `check-config`
  does, never a value.
- **An unset variable does not stop the node.** For a file repository an
  unset variable stops the start. A runtime repository whose variable is
  unset or empty, or holds a value the upstream client refuses (a token
  with a newline), is refused when it is written (a 400 naming the field,
  on the replica that takes the write), and is no member a runtime group
  may name there; when one is already stored, the
  replica does not serve that repository and reports it as invalid, and
  the other repositories are unaffected. `check-config` reports each
  listed variable as set or unset.
- **A bundle import checks the same.** `stowhouse import -import-config`
  (ADR 0039) validates the bundle's runtime repositories with
  `MergeRuntimeRepository`, so the target's list decides, and with the
  same usability check as the API, against the environment the command
  runs in. `-skip-credential-env-check` lifts the second check for a
  command that does not run with the replicas' environment; it is
  refused without `-import-config`. A repository the target already
  holds exactly as the bundle has it is not written, under any
  `-on-conflict`, and so its variables are not checked (the rest of
  its validation is), and it stays a member a group of the bundle may
  name, so a run that wrote the proxy and stopped before the group
  resumes without the variable. The check is made again when a
  repository is written, with the rest of its validation, since an
  admin may change the target while the import runs; a failure there
  fails the run (ADR 0039, amendment of 2026-12-19).
- **The web UI keeps credentials but does not edit them.** The repository
  form has no credentials fields; an edit through it keeps the block the
  repository has. Because the form does not show the block, it refuses to
  change where the kept credentials are sent (the upstream URL and
  `token_realm_hosts`) and points to the JSON editor, which shows it.
  Credentials are set through the JSON editor or the API.

Consequences:

- Each replica reads the variable from its own environment when it builds
  the repository's handler, so every replica needs it, and rotating it
  needs a restart, as for a file repository.
- Removing a variable from the list stops the runtime repositories that
  name it from being served at the next start, until they are edited or
  the variable is listed again.
