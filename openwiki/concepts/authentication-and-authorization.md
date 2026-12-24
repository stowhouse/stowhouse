---
type: concept
title: Authentication, scopes and robot tokens
description: How stowhouse decides who may read, publish, delete and administer — closed-by-default static stw_ tokens stored as SHA-256 digests, the read/write/delete/admin scopes, package path patterns, the single Authenticator.Authorize decision, the write pre-check before any upload body is read, runtime robot tokens with expiry and revocation, tokens-file hot reload and the brute-force limiter.
tags: [authentication, authorization, tokens, rbac, scopes, robot-tokens, security]
generated: { by: "claude-code", at: "2026-11-28T00:29:42.251Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-84fa0c5d4b5d1cc284423a3c
    resource: repo://docs/adr/0012-static-tokens-anonymous-read-off-by-default.md
  - id: openwiki-source-3697611663fa3c50ee230f6a
    resource: repo://docs/adr/0020-authorization-and-robot-tokens.md
  - id: openwiki-source-d1a506dbe5374546142e2cfd
    resource: repo://docs/operations.md
  - id: openwiki-source-c0aa418463b07942b00a0427
    resource: repo://internal/admin/federation.go
  - id: openwiki-source-b12cba1b5936a1da8739d39c
    resource: repo://internal/auth/auth.go
  - id: openwiki-source-37e0f4304d871a84a9ca6be4
    resource: repo://internal/auth/authorize.go
  - id: openwiki-source-f568e109b2258dbe95f96ac5
    resource: repo://internal/auth/federation_runtime.go
  - id: openwiki-source-3f22d0858d70ec7ce24a0e68
    resource: repo://internal/auth/limiter.go
  - id: openwiki-source-db91e270bd84f76f13ed2ddc
    resource: repo://internal/auth/robots.go
  - id: openwiki-source-872fbb99e33ba1498c5790f0
    resource: repo://internal/auth/token.go
  - id: openwiki-source-9f16dfe76f1ec17fc4fc1c83
    resource: repo://internal/config/federation.go
  - id: openwiki-source-656bf1b26512269a2dbee577
    resource: repo://internal/config/pathpattern.go
  - id: openwiki-source-23ba4eea67457f4b5ef4dae2
    resource: repo://internal/config/validate.go
---

# Authentication, scopes and robot tokens

All repository authentication and authorization lives in `internal/auth`
(ADR 0012, amended by ADR 0020). People signing in to the web UI use OIDC and
sessions instead, covered in
[Runtime configuration, admin API and web UI](../architecture/runtime-config-admin-api-and-ui.md).

## Closed by default

`auth.anonymous_read` defaults to `false`, and a configuration with it false
must declare at least one token (`auth.tokens` or `auth.tokens_file`) or it
does not validate. Turning anonymous read on logs a WARN on every node at
startup. `/healthz`, `/readyz` and `/version` never need a token; `/metrics`
needs one granted `["*"]` only with `metrics.require_token`.

| Request | `anonymous_read: false` | `anonymous_read: true` |
|---|---|---|
| No credentials | 401 | allowed as `anonymous` (reads only) |
| Malformed or unknown token | 401 | 401 |
| Valid token, permission granted | allowed | allowed |
| Valid token, permission missing | 403 | reads allowed (it could read anonymously); other actions 403 |
| Too many failures from the client | 429 with `Retry-After` | same |

A wrong credential is refused even with anonymous read on, so a broken client
fails loudly instead of silently reading as anonymous. Anonymous callers never
write.

## Tokens

- Format: `stw_` followed by 32 random bytes in unpadded base64url
  (`stw_[A-Za-z0-9_-]{43}`), so secret scanners can match it.
  `stowhouse token new` prints the token and its SHA-256; `token hash` hashes
  one from stdin.
- Configuration holds only `name`, `sha256`, `repositories` (names or `"*"`),
  `scopes` and optional `paths`. There is no plaintext field, and a `sha256`
  that looks like a token is refused. Digests are looked up in a map and
  compared in constant time.
- Every client ends up in `Authorization`: `Bearer` (npm), `Basic` with the
  token as password and any username (pip, uv, twine, go's `.netrc`), or the
  bare token (cargo). The principal (token name or `anonymous`) goes on every
  audit event and access-log line; credentials are never logged.
- Responses to authenticated requests are never `Cache-Control: public`.

## Scopes and path patterns

| Scope | Allows |
|---|---|
| `read` (default) | List and download |
| `write` | Publish a new version or file, a redeploy the deployment policy allows, npm dist-tags and deprecation |
| `delete` | Unpublish, delete a version or file |
| `admin` | The admin API; requires `repositories: ["*"]` and implies `read`, `write` and `delete` on every repository |
| `viewer` | The admin API, read-only; requires `repositories: ["*"]` |
| `replicate` | A hosted repository's replication feed and the blobs it references (ADR 0045); read does not imply it, and it may have no `paths` |

Scopes are independent: `write` implies neither `read` nor `delete`. npm reads
the packument before publishing, so an npm publisher needs `[read, write]`; a
PyPI or generic uploader needs only `write` (a write-only drop box is
possible).

`admin` and `viewer` tokens may not have `paths`: the admin API ignores path patterns, so they would look like a limit and be none. A configuration that sets both fails validation (`internal/config/validate.go`), and a stored federation rule with `admin` and `paths` is listed with a problem and fails closed after the upgrade.

`paths:` restricts writes, deletes and reads of hosted content to
repository-relative names matching one of its patterns: `/`-separated
segments with `*`, `?` and `[a-z]` inside a segment and `**` for any number
of segments. Names are the npm package with its scope (`@acme/*`), the
normalized PyPI project (`acme-*`) or the generic file path (`releases/**`).
Requests about the repository rather than a package (an index, the project
list) pass as reads. A write or delete with an empty path is refused for
every non-admin token, so a handler that forgot to pass the path fails
closed. The matcher is fuzzed (`internal/config/pathpattern.go`).

## One decision function

`Authenticator.Authorize(identity, repo, action, path)` in
`internal/auth/authorize.go` decides every repository action
(`ActionRead`, write, delete, admin) for every handler and group; refusals are
`DeniedError` values carrying 401 or 403 and are logged and audited with
principal, repository, action and path.

The middlewares differ by repository type (`Server.mount`):

- `Middleware` (proxies) authenticates and authorizes reads.
- `WritableMiddleware` (hosted) **pre-checks** unsafe methods: unless the
  token is admin or has `write` or `delete` on the repository (path aside),
  the request is 403 before a byte of the body is read, so a read-only
  token cannot make the server hash and store a large upload just to refuse
  it. The handler then authorizes the exact action on the exact path. These
  early refusals name no package, so they count in
  `stowhouse_auth_failures_total{reason="forbidden"}` rather than the audit
  log.
- `GroupMiddleware` (groups) authorizes reads on the group with the group's
  path patterns and marks the member request read-authorized
  (`WithReadAuthorized`), so reading a group grants reading every member
  through it. Writes require only credentials at the group and are handed,
  unmarked, to the writable member, which authorizes them against itself.

## Robot tokens

Admins create tokens at runtime with `POST /api/v1/tokens` (repositories,
scopes, paths and an optional `expires_at` or `expires_in`), validated by the
same code as configuration tokens. The plaintext is returned once; only the
SHA-256 is stored in `robot_tokens`. `DELETE /api/v1/tokens/{name}` revokes.

- A robot token may not take a configuration token's name, and a revoked
  name is never reused, so audit principals stay unambiguous. Revoked tokens
  stay listed.
- Each replica polls the robot token generation every
  `runtime_repositories.poll_interval` and reloads only on change; the
  revoking replica refuses at once. Requests never query the store.
- Expired tokens are refused at lookup against the clock (401), so expiry
  needs no poll.
- `last_used_at` is written asynchronously at most once a minute per token.

## Tokens file

`auth.tokens_file` (for a mounted Kubernetes Secret) has the same schema under
`tokens:`. It is read at startup (invalid: the node does not start) and
re-read every `tokens_file_check_interval` (default 30s); a changed file
replaces the file's tokens atomically, and a failed reload keeps the last
good set and counts `stowhouse_auth_tokens_file_reloads_total{outcome="error"}`.
There is no SIGHUP reload.

With `runtime_repositories.enabled`, a token may name a repository that does
not exist yet; it grants nothing until it does.

## Brute-force limiter

Failed authentications (malformed or unknown credentials) are limited per
client address (IPv6 per /64): 20 in a row, then one every 3 s. A limited
client gets 429 even with a valid token until it has an attempt again.
Requests without credentials, successes and 403s are never limited. At most
65 536 clients are tracked (`internal/auth/limiter.go`).

## Workload identity federation

A CI job or a pod presents the OIDC token its platform issued, and a federation rule whose issuer, audience and claims match grants it repositories, scopes and paths for a short time, as a token would (ADR 0023). Each rule in `auth.federation` trusts one issuer and one audience, matches claim patterns, and has a `max_token_lifetime` (default one hour, at most a day). A rule for GitHub Actions must pin the repository owner. Kubernetes service accounts work through the cluster's JWKS. Rules from the file are joined by rules created at runtime through the admin API and stored in Postgres, which every replica loads (`internal/auth/federation_runtime.go`). Replication and the admin API accept federation identities like tokens; workload identity is the preferred way to authenticate a replication target.

## Related pages

- [Hosted and group repositories](hosted-and-group-repositories.md)
- [Request pipeline and package map](../architecture/request-pipeline.md)
- [Deployment, Helm chart and observability](../operations/deployment-and-helm.md)
