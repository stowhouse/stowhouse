# 0020 Authorization and robot tokens

Date: 2026-11-24
Status: Accepted. Amends ADR 0012: tokens gain the `write` and `delete`
scopes and path patterns, `admin` implies every repository action, and
robot tokens can be created and revoked at runtime. Amended 2026-12-22 by
ADR 0070: "anonymous read on" is decided per repository, and a group is open
only while every member is. Amended 2026-12-23 by ADR 0083: a robot token can
be given a new secret in place, and its lifetime can be capped.

## Context

ADR 0012 gave tokens one meaningful scope for repositories, `read`, and
reserved `write`. Hosted repositories (ADR 0018) need more: a CI job
should publish its own package and nothing else, without being able to
delete anything, and a leaked token must stop working without editing the
tokens file and waiting for every replica to reload it. Nexus and
Artifactory express this as per-repository privileges, path or package
patterns, and expiring, revocable tokens.

Every repository handler now writes as well as reads: generic, npm and
PyPI hosted handlers, their groups (ADR 0019), and the admin API. If each
decided permissions in its own way, they would drift apart, which is how
an authorization bug ships.

## Decision

- **Scopes.** `read` (list and download), `write` (publish a new version
  or file, a redeploy the deployment policy allows, npm dist-tags and
  deprecation), `delete` (unpublish, delete a version or file) and
  `admin` (the admin API). They are independent: `write` does not imply
  `read` or `delete`. `read` stays the default.
- **Admin implies all.** A token with `admin` (which requires
  repositories `["*"]`) may do every action on every repository. An admin
  can create itself any token through the admin API, so withholding
  repository actions from it would protect nothing and only break
  automation.
- **Path patterns.** A token may carry `paths:`, `/`-separated glob
  segments (`*`, `?`, `[a-z]` within a segment, `**` for any number of
  segments) matched against the repository-relative name: the npm package
  name with its scope (`@acme/*`), the normalized PyPI project name
  (`acme-*`), the generic file path (`releases/**`). Empty means every
  path. Patterns restrict writes and deletes, which always name what they
  change, and reads of hosted content; a request about the repository
  rather than one package (an index, the project list) passes for a read.
  A write or delete with an empty path is refused for every token but an
  admin, whatever its patterns (`**` matches the empty path), so a handler
  that failed to pass the path fails closed. The matcher is fuzzed and
  table-tested.
- **One decision function.** `auth.Authorize(principal, repo, action,
  path)` decides every repository request, from every handler and group.
  Anonymous callers may only read, and only with anonymous read on; they
  get 401 for anything else. An authenticated principal without the
  permission gets 403. With anonymous read on, a token is never refused a
  read, since it could read anonymously anyway. Anonymous clients never
  write, whatever `anonymous_read` says. Every refusal is logged and
  audited with the principal, repository, action and path, never the
  credential.
- **Writes are pre-checked before the body is read.** The authentication
  guard of a hosted repository refuses a request with an unsafe method
  (403) unless its token is an admin or has `write` or `delete` on that
  repository, path aside, before the handler reads a byte of the body;
  the handler then authorizes the action on the path it writes. Without
  it, a token that may only read (any repository) could make the server
  read, hash and store an upload of up to `max_upload_bytes` just to
  refuse it. Either scope passes because only the handler knows which a
  request needs (an npm packument `PUT` may unpublish). These refusals
  name no package, so they are logged and counted as authentication
  failures (`stowhouse_auth_failures_total{reason="forbidden"}`), not
  audited per package.
- **Group reads.** A read through a group is authorized on the group, with
  the group's path patterns; the group marks the member request as
  read-authorized for that group, so the member decides the read as a read
  of the group. A principal therefore reads every member of a group it may
  read, and no more paths than the group allows. Writes are never marked:
  routed to the writable member, they are authorized against that member.
  A group's guard only requires credentials for a write and reads none of
  the body; the writable member's guard does the pre-check above against
  the member, so a token with `write` on the member and only `read` on
  the group publishes through the group, and one with `write` on the
  group alone does not.
- **Clients.** npm sends `Authorization: Bearer stw_...`; pip, uv and
  twine send Basic with the token as the password (any username, such as
  `__token__`). Both are accepted, as is a bare token (cargo).
- **Runtime robot tokens.** Admins create tokens through the admin API
  (`POST /api/v1/tokens`) with the same repositories, scopes and paths as
  a configuration token, validated by the same code, plus an optional
  expiry. The plaintext `stw_` token is returned once; only its SHA-256 is
  stored, in `robot_tokens` (migration 0007). Listing and getting tokens
  is a read (a record holds no secret); creating and revoking are admin
  only and audited. A robot token may not take a configuration token's
  name, and a revoked token's name is never reused, so the audit log's
  principal stays unambiguous. Revoked tokens stay listed.
- **Propagation.** Each replica polls the store's robot token generation
  (one single-row read) every `runtime_repositories.poll_interval` and
  reloads the set only when it changed, so a token created or revoked on
  any replica works, or stops working, everywhere within one interval. The
  replica that revokes a token refuses it at once. A request never queries
  the store: an unknown token costs a map lookup. Expired tokens stay in
  the set and are refused at lookup against the clock, like unknown ones
  (401), so expiry needs no poll.
- **Last use, throttled.** `last_used_at` is written asynchronously at
  most once a minute per token, so a busy CI token costs one write a
  minute, not one per request; a failed update is logged and never fails
  the request.
- **File tokens stay.** Configuration and tokens-file tokens (ADR 0012)
  work as before, with the new scopes and paths; robot tokens add to them.

## Consequences

- A CI publisher is `scopes: [read, write]` with `paths` on its own
  package; it cannot delete or touch other packages, and revoking it takes
  effect within the poll interval with no restart.
- npm publishing needs `read` as well as `write`, because npm reads the
  packument first; a write-only token suits generic and PyPI uploads.
- Admin tokens are as powerful as their name says: keep them out of CI and
  in a secret manager.
- A read of a group grants reads of all its members through it. Give a
  principal a group only if it may read everything in it.
- Workload identity (GitHub Actions and Kubernetes service account OIDC
  tokens exchanged for short-lived grants) and viewer-level admin API
  tokens are later M3 work.
