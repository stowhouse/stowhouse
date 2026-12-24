---
type: architecture
title: Runtime configuration, admin API and web UI
description: How stowhouse lets admins add proxy, hosted and group repositories, policy rules and robot tokens at runtime without a restart — Postgres-stored specs, one generation counter polled by every replica, If-Match versions, history, diff, restore and the changes log — plus the admin service layer, the JSON API, the server-rendered UI, OIDC sign-in with server-side sessions, and the SSRF guard for admin-chosen upstreams.
tags: [runtime-repositories, admin-api, web-ui, oidc, sessions, versioning, restore, ssrf, rbac]
generated: { by: "claude-code", at: "2026-12-06T03:02:30.900Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-51667a54ad402030d5627f0f
    resource: repo://docs/adr/0014-runtime-repositories.md
  - id: openwiki-source-79512e307dfdd4a9db32162d
    resource: repo://docs/adr/0015-admin-api-and-web-ui.md
  - id: openwiki-source-0daffafa4f6ceef3bfdc47b7
    resource: repo://docs/adr/0016-oidc-sign-in-and-sessions.md
  - id: openwiki-source-4db97b870b8cdf9d029058ea
    resource: repo://docs/adr/0017-runtime-policy-rules-and-versioned-restore.md
  - id: openwiki-source-89c4cbb79b2cc37dfeabaec7
    resource: repo://docs/ui.md
  - id: openwiki-source-d57a1ad3927c9616945dbf7c
    resource: repo://examples/terraform/main.tf
  - id: openwiki-source-e87d9667fcc5ab986c57c330
    resource: repo://internal/admin/admin.go
  - id: openwiki-source-58a0d809bd867934b468f1b7
    resource: repo://internal/api/http.go
  - id: openwiki-source-e317e9d539b39d9c4e31d41f
    resource: repo://internal/api/service.go
  - id: openwiki-source-a8910515ddd14810ad43f5c1
    resource: repo://internal/config/config.go
  - id: openwiki-source-23ba4eea67457f4b5ef4dae2
    resource: repo://internal/config/validate.go
  - id: openwiki-source-a300e10e551251ddcfc08f20
    resource: repo://internal/netguard/netguard.go
  - id: openwiki-source-27cd098cc3b119eb4c4b44fd
    resource: repo://internal/oidc/oidc.go
  - id: openwiki-source-86e4536a0087f2bfaea7ab69
    resource: repo://internal/server/runtime.go
  - id: openwiki-source-7d4ac4eaf17b216fdc5fd692
    resource: repo://internal/server/server.go
  - id: openwiki-source-c3138a2e20a1bb95abc1c522
    resource: repo://internal/session/session.go
  - id: openwiki-source-71d8765467a6a75b3e8f24fd
    resource: repo://internal/ui/hostedpages.go
---

# Runtime configuration, admin API and web UI

Two opt-in switches turn this on, both off by default:

- `ui.enabled` mounts the admin API under `/api/v1/` and the web UI under
  `/ui/`, and makes `/` redirect to `/ui/` (ADR 0015). Off, both answer 404.
  It requires `server.base_url` (https, or loopback http for tests), a
  `ui.oidc` block and the client secret in the variable
  `ui.oidc.client_secret_env` names; the node does not start without them.
- `runtime_repositories.enabled` lets admins create repositories, policy
  rules and robot tokens at runtime (ADR 0014, 0017, 0020). Stored runtime
  repositories are served even with the UI off, but nothing can change them
  then.

Defining repositories or policy rules in the configuration file is opt-in:
a file that lists either without `file_definitions_enabled: true` fails
validation and the node does not start (`internal/config/config.go`). With runtime repositories enabled,
the server can start with no repositories and provision them through the API.
The Terraform example uses the API to create a rule and its dependent
repository. See [Terraform provisioning](../../examples/terraform/README.md).

## Runtime state model

| Rule | Detail |
|---|---|
| Same schema as the file | A runtime repository is a `config.Repository`, a runtime rule a `config.Rule`, stored in Postgres as JSON with the YAML field names and defaults applied at write time |
| Same validation | A candidate is validated merged with the file (and the valid runtime rules) by the code that validates the file; there is no second rule set |
| The file wins | A runtime repository or rule may not take a file name; file objects are read-only through the API and UI (`source: file`). File repositories may name only file rules, so the file validates on its own |
| One generation | `runtime_repositories`, `runtime_rules` and their `*_changes` tables share the single-row `runtime_repository_generation` counter; a write's version is the generation it bumped to, so a version never repeats across names or kinds |
| Optimistic concurrency | Updates, deletes and restores over an existing object carry `If-Match: "<version>"`: 428 without, 412 when stale; a create of an existing name is 409 |
| References checked in the transaction | After the generation row lock, deleting a rule a runtime repository names, or a repository a runtime group names, is 409 naming the dependants; a write naming something deleted meanwhile fails |

### How replicas apply changes

`internal/server/runtime.go` polls the generation every
`runtime_repositories.poll_interval` (default 5s), one single-row read. When
it changed, the replica loads repositories and rules in one snapshot, builds
the effective configuration (file plus valid runtime rules), rebuilds only
the repositories whose route key changed (their stored JSON or that of a
runtime rule they name) and swaps the router's whole map. Before the swap it
sets the OSV ecosystems readiness waits for from the new routes, so a request
is never served by an enforcing route while readiness still reflects the old
ones (`installRoutes`). The replica that
wrote applies at once; others within one interval.

A stored repository or rule that no longer validates (for example the file
now defines a rule of the same name) is skipped, logged and exposed as
`stowhouse_runtime_repository_invalid{repo}` or
`stowhouse_runtime_rule_invalid{rule}`; it never stops a replica.

### History, diff, restore and export

- Every create, update, delete and restore appends a change row with the
  full settings and the actor.
- The server computes a diff of the change's settings (pretty-printed JSON,
  sorted keys) against the previous change of the same object, in Go with no
  extra dependency.
- **Restore** writes change N's settings back as action `restore` with
  `restored_from: N`: an update (needs `If-Match`, 200) when the object
  exists, a create (no `If-Match`, 201) when it was deleted. It is validated
  against today's file and rules.
- **Changes log** (`GET /api/v1/changes`, `/ui/changes`) lists both kinds
  newest first, paged by an opaque `before` cursor over time, kind and ID.
- **Export**: `GET /api/v1/export/repositories` (a `repositories:` list) and
  `GET /api/v1/export/rules` (a `policy: rules:` block) produce YAML for the
  file. No fixed path segment is ever placed directly under
  `/api/v1/repositories/`, `/api/v1/rules/`, `/ui/repositories/` or
  `/ui/rules/`, where it would shadow an object of that name.

## Layers

```
browser ──► internal/ui ─┐
                         ├──► internal/api.Service (Authorize) ──► internal/admin.Service ──► internal/meta
curl/CI ──► internal/api ┘         one authorization point            validation, versions, apply
```

- `internal/admin` is the service layer: listing repositories and rules;
  creating, replacing, deleting, restoring and exporting runtime ones; robot
  tokens (`tokens.go`); hosted content (`hosted.go`). After a write it asks
  the local server to apply the change immediately.
- `internal/api` is the JSON API. Every `Service` operation calls one
  `Authorize` first; the UI calls the same `Service` in process, so a viewer
  hidden edit button is a convenience and the 403 is the rule. Errors are
  `{"error", "field"}` with a matching status, bodies are capped at 64 KiB,
  unknown JSON fields are refused, responses are `Cache-Control: no-store`
  and lists use keyset pagination.
- `internal/ui` renders `html/template` pages with embedded assets. The promotions page
  uses a same-origin script for filtering. HTML forms
  only GET and POST, so edits and deletes are POSTs to their own pages
  carrying the CSRF token and the rendered `version` (playing `If-Match`).
  Hosted and group repositories are edited in a JSON mode
  (`/ui/remotes/new/json`, `/ui/repositories/<name>/edit/json`). Since the
  UI redesign every admin API feature has a page: robot tokens (list,
  create with the token shown once, revoke), workload identity rules,
  hosted content (packages, versions, files, claims, SBOMs and deletes),
  promotions, storage usage, retention runs and garbage collection runs.
  Navigation is a left rail in four groups (Inventory, Access and policy,
  History, Storage) with a package search box in the top bar; the
  replication feed and blob reads are the only API resources without a
  page (`docs/ui.md`).

The API covers: `me`; repositories (CRUD, history, version, restore, cached
packages and versions with their latest decisions); rules (same shape plus
`used_by`); `changes`; `audit` with filters; `osv` feed state; `tokens`
(robot tokens); `federation` (workload identity rules, created and changed
at runtime like repositories); `search` (packages across repositories with
their latest policy decision, ADR 0026); `hosted/{repo}/...` (packages,
versions, files, name claims, deletes); and the exports. The routes are in
`internal/api/http.go`, and a hand-written OpenAPI document with tests that
fail on any undocumented route is the contract (see
[Admin API contract and the Terraform provider](../development/admin-api-contract-and-terraform-provider.md)). The full table is in `docs/ui.md`, "Admin API".

## Who may call it

- **Roles.** `admin` may write; `viewer` may only read. People get a role at
  sign-in from the ID token's `ui.oidc.groups_claim` (default `groups`),
  matched against `admin_groups` then `viewer_groups`; matching neither is a
  403 page and no session. A group change applies at next sign-in.
- **Automation** uses a bearer token with the `admin` scope (which requires
  repositories `["*"]`), or with the read-only `viewer` scope (also
  `["*"]`); any other token gets 403 from `/api/v1/`. Neither scope may have
  path patterns, because the admin API ignores them and they would look like
  a limit and be none (`internal/config/validate.go`).

## OIDC sign-in and sessions

`internal/oidc` and `internal/session` hand-write the authorization code flow
on `net/http` (ADR 0016) rather than pull in JOSE/OAuth2 modules:

- PKCE (S256), `state` and `nonce`; stowhouse is a confidential client
  (`client_secret_basic`, or `client_secret_post` when discovery lists only
  that). Discovery is cached and refreshed hourly. Redirect URI:
  `<server.base_url>/ui/auth/callback`.
- The ID token comes straight from the token endpoint over TLS, so its JWS
  signature is **not** verified; `alg != none`, `iss`, `aud`/`azp`, `exp`,
  `iat` (60 s skew) and `nonce` are checked. JWKS verification is deferred to
  workload identity. Keep TLS-intercepting proxies off the path to the issuer.
- Login state (hashed state, nonce, PKCE verifier, return path) lives in
  Postgres for 10 minutes and is single-use, so the callback may land on any
  replica; a login cookie binds it to the starting browser (login CSRF). The
  return path must be same-origin. Sign-in starts are rate-limited (429).
- Sessions: 32 random bytes, only the SHA-256 stored, cookie
  `__Host-stowhouse-session` (`Secure`, `HttpOnly`, `SameSite=Lax`).
  `ui.session_idle_timeout` (1h) and `ui.session_ttl` (12h) are enforced
  server-side; sign-out deletes the row everywhere. Expired sessions and
  login states are deleted by a GC loop under an advisory lock.
- CSRF: every state-changing cookie request needs the session CSRF token
  (`csrf` field or `X-CSRF-Token`) and an `Origin`/`Referer` equal to
  `server.base_url`. Requests with `Authorization` are token requests and skip
  it.
- Every UI response sends a strict CSP (`default-src 'none'; style-src
  'self'; ...`), `nosniff`, `Referrer-Policy: same-origin` and `no-store`.

## SSRF guard for runtime upstreams

`internal/netguard` keeps admin-created repositories from reaching internal
addresses (loopback, private, link-local, unique-local, unspecified,
multicast, 100.64.0.0/10 and reserved ranges). It runs when the repository is
written (a 400 naming the field) and on every dial, so DNS rebinding and
redirects cannot get past it. Behind an HTTP proxy only the write-time check
applies. `runtime_repositories.allow_private_upstreams: true` turns it off;
file repositories are never restricted. This is distinct from
`internal/urlguard`, which allowlists the hosts a repository's own upstream
metadata may send it to ([Proxy formats](../formats/proxy-formats.md)).

## Related pages

- [Hosted and group repositories](../concepts/hosted-and-group-repositories.md)
- [Authentication, scopes and robot tokens](../concepts/authentication-and-authorization.md)
- [Request pipeline and package map](request-pipeline.md)
- [Deployment, Helm chart and observability](../operations/deployment-and-helm.md)
