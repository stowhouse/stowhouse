# 0046 Admin API contract for automation

Date: 2026-11-27
Status: Accepted. Builds on ADR 0014 (runtime repositories), ADR 0015
(admin API), ADR 0017 (runtime rules and versioned restore), ADR 0020
(robot tokens; closes the viewer-token gap it names) and ADR 0023
(workload identity federation).

## Context

M5 adds a Terraform provider (M5-TF-1 to TF-3) in its own repository,
`stowhouse/terraform-provider-stowhouse`, built on
terraform-plugin-framework with a hand-written client. It manages runtime
repositories (proxy, hosted and group, of every format), runtime policy
rules, federation rules and robot tokens, and reads the file's objects as
data sources. Everything it does goes through `/api/v1`, so the API
becomes a contract with a client that is released on its own schedule.

Terraform asks specific things of an API:

- **Stable identifiers** for import (`terraform import stowhouse_repository.x
  npm-internal`) and for the state file.
- **Read after write**: apply reads the object right after it writes it,
  possibly on another replica behind the load balancer.
- **Drift detection**: plan reads every object and compares; an object
  changed outside Terraform must not be silently overwritten.
- **Retries**: a provider retries a request whose response it lost. A
  retried update must not fail because the first one succeeded.
- **Absence**: a read of a deleted object tells the provider to drop it
  from state, so "gone" must be unambiguous.
- **Machine-readable errors**: "already exists" (suggest an import) and
  "defined in the file" (read-only) are both 409; the provider must tell
  them apart without parsing English.
- **A read-only credential** for `terraform plan` in CI and for data
  sources, which ADR 0020 left for later ("viewer-level admin API tokens").

What `/api/v1` already had: names are identifiers and are immutable
(renaming is refused); runtime repositories, rules and federation rules
carry their version as a strong `ETag`; `PUT` and `DELETE` need `If-Match`
(428 without it, 412 when stale); every read goes to Postgres, not to the
replica's applied snapshot; `GET /{collection}/{name}` exists for every
resource. What it did not have: a written contract a client can build
against and that the server is held to, a way to recognize a retried
update, error codes, and the read-only token.

## Decision

### 1. The contract is an OpenAPI 3.1 document, written by hand and tested

`internal/api/openapi.yaml` describes every route under `/api/v1`: the
admin API, and the promotion, attestation and SBOM upload routes that live
beside it with repository credentials. It is embedded in the binary and
served at `GET /api/v1/openapi.yaml` to any identified caller (admin or
viewer, session or token), never anonymously, like the rest of the API.

It is written by hand rather than generated: the handlers encode JSON
from small structs, often anonymous, and a generator would mean either a
new dependency (ADR 0006) or annotations that drift as easily as a
document. Instead the tests hold the handlers to the document:

- **Routes.** Every ServeMux pattern under `/api/v1` the server mounts is
  a documented operation, and every documented operation is a pattern
  (`TestOpenAPIRoutes`, through `server.Endpoints()`).
- **Every operation answers.** Each documented operation is sent once
  against real objects and must reach its route and answer a documented
  status (`TestOpenAPIEveryOperationAnswers`).
- **Every response.** Every response any test of `internal/api` receives
  from the admin API is checked: its status must be documented for the
  operation, its media type documented for the status, and a JSON body
  valid against the schema. Objects are closed in this check: a property
  the schema does not list fails, so a field added to a handler without
  documenting it fails the suite.
- **Every field.** Each named request and response struct is held to its
  component schema field for field by reflection, and the specifications
  the API takes (`RepositorySpec`, `RuleSpec`, `FederationRuleSpec`) to
  the configuration structs they decode into, recursively by their YAML
  names (`TestOpenAPIStructs`, `TestOpenAPIConfigSchemas`). A new
  configuration field cannot ship without its schema.
- **The document itself.** OpenAPI 3.1, a semantic `info.version`, unique
  operation IDs, declared path parameters, resolving references, and only
  the schema keywords the test validator implements, so no constraint is
  silently unchecked (`TestOpenAPIDocument`).
- **The version.** `internal/api/openapi.lock` records `info.version` with a
  hash of the paths and components, and `TestOpenAPILock` fails when the hash
  moves and the version does not. It needs no git history, so it works on
  CI's checkout. After raising the version, `go test ./internal/api -run
  TestOpenAPILock -update-lock` rewrites the lock (and refuses while the
  version is unchanged).

### 2. Stability policy: `/api/v1` is additive only

Within `/api/v1` a change may add operations, optional request fields,
response fields and error codes. It may not remove or rename a field,
change a type or a status, or make an optional field required. Clients
must ignore response fields they do not know (the provider decodes
leniently). A breaking change is served under `/api/v2` beside `/api/v1`.
`info.version` is the contract's semantic version, starting at 1.0.0; its
minor number grows with each addition, so a client can state the oldest
server it supports.

### 3. Identity, versions and concurrency

- The **name** is the identifier of a repository, rule, federation rule
  and robot token. It never changes; an update naming another name is
  refused (400 on `name`). Import is `GET /{collection}/{name}`.
- A runtime object's **version** is the store generation of its last
  write, sent as a strong `ETag` (`"3"`). It is never reused for a name,
  also across a delete and a re-create, so a stale `If-Match` can never
  match a different object of the same name.
- `PUT` and `DELETE` need `If-Match` with the version: 428 without it
  (`*` counts as without: it would defeat the check), 412 with a version
  that is no longer current.
- **Already applied.** A `PUT` whose version is stale but whose body is
  exactly what is stored now (byte-equal after validation and defaults)
  answers 200 with the object as it is and writes nothing, as RFC 9110
  section 13.1.1 allows for "a state-changing request that appears to have
  already been applied". This is what makes a retried update succeed. A
  different body with a stale version is still 412, so a concurrent
  change is never overwritten. Restores keep the plain rule. The check
  compares bodies, not histories: after someone deletes and re-creates
  the object with the identical body, a stale `PUT` of that body also
  answers 200, and Terraform adopts the re-created object. That is
  acceptable: nothing is overwritten, and the state matches what is
  stored.
- **Robot tokens have no ETag.** A token cannot be changed, only created
  and revoked, so there is no update to protect; revoking is idempotent.
- Objects defined in the configuration file have no version and are
  read-only here (409 `read_only`): the provider exposes them as data
  sources only.

### 4. Read after write

Every read goes to the metadata database. A `GET` on any replica right
after a write sees it. Applying the write to traffic is separate: at once
on the replica that took it, within `runtime_repositories.poll_interval`
on the others (ADR 0014); the provider documents that a new repository
may take one interval to serve everywhere.

### 5. Absence: 404, never 410

A deleted object answers 404, and its history stays readable under
`/{collection}/{name}/history`. The API never answers 410: telling
"deleted" from "never existed" would need a tombstone per name for no
behaviour a client needs, since both mean "drop it from state". A revoked
robot token is the one object that stays: it answers 200 with
`active: false` and `revoked_at` set, which the provider treats as gone,
and its name is never reused (409 `exists`), so the audit log's
principals stay unambiguous (ADR 0020).

### 6. Pages

Repositories, rules, federation rules and tokens are returned whole: they
are configuration, bounded by what admins create. Logs (changes, audit,
packages, hosted content, runs, promotions, search) are paged by an opaque
cursor the previous page returns (`next_before`, `next_after`,
`next_offset`, `next`); its absence or 0 ends the listing.

### 7. Errors carry a stable code

Every admin API error is `{"error": ..., "field": ..., "code": ...}`.
The promotion, attestation and SBOM upload routes beside it answer
`{"error": ..., "code": ...}` (`CodedError` in the document, from version
1.1.0): the same vocabulary, widened by `method_not_allowed`,
`not_acceptable`, `unprocessable` and `unavailable`, with `refused` for a
policy refusal of a promotion. A refusal by repository authentication stays
plain text, and a hosted repository's own routes keep their format's body and
send the code in the `Stowhouse-Error-Code` header. The replication routes
still answer `{"error": ...}` (`PlainError`).
`error` is for people and may change; `code` is for automation and only
grows: `invalid`, `unauthenticated`, `forbidden`, `csrf`, `not_found`,
`no_such_endpoint`, `conflict`, `exists`, `read_only`, `disabled`,
`in_use`, `member_mismatch`, `versioned_file`, `busy`, `unsupported`,
`stale`, `too_large`, `unsupported_media_type`, `precondition_required`,
`rate_limited`, `internal`. A status without a specific code gets the
status's default. Adding the field is additive.

### 8. The `viewer` scope: read-only API tokens

A token (configuration, tokens file, robot or federation grant) may carry
the `viewer` scope: it identifies to the admin API as the web UI's viewer
role, so it reads everything an admin reads and changes nothing (403
`forbidden`). Like `admin` it needs `repositories: ["*"]`, because the
API's reads show every repository. It grants no repository action: a
token that should also pull packages lists `read` as well. This is the
credential for `terraform plan` and data sources in CI, and closes the gap
ADR 0020 named. It widens nothing for existing tokens, and nothing is
served anonymously.

The admin API ignores a token's path patterns, so an `admin` or `viewer`
token with `paths` is refused at validation (configuration, tokens file,
robot tokens and federation rules alike): the patterns would look like a
limit and be none.

During a rolling upgrade, a runtime federation rule stored with the
`viewer` scope fails validation on replicas still running the previous
version, which then do not apply it until they are upgraded.

### 9. The provider

`stowhouse/terraform-provider-stowhouse` (private; public registry
publishing is a follow-up) depends on terraform-plugin-framework and
terraform-plugin-testing, in that repository only, and talks to the
documented `/api/v1` with a hand-written client. It needs no new
authorization: an `admin` token applies, a `viewer` token plans. Its
resources map `If-Match` to plan and apply: the version read at refresh
is sent with the update, so a change made outside Terraform since the
refresh fails the apply with 412 instead of being overwritten.

## Consequences

- A handler change that alters a response's shape fails the tests until
  the document says the same, which is the point; the cost is editing
  YAML next to Go. A new route fails `TestOpenAPIRoutes` until documented.
- Responses are checked as closed objects in tests while clients must
  treat them as open; the asymmetry is deliberate.
- A no-op `PUT` at the current version still writes a new version and a
  history entry, as before; only a stale one that is already applied is
  answered without a write.
- `info.version` is bumped by hand with each addition; the lock test fails
  when it is not, but cannot tell an addition from a change.
- `GET /api/v1/openapi.yaml` is behind authentication, so a client
  generator needs a token; the file is also in the repository.
- `server.Server` exports `Endpoints()`, the list of routes it mounted,
  for the contract test.

## Amendment (2026-12-19): where the provider's acceptance tests run, and its release (#140)

§9 left three things open: the provider had no release, its acceptance
tests against a live stowhouse (TF-3) waited for CI runners in its own
repository, and public registry publishing was "a follow-up". This
settles them.

- **The acceptance tests run from this repository.**
  `.github/workflows/terraform-acceptance.yml` (weekly and on demand, for
  any ref of the provider; not a pull-request gate and not a required
  check) checks `stowhouse/terraform-provider-stowhouse` out beside
  stowhouse and runs `make e2e-terraform`, which is
  `TestTerraformProvider` in `test/e2e/terraform_test.go`. The test builds
  the provider from the checkout and puts it behind a development
  override, so nothing is installed from a registry. The real `terraform`
  then applies `examples/terraform/main.tf`, unchanged, to a stowhouse
  built from the same commit, and the test holds the pair to this ADR
  through the API: the objects exist after apply; a `viewer` token plans
  with no change and its apply is refused (§8); a rule changed outside
  Terraform is planned as a change and put back (§3); a repository deleted
  outside Terraform is planned for creation and re-created (§5); after
  `terraform state rm`, `terraform import` by name adopts both objects
  without re-creating either and one apply leaves nothing to change; and
  destroy leaves 404 for both. Then the provider's own acceptance tests
  run (`go test ./...` with `TF_ACC=1`) against a second, empty node, with
  `STOWHOUSE_ENDPOINT`, `STOWHOUSE_TOKEN` (admin), `STOWHOUSE_VIEWER_TOKEN`
  and `TF_ACC_TERRAFORM_PATH` set. One run therefore answers for both
  repositories: the provider works against this server, and a change to
  this server has not broken the provider.
- **Why here.** The provider's repository has no runners, and a test in
  it could only run against a released stowhouse; this repository has the
  pool, the Postgres sidecar and the harness that boots a node. The
  alternatives were to keep waiting for runners there, to move the
  provider into this repository (which would bring terraform-plugin-framework
  under this module's dependency rules, ADR 0006, and the public registry
  takes a provider only from a repository named `terraform-provider-<name>`),
  or to test a hand-written imitation of the provider's requests, which
  tests no provider.
- **What the workflow needs.** A repository secret,
  `TERRAFORM_PROVIDER_READ_TOKEN`, that can read the provider's repository
  and nothing else, and `releases.hashicorp.com` on the pool's egress
  allowlist. Without the secret the job fails at its first step; it never
  skips. Elsewhere the test skips unless
  `STOWHOUSE_E2E_TERRAFORM_PROVIDER_DIR` names a checkout and `terraform`
  is on `PATH` (`STOWHOUSE_REQUIRE_TERRAFORM=1` makes that a failure), so
  `make e2e` and the pull-request gate are as they were.
- **The terraform CLI is the one tool not installed with `go install`**
  (ADR 0006): its module has `replace` directives, which `go install
  module@version` refuses, and so does OpenTofu's. `make tools-terraform`
  downloads the release archive of the version pinned in the `Makefile`
  and refuses it unless its SHA-256 is the one pinned beside it for the
  platform. The two-week rule applies to the pin as to any other.
- **The first release follows a green run.** The provider's first tag
  (TF-1 and TF-2) is cut from a commit this workflow has passed on (run it
  with `provider_ref` set to the candidate), not before.
- **The provider stays private until stowhouse is public.** The public
  registry lists a provider only from a public repository, and a
  published version is not withdrawn by self-service; this repository
  is private and the configuration schema the provider mirrors is frozen
  only at v1.0 (ADR 0007). Until then a release is the provider
  repository's signed release archives, in the layout the registry and a
  filesystem or network mirror both read, so publishing later is a change
  of visibility and a registry sign-up, not a rebuild. Publishing is
  decided again with v1.0.

One thing the test tolerates on purpose: the API answers a duration in
Go's form (`min_age: 7d` is read back as `168h0m0s`), and an import has
no configuration to compare with, so the first plan after an import may
hold an update in place. It must not hold a create or a destroy, and the
plan after one apply must be empty.

## Amendment (2026-12-24): the provider is public (#140)

stowhouse is public, so the provider is too, and it is published before
v1.0 rather than decided again then. It is pre-1.0 itself: a minor release
may change its schema. The acceptance workflow checks out a public
repository, so it needs no `TERRAFORM_PROVIDER_READ_TOKEN`; it runs on a
GitHub-hosted runner, so no egress allowlist either. A release still
follows a green run of it.

## Amendment: the development version (2026-12-20)

Until a release publishes the contract, `info.version` is the number the
next release will carry with a `-dev` suffix (`1.26.0-dev`), and
`openapi.lock` holds that version alone, with no hash. A pull request that
changes the contract changes neither: it does not raise the version and
does not touch the lock, so open pull requests no longer conflict on the
version line and the lock's hash (the cause of most merge conflicts while
several additions were in flight). `TestOpenAPILock` then checks only that
the lock names the version and holds no hash.

The additive-only rule of section 2 is unchanged and is reviewed, not
tested, while the version is a development one: nothing a release has
published is at stake. Cutting a release that publishes the contract is
the step that freezes it: drop the suffix from `info.version`, then run
`go test ./internal/api -run TestOpenAPILock -update-lock`, which records
the hash. From then on the lock of section 1 holds as before, and the next
addition raises the minor number and starts a new `-dev` version.

## Amendment: generated clients (2026-12-23)

Clients for Go, TypeScript and Python are generated from the document and
attached to each release, and lists that take a `sort` spell it one way
([ADR 0095](0095-api-clients-and-sort.md)). CI therefore also fails for a
document that one of the generators cannot take. The names of component
schemas are not part of the contract: they are not sent, and may change.
