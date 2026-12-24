---
type: development
title: Admin API contract and the Terraform provider
description: The hand-written OpenAPI 3.1 document for /api/v1 and the tests that hold the handlers to it, the API's identity, versioning and stability rules, and the separate Terraform provider repository built on them.
tags: [openapi, admin-api, contract-tests, terraform, automation]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-6dea4a4dbcb1ff123ba121a9
    resource: repo://docs/adr/0046-admin-api-contract.md
  - id: openwiki-source-d65c6e1aa43daf2abe5bdc92
    resource: repo://docs/ROADMAP.md
  - id: openwiki-source-8752d6a025dd8ac9c810f65b
    resource: repo://internal/api/openapi.go
generated: { by: "claude-code", at: "2026-12-06T03:02:30.900Z" }
---

# Admin API contract and the Terraform provider

ADR 0046 turns the admin API under `/api/v1` into a published, tested contract so that automation, in particular a Terraform provider, can depend on it. This page covers the contract, the rules a client can rely on, and the provider that uses them.

## The contract is a document, held in place by tests

`internal/api/openapi.yaml` describes every route under `/api/v1`: the admin API and the promotion, attestation and SBOM upload routes beside it. It is embedded in the binary and served at `GET /api/v1/openapi.yaml` to any identified caller, never anonymously.

It is written by hand, not generated: the handlers encode small, often anonymous, structs, and a generator would need a new dependency or annotations that drift as easily as a document. Instead the tests in `internal/api` hold the handlers to the document:

- **Routes.** Every `ServeMux` pattern under `/api/v1` is a documented operation and every documented operation is a pattern (`TestOpenAPIRoutes`).
- **Every operation answers.** Each operation is sent once against real objects and must answer a documented status.
- **Every response.** Any response a test of the package receives is checked for a documented status, media type and a body valid against the schema. Objects are closed, so a handler field that is not documented fails the suite.
- **Every field.** Request and response structs are compared to their schemas field by field by reflection, and the repository, rule and federation specifications are compared recursively with the configuration structs they decode into, so a new configuration field cannot ship without its schema (`TestOpenAPIStructs`, `TestOpenAPIConfigSchemas`).
- **The document itself** is valid OpenAPI 3.1 with a semantic `info.version`, unique operation ids and resolving references (`TestOpenAPIDocument`).

## Rules a client can rely on

- **Additive only.** Within `/api/v1` a change may add operations, optional request fields, response fields and error codes. It may not remove or rename a field, change a type or a status, or make an optional field required. A breaking change is served under `/api/v2` beside `/api/v1`. Clients must ignore response fields they do not know.
- **Identity.** The name identifies a repository, rule, federation rule or robot token and never changes. Import is `GET /{collection}/{name}`.
- **Versions and `If-Match`.** A runtime object's version is the store generation of its last write, sent as a strong `ETag`, and is never reused for a name, even across delete and re-create. `PUT` and `DELETE` need `If-Match`: 428 without it, 412 for a version that is no longer current.
- **Already applied.** A `PUT` with a stale version whose body is byte-equal to what is stored now answers 200 and writes nothing, so a retried update succeeds, while a different body with a stale version is still 412 and no concurrent change is overwritten.
- **File-defined objects** have no version and are read-only here (409 `read_only`); a client may read them as data sources only.
- **Absence is 404, never 410; errors carry a stable `code`.** Promotion and attestation errors still lack a `code`, which is a recorded follow-up.
- **The `viewer` scope** gives read-only API tokens, so a plan can run without write rights (see [Authentication and authorization](../concepts/authentication-and-authorization.md)).

## The Terraform provider

The provider is not in this repository. It lives in the private repository `stowhouse/terraform-provider-stowhouse` (a public registry release is a follow-up), depends on `terraform-plugin-framework` and `terraform-plugin-testing` there only, and talks to `/api/v1` with a hand-written client (`internal/client`). It needs no new authorization: an `admin` token applies, a `viewer` token plans.

- **Resources.** Repositories, rules, federation rules and robot tokens, each with a resource in `internal/provider`, plus a repository data source that reads file-defined repositories.
- **Concurrency.** The version read at refresh is sent as `If-Match` on update and delete, so a change made outside Terraform since the refresh fails the apply with 412 instead of being overwritten.
- **Tests.** Resource tests run against a fake admin server and a driver. Acceptance tests (`TF_ACC`) against a live stowhouse are the open slice TF-3, blocked because the CI runner pool does not yet accept the provider repository. Its first merged release also waits on a signing secret and an egress allowlist entry.

The provider is now last priority: the roadmap parks it behind the core features, in a row after v1.0, and its open pull requests stay as they are (`docs/ROADMAP.md`).

See also [Runtime configuration, admin API and web UI](../architecture/runtime-config-admin-api-and-ui.md) and [Milestones and risks](../roadmap/milestones-and-risks.md).
