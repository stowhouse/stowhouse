# Files

- [Admin API contract and the Terraform provider](admin-api-contract-and-terraform-provider.md) - The hand-written OpenAPI 3.1 document for /api/v1 and the tests that hold the handlers to it, the API's identity, versioning and stability rules, and the separate Terraform provider repository built on them.
- [Build, test and release](build-test-and-release.md) - How to build and verify stowhouse — the Makefile targets and pinned tools, unit tests with the race detector, Postgres integration tests, fuzz smoke, the real-client end-to-end exit tests (npm, uv, go, cargo, hosted publishes, groups, the web UI), CI on the self-hosted ARC runner pool, the weekly online e2e, signed GoReleaser releases, and what adding a format or an architecture decision requires.
