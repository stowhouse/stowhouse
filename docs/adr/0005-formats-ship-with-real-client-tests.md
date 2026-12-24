# 0005 A format ships only with real-client tests

Date: 2026-11-18
Status: Accepted

## Context

Registry protocols are under-specified and clients are the de facto
specification: npm packument handling, the PyPI simple and JSON APIs, Go
module proxy semantics and the Cargo sparse index all have edge cases that
unit tests of HTTP routes do not catch. The roadmap also names format
sprawl as a risk.

## Decision

A format handler is accepted only with an integration test that drives the
real client (`npm`, `pip`, `uv`, `go`, `cargo`, `docker`) against stowhouse
backed by recorded upstream fixtures. The OCI implementation must pass the
OCI distribution conformance suite in addition.

Fixtures are recordings of real upstream responses for a set of
representative packages per ecosystem, stored in the repository, so the
suite runs offline and deterministically.

## Amendment: OCI real clients (2026-11-26)

The CI runners do not run a Docker daemon for the OCI client tests, so
`docker` is not run there (owner decision). The OCI real
clients in CI are crane, oras, helm (OCI charts) and cosign, installed
with `go install` at versions pinned in the Makefile, plus the OCI
distribution-spec conformance suite (`test/conformance`, ADR 0021). The
docker CLI is a manual runbook check before a release, or a CI job once
a runner with a daemon (DinD) exists.

## Amendment: containerd and containers/image (2026-12-15)

crane, oras, helm and cosign are only two client libraries
(go-containerregistry and oras-go). CI now also drives the two other
stacks that most pulls go through:

- containerd's registry client: the resolver, fetcher and pusher of
  `core/remotes/docker`, which docker, BuildKit, nerdctl and the kubelet's
  pulls use, driven as a library with no daemon. It is
  `test/containerd`, a module of its own like `test/conformance`, so
  containerd's dependencies stay out of `go.mod` (ADR 0006). It pins
  containerd v2.4.2 and the e2e test builds it with `CGO_ENABLED=0`.
- containers/image (podman, skopeo, CRI-O), through skopeo pinned in the
  Makefile (`SKOPEO_VERSION`, `make tools-oci`; module path
  `go.podman.io/skopeo`). skopeo builds without cgo only with the
  `containers_image_openpgp` tag, which replaces gpgme with a pure-Go
  OpenPGP. With no tags, `go install` fails on `github.com/proglottis/gpgme`
  (checked for v1.25.2 on linux/amd64 and darwin/arm64). So `install-tool`
  takes an optional environment, and skopeo installs with
  `CGO_ENABLED=0 GOFLAGS=-tags=containers_image_openpgp`. The runner image
  needs nothing for it.

Each client pushes a two-platform image (linux/amd64 and linux/arm64) to
a hosted repository and another through a group. It then pulls each by
tag and by digest from the hosted repository, the group and an oci proxy
of them on a second node. Every pull must resolve to the pushed index's
digest and fetch every manifest, config and layer
(`TestOCIContainerdClient` and `TestOCISkopeoClient` in
`test/e2e/oci_clients_test.go`). A missing `go` or `skopeo` fails the
job under `STOWHOUSE_REQUIRE_CLIENTS=1`, which CI sets. The skopeo test
found that containers/image never authenticated to a node with anonymous
read on (fixed in ADR 0021's authentication rules). The docker CLI stays
a manual runbook check: the runner pods still have no daemon.

## Consequences

- Adding a format costs more up front; that is the intended brake on sprawl.
  Only npm, PyPI, Go and Cargo are in scope before roadmap M2 exits.
- CI needs the client toolchains installed; the test matrix grows with each
  format.
- Fixture recordings must be refreshed when upstream behaviour changes, and
  the recorder is itself part of the test tooling.

## Amendment: notation (2026-12-19)

Notary Project signatures (ADR 0056) ship with their real client:
`notation`, pinned in the Makefile beside cosign and installed by `make
tools-oci`, signs and verifies in `test/e2e`.

## Amendment: MCP clients (2026-12-24)

The MCP server (ADR 0133) is held to the same rule, though it is no format:
`TestMCP` drives the two official TypeScript clients, one for each generation of the
protocol. They are pinned by the lockfile in `test/e2e/testdata/mcp-client`, which
`make tools-mcp` installs.
