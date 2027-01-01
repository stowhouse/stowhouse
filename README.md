# stowhouse

stowhouse is an open-source package and artifact manager. It proxies public
registries, hosts your own packages, and refuses packages that break your
supply-chain policy before they reach a client. It is one Go binary that needs
PostgreSQL and a filesystem or object store for files. It has no built-in cap on
components or requests.

- **One server for your packages.** npm, PyPI, Maven, Go, Cargo, containers,
  apt, rpm and [more](#supported-formats).
- **Policy on every request.** stowhouse removes malicious, vulnerable or too
  recent versions from the metadata it sends to clients. If a client downloads one
  directly, stowhouse answers `403` with the reason.
- **Protection against dependency confusion.** A group puts hosted and proxy
  repositories behind one URL. If you host a package name, the group never
  fetches that name from a public registry.
- **No stored secrets in CI.** GitHub Actions and Kubernetes workloads can sign
  in with their own OIDC tokens.

stowhouse is pre-1.0. This page describes the `main` branch, which can be ahead of
the [latest release](https://github.com/stowhouse/stowhouse/releases).

## Quickstart

You need Docker Compose 2.23.1 or later. This starts stowhouse and PostgreSQL on
your machine, with an npm and a PyPI proxy:

```sh
git clone https://github.com/stowhouse/stowhouse.git && cd stowhouse
image=ghcr.io/stowhouse/stowhouse:0.14.1
set -- $(docker run --rm "$image" token new); TOKEN=$1   # the token, then its sha256
(umask 077; printf 'POSTGRES_PASSWORD=%s\nSTOWHOUSE_TOKEN_SHA256=%s\n' \
  "$(openssl rand -hex 32)" "$2" > examples/.env)
echo "$TOKEN"   # keep it, stowhouse does not show it again
docker compose -f examples/docker-compose.yaml up -d
curl http://localhost:8080/readyz
```

`/readyz` returns 503 until stowhouse has downloaded the list of known malicious
packages. That is a few hundred MB for npm. Until then it refuses every package.

Point your clients at it, with the token:

```sh
# npm (or put both lines in .npmrc)
npm config set registry http://localhost:8080/repository/npm/
npm config set //localhost:8080/repository/npm/:_authToken "$TOKEN"

# uv, for one command or for the whole shell (any username works)
uv pip install --index-url "http://token:$TOKEN@localhost:8080/repository/pypi/simple/" requests
export UV_DEFAULT_INDEX="http://token:$TOKEN@localhost:8080/repository/pypi/simple/"

# pip
pip config set global.index-url "http://token:$TOKEN@localhost:8080/repository/pypi/simple/"
```

Both proxies also refuse versions published less than 7 days ago. npm prints the
reason for a refusal. pip and uv print only the `403` status, so look in the audit
log for the reason.

To install on a server, see [Install](#install).
[docs/operations.md](docs/operations.md#authentication) has the configuration for
the other clients.

## Supported formats

stowhouse can proxy and host every format below. Proxies cache what they fetch,
and serve stale metadata when the upstream fails. They check packages against the
checksums or signatures that the upstream publishes.

| Format | Publish with | Guide |
|---|---|---|
| npm | `npm publish` | [Hosted repositories](docs/operations.md#hosted-repositories) |
| PyPI | `uv publish`, twine | [Hosted repositories](docs/operations.md#hosted-repositories) |
| Maven | `mvn deploy` | [Maven](docs/operations.md#maven-repository) |
| Go modules | HTTP `PUT` | [Go](docs/operations.md#go-proxy) |
| Cargo | `cargo publish` | [Cargo](docs/operations.md#cargo-registry) |
| OCI images and artifacts | docker, crane, oras, helm, cosign | [OCI](docs/operations.md#oci-repositories) |
| Helm charts | `helm cm-push`, HTTP `PUT` | [Helm](docs/operations.md#helm-chart-repositories) |
| apt (Debian, Ubuntu) | HTTP `PUT` | [apt](docs/operations.md#apt-repositories) |
| rpm (dnf) | HTTP `PUT` | [rpm](docs/operations.md#rpm-repositories) |
| Alpine (apk) | HTTP `PUT` | [Alpine](docs/operations.md#alpine-apk-repositories) |
| NuGet | `dotnet nuget push` | [NuGet](docs/operations.md#nuget-repositories) |
| conda | rattler-build, HTTP `PUT` | [conda](docs/operations.md#conda-channels) |
| RubyGems | `gem push` | [RubyGems](docs/operations.md#rubygems-repositories) |
| Composer (PHP) | HTTP `PUT` | [Composer](docs/operations.md#composer-php) |
| Conan (C and C++) | `conan upload` | [Conan](docs/operations.md#conan-cc) |
| Pub (Dart, Flutter) | `dart pub publish` | [Pub](docs/operations.md#pub-repositories-dart-and-flutter) |
| Ansible Galaxy collections | `ansible-galaxy collection publish` | [Ansible](docs/operations.md#ansible-galaxy-collections) |
| Hex (Elixir, Erlang, Gleam) | `mix hex.publish package` | [Hex](docs/operations.md#hex-repositories) |
| R packages (CRAN layout) | `curl --upload-file` (R has no publish command) | [CRAN](docs/operations.md#r-package-repositories-cran) |
| Swift packages | `swift package-registry publish` | [Swift](docs/operations.md#swift-package-registries) |
| Terraform and OpenTofu | HTTP `PUT` | [Terraform](docs/operations.md#terraform-and-opentofu) |
| Hugging Face models and datasets | HTTP `PUT` | [Hugging Face](docs/operations.md#hugging-face-repositories) |
| Git LFS (hosted only) | `git lfs push` | [Git LFS](docs/operations.md#git-lfs-repositories) |
| Generic files | HTTP `PUT`, `stowhouse artifact` | [Files](docs/operations.md#files-from-the-command-line) |

Terraform and OpenTofu proxies serve providers only. Hosted repositories take
providers and modules.

## Features

### Supply-chain policy

- **Rules** refuse malicious packages, known vulnerabilities, versions younger than
  a set age, and licences you do not allow. Others require
  [provenance or a signature](docs/supply-chain.md) from a signer you name.
- **Your own rules** can be written as
  [WebAssembly plugins](docs/operations.md#policy-plugins-wasm).
- **Dry-run** records what the rules would refuse and refuses nothing. Use it to
  run stowhouse beside an existing registry before you enforce.
- **Lockfile checks.** `stowhouse policy explain` says whether everything in a
  lockfile [would be allowed](docs/operations.md#asking-policy), with exit
  codes for CI.
- **SBOMs and scans.** stowhouse stores the
  [SBOMs](docs/operations.md#sboms) your CI uploads and scans them with a Trivy or
  Grype binary that you provide. You can search for every version that contains a
  component.
- **Content inspection.** stowhouse can
  [read the images and archives](docs/operations.md#content-inspection) it stores
  and write their SBOMs itself. It matches those SBOMs against OSV's records and
  reports secrets left in the files. Inspection is off by default.
- **Exceptions.** An administrator can approve a refused version or waive one
  advisory for a package, with a reason and an expiry.

### Coding agents

- **A token for each run.** Whoever starts an agent can give it a
  [token for that run](docs/operations.md#tokens-for-agent-runs). The token has at
  most the rights of their own token and expires after an hour unless they set
  another lifetime. The audit log names the run on each entry. These tokens are off
  by default.
- **MCP server.** Agents can [ask](docs/operations.md#agents-mcp) whether a version is
  allowed, which version to use instead, and what its licence and vulnerabilities
  are. The tools are read-only and have the rights of the agent's token. The MCP
  server is off by default.
- **Sandbox setup.** `stowhouse sandbox setup` configures every package client in an
  [agent sandbox](docs/operations.md#agent-sandboxes) with one call. It does not
  overwrite files that it did not write.

### Publishing

- **[Promotion](docs/operations.md#promotion)** puts a version from a staging
  repository into a read-only production repository. stowhouse first checks the
  version against the production repository's rules.
- **Builds and releases.** You can record what a CI job published as one build, and
  promote a set of packages, images and files as one release. If any item fails,
  stowhouse promotes none of them.
- **Web UI.** You can browse, search and upload packages, and manage repositories,
  rules and tokens, in the [web UI](docs/ui.md).

### Access

- **Tokens** are scoped to repositories and package paths. They can expire, be
  rotated with an overlap, and be limited to address ranges.
- **Sign-in** to the web UI works with OIDC, SAML 2.0, LDAP, Active Directory or
  local users, or through a
  [reverse proxy](docs/ui.md#sign-in-by-a-reverse-proxy) that signs people in.
  People approve an `npm login` in the web UI.
- **Provisioning.** An identity provider can create, change and deactivate users
  and groups over [SCIM 2.0](docs/operations.md#provisioning-with-scim). SCIM is
  off by default.
- **Anonymous read** is off by default.

### Operations

- **High availability.** Replicas share PostgreSQL and an object store: S3, Azure
  Blob Storage or Google Cloud Storage. A single node can use a filesystem.
- **Storage.** [Retention policies](docs/operations.md#retention-policies) delete
  old versions and [quotas](docs/operations.md#storage-quotas) limit what a
  repository stores. You can restore deleted versions from a
  [trash can](docs/operations.md#trash-can).
  [Garbage collection](docs/operations.md#blob-garbage-collection) and integrity
  checks run while the server is online.
- **Several sites.** stowhouse can
  [replicate](docs/operations.md#replication) repositories to other installations.
  For an air-gapped installation, you can export them as a
  [signed bundle](docs/operations.md#offline-bundles).
- **Monitoring.** stowhouse exports
  [Prometheus metrics](docs/operations.md#metrics) and sends signed
  [webhooks](docs/operations.md#webhooks). An
  [audit log](docs/operations.md#audit-log) records every download and refusal, and
  can forward them to a SIEM.
- **Automation.** The admin API has
  [Go, TypeScript and Python clients](docs/api-clients.md). There are
  [CI integrations](docs/ci.md) for GitHub, GitLab and Jenkins. A
  [Terraform provider](examples/terraform/README.md) has a first release, which is
  not in the public registries yet.

## Install

| Where | Guide |
|---|---|
| Kubernetes | [Helm chart](docs/helm.md) |
| Debian, Ubuntu, Fedora, RHEL | [deb and rpm packages](docs/packages.md) with a systemd unit |
| One machine, to try it | [Docker Compose](docs/packages.md#docker-compose) |

[examples/stowhouse.yaml](examples/stowhouse.yaml) documents every setting and its
default. Read the [hardening guide](docs/hardening.md) before production.

## Documentation

- [Operations](docs/operations.md): the reference for running stowhouse and for
  every format and feature.
- [Sizing](docs/sizing.md): what decides how large an installation must be, the
  benchmark results, and what has not been measured.
- [Moving from Nexus or Artifactory](docs/migration.md): running beside the old
  server, copying repositories and content, and switching clients over.
- [Supply chain](docs/supply-chain.md): letting only packages with verified
  provenance reach production.
- [Web UI and admin API](docs/ui.md): sign-in, roles, runtime repositories and the
  API reference.
- [FIPS 140-3 mode](docs/fips.md): a build with a frozen version of Go's
  cryptographic module.
- [Roadmap](https://github.com/orgs/stowhouse/projects/1): what is planned
  and what is not.

## Contributing

Report bugs and request features as
[GitHub issues](https://github.com/stowhouse/stowhouse/issues).
[CONTRIBUTING.md](CONTRIBUTING.md) explains how to build and test stowhouse. Report
vulnerabilities privately, as the [security policy](SECURITY.md) describes.

## Releases

GitHub Actions builds releases from a `v*` tag with GoReleaser. Binaries, deb and
rpm packages, the [API clients](docs/api-clients.md) and the
`ghcr.io/stowhouse/stowhouse` image are signed with cosign using the workflow's
OIDC identity. The files are signed through `checksums.txt`. All but the API
clients ship with SPDX SBOMs.

Verify a release with the command below. It accepts only a signature made by the
release workflow for that version's tag.

```sh
VERSION=0.14.1
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/stowhouse/stowhouse/.github/workflows/release.yml@refs/tags/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum --check --ignore-missing checksums.txt
```

## Licence

Apache License 2.0. See [LICENSE](LICENSE).

Third-party notice: the web UI embeds IBM Plex Sans and IBM Plex Mono
(Copyright © 2017 IBM Corp. with Reserved Font Name "Plex"), licensed
under the SIL Open Font License 1.1. The files, their source and the
licence text are in
[internal/ui/static/fonts](internal/ui/static/fonts/README.md). A running
server serves the licence at `/ui/static/fonts/LICENSE.txt`.
