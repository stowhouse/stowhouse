# stowhouse

stowhouse is an open-source package and artifact manager. It proxies public
registries, hosts your own packages, and refuses packages that break your
supply-chain policy before they reach a client. It is one Go binary that needs
PostgreSQL and a filesystem or object store for files. It has no built-in cap on
components or requests.

- **One server for your packages.** npm, PyPI, Maven, Go, Cargo, containers,
  apt, rpm and [more](#supported-formats).
- **Policy on every request.** stowhouse removes malicious, vulnerable or too
  recent versions from the metadata it sends to clients. A direct download of one
  gets a `403` with the reason.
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
image=ghcr.io/stowhouse/stowhouse:0.13.1
set -- $(docker run --rm "$image" token new); TOKEN=$1   # the token, then its sha256
(umask 077; printf 'POSTGRES_PASSWORD=%s\nSTOWHOUSE_TOKEN_SHA256=%s\n' \
  "$(openssl rand -hex 32)" "$2" > examples/.env)
echo "$TOKEN"   # shown once: keep it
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

# uv: per command, or UV_DEFAULT_INDEX in the environment (any username)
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
  Grype binary that you provide. It can also
  [look inside](docs/operations.md#content-inspection) the images and archives it
  stores, write the SBOM itself, match it against OSV's records and report
  secrets left in them. You can search for every version that contains a
  component.
- **Exceptions.** An administrator can approve a refused version or waive one
  advisory for a package, with a reason and an expiry.

### Coding agents

- **A token for each run.** Whoever starts an agent can give it a
  [token for that run](docs/operations.md#tokens-for-agent-runs). The token has at
  most the rights of their own token and expires after an hour unless they set
  another lifetime. The audit log names the run on each entry. Off by default.
- **MCP server.** Agents can [ask](docs/operations.md#agents-mcp) whether a version is
  allowed, which version to use instead, and what its licence and vulnerabilities
  are. The tools are read-only and have the rights of the agent's token. Off by
  default.
- **Sandbox setup.** `stowhouse sandbox setup` configures every package client in an
  [agent sandbox](docs/operations.md#agent-sandboxes) with one call. It does not
  overwrite files that it did not write.

### Publishing

- **[Promotion](docs/operations.md#promotion)** puts a version from a staging
  repository into a read-only prod repository. stowhouse checks the version against
  the prod repository's rules first.
- **Builds and releases.** Record what a CI job published as one build. Promote a
  set of packages, images and files as one release. If anything fails, none is
  promoted.
- **Web UI.** Browse, search and upload packages, and manage repositories, rules
  and tokens. See [docs/ui.md](docs/ui.md).

### Access

- **Tokens** are scoped to repositories and package paths. They can expire, be
  rotated with an overlap, and be limited to address ranges.
- **Sign-in** to the web UI works with OIDC, SAML 2.0, LDAP, Active Directory or local users,
  or through a [reverse proxy](docs/ui.md#sign-in-by-a-reverse-proxy) that signs people in. `npm login`
  works through it.
- **Provisioning.** An identity provider can create, change and deactivate users and groups over
  [SCIM 2.0](docs/operations.md#provisioning-with-scim); off by default.
- **Closed by default.** Anonymous read is opt-in.

### Operations

- **High availability.** Replicas share PostgreSQL and an object store: S3, Azure
  Blob Storage or Google Cloud Storage. A single node can use a filesystem.
- **Storage control.** [Retention policies](docs/operations.md#retention-policies),
  [quotas](docs/operations.md#storage-quotas), a
  [trash can](docs/operations.md#trash-can) to restore deleted versions from, online
  [garbage collection](docs/operations.md#blob-garbage-collection) and integrity
  checks.
- **Several sites.** [Replicate](docs/operations.md#replication) repositories to
  other installations, or carry them to an air-gapped one as a
  [signed bundle](docs/operations.md#offline-bundles).
- **Monitoring.** [Prometheus metrics](docs/operations.md#metrics), an
  [audit log](docs/operations.md#audit-log) of every download and refusal with SIEM
  forwarding, and signed [webhooks](docs/operations.md#webhooks).
- **Automation.** An admin API with
  [Go, TypeScript and Python clients](docs/api-clients.md), and
  [CI integrations](docs/ci.md) for GitHub, GitLab and Jenkins. A
  [Terraform provider](examples/terraform/README.md) exists but has no release yet.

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
- [Sizing](docs/sizing.md): what decides how large an installation must be,
  the benchmarks there are, and what nobody has measured.
- [Moving from Nexus or Artifactory](docs/migration.md): running beside the old
  server, copying repositories and content, cutting over.
- [Supply chain](docs/supply-chain.md): letting only packages with verified
  provenance reach prod.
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
VERSION=0.13.1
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
