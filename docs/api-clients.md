# API clients

stowhouse has clients of its admin API (`/api/v1`) for Go, TypeScript and
Python. They are generated from the API's
[OpenAPI document](../internal/api/openapi.yaml), so that they have every
operation and field of the release they come with
([ADR 0095](adr/0095-api-clients-and-sort.md)). What the operations do is in
the [API reference](ui.md). For Terraform there is
[a provider](../examples/terraform/README.md).

Each [release](https://github.com/stowhouse/stowhouse/releases) after v0.11.0
has them as files. They are not on npm, PyPI or a public Go module proxy.
**Do not install these names from a public registry**: nobody has reserved
them there, and a package of that name is not ours.

| Language | File of the release | Package | Needs |
|---|---|---|---|
| Go | `stowhouse-client-go_<version>.zip` and `.mod` | `github.com/stowhouse/stowhouse/clients/go` | Go 1.26 |
| TypeScript, JavaScript | `stowhouse-stowhouse-client-<version>.tgz` | `@stowhouse/stowhouse-client` | Node.js 20, or a bundler |
| Python | `stowhouse_client-<version>-py3-none-any.whl` and `.tar.gz` | `stowhouse-client` | Python 3.11 |

`checksums.txt` lists the files and is signed: verify a download as the
[README](../README.md#releases) says.

## Install

The best place for them is your own stowhouse. In a hosted repository of each
format, with a token that may write:

```sh
VERSION=0.12.0 STOWHOUSE=https://stowhouse.example.com
npm publish ./stowhouse-stowhouse-client-$VERSION.tgz --registry $STOWHOUSE/repository/npm-internal/
uv publish --publish-url $STOWHOUSE/repository/pypi-internal/legacy/ --token "$STOWHOUSE_TOKEN" stowhouse_client-$VERSION*
printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- -T stowhouse-client-go_$VERSION.zip \
  $STOWHOUSE/repository/go-internal/github.com/stowhouse/stowhouse/clients/go/@v/v$VERSION.zip
```

They then install like any internal package:

```sh
npm install @stowhouse/stowhouse-client@$VERSION
uv add stowhouse-client==$VERSION
export GONOSUMDB=github.com/stowhouse/stowhouse/clients   # not in the public checksum database
go get github.com/stowhouse/stowhouse/clients/go@v$VERSION
```

- The `GOPROXY` of the Go client lists the hosted repository first
  ([Hosted Go repositories](operations.md#hosted-go-repositories)). Do not take
  the module from a commit of this repository: the generated file is not in it.
- Give the proxies a `dependency-confusion` rule with `hosted_claims: true`, so
  that nobody can publish these names publicly and have them served to you.

Without a registry, npm and uv take the file itself (`npm install
./stowhouse-stowhouse-client-$VERSION.tgz`, `uv add
./stowhouse_client-$VERSION-py3-none-any.whl`).
For Go, unpack the zip and point a `replace` at the directory with the
`go.mod`.

## Use

Each needs the server's URL and a token with the `admin` scope, or `viewer` for
reads ([tokens](operations.md#tokens)). The README in each package has an example:
[Go](../clients/go/README.md), [TypeScript](../clients/typescript/README.md),
[Python](../clients/python/README.md).

- **Use an https URL, and set a timeout.** The clients send the token to
  whatever URL they are given, without a warning for `http://`, and wait for an
  answer without a limit of their own. The READMEs show how to set one.
- **Look at the status.** All three return a refusal as an answer, with the
  API's error: branch on its `code`, not on its text.
- **Changing an object** takes the `ETag` you read it with as `If-Match`.
- **Pages.** Pass the cursor of an answer (`next_offset`, `next_before`,
  `next_after`, `next`) back until there is none, with the same filters and the
  same `sort`.
- **The Python client has no SBOM upload**; its README shows the request.

## Versions

A client has the version of the stowhouse it was released with.

- It works with a server of that version or later: `/api/v1` only grows
  ([ADR 0046](adr/0046-admin-api-contract.md)).
- With an older server, what that server has works. An operation it lacks
  answers 404, and a parameter it does not know may be ignored.
- The names of functions and types follow the generators and may change with
  any release. Pin the version, and expect an upgrade to need edits.
- From v2.0.0 on the Go module needs another path, as every Go module does:
  `github.com/stowhouse/stowhouse/clients/go/v2`. **Maintainers: change it before
  the tag**, in the `module` line of `clients/go/go.mod`, the import in its
  README, the end-to-end test and this page. Without it `make clients` and the
  release stop with an error that says so, before anything is published.

## Build them

```sh
make clients CLIENTS_VERSION=0.12.0   # clients/dist; needs Go, npm, uv and the network
```

They run code from npm, PyPI and the Go module proxy, so a release makes them
in a job that has no credential to publish with. `make release` makes them and
then runs `make release-publish`, which attaches what is in `clients/dist`.

The generators' versions are in the `Makefile` (Go),
`clients/typescript/package-lock.json` and `clients/python/requirements.txt`,
whose first lines say how to renew it. `make e2e` runs the result against a
server, and skips that test when `clients/dist` is missing or was made from
another document.

For another language, generate from the document yourself. The server has it at
`GET /api/v1/openapi.yaml`, for a caller with a token.

## Publishing to the public registries

Maintainers only, and nothing here is set up. None of it can be undone in
practice: a published version cannot be replaced, and others depend on it.

- **npm**: own the `@stowhouse` organisation, then `npm publish --access public`
  the tarball of the release.
- **PyPI**: register the project `stowhouse-client`, then `uv publish` the
  wheel and the source distribution. Trusted publishing from a workflow with
  `id-token: write` needs no stored token.
- **Go**: proxy.golang.org reads repositories, and the generated file is not
  in this one. It takes a commit that has it, tagged
  `clients/go/v<version>`, or a repository for the client with a module path of
  its own.
