# 0152. Hex package repositories

Date: 2026-12-25
Status: Accepted

## Context

Elixir, Erlang and Gleam builds take their dependencies from hex.pm with
`mix`, `rebar3` and `gleam`. Nothing between the build and hex.pm caches
them, judges their age or licence, or keeps a public package from taking the
name of an internal one. Artifactory has the format; Nexus does not.

A Hex repository is static files, described in
[hexpm/specifications](https://github.com/hexpm/specifications):

- `/names`, `/versions` and `/packages/<name>`: registry resources. Each is
  gzip of a protobuf message `Signed{payload, signature}`, the signature RSA
  PKCS#1 v1.5 over SHA-512 of the payload bytes. The payload of
  `/packages/<name>` lists the package's releases: version, inner and outer
  checksum, dependencies, retirement, and since 2025 `published_at` and
  security advisories. Every payload states the `repository` it belongs to.
- `/tarballs/<name>-<version>.tar`: an outer tar of `VERSION`, `CHECKSUM`,
  `metadata.config` (Erlang terms: name, version, licenses, requirements)
  and `contents.tar.gz`. The inner checksum is SHA-256 of `VERSION`,
  `metadata.config` and `contents.tar.gz`; the outer one of the whole file.
- `/public_key`: the PEM public key.

A client is configured with a repository's name, URL and public key. It
verifies the signature of every registry resource, that the payload's
`repository` is the configured name, and a tarball's outer checksum against
the registry. hex.pm has since added a second scheme (`signatures`, ECDSA
keys certified by a root key, key lists at `/keys/` and a freshness header)
and keeps the RSA `signature` for clients configured before it.

Publishing is a separate HTTP API: `POST /packages/<name>/releases` with the
tarball as body, the API key as the whole `Authorization` header, and
answers in Erlang's external term format when asked for
`application/vnd.hex+erlang`.

The consequence for a proxy is the reason for this ADR: a registry resource
cannot be filtered and passed on with the upstream's signature. A proxy that
leaves out a release has to sign what it serves itself.

## Decision

`format: hex` is a format for proxy, hosted and group repositories.
Coordinates are `hex:<name>@<version>`; a name is lowercase letters, digits
and `_`, a version Semantic Versioning with three numbers. OSV ecosystem
`Hex`, purl `pkg:hex/<name>@<version>`.

**Every hex repository signs.** Each has an RSA key (`hex.signing_key_env`,
or `hex.signing_key` naming a key of `signing_keys`, ADR 0111, kind `rsa`),
serves its public key at `public_key`, writes its own name into the
`repository` field and signs every resource. A client adds the repository
under its stowhouse name with that key. The key infrastructure is the one of
apk repositories (`internal/apksign`), with two additions for SHA-512.

**Proxy.** The default upstream is `https://repo.hex.pm`, verified with
hex.pm's RSA key, which is built in (compared byte for byte with the one in
hex_core). `hex.keys` and `hex.key_files` replace it and are required for
any other upstream. For each request the proxy fetches the resource, and
before reading anything of the payload verifies the `signature` field with
those keys. A resource that fails, or whose payload names another package
than the one asked (a replay of another package's signed resource), is
answered 502, audited as a denial by `hex:integrity`, and dropped from the
cache. There is no setting that accepts an unsigned resource.

Releases are judged at the metadata stage; `min-age` counts from
`published_at`, or from first sight for a release without one. Kept releases
are passed on byte for byte (dependencies, retirement, advisories), under
the proxy's name and signature. A package whose releases are all refused is
served with none, so a group does not take it from a later member.
`/names` and `/versions` drop what `upstream.include` and `exclude` keep
out and are not judged by version rules: clients resolve from
`/packages/<name>`.

A tarball is fetched only for a release in the verified registry, must have
the outer checksum stated there (SHA-256 of the file), and its files the
inner checksum; its `metadata.config` must name the release. Licences come
from `metadata.config`, read lazily when a licence rule asks (as for cargo).

**Hosted.** Below `api/`: `POST packages/<name>/releases` (optionally below
`repos/<any>/`), `GET packages/<name>`, `GET packages/<name>/releases/<v>`,
`DELETE` of a release, `POST` and `DELETE` of `.../retire`, and
`GET users/me`. The API key is a stowhouse token; a wrapper turns a
scheme-less `Authorization` header that has the shape of a token into a
bearer credential. Answers are Erlang terms or JSON by `Accept`. A tarball
is also taken by `PUT tarballs/<name>-<version>.tar`, which is what the
browser upload and a migration use. An upload must be a version 3 tarball
with exactly the four files, a `CHECKSUM` that is the inner checksum, and a
`metadata.config` that names the release; the term parser reads data only
(tuples, lists, binaries, strings, atoms, numbers) with bounds on depth and
size. Documentation tarballs are not stored. Retirement is stored in the
version's deprecation field and is advice: a retired release is still
served. The registry is written from the stored versions on each request.
A requirement on repository `hexpm` or on the repository itself is written
without a repository, so that a dependency resolves where the package came
from, which for a client of a group is the group.

**Group.** One repository to a client, with its own key and name. A package
comes from the first member that answers for it, hosted members first; a
name claimed by a hosted member or in `group.exclusive` never comes from a
proxy. The member's payload is re-signed under the group's name. Writes go
to the writable member.

The protobuf messages are read and written by hand with
`google.golang.org/protobuf/encoding/protowire`, already a dependency: no
generated code and no new dependency. Erlang's external term format is a
small encoder and a bounded decoder for maps, binaries, integers, atoms and
lists.

New configuration: `repositories[].hex.{keys, key_files, signing_key_env,
signing_key}`. No migration.

## Consequences

- A client trusts stowhouse's key, not hex.pm's, for everything it reads
  through a repository. That is inherent in filtering a signed registry and
  is the same trade apk repositories make with `filter_index`.
- Only the RSA `signature` is verified and written. The root-key scheme
  (`signatures`, `/keys/`, the freshness header) is neither checked nor
  served. If hex.pm stops writing the RSA signature, a proxy of it fails
  closed until this is extended. An upstream, or someone in its place, can
  replay an older signed resource of the same package: the proxy does not
  detect a rollback (a client of hex.pm with the RSA key alone does not
  either).
- A repository has one signing key: a hex client holds one public key for
  it, so there is no period with two signatures. Changing the key means
  giving every client the new one.
- A repository name is what clients configure. Renaming a repository
  invalidates their configuration. A client that keeps the built-in name
  `hexpm` for a differently named repository must set
  `HEX_NO_VERIFY_REPO_ORIGIN=1`.
- Each registry request verifies an RSA signature and signs once; signed
  results are cached by content.
- Not done: documentation tarballs, package owners, API keys, `POST
  /publish`, OAuth device flow, the installs CSV for `mix local.hex`,
  `/names` and `/versions` filtered by version rules, promotion of a
  retirement from a proxy.
- Not verified here: neither `mix` nor repo.hex.pm was reachable where this
  was built. The protocol was implemented from the specifications and
  hex_core's sources and is tested against a stand-in that signs as hex.pm
  does. `TestExitHexWithMix` runs `mix hex.repo add` and `mix deps.get` when
  `mix` is installed and fails without it under `STOWHOUSE_REQUIRE_MIX=1`;
  it has never run. `mix hex.publish` against the API has not been run
  either.

## Alternatives considered

- **Pass the upstream's resources through unfiltered**, as apk can with
  `filter_index: false`, and refuse only at the tarball. The client would
  resolve to releases it then cannot fetch, and a group could not present
  hosted and public packages as one repository, since each resource states
  one repository and has one signature. Rejected.
- **Verify the root-key signatures too.** It adds ECDSA verification, two
  key lists with expiry and a freshness check. It is the right next step
  for rollback protection; left out to keep the first version to what a
  client with the RSA key verifies.
- **Generated protobuf code** (`protoc-gen-go`). Five small messages; the
  generator would be a build step and the proxy has to keep unknown fields
  byte for byte anyway, which reading by field does directly.
- **A full Erlang term library.** The upload path needs to read one file
  format written by build tools; a parser that cannot represent functions,
  references or pids has nothing to deserialize unsafely.
