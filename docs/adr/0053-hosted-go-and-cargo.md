# 0053 Hosted Go and Cargo repositories

Date: 2026-12-19
Status: Accepted. Amended by ADR 0132 (`cargo search` is served).

## Context

Go and Cargo had proxies only (ADR 0010). ADR 0018 named hosting them as
later work: a team with internal Go modules or crates had to run a second
service, or use `replace` directives and git dependencies that bypass
policy, audit and the blob store.

The two ecosystems differ from npm and PyPI in what a client can do:

- **Go has no publish.** The GOPROXY protocol is read-only, and the go
  command publishes by pushing a tag to a version control host. Anything
  a hosted go repository accepts is stowhouse's own.
- **Go verifies against a checksum database.** A module not in
  `sum.golang.org` fails `go get` unless the client is told not to ask.
- **Cargo has a publish API**: the registry web API beside the sparse
  index, with `cargo publish` and `cargo yank` as its clients.
- **Cargo names registries per dependency** (`registry = "..."`): a
  manifest says where each crate comes from, so a client does not need
  one URL for internal and public crates.

The shared hosted machinery (ADR 0018: versions, files and claims in the
metadata store, deployment policy, quotas, retention, replication,
bundles, GC) is format-neutral. This decision is about the two wire
protocols and what of the shared machinery applies.

## Decision

### Both formats

1. `type: hosted` is valid for `format: go` and `format: cargo`. No new
   configuration key: `hosted.deployment` and `hosted.max_upload_bytes`,
   `policy`, `retention` and `quota` are the ones every hosted repository
   has. No migration: a version is a `hosted_versions` row with its files,
   as for npm.
2. **A publish claims its name** (the module path; the crate name), so a
   proxy's dependency-confusion rule with `hosted_claims` (ADR 0032)
   refuses the public registry's package of that name. This is the answer
   to "the hosted repository has no such version, the client asks the
   proxy next".
3. **Policy runs on reads**, with the publish time here as the version's
   publish time, as for npm and PyPI. A min-age rule on a hosted
   repository therefore refuses reads of a fresh version, not its
   publish. Publish rules and quotas refuse the publish.
4. **No group repositories.** A group is one URL for clients that can
   only be given one. The go command takes a list (`GOPROXY=a,b`: a 404
   or 410 goes on to the next, any other error is final), and cargo names
   the registry per dependency. A group would add metadata merging for
   both formats, and for Go a second way to reach a hosted name through a
   proxy member, for no client that needs it.
   (Groups of both formats were added by [ADR 0154](0154-format-depth.md).)
5. **Promotion** (ADR 0035) covers both formats: a version is its files.
6. **A version is deleted as a version.** The content API's file delete
   answers `versioned_file` for a module zip, a go.mod or a crate, as it
   does for an npm tarball: the index entry and the file go together.
   This widens an existing error code to two more formats (API 1.19.0).
7. Namespace quotas (ADR 0044 as amended) and `retention.order: version`
   are not extended to the two formats; retention by `keep_last`,
   `older_than` and `unused_for` works as for any hosted version.

### Go

8. **Publish is `PUT <module>/@v/<version>.zip`** with the module zip as
   the body, the path case-encoded as the go command encodes it. The URL
   is the one the version's zip is then read at. The body is the format
   `go mod download` stores, so any tool that produces a module zip
   (golang.org/x/mod/zip, which the go command uses) can publish with
   `curl -T`.
9. **The zip is checked as the go command checks one it creates**
   (`zip.CheckZip`: file names, sizes, one module, the 500 MiB limit),
   every entry must be under `<module>@<version>/`, and directory entries
   are refused: the go command hashes every entry for go.sum, but `go mod
   verify` hashes the unpacked files, so a zip with directory entries
   would be accepted by `go get` and then fail verification. The go.mod
   must declare the module path. A zip without a go.mod gets the one the
   go command synthesizes (`module <path>`).
10. **The version must be canonical** (`v1.2.3`, a pre-release or a
    pseudo-version) and valid for the path's major version. `+incompatible`
    versions are refused: they exist for repositories that predate modules.
11. **`.mod` is stored as a second file, `.info` is generated**:
    `{"Version", "Time"}` with the publish time. `@v/list` is the allowed
    versions without pseudo-versions; `@latest` is the highest allowed
    release, else pre-release, else pseudo-version. A version query (a
    branch name) is 404: there is no repository to resolve it in.
12. **No checksum database.** `/sumdb/` under a hosted repository is 404.
    Signing a transparency log for hosted modules would need a signing
    key, a durable tree and its consistency proofs, for content only the
    installation's own clients read. Clients name the hosted module
    prefixes in `GONOSUMDB` (not `GOPRIVATE`, which also sets `GONOPROXY`
    and would send the go command to the version control host). go.sum
    still pins what a client first downloaded, and under
    `disable_redeploy`, the default, a version cannot change. The publish
    answers the `h1:` hashes of the zip and the go.mod, for a pipeline to
    record or compare.
13. `DELETE <module>/@v/<version>.zip` removes the version (delete scope).

### Cargo

14. **The registry is the sparse index plus the web API's publish and
    yank.** `config.json` names the repository as `dl` and `api`, and says
    `auth-required` when the repository is not open to anonymous reads.
    `PUT api/v1/crates/new`, `DELETE .../yank` and `PUT .../unyank` are
    the web API's, with its JSON error body, which cargo prints.
15. **The index line is generated from the publish request** (the web
    API's metadata JSON is not the index schema: `version_req` becomes
    `req`, a renamed dependency's `explicit_name_in_toml` becomes `name`
    with `package`, features that use `dep:` or `?/` go to `features2`
    with `v: 2`). `cksum` is the SHA-256 stowhouse computed of the stored
    file, never a client's claim. `pubtime` is the publish time.
16. **A yank is the version's deprecation mark.** `hosted_versions` has a
    deprecation message (npm deprecate); a yanked crate version stores
    `yanked` there. It is audited as a deprecation. No new column and no
    migration; a bundle and a replica carry it as they carry an npm
    deprecation.
17. **One crate, one spelling.** crates.io treats names that differ in
    case or in `-` and `_` as one crate. The crate file is stored under
    the normalized name, the package is named as first published, and a
    publish under another spelling is 409. Versions that differ only in
    build metadata are one version to cargo, so the second is 409.
18. **The licence is read from the crate's Cargo.toml** at publish and
    stored with the version, for the licence rule and promotion.
19. **Not served:** owners (`cargo owner`), search (`cargo search`) and
    the `cargo login` token page. Who may publish what is a token's scopes
    and paths (ADR 0012); search is the search API and page (ADR 0026).
    `DELETE api/v1/crates/<crate>/<version>` is stowhouse's own (cargo has
    no delete), with the delete scope. *Amended by ADR 0132:* search is
    served; owners and the token page are not.

## Consequences

- Internal Go modules and crates are stored, judged by policy, audited,
  replicated, bundled and garbage-collected like other hosted content.
- A Go publisher needs a step that builds the module zip. The go command
  has none; the operations guide has a recipe.
- Go clients must set `GONOSUMDB` for the hosted prefixes. A client that
  does not gets a clear failure from the go command, not wrong content.
- `cargo publish` waits for the new version to appear in the index. In a
  repository whose own rules refuse fresh versions (min-age), that read
  is refused and cargo exits with an error after a successful upload.
  min-age on a hosted cargo repository is a staging pattern (publish
  there, promote later), not one to publish and immediately consume.
- `cargo publish` reads the index before it uploads: its token needs the
  read and write scopes.
- Two first publishes of one crate under different spellings at the same
  moment can both pass the spelling check, since the check and the write
  are not one transaction. Both versions are then stored under the one
  normalized file path namespace and served under the name that was
  claimed first. Two publishes of the same version cannot both win (the
  store's version key decides, as for every hosted format).
- A crate's index line holds the dependencies and features of its publish
  request, as cargo sent them. They are not compared with the Cargo.toml
  inside the crate file: cargo resolves by the index and builds by the
  manifest, so a publisher with the write scope who sends a request that
  disagrees with the manifest gets a crate that resolves wrongly, in the
  names that token may publish. The checksum is never the client's.
- A hosted go or cargo repository cannot be a group member; clients list
  repositories themselves.
