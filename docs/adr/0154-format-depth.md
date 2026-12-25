# 0154 Format depth

Date: 2026-12-25
Status: Accepted. Amends ADR 0053 (decision 4: Go and Cargo groups) and
ADR 0073 (decision 19: symbol packages). Uses the group machinery of ADR
0019 and 0067 and the hosted store of ADR 0018.

## Context

Several formats stopped short of what a team that moves to stowhouse from
Nexus or Artifactory uses every day. Each gap below was first looked for in
the source: where the thing was there already, it is named as verified with
the test that proves it, and nothing was changed. No decision here adds a
configuration key, an admin API route, a migration or a dependency.

## Decision

### 1. Go group repositories

ADR 0053 left groups out because `GOPROXY` takes a list. A list is the
client's to get right, on every laptop and runner, and the dependency
confusion defence (a hosted name closes the proxies) only holds when the
server does the merge. So a go group is now allowed, with hosted, proxy and
group members.

- `@v/list` is every member's list merged: hosted members first, a hosted
  member that has or claims the module, or an `exclusive` pattern, closes the
  proxies; a version an earlier member refuses is dropped from later members
  (the internal refused-versions header, set only for a group's own
  requests). The result has no duplicates and is sorted by semantic version.
  The go command sorts itself, so the order is for people and for a stable
  ETag.
- `.info`, `.mod` and `.zip` are served by the first member that lists the
  version, found by its `@v/list`. A proxy that would serve a version it
  does not list (a pseudo-version) is therefore not reached for it through a
  group: a pseudo-version resolves only from a member that lists it. This is
  stricter than a lone proxy and keeps one rule: what the list shows is what
  can be fetched.
- `@latest` is the highest release of the merged list (the highest
  prerelease when there is none), answered by that version's `.info`. Only
  when no member lists anything are the members' own `@latest` asked, and
  the newest by version taken. A group does not reproduce a proxy's
  retraction handling; the go command applies retractions itself from the
  go.mod.
- **Checksum database.** `/sumdb/<name>/...` goes to the first proxy member
  that answers, as a lone proxy passes it through, so public modules stay
  verified against sum.golang.org with the group as `GOPROXY` and no
  `GONOSUMDB`. Hosted modules are in no checksum database (ADR 0053), and
  stowhouse does not run one: a signed transparency log is a product of its
  own, and a log only this server signs proves nothing the TLS connection
  and the stored digest do not. Clients set `GONOSUMDB` (or `GOPRIVATE`) to
  the hosted module prefixes; the "set me up" snippet for a go group says
  so. Without it the go command fails closed, which the real-client test
  asserts.
- Writes (`PUT`, `DELETE`) go to the writable member, authorized against it.

### 2. Cargo group repositories

A cargo group serves one sparse index. `config.json` is the group's own
(`dl` and `api` below the group, `auth-required` as a hosted registry sets
it). An index file is the members' entries merged line by line, hosted
first, the first member's line winning for a version, refused versions
dropped as above. A download goes to the first member whose index lists the
version. `cargo publish` and `cargo yank` go to the writable member;
`cargo search` is answered by the first member that has a search API,
hosted members first; a sparse proxy has none.

A hosted member closes the proxies for a crate name it holds. The signal is
exact for names as published: a hosted registry stores a crate under its
published spelling and the claim check uses that, so a crate published as
`Acme_Lib` asked for as `acme-lib` is found by the index path (cargo
lowercases it) but an upstream crate that differs only in `-` versus `_` is
a different index file and is not closed by it. `exclusive` patterns are
the tool for reserving a prefix.

### 3. Terraform: verified, one thing deliberately not built

Present since ADR 0097 and unchanged: provider registry proxy and hosted,
the provider network mirror protocol, the hosted module registry
(`X-Terraform-Get`), and groups (`TestGroup`, `TestHostedModules`,
`TestProxy` in `internal/format/terraform`; `TestTerraformRegistry` and
`TestTerraformProvider` with the real client in `test/e2e`).

A **module registry proxy** is still not built, for ADR 0097's reasons: a
registry answers a module download with a pointer to a source, most often a
git URL, and states no checksum; caching it means cloning arbitrary
repositories at arbitrary refs with nothing to verify the result against.
A module request to a proxy stays a 404 that says so.

### 4. NuGet symbol packages

`dotnet nuget push` sends `<id>.<version>.snupkg` beside a package when the
service index names a `SymbolPackagePublish/4.9.0` resource, and ADR 0073
refused them. A hosted repository now names `api/v2/symbolpackage` and
takes the `.snupkg` there:

- only for a version that is stored (404 otherwise: the package goes
  first), with `write` on the id, under the repository's deployment policy
  and quota, read as a package is (a zip whose nuspec names the id and
  version and says `packageType` `SymbolsPackage`);
- stored as a file of the version, so it is deleted, promoted, replicated
  and trashed with it, and can be deleted alone (`DELETE` of its path, the
  UI, the admin API);
- served at `v3/flatcontainer/<id>/<version>/<id>.<version>.snupkg`, judged
  by policy as its package is. A group forwards the push and serves the
  file.

**No symbol server.** The `symsrv`/SSQP lookup (by PDB id and age) that
debuggers use needs an index of every PDB inside every symbol package. It
is not small, so it waits; the symbols are kept and can be fetched.

The hosted v3 resources asked about were present: `PackagePublish/2.0.0`,
`DELETE` to unlist and `POST` to relist (`TestHosted*` in
`internal/format/nuget`).

### 5. Hosted PyPI: yank, core metadata

**Yank (PEP 592).** PEP 592 defines the mark and what installers do with it,
not how a release is yanked, and twine and uv have no command for it. Here
it is `POST /repository/<name>/yank/<project>/<version>` with an optional
`reason`, and `DELETE` of the same path to take it back; and a button on
the package's page.

- It lives below the repository, not in the admin API: a group forwards it
  to its writable member, a token's path patterns hold, and no API schema
  changes. The UI calls the same store operation through the admin service.
- A yank needs the `delete` scope and its undoing `write`, as NuGet's
  unlist and relist do: yanking takes a release away from resolvers.
- The mark is stored in the version's deprecation field (`yanked` or
  `yanked: <reason>`), which cargo's yank and NuGet's unlisting already use,
  so replication, bundles and promotion carry it with no new column. A mark
  some other writer left there reads as the reason.
- The reason is one line, at most 512 bytes of UTF-8, no control
  characters: it is written into every file's entry in HTML and JSON and
  printed by installers.
- The latest-version API does not look at the mark for PyPI yet; changing
  it would change its documented contract and is left for its own change.

**Core metadata (PEP 658/714).** A stored wheel's `METADATA` is served at
`<file>.metadata`, read out of the wheel when asked, and the page says so
for each wheel that has one. Which wheels do is remembered in memory by
digest, because pip fails on a metadata file that is advertised and
missing, and reading every wheel's directory for every page would be a blob
read per file. The page states `true`, not a hash: the bytes come from a
blob whose own digest is already checked. sdists have none.

`upload-time`, `size` and `versions` (PEP 700) and `data-yanked` rendering
were present.

### 6. npm: verified

`npm deprecate`, `npm dist-tag add`, `rm` and `ls`, and `npm unpublish` of
one version were all present. `TestHostedNPM` in `test/e2e` drives them
with the real client; it gained `dist-tag rm`, which it did not cover.

### 7. Maven: verified

- Unique snapshot cleanup: `keep_snapshot_builds` in a retention block
  (ADR 0040, as amended by ADR 0049) keeps the newest N complete timestamped builds of each SNAPSHOT version
  (`TestSnapshotBuilds*` in `internal/retention`).
- `maven-metadata.xml` is generated from what is stored at each read (ADR
  0049), so there is nothing to regenerate after a delete;
  `TestHostedMetadataFollowsDelete` now proves it through a delete.
- Checksum policy: a client's `.sha1`, `.md5`, `.sha256` or `.sha512` that
  does not match the stored file is refused with 400
  (`TestHostedChecksumUploads`). The file itself stays. Maven treats a
  failed checksum upload as a warning, so removing the file would be the
  stricter policy; it would also let a writer delete a release from a
  repository that forbids redeploys by sending a wrong checksum, and the
  existing test asserts that a checksum request never changes the file.
  Not changed.
- Redeploy policy per repository: `hosted.deployment` (ADR 0018), with
  SNAPSHOT files always replaceable (`TestHostedRedeploy`,
  `TestHostedSnapshot`).

### 8. Helm: verified

A classic hosted chart repository takes and serves `.prov` files
(`TestHostedProvenance`) and ChartMuseum's `POST /api/charts`
(`TestChartMuseumPush`), since ADR 0067.

## Consequences

- `config.Validate` accepts `type: group` for `go` and `cargo`; the web
  UI's create form and the client snippets offer them.
- A NuGet service index of a hosted repository has one more resource.
  Clients that pushed with `--no-symbols` keep working.
- A hosted PyPI page may carry `core-metadata` and `yanked` members it
  never did. Both are optional in PEP 691 and clients that predate them
  ignore them.
- Not tested with the real client here, because it is not installed:
  `dotnet` (symbol push is covered by protocol tests) and `terraform`.
