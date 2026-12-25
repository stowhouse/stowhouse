# 0153. Ansible Galaxy collection repositories

Date: 2026-12-25
Status: Accepted

## Context

`ansible-galaxy collection install` resolves and downloads collections from a
Galaxy server, and `ansible-galaxy collection publish` uploads to one. An
enterprise that runs playbooks from a build takes those collections from
galaxy.ansible.com at run time: nothing caches them, judges their age or
licence, or keeps a public collection from taking the name of an internal one.
Artifactory has an Ansible package type; Nexus has none. Pulp, which Galaxy NG
and Automation Hub are built on, is the reference implementation of the
protocol.

The protocol is the Galaxy v3 API. The client reads the server's root (the
configured URL, then `<url>/api/`) for `available_versions`, joins the path of
`v3` to it, and then reads `collections/<namespace>/<name>/`,
`.../versions/` in pages that link to the next, and
`.../versions/<version>/`, which states the `download_url`, the tarball's
`artifact.sha256`, `metadata.dependencies`, `requires_ansible` and
`signatures`. It publishes with a multipart POST to `artifacts/collections/`
and polls the import task the answer names until it has `finished_at`. Its
credential is `Authorization: Token <token>`. galaxy.ansible.com answers the
v3 paths with a redirect to
`/api/v3/plugin/ansible/content/published/collections/index/...`.

## Decision

1. **`format: ansible`** has proxy, hosted and group repositories. Coordinates
   are `ansible:<namespace>.<name>@<version>`, the name as a `requirements.yml`
   spells it. A namespace and a name are `[a-z][a-z0-9_]*` of at most 64
   bytes; a version is a semantic version without build metadata, which
   Galaxy does not accept either. Anything else is 404 before a rule, the
   upstream or the store is asked.

2. **Every repository serves the same paths**, the short ones:
   `/` and `/api/` (the root, `{"available_versions": {"v3": ...}}`),
   `api/v3/collections/<ns>/<name>/`, `.../versions/` (`limit`, `offset`,
   `links` as absolute URLs, `data` and `meta.count`),
   `.../versions/<version>/` and `download/<ns>-<name>-<version>.tar.gz`.
   The client is configured with the repository's URL and never sees the
   upstream's paths.

3. **A proxy writes its documents anew.** It discovers the upstream's v3 path
   from its root (`/api/`, then `/`), reads every page of a collection's
   versions (at most 200 pages, following `links.next` on the upstream's
   origin only, as the upstream client does for every document), and reads a
   version's document when the client asks for it. Nothing of the upstream's
   JSON is passed through: the proxy copies the fields the client reads,
   bounded in number and size, and writes `href`, `links` and `download_url`
   into the repository. The default upstream is `https://galaxy.ansible.com`;
   an Automation Hub or another Galaxy NG is a URL.

4. **A tarball is served only as the upstream stated it.** The version's
   document must state a SHA-256 of 64 hex digits; the tarball is fetched from
   its `download_url`, on the upstream's origin or a host in
   `upstream.artifact_hosts`, and checked against it. A mismatch is audited as
   a denial by the built-in rule `ansible:integrity`, answered 502, and
   nothing is cached. Redirects of an artifact follow the rules of every proxy
   (ADR 0006).

5. **Policy.** The list of versions is judged at the metadata stage with what
   it states, the name, the version and `created_at`; a refused version is
   left out, so the client resolves among the others. The licence is in the
   version's document only (`metadata.license`, a list), so the document and
   the download are judged with it, and a refusal there is 403 with the
   reason in the `errors` the client prints. Package lists and
   `group.exclusive` match `namespace.name`, in lowercase; versions compare as
   semantic versions. OSV has no ecosystem for collections, so validation
   refuses an OSV rule on these repositories. The package URL specification
   has no `ansible` type: SBOMs and VEX documents name a collection by the
   generic rules, not by a `pkg:ansible/` URL.

6. **A hosted repository takes what `ansible-galaxy collection publish`
   sends**: the multipart form with `sha256` and `file`. The collection and
   version come from the file's name, `<ns>-<name>-<version>.tar.gz`, as
   `ansible-galaxy collection build` writes it, so the upload is authorized
   and its size checked before it is read; the stored bytes are checked
   against the stated SHA-256 when one is stated; `MANIFEST.json` is read from
   the tarball (4 MiB at most, within the first GiB unpacked) and must name
   the same collection and version. What is stored with the version is the
   manifest's `collection_info`, and `requires_ansible` from
   `meta/runtime.yml`. A `PUT` of the tarball to its `download/` path does the
   same for a script. The publish is judged as every hosted publish is (ADR
   0019), with the manifest's licences.

7. **The import task is answered, not run.** A publish is complete when its
   request is answered, so the task URL is
   `api/v3/imports/collections/<ns>-<name>-<version>/` and reading it says
   `completed` with a `finished_at` as long as the version exists. No task is
   stored. Galaxy's importer (ansible-lint, documentation extraction) is not
   run.

8. **`Authorization: Token <token>`** is read as the request's stowhouse
   token by a wrapper of this format's handlers alone (`ansible.TokenAuth`),
   which rewrites a well-formed value to the Bearer form before the guard.
   Bearer and Basic work as everywhere. The shared authenticator is unchanged:
   a `Token` scheme on another format stays malformed.

9. **A group** serves a collection whole from one member: the first that has
   it, hosted members first, with name claims and `exclusive` (ADR 0018). The
   member's documents are served with their links moved to the group. A
   publish goes to `writable_member`.

10. **Registered with** promotion (hosted to hosted, and out of a proxy's
    cache), bundle export and import, replication, the evaluation API, the
    licence report, search, the web UI (create, browse, upload, client setup)
    and the migration tool (an Artifactory `ansible` repository: definitions,
    and tarballs named `<ns>-<name>-<version>.tar.gz`).

No new dependency, no migration, no new configuration key beyond the value
`ansible` of `format`.

## Alternatives

- **Pass the upstream's documents through with URLs rewritten.** Less code,
  and every field Galaxy adds would reach the client. But the documents would
  carry hrefs to the upstream, and a field the client starts trusting would be
  trusted unseen. The proxy writes what it understands.
- **Serve the upstream's long paths too.** No client needs them: it follows
  `available_versions`.
- **Accept the `Token` scheme in the shared authenticator.** It would change
  what every format accepts for one client's sake.
- **Store import tasks.** They would need a table, cleanup and replication to
  say what the publish request already said.

## Consequences

- A playbook's collections install through one URL with a stowhouse token,
  cached, judged and audited; `ansible-galaxy collection publish` and
  `verify` work against a hosted repository or a group.
- The first request for a collection with many versions reads every page of
  its list from the upstream.
- A collection whose upstream states no SHA-256 is not served.
- `upstream.artifact_hosts` defaults, for galaxy.ansible.com only, to the
  bucket host its downloads redirected to when this was written. The build
  environment could not reach Galaxy, so the host was not confirmed there: a
  proxy that answers 502 "host not allowed" for downloads names the host to
  add.

## Not built

- **Roles** (`ansible-galaxy role install`, the v1 API): roles are git
  repositories Galaxy only indexes. A request for `api/v1/` is 404.
- **Signatures**: a proxy passes on the detached signatures the upstream
  states (16 at most); it does not verify them, and a hosted repository
  stores none. `ansible-galaxy collection install --keyring` therefore works
  through a proxy and has nothing to check on a hosted repository.
- **Search and listing of all collections** (`api/v3/collections/` without a
  name), namespaces, deprecation, and the `docs-blob`.
- **Content inspection** (ADR 0140) of what a collection contains.
- A publish through a group answers with the task URL of the writable member,
  which the same token reads.

## Tests

`internal/format/ansible`: the root, paging, caching and serving with the
upstream down, a tampered tarball, a document without or with a malformed
digest, a download URL on another host, policy facts at each stage, upstream
patterns, path parsing (with a fuzz target); a publish as the client sends
it, refused for a wrong digest, a wrong file name, a manifest of another
collection, a truncated or oversized tarball, a reader's or a scoped token,
a second publish; the task; a group's order, claims and exclusive names; the
`Token` header. `test/e2e/ansible_test.go` runs `ansible-galaxy` of
ansible-core 2.22.1, installed with uv into a venv: install with a dependency
through a proxy of a fake Galaxy with the redirecting paths, refusals,
`collection init`, `build`, `publish` to the hosted repository through the
group, install and `verify` through the group. It is skipped without uv or
PyPI and fails instead under `STOWHOUSE_REQUIRE_ANSIBLE=1`.
