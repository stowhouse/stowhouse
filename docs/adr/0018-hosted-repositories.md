# 0018 Hosted repositories

Date: 2026-11-24
Status: Accepted. Amends ADR 0014: runtime repositories may also be
hosted (and, ADR 0019, group) repositories, validated by the same code as
the file's.

## Context

A Nexus replacement must store what teams build, not only cache what
public registries serve: internal npm packages, internal Python wheels,
and plain files (release archives, installers, scripts) that Nexus keeps
in "raw" and Artifactory in "generic" repositories. Clients publish with
their own tools (`npm publish`, `uv publish`, twine, curl), so the wire
protocols are fixed by those tools, quirks included.

Hosted content is the only copy. A proxy's cache can be refilled from
upstream; a published wheel cannot. Several replicas may receive a
publish of the same version at the same moment, and a policy rule must
treat an internal package like a public one: a hosted repository is not a
way around the malicious-package or minimum-age rules.

## Decision

- **Types.** `type: hosted` for formats `npm`, `pypi` and the new
  `generic` (hosted and group only, no proxy). Go and Cargo hosted
  repositories are refused by validation with a message saying so. A
  hosted repository has no `upstream` and no `go` block, and an optional
  `hosted:` block: `deployment` and `max_upload_bytes`. Runtime
  repositories may be hosted; they are validated by the code that
  validates the file.
- **Deployment policy.** `deployment` is `disable_redeploy` (default: a
  version or file is published once), `allow_redeploy` (publishing it
  again replaces it) or `read_only` (every publish, delete, dist-tag
  change and deprecation is 405). `max_upload_bytes` (default 512 MiB,
  positive) bounds one file and is enforced while the body streams (413),
  never by buffering it.
- **Storage model.** Bytes go to the blob store (`blob.Store.Put`,
  content-addressed) before any metadata is written. Migration
  `0007_hosted.sql` adds `hosted_versions` (repo, name, version, the
  format's metadata as `jsonb`, npm `deprecated`, created by and at),
  `hosted_files` (repo, repository-relative path, package, version,
  digest, size, content type, SHA-1 and optional SHA-512),
  `hosted_dist_tags` and `hosted_names` (the names npm and PyPI publishes
  have claimed; unpublish and delete keep a claim, only an admin release
  removes it, see ADR 0019). One publish (a version, its files, its tags
  and the name's claim) is one transaction. The redeploy check is inside that transaction, decided
  by row locks and the primary keys, so two replicas racing to publish the
  same new version or file have exactly one winner; the loser gets the
  conflict a client would get from a single replica. A publish to a
  version locks the version's row first, and deleting a file locks it
  before asking whether the version has files left: under READ COMMITTED
  a file being added to a version and the deletion of the version's last
  file are ordered, so the version goes with its last file in the
  deletion's transaction and a file is never left without its version.
  Metadata Postgres `jsonb` would refuse (an escaped NUL, an unpaired
  UTF-16 surrogate) is refused before any store sees it. The in-memory
  store used by tests passes the same conformance suite as Postgres.
- **Orphaned blobs.** A publish that fails after its blob was stored (a
  conflict, a lost race, a crash), and every delete, leaves a blob nothing
  references. Blob garbage collection is M5 work (ADR 0004's content
  addressing makes it safe to run later); until then such blobs only cost
  space.
- **Deleting a repository keeps its content.** Removing a hosted
  repository from the file or deleting it at runtime leaves its rows and
  blobs. A repository created again under the same name serves them
  again. This keeps a delete cheap and reversible (ADR 0017 restores the
  settings, and the content is still there); removing content is done
  explicitly, per version or file.
- **Publish semantics per format** (the format packages document the
  routes):
  - *generic*: `PUT <path>` stores the body (201 new, 200 replaced, 409
    exists without redeploy), `GET`/`HEAD` serve it with its stored
    content type, an ETag of its SHA-256 and `X-Checksum-Sha256`/`-Sha1`
    headers, `DELETE` removes it, `GET <dir>/` lists a directory as
    JSON. A client may declare `X-Checksum-Sha256` (400 on mismatch).
    Paths have no `..`, empty or leading-slash segments and at most 1024
    bytes. Stored files are served with `Content-Security-Policy:
    sandbox`, so an uploaded HTML file cannot run script in the UI's
    origin.
  - *npm*: `PUT /<pkg>` with the packument and its base64 attachment
    publishes one version, checked against `dist.shasum` and
    `dist.integrity`; versions are canonical SemVer of at most 256 bytes
    (node-semver's limit); without dist-tags the first version becomes
    `latest`. A version that exists is refused with npm's own 403 ("cannot
    publish over the previously published versions"). Dist-tags,
    deprecation (a packument `PUT` without attachments) and unpublish (the
    npm CLI's packument rewrite and tarball `DELETE`, or a whole-package
    `DELETE`) work as against the public registry. The packument's `_rev`
    is `1-` and a hash of the stored package, so every replica computes the
    same value and a write carrying a stale `_rev` is 409. Only versions
    the client could see are unpublished: a version the policy hides is
    never removed because the client's rewritten packument left it out.
  - *PyPI*: the legacy upload API (`POST /` or `/legacy/`, multipart, one
    file per request, as twine and `uv publish` send it). `sha256_digest`
    is required and checked before anything is stored. The version must
    be PEP 440 (400 otherwise) and the file name, at most 255 bytes, a
    distribution of the form's project and version: its name part
    normalizes to the project and its version part canonicalizes to the
    form's (an sdist "foo-bar-1.0.tar.gz" is never version "bar-1.0" of
    "foo"). Each file of a release is added to the version in its own
    request. A release is keyed by its canonical version (packaging's
    `canonicalize_version`: PEP 440 normalized, trailing `.0` release
    segments dropped), so "1.0" and "1.0.0" are one release, as pip sees
    them, and holds one sdist (whatever its archive format) and one wheel
    per build and compatibility tag set, compared without regard to case:
    without `allow_redeploy` a second spelling of a file it has
    ("ACME-1.0.tar.gz" beside "acme-1.0.tar.gz", "acme-1.0.zip" or
    "acme-1.0.0.tar.gz") is 409, checked before the upload and again in the
    publish transaction; with it, the new file replaces the old one, whose
    removal is audited. Files keep the path
    `<normalized project>/<version as the file name spells it>/<file
    name>`, which is also their URL below `/files/`; policy coordinates
    carry the file name's PEP 440 normalized version, as for a proxy.
    The simple index (PEP 503 HTML and PEP 691 JSON) is built in the
    shape the proxy scans, so policy and the renderers are shared.
    Deleting a release's last file removes the release with it.
- **PyPI streaming order.** twine and uv send the file as the last part,
  after every field, so it streams straight into the blob store after the
  fields are checked and the request authorized: a wheel is never held in
  memory or on local disk. A `content` part that arrives before every
  field it is checked against (`:action`, `protocol_version`, `name`,
  `version`, `filetype`, `sha256_digest`) is 400, naming the missing
  field: spooling it until the fields arrive would let any client that
  can authenticate make the server write up to `max_upload_bytes` to
  disk before learning whether it may write the project. (distutils'
  `upload`, which sent the file first, is long gone.) Fields are bounded
  (1 MiB each, 4 MiB together, 1000 parts).
- **npm streaming.** npm sends the tarball inline, base64 in the
  packument's `_attachments.<file>.data`. The body is read through a
  filter that lexes just enough JSON to find that string and streams its
  contents, decoded, into the blob store as they arrive, while the
  decoder checks the rest of the document and sees the string as `""`;
  the declared `dist.shasum` and `dist.integrity` are checked once the
  document is read (400 on mismatch, the stored blob left for blob GC).
  Memory per publish is therefore bounded by the document without the
  tarball (at most 32 MiB of manifest, readme and packument) plus a few
  read buffers, whatever `max_upload_bytes` is; decoding the body whole
  would hold about five times the tarball at its peak. The tarball of a
  principal that may not write the package (one that may only delete,
  whose PUT may be an unpublish) is read and dropped, never stored.
- **Policy applies to hosted content.** Rules a hosted repository names
  run on every read as on a proxy: refused versions vanish from metadata
  and their files are 403. An upload's publish time is its upload time,
  so a `min-age` rule delays a fresh internal version as it would a public
  one. A generic file has no version for rules to judge, so generic
  repositories may not name `osv-malicious` and serve without evaluation.
- **Write does not imply read.** The scopes are independent (ADR 0020).
  npm reads the packument before it publishes, deprecates or unpublishes,
  so an npm publishing token needs `[read, write]`; a generic or PyPI
  upload needs only `write`. This keeps a write-only drop box possible.
- **Content API.** The admin API lists a hosted repository's packages,
  versions and files and deletes a version or file
  (`/api/v1/hosted/{repo}/...`, admins only for deletes), whatever the
  policy says about it: npm cannot unpublish a version its policy hides,
  and PyPI clients cannot delete at all. A scoped npm name is one path
  segment, its `/` sent as `%2F`. An npm tarball is deleted with its
  version, never alone, so metadata never names a missing file.
- **Observability.** Every publish, overwrite, delete (including a file a
  redeploy superseded), dist-tag change, deprecation and refused write is
  an audit event with the principal, coordinates, path and digest. A
  write refused by the authentication guard before the body is read (a
  token that may not write or delete in the repository at all, ADR 0020)
  is logged and counted as an authentication failure, as a proxy's
  refusals are: no package is known yet to audit it under. `stowhouse_hosted_uploads_total{repo,
  format,result}` and `stowhouse_hosted_upload_bytes_total{repo}` count
  uploads.

## Consequences

- Teams publish internal npm, PyPI and generic artifacts with their usual
  tools, to any replica, and two CI jobs publishing the same version
  cannot both win.
- Hosted content must be backed up: the Postgres database and the blob
  store together. Either alone is not enough, and a filesystem blob store
  without a persistent volume loses it.
- Until blob GC exists, deleted and failed uploads use blob store space.
- A deleted and re-created hosted repository serves its old content, which
  is surprising if the name is reused for something else; use a new name.
- Go and Cargo hosting, OCI, Maven and retention policies are later work.
  (Go and Cargo hosting: ADR 0053.)

## Amendment: whole folders of a generic repository (#390, 2026-12-24)

A generic repository served and deleted single files and listed one level, so
a client had to walk a folder itself to fetch or remove it. A directory URL now
takes two parameters:

- **`GET <dir>/?archive=zip|tar`** streams the folder as one archive.
- **`GET <dir>/?recursive=1`** lists every file below it, a page at a time
  (`limit`, 1 to 1000, which is the default, and `after`; `next_after` in the
  answer, as in the admin API).
- **`DELETE <dir>/?recursive=1`** deletes every file below it.

Without them nothing changes; a `DELETE` of a directory stays refused. Any
other value, any other parameter beside them (`dry_run=1`, which would otherwise
be ignored), a parameter given twice, a combination that means nothing
(`limit` on a delete) and either parameter on a file's path are 400. A mistake
in a delete must not pass for another delete.

**Refused whole, never short.** An archive that leaves out files the caller may
not read looks complete, and a note inside it is read by nobody. So a folder in
which the caller can see some files, but not read all, is 403 before the first
byte. A delete works the same way with the delete scope. This tells the caller
that something hidden is there, though not what; a folder in which it can see
nothing is 404, as its listing is. The recursive listing shows only what the
caller may read, as the listing of one level does.

**Checks per file are those of its own `GET`.** For a generic file that is the
read authorization: no policy rule judges it (above). Each file sent whole
is a `serve` audit event and a download. The handler waits for the audit rows
every 500 files, because the recorder's queue is shared and drops what does not
fit.

**Limits, checked before anything is sent or deleted:** 10,000 files and 10 GiB
of content per archive, 10,000 files per delete; more is 400. They are
constants, not configuration: they bound a request, and a larger folder is
taken by its subfolders.

**The archive.** Files are read from the blob store as they are sent; only their
list is in memory. Names start with the folder's own name, so an archive
extracts into one directory. Order is by path, the mode 0644, the time the
upload's. Paths are checked again before they become names, and a folder that
holds a file `a` and files below `a/` is 400, since no file system can. Nothing
is compressed: most stored files are already, and it costs CPU per request.
Zip members are "deflated" at level 0, because a streaming reader such as
Java's `ZipInputStream` cannot find the end of a stored member whose size
comes after it. A tar ends in nothing a reader insists on, so one cut between
two files could pass for whole behind a proxy that speaks HTTP/1.0; its length
is computed first and sent as `Content-Length`. A failure while streaming aborts
the connection. There is no `ETag` and no range. `HEAD` makes the same checks
and sends the same headers.

**The delete** is one deletion per file, as clients would send: its own
transaction, audit event, webhook event and search entry; claims stay. One
transaction for all would lock thousands of rows and need a second
implementation of the deletion in the store. So it can stop halfway, on a store
failure (500) or when the client goes away. What is deleted stays deleted, the
answer says how many files that is, and the same request deletes the rest. A
file published during the delete is kept.

**The root is not deleted** (400), whoever asks. `"$REPO/$DIR?recursive=1"`
with an empty `DIR` is a likelier cause than intent, and the folders in the root
can be deleted by name. Its archive and its recursive listing are served.

**Proxies and groups.** A proxy knows what it has cached, not what its upstream
has, so a recursive listing is 404, as every listing of it, and an archive 400.
A group merges its hosted members' recursive listings, as it does those of one
level. It serves no archives: it could serve files of a proxy member that the
archive would lack. A recursive delete goes to `writable_member`, as every
write, which authorizes it against itself and deletes its own files only.

During a rolling upgrade a replica of the previous release ignores the
parameters on a `GET` and answers the listing of one level, and refuses the
`DELETE`.
