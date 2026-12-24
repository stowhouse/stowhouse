---
type: concept
title: Hosted and group repositories
description: How stowhouse stores what teams publish (hosted npm, PyPI and generic repositories with a deployment policy, streaming uploads, race-safe publish transactions and policy on hosted content) and serves internal and public packages behind one URL (group repositories with ordered members, merged metadata, exclusive hosted names and claims against dependency confusion, a writable member and bounded merge memory).
tags: [hosted-repositories, group-repositories, npm-publish, pypi-upload, generic, dependency-confusion, merge]
generated: { by: "claude-code", at: "2026-12-06T03:02:30.900Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-1d439c5db8ad15b672667b65
    resource: repo://docs/adr/0018-hosted-repositories.md
  - id: openwiki-source-d4b2b66902533098af85b3c8
    resource: repo://docs/adr/0019-group-repositories.md
  - id: openwiki-source-a8910515ddd14810ad43f5c1
    resource: repo://internal/config/config.go
  - id: openwiki-source-23ba4eea67457f4b5ef4dae2
    resource: repo://internal/config/validate.go
  - id: openwiki-source-354b0ac2e04f53e8e35aaf21
    resource: repo://internal/format/npm/hosted_attachment.go
  - id: openwiki-source-37259dcf3abaa68642b44946
    resource: repo://internal/format/pypi/upload.go
  - id: openwiki-source-f3921e8aaaba4c80a3c91e09
    resource: repo://internal/group/group.go
  - id: openwiki-source-e27f7becaff01e793af9da78
    resource: repo://internal/hosted/hosted.go
---

# Hosted and group repositories

Both arrived in M3 (ADR 0018, ADR 0019) and may be defined in the file or
created at runtime. A repository's `type` is `proxy`, `hosted` or `group`
(`internal/config`).

## Hosted repositories

`type: hosted` for formats `npm`, `pypi`, `maven`, `generic`, `oci`, `apt` and `rpm` (generic exists only as
hosted and group). Go and Cargo hosting is refused by validation. Groups exist for `npm`, `pypi`, `maven`, `generic` and `oci`; apt and rpm have no groups yet. Shared
plumbing is in `internal/hosted` (including the helpers apt and rpm share: serving and deleting files, the last delete's time, dropping an emptied version, writing generated documents and gzip); protocol code in `internal/format/npm`
(`hosted*.go`), `internal/format/pypi` (`upload.go`, `hosted.go`) and
`internal/format/generic`. How apt, rpm and Maven hosting differ (generated and signed metadata, header parsing, deploy-time checksums) is on [Hosted formats: apt, rpm and Maven](../formats/hosted-formats.md); OCI is on [OCI registry](../formats/oci-registry.md).

```yaml
- name: npm-internal
  format: npm
  type: hosted
  hosted:
    deployment: disable_redeploy   # default; allow_redeploy or read_only
    max_upload_bytes: 536870912    # default 512 MiB per file
  policy: [osv-malicious]
```

### Deployment policy and size

- `disable_redeploy` (default): a version or file is published once; again
  is 409 (npm's own 403 "cannot publish over the previously published
  versions").
- `allow_redeploy`: republishing replaces it (audited as an overwrite).
- `read_only`: every publish, delete, dist-tag change and deprecation is 405.
- `max_upload_bytes` bounds one file while it streams (413); nothing is held
  whole in memory.

### Storage and publish transaction

Bytes go to the blob store first (content-addressed, SHA-256, SHA-1 and
SHA-512 computed in one pass, declared digests checked before storing).
Metadata then goes to `hosted_versions`, `hosted_files`, `hosted_dist_tags`
and `hosted_names` in **one transaction** whose redeploy check is decided by
row locks and primary keys, so two replicas racing to publish the same version
have exactly one winner. Deleting a version's last file removes the version in
the same transaction. A failed publish leaves an unreferenced blob for future
blob GC (M5).

Deleting a hosted repository keeps its content: a repository re-created under
the same name serves it again. Back up Postgres and the blob store together;
hosted content exists nowhere else.

### Per-format protocol

| Format | Publish | Notes |
|---|---|---|
| generic | `PUT <path>` (201 new, 200 replaced, 409 exists) | `GET`/`HEAD` with stored content type, SHA-256 ETag and `X-Checksum-*` headers; `DELETE`; `GET <dir>/` lists JSON; optional `X-Checksum-Sha256` check; paths ≤ 1024 bytes without `..` or empty segments; served with `Content-Security-Policy: sandbox` |
| npm | `PUT /<pkg>` with packument and base64 attachment | Checked against `dist.shasum`/`dist.integrity`; canonical SemVer ≤ 256 bytes; first version becomes `latest` without dist-tags; dist-tags, deprecate and unpublish as on the public registry; `_rev` is a hash of the stored package so every replica agrees |
| PyPI | Legacy upload API (`POST /` or `/legacy/`, multipart, one file per request), as twine and `uv publish` send | `sha256_digest` required; PEP 440 versions; file name must match project and version; a release is keyed by canonical version ("1.0" = "1.0.0") with one sdist and one wheel per tag set; simple index in PEP 503 HTML and PEP 691 JSON |

**Streaming.** PyPI uploads must send the file after the form fields (twine
and uv do); a file part before the fields is 400 rather than spooled to disk.
npm's tarball sits base64 inside the JSON; a filter lexes the JSON, streams
the decoded attachment into the blob store and hands the decoder `""`, so a
publish holds at most the 32 MiB document without the tarball.

### Policy on hosted content

Rules a hosted repository names run on every read as on a proxy: refused
versions vanish from metadata and their files are 403. Publish time is upload
time, so `min-age` delays fresh internal versions too (leave it off
repositories serving your own CI). Generic files have no version, so generic
repositories may not name `osv-malicious` and serve without evaluation.

A redeploy that replaces a versioned artifact forgets the cached policy
decisions for that version, because they were reached on the old bytes.
`hosted.Repo.Publish` defaults its forget list to the versioned coordinates it
publishes (Maven and bundle import still name their own), and the store drops
the decisions only when the publish actually replaces; a first publish leaves
them alone.

### Content API and audit

`/api/v1/hosted/{repo}/...` lists packages, versions (including refused ones),
files and name claims, and lets admins delete a version or file whatever the
policy says (an npm tarball goes only with its version). Every publish,
overwrite, delete, dist-tag change, deprecation and refused write is audited
(`hosted_publish`, `hosted_overwrite`, `hosted_delete`, `hosted_dist_tag`,
`hosted_deprecate`, `hosted_refuse`, `hosted_claim_release`) and counted in
`stowhouse_hosted_uploads_total{repo,format,result}` and
`stowhouse_hosted_upload_bytes_total`.

## Group repositories

`type: group` for `npm`, `pypi` and `generic`, with `group.members` (ordered,
unique, proxy or hosted of the same format; groups do not nest), optional
`group.writable_member` (a hosted member) and optional `group.exclusive` name
patterns. A group has no policy of its own; each member applies its rules.

```yaml
- name: npm-all
  format: npm
  type: group
  group:
    members: [npm-internal, npm]
    writable_member: npm-internal
    exclusive: ["@acme/*"]
```

### How a request is served

`internal/group` calls each member's complete handler in process (auth and
metrics included) with a cloned request rewritten to the member's mount; no
HTTP loop. Members are looked up through the router on every request, so a
runtime member change applies at once; a member not served right now answers
503 through the group.

- **Merge.** npm packuments merge `versions`, `time` and `dist-tags` (an
  earlier member wins); PyPI project pages merge files by filename (earlier
  wins) and `/simple/` is the union; generic listings merge. Every URL points
  at the group. Artifacts come from the first member that has them and are
  streamed.
- **Member answers.** 2xx/304 is a hit; 404/410 a miss (ask the next); any
  other 4xx (a policy 403) is **final**; a proxy's 5xx is remembered and the
  next proxy asked.
- **Effective policy is the union in member order.** A member reports the
  versions it refused in internal headers (`Stowhouse-Refused-Versions`,
  `Stowhouse-Refused-Files`) and the merge drops them from later members'
  contributions, moving npm `latest` if needed. Internal headers are stripped
  from every answer.

### Dependency confusion controls

- **Hosted first, exclusive names.** Hosted members are asked first whatever
  their position. If any hosted member has a name, proxy members are never
  asked about it, for metadata or files.
- **Claims.** The first npm or PyPI publish of a name claims it in
  `hosted_names`. Unpublishing every version keeps the claim; the hosted
  member answers a group's read with 404 plus `Stowhouse-Hosted-Claim: 1`, so
  the proxies still are not asked. Only an admin releases a claim
  (`DELETE /api/v1/hosted/{repo}/claims/{name}`, 409 while anything is
  published).
- **`group.exclusive`** patterns (token path syntax; npm with scope, PyPI
  normalized) are never asked of a proxy, covering names before their first
  publish. Generic groups refuse the field.
- **A failing hosted member is final for the whole request** (5xx, not served
  or aborted), with `Cache-Control: no-store`: the group never falls back to a
  proxy or merges without it.

### Writes and authorization

Reads are authorized on the group with its path patterns and imply member
reads. `PUT`/`POST`/`DELETE` go unmarked to `writable_member`, which checks
`write`/`delete` on itself (405 without a writable member). What npm reads
before publishing, unpublishing or deprecating (`Npm-Command` header,
`?write=true`) is the writable member's own packument, so a first internal
version of a name the public registry has at a higher version is not refused.

### Bounds

One group request buffers at most 128 MiB across members (502 beyond). All
groups share `server.group_merge_memory` (default 1 GiB); a request that
cannot reserve within 2 s answers 503 with `Retry-After: 5`. Memory is reserved before it is allocated: a member answer that
declares a `Content-Length` is buffered in one allocation only after that much
merge memory is reserved, and a HEAD answer buffers nothing.
`stowhouse_group_member_requests_total{group,member,result}` counts member
answers (`hit`, `miss`, `refused`, `error`).

A runtime repository a runtime group names cannot be deleted or changed into
something the group cannot serve (409, checked in the write transaction).

## Related pages

- [Authentication, scopes and robot tokens](authentication-and-authorization.md)
- [Hosted formats: apt, rpm and Maven](../formats/hosted-formats.md)
- [Policy engine, OSV feed and dry-run](policy-and-osv.md)
- [Proxy formats: npm, PyPI, Go and Cargo](../formats/proxy-formats.md)
- [Runtime configuration, admin API and web UI](../architecture/runtime-config-admin-api-and-ui.md)
