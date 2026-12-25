# 0148 Git LFS repositories: a hosted server with the batch API and file locking

Date: 2026-12-25
Status: Accepted.

## Context

Git LFS keeps large files out of a Git repository: Git holds a pointer with the
SHA-256 and the size of a file, and `git-lfs` sends and fetches the content from
an LFS server. Git hosts have one built in, usually with a small quota. Teams
with game assets, design files or data sets put the objects on an artifact
server instead, and Nexus and Artifactory both have the format. stowhouse has a
content-addressed blob store keyed by SHA-256, which is what an LFS server is.

## Decision

1. **`format: gitlfs`, hosted only.** A proxy or a group is refused by
   validation. Nothing is on unless a repository of the format is defined.

2. **Projects.** A repository holds projects. A project is a path of one to
   eight segments below the repository's mount (`acme/app`), and its URL is the
   LFS endpoint a Git repository names in `.lfsconfig`:

   ```
   git config -f .lfsconfig lfs.url <base>/repository/<name>/<project>
   ```

   `<project>.git/info/lfs`, the endpoint git-lfs derives from a remote, is the
   same project. Nothing creates a project: it exists while it has objects or
   locks.

3. **The batch API with the basic transfer adapter.**
   `POST <project>/objects/batch` answers, for a download, a link to each
   object the project has and an error for each it lacks (404) or that has
   another size (422); for an upload, an upload link and a verify link for each
   object the project lacks, and nothing for one it has. Links are absolute,
   from `server.base_url` or the request. They carry no credentials and are not
   marked authenticated, so git-lfs sends the object requests with the
   credentials it sent the batch request with, and every request is authorized
   by the token: there is nothing to leak in a link. At most 1000 objects in a
   batch; `sha256` is the only hash algorithm.

4. **An object is its content.** `PUT <project>/objects/<oid>` streams into the
   blob store and is stored only if its SHA-256 is the OID; anything else is a
   400 and nothing is kept. An object that is there already is answered 200
   without reading the body, whatever `hosted.deployment` says, since there is
   nothing else it could become. `POST <project>/objects/<oid>/verify` answers
   whether the object is stored with the stated size. `GET` serves it, with one
   byte range for a download git-lfs resumes.

5. **A project serves only what was uploaded to it.** The blob store holds one
   copy of an object that several projects have, but a download, a batch and a
   verify look the object up in the project, never in the blob store: knowing
   an OID gives nothing without read on a project that has it. A stored file
   whose content is not the OID its path names (which only an import or a
   restore could place) is treated as absent.

6. **Authentication** is that of every repository: git-lfs sends Basic
   credentials, any user name and the token as the password. A token's path
   patterns match the project. Downloading needs `read`, uploading and locking
   `write`. The batch request is a POST also for a download, so the server
   guards it as a read and the handler authorizes an upload by the operation in
   the body, before answering any link. `anonymous_read` lets anyone download
   and nobody upload.

7. **File locking**: `POST <project>/locks`, `GET <project>/locks` (by path or
   id, paged), `POST <project>/locks/verify` (ours and theirs) and
   `POST <project>/locks/<id>/unlock`. A lock is advisory, as on every LFS
   server: it records who is editing a path, and git-lfs refuses to push
   another's locked file. The owner is the token's name. Releasing another's
   lock takes `force` and the `delete` scope. Locks are in the table
   `gitlfs_locks` (migration 0076), one per path and project.

8. **How it is stored, and what follows from that.** An object is a hosted
   file at `<project>/objects/<oid>`, of the package `<project>`, version
   `<oid>`. So:
   - **Quotas** (`quota.max_bytes`, and by namespace, the project's first
     segment) count objects by project; an object in two projects counts twice,
     as it would on two servers. An upload over a quota is 507, in the batch
     answer already. `hosted.max_upload_bytes` bounds one object (default
     10 GiB for this format).
   - **Retention.** A version is one object. Only `unused_for` is accepted:
     validation refuses `keep_last` and `older_than`, because no count and no
     age says that an object is done with. `unused_for` removes an object that
     nobody downloaded for that long, which can be an object old commits still
     name; stowhouse does not see the Git repository and cannot know. Leave
     retention off unless losing the large files of old commits is acceptable.
   - **Garbage collection.** The blob of an object is referenced by its hosted
     file, like any hosted content (ADR 0038); it is collected when the last
     project that has it loses it.
   - **Trash (ADR 0137).** Covered: an object removed through the admin API,
     the UI or retention goes to the trash of a repository that has one, and a
     restore brings back the same file. The API of git-lfs has no delete.
   - **Replication and bundles.** Objects are hosted versions and files, which
     both carry; an import refuses a file that is not at the path of its
     project and OID. Locks are not carried: `gitlfs_locks` is listed as never
     carried, since a lock says who is editing a file on this installation now.
   - **Promotion** between gitlfs repositories works by project and OID.
   - **Search** finds a project by its name.

9. **No policy rules.** Validation refuses `policy` on a gitlfs repository: an
   object has no version, publish time or licence for a rule to judge.

## Alternatives

- **Signed links (ADR 0126) in the batch answer.** Would let a blob store serve
  downloads directly. Not trivial here: a link must be bound to a project and
  an OID and expire, and git-lfs already sends credentials. Left out.
- **One package for a repository, objects as files.** Simpler listings, but
  then a token could not be limited to a project and quotas could not count by
  team.
- **A table of objects of its own.** Would need its own quota, retention,
  trash, replication and bundle code; hosted files have all of it.
- **Advertise no locking.** Correct and smaller, but `git lfs lock` is why some
  teams use LFS at all, and the table is small.

## Consequences

- A project with many objects has as many versions; pages that list a
  package's versions are long for it.
- An upload is one request: an object larger than a reverse proxy's body limit
  or `hosted.max_upload_bytes` cannot be sent. There is no chunked or resumable
  upload (the `tus` adapter), and no multipart.
- A lock survives its token: after a token is removed, its locks are released
  with `git lfs unlock --force` by a token with the `delete` scope.
- Lock and unlock are logged, not written to the audit log.

## Not built

- A proxy of another LFS server and groups.
- Transfer adapters other than `basic` (`tus`, `ssh`, custom), the SSH
  `git-lfs-authenticate` command, pure SSH transfer.
- Signed links, and downloads served by the blob store directly.
- Deleting an object through the LFS API (it has none), and finding the objects
  no commit names: stowhouse has no Git repository to ask.
- Locks in bundles, and releasing the locks of a removed token or repository.
- Migration of Git LFS repositories from Nexus or Artifactory: the tool names
  the format and skips it. `git lfs push --all` from a full clone moves them.
- Upload in the web UI.

## Tests

- `internal/server/gitlfs_test.go`, through the whole server: batch, upload,
  verify, download and ranges; content that is not its OID; objects of another
  project and repository; a planted file with other content; who may do what
  (no credentials, read only, another repository, path patterns, anonymous
  read, read-only repository); the upload limit and quotas; malformed requests
  and paths; locks, with another's lock, force and paging.
- `internal/format/gitlfs`: path parsing, with a fuzz target.
- `internal/meta`: the lock store, on Postgres and in memory.
- `internal/config`: hosted only, no policy, retention limited to `unused_for`.
- `test/e2e/gitlfs_test.go`: `git` and `git-lfs` track, commit and
  `git lfs push --all`; a second person clones and `git lfs pull`s with a token
  that only reads, and can neither push nor lock; `git lfs lock`, `locks`,
  `locks --verify` and `unlock`. Skipped without git-lfs;
  `STOWHOUSE_REQUIRE_GITLFS=1` makes that a failure.
