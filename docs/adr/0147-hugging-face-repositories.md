# 0147 Hugging Face repositories: a proxy of the Hub by commit, hosted models by PUT, groups

Date: 2026-12-25
Status: Accepted.

## Context

Teams that train or serve models download them from the Hugging Face Hub with
`huggingface_hub`, the `hf` command, `transformers` and `datasets`. All of them
read one variable, `HF_ENDPOINT`, and then speak a small HTTP API. Nexus and
Artifactory both have a repository format for it. Without one, a model is the
one large dependency of a build that stowhouse neither caches nor judges, and it
is also the dependency most likely to run code when it is loaded: the pickle
formats (`pytorch_model.bin`, `.pt`, `.ckpt`, `.pkl`) execute what they hold.

What the client does was read from the source of `huggingface_hub` 2.8.0, not
from memory:

- `hf_hub_download` sends `HEAD /<repo>/resolve/<revision>/<path>` and reads
  `X-Repo-Commit`, `X-Linked-Etag` or `ETag`, and `X-Linked-Size` or
  `Content-Length`. It names the file in its cache `blobs/<etag>` and links
  `snapshots/<commit>/<path>` to it, then sends the `GET`, with a `Range` when
  it resumes.
- `snapshot_download` asks `GET /api/models/<repo>/revision/<revision>` for the
  commit, then `GET /api/models/<repo>/tree/<commit>?recursive=true` for the
  files, then downloads each by commit.
- Errors become exceptions by the `X-Error-Code` header: `RepoNotFound`,
  `RevisionNotFound`, `EntryNotFound`, `GatedRepo`.
- An upload goes through Xet whenever the `hf_xet` package is installed, and it
  is a dependency of `huggingface_hub`. The older path (preupload, an LFS batch,
  then an NDJSON commit) is taken only with `HF_HUB_DISABLE_XET=1`.

## Decision

1. **`format: huggingface`**, as `proxy`, `hosted` and `group`. Models and
   datasets; a dataset's paths have `datasets/` where a model's have nothing.
   Clients set `HF_ENDPOINT=<base>/repository/<name>` and `HF_TOKEN` to a
   stowhouse token. Nothing is on unless a repository of the format is defined.

2. **Coordinates.** The ecosystem is `huggingface`, the name `<org>/<name>` (or
   `<name>`, or `datasets/<org>/<name>`), and the version of a proxied file is
   the 40 hex digits of the commit. Package allow and deny lists match the name,
   and `huggingface` is an ecosystem a policy approval can name.

3. **The proxy answers everything from one upstream document** per repository
   and revision: `GET /api/<kind>/<repo>/revision/<rev>?blobs=true`, which names
   the commit and lists every file with its size, its git blob id and, for a
   file in LFS, its SHA-256. Under a branch or a tag it is metadata
   (`upstream.metadata_ttl`, served stale while the Hub is down); under a commit
   id it is cached for good, and a description read under a branch is linked
   under its commit so the client's next request, by commit, needs no upstream.
   The description, the tree listing and every `HEAD` are answered from it
   without fetching a file.

4. **Files are cached by commit and checked.** A file is fetched once from
   `/<repo>/resolve/<commit>/<path>`. The Hub redirects large files to a CDN;
   the redirect is followed only to an https host in `upstream.artifact_hosts`,
   and without the upstream's credentials. Content is checked against the
   SHA-256 the description states (a file in LFS) or its git blob id (SHA-1 of
   a header and the content; any other file); content that does not match is
   refused, audited as `huggingface:integrity` and not cached. The response
   carries the headers the client names its blob by, so the cache layout on the
   client is the one it has from the Hub. One byte range is served; stowhouse
   never redirects.

5. **Defaults for `huggingface.co`.** `upstream.url` defaults to
   `https://huggingface.co`, `upstream.max_artifact_bytes` to 50 GiB, and
   `artifact_hosts` to the Hub's CDN hosts (`cdn-lfs.hf.co`,
   `cdn-lfs-us-1.hf.co`, `cdn-lfs-eu-1.hf.co`, their `huggingface.co` forms and
   `cas-bridge.xethub.hf.co`). The list could not be checked against the Hub
   from where this was written: a redirect to a host that is not on it fails
   with an error that names the host, and the operator adds it.

6. **Gated and private repositories** are read with `upstream.auth` (a Hub
   token of an account that was granted access). Without it the Hub's 401 is
   answered as `RepoNotFound`, as the Hub does to an anonymous client, and its
   403 as `GatedRepo`. Who may read a gated model through stowhouse is then a
   matter of stowhouse's tokens, not the Hub's.

7. **Policy judges the commit.**
   - `min-age` counts from the later of the commit's date and the time this
     repository first saw the commit (ADR 0011 as amended): a commit's date is
     set by its author, so a new commit is held for the whole age whatever date
     it carries. The commit's date is read from the Hub only when a rule asks.
   - A `licence` rule reads the `license` of the model card, or its
     `license:<id>` tags. Hub identifiers are SPDX in lower case, which the rule
     compares without regard to case; a Hub-only identifier (`openrail`,
     `llama3`) matches only an allow list that names it.
   - `package-list` matches the name.
   - OSV rules are refused by validation. There is no open, synced source of
     malicious-model records: OSV has no ecosystem for the Hub, and the Hub's
     own scan results (ProtectAI, JFrog, ClamAV, pickle import scans) are
     neither open data nor a feed. Accepting the rule would look like
     protection.
   A refusal is answered 403 with `X-Error-Code: GatedRepo`: of the codes the
   client knows it is the only one for a 403, and the only one with which it
   shows the server's reason rather than reporting a lost connection.

8. **`huggingface.refuse_files`**, a list of path patterns in the syntax of a
   token's `paths`, empty by default. A file that matches is not served (403,
   audited under the rule name `huggingface:file`) and is left out of the
   description and the tree, so a snapshot download skips it instead of
   failing. On a hosted repository such a file is not accepted either.
   `["**/*.bin", "**/*.pkl", "**/*.pt", "**/*.pth", "**/*.ckpt"]` refuses the
   pickle formats and leaves safetensors, GGUF and ONNX. It is a rule on names:
   it does not look inside a file.

9. **Hosted: files by PUT, not the Hub's commit API.** A file is published
   with `PUT <repo>/resolve/<revision>/<path>` and then served through the same
   API as the proxy's. Said plainly: `hf upload`, `HfApi.upload_file` and
   `git push` do not work against a hosted repository. The current client
   uploads through Xet, a content-defined chunk store with its own token
   exchange and CAS service; serving it is a project of its own, and serving
   only the older LFS path would work for clients that set an environment
   variable the documentation discourages. A PUT is something CI can do with
   curl.
   - A revision is a name (`main`, `v1.0`), not a commit id. Its commit id, as
     clients see it, is a SHA-1 over the name and the sorted paths and SHA-256s
     of its files: it changes with every upload, there is no history, and an
     old commit id names nothing once the revision has moved. A client that
     must pin pins a revision name that is not written to again.
   - The licence is read from the front matter of the revision's `README.md`.
     An upload is judged like a read, so where a licence rule denies an unknown
     licence the `README.md` is uploaded first.
   - `hosted.deployment`, quotas, `hosted.max_upload_bytes` (default 10 GiB for
     this format), `X-Checksum-Sha256`, token scopes and path patterns (on the
     name) are those of every hosted format. `DELETE` removes one file.

10. **Groups** serve a hosted member before a proxy, and a name published to a
    hosted member is never taken from a proxy, also after everything under it
    was deleted (ADR 0019). A write goes to `writable_member`.

11. **Everywhere a format is listed.** Search (by name), promotion between
    hosted repositories, the trash, retention, quotas, replication and bundles
    treat a hosted revision as a version with files; a bundle import refuses a
    file that is not at the path of its name and revision. A model at a commit
    has the purl `pkg:huggingface/<org>/<name>@<commit>`; a dataset has no purl
    type and gets a generic one.

12. **Content inspection (ADR 0140)** reads the files of hosted versions, so
    with `inspect.enabled` the files of a hosted huggingface repository are
    inspected like any other, within `inspect.max_artifact_bytes` (4 GiB by
    default): a larger file is recorded as skipped, which is most weights. A
    proxy's cache is not inspected (only oci proxies are). Inspection does not
    understand pickle.

## Alternatives

- **The commit API for hosted.** See 9. The LFS-only path is about 600 lines
  more for a path the client no longer takes by default.
- **Redirect downloads to the Hub's CDN.** Faster for the first download, but
  the file would be neither checked nor cached nor refused.
- **Cache by branch.** A branch moves; two machines would get two models under
  one name. By commit, a snapshot is the same everywhere.
- **Scan pickles.** A pure-Go opcode scanner is possible and is a product of
  its own (allow lists of globals, evasions). Refusing the formats by name is
  blunt and cannot be evaded by content.

## Consequences

- One upstream document describes a repository at a revision. It is read under
  `upstream.max_metadata_bytes`; a repository with so many files that the Hub
  truncates or pages the list is served with the files the document has.
- The integrity of a file outside LFS rests on a git blob id, which is SHA-1.
- `min-age` holds every commit for the full age from first sight, also an old
  one nobody asked for before.
- A hosted revision has no history, and its commit id is not a git commit.

## Not built

- The Hub's commit API, Xet, the LFS batch upload of the Hub, `git` access.
- Spaces, discussions, pull-request refs (`refs/pr/N`), webhooks.
- Listing or searching models (`/api/models?search=`), model card rendering.
- A malicious-model rule (no open data source), pickle scanning.
- Policy evaluation by path in the evaluate API, and reading the licence of a
  hosted revision in the licence report: both read stored version metadata,
  which a hosted revision does not have.
- Migration of Hugging Face repositories from Nexus or Artifactory: the tool
  names the format and skips it.
- A file in `stowhouse sandbox setup`: the client reads its endpoint only from
  the environment. A profile may name a huggingface repository, and the client
  setup page shows the two variables.

## Tests

- `internal/format/huggingface`: the proxy against a fake Hub (descriptions,
  trees, files, ranges, branches and commits with the Hub down, datasets,
  policy, `refuse_files`, integrity, private and gated repositories, path
  parsing with a fuzz target), the hosted handler (publish, read, refusals,
  redeploy, limits, licence from the card) and groups.
- `internal/config`: defaults, `refuse_files`, validation.
- `test/e2e/huggingface_test.go`: `huggingface_hub` 2.5.0 in a venv made with
  uv downloads snapshots and files through a proxy, a hosted repository and a
  group, and the client's cache layout is compared (`snapshots/<commit>`,
  `refs/main`, blobs named by SHA-256 or git blob id). Skipped without uv or
  the package index; `STOWHOUSE_REQUIRE_HF=1` makes that a failure.
- `internal/server`: search, promotion and the trash over every hosted format.
