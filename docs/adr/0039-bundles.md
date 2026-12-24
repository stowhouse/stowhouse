# 0039 Offline bundles: export and import

Date: 2026-11-27
Status: Accepted. Builds on ADR 0004 (content-addressed blobs), ADR 0009
(Postgres), ADR 0014 and 0017 (runtime repositories and rules), ADR 0018
(hosted), ADR 0021 (OCI), ADR 0025 (attestations) and ADR 0038 (blob GC).
M5-REPL-1 reuses the record format. M5-BUNDLE-1 implements sections 1 to
3, export's half of sections 6 and 7, and `stowhouse bundle verify`;
sections 4 and 5, import's half of section 6 (pins, `bundle_imports`,
retention) and the import tests of the Consequences are M5-BUNDLE-2's
("Implementation status" at the end). The follow-ups of section 9 (keyless
signing, group expansion, `-map`, incremental bundles) are the amendment of
2026-12-21 at the end (#167).

## Context

M5 asks for air-gapped operation. An installation with no network must
receive packages, images and the facts about them (attestations, SBOMs,
the OSV snapshot) from a connected installation, and must then behave
the same: the same installs succeed, the same versions are refused. It
also asks for replication (M5-REPL-1), which moves the same data
continuously over HTTP. The two should not invent two encodings of one
row.

What has to move is two things:

- **Rows** in Postgres. On main (migrations 0001 to 0010):
  `runtime_repositories`, `runtime_rules`, `hosted_versions`,
  `hosted_files`, `hosted_dist_tags`, `hosted_names`, `oci_manifests`,
  `oci_manifest_refs`, `oci_tags`, `oci_blob_links`, `attestations`,
  `documents`, `artifacts`, `osv_malicious` and `osv_feeds`. In open PRs:
  `federation_rules` (#31, `m3/workload-identity-runtime`), `promotions`
  (#36, `m4/promotion`), `sboms` and `sbom_components` (#35,
  `m4/sbom`) and `package_search` (#24, `m5/search`).
- **Blobs**, by SHA-256 digest, referenced from the columns ADR 0038
  registers: `documents.digest`, `artifacts.digest`, `hosted_files.digest`,
  `oci_manifests.digest`, `oci_blob_links.digest`, `oci_uploads.chunks`,
  `attestations.bundle_digest` and, with #35, `sboms.document_digest`.

The rest is either not state worth moving or not ours to move:
`policy_decisions` is a cache keyed by `RuleSetHash`; `sessions`,
`login_states` and `oci_uploads` are transient; `robot_tokens` hold
credential hashes; `audit_log` is the source's own record; the
`*_generation` singletons and `gc_*` tables are local bookkeeping.

Facts in the code that shape the design:

- **Policy runs on reads.** Proxy and hosted reads are judged by the
  repository's rules on every request (ADR 0003, ADR 0018), and the
  provenance and signature rules verify the stored sigstore bundle bytes
  against the current trusted root at the artifact stage
  (`provenance/rule.go`, #34); they never trust the stored `verified`
  column. Publish and promote stages run only on client writes and
  promotions (ADR 0024, ADR 0035).
- **Writers store the blob before the row,** and ADR 0038 makes every
  `Put` pin its digest and every reference-adding transaction prove the
  blob is present (`guardBlobRefs`). Import is such a writer.
- **The blob store has no ranged Get** and S3 `Put` spools to a local
  file while hashing, so a blob is always read whole, once per copy.
- **Rows carry their own invariants** in store methods, not only in SQL:
  name claims and group exclusivity (ADR 0019), the OCI rule that a
  manifest's children are present (`MANIFEST_BLOB_UNKNOWN`), the 64
  attestations and 32 SBOMs per version bounds, runtime generations that
  every replica polls. Raw `COPY` into the tables would bypass all of
  them.
- **Cached documents are served stale only within `max_stale`** of
  `fetched_at` past their TTL (`upstream/document.go`, `staleUsable`).

## Decision

### 1. One container, one record format

A **bundle** is a POSIX tar (PAX format, as `archive/tar` writes it) of
NDJSON record files and content-addressed blobs, with a signed manifest
at the end. The **record format** (the NDJSON line) is defined
separately from the container, so replication streams the same lines
over HTTP without the tar.

Entries, in this order and no others:

| Entry | Content |
|---|---|
| `stowhouse-bundle` | the ASCII line `stowhouse-bundle 1\n`, so a reader rejects a wrong file or major version at byte 0; not trusted, repeated in the manifest |
| `records/<kind>/<part>.ndjson` | the records of one kind, in parts (`000001`, `000002`, ...), kinds in the dependency order of section 2 |
| `blobs/sha256/<hex>` | every blob the records reference, each once, ascending by digest |
| `bundle.json` | the manifest (below) |
| `bundle.sig` | signatures over the exact bytes of `bundle.json` (section 3) |

Every header has mode 0644, uid and gid 0, empty user and group names and
the manifest's `created_at` as its mtime, and carries no PAX records but
`path`, `size` and `mtime` (so no GNU sparse entries, which expand far
beyond their stored bytes, and no vendor records). Nothing but zero
padding, at most 1 MiB, may follow the archive's end: a second archive appended to a
signed bundle is refused, on a pipe as on a file. `bundle.json` must be
exactly the canonical encoding of what it parses to (indented JSON, the
manifest's field order, a final newline), so no reader can resolve a
duplicate or case-folded key differently from the one that verified it. Within a kind, records are
ordered by their key (section 2) compared bytewise, as `COLLATE "C"`
orders them, except `oci_manifest`, which is ordered children first so a
reader never meets an index before the manifests it lists. The same
snapshot therefore always produces byte-identical record parts and blob
order; only the manifest's id and time differ.

**The manifest last** is deliberate. A tar header states its entry's size
before the content, so a streaming writer cannot put the digests of the
record parts at the front without buffering them all. The reader does not
need the manifest first, because import always makes a full verification
pass before it writes anything (section 4).

**`bundle.json`:**

```json
{
  "format": "stowhouse-bundle",
  "format_version": 1,
  "bundle_id": "<random UUID>",
  "created_at": "2026-11-27T10:00:00Z",
  "source": {
    "stowhouse_version": "v0.6.0",
    "install_id": "<the source installation's id>",
    "schema_migration": 13,
    "changes_seq": 81234
  },
  "selection": {
    "repos": ["npm-internal", "oci-internal"],
    "include_config": true, "include_cache": false, "include_osv": true
  },
  "records": [
    {"kind": "hosted_version", "v": 1, "path": "records/hosted_version/000001.ndjson",
     "count": 4211, "size": 9183311, "sha256": "<hex>"}
  ],
  "blobs": {"count": 18822, "bytes": 51234567890, "list_sha256": "<hex>"}
}
```

- `format_version` changes only when the container layout changes
  incompatibly. A reader refuses a version it does not know.
- `install_id` is the random installation id ADR 0038 creates
  (`gc_state.install_id`, migration 0013). GC-1 merged first, so
  BUNDLE-1 needs no migration of its own.
- `schema_migration` is informational; compatibility is decided by kind
  versions, never by schema numbers.
- `changes_seq` is the highest replication change sequence visible in the
  export snapshot, present once M5-REPL-1 adds the change feed (omitted
  until then). A target seeded from a bundle can start replicating from
  that cursor.
- `records` lists every part with its kind, kind version, line count,
  size and SHA-256.
- `blobs.list_sha256` is the SHA-256 of the lines
  `sha256:<hex> <size>\n` for every blob entry, in entry order. It binds
  the exact set of blobs to the signature without a separate index file.

**The record line** is an envelope:

```json
{"kind": "hosted_file", "v": 1, "op": "put", "rec": { ... }}
```

- `kind` and `v` name the record kind and its version. Every field added
  to or changed in a kind bumps `v`. A reader decodes `rec` strictly
  (unknown fields refused), keeps a decoder for every older `v` it has
  ever shipped, and refuses a kind or a `v` it does not know. Silently
  dropping a newer field could drop a security fact, so a newer source
  into an older target fails clearly; an older bundle into a newer target
  always works.
- `op` is `put` in a bundle. Replication also sends `delete`, whose `rec`
  holds only the key fields. A bundle reader refuses `delete`: a bundle
  is a snapshot of what exists, never a list of removals.
- Field encoding: digests as `sha256:<hex>` (`blob.Digest` text form),
  other hashes (`sha1`, `sha512`) as lowercase hex, times as RFC 3339
  with nanoseconds in UTC, jsonb columns as embedded JSON, `bytea`
  headers (`etag`, `last_modified`, `content_type`) as base64.
- Bounds, safety bounds under ADR 0008 and not product limits: a line at
  most 64 MiB (an npm version's metadata may carry a 32 MiB readme; an
  SBOM record carries up to 50 000 components), a part at most 64 MiB or
  one line, the manifest at most 16 MiB, `bundle.sig` at most 64 KiB.
  Before the signature is checked, verification also bounds what it holds
  in memory: 20 000 000 referenced digests, 20 000 000 OCI blob links and
  manifests, and 1 000 000 record parts.
- `artifact.upstream_url` is exported without its user information,
  query and fragment, where a presigned or token-bearing URL keeps its
  credential; a record that carries any of them is refused. After import
  the field is informational only: a query that was part of a file's
  identity upstream is gone, and nothing on the air-gapped side fetches
  from it.

### 2. Record kinds

Each kind maps to one table, or one table and its derived child rows,
and has a **key**, the fields that identify it in both installations.

| Kind | Source | Key | Notes |
|---|---|---|---|
| `runtime_rule` | main 0006 | name | `spec`, `created_*`, `updated_*`. `version` is not carried: the target assigns its own generation |
| `runtime_repository` | main 0003 | name | `spec`, `rule_refs`, timestamps; after `runtime_rule` |
| `federation_rule` | main 0014 | name | as `runtime_rule` |
| `attestation` | main 0009 | ecosystem, name, version, artifact digest, bundle digest | predicate type, source, size and the last verification's fields (informational, section 5). Before the hosted and OCI kinds, so publish-stage provenance and signature rules see them (section 5) |
| `sbom` | main 0015 | ecosystem, name, version, artifact digest, document digest | metadata and its `sbom_components` nested as `components` (document order, each with name, version, purl and licences); the document is a blob the bundle carries. Before the hosted and OCI kinds for the same reason. The component count is not carried: it is the length of `components` |
| `hosted_name` | main 0007 | repo, name | the claim; before the versions, as `PutHosted` takes it |
| `hosted_version` | main 0007 | repo, name, version | `metadata`, `deprecated`, `created_at`, `created_by` kept as the source has them, so `min-age` sees the real publish time, as promotion does (ADR 0035). The version's `hosted_files` rows are nested as `files` (path, digest, size, content type, sha1, sha512, timestamps), because a version and its files are judged and written as one unit (section 4) |
| `hosted_file` | main 0007 | repo, path | only files without a version (generic repositories), the version's other fields flattened beside `repo` and `name` |
| `hosted_dist_tag` | main 0007 | repo, name, tag | |
| `oci_blob_link` | main 0008 | repo, name, digest | configs and layers |
| `oci_manifest` | main 0008/0010 | repo, name, digest | media type, artifact type, subject, size, annotations, timestamps, and its `oci_manifest_refs` rows nested as `refs`. Referrers are manifests with a `subject` and travel as such |
| `oci_tag` | main 0008 | repo, name, tag | after the manifests |
| `promotion` | main 0011 | source install id, source row id | the log row, with `origin` (`<install id>/<row id>`); its key zero-pads the row id so byte order is log order. Its file digests are not blob references (the files' own rows keep them), so a bundle does not carry their blobs |
| `document` | main 0001 | repo, key | cache: positive entries only; negative entries are transient |
| `artifact` | main 0001 | repo, ecosystem, name, version, filename | cache |
| `osv_feed` | main 0001 | ecosystem, part | the feed state, then its `osv_malicious` rows nested as `records` in parts of at most 10 000 rows per line: every line repeats the feed state and carries `part`, `parts` and `total`, so a reader checks the snapshot is complete before using it |

**Selection.**

- `--repos a,b` selects repositories by name, file-defined or runtime.
  It selects the hosted, OCI and (with `--include-cache`) proxy cache
  rows whose `repo` is named. A group holds nothing (ADR 0019); naming
  one is an error that lists its members.
- Attestations and SBOMs are keyed by coordinates, not by repository
  (ADR 0025, ADR 0036). A bundle carries every attestation and SBOM whose
  `(ecosystem, name, version)` is a version in the selection (a hosted
  version under its repository's format, an OCI manifest as
  `oci/<name>@<digest>`, a cached artifact with `--include-cache`).
  Without `--repos` it carries all of them. Carrying a few extra facts is
  harmless; missing one would change a policy decision.
- Promotions are carried when either side is selected.
- `--include-config` adds `runtime_rule`, `runtime_repository` and
  `federation_rule`, all of them, not only the selected repositories:
  rules are shared across repositories. It never carries the YAML file;
  the target has its own (ADR 0007).
- `--include-osv` adds the whole OSV snapshot.
- No `--repos` means every repository.

**Never carried:** `policy_decisions` (the target's rules decide afresh,
section 5), `audit_log`, `sessions`, `login_states`, `oci_uploads`,
`robot_tokens` (credentials; the target mints its own; there is no flag
to include them), every
`*_generation` row (the target bumps its own), every `*_changes` history
row (section 4), the `gc_*` tables, `package_search` (derived; import
indexes the hosted packages it wrote, ADR 0026 as amended 2026-12-24),
and WASM modules (ADR 0033: file-only, read from each node's disk).

**`promotions` has no natural key** (an identity id). BUNDLE-2 adds a
nullable `origin text` column with a partial unique index, set to
`<source install_id>/<source id>` on import, so a second import of the
same log row is recognised. The column holds no digest, so ADR 0038's
schema test needs nothing.

### 3. Integrity and signing

- **Every blob by digest.** A blob's entry name is its SHA-256. The
  verify pass hashes each entry and compares it with its name and with
  `blobs.list_sha256`; import then stores it with `blob.Put(ctx, r,
  expected)`, which checks the digest again as it writes.
- **Every record part by digest,** listed in the manifest.
- **Completeness.** Every digest a record references must be a blob entry
  in the bundle. A bundle whose records reference a missing blob is
  refused by `bundle verify` and by import, and so is a blob entry no
  record references: export never writes one.
- **The manifest is signed with Ed25519.** `bundle.sig` is JSON:
  `{"signatures": [{"alg": "ed25519", "key_id": "<sha256 of the PKIX
  public key>", "sig": "<base64>"}]}` over the exact bytes of
  `bundle.json`. A list allows signing with an old and a new key during
  rotation. The chain from signature to every byte is: signature,
  manifest, part digests and blob list digest, blob names, blob content.
- **Keys.** Export takes `--signing-key-env NAME`, the name of an
  environment variable holding a PKCS#8 PEM Ed25519 private key, as
  `dsn_env` names the Postgres connection string; the value is never
  logged or echoed. Import and `stowhouse bundle verify` take
  `--trusted-key file` (PKIX PEM, repeatable). A bundle is accepted if
  any signature verifies under any trusted key. An unsigned bundle (an
  empty `signatures` list; `bundle.sig` is always present) is refused
  unless `--allow-unsigned` is given, which is logged and audited. A
  bundle that carries signatures none of which verifies is refused even
  with `--allow-unsigned`: it was meant to be signed. Export writes an
  unsigned bundle only when asked to with `-unsigned`, never because a
  key is missing.
- **Why not sigstore keyless.** Signing would need Fulcio, Rekor and an
  OIDC token on the connected side, and verification an up-to-date
  trusted root on the air-gapped side, which is the root most likely to
  be stale there. A long-lived Ed25519 key needs nothing but the standard
  library (`crypto/ed25519`), which ADR 0006 prefers, and its model
  (rotate by changing the trusted keys) is the cosign key model ADR 0025
  already accepts. Sigstore keyless signing is a recorded follow-up
  (section 9): a sigstore bundle as an additional `bundle.sig` entry
  kind. Done: see the amendment of 2026-12-21.
- **The reader is fuzzed:** the container walk (entry names, order,
  duplicates, types other than regular files, PAX records, sizes,
  trailing data), the manifest, the signature file and every record
  decoder. A bundle signed by one trusted key is accepted even when it
  carries other signatures that fail: a retired key's, or noise; the
  signature that verifies is the one that counts.

### 4. Import semantics

`stowhouse import --config c.yaml --trusted-key k.pub [--on-conflict
fail|skip|replace] [--skip-publish-policy] [--ignore-quota] bundle.tar`
runs against the target's Postgres and
blob store directly, as `stowhouse gc` does, under a cluster lock
(`meta.LockBundleImport`). Replicas keep serving.

**The file must be seekable.** Import reads it in passes and is refused
on a pipe; splitting a bundle across media is done outside stowhouse
(`split`, `cat`).

1. **Verify pass, before any write.** Read the whole tar once: check the
   entry layout, hash every part and blob, check the manifest and the
   signature, check that every referenced digest is present and that
   every kind and version is known, and validate every record as the
   store would (digest lengths, sizes, enum values). Every entry header
   has the fixed fields of section 1 and the manifest's `created_at` as
   its mtime. Import also builds an index of blob entry offsets, kept as
   fixed-width sorted records in a temporary file read with `ReadAt`, so
   memory does not grow with the blob count. Any failure refuses the
   import with nothing written. `stowhouse bundle verify` is this pass
   alone, without the offset index (it reads a pipe too); it holds the
   set of referenced digests in memory, about 100 bytes per blob.
2. **Preflight against the target.** Every repository the records name
   must exist in the target (in its file, among its runtime repositories,
   or in the bundle's config records) with the same format and kind:
   hosted records into a hosted repository, cache records into a proxy of
   the same format. Runtime repositories and rules from the bundle must
   pass `config.Validate` merged with the target's file (a rule a runtime
   repository references must resolve). Refused before writing.
3. **Apply pass, kind by kind in the order of section 2.** Records are
   applied in batches (default 500) in one transaction per batch:
   1. collect the batch's digests;
   2. for each digest, pin it and Stat it (section 6); if the target
      already holds it, skip its bytes, otherwise seek to its entry and
      `Put` it with the expected digest;
   3. drop records identical to the target's rows (below), then judge
      each remaining hosted or OCI unit by the target's publish-stage
      rules and quota (section 5); a refused unit is handled as a
      conflict;
   4. in one transaction, upsert the batch through the store's import
      methods, which call the same invariant checks as the client write
      paths (claims, group exclusivity, OCI children, per-version bounds)
      and ADR 0038's `guardBlobRefs`, but keep the source's timestamps
      and actors.

**Conflicts.** For each record, the target row with the same key is
compared field by field (timestamps included; `version` of runtime rows
excluded).

- **Identical:** nothing is written. This is what makes a repeated
  import a no-op.
- **Different**, by `--on-conflict`:
  - `fail` (default): the batch rolls back and import stops, naming the
    kind, key and differing fields. Batches already committed stay; the
    import can be re-run after the operator decides.
  - `skip`: the target keeps its row; the record is counted and listed in
    the report.
  - In every mode, a record the target's publish-stage policy or quota
    refuses (section 5) is treated like a conflict the bundle loses:
    under `fail` the batch rolls back and import stops, naming the rule,
    stage and reason; under `skip` and `replace` the unit is skipped and
    listed in the report with that reason. One rule for both kinds of
    refusal keeps the default strict and the flags predictable.
  - `replace`: the bundle's row wins. This is how an air-gapped mirror
    takes a monthly bundle in which `latest` and dist-tags have moved and
    runtime repositories have changed. For a hosted version in a
    `disable_redeploy` repository, `replace` is an admin overriding the
    deployment rule, and is audited as such; it deletes the cached
    decisions for the version's coordinates in the same transaction, as
    a replacing promotion does (ADR 0035).
- **Nothing is ever deleted.** A key in the target but not in the bundle
  is left alone. Propagating deletions is replication's job (its feed
  carries `delete`).
- `read_only` hosted targets take imports: import is not a client write,
  as promotion is not (ADR 0035).

**Resumable.** Blobs are content-addressed and each batch is an
idempotent upsert, so a re-run after a crash redoes at most one batch and
skips everything identical. A `bundle_imports` row (bundle id, manifest
digest, signature key id, selection, state, progress, counts, started and
finished times, actor) records each run and lets a resumed run start from
the last committed batch as an optimisation; correctness never depends
on it.

**Runtime state.** Runtime rows go through the runtime store's write
methods, so each batch bumps the generation every replica polls, and
running replicas apply imported repositories and rules within one poll
interval. Each imported runtime row appends one change row with the new
action `import` and actor `import:<bundle_id>`: the history of a runtime
object in the target says it came from a bundle. The source's history
rows are not carried; restoring by change id (ADR 0017) would otherwise
point at ids from another installation. BUNDLE-2 extends the `action`
CHECK constraints of `runtime_repository_changes`, `runtime_rule_changes`
and `federation_rule_changes`.

**OSV** is a snapshot per ecosystem, not merged row by row: an
ecosystem's rows are replaced in one transaction when the bundle's
`osv_feeds.last_success` is newer than the target's, and skipped
otherwise, whatever `--on-conflict` says. An online target's OSV sync
overwrites it at its next run as usual.

**Cache documents keep their `fetched_at`.** An air-gapped proxy serves
them past their TTL only within `max_stale`, so the air-gap documentation
tells operators to set `max_stale` to at least their bundle cadence, and
the air-gap e2e test's target configuration sets it. Rewriting `fetched_at` to the import time would make a months-old
packument look fresh to every replica.

**Audit.** One `import` event per run (bundle id, key id, counts per kind,
conflicts, policy and quota refusals, and whether `--skip-publish-policy`
or `--ignore-quota` was given) and one per hosted version and OCI tag
written, as a publish would be audited. Each refused unit is audited as
`import_refuse` with the rule, stage and reason, as a refused publish is.
Cache records are counted, not audited one by one.

### 5. Policy and quota at import

Import into a hosted repository is judged as a client publish would be.
Reads still judge everything afterwards, as they judge any other content.

**What is judged.**

- **The unit** is what a client write would be: a `hosted_version` with
  its nested files (each file judged as `hosted.Repo.CheckPublish` judges
  it), a generic `hosted_file`, and, for OCI, a manifest wherever the OCI
  push path runs publish-stage rules (it does not on main; it will once
  M4 adds OCI signature rules, and import follows the push path).
- **The stages** are the target repository's promote stage, where the
  target names rules at that stage, then its publish stage
  (`EvaluatePromote`, then `EvaluatePublish`), in the order and with the
  facts promotion uses (ADR 0035): the source's publish time, the file's
  digest in the algorithm its ecosystem signs (`sha512:` for npm,
  `sha256:` otherwise), and the attestations and SBOMs already imported,
  which is why those kinds come first (section 2). Neither stage uses the
  decision cache, as for any write.
- **Not judged:** proxy cache records (`document`, `artifact`) have no
  publish stage; their repository's rules judge them on every read, as
  for content fetched from upstream. Runtime configuration, attestations,
  SBOMs, OSV and the promotions log are facts, not packages; they are
  validated, not judged.
- **Identical rows are skipped before evaluation,** so re-running an
  import evaluates nothing and writes nothing; it stays idempotent even
  though a rule's answer may have changed since (a `min-age` window
  passed, a new OSV snapshot). A unit that differs from the target's row
  is judged afresh, under `replace` too.
- **A refused unit** is handled by the `--on-conflict` rule of section 4:
  it stops the import under `fail` and is skipped and reported under
  `skip` and `replace`. Dependent records are skipped with it: the
  dist-tags naming a refused version, the tags naming a refused manifest.
  A repository in policy dry-run refuses nothing; would-be refusals are
  reported and audited, as for a publish.

**`--skip-publish-policy`** turns the publish and promote stages off for
the whole run. It is an admin action (import already needs the target's
database credentials), logged, recorded on the run's `bundle_imports` row
and on its audit event. It exists for restoring a backup or seeding an
installation whose rules are not configured yet, where judging would
only refuse what the operator means to restore.

**Why judge at import.** Without it, import would be a way around every
publish-stage gate on an air-gapped prod repository: anyone who can get a
signed bundle in front of the importer could place content that a client
publish of the same bytes would be refused. Promotion judges at the
target for the same reason (ADR 0035). The objection that a verdict at
import goes stale applies equally to every publish: a publish allowed
today may be refused by tomorrow's OSV snapshot, which is why reads judge
too. Import is now exactly as strict as publishing, no more and no less.

**Reads still decide what is served.**

- The decision cache is never imported, so every read verdict on the
  target is the target's own: its rules, its OSV snapshot, its clock, its
  trusted root. The air-gap exit test's "malicious and too-young versions
  are still refused" holds at read time whatever import allowed.
- **Attestations are re-verified, not trusted.** The provenance and
  signature rules verify the stored sigstore bundle bytes against the
  target's current trusted root at every artifact-, publish- and
  promote-stage evaluation (#34). The imported `verified`, `result`,
  `trusted_root_id` and `verified_at` fields are informational, shown in
  the UI with the root they name.
- **The signature authenticates the bundle, not its content.** It proves
  where the bundle came from; the target's rules decide what it accepts
  from there.

**Quota (M5-QUOTA-1).** Import into a repository with a quota is refused
as a publish would be: a unit that would take the repository past
`quota.max_bytes` is a refusal, handled like a policy refusal above, and
import updates `repo_usage` in the same transactions as its upserts. The
admin flag `--ignore-quota` lifts the check for the run (usage is still
updated), logged and audited like `--skip-publish-policy`. Proxy cache
records follow `cache.max_bytes` as cached content always does: an
import over budget triggers eviction, never refusal.

### 6. Blob GC (ADR 0038) and bundles

**Import is a writer under ADR 0038.**

- Every `Put` pins its digest through the store's pinner (rule P), and
  every import transaction calls `guardBlobRefs` (rule R). Imported blobs
  are therefore protected exactly as uploaded ones are, and no GC change
  is needed for correctness.
- A batch pins, then commits within seconds, so `gc.pin_ttl` (24h) bounds
  one batch, not the whole import, however large the bundle.
- For a digest the target already holds, import does not re-read the
  bytes. It runs ADR 0038's TP transaction directly (`meta.PinBlob`: take
  the shared digest lock, wait out a `deleting` row, insert a pin) and
  then Stats the blob. A blob present after its pin committed cannot be
  swept while the pin lives, by ADR 0038's proof. If the Stat finds
  nothing, the bytes are `Put` from the bundle. GC-1 must export the pin
  call; today ADR 0038 runs it only inside `Put`.
- A pin that expired before commit (an import stalled for a day) fails
  the batch with `meta.ErrBlobUnpinned`; import retries the batch once,
  re-pinning, then stops.
- Blobs written by import have a fresh store mtime, so `gc.min_age`
  applies to them as to any new blob.

**Export also pins.** The export transaction is a snapshot (REPEATABLE
READ). A row deleted on the live database after the snapshot began can
let GC mark and sweep its blob within about `gc.sweep_delay` plus one
interval, while a long export still means to read it. Export therefore
pins each digest (`meta.BlobGC.PinBlobs`, with `gc.pin_ttl`, up to 500
new digests in one transaction) and Stats it as the first records naming
it are written, so the sweeper skips it. Every pin not yet read is
renewed (in batches) once it is a quarter of its lifetime old, checked
before every record, before every blob and every 64 MiB of one blob's
copy, so no pin lapses however long the record pass, the blob pass or a
single blob takes. A background goroutine also runs that renewal every
eighth of the lifetime, so pins live on while export is blocked writing
(a stalled stdout consumer). It does not count a sleep of the host,
while the pins' expiry, kept by the database's clock, does: a sleep
longer than about five eighths of `gc.pin_ttl` can let pins lapse.
When the pin's force flag is set, export relies on `Get`'s digest check,
as ADR 0038 directs. A blob that is already gone fails the export, naming
the digest and the rows referencing it, unless `--skip-missing-cache` is
given, which drops cache records (`document`, `artifact`) whose blob is
missing and reports them. Hosted, OCI, attestation and SBOM records are
never dropped.

**`bundle_imports` registration.** Import stores the verified
`bundle.json` and `bundle.sig` as blobs, so the target keeps the exact
signed manifest that produced its state. `bundle_imports.manifest_digest`
and `bundle_imports.signature_digest` are registered in ADR 0038's
`BlobRefColumns`, with indexes, so GC keeps them while the row exists.

**Retention (M5-RET-1).** Imported cache artifacts get `last_accessed`
set to the import time, so an `unused_for` policy does not evict a fresh
import before anyone used it.

### 7. Size and streaming

- **Export streams.** Rows are read in one REPEATABLE READ, read-only
  transaction (`meta.Exporter`), one streaming query at a time; a hosted
  version's files and a manifest's references come with it from one
  lateral aggregate. Each record part is built in memory up to 64 MiB and
  written as one tar entry, so memory is bounded by one part plus one
  line, one image's manifests (for the children-first sort) and the set
  of referenced digests (about 100 bytes per blob), with no temporary
  disk. The transaction ends before the blob pass, so it holds nothing
  back while blobs stream. Each blob's size is known from `Stat`, so
  its header is written and then `Get` streams into the tar. `Get` checks
  the digest at the end of the stream; a mismatch aborts the export.
  Blobs are read after their rows, in digest order.
- **Output.** `--out f.tar` writes a new temporary file of mode 0600
  (`os.CreateTemp`, a name no concurrent export holds) beside `f.tar`,
  syncs it, moves it into place and syncs the directory, so a failed
  export never leaves a file that looks complete. An existing `f.tar` is
  refused, even one created during the export (the move is a hard link),
  unless `--force` is given. Where hard links are unsupported (FAT,
  exFAT, some SMB and NFS mounts) the move is a rename after a fresh
  check. A complete bundle that cannot be moved is kept under its
  temporary name, which the error names.
  `--out -` streams to stdout for piping (`ssh`, `split`); a failed
  stream leaves a tar without a manifest, which every reader refuses.
- **No bundle size limit** (ADR 0008). PAX headers carry sizes over
  8 GiB.
- **Import costs one full read for verification plus one read of each
  blob not already held,** and memory bounded by one batch, one part and
  one line; the blob offset index lives on disk.
- **Incremental bundles** (records changed since a previous bundle, blobs
  the target already has): done, amendment of 2026-12-21. The completeness
  check is the part that changes: it accepts a digest the manifest
  declares as "expected in the target", checked at preflight.

### 8. What M5-REPL-1 reuses

Replication pulls a source's change feed in this record format plus
blobs by digest. It reuses:

- **The record kinds, keys, envelope and codecs** (`internal/bundle/record`):
  the feed's `repository_changes(seq, repo, kind, key, op)` rows name the
  same kinds and the same keys, and `GET .../feed?after=<seq>` returns
  envelope lines, with `op: delete` allowed.
- **The apply path:** batch, pin and fetch missing blobs, upsert through
  the import methods with the same invariant checks and GC guard. Its
  blob source is `GET /api/v1/blobs/{digest}` instead of the tar index,
  verified by digest the same way. Replication applies with `replace`,
  because a replica is read-only and the source wins. The apply path
  carries the publish-stage and quota judgement of section 5 with its
  switches; whether a replica judges by default is for the M5-REPL-1 ADR
  to decide.
- **The selection rules** for attestations, SBOMs and promotions.
- **The seed:** a target can import a bundle and start replicating from
  its manifest's `changes_seq`.

It does not reuse the tar container or the manifest signature. The feed
is authenticated by TLS and the replication token, per request. Signing
feed pages was a possible follow-up for replication through an untrusted
relay; ADR 0058 adds it, with this section's key format and signature
entry and a signed statement of its own.

### 9. Dependencies and follow-ups

**Dependencies on other slices.**

- **M5-GC-1 (ADR 0038)** exports `meta.PinBlob`, the TP transaction it
  runs inside `Put`, for export and import to call without a `Put`. It
  merged before BUNDLE-1, which calls it.
- **The installation id.** M5-GC-1 merged first and created
  `gc_state.install_id` (migration 0013); bundles reuse it.
- **M5-QUOTA-1** supplies the quota check import calls (section 5),
  merged before this branch wired it.
- **#31 and #36** merged before BUNDLE-1, which carries their
  `federation_rule` and `promotion` kinds. **#35** (SBOMs) merged
  during BUNDLE-1's review, which added the `sbom` kind.

**Recorded follow-ups**, out of scope for BUNDLE-1 and BUNDLE-2:

- sigstore keyless signing of the manifest, as an additional
  `bundle.sig` entry kind (section 3): done, amendment of 2026-12-21;
- `--repos` naming a group expands to its members' content (today it is
  an error that lists them): done, amendment of 2026-12-21;
- `--map src=dst` to import a repository's records under another name:
  done, amendment of 2026-12-21;
- incremental bundles (section 7): done, amendment of 2026-12-21;
- signed replication feed pages (section 8): done, ADR 0058.

## Consequences

- An air-gapped installation is filled from one signed file: hosted
  content, images with their referrers, attestations, SBOMs, the
  promotions log, the proxy cache, runtime configuration and the OSV
  snapshot. It then judges every read itself.
- Bundles and replication share one record format and one apply path, so
  a new table is added once for both: a record kind with a version, a
  key, an export query and an import method. A slice that adds a table
  with state worth moving must add its kind, or list the table under
  "never carried" with a reason in `internal/bundle/kinds.go`; a test
  compares that list against the migrated schema, as ADR 0038's test
  does for digest columns.
- A newer source cannot feed an older target when a kind has changed;
  the error names the kind and version. Targets are expected to upgrade
  first.
- Import never deletes. Deletions need replication or an operator.
- Import is as strict as a client publish: the target's promote- and
  publish-stage rules and its quota judge every hosted unit unless an
  admin passes `--skip-publish-policy` or `--ignore-quota`, both audited.
  An air-gapped import costs one policy evaluation per changed file per
  stage; an unchanged re-import costs none.
- BUNDLE-2 adds a migration: `bundle_imports`, `promotions.origin`, the
  `import` action in three history CHECK constraints, the
  `import_refuse` audit action, and, if GC-1 has not merged, the
  installation id (section 9). `meta.LockBundleImport` is a new lock
  name.
- No new dependencies: `archive/tar`, `crypto/ed25519`, `encoding/json`.
- Tests required, beyond the usual coverage: an in-memory round trip of
  every kind (export, verify, import into an empty store, compare); byte
  determinism of two exports of one snapshot; tamper tests (a byte in a
  blob, a part, the manifest, the signature; a missing, extra, duplicate
  or reordered entry), each refused before any write; a repeated import
  writing nothing and evaluating nothing; each conflict mode; a
  publish-stage refusal and a quota refusal under each conflict mode and
  with each override flag; a provenance rule at the publish stage
  accepting an imported version because its attestation was imported
  first; a crash between batches followed
  by a resume; a GC sweep racing an import and an export on the memstore
  and Postgres; fuzz targets on the reader and record decoders; and the
  air-gap e2e test (`test/e2e/airgap_test.go`).

## Implementation status

M5-BUNDLE-1 (this ADR's first slice):

- `internal/bundle/record`: the envelope, every kind of section 2 on main
  at version 1 with strict decoders, keys, digests and validation.
- `internal/bundle`: the container (section 1), signing and keys
  (section 3), `Export` (sections 6 and 7) and `Verify` (section 4's
  verification pass); `kinds.go` lists the tables never carried.
- `meta.Exporter`: the snapshot iterators, on Postgres and the memstore.
- `stowhouse export` and `stowhouse bundle verify`.

| Predicate | Test |
|---|---|
| Round trip of every kind (export, verify, decode, compare) | `TestExportRoundTripEveryKind`, `record.TestRoundTripEveryKind`, `record.TestMetaRoundTrip` |
| Byte determinism of two exports of one snapshot | `TestExportDeterministic` |
| Tamper: a byte in a blob, part, manifest or signature; a missing, extra, duplicate or reordered entry, refused | `TestVerifyRefusesTamper`, `TestVerifyReorderedBlobs`, `TestVerifyRefusals`, `TestVerifyTruncated` |
| Signatures: any trusted key, rotation, unsigned only with `--allow-unsigned` | `TestVerifySignatures`, `TestExportOptionsRequired`, `TestParseSignatures` |
| Selection: `--repos`, attestations and SBOMs by version, promotions by either side, groups refused | `TestExportSelection`, `TestExportRefusesGroupAndUnknown` |
| SBOM documents carried and required | `TestExportRoundTripEveryKind`, `TestVerifyRefusals/missing_sbom_document`, `meta.TestFakeExportScans` |
| Export pins: a blob whose row is deleted mid-export is not swept; pins renewed, also when the record pass outlasts their lifetime; pins batched | `TestExportPinKeepsBlobFromGC`, `TestExportRenewsPins`, `TestExportPinsOutliveTTL`, `TestRenewingReader`, `TestExportBatchesPins`, `meta.TestPinBlobsBatch`, `meta.TestPinBlobsOnFake` |
| Container: only `path`, `size`, `mtime` PAX records; nothing after the archive; canonical manifest | `TestVerifyRefusesPAXRecords`, `TestVerifyRefusesTrailingData`, `TestVerifyRefusals/manifest_not_canonical` |
| A tag's manifest and a manifest's blob links are in the bundle | `TestVerifyRefusals/tag_without_manifest`, `TestVerifyRefusals/blob_ref_without_link` |
| Verification memory bounded before the signature check | `TestVerifyMemoryBounds` |
| One failing and one verifying signature: accepted | `TestVerifyOneBadOneGoodSignature` |
| `upstream_url` exported without credentials | `record.TestArtifactURLStripped` |
| `--out`: mode 0600, existing file refused without `--force`, no planted symlink followed; no hard links falls back to a rename; a complete bundle is kept on a placement failure | `TestCLIExportOutputFile`, `TestPlaceRefusesRace`, `TestPlaceWithoutHardLinks`, `TestPlaceWarnsOnLeftoverTemp`, `TestCLIExportKeepsBundleOnPlacementFailure` |
| Pins renewed while export is blocked writing | `TestExportRenewsWhileStalled`, `TestExportBackgroundRenewalFailure` |
| Missing blob fails export unless `--skip-missing-cache` drops cache records | `TestExportMissingBlob` |
| `Get`'s digest check aborts export | `TestExportCorruptBlob` |
| Parts bounded; OSV in parts of 10 000 | `TestExportPartsSplit`, `TestExportOSVParts` |
| OCI manifests children first | `TestChildrenFirst`, `TestVerifyRefusals/manifest_order` |
| Every table carried or listed with a reason | `TestEveryTableCarriedOrListed` |
| Snapshot: order, selection, isolation (memstore and Postgres) | `meta.TestInMemoryExport`, `meta.TestPostgresExport` |
| Fuzz: container walk, manifest, signatures, record decoders | `FuzzVerify`, `FuzzParseManifest`, `FuzzParseSignatures`, `record.FuzzDecode` |

M5-BUNDLE-2 (import):

- `internal/bundle`: `Import` (sections 4 and 5 and import's half of
  section 6): the verify pass with the on-disk blob offset index
  (`index.go`: 48-byte sorted records in a temporary file, binary search
  with `ReadAt`), the preflight (`import_preflight.go`), the apply pass
  and its plans per kind (`import_apply.go`), `QuotaChecker` with the
  `UsageQuota` default (`meta.CheckQuota`), and `PolicyEngines` (the target's rules over
  the stored facts).
- `meta.Imports`: the write methods the client paths do not have
  (hosted name claims, promotions with their `origin`, runtime rows and
  federation rules keeping the source's times and actors, the
  `bundle_imports` runs), on Postgres and the memstore;
  `HostedPublish.KeepFileTimes`. Migration
  `0021_bundle_imports.sql`: the `bundle_imports` table (its two digest
  columns registered with ADR 0038's guard), `promotions.origin` with a
  unique partial index, `import` in the three history CHECK
  constraints, and `access.imported_at`.
- `stowhouse import`; exit status 3 when another import holds
  `meta.LockBundleImport`.

Decisions taken while implementing, where sections 4 to 6 left a choice
or the code differed:

- **A batch is planned whole, then written object by object.** Each
  record of a batch is compared and judged first; under `fail` a
  conflict or refusal anywhere in the batch stops the run before any of
  the batch is written. The writes then go through the existing store
  methods (`PutHosted`, `PutOCIManifest`, `LinkOCIBlob`, `PutAttestation`
  and so on), one transaction each, which keeps every invariant check
  in one place instead of a second batch-wide transaction path. A
  client write landing between plan and write is reported as a conflict
  (`fail` stops; a re-run finds the rest identical).
- **Guard refusals are retried once.** A batch whose write fails with
  `meta.ErrBlobUnpinned` (a pin lapsed) is re-pinned and redone once;
  any other error fails the run, records it `failed` in
  `bundle_imports` with the error, and leaves the committed batches.
- **Nothing unverified is applied.** Import reads the record parts
  again after Verify (for the preflight and the apply). Each part is
  read whole and checked against the verified manifest's part (path,
  size, SHA-256, record count, in order) before any of its records is
  used, so a file rewritten after verification fails the run
  (`ErrChanged`) instead of applying unsigned records. Blobs were
  already safe: each is `Put` with its expected digest.
- **Runtime configuration needs flags.** Runtime rules and repositories
  decide what proxies fetch and which rules judge; federation rules
  grant outside identities access. A bundle carrying any is refused at
  the preflight unless `-import-config` is given, and federation rules
  need `-import-federation` as well. An unsigned bundle's configuration
  is refused even then. Each configuration row written is audited.
- **The cluster lock is taken before the preflight**, so the runtime
  configuration it validates against cannot change before the apply.
- **Resume.** A run resumes the latest unfinished run of the same
  bundle only when its options are the same (else it starts over).
  Resumed records are planned again, not skipped: they come back
  identical (counted as resumed), and refusals are decided again, so
  what depends on a refused unit is refused again. A tag or dist-tag
  whose target is gone at write time is a dependency refusal.
- **Late records.** A runtime group (its members may sort after it) and
  an OCI referrer (its subject may sort after it) are applied after the
  other records of their kind; a referrer of a refused manifest is
  refused with it, as an index listing it and a tag naming it are.
- **Conflicts count as refusals for dependents.** A version the target
  keeps as its own under `skip` is not retagged by the bundle's
  dist-tags, which meant the bundle's bytes.
- **Name claims need a version.** A hosted name claim is written only
  when the target holds a version of the name, or just before the
  import writes one; a claim whose every version was refused, or a bare
  one, is refused and audited, so a bundle cannot shadow a public name
  behind a group with a claim alone. An oci image name's claim is the
  exception (ADR 0041, as amended 2026-12-17): it is written as the
  source holds it, also bare, since a bare claim is what keeps a deleted
  image name internal, and a blob link alone already holds a name.
- **Attestations are re-verified by the target.** The source's
  `verified`, `result`, `trusted_root_id` and `verified_at` are cleared;
  the provenance rules verify the bytes against the target's root.
- **Retention.** Every unit an import writes gets `access.imported_at`
  (migration 0021) and `last_accessed` at the import (`MarkImported`,
  whether or not access tracking is on), on every exit of the batch (a
  stop, an error, a cancelled context), and a unit a later run finds
  identical is marked if it never was, so a target an interrupted run
  left unmarked heals. (As amended on 2026-12-19, below: the units are
  also marked before the batch's first write.) Retention counts a unit's age
  from the later of its own time and `imported_at`, for `min_age`,
  `older_than` and the conditional deletes' rechecks, so the next
  retention run does not delete months-old content that just arrived.
  OCI tags are pushed at the import (`updated_at` is the import time):
  the record carries no tag time (version 1), and a tag the import moved
  must not rank as the oldest.
- **Replace forgets cached decisions.** A hosted version write passes
  `HostedPublish.Forget`, which deletes the cached policy decisions in
  the same transaction under the coordinates the version was judged by
  (a PyPI file's version normalised from its path) when the write
  replaces the target's version or creates it, as a promotion does: a
  decision cached before the target held the version was reached on a
  copy it deleted.
- **Promotions** keep the source's id as `origin`
  (`<install>/<id>`); an imported promotion with an `origin` the target
  holds is identical. Re-exporting from the target names the target, so
  a promotion carried twice gets one origin per hop.
- **Quota.** `ImportOptions.Quota` is a `QuotaChecker` asked with the
  unit's net bytes (a replacement's size less what it replaces) and the
  net bytes the batch has admitted to the repository but not written;
  an error wrapping `ErrOverQuota` refuses the unit, any other fails
  the run. The default `UsageQuota` is `meta.CheckQuota` over the
  repository's committed usage plus those pending bytes, against its
  `quota.max_bytes` (ADR 0044); a unit that adds nothing net is never
  refused (as amended on 2026-12-19, below: a unit that adds bytes is
  checked also after a larger shrink, and a refused write releases its
  pending bytes). That check is advisory: every hosted, blob link and
  manifest write also passes `quota.max_bytes` as `MaxBytes` to its own
  transaction (unless `--ignore-quota`), whose usage trigger is the
  binding check. A write the trigger refuses is a quota refusal like the
  early one (its dependents refused, the run stopped under `fail`).
  Blob links are written with the size of the blob the bundle streamed
  and checked like any unit, and a manifest over a refused link is
  refused as a dependency. Each import write is one store call in one
  repository's transaction, so usage rows of two repositories are never
  locked by one import transaction (ADR 0044's deadlock rule).
- **The air-gap e2e test** (`TestAirGap`) carries hosted npm, PyPI and
  OCI content to a target with no upstream configured at all, so it does
  not exercise `max_stale`; `fetched_at` being kept is checked by
  `TestImportRoundTripEveryKind`, and `docs/operations.md` tells
  operators to set `max_stale`.

| Predicate | Test |
|---|---|
| Round trip: export, import into an empty target, export again: every record the same (attestation verification cleared) | `TestImportRoundTripEveryKind`, `TestAirGap` |
| A repeated import writes nothing and judges nothing | `TestImportRepeatIsNoop`, `TestCLIImport` |
| `fail` stops before the batch, `skip` keeps the target's row, `replace` writes the bundle's (hosted, generic files, runtime rows) | `TestImportConflictModes`, `TestImportRuntimeAndFileConflicts` |
| Record parts changed after Verify (before the preflight or the apply) fail the run with nothing of them applied; a part that is not the manifest's next is refused, never a panic | `TestImportRefusesRecordsChangedAfterVerify`, `TestEachRecordRefusesOtherParts` |
| Runtime configuration only with `-import-config` (federation also `-import-federation`), never unsigned; each row audited | `TestImportConfigNeedsFlags`, `TestImportUnsigned`, `TestCLIImport` |
| Target publish/promote rules refuse what they would refuse a client, per mode; `--skip-publish-policy` lifts it; dry-run rules reported | `TestImportPolicyRefusal` |
| OCI manifests judged at the publish stage; a refused manifest refuses its index, its referrers and its tags | `TestImportOCIDependents`, `TestImportReferrerOfRefusedManifest` |
| A version kept as the target's refuses the dist-tags naming it | `TestImportConflictRefusesDependents` |
| Quota refusal handled like a policy refusal; `--ignore-quota` lifts it; a failing check fails the run; the batch's pending bytes count | `TestImportQuotaRefusal`, `TestImportQuotaSeesPendingBytes` |
| The default check is `meta.CheckQuota` over usage; the binding check is `MaxBytes` on each write; blob links carry their streamed size | `TestImportQuotaFromUsage`, `TestUsageQuota`, `TestImportQuotaBindingInWrite`, `TestImportBlobLinkSize` |
| Attestations and SBOMs before versions: the target's real provenance rule admits a version with its bundled provenance and refuses it without | `TestImportProvenanceSeesAttestations` |
| Imported attestations carry no verification result of the source's | `TestImportClearsAttestationVerification` |
| Name claims only with a version of the name; refused claims audited | `TestImportClaimsNeedAVersion` |
| Nothing written before verification and preflight pass (tamper, unknown repository, wrong type or format, invalid runtime config, unsigned) | `TestImportRefusesBeforeWrite`, `TestPreflightTypes`, `TestImportInvalidRuntimeConfig`, `TestImportRuntimeNameMismatch`, `TestImportUnsigned` |
| Not seekable, missing options, lock held | `TestImportOptionsRequired`, `TestImportLocked`, `TestCLIImport` |
| Crash and resume, with policy on: refusals decided again; other options start over | `TestImportResume`, `TestImportResumeWithPolicy` |
| GC racing an import: a copied, pinned blob is not swept; a lapsed pin is retried; other failures fail the run cleanly | `TestImportGCRace`, `TestImportRetriesLapsedPin`, `TestImportStoreErrors` |
| Every blob write passes the Put's pin; `bundle_imports` digests registered and guarded | `meta.TestGuardedWritesPassPins`, `meta.TestRegisteredWritesUseHelpers`, `meta.TestGCSQLLockFirst`, `meta.TestPostgresGC`, `meta.TestBlobRefColumnsHaveGuardTrigger`, `meta.TestBlobRefColumnsIndexed` |
| Store import methods: claims, promotions by origin, runtime rows and federation rules with `import` change rows, runs, kept file times, decisions forgotten on replace, `imported_at` | `meta.TestInMemoryImports`, `meta.TestPostgresImports` |
| Imported content is as young as the import for retention; imported tags are pushed at the import; units are marked on every exit and healed when found identical | `TestImportNotRetentionEligible`, `TestImportRetentionClock`, `TestImportMarksOnEveryExit`, `meta.TestInMemoryImports/MarkImported` |
| A replace forgets cached decisions under the judged (normalised) coordinates | `TestImportReplaceForgetsJudgedCoordinates`, `meta.TestInMemoryImports/HostedForget` |
| Referrers after their subjects, also chains; a claim exists only with its version, even when the version's write fails | `TestOrderLate`, `TestImportClaimFollowsItsVersion` |
| Dependency confusion: imported names claimed as the client path claims them | `TestImportRoundTripEveryKind`, `TestFileClaims`, `TestImportClaimsNeedAVersion` |
| Offset index: lookup, order, corruption; offsets Verify records hold their blobs | `TestBlobIndex`, `TestBlobIndexCorrupt`, `FuzzBlobIndex`, `FuzzVerify` |
| Real clients install from the air-gapped target | `TestAirGap` (npm, uv, pip, crane) |


## Amendment (2026-12-19): reservations, placement and marks at import (#268)

Sections 4 and 5 and the implementation status above describe an import
that plans a batch, then writes it, then marks what it wrote. Four gaps
between those steps are closed here, and one question of the preflight is
settled. Everything applies to a replicated page as well (ADR 0045),
which is applied by the same code, except the parts about runtime
configuration, which a page does not carry.

### The imported mark is made before the write

The status above marks a batch's units after the batch (`MarkImported`
"on every exit of the batch"). A unit is written with its source's times,
so a retention run that met it between its own write and that mark aged
it from the source's times: `keep_last` deleted the older version of a
package that had just arrived, `older_than` a file, and the import still
reported both written. That held for hosted versions and files, Maven
SNAPSHOT builds, OCI manifests and cached artifacts.

The marking rule is now:

- Before the first write of a batch, every unit the batch is about to
  write is marked (`access.imported_at` and `last_accessed` at the
  import). Retention's conditional deletes read the mark in their own
  transaction with the access row locked, so a run that planned a delete
  before the mark keeps the unit when it rechecks.
- A unit whose write is then refused (the binding quota check, a
  conflict a client created meanwhile) or fails keeps the mark. The mark
  only keeps: if the target holds its own copy of the unit, that copy is
  as young as the import for retention; if it holds none, the access row
  is an orphan, swept like any other once it is older than
  `retention.min_age`. A unit that a later import writes is marked by
  that import.
- The units written are marked again when the batch ends, however it
  ends, as before. A client's delete between the first mark and the
  write removes the access row with the unit, and the second mark puts
  it back. A unit found identical is still marked only if it never was.

Considered: writing `imported_at` in each unit's own transaction. It
closes the same gap without marking a unit whose write fails, and without
the second mark, but it changes the store's write methods for four unit
kinds in two stores (`PutHosted`, `PutOCIManifest`, `PutArtifact` and
their in-memory twins) and the triggers' view of the access table. Taking
retention's lock for the length of a batch was not considered further: an
import and a retention run would then wait for each other.

### A write the transaction refuses gives its bytes back

Planning reserves each admitted unit's net bytes in the batch's pending
counts, per repository and per namespace, and section 5's early check
adds them to the committed usage. When a write's transaction refused a
unit the plan had admitted (a client filled the repository or the
namespace in between), the reservation stayed, and units planned after
it had been refused for bytes that never arrived.

- A unit's reservation is released when its write has been tried: written,
  the store's usage shows its bytes; refused or failed, nothing does.
- Once a write of the batch was refused by its transaction, each unit of
  the batch that the plan had refused by the quota, or for depending on a
  refused unit, is planned again when the write loop reaches it, against
  the store's usage (which holds what the batch has written) and the
  reservations of the units still to be written. One that fits now is
  marked and written.
- A manifest asks again, just before its write, whether anything it
  lists (its subject, a child manifest, a blob) was refused. A child of
  its own batch refused by its write makes the index a dependency
  refusal, where the store would answer `ErrOCIRefUnknown` and fail a
  `skip` or `replace` import. This holds for `quota.max_bytes` and
  `quota.namespaces`.
- Under `-on-conflict fail` nothing changes: the first refusal stops the
  run, and the units of the batch written before it stay written.

`UsageQuota.CheckImport` now checks every unit that adds bytes against
the repository's usage after the batch's earlier units, also when those
shrank the repository by more than the unit adds. A repository over a
lowered quota refuses growth until it is below it, as the write does and
as the namespace check already did. The namespace check reads one
counter (`meta.Usage.GetNamespaceUsage`), once per batch and namespace,
where it listed all of a repository's namespaces.

The early checks stay advisory: the write's transaction binds.

### A version's files lie where its handler serves them

`wellFormed` checked the placement of a Maven version's files by their
directory, and of an npm version's tarball. Every hosted handler derives
the package it serves, authorizes and judges a file as from the file's
path, so the check now covers every format a `hosted_version` record may
go into, and is the handler's own rule in each case:

| Format | A file of version `v` of `name` |
|---|---|
| Maven | `<group path>/<artifactId>/<v>/<file>`, the file named `<artifactId>-<v>` followed by `.` or `-`, or a timestamped build of a SNAPSHOT version; not a checksum (`maven.HostedFilePath`) |
| npm | the tarball `<name>/-/<base>-<v>.tgz` |
| PyPI | `<project>/<version as the file spells it>/<file>`, a distribution file of the project whose spelled version is the release `v` (`pypi.HostedFilePath`) |
| apt | `pool/<component>/<prefix>/<name>/<name>_<v without epoch>_<arch>.deb` (`apt.HostedFilePath`) |
| rpm | `Packages/<letter>/<name>-<version>-<release>.<arch>.rpm` for `v` = `[<epoch>:]<version>-<release>.<arch>`; an uploaded document (updateinfo, comps) has one file, at the path that is its name (`rpm.HostedFilePath`) |

PyPI, apt and rpm names have no quota namespace, which is why they were
left out. They are checked for the other half of the reason: a file at
`acme/1.0/acme-1.0.tar.gz` under a record named `free` is served to
whoever may read `acme`, judged at download as `acme`, and listed by the
apt and rpm indexes as the package its file name spells, while the
import's policy judged `free`. An rpm version named like a document and
carrying a package file was judged as a package before; it is now
refused as misplaced.

### What the preflight calls these refusals

A record that declares a size its blob does not have is `ErrInvalid`,
alone: the bundle is wrong whatever the target. A misplaced file is
`ErrPreflight`, and still wraps `ErrInvalid`: where a version's files
belong is decided by the format of the target's repository of that name,
so it is the target that refuses the bundle, and like every preflight
refusal it leaves nothing written. A replicated page keeps `ErrPage` with
`ErrInvalid` for both.

### Runtime repositories between the preflight and the write

- **A resumed run.** A proxy the target holds exactly as the bundle has
  it is a member a group of the bundle may name, also when its credential
  variable is unset where the command runs. A run that wrote the proxy
  and stopped before the group can so be run again without the variable,
  as a replay of a finished import already could. A proxy of the target's
  own, held differently, stays no member while its variable is unset.
- **Every repository is checked again when it is written**, not only one
  with credentials. The preflight validates the bundle's repository only
  where it judged that the import would write it. Under `fail` or `skip`
  it did not when the target held the name with a specification of its
  own, and an admin deleting that repository before the import reached it
  had the bundle's written unvalidated. The write-time check now runs the
  whole validation (the file, the effective rules, a group's members, the
  credential variables), and also refuses a repository whose type or
  format is not the one the bundle's content was checked against.
- **A failure of that check fails the run**, as a credential failure
  did, and writes nothing of the repository. The alternative, refusing
  the one repository and going on, would have to refuse every record
  naming it and every group listing it as dependents, for a case that
  needs an admin to change the same repository in the seconds between the
  preflight and the write; running the import again judges the target as
  it now is.

### Tests

| Predicate | Test |
|---|---|
| A retention run between a unit's write and the end of its batch deletes nothing imported; a mark of a refused write changes nothing a later import does not | `TestImportMarksBeforeItWrites`, `TestImportMarkOfARefusedWriteOnlyKeeps`, `TestImportMarksOnEveryExit` |
| A write-refused unit's bytes are released and a unit refused for them is written; its index is a dependency refusal, for both limits | `TestImportReleasesRefusedReservation`, `TestImportWriteRefusedChildRefusesItsIndex` |
| The repository's early check holds growth after a larger shrink to the limit | `TestUsageQuotaChecksGrowthAfterAShrink` |
| One counter read per namespace and batch; the single-counter read on both stores | `TestImportReadsNamespaceUsageOncePerBatch`, `meta.UsageConformance` |
| Placement per format, in the handlers and at import | `maven.TestHostedFilePath`, `pypi.TestHostedFilePath`, `apt.TestHostedFilePath`, `rpm.TestHostedFilePath`, `TestMisplacedFile`, `TestApplyPageRefusesMisplacedMavenFile`, `TestApplyPageRefusesMisplacedPyPIFile`, `TestImportRefusesMisplacedPyPIFile`, `TestImportRPMMetadataDocumentsSkipPackagePolicy` |
| A false size is `ErrInvalid`, a misplaced file `ErrPreflight` and `ErrInvalid` | `TestImportRefusesFalseSizes`, `TestImportRefusesMisplacedMavenFile`, `TestImportRefusesMisplacedNPMFile` |
| A resumed run writes the group of a proxy it wrote without the variable; a repository is validated when it is written | `TestImportResumesAfterCredentialedProxy`, `TestImportGroupNeedsUsableMember`, `TestImportValidatesRepositoryWhenItWrites`, `TestImportChecksCredentialsWhenItWrites` |


## Amendment (2026-12-21): keyless signing, group expansion, `-map` and incremental bundles (#167)

Section 9 recorded four follow-ups. Each is settled here; none changes the
container layout, so `format_version` stays 1. Each is scored with the
weights correctness and safety 0.35, compatibility with existing
deployments and contracts 0.25, operating cost 0.20, implementation risk
and size 0.20.

### Keyless signing of the manifest

**Decision.** `bundle.sig` may hold, besides Ed25519 entries, entries
`{"alg": "sigstore", "bundle": <sigstore bundle>}`. The sigstore bundle is
a message signature (Fulcio certificate, Rekor entry with its inclusion
proof) over the SHA-256 of the exact bytes of `bundle.json`, which is what
`cosign sign-blob --bundle` produces for that file. The Ed25519 entry's
fields `key_id` and `sig` are absent from a sigstore entry and its
`bundle` from an Ed25519 one; `ParseSignatures` refuses any other shape.
`MaxSignatures` rises from 64 KiB to 256 KiB (a sigstore bundle is about
7 KiB).

- **Export.** `-sigstore-token-env NAME` names the environment variable
  holding an OIDC identity token (as `-signing-key-env` names a key, the
  value is never logged or put in an error). Export generates an ephemeral
  key, has Fulcio certify it for the token's identity, signs the manifest,
  has Rekor log the signature and writes the bundle as an entry
  (`internal/sigstore.SignBlob`, sigstore-go's `sign` package).
  `-fulcio-url` and `-rekor-url` default to the public-good instances. It
  may be combined with `-signing-key-env`: both signatures are written. It
  needs the network at export time only.
- **Verification.** A reader names who may have signed, as ADR 0025's
  policies do, always explicitly: `-trusted-identity ISSUER=SUBJECT`
  (repeatable, exact) or `-trusted-identities FILE` (a JSON list of
  `{issuer|issuer_regex, subject|subject_regex}`; a regular expression
  matches the whole value). Import verifies against the trusted root the
  node's `supply_chain.sigstore` configures; `bundle verify` against
  `-sigstore-trusted-root FILE` or the public-good root embedded in the
  build. Verification is offline: the certificate chain, the signed
  certificate timestamp and the log entry's inclusion proof are checked
  against the root. A bundle is accepted if any signature verifies under
  a trusted key or a trusted identity; a bundle that carries signatures
  none of which verifies is refused even with `-allow-unsigned`, as
  before. The id recorded in `bundle_imports.key_id` and the audit event
  for a keyless signer is `sigstore:<subject> (<issuer>)`.
- **The stale root.** Section 3 chose a long-lived key over keyless
  because the air-gapped side's trusted root is the one most likely to be
  stale. That remains the cost of keyless: a signature made under a
  certificate chain or log key the reader's root does not know is
  refused. The operator carries a current `trusted_root.json` to the
  air-gapped side (`stowhouse` embeds the snapshot of its build date) and
  can sign with a key as well while the roots are being moved.
- **Older builds.** A build without this amendment refuses a `bundle.sig`
  with a sigstore entry as one of an unknown algorithm: it fails closed,
  also when an Ed25519 signature that it could check is present. Export
  keyless bundles only for targets that have been upgraded.

| Option | Correctness and safety 0.35 | Compatibility 0.25 | Operating cost 0.20 | Risk and size 0.20 | Total |
|---|---|---|---|---|---|
| A. A `sigstore` entry kind in `bundle.sig` (chosen) | 5 | 4 | 4 | 4 | 4.35 |
| B. A new tar entry `bundle.sigstore.json` after `bundle.sig` | 5 | 2 | 4 | 3 | 3.65 |
| C. A DSSE attestation in `bundle.sig` that names the manifest digest as its subject | 5 | 3 | 3 | 2 | 3.50 |
| D. No format change: operators run `cosign sign-blob` on the file and carry the sidecar | 3 | 5 | 4 | 5 | 4.10 |

Evidence: A and B and C sign the same bytes; the signed object is bound to
the file in A, B and C and not in D (a moved file loses its sidecar, and
import cannot require one; `verify.go` reads only what is in the tar). B
changes the entry order that every reader walks (`Verify`'s stages, the
"no others" rule of section 1), which is a `format_version` bump and
refusal by every released reader for every bundle, signed keylessly or
not, once exporters upgrade. C needs the in-toto envelope and a predicate
type for no gain over a message signature over the manifest's digest. A
costs a refusal, by older readers, of bundles that carry the new entry
only (`ParseSignatures`). A beats D by 0.25, so it is chosen; D remains
possible with no code.

### `-repos` naming a group

**Decision.** A group named in `-repos` is replaced by its members, each
once. Groups do not nest (ADR 0019), so there is one level. A group with
no members or naming a member the source does not know is an error. The
manifest's `selection.repos` lists the repositories exported, not the
groups named, so a replication seed (`Seed`) and an import see what the
bundle holds; the export report and the command print each group and its
members. Naming the members yields the same bundle, byte for byte.

| Option | Correctness and safety 0.35 | Compatibility 0.25 | Operating cost 0.20 | Risk and size 0.20 | Total |
|---|---|---|---|---|---|
| A. Expand to members (chosen) | 5 | 5 | 4 | 5 | 4.80 |
| B. Keep the error that lists the members | 3 | 5 | 5 | 5 | 4.30 |

Evidence: B is today's `checkSelection`; the operator who names a group
means what it serves, and the members are what holds data (ADR 0019).

### `-map src=dst` on import

**Decision.** `stowhouse import -map SRC=DST` (repeatable;
`ImportOptions.Map`) writes every record that names repository `SRC` into
the target's repository `DST`. The renaming happens when the importer
reads a record after verification (`record.RenameRepos`), so the signed
bundle and its checks are untouched, and the preflight, the policy and
quota judgement, the pins and the writes all see the target's name. It
covers the hosted, OCI, cache and promotion records (a promotion's source
and target). The preflight refuses, with nothing written: a destination
the target does not have or of another type or format, a source the
bundle holds no records for, two sources mapped to one destination, a
repository mapped to itself, a promotion that the mapping makes go from a
repository to itself, and any bundle that carries runtime repositories,
runtime rules or federation rules, which name repositories inside their
specifications that a rename cannot reach: export configuration
separately and import it without `-map`. Swapping two names is allowed
(the mapping is applied once). The run's options record the mapping, so
resuming with another is a new run. `stowhouse replication seed` refuses
a run that renamed, as an import "writes each repository under the name it
has in the bundle" (`Seed`), and says to re-seed.

| Option | Correctness and safety 0.35 | Compatibility 0.25 | Operating cost 0.20 | Risk and size 0.20 | Total |
|---|---|---|---|---|---|
| A. The importer renames each record after verification (chosen) | 4 | 5 | 5 | 4 | 4.45 |
| B. Export renames (`-map` on export) | 4 | 3 | 3 | 4 | 3.55 |
| C. Rewrite and re-sign the bundle file | 2 | 2 | 3 | 2 | 2.20 |

Evidence: B gives one bundle per target naming scheme, and a bundle then
names repositories its source does not have, which breaks the cursor
check of a seed and the audit trail from source to target. C breaks the
signature chain of section 3 on purpose. A leaves a bundle usable by any
target. Configuration records: refusing them scores correctness 5 and size
5 against 2 and 2 for rewriting the specifications (a rule can name a
repository in a scope, a group in its members, a federation rule in its
claims), so the refusal is chosen.

### Incremental bundles

**Decision.** `stowhouse export -since BUNDLE` (repeatable;
`ExportOptions.Since`, `ReadBase`) writes a bundle of what changed since
the earlier bundle(s) named:

- **Records.** A record is written when the base does not carry its
  kind and key, or carries it with another line (the SHA-256 of the
  encoded line). The base's record parts are read from the file
  (about 100 bytes of memory per base record); its blob entries are
  listed by name only, so a tar reader on a file skips their contents.
  The base is **not verified**: it tells export what to leave out and
  authenticates nothing, and the bundle that results is verified in full
  by its importer. A base from another installation (`source.install_id`)
  is refused. With several `-since` bundles, a later one overrides an
  earlier one's record of the same key; `-since` the whole chain gives the
  smallest increment, and `-since` the last increment alone gives a larger
  but correct one.
- **Units.** An OCI image (its blob links, manifests and tags) and an OSV
  ecosystem (its parts) are written whole when any of their records
  changed, because a reader checks them against each other (`Verify`: a
  tag names a manifest the bundle carries, a manifest lists blobs its
  links carry, parts are consecutive). Every other kind is written record
  by record. Deletions are not carried, as ever: import never deletes.
- **Blobs.** A blob the written records reference that the base carried
  (or expected) is not written. The manifest lists them, sorted, in
  `incremental: {"since": <base bundle id>, "expected_blobs": [...]}`,
  which is signed with the rest. `Verify` accepts a referenced blob that
  is not carried only if it is listed, and refuses a list that names a
  blob no record references or one the bundle also carries, so
  `bundle verify` proves completeness offline. Older builds refuse the
  unknown manifest field: an increment is never read as a complete
  bundle.
- **Import.** The preflight, before it reads a record, checks that the
  target holds every expected blob and names the first missing ones with
  "import the earlier bundle first"; nothing is written. It also reports
  whether the target has a finished import of `since`
  (`ImportReport.BaseImported`); when not, it warns and goes on, since the
  blobs are present and the target may have the base's content some other
  way. A record the target holds differently (a moved tag or dist-tag, a
  newly deprecated version) is a conflict as for any bundle: use
  `-on-conflict replace` to apply increments, or `skip`. The default
  stays `fail`, so a changed row is never overwritten without being asked.
- **Replication seed.** `stowhouse replication seed` refuses an
  incremental bundle: its cursor is the source's state only if every
  earlier bundle was imported, which the target cannot tell.

| Option | Correctness and safety 0.35 | Compatibility 0.25 | Operating cost 0.20 | Risk and size 0.20 | Total |
|---|---|---|---|---|---|
| A. Diff against earlier bundle file(s) by record line and blob entry (chosen) | 4 | 4 | 4 | 3 | 3.80 |
| B. Records after a change-feed sequence (`-since-seq N`) | 2 | 3 | 5 | 2 | 2.85 |
| C. The target exports an inventory of what it holds, carried back | 5 | 3 | 2 | 2 | 3.30 |

Evidence: B depends on the feed of ADR 0045, which exists for the kinds
and repositories replication follows, prunes its tombstones behind a
horizon and says nothing of what the target holds, so a gap would drop a
record silently. C is exact but needs a new command on the air-gapped side
and a second transfer, and an inventory of every blob digest the
installation holds. A errs only toward writing more (a changed line is
written, an unknown record is written), and the preflight proves the
blobs it leaves out.

Declaring the left-out blobs in the manifest (chosen) against a flag with
the check at import alone: 4.15 against 3.85 (correctness 5 against 3: an
incomplete bundle is found by `bundle verify` rather than at the target;
operating cost 4 against 5: the list is in the manifest, bounded by
`MaxManifest` of 16 MiB, which holds about 200,000 digests). The choice is
within 0.3, past the 0.2 margin, so it stands.

### Tests

| Predicate | Test |
|---|---|
| A group named in `-repos` is exported as its members, once each; the same bundle as naming them | `TestExportExpandsGroups`, `TestExportUnknownAndBrokenSelection`, `TestCLIExportGroup` |
| `-map` writes every record under the destination, swaps names, records the mapping, and refuses each bad mapping before writing | `TestImportMapRenamesRepositories`, `TestImportMapRefusals`, `TestCLIIncrementalAndMap` |
| An increment carries changed records and whole changed units, leaves out and lists the blobs the base carried, chains over bases, and refuses a base of another installation or one that is damaged | `TestIncrementalExportCarriesOnlyChanges`, `TestIncrementalChain`, `TestIncrementalExportRefusals` |
| `Verify` accepts exactly the declared left-out blobs | `TestIncrementalVerifyIsExact` |
| Import refuses an increment whose blobs the target lacks, writes nothing, applies it over the base with `replace` | `TestIncrementalImport` |
| A keyless signature verifies under a trusted identity and root only; a changed manifest, another identity, no trust and `-allow-unsigned` refuse; a failing or junk signer fails the export; signature entries have one shape each | `TestKeylessSignature`, `TestKeylessWithKey`, `TestKeylessSignerFailures`, `TestSignatureEntryShapes`, `TestCLIVerifyKeyless`, `TestCLIKeylessAndMapUsage` |
| `SignBlob` needs a token, asks Fulcio first and never echoes the token | `TestSignBlobNeedsToken`, `TestSignBlobFulcioRefuses` |

Not exercised here: a signature made against the live public-good Fulcio
and Rekor, which needs the network and an OIDC token. `SignBlob` is a thin
use of sigstore-go's `sign` package; everything after it (the entry, the
verification, the identity policy) is tested with the fake sigstore.

## Amendment (2026-12-23): custom properties (ADR 0098, #378)

`hosted_version` and `hosted_file` gain the optional field `properties` without
a new `v`. It is left out when there are none, so an earlier importer reads a
bundle without properties and refuses, strictly as before, one that has them:
the refusal a new `v` stands for, without refusing the bundles it could read.
Import is described in ADR 0098, decision 11 (`TestImportProperties`).
