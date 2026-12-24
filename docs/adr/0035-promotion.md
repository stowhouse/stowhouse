# 0035 Promotion between hosted repositories

Date: 2026-11-26
Status: Accepted. Builds on ADR 0018 (hosted repositories), ADR 0020
(authorization) and ADR 0024 (the promote stage). Amended 2026-12-16 by
PROMO-3: OCI promotion (the section at the end).

## Context

M4's exit test is "only provenance-verified packages reach `prod`". A
team builds and tests a version in a staging repository and then wants
that exact version in prod: the same bytes, the same metadata, judged by
prod's rules on the way in. Without promotion the only path is to
download from staging and publish again to prod, which needs a client
for every format, a token that may publish to prod (so prod is only as
safe as every token that can write it), and leaves no record that the
version in prod is the one from staging.

Every artifact is a blob in the content-addressed store both
repositories share (ADR 0004), and attestations are stored per
coordinates and artifact digest, not per repository (ADR 0025), so the
bytes and the facts about them need no copying. What a repository holds
is its metadata rows.

## Decision

- **Promotion is a server-side copy of metadata.**
  `POST /api/v1/promotions {from, to, package, version, move?}` copies
  one version of a package and its files from a hosted repository into
  another hosted repository of the same format. The version row and the
  file rows are copied as they are: metadata, deprecation, publish time
  and publisher. A version is as old in prod as in staging, so a
  `min-age` rule on prod's reads sees the real publish time. The npm
  dist-tags are not copied; prod's packument computes `latest` as for
  any repository without one. The target claims the package name, as a
  publish does (ADR 0019). `move` also removes the version, its files
  and the dist-tags naming it from the source.
- **One transaction.** The copy, the move's removal and a row in a new
  `promotions` log table (migration `0011_promotions.sql`) are one
  transaction. The source version row is locked first (`FOR SHARE`, or
  `FOR UPDATE` for a move), so a concurrent publish, redeploy or delete
  of it lands before or after the promotion, never inside it. The
  version rows of both repositories are locked in repository name order,
  after the target's claim row, which is PutHosted's order, so neither
  two promotions in opposite directions nor a promotion and a publish
  can deadlock. Of two promotions of the same version into the same
  repository exactly one wins.
- **What is copied is what was judged.** The service reads the source
  version and its files, judges them, then hands the store the files it
  judged, with the version row it judged. The store compares them (each
  file's path, digest and size; the row's metadata by SHA-256,
  deprecation, publish time and publisher) with what the locked source
  holds and refuses with a conflict when they differ, so a redeploy in
  staging between the judgement and the copy, even a byte-identical one
  with a new publish time, or a deprecation, cannot slip anything
  unjudged into prod.
- **The target's rules judge the promotion.** Each file (a version
  without files: the version) is judged by the target's engine at the
  promote stage (`EvaluatePromote`, ADR 0024) with the source's publish
  time and the file's digest in the algorithm its ecosystem signs
  (`sha512:` for npm, `sha256:` otherwise, the form attestations are
  stored under), and then at the publish stage
  (`EvaluatePublish`), exactly as `hosted.Repo.CheckPublish` judges a
  client's publish to the target. A refusal is 422 with `rule`, `reason`
  and `stage`. A repository in policy dry-run refuses nothing; the
  would-be refusals are on the audit event and in the response. Neither
  stage uses the decision cache.
- **Authorization: read the source, write the target, no new scope.**
  The caller needs `read` on the package in the source, `write` on it in
  the target and, for a move, `delete` in the source, with the package
  path patterns of ADR 0020. A new `promote` scope was the alternative.
  It would add a fourth scope to every token, the UI and the federation
  rules, for a right that is already the conjunction of two existing
  ones: a token that may read staging and write prod could download and
  republish anyway. Authorization is decided before either repository is
  looked up, so a caller without the rights learns nothing about what
  the repositories hold or whether they exist.
- **Repository credentials, not the admin scope.** The rest of
  `/api/v1` is the admin API, open to admin tokens and sessions only
  (ADR 0015). Promotion is a CI step, so `/api/v1/promotions` takes what
  a repository takes: configuration and robot tokens and workload
  identity tokens (ADR 0023), authorized per repository as above, with
  no anonymous access. With the web UI on, a request without an
  Authorization header is identified by its session cookie: an admin may
  promote (with the CSRF check), a viewer may only list. It is mounted
  whether the web UI is on or not. `GET /api/v1/promotions` lists the
  log, newest first, showing each caller the promotions into packages it
  may read.
- **A read-only target takes promotions.** `hosted.deployment:
  read_only` refuses every client write (ADR 0018); promotion is not a
  client write. A prod repository that is read-only and filled only by
  promotion holds exactly what was promoted. The target's deployment
  still decides redeploys: with `allow_redeploy` a promotion replaces
  the target's copy (its files at other paths are removed), otherwise a
  version the target holds is 409. A move from a read-only source is
  409: it would delete from a repository that refuses deletes. Because
  a read-only target still takes promotions, `write` on a prod target is
  the right to promote into it and must be limited to trusted
  principals (the release CI token, admins); read-only keeps clients
  from publishing to prod, not principals with `write` from promoting.
  It does not weaken policy: the target's rules still judge every
  promoted file in full, at the promote and the publish stage.
- **No empty digest; no stale verdict.** An npm file stored without its
  SHA-512 is judged by the SHA-512 of its blob, streamed; a promotion
  never judges an empty digest. A promotion that replaces the target's copy
  (`allow_redeploy`) deletes the decisions cached for the version's
  coordinates in the same transaction, so a verdict reached for the old
  copy (its publish time, say) does not answer for the new one.
- **Into hosted only; from hosted only, for now.** A proxy's content is
  its upstream's and a group holds nothing, so neither is a target (400).
  Promotion from a proxy's cache needs per-format work to turn a cached
  upstream document into a hosted version; it follows in the amendment
  "Promotion extras" below (it was 400, "not supported yet"). Generic files are not supported (no version to promote; since
  [ADR 0119](0119-generic-file-promotion.md) they are promoted by path)
  and OCI (its push side, M3-OCI-2, is not merged; the manifest graph,
  blob links and chosen tags will be copied the same way).
- **Audited in both repositories.** A promotion is an audit event
  `promote` in the target ("promoted ... from staging") and in the
  source ("promoted ... to prod", or "moved"), with the promotion's ID
  and files. A refused promotion that named a target and a package is
  `promote_refuse` in the target, with the result (denied, invalid,
  not_found, conflict, refused) and, for a policy refusal, the rule and
  stage.
- **Names as clients spell them.** The request names the package and
  version as its clients do: a PyPI project in any spelling is
  normalized (PEP 503) and a PEP 440 version is its release key ("1.0.0"
  is release "1"), as the PyPI hosted handler keys them, and each PyPI
  file is judged by the version its file name spells, as reads judge it.

## Consequences

- Prod can be kept to what was promoted: read-only, filled by a CI token
  that may read staging and write prod, every version judged by prod's
  rules and audited on both sides, with no bytes copied.
- Promotion costs one policy evaluation per file per stage and one
  transaction; nothing streams.
- The promotions table is a log only. It names digests, but every blob it
  names is also referenced by the copied `hosted_files` rows while they
  exist, so blob garbage collection (M5) need not count it.
- A rule that applies at both the promote and the publish stage is
  evaluated twice per file. Today's rules are cheap; a verifying rule
  (provenance) may want to cache within one promotion later.
- Proxy-cache and OCI promotion, and copying dist-tags, are follow-ups
  (done: see the amendments below).

## Amendment: Maven, apt and rpm (2026-12-16)

PROMO-2 ([#125](https://github.com/stowhouse/stowhouse/issues/125)) extends
promotion to hosted Maven (ADR 0049), apt (ADR 0048) and rpm (ADR 0050)
repositories. Each format's promotion judges a file as its hosted publish
judges an upload, so a promotion into prod is never easier than a publish
to it would be.

- **Names and versions.** Maven: the package is `<groupId>:<artifactId>`,
  the hosted store's name, and the version is as deployed. apt: the
  control file's package and version, epoch included (`1:2.10-3`); the
  files of every architecture of a version are promoted together. rpm: the
  header's name and `[<epoch>:]<version>-<release>.<arch>`, the hosted
  handler's version key, with a spelled `0:` epoch dropped.
- **Coordinates, digests and names.** Every file is judged by
  `{format, name, version}` (the coordinates the hosted handlers judge
  reads and uploads by), its SHA-256 and its file name, as an upload is.
- **Licences.** An rpm upload is judged by its header's `License`, which
  the version's stored metadata records; its promotion reads it from
  there. Maven and apt uploads are judged with no licence (the POM's
  `<licenses>` are not read; a Debian control file has no licence field),
  so their promotions are too, and a `licence` rule's `on_unknown`
  decides. Reading POM licences at publish and promotion alike is a
  follow-up.
- **Claims.** A Maven promotion claims the name, as a deploy does. apt and
  rpm publishes claim none (ADR 0048), and the dependency-confusion rule
  reads claims per ecosystem, so their promotions claim none either.
- **SNAPSHOTs are refused** (400): a SNAPSHOT version's timestamped builds
  are added and replaced in place (ADR 0049), so what prod served under it
  would not stay what was judged. Promote a release.
- **No index is written.** `maven-metadata.xml`, apt's `Release`,
  `InRelease` and `Packages`, and rpm's `repodata/` are all generated on
  read from the target's stored rows, so the copied rows are the whole
  promotion. apt's `Release` `Date` and rpm's `repomd.xml` revision were
  the later of the newest file's creation and the newest `hosted_delete`
  audit event, so that they never go back (dnf, apt and stowhouse's own
  proxies treat older signed metadata as a replay). A promotion broke that
  twice over: its copies keep the source's creation times, and a move
  removes the source's files without a `hosted_delete` event, so moving
  the newest package out of staging dated staging's next index back. Both
  dates now also count the newest `promotions` row naming the repository
  as source or target (`hosted.Repo.LastDelete`). That row is written in
  the promotion's own transaction, so unlike an audit event it is never
  dropped.

## Amendment: OCI promotion (PROMO-3, 2026-12-16)

The push side of OCI (ADR 0021, M3-OCI-2) is merged, so promotion now takes
hosted OCI repositories. Until now an image reached an enforcing prod
repository by `crane copy`, referrer by referrer and then the image, with
a token that could push to prod and with no record that the image in prod
is the one from staging. An image is a graph, not a version with files,
so the copy and the judgement need their own rules:

- **The request.** `package` is the image name (`team/app`). `version` is a
  tag (`1.0`) or a manifest digest (`sha256:<hex>`). A tag copies the tag
  as well. A digest copies no tag. A cosign fallback tag
  (`sha256-<hex>.sig`, ADR 0040) cannot be named: it is promoted with
  the image it is about (400). `move` is refused for OCI (400). Removing an
  image from the source needs the source's indexes and referrers to agree
  first, so it is left for later. Authorization is as for the other
  formats: `read` on the image in the source and `write` on it in the
  target.
- **What is copied: the image's closure.** The manifest the request names
  is the root. The closure is the root and, for an index, its child
  manifests (nested indexes too). It also holds every blob link those
  manifests reference and the referrer closure: every manifest whose
  `subject` is a manifest of the closure, of any artifact type (a
  signature, an attestation, an SBOM), and in turn their referrers, up to
  8 hops (`meta.MaxOCISubjectDepth`). With them come the tags the evidence
  reader reads for each manifest of the closure: the legacy cosign tags
  `sha256-<hex>.sig` and `.att`, and the referrers tag schema's
  `sha256-<hex>`. They come with the manifests they point at and those
  manifests' blobs. Every manifest found this way is followed like the
  image's own: a referrer that is an index brings its children, and their
  referrers and cosign tags come too, within the same hops. One thing is
  left behind: a referrers tag schema index (`sha256-<hex>`) whose every
  entry is a referrer by its `subject` field. Those referrers are copied
  anyway and the target lists them through the referrers API, while the
  index, which nothing signs, would be judged as itself and refused by an
  enforcing target. An index that lists anything else is copied with its
  tag. Rows are copied and
  bytes are not: every manifest and blob is a blob both repositories
  share. The copies keep the source rows' `created_at` and `created_by`.
  A manifest is then as old in prod as in staging, and a `min-age` rule on
  prod's reads sees its real age, as for a hosted version. A tag gets the
  promotion's time, because a promotion is a push to the target, and a push
  is what `keep_last_tags` ranks (ADR 0040). The promotion also counts as
  a use of every manifest of the closure in the target (an access row at
  the promotion's time, written in its transaction): `untagged_after`
  counts from the last use, and an old image promoted by digest, which no
  tag keeps, would otherwise be deletable before its first pull. A closure
  of more than 512 manifests, or of manifests of more than 64 MiB in all
  (they are held in memory while the closure is worked out), is refused
  (400). Real images with all their evidence are a few dozen manifests of
  a few kilobytes.
- **Referrers go first.** In the copy, the referrer closure is written
  before the manifests it is about, and the requested tag is written last.
  The judgement also sees the evidence first. The target's `signature` and
  `provenance` rules read an image's evidence from the target's own store
  (ADR 0034, OCI section). That store does not hold the evidence until the
  promotion commits. A key-signed bundle has no attestation record, so the
  target would not see it at all. So for each manifest it judges, the
  service works out the evidence the target will hold once the promotion
  commits, and gives the rules that, in the place of what the target's own
  Source would read now (`provenance.WithBundles`). It is read with the
  reader the hosted attestation Source uses, with the same bounds, from
  the target's store with the closure laid over it: the referrers the
  target will list for the manifest (its own and the closure's, in the
  order and up to the number its reader stops at), a cosign tag pointing
  where the promotion will point it, the indexes that will list the
  manifest. Three things follow. Evidence the source lists and the
  closure does not copy (a signature beyond the hop limit, one pushed
  while the closure was read) decides nothing. A signature the target
  holds under a cosign tag the promotion moves does not approve the
  promotion that replaces it. And a signature that would arrive behind
  more referrers than the target's reader reads does not let through an
  image no pull could then verify. The rules verify each bundle against
  their own keys, identities and trusted root, as on a read; evidence
  listed and not readable reaches them as it does from a Source
  (`on_error`). No window exists in which prod holds the image without its
  signatures.
- **What is judged.** At the promote stage the target judges each manifest
  of the closure that its reads judge as itself: the root, an index's
  children, and any referrer or legacy-tagged manifest that is not
  evidence. Evidence is what `provenEvidence` accepts: sigstore bundles
  with an inert config, whose subject (the `subject` field, or without
  one the manifest its cosign tag names) is a manifest of the closure. An
  evidence manifest is judged by its subject's verdict, as reads judge it.
  It is not judged on its own. Evidence whose subject the promotion does
  not copy (a signature named as the root) has no verdict to stand on and
  is judged as itself. Each manifest is judged as `oci:<image>@<digest>`
  with its digest as the artifact digest and, as its publish time, the
  `created_at` of the row the target will serve: the source's, or the
  target's own when it holds the manifest already, since that row is kept
  and is what a `min-age` rule on the target's reads sees. At the publish
  stage, every manifest of the closure is judged as a push of it to the
  target would be. There the `signature` and `provenance` rules allow an
  OCI manifest (ADR 0034), so a `gate`-style publish rule still applies
  to each one. The first refusal is the promotion's 422, with the rule,
  the reason, the stage and the manifest's coordinates. As for the other
  formats, neither stage uses the decision cache. Dry-run refuses nothing.
- **One transaction.** The store's `PromoteOCI` runs these steps in one
  transaction:
  1. It runs the blob guard on every digest of the closure. Each digest
     is proved by the source's rows (ADR 0038).
  2. It sets the target's quota and its namespace quotas
     (`quota.namespaces`, ADR 0044), and claims the image name in the
     target (ADR 0041), as a push does. A blob link the source holds
     without a size is measured before the transaction, so what the
     promotion adds is charged and logged.
  3. It locks the source's rows `FOR SHARE` and compares them with what was
     judged: each blob link and manifest must still be held, each manifest
     with the `created_at` and `created_by` judged, and each tag must
     still point at the digest judged. Any difference is
     `ErrSourceChanged` (409, retry).
  4. It writes the blob links and then the manifests in the closure's
     order. A manifest's children come before it, and its references go
     in with it.
  5. It writes the tags, records the promotion as a use of every
     manifest, and forgets the cached decisions of every manifest copied.
  6. It writes the log row.
  A link or manifest the target already holds is kept (content-addressed:
  the same digest is the same content) and locked `FOR SHARE`, so a
  concurrent delete in the target cannot remove what the copy relies on.
- **Tags.** A tag of the target that points at another manifest moves,
  unless it matches the target's `oci.immutable_tags`: then the promotion
  is 409 and nothing is written. A tag that already points at the manifest
  keeps it. The same rule applies to the legacy cosign tags. A read-only
  target takes promotions as for the other formats.
- **The log and bundles.** An OCI promotion writes one `promotions` row.
  `version` is the tag or digest as the request named it. `files` lists
  every manifest (`manifests/<digest>`) and blob (`blobs/<digest>`) copied,
  with its size. `replaced` is set when a tag moved. No migration is
  needed. No bundle record kind changes: the promotion record (version 1)
  carries the row, because file paths are free text, and the copied rows
  travel as the `oci_manifest`, `oci_blob_link` and `oci_tag` records they
  already are.
- **Audit.** `promote` in both repositories and `promote_refuse` in the
  target, with the coordinates `oci:<image>@<root digest>`, as for the
  other formats.

Consequences:

- Prod can be an enforcing, read-only OCI repository that only a
  promotion fills. That is the route docs/supply-chain.md now recommends.
  The `crane copy` order stays documented for registries outside
  stowhouse. SIG-7 (`signing_grace`, ADR 0034's "Signing grace"
  section) is the fallback for signing in place.
- A promotion reads the evidence once per judged manifest. That costs the
  same bounded read a pull of that manifest from the target would cost.
- The judgement and the copy are not one transaction. Since the
  amendment of 2026-12-19 below, the copy checks what the judgement read
  from the target; a rule change between them is still not seen. The
  target's reads judge every pull again.
- A referrers tag schema index that lists a manifest without a `subject`
  field was copied and judged as itself, so an enforcing target refused
  the promotion. The amendment below judges it by the manifest its tag
  names.
- OCI move and promotion from a proxy's cache remain follow-ups.

## Amendment: what PROMO-3 left (2026-12-19)

Issue #264. Four gaps of the OCI amendment are closed.

- **The target is checked at the commit.** The judgement reads the
  target: whether it holds each manifest it judges and with which
  `created_at`, its referrers and cosign tags, the indexes listing a
  manifest, the evidence manifests and layers it reads. Every such read
  now goes through a recorder (`oci.Closure.Target`), and the store's
  `PromoteOCI` gets what it recorded (`OCIPromotion.Judged`). Before it
  writes anything, in the promotion's transaction, the store compares:
  each manifest and blob link is held or not as recorded, a held
  manifest has the recorded `created_at` and `created_by`, each tag
  points where it pointed or is still absent, and each referrers and
  index listing returns the same digests within the same limit. Any
  difference is `ErrTargetChanged`, which the API answers with 409 and
  the target's name; nothing is written and the request may be sent
  again. A read that answers differently twice during the judgement is
  the same error. In Postgres a row found as recorded is locked
  `FOR SHARE`, which a delete waits for. The image's claim row in the
  target (`hosted_names`) is locked `FOR UPDATE`, where every push of
  the image locks it `FOR SHARE`: pushes in flight commit before the
  check, and later ones wait for the promotion. So nothing is added to
  or removed from what was judged between the check and the commit.
  Promotions of one image into one target now run one after another.
  The in-memory store compares under its mutex.
- **The tag schema.** A referrers tag schema index the closure copies
  under the tag `sha256-<hex>` of a manifest of the closure is judged by
  that manifest's verdict when it lists nothing but evidence
  (`provenReferrersIndex`, ADR 0034, amendment of the same date), and so
  is an evidence manifest without a `subject` that such an index lists.
  Neither is judged at the promote stage; both are at the publish stage,
  like every manifest. The target's reads judge the index the same way
  when it is read by its tag (`Handler.hostedSubject`); read by digest,
  the index and the signature it lists are judged as themselves, as a
  signature under a cosign tag is. The strict rule stays: the manifest
  the tag names must be one the promotion copies.
- **A bound on promotions together.** Each promotion holds up to 64 MiB
  of manifest bodies. All promotions in flight in one process now share
  a budget of 256 MiB (four closures of the largest size), counted as the
  bodies are read and given back when the closure is done. A promotion
  that finds the budget spent is 409 (retry) at once. It does not wait:
  promotions take the budget piece by piece, and two that each wait for
  what the other holds would not end. There is no configuration key. A
  real closure is a few hundred kilobytes, so the budget holds hundreds
  of ordinary promotions.
- **The right repository in the 409.** Evidence the target lists and no
  longer holds when it is read was reported as a change of the source.
  It is `ErrTargetChanged` and the 409 names the target.

Confirmed as they were: 64 MiB of manifests per promotion, the strict
rule for evidence (a subject the target holds and the promotion does not
copy does not count), and `Facts.StoredFacts` deduplicating bundles by
their bytes.

Where this stops: a rule or configuration change between the judgement
and the copy is not seen. Evidence bundles a promotion reads for the
manifests it judges are bounded per manifest (32 MiB), not as a group.
A proxy judges the upstream's tag schema index as itself.

## Amendment: revision marker, and rpm metadata documents (2026-12-19)

Part of #276; ADR 0050's amendment of the same date has the reasoning
and the scored alternatives.

- **The index dates no longer read the promotions log.** The amendment
  above made apt's `Date` and rpm's revision count the newest
  `promotions` row. Both are now the repository's revision marker, which
  the store advances in the promotion's transaction for the target (its
  files are written) and, for a move, the source (its files are
  removed): `hosted.Repo.LastDelete` is gone.
- **A hosted rpm repository's uploaded `updateinfo` or `comps` document
  is promoted as a document, not as a package.** It is stored as version
  `current` of a package named by its path, so a promotion copies it
  like a version; until now step 5 judged it as a package without a
  licence and step 6 let it replace the target's document only under
  `allow_redeploy`. Now, when the version is such a document and holds
  only the document's own file, the target's promote and publish rules
  are not asked and the copy replaces the target's document whatever its
  deployment, as an upload and a bundle import already do. In their
  place the document is held to what an upload is (at most 64 MiB,
  well-formed XML with the document element of its path): a source
  document that fails is a conflict (409) and nothing is written.
  Authorization is unchanged: the caller needs write access to the
  document's path in the target, which is what an upload of it needs.
  A version of that name holding anything else is promoted like any
  version.

## Amendment: promotion extras (2026-12-20)

Issue #161. Three things the first design left for later; the reasoning
and the scored alternatives are in the pull request.

- **A proxy's cache can be the source.** `from` may name a proxy
  repository of a format promotion supports (npm, PyPI, Maven, apt, rpm,
  OCI). The promotion copies out of what the proxy has cached and fetches
  nothing: a version it has cached no file of is 404, and an OCI image of
  which it holds only a part (an index without every platform's manifest,
  a manifest without its layers) is 409 naming the first missing object.
  A move from a proxy is 400: a promotion removes nothing from a cache.
- **The proxy's rules judge the read, not the cache's rows.** A cached file
  stays in the cache after a rule comes to refuse it (a new advisory, a
  malware report) and is answered 403. A promotion must not be a way
  around that, so it reads every file through the proxy's own handler,
  in process, as a GET of the promotion's caller, which the proxy judges
  and audits as a client's pull. The only difference is that the request
  reads the cache only (`upstream.CachedOnly`). The proxy's refusal is the
  promotion's: a 422 naming the proxy repository, its rule and the stage
  `artifact`. The bytes the handler sent are hashed as they pass and must
  be those of the artifact index entry; the hosted rows are built from
  them as a publish of the format builds them, and are then judged by the
  target's rules at the promote and publish stages as any promotion.
- **The target's rows and the store.** The store writes the version, its
  files and the log row in the transaction that locks the artifact index
  entries read and checks they still hold those bytes
  (`meta.HostedPromotion.Cache`; `ErrSourceChanged` is 409, retry). The
  publish time is the one the proxy's rules judged by (npm `time`, PyPI
  upload time, a POM's Last-Modified, an rpm's time in `primary`), else
  the first time the proxy cached a file of the version. For OCI the
  closure is worked out over `oci.CacheStore`, which shows the proxy's
  index entries and cached tags and referrer listings as the rows of a
  hosted repository, and every manifest of it is pulled through the
  proxy's handler (a cosign tag by its tag, so the proxy judges it by
  its subject). The tag documents read are checked at the commit too
  (`OCICachedSource`), so a tag that moved meanwhile is 409.
- **`dist_tags` copies npm dist-tags.** `{"dist_tags": true}` also points,
  in the target and in the same transaction, every dist-tag that names the
  version in the source (read with the source version locked, or from the
  packument the proxy served) at it; a tag the target holds already
  moves. The result lists them (`dist_tags`). Without the flag nothing
  changes, as before; any format but npm refuses it (400).
- **A verifying rule is evaluated once per file in a promotion.** The
  promote and publish stages judge each file in turn. A promotion now
  evaluates them under `policy.WithMemo`: what a rule memoizes
  (`policy.Memoize`), today the verification of a provenance or signature
  bundle against a digest and file name, and the stored facts a rule
  reads (`Input.StoredFacts`), is computed by the first stage and taken
  by the second. The memo lives in the request's context, is never shared
  with the decision cache, and its keys name the rule, so two rules, two
  repositories' engines or two files never share a value. Verdicts are
  unchanged; a refusal is memoized as an allow is.
- **Compatibility.** Additive: the request gains `dist_tags`, the result
  `dist_tags`, and `from` may be a proxy. No migration; API 1.26.0.
