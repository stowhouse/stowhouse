# 0036 SBOM storage

Date: 2026-11-26
Status: Accepted; VEX documents are attached the same way, see [0101](0101-vulnerability-waivers-and-vex.md)

## Context

M4 makes stowhouse answer supply-chain questions about what it serves:
which licences a version carries (M4-LIC-1), which known vulnerabilities
its components have, now and whenever the advisory databases change
(M4-SCAN-1), and which artifacts contain a given component. All of these
start from a software bill of materials: the list of packages an artifact
was built from, with their versions, package URLs (purls) and licences.

Builders already produce SBOMs. syft, trivy, cdxgen and the BuildKit SBOM
generator write SPDX 2.x JSON and CycloneDX JSON; they reach a registry as
an upload from CI, as the predicate of an in-toto attestation (`cosign
attest --type spdxjson|cyclonedx`, GitHub's `actions/attest-sbom`), or as
an OCI artifact whose subject is the image (`oras attach`, `cosign attach
sbom`, BuildKit). An SBOM is the builder's statement, and is only as good
as the builder; stowhouse has the artifact bytes but not the build, so a
SBOM it generated itself from a tarball or an image would be a weaker
statement than the one the build produced.

An SBOM is also untrusted input, sent by anyone who may publish, and the
SBOM of a large container image runs to megabytes and thousands of
components.

## Decision

- **stowhouse keeps SBOMs; it does not generate them.** It stores the
  documents builders attach, as received, and indexes their components.
  Generation stays in the build, where the inputs are known.
- **Formats: SPDX 2.2 and 2.3 JSON and CycloneDX 1.2 to 1.7 JSON.** These
  are what the tools above write. SPDX 3 (JSON-LD, a different model), tag
  value, RDF and CycloneDX XML are refused as unsupported (415 on upload);
  they can be added beside the two parsers if asked for. (They were: see
  the amendment of 2026-12-19.)
- **Hand-written, streaming, bounded parsers, no new dependency.** The
  parsers in `internal/sbom` read the document as an `encoding/json`
  token stream and keep only what stowhouse uses: the format marker and
  version, the document's name and first tool, and per component its name,
  version, purl and licences (CycloneDX `licenses` ids, names and
  expressions; SPDX `licenseDeclared`, else `licenseConcluded`, without
  `NOASSERTION`/`NONE`; the first SPDX `purl` external reference).
  CycloneDX nested components are included (a nested one before its
  parent) and `file` components are not, since they are not packages.
  Everything else is skipped token by token, so memory stays at one
  component, not one document. The CycloneDX and SPDX Go libraries model
  the whole specifications (hundreds of types, and for SPDX a tree of
  tools) to read the half-dozen fields used here; ADR 0006 asks for less.
- **Strict, and refused whole.** A document must carry its marker
  (`bomFormat: "CycloneDX"`, `SPDXID: "SPDXRef-DOCUMENT"`) and a supported
  version, be valid UTF-8 throughout (checked on the byte stream, since
  `encoding/json` would replace invalid bytes), repeat no object key (so a
  document two parsers would read differently is not stored), name every
  component, hold no NUL in a kept string, and end where the document
  ends. Bounds, all safety bounds under ADR 0008 rather than product
  limits: 32 MiB per document, 50,000 components, 32 licences per
  component, 4 KiB per kept string, 1,024 entries per kept list, nesting
  64 deep. A refused document stores nothing. Both parsers are fuzzed with
  syft's own output as the seed; the fuzz targets also check that what a
  parser accepts the store accepts.
- **Storage: blobs plus two tables.** The document goes to the CAS while
  it is parsed (one pass, streamed through a pipe into `blob.Put`; a
  refusal aborts the write). `meta.SBOMs` records one row in `sboms` per
  document per artifact of a version (coordinates, the sha256 of the bytes
  it describes, format and version, name, tool, the document's blob digest
  and size, component count, source, creator) and its components in
  `sbom_components` (migration `0015_sboms.sql`), written with COPY in the
  same transaction. Storing the same document for the same artifact again
  returns the stored row. A version holds at most 32 SBOMs, checked under
  a per-version advisory lock. `sboms.document_digest` is a registered
  blob reference (ADR 0038): it is in `meta.BlobRefColumns`, indexed, and
  carries the `gc_guard_check` trigger, so garbage collection keeps every
  stored document. `artifact_digest` keeps nothing alive (the artifact has
  its own row).
- **An SBOM describes bytes, not a name.** Rows are keyed by coordinates
  *and* the sha256 of the artifact (a hosted or cached file, or an OCI
  manifest). A repository shows an SBOM only when it holds those bytes
  (`sbom.Held`): an SBOM uploaded to `staging` for a file `prod` does not
  hold is not listed under `prod`, and one promoted with its bytes is
  (promotion, M4-PROMO-1, copies rows by artifact digest). For oci the
  repository being read must itself hold the manifest under that image
  name (`GetOCIManifest`); another repository holding the same digest
  does not count.
- **Deletes hide, they do not remove.** Deleting a hosted version or file
  leaves its SBOM rows and documents in place; `Held` stops listing them
  because the repository no longer holds the bytes, and they show again
  if the same bytes come back (a re-publish, a promotion). Removing rows
  nothing holds is left to garbage collection (M5-GC-1).
- **Ingest paths.**
  - *Upload.* `PUT /api/v1/hosted/{repo}/sboms/{name}/{version}` with
    `Content-Type: application/spdx+json` or
    `application/vnd.cyclonedx+json`. It is a publish: authenticated by
    repository token (static, robot or workload identity) behind the
    repository's guard, authorized as `write` on the package path, so the
    CI job that publishes a package can attach its SBOM with the same
    credential, and audited (`sbom_upload`). The name is authorized and
    looked up in the canonical form the format's publish uses (PyPI's PEP
    503 normalization; npm, generic and oci names as given), so a
    path-scoped token behaves exactly as it does for a publish. A node
    parses at most 4 uploads at once; one more gets 503 with
    `Retry-After: 1` before its body is read. It is mounted whatever
    `ui.enabled` says, and its pattern takes precedence over the admin
    API's catch-all. The version must exist in that hosted repository; a
    version with several files names one with `?file=<path>`; an oci
    version is a manifest digest the image holds. 201 for a new document,
    200 for a repeat.
  - *Attestations.* `Ingester.IngestStatement` stores the predicate of a
    verified in-toto statement whose predicate type is
    `https://spdx.dev/Document` or `https://cyclonedx.org/bom` (with or
    without a `/v<version>` suffix), once per sha256 subject. It takes the
    statement sigstore's `Verify` returns, so the subjects are trusted;
    the attestation upload paths (M4-SIG-2 to SIG-5) call it.
  - *OCI referrers.* An artifact manifest whose `artifactType` is
    `application/spdx+json` or `application/vnd.cyclonedx+json`
    (`FormatForMediaType`) is ingested for its subject's digest. The call
    from the OCI push path is added with OCI push and referrers
    (M3-OCI-2), which this slice does not depend on.
- **Reads.** The admin API's `GET /api/v1/packages/{repo}/{name}/{version}/sbom`
  (admin or viewer) lists the version's SBOMs the repository holds, with
  components; the web UI's versions page shows them per version. For
  rules and scanners, `sbom.Facts` implements `policy.Facts` for
  `FactSBOM`, returning the documents as received.

## Consequences

- Licence rules and rescans read components without parsing documents
  again, and the documents are kept for export and for scanners that want
  the original (`trivy sbom`, `grype sbom:`).
- The upload API is the one route under `/api/v1/` that takes repository
  tokens rather than admin sessions. It sits there because the plan and the
  hosted content routes put hosted operations there; its authentication
  is the repository's, not the admin API's.
- A document's fields beyond those listed (dependencies, hashes,
  vulnerabilities, services, files) are kept only in the blob. Reading
  more means a migration and a re-parse of stored documents, which is
  possible because they are kept.
- 50,000 components and 32 MiB cover the largest images seen in practice;
  an operator with a larger one sees a 413, not a truncated SBOM.
- **Garbage collection window.** The document blob is written before
  `PutSBOM` records it, as hosted uploads and attestation bundles are. The
  blob `Put` pins the digest and the ingester passes that pin
  (`SBOM.Pin`) to `PutSBOM`, whose transaction runs the blob guard first
  (ADR 0038), so GC cannot delete the document between the two; a write
  during a delete of the same digest is refused, never left dangling. A
  refused upload or a store failure after the blob write leaves an
  unreferenced blob, which GC collects once its pin expires.

## Amendment: the index across repositories (2026-12-17)

The reads above start from a package, so nobody could ask "which SBOMs do
we hold" or "how much of this repository has one" without walking every
package. The admin API and the web UI get an index (`/ui/sboms`, in the
Security navigation group).

- **Same rule, asked of the store.** An SBOM is still a repository's only
  when the repository holds the bytes it describes (`sbom.Held`). The
  index cannot apply that rule package by package, so `meta.SBOMIndex`
  applies it in one query: `sboms` joined to `hosted_files` (name, version
  and digest), to `artifacts` (coordinates and digest) or to
  `oci_manifests` (image name and digest, with the SBOM's version being
  that digest). The store does not know repository configuration, so the
  caller passes each repository with its ecosystem and how it holds
  content (`meta.SBOMRepo`); a group holds nothing and is left out. When
  the file and the runtime store both define a name, the file's
  repository is the one served and the one the index reads. The
  conformance suite holds Postgres and the in-memory store to the same
  answers, and no migration is needed: the joins use the indexes those
  tables already have.
- **`GET /api/v1/sboms`** lists the SBOMs of the repositories the caller
  may read, newest first, without components, filtered by `repo` (a group
  means its members, as in search), `format` and `source`, and paged by
  `offset` and `limit` like search. An SBOM whose bytes two repositories
  hold (a promoted version, a proxy and a hosted copy) is listed once
  under each: the row answers "what does this repository hold", as every
  other SBOM read does.
- **`GET /api/v1/sboms/coverage`** gives, per repository that holds
  content, the number of stored versions and how many have at least one
  SBOM of bytes the repository holds. A version is a distinct (name,
  version) of a hosted repository's versioned files or of a proxy's cached
  artifacts. In a hosted oci repository it is a manifest that is not
  attached to another: no `subject`, and no cosign fallback tag
  (`sha256-<hex>.sig`) naming another manifest, which is how retention
  reads attachment too (ADR 0040). Signatures, attestations and SBOM
  artifacts are not themselves expected to have SBOMs. An image index and each of its
  platform manifests count separately, so an index whose SBOMs are attached
  per platform reads as uncovered; tightening that needs the index's
  children and is left until someone asks. Unversioned files of a generic
  repository are not versions and are not counted.
- **OCI proxies.** An oci proxy keeps the manifests it cached as
  artifacts (filename `manifest`, version the manifest digest), beside
  the blobs, not in `oci_manifests`. The decision above said an oci
  repository must hold the manifest under the image name and named
  `GetOCIManifest`; for a proxy that now means the cached manifest, in
  the index and in `sbom.Held`, so the per-version read agrees with the
  index. Coverage counts a proxy's cached manifests and not its blobs. It
  cannot leave out evidence pulled through the proxy (a signature fetched
  by its fallback tag, a referrer fetched by digest): the proxy records
  neither a subject nor tags for what it caches, so such a manifest
  counts as a version without an SBOM.
- **Cost.** Coverage reads every version row of the repositories asked
  for, once per request, and the list sorts the held SBOMs before paging.
  Both are admin reads on a page people open by hand, bounded by the size
  of the installation, and neither is cached. If either shows up in
  Postgres on a large installation, a per-repository counter maintained
  on write (as ADR 0044 does for bytes) is the next step.

## Amendment: more serialisations (2026-12-19)

The decision read SPDX 2 JSON and CycloneDX JSON and left "SPDX 3, tag
value, RDF and CycloneDX XML" to be "added beside the two parsers if asked
for". They were asked for (#162) and are read now. The rest of the
decision stands: documents are kept as received, the parsers are
hand-written, streaming and bounded, there is no new dependency, and a
document is refused whole or stored whole.

- **Formats.** SPDX 2.2 and 2.3 as JSON, tag-value and RDF/XML; SPDX 3.0
  (3.0.0 and 3.0.1) as JSON-LD; CycloneDX 1.2 to 1.7 as JSON and XML.
  Still refused: SPDX YAML and spreadsheets, CycloneDX Protobuf.
- **The kind is declared, not guessed.** The upload's `Content-Type` (an
  OCI referrer's `artifactType`) names the serialisation:
  `application/spdx+json`, `text/spdx`, `application/rdf+xml`,
  `application/vnd.cyclonedx+json`, `application/vnd.cyclonedx+xml`. A
  document that is not what its type says is refused. The one thing read
  from the document is SPDX 2 against SPDX 3, which share
  `application/spdx+json`: a JSON document with `@context` or `@graph` is
  SPDX 3, and one with the keys of both is refused. An in-toto predicate
  is JSON, so the attestation path gains SPDX 3 and nothing else. SPDX
  registers no media type for RDF/XML; `application/rdf+xml` is RDF/XML's
  own, and the parser refuses RDF that is not an SPDX document.
- **`format` stays the model; `encoding` is new.** `sboms.format` is
  still `spdx` or `cyclonedx`, so the format filter, the licence rules and
  every reader of the indexed components are unchanged. A new column,
  `sboms.encoding` (`json`, `tag-value`, `rdf-xml`, `xml`; default `json`,
  additive), records the serialisation of the stored bytes, and the API's
  `media_type` is derived from the two. In Go, JSON is the zero value of
  `meta.SBOM.Encoding`, and a bundle or replication record carries
  `encoding` only when it is not JSON, so records of JSON SBOMs are
  byte-for-byte what they were. A release that does not know the field
  refuses a record that has it rather than mislabel the document, so
  targets and importers are upgraded before a source stores such an SBOM.
- **SPDX 3 is read as the specification serialises it, without a JSON-LD
  processor.** One `@context`, which must be the SPDX context of the
  document's `specVersion`, compared as a string and never fetched; a
  flat `@graph`; the compact keys of that context (`type`, `spdxId`, or
  the keywords `@type`, `@id`). A JSON-LD processor would accept any
  context and any framing, but running one means fetching or embedding
  contexts and a dependency for it; a document with another context is
  refused instead, so nothing is read under the wrong vocabulary. In SPDX
  3 a licence is not a field of the package but a relationship to a
  licence element, anywhere in the graph, so the parser keeps the licence
  expressions and the licence relationships (at most 200,000 of each)
  until the graph is read and joins them then: memory is the components
  plus those, not the document. Elements written in place of a reference
  (`from`, `to`, `rootElement`, `element`, `creationInfo`) are read where
  they stand.
- **RDF/XML is read as the SPDX tools write it, without an RDF parser.**
  Typed node elements at any depth, properties as child elements or
  attributes, licences by resource or as nested licence nodes (sets,
  or-later and with-exception become one expression). RDF/XML can write
  the same graph with untyped `rdf:Description` nodes; a package or a
  document written that way is refused, because reading around it would
  store an SBOM that silently lacks components. A licence given only as a
  reference to a node elsewhere is not followed and reads as no licence,
  which the licence rule treats as unknown.
- **XML is read with `encoding/xml` behind three guards.** The decoder
  never fetches anything and expands only the five predefined entities
  and character references.
  On top of it: any directive (`<!DOCTYPE`, `<!ENTITY`) is refused, so no
  document defines an entity at all; only UTF-8 is decoded; an attribute
  given twice is refused, as a repeated JSON key is; nesting is counted
  and stops at 64; and a tag may be at most 64 KiB. The last is a guard
  on the byte stream in front of the decoder, which reads a start tag
  whole and allocates every attribute: a 32 MiB start tag of empty
  attributes was measured at 755 MiB of live heap in the decoder (1.5 GiB
  allocated), and at 5 MiB behind the guard, which stops reading at the
  bound. The guard is fuzzed against the decoder for exactly that
  property.
- **Tag-value is read line by line.** Lines are bounded at 64 KiB outside
  `<text>` blocks, which are skipped byte by byte; the tags stowhouse
  keeps may not span lines; a tag that has one value (the version, a
  package's licence) may be given once.
- **Scanners get the document as received.** A scanner that cannot read
  a serialisation fails that scan, and the vulnerability rule (ADR 0042)
  treats the version as unscanned. stowhouse does not rewrite the
  document, or synthesise a JSON SBOM from the indexed components, for
  the scanner: the index does not hold what a scanner matches operating
  system packages with, so a synthesised document could scan clean where
  the real one would not.
- **Tests.** syft's own tag-value and CycloneDX XML output for the
  directory the JSON fixtures were made from must read as the JSON does;
  RDF/XML and SPDX 3 have hand-written fixtures, since syft writes
  neither. Every parser has a fuzz target with the store's validation as
  its oracle, a refusal table, and the size, depth and count bounds
  tested at the bound.

## Amendment: component search (2026-12-22)

The context above names "which artifacts contain a given component" as a
goal, but the only read of `sbom_components` was by SBOM. The admin API
and the web UI now answer it (#363): `GET /api/v1/components` and
`/ui/sboms/components`, with a search box on the SBOM page.

- **Same rule, same authorization.** A match is listed under each
  repository that holds the bytes its SBOM describes, by the joins of the
  index above, asked of each SBOM found. The repositories are those of
  every other SBOM read (`sbomRepositories`, so `mayReadRepository`, the
  hook ADR 0063 names). They are applied in the query, before `LIMIT` and
  `OFFSET`: there is no total, and an offset counts only rows the caller
  may see.
- **What matches.** By name: the whole name, or its start when the text
  ends with `*`; no substring match, which no btree serves. By purl: type,
  namespace, name and version, normalised, never the raw string, since
  tools spell one package in several ways (`%40babel` and `@babel`,
  `foo_bar` and `foo-bar` on PyPI, upper case). Qualifiers and subpath are
  ignored in the query and in the SBOM. By version: exactly, not a range.
  Everything ignores ASCII case, although Maven names are case-sensitive:
  a match too many can be seen, one too few cannot.
- **CycloneDX `group` is not part of the name.** The parser never kept it,
  so a scoped npm package or a Maven artifact may be indexed under its
  short name alone. The purl has the group; the UI says to prefer it.
- **Two indexes, no new column (migration `sbom_component_search`).** One
  on the name and one on the normalised purl, both expressions of built-in
  functions with (SBOM descending, position) behind, which is the listing's
  order. An expression index needs no backfill and stays right for rows a
  previous-release replica writes; a column filled in by Go would not. The
  normalisation exists twice, in SQL and in Go for validation and the
  in-memory store; a table test and a fuzz target hold the two together.
  Keys are cut at 512 characters, because a component name may have 4 KiB
  and an index entry over about 2.7 KiB would make storing the SBOM fail.
- **Measured** on Postgres 16 with 1,000,000 components of 2,000 SBOMs:
  a name found in 39 SBOMs took 466 ms before (every component read) and
  under 15 ms with the index, and a purl took 14 s (the normalisation runs
  on every row; the machine was busy) and 2 ms with its index. The indexes add 105 MB to a table of 145 MB
  and make storing the largest SBOM (50,000 components) slower by seconds
  on a busy machine; a usual one of a few hundred is not noticeable.
- **Bounded.** 500 bytes per parameter, a prefix of at least 3 bytes, an
  offset of at most 100,000 and 10 seconds of `statement_timeout`, set for
  the search's transaction only. The slow case is a short prefix whose
  matches are nearly all in repositories not asked for. It answers 400 and
  asks for a narrower search.
- **An empty answer is not proof of absence.** Only versions with a stored
  SBOM are searched, and an SBOM is only as complete as its builder made
  it. The API description, the page and operations.md say so and point to
  coverage.

## Amendment: attached SBOMs are ingested (2026-12-23)

The decision named two ingest paths beside the upload API, attestations and
OCI referrers, whose callers were to arrive with other work. They never did:
nothing called `IngestStatement`, and no pushed referrer was read, so
coverage reported images with attached SBOMs as having none (#362). Both are
wired now, through one `sbom.Attacher`. Where this differs from the text
above, this holds.

- **Where.** The attestation upload API, npm publish and PyPI upload with
  attestations, the keyless attestations a rule reads from an upstream
  (`provenance.Recorder.Save`), and manifests pushed to a hosted oci
  repository.
- **What a push may carry.** An SBOM document as a layer of an artifact
  manifest with a `subject` (`oras attach`) or under cosign's
  `sha256-<hex>.sbom` tag; an in-toto statement in a sigstore bundle or a
  cosign attestation (`cosign attest`); and BuildKit's unsigned in-toto
  statements, whose manifest has no `subject`: the image's index names the
  manifest each is about in annotations, so they are read when the index is
  pushed. The layer's own media type is taken before the manifest's
  `artifactType`, because one artifact may hold several documents.
- **Not only verified statements.** The decision took the statement
  `Verify` returned. For images a statement signed with a key, or by no
  one, is taken too. A pusher can attach a bare document or use the upload
  API with the same permission, so refusing only the form that has an
  unknown signature would protect nothing. The statement must still name
  the manifest it is attached to. `source` says how an SBOM arrived, not
  that it was verified; which signers to trust stays with the provenance
  rules.
- **One artifact, not every subject.** `IngestStatement` stored a row for
  each sha256 subject. It now takes the artifact, already matched by the
  caller: npm statements name a SHA-512, while SBOM rows are keyed by
  SHA-256, and a statement's other subjects may be other versions.
- **Never fails the push.** The artifact is valid without its SBOM, and
  clients cannot act on the error. A refusal is logged as a warning, a
  store failure as an error. Parsing is bounded to 4 at a time beside the
  API's 4; a push waits for its turn. Unsigned statements are read up to 16
  MiB, bundles to sigstore's 4 MiB, documents to the usual 32 MiB, and at
  most 8 layers of a manifest and 32 attestation manifests of an index.
- **Order does not matter.** A referrer may be pushed before its subject.
  The row is stored, and shown once a repository holds the bytes.
- **No backfill.** What was pushed before is indexed when pushed again.
- **Proxies fetch nothing extra.** An oci proxy indexes the attestations a
  rule makes it read and does not look for others. Doing so would cost
  upstream requests, which registries limit, for every image, and an SBOM
  the upstream supplies can turn a version the vulnerability rule calls
  unscanned into a scanned one. That wants an explicit setting
  ([ADR 0131](0131-upstream-image-sboms.md) has added it). An npm
  proxy indexes none: when it reads an attestation it knows only the
  tarball's SHA-512.
