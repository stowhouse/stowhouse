# 0026 Package search in the metadata database

Date: 2026-11-26
Status: Accepted. Amended by ADR 0075 (search by checksum and coordinates;
maven, oci, apt and rpm proxies in the index).

## Context

With hosted repositories (ADR 0018) and groups (ADR 0019), people need to
find packages: "do we already publish a widget library?", "which proxies
have fetched this package, and did policy refuse it?". `npm search`
against a hosted or group repository fails today, and the admin API and
web UI can only list names under a prefix, one repository at a time.

Nexus and Artifactory answer this with an embedded search engine
(Elasticsearch, Lucene). stowhouse keeps every node stateless (ADR 0004)
and all metadata in Postgres (ADR 0009); a search engine would be a second
stateful system to run, back up and keep consistent with the first.

Search must not become a way around authorization (ADR 0020): a principal
must never find a package of a repository it cannot read, or a package
path its token's patterns exclude. And it must not undo dependency
confusion protection (ADR 0019) by listing the public package of an
internal name through a group.

## Decision

- **Postgres full-text search, nothing else** (coordinator decision for
  M5: "Postgres full-text search only; `pg_trgm` optional when present,
  never required"). One table, `package_search` (migration 0012), holds a
  row per package of a repository: format, name, current version,
  description, keywords and a `tsvector` with a GIN index. The words of
  names, keywords and descriptions are computed in Go (`@acme/widget-core`
  is indexed under `acme`, `widget` and `core`) and indexed with the
  `simple` configuration; descriptions are also indexed stemmed as
  English. A query is the words of the text, all required and tried
  under both configurations, or the text (at least 3 bytes) as a
  substring of the name, so a partial name finds its package. `-word`
  excludes a package having that exact word: it is checked against a
  second, unstemmed `tsvector` of the plain words, so `-parsers` keeps a
  package described as a "parser", and the in-memory store agrees.
  Results order exact name matches first, then names starting with the
  text, then by `ts_rank_cd`. Name matching (exact, prefix, substring)
  folds ASCII case only, as Postgres's `lower()` does on the `COLLATE "C"`
  names; word matching folds every letter. A query is at most 256 bytes
  and 32 words (400 beyond), so no request can build an arbitrarily large
  text search query.
- **`pg_trgm` only if the operator installed it.** The migration creates
  a trigram index on the lowercased name when the extension exists, which
  serves the substring match; without it the match scans the rows of the
  repositories searched. Where the extension is present, 1.3 or later
  and in a schema the role may use, a query of at least 3 bytes also
  matches the names similar to it (amended 2026-12-17, issue #155), so
  a misspelling finds its package: `similarity()` of the whole name and
  the text of at least 0.3 ("reqeusts" finds "requests"), or
  `word_similarity()` of the text within the name of at least 0.5
  ("widgit" finds "@acme/widget-core"), unless a `-word` of the query
  excludes the package. Results still order exact names, then prefixes,
  then `ts_rank_cd`; matches equal on those, which the similar names
  and the substring matches are, order by word similarity, then
  similarity. The trigram operators decide the match, so the index
  serves it, with the two thresholds set for the query's transaction:
  a threshold configured on the database or role changes nothing. The
  store looks for the extension at most once a minute per replica,
  names its schema in the query (it need not be on the search path)
  and, without it, runs the query of earlier releases. stowhouse
  never runs `CREATE EXTENSION`: a managed Postgres may refuse it, an
  extension is database-wide rather than part of stowhouse's schema, and
  dropping a test schema must not drop it from under another.
- **Index what stowhouse has seen, nothing more.** Hosted repositories
  index on publish (npm: the manifest of the new `latest`; PyPI: the
  upload's `summary` and `keywords`; generic: the path) and drop a package
  when a delete leaves nothing of it, whether through the client or the
  admin API. Proxies index when they store metadata fetched from upstream
  (a 200, not a cache hit or a 304), through an optional
  `format.Describer` interface: npm reads the packument's name, `latest`
  tag, description and keywords; PyPI, Cargo and Go describe from the
  cache key and, for Cargo and Go, the index lines or version list, since
  their protocols carry no description. OCI implements it when OCI
  repositories land. A proxy indexes in the background, at most four
  documents at a time per replica (a document stored while all are busy
  waits for its next refresh), on a context detached from the request
  with a 10 s timeout, and reads no document body over 16 MiB. Indexing
  failures are logged and never fail a fetch or a publish. What is
  indexed is bounded (1 KiB of description, 32 keywords of 64 bytes): a
  bound on the index, not on what is served. Deleting or creating a
  runtime repository removes every entry of its name, so a repository
  never shows a predecessor's packages.
- **Authorization in the query, and per result.** The store takes the
  list of repositories to search, and an empty list returns nothing, so a
  caller that failed to compute it fails closed. The admin API and web UI
  (`GET /api/v1/search?q=&format=&repo=`, `/ui/search`) pass the hosted
  and proxy repositories that exist and the caller may read; a group
  searches its members; entries of a deleted repository are never
  returned. The npm endpoint `GET /-/v1/search` of hosted and group
  repositories runs after the repository guard has authorized the read
  and shows a package only if the principal may read its name there (path
  patterns), deciding through a group as a read of the group.
- **Groups keep the dependency confusion rule.** npm search through a
  group shows one row per name, the first hosted member's, and leaves out
  a proxy member's package whose name a hosted member holds, has claimed,
  or the group's exclusive patterns match.
- **Policy decisions are shown, not hidden.** ADR 0003 removes refused
  versions from the metadata resolvers see; search is for people asking
  what exists. The admin API and web UI return each package's most recent
  policy decision event (verdict, rule, reason and version), so a package
  a rule refuses is found together with the refusal. npm search does not
  evaluate policy; installing a refused version shows the reason.

## Consequences

- No new service, dependency or backup: search lives and fails over with
  the metadata store, and every replica serves it.
- Search finds only what stowhouse has seen. A proxy's package appears
  after its metadata is first fetched (or next refreshed, for metadata
  cached before this release); upstream-only packages are never found,
  and npm search through a proxy repository is not served. *Amended by
  ADR 0069:* it is, from the index, to callers with a token.
- The in-memory store implements the same matching (minus English
  stemming and trigram similarity), held to it by the same conformance
  tests, so the in-memory server and handler tests search as Postgres
  without `pg_trgm` does.
- Relevance is Postgres ranking, not a tuned engine: no popularity, and
  typo tolerance only where `pg_trgm` is present, where names are also
  matched and ranked by trigram similarity, without a schema change
  (issue #155). Two replicas of one database answer alike; two
  deployments, one with the extension and one without, do not. A similar
  name can match a query whose words it does not all hold (`http client`
  finds a package named `http`); such matches order after every match
  of the words.
- A hosted repository deleted and re-created under its name serves its
  content again (ADR 0014), and finds it again within the hour (*amended
  2026-12-24*, below); a file repository removed from the configuration keeps its
  entries, which no search returns while no repository has the name.
- npm search reads at most the 2,000 best matches, in one query, before
  filtering them by authorization and, in a group, the dependency
  confusion rule.

## Amendment (2026-12-24): packages that arrive without a publish

Entries were written on publish only, so a hosted package that came by
promotion, replication or a bundle import was not found until something was
published there directly. (Generic files promoted by path were.)

- **The entry is made from what the repository holds**, not from what arrived
  or from the source's entry, which may describe a version the target refuses
  or lacks. Each format describes a stored package through
  `format.HostedDescriber` as its publish does: from the stored metadata, and
  where that lacks the description (cargo, conda, an apt version whose source
  package came first) from the newest file.
- **The version described is the one published last**, by the publish time
  versions keep when they are promoted, replicated or imported; for npm the
  one tagged `latest` if there is one, for NuGet the newest listed. So the
  order of arrival does not matter, and a package is indexed once for a page,
  an import or a release, not once for each version.
- **When.** Directly after a promotion (of a version, a build or a release, also
  from a proxy's cache), after each replicated page and during an import. A move
  updates the source's entry too, and removes it with the last version. A failure is
  logged and fails none of them. `stowhouse migrate` keeps writing its own entries.
- **The hourly backfill (ADR 0075) covers hosted repositories.** It finds packages
  without an entry, and those with a version published later than the entry's
  `updated_at`. For this an entry made so is dated by the newest version it
  knows, and not by when it was written; a publish dates it now, as before. So no
  column is needed. What it cannot see is an entry that is out of date without
  a later version: a version that a previous release moved away, or a `latest`
  moved to an older version.
- **oci stays out**: a push is not indexed, so a promoted or replicated image is
  not either.
