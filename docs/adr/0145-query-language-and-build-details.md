# 0145 A query language over what is stored, and what a build used

Date: 2026-12-25
Status: Accepted. Extends ADR 0112 (build records) and ADR 0098 (custom
properties). Builds on ADR 0020 (path patterns of tokens), 0139 (grants
limited to paths), 0137 (trash can) and 0106 (`stowhouse artifact`).

## Context

Finding stored files meant one endpoint per question: a search by name, by
digest, by property; a listing by folder; the builds of a version. A question
that combines them ("files of `libs` larger than 10 MB, older than 30 days, that
no build recorded lately") had no answer short of reading the database, which a
tenant cannot. Other artifact managers answer it with a query language of their
own, and scripts written against one are part of what a migration leaves behind.

Build records (ADR 0112) named what a run published and nothing of what it
used. "Which builds used log4j-core 2.14.1" is the question that is asked on the
day it matters, and the record could not hold the answer.

## Decision

### One language, one endpoint

`POST /api/v1/query`, mounted only with `query.enabled`, takes
`{"find", "where", "select", "sort", "limit", "after"}`. `find` is `artifacts`
(the files of hosted versions, loose files of generic repositories, and what
proxies have cached) or `builds`. `where` is a condition in a small text
grammar:

```
repository = libs and size > 10mb and published older than 30d
properties.team in (web, mobile) and not build(recorded newer than 90d)
path ~ "dist/*.zip" or sha256 = 9f86d0…
dependency(package = "org.apache.logging.log4j:log4j-core" and version = 2.14.1)   # find: builds
```

`and`, `or`, `not`, parentheses; `=`, `!=`, `<`, `<=`, `>`, `>=`, `in (…)`,
`not in (…)`, `~` for a wildcard (`*`, `?`), `exists`; sizes with `kb` to `tb`;
times as RFC 3339 or as an age (`older than 30d`, `newer than 12h`). Relations
are conditions on related records: of an artifact `build(…)` (a build recorded
it) and `used_by(…)` (a build used a file with its SHA-256); of a build
`artifact(…)` and `dependency(…)`. `GET /api/v1/query/fields` lists the fields.

A value that is missing fails every comparison, and `not` turns that around, so
`not properties.team = web` finds what has no team. Text is compared by bytes,
in both stores.

### Why not GraphQL

A GraphQL endpoint would be a second query surface beside the REST contract of
ADR 0046, with a schema to keep in step by hand, and its cost is not bounded by
its shape: a client chooses the depth and the fan-out of a document, and
limiting that well is a product of its own. It would also need a library; the
standard library has none. The grammar here has one level of relation, a fixed
catalogue and a cost known before it runs, and its parser is some 500 lines under a
fuzz target.

### How a condition reaches the database

The parser builds a tree of `meta.QueryExpr`. The catalogue in `internal/meta`
is the allow-list: an entity's fields with their types, the operators a type
takes, the relations. `Query.Validate` refuses anything else, and both stores
call it. The Postgres compiler takes column expressions from the catalogue and
nothing from the request: every value, every key of a property and every
wildcard pattern is a parameter (`TestQuerySQLHoldsNoValue` holds the statement
text to that for hostile input). `sort` and `select` are names looked up in the
same catalogue. The in-memory store evaluates the same tree with
`meta.Matches`; one conformance suite runs against both.

Pages are keyset pages: the order is one sortable field and then repository,
name, version and path (for builds the id), and `next` encodes the last row
shown together with a hash of the query, so a cursor is refused for another
query and holds nothing the page did not show.

### Cost

A condition has at most 4096 bytes, 64 terms, 8 levels and 100 values of 1024
bytes. A page has at most 1000 rows. A statement runs in a read-only
transaction under the search statement timeout and a request under 15 seconds;
past either the answer is 400 with advice to name a repository, a package, a
digest or a property. `query.max_concurrent` (default 4) bounds how many run
on a replica; one more is answered 429. Every route takes credentials: an
anonymous caller is refused even where repositories are read anonymously,
because a query costs more than a download.

### Who sees what

The service gives the store the repositories the caller may read anything of,
and whether it reads each whole (`auth.Authenticator.ReadsWhole`: no path
patterns on the token, no path-limited grant). Rows of other repositories are
not in the statement's reach. Rows of a repository read in part come back and
are checked one by one with the same `Authorize(repository, read, package)`
that a download takes, before a page is counted: the service reads on until the
page is full of rows the caller may read, at most ten times, and then says that
the query matches too much that is hidden. Neither the count nor the cursor is
made from a hidden row.

Builds, and the `build(…)` and `used_by(…)` relations, count only repositories
read whole. A caller limited to paths would otherwise learn from a build what
else it published. This is stricter than `GET /api/v1/builds`, on purpose: a
query can ask many questions quickly.

What is in the trash can is not found: the stores read the live tables.

### Acting on an answer

`POST /api/v1/query/properties` sets and removes properties on the versions
and generic files a query selects among hosted repositories. It is a dry run
unless `"dry_run": false`; it touches at most `limit` (100, at most 1000) and
does nothing when the query selects more; each change goes through the same
service as a single change (ADR 0098), with its permission and its audit
event, and one failure does not undo the others.

There is no endpoint that deletes by query. `stowhouse artifact rm -query`
reads the answer and deletes each generic file by its path and each version
through the admin API, so the server's delete paths, their permissions, the
trash can and the audit log apply unchanged. It names what it would delete and
deletes only with `-apply`. A version goes whole, so before it deletes it asks
for every file of each version the answer touches and names those the query
did not select too, marked as such. `artifact get -query` downloads, `artifact query`
prints a table or JSON, `artifact props get|set|rm` read and change properties.

### What a build used

A build record additionally takes `finished_at`, `vcs` (`url`, `branch`),
`agent` (`name`, `version`), `issues`, `environment`, `dependencies`
(`module`, `repository`, `package`, `version`, `sha256`, `scope`) and a
`module` on each artifact. Migration `build_details` adds `builds.finished_at`,
`builds.details` (jsonb, for what is only shown), `build_artifacts.module` and
the table `build_dependencies`, indexed by name and version and by digest. All
of it is optional; a record without it is what it was.

- **Dependencies are the job's word.** Nothing is checked against what is
  stored: most of what a build uses was never here. One that names a
  `repository` is shown only to who may read that package there.
- **Environment.** The client sends only variables named on its command line
  (`stowhouse build publish -env NAME`), never the whole environment. A value
  whose name has a word that marks a secret, or that looks like a key, an
  authorization header or a URL with a password, is replaced by `[redacted]`:
  by the CLI before it is sent, and by the server again for clients that are
  not the CLI. The environment is shown only to a caller that may read every
  artifact of the build.
- **A source URL with a user name is refused**: tokens live there.
- The diff of two builds compares dependencies by module and name.
- The UI's build page shows dependencies, environment, source and CI system,
  and its comparison shows the dependencies that changed.

`stowhouse build publish|show|diff|promote|import`. `publish` collects
artifacts from the `-json` output of `artifact put` of the same job, pinned by
digest, and dependencies from CycloneDX documents; `-ci` reads the names GitHub
Actions and GitLab CI give a job. `import` reads a JFrog Build Info document,
finds each artifact by its SHA-256 among what the server stores, and names on
stderr what it does not carry over.

### Rolling upgrade and rollback

The migration only adds nullable columns, a column with a default and a table.
An older replica writes builds without details and reads them without them.
After a rollback the columns stay and are ignored. `query.enabled` is off by
default and read at startup.

## What was deliberately not built

- **GraphQL**, above.
- **Images of hosted OCI repositories as artifacts of a query.** Their rows
  are manifests and layers, not files of a version; builds name them, and
  `artifact(…)` of a build finds them.
- **Properties on what a proxy cached.** Cached artifacts have no properties
  table and are replaced by the upstream's; a bulk change leaves them alone and
  `artifact rm -query` names them as not deleted. A field for them belongs with
  a decision on what survives a re-fetch.
- **Retention rules driven by a query.** A follow-up: a rule's `where` could be
  this grammar. It needs the dry run, the brakes and the arming of ADR 0028
  around it, which is why it is not a flag here.
- **Deleting by query on the server.** The client does it, above.
- **Pushing path patterns into the statement.** Rows of a repository read in
  part are filtered after the store. A caller with a narrow pattern over a
  large repository is told to add a condition rather than served slowly.
- **Verifying dependencies**, or resolving them to stored versions at record
  time. `used_by(…)` joins by SHA-256 when the job sent one.
- **Dependencies of a dependency.** The list is flat, with a module label.
- **Builds through repositories read in part**, above.
- **Maven, Gradle and IDE plugins**, and wiring Build Info into
  `stowhouse migrate`: the import is a command of its own, because the
  migration reads a server and a Build Info document is a file.
- **Distribution of release bundles.**
- **Events for builds.** Builds emit no webhook today; none was added.
- **Aggregates** (`count`, `sum`) and joins beyond the four relations.

## Consequences

- A token that reads a repository can now ask about all of it quickly. That is
  the feature; it is why anonymous callers are refused and why the endpoint is
  off until switched on.
- A query that the planner serves badly is given up after the timeout rather
  than slowed down. Conditions on repository, package, digest and property are
  indexed; a wildcard over `path` across everything is not.
- `dependency(repository = …)` lets a caller who sees a build learn that it
  used a package from a repository the caller cannot read, though the build's
  page hides that dependency. The names are the job's own claims; a reviewer
  who weighs this differently should drop `repository` from the relation.
- The redaction of environment values is by name and shape. It is a net, not a
  guarantee: the control is that nothing is sent that was not named.
- `MaxDocumentBytes` of a build rose from 512 KiB to 2 MiB for 5000
  dependencies.

## Alternatives

- **The existing search with more parameters.** Each new question would be a
  parameter and a combination rule; `or` and `not` do not fit a query string.
- **Exposing SQL or a read replica.** No tenant boundary.
- **A JSON tree as the only input.** It is what the parser produces; text is
  what people type into a terminal and a CI file. The tree is not accepted from
  outside, so there is one grammar to keep safe.
- **A separate table of environment variables.** They are shown, never
  searched; jsonb in `builds.details` keeps them out of indexes.
