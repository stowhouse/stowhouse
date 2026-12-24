# 0089 A licence report, and CSV of it and of the findings

Date: 2026-12-23
Status: Accepted (issue #370). Builds on ADR 0031 (the licence rule), ADR
0036 (SBOMs), ADR 0055 (findings), ADR 0063 (roles per repository), ADR 0072
(proxied findings) and ADR 0077 (the audit log's CSV export).

## Context

"What licences do we ship, and where does this one come from?" is what an
auditor asks first, and stowhouse could not say. It indexes the licences of
every SBOM component, and a rule judges what packages declare, but nothing
added them up. Findings could leave as JSON pages or SARIF, neither of which
is what the person who asks opens.

What the database held before this:

| Fact | Where |
|---|---|
| Licences of SBOM components, of hosted and OCI versions | `sbom_components.licences` |
| What a hosted npm, PyPI, Cargo, rpm, Helm or NuGet version declares | inside its stored metadata |
| What a cached version of a proxy declares | nowhere: the rule reads it from upstream metadata at the download, only when a licence rule is set |

## Decision

### 1. Two sources, counted apart

`declared` is what a stored or cached version says of itself, `sbom` what an
SBOM says of a component. One is the licence of the package, the other of
something inside it, so the report has a count of `versions` and one of
`components`, and never their sum. A component that an SBOM repeats counts
once in it, and once more in every other SBOM: the count says how often a
licence is met, not how many different libraries have it.

### 2. One new fact: what a cached file's package declares

`artifacts.licences` records it when a proxy caches a file, and at the next
download of a file cached before. NULL is "not recorded", an empty array
"declares none", and the report keeps them apart (`unrecorded`, `none`).

It is taken from what is at hand, with **no request to the upstream that
would not have been made**: the packument, the rpm primary metadata, the
Helm index entry and the NuGet registration that the download reads anyway, and for Cargo and PyPI the
stored file (`Cargo.toml`, the distribution's core metadata), read back once.
A failure to record is logged and never fails a download.

So a PyPI version may differ from what the rule sees: the rule asks the
index's JSON API, which may state a licence the file does not.

Maven, apt, Go, generic and OCI declare nothing here. Their versions are left
out rather than shown as thousands without a licence; their SBOMs count.

### 3. An expression is one licence

`MIT OR Apache-2.0` is a choice and `MIT AND Apache-2.0` is not. Splitting
either into two rows would say that a package is under each. So the whole
expression is one group, in a **normal form**: canonical identifiers, operands
sorted and each once, no needless parentheses. `(MIT OR Apache-2.0)` and
`Apache-2.0 OR MIT` are the same row.

What splitting is wanted for, "everything that involves the GPL", is the
`identifiers` of each row and the `identifier` filter, which finds every
expression that names it, with an exception too.

- Several declarations (PyPI classifiers, an SBOM's list) are joined with
  `AND`, as the rule takes them.
- What is not an SPDX expression is `unrecognised` and shown as it is: no
  guess that `GPLv3` or "BSD License" means one. Longer than 256 bytes it is
  cut and ends in a checksum, because people paste whole licence texts there.
- One valid and one invalid declaration are `unrecognised` together, as they
  are unknown to the rule; the identifiers of the valid one still find it.

**There is one reading of a declaration.** `licence.ReadDeclared` was the
rule's and is now what both call. A report with rules of its own would
sooner or later call a licence known that the rule refuses as unknown.

### 4. What the licence rule makes of it

A row with versions says whether the repository's licence rules, as they are
configured now, would allow or refuse a download of one, by which rule, and
whether in dry-run. It is the rule's own code, on the data already read. Its
limits are part of the answer:

- Only licence rules. An approval, or any other rule, can decide otherwise.
- The summary leaves out exceptions for packages by name, and says so
  (`exceptions`). The list of versions applies them.
- Nothing is said of SBOM components: the rule does not judge them.
  Issue #371 may change that, and Maven POMs. Its places are
  `meta.LicenceEcosystems`, the readers of stored metadata beside it, and
  `ArtifactRequest.Licences` for what a proxy records.

### 5. Endpoints

- `GET /api/v1/licences`: a row per licence and repository, by status,
  licence and repository.
- `GET /api/v1/licences/components`: the versions, then the components, that
  the same filters select, each with its licence.
- `format=csv` on both, on `GET /api/v1/vulnerabilities` and on
  `GET /api/v1/vulnerabilities/proxied`.

Pages are keyset pages under an opaque cursor. **Every number is of the
repositories the caller may read**, and the query reads no others. A caller
with roles on single repositories gets 400 for a group, as elsewhere, since
its members' names would tell them more.

### 6. CSV

The audit log's writer now serves all: the apostrophe before what a
spreadsheet would run as a formula, one page in memory, a connection cut on a
failure so that half a file is not taken for all of it. An export takes the
filters and no paging parameters. Four run at once per replica, beside the
audit log's four, and more get 429.

Findings are exported only while scanning, or `osv.vulnerabilities`, is on.
An empty file would otherwise read as "nothing found".

### 7. Cost

The list of licences needs every row it counts. `sbom_licences` keeps, for
each SBOM, how many components have the same declaration; a trigger writes it
with the components, whichever release stores them. Hosted versions are read
from their metadata, up to 16 KiB of each declaration.

Measured on Postgres 16 with 1 million components in 2000 SBOMs, 1 million
cached and 102,000 hosted versions, on a busy machine with 4 cores:

| Read | Time |
|---|---|
| Summary of every repository | 2.9 s, 6.0 s with a cold cache |
| Summary of one hosted repository of 25,000 versions | 0.5 s |
| A page of versions, a common licence | 1 to 8 ms |
| A page of versions, a licence next to none has | 3.2 to 3.7 s |
| A page of components | 17 to 180 ms |

Summing the components themselves instead of `sbom_licences` took 3.2 to
4.4 s for that part alone, against 0.2 s. The table is 8 MB beside 319 MB.

A report has 10 seconds in the database, 20,000 different declarations and
32 MiB of them, since whoever publishes a package writes them; beyond any it is
a 400 that says to ask for one repository. A replica reads three pages of it at
once, beside the exports, so that viewers cannot take the database connections
downloads need. One more waits up to 5 seconds, and then gets 503. No index was
added. One on a declaration would cost a write per download, to speed up
rare questions.

### 8. The upgrade

Migration 0056 adds the table, its trigger and the column, and fills the
table from the stored SBOMs. A replica of the previous release runs beside
it: the trigger serves its SBOMs, it leaves the column NULL, and where it
replaces the content of a cached file a second trigger clears the column.

## Consequences

- After the upgrade the cached versions are `unrecorded`, each until its next
  download. The report of a proxy fills with use, and what nobody downloads
  stays unrecorded.
- So does what an air-gap import brought: a bundle does not carry the
  licences.
- A PyPI version of which only the `.metadata` file is cached is not in the
  report.
- A page of the summary recomputes it: the cost is per page. An export
  computes it once.
- Storing an SBOM writes one row more for each different declaration in it.
- The report says what is declared. A package that ships GPL code under an
  MIT label is MIT here, as it is for the rule.

## Alternatives

- **Splitting expressions into identifiers.** See 3.
- **Recording what the rule saw.** Only downloads under a licence rule would
  have a licence, and the report would be empty for who wants to know what a
  rule would do.
- **Asking upstreams about what is cached already.** A complete report on the
  first day, for a request per cached version to a public registry.
- **A summary table over everything, kept by triggers.** A fast summary, and
  a row that every download of a popular licence would lock.
- **XLSX.** Needs a writer of our own or a dependency (ADR 0006), for what
  every spreadsheet opens already.

## Left out

- Licence texts and scanning files for them, categories such as "copyleft",
  and notices for a distribution.
- Maven POM licences, and SBOM licences in the rule (#371).
- Schedules and e-mail: the endpoint is for a scheduler outside.
