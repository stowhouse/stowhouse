# 0031 Licence rules

Date: 2026-11-26
Status: Accepted. Extended by ADR 0090: `licence.sources` adds Maven POMs and
SBOMs for versions whose metadata states no licence.

## Context

M4 adds a `licence` rule type on the extension points of ADR 0024: an
organization wants to refuse packages under licences it cannot accept
(strong copyleft in a product it ships, say) and to allow only a list it
has approved. Every format states a version's licence differently, some
not at all:

- npm puts a `license` string in each version manifest of the packument,
  normally an SPDX licence expression, with legacy object and
  `licenses` array forms and the special values `UNLICENSED` and
  `SEE LICENSE IN <file>`.
- PyPI's simple index (PEP 691), which stowhouse reads, carries no
  licence. The JSON API (`/pypi/<project>/<version>/json`) has PEP 639's
  `license_expression` for new releases and trove classifiers
  (`License :: OSI Approved :: MIT License`) for older ones, many of
  which leave the version open ("BSD License").
- A crate's licence is in the `Cargo.toml` inside its `.crate` file
  (cargo normalizes it at packaging time); the sparse index lacks it.
  crates.io once accepted `/` between licences, meaning OR.
- The Go module proxy has no licence metadata at all.
- Hosted repositories store what the client published: an npm manifest,
  a PyPI upload's core metadata fields.

A licence expression combines licences (`MIT OR Apache-2.0`,
`GPL-2.0-only WITH Classpath-exception-2.0`), so a rule must say what an
expression it partly allows means. And it must decide what to do when the
licence is unknown, which for Go is always and for the other formats
often.

## Decision

- **SPDX expressions, parsed by stowhouse.** `internal/licence` parses the
  SPDX specification's licence expression syntax (2.3 annex D, unchanged
  in 3.0): licence identifiers, `+`, `LicenseRef-` (optionally
  `DocumentRef-…:`), `WITH` an exception identifier or `AdditionRef-`,
  `AND`, `OR` and parentheses, with `WITH` binding tighter than `AND` and
  `AND` tighter than `OR`. Identifiers match case-insensitively and
  operators must be upper case, as the specification says; a lower-case
  `or` is an error that names the rule. An identifier must be on the SPDX
  License List, so a typo is an error, not a licence nobody lists. The
  parser bounds an expression at 4096 bytes and 32 levels of parentheses
  and has a fuzz target. The standard library suffices: the expression
  grammar is small, and a dependency would add a supply-chain surface to
  the code that judges supply-chain policy (ADR 0006).
- **A pinned, embedded SPDX License List.** The licence and exception
  identifiers of SPDX License List 3.29.0 (released 2026-09-16) are
  committed as `internal/licence/licenses.txt` and `exceptions.txt`, whose
  first lines name the version and source. `make spdx-list
  SPDX_LIST_VERSION=x.y.z` downloads the list's JSON from
  `spdx/license-list-data` at that tag and regenerates them with
  `internal/tools/spdxlist`, so a refresh is a reviewed diff and a build
  never needs the network. Deprecated identifiers are kept, because much
  published metadata uses them, and for matching they are read as the
  replacements the SPDX list names: `GPL-2.0` is `GPL-2.0-only`,
  `GPL-2.0+` is `GPL-2.0-or-later`, and an identifier with a built-in
  exception is its licence `WITH` that exception
  (`GPL-2.0-with-classpath-exception` is `GPL-2.0-only WITH
  Classpath-exception-2.0`, `eCos-2.0` is `GPL-2.0-or-later WITH
  eCos-exception-2.0`, `wxWindows` is `LGPL-2.0-or-later WITH
  WxWindows-exception-3.1`). The list's JSON publishes no replacement
  field, so these are a table checked against the list's deprecation
  notes, and a test fails if a deprecated `-with-` identifier in the
  embedded list is missing from it. Without this, `deny: [GPL-2.0-only]`
  would not refuse a package declaring the deprecated spelling.
- **The rule.** A `licence` rule's block has `allow` and `deny` (each
  entry one licence: an identifier with an optional `+`, optionally
  `WITH` an exception, or a `LicenseRef-`), `on_unknown` and
  `exceptions`. Configuration validation parses every entry, refuses
  duplicates (including two spellings of one licence) and an entry in
  both lists, checks the exception patterns, and requires `allow`, `deny`
  or `on_unknown: deny`, since a rule with none of them would allow
  everything.
- **Matching a licence.** An entry matches a licence with the same
  identifier, both read as above. The exception is a deny entry for a GNU
  licence version (GPL, LGPL, AGPL, GFDL): it matches the whole version,
  `-only` and `-or-later` alike (owner decision on review of this change),
  so `deny: [GPL-3.0]`, `[GPL-3.0-only]` and `[GPL-3.0-or-later]` each
  refuse `GPL-3.0`, `GPL-3.0-only`, `GPL-3.0+` and `GPL-3.0-or-later`.
  Someone denying a GNU version means the licence, and a package should
  not escape the deny by spelling the same licence the other way. Allow
  entries stay exact: `allow: [GPL-3.0-only]` does not allow
  `GPL-3.0-or-later`. A licensee of "-or-later" may choose "-only", so
  allowing it would be sound, but the conservative reading keeps an allow
  list meaning exactly what it lists; list both forms to allow both.
  Validation follows: two deny entries for one GNU version are
  duplicates, and an allow entry for a GNU version that a deny entry
  covers is an error, since the deny would always win.

  | Entry | Matches |
  |---|---|
  | `deny: [GPL-3.0-only]` (or `GPL-3.0`, `GPL-3.0+`, `GPL-3.0-or-later`) | every GPL-3.0 form, with or without an exception |
  | `allow: [GPL-3.0-only]` (or `GPL-3.0`) | `GPL-3.0`, `GPL-3.0-only`, with any exception |
  | `allow: [GPL-3.0-or-later]` (or `GPL-3.0+`) | `GPL-3.0+`, `GPL-3.0-or-later`, with any exception |
  | `Apache-2.0` (either list) | `Apache-2.0`, `Apache-2.0+`, with any exception |
  | `Apache-2.0+` (either list) | `Apache-2.0+` only |
  | `X WITH E` (either list) | `X WITH E` only (deny: any form of a GNU version `X`) |

  Apart from that, an entry without `+` also matches the licence with `+`
  (whoever may use version N may use "N or later" under N), but an entry
  with `+` matches only a licence with `+`. An entry without `WITH`
  matches the licence with any exception (an exception only adds
  permissions), but an entry with `WITH` matches only that exception.
  When both lists match, the more specific entry wins (`WITH` over none,
  then `+` over none), and deny wins a tie. So `allow:
  ["GPL-2.0-only WITH Classpath-exception-2.0"]` with `deny:
  [GPL-2.0-only]` allows the Classpath variant and refuses plain GPL-2.0.
  A licence is allowed when no deny entry wins and either an allow entry
  matches or `allow` is empty: a rule with only `deny` allows everything
  it does not deny, and a rule with `allow` allows nothing else.
- **Evaluating an expression.** A licence is judged as above. `A AND B`
  is allowed when both are: the licensee must comply with both. `A OR B`
  is allowed when either is: the licensee may choose. So `MIT OR
  GPL-3.0-only` is allowed by `allow: [MIT]` or by `deny: [GPL-3.0-only]`,
  and `MIT AND GPL-3.0-only` is refused by either. A version that
  declares several licences (npm's legacy `licenses` is joined with OR,
  since it meant a choice; several PyPI classifiers are separate entries)
  is judged as if they were joined with AND. For classifiers that is the
  cautious reading: they do not say whether they offer a choice. The
  reason of a decision names the licences it was allowed under, or the
  ones that refused it ("GPL-3.0-only is not allowed").
- **Unknown licences and `on_unknown`.** A licence is unknown when the
  version declares none, or its declaration is not a valid expression
  (`UNLICENSED`, `SEE LICENSE IN LICENSE`, an ambiguous classifier, which
  is kept verbatim so the reason quotes it). When another declared
  licence of the same version is refused, the version is refused; when
  the rest is allowed, the licence is still unknown. `on_unknown` is
  `allow`, `warn` or `deny`, default `warn` (owner decision M4, "licence
  data unknown"): `warn` allows the version with a reason that starts
  with "warning: licence unknown", which the audit log records on the
  serve event, so an operator can find what an enforcing rule would
  refuse before turning on `deny`. A strict allow list therefore needs
  `on_unknown: deny`: with `warn` (or `allow`), any declaration that does
  not parse (`GPLv3`, `UNLICENSED`, `SEE LICENSE IN LICENSE`) passes,
  however restrictive the licence behind it.
- **Exceptions.** An entry of `exceptions` names packages by pattern (the
  token path-pattern syntax of `config.MatchPathPattern`: an npm name with
  its scope, a PyPI name normalized, a Go module path, a crate as the
  index spells it) and either `licences` allowed for them whatever the
  lists say, or none, which exempts them from the rule altogether, unknown
  licence included. An optional `reason` appears in the decision's
  reason.
- **Facts per format.** The rule reads `VersionInfo.Licences` (ADR 0024)
  and, when it is nil and the caller's `Provider` is a
  `policy.LicenceProvider`, asks that provider. The second path is for
  facts that cost a fetch: only a licence rule triggers it, at most once
  per version per request, only on a decision-cache miss, and its error
  is the rule's error, decided by `on_error` and not cached.
  - npm: each version manifest's `license` (or the legacy forms), read
    while the packument is scanned, so a listing is filtered by licence
    at no extra cost; a member longer than 4096 bytes is not kept and
    makes the licence unknown, so the scan stays proportional to the
    number of versions. The tarball path reads the same manifest.
  - PyPI: at a download, the upstream's JSON API document for the
    release, cached as a metadata document under `json/<project>/<version>`:
    `license_expression`, else the licence classifiers mapped to SPDX
    identifiers where a classifier names exactly one licence version
    (`Apache Software License` is read as Apache-2.0, as PyPI tooling
    reads it), else unknown. An upstream without the JSON API (404) leaves
    the licence unknown. The simple index is never filtered by licence.
  - Cargo: at a download, the crate is fetched and verified against its
    index checksum as for serving it, its `<name>-<version>/Cargo.toml`
    read (at most 64 MiB of the archive scanned, Cargo.toml at most
    1 MiB) by a minimal TOML reader that follows tables, dotted and quoted
    keys, inline tables and every string form and fails rather than
    guesses (fuzzed), and `package.license` taken with `/` read as `OR`.
    The download then serves the crate from the cache, so it is fetched
    once. A failure to fetch it is answered as such a failure (502, the
    integrity refusal), as without the rule, not as a policy refusal.
  - Go: no licence metadata, so always unknown.
  - Hosted npm and PyPI: the stored manifest or core metadata on reads,
    and the published manifest or the upload's `license_expression` and
    `classifiers` fields at the publish stage, so an enforcing hosted
    repository refuses a non-conforming publish before storing it.
    This trusts the licence the authorised publisher declares; stowhouse
    does not read the package's contents to check it.
    Generic files and OCI artifacts have no licence: unknown.
- **Stages.** The rule applies at every stage. At the metadata stage an
  unknown licence is always allowed ("listed, and refused by on_unknown:
  deny when downloaded"): PyPI, Cargo and Go listings state no licence, so
  refusing unknown there would empty them, and the download applies
  `on_unknown`. A known, refused licence is refused at every stage, so an
  npm listing drops it. The rule therefore is not stage-invariant, and a
  repository with a licence rule caches metadata and artifact decisions
  under different keys (ADR 0024).
- **SBOM facts.** (Built since, as an opt-in: ADR 0090.) M4-SBOM-1 has not landed. When it does, an SBOM's
  declared licences become one more source the rule asks, after the
  metadata, when the engine has stored facts; until then the rule does not
  declare `NeedsFacts` and runs on any server.

## Consequences

- An organization can refuse packages by licence across npm, PyPI, Cargo
  and hosted repositories with one rule, and attach it to a repository in
  dry-run first to see what it would refuse.
- With `on_unknown: deny`, a Go repository refuses every module download
  (Go licences are always unknown), and a
  PyPI or Cargo listing still shows versions whose download is then
  refused: the metadata pre-filter limitation of ADR 0024, accepted for
  listings that state no licence. Use `exceptions` for the packages that
  must pass, or leave `on_unknown` at `warn` for those formats.
- A PyPI download with a licence rule costs one JSON API request per
  release per metadata TTL, and a Cargo download one crate fetch that the
  serve then reuses. Neither happens without a licence rule.
- Decisions are only as good as the declared licence. A package may
  declare a licence it does not follow, and classifiers can be ambiguous;
  the rule judges declarations, not source files.
- The SPDX list ages. A licence added to SPDX after 3.29.0 is not a valid
  identifier until the list is refreshed, so a package declaring it is
  unknown, not refused. Refreshing is `make spdx-list` and a reviewed
  commit.
- No migration: the rule's block is stored with runtime rules as JSON
  (ADR 0024), and no table changes.
