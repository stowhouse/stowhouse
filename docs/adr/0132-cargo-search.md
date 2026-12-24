# 0132 `cargo search` on hosted repositories

Date: 2026-12-24
Status: Accepted (issue #419). Amends ADR 0053 (decision 19, for search only).
Uses the index of ADR 0026.

## Context

ADR 0053 left `cargo search` out of hosted cargo repositories: search was the
search API and page. These need a person's session or an admin token, while a
developer with cargo has the registry's token. npm and NuGet clients already
search with theirs (ADR 0026, 0069, 0073).

What cargo sends was read from cargo 1.97 and tried with it:

- It reads `config.json` and asks `<api>/api/v1/crates?q=<text>&per_page=<n>`. `n`
  is 10 or `--limit`, at most 100. Without `api` it says that the registry "does
  not support API commands" and asks nothing.
- It sends its token only when `config.json` says `auth-required`, and then
  refuses to search without one. An open registry gets no token, even when cargo
  has one.
- It prints `name = "max_version"  # description`, and when `meta.total` is more
  than the page, how many crates more there are. The user is meant to paste the
  line into a Cargo.toml.

## Decision

1. **Hosted cargo repositories answer `GET api/v1/crates`**, whose `api` was in
   `config.json` already. Owners and the `cargo login` page stay out, for the
   reasons in ADR 0053.
2. **The package search index finds the crates** (ADR 0026), so words, partial
   names and `-word` mean what they mean elsewhere. No migration and no
   configuration key.
3. **Search says no more than the sparse index.** Whoever may read the repository
   may search it, and finds the crates its token's paths let it read. A
   crate is found when it has a version that the rules allow now and that is not
   yanked, and `max_version` is the highest of those by SemVer, pre-releases
   included, as the web API defines it. Here cargo differs from npm and NuGet,
   whose search shows what policy refuses: cargo's answer is a line to paste, and a
   crate or a version that cannot be resolved does not belong in it. The
   version in the search index is not used: it is the one published last,
   which may be lower, yanked, refused or deleted.
4. **A yanked version is not secret**, since the index lists it with its mark. It is
   passed over because a new dependency on it does not resolve.
5. **`total` counts what the caller could be shown**, and stops at 100, the largest
   page. "90 crates more" can therefore mean "at least 90". It never tells that
   something was left out.
6. **The description is that of the version published last**, the only one kept. When
   that version is refused or gone it is left out, since it may tell what the
   refused version is. It is a publisher's text for a terminal: one line, without
   control characters and bidirectional marks, and at most the 1 KiB the index
   keeps. cargo 1.97 drops control characters too, other clients may not.
7. **Bounds.** The text has at most 256 bytes and 32 words, `per_page` is 1 to 100;
   anything else is 400. A search reads at most 2,000 index entries in one query,
   the versions of 100 crates per query on the primary key, and asks policy about at
   most 1,000 versions, the highest of each crate first. What it did not get to is
   left out.
8. **Refusals are not audited.** Nobody asked for these versions, and one search
   would write a line for each. Reads of the index and the crate are, as before.
9. **A proxy stays as it is**: no `api`, 404 for the path, and nothing sent
   upstream. Its answer could only be what the organisation has fetched, without
   descriptions, where people expect crates.io; and an open proxy gets no token from
   cargo, so the rule of ADR 0069, that such a list needs one, would make search fail
   there. The search page and API have this list. **There are no cargo groups**
   (ADR 0053).

## Consequences

- A word of a description that decision 6 leaves out still finds its crate, if the
  crate has an allowed version. So a caller can test whether a word is in the
  description of a refused version. The search page shows that text to its readers
  anyway.
- A crate that came by promotion, replication or a bundle was not in the search
  index of ADR 0026, so `cargo search` did not find it. *Amended 2026-12-24:* it is
  indexed when it arrives, with the description of its `Cargo.toml` (ADR 0026).
- With more than 2,000 matches, a token limited by `paths` may miss crates of its
  own. A longer search text finds them.

| Predicate | Test |
|---|---|
| Versions, yanks, deletes, page and total | `cargo.TestSearch`, `cargo.TestSearchBounds` |
| Only what the token may read is shown and counted | `cargo.TestSearchAccess` |
| Refused versions, their crates and descriptions do not show; nothing is audited | `cargo.TestSearchPolicy` |
| Descriptions are plain text | `cargo.TestSearchDescriptionIsPlainText` |
| Versions of several packages in one query | `meta` store tests on PostgreSQL |
| cargo with a token, a limited one, none, and at a proxy | `e2e.TestCargoSearch` |
