# 0129 Retention limited to versions by pattern

Date: 2026-12-24
Status: Accepted (issue #492). Amends ADR 0040.

## Context

A retention block can be limited to packages by pattern, and to pre-releases or
releases (ADR 0040). Neither selects "only the nightlies". `release_type` keeps what
the format's version scheme does not place: a Maven version such as `1.0-dev` is
neither type, so it is never deleted. The issue also names file paths inside a
version and regular expressions.

## Decision

1. **`retention.versions`** is a list of patterns. The block judges the versions that
   match one of them, and every other version is kept. The key is optional, and a
   block without it keeps its plan, its hash and its arming (ADR 0061).
2. **The syntax and matching of `packages`** (`config.MatchPathPattern`): the whole
   version must match, `*` stays within a `/` segment and `**` spans several. Only
   Composer's branch versions have slashes. One syntax for both lists is one less to
   get wrong.
3. **It narrows, as every criterion does.** A block with the key deletes a subset of
   what it deletes without it. `packages`, `release_type` and `versions` must all
   select a version. The patterns in one list are alternatives, as in `packages`.
4. **`keep_last` counts the versions that the block judges**, as for `release_type`:
   the newest N nightlies stay, whatever was published since. With `release_type` as
   well it counts those that both select. A package always keeps its newest such version.
5. **One function decides for the plan and under the lock.** `planner.leavesOut`
   ranks the plan and is what `HostedVersionCond.Counts` and `OCITagCond.Counts` ask
   with the row locked, so the dry run, the plan and the delete cannot count
   differently. The delete of a tag now also refuses a tag that `Counts` leaves out,
   as that of a version did.
6. **It deletes nothing by itself.** Another criterion is needed.
7. **What a version is follows the units of retention**, and the pattern is compared
   with it as stored:
   - The stored version of a hosted format, which has the architecture, platform, build
     or revision where these make a unit of their own (rpm, apk, conda, RubyGems,
     conan), and which PyPI writes without trailing `.0`.
   - **OCI: the tag**, with `keep_last_tags`, which the key needs there. A digest is no
     version that a person would write a pattern for. `untagged_after` judges manifests, which
     have no tag by then, and goes on for the whole image; else the content of a deleted
     tag would stay for ever. It still deletes a subset, since the tags left out keep
     all they reach.
   - **Maven: the version, `1.0-SNAPSHOT`**, not the timestamp of a build.
     `keep_snapshot_builds` trims only the builds of versions that match: a block limited to
     some versions must not touch another. It may be the only criterion, since the
     key does limit it.
8. **Refused for generic repositories and proxies.** A generic file has no version, and
   `packages` matches its path. A proxy has `unused_for` only, and its cache comes back
   from the upstream; `release_type` is refused there for the same reason.
9. **No regular expressions.** In a setting that deletes data a pattern must be easy to
   read. An unanchored expression, or a `.` that was meant as a dot, selects
   more than its author sees, and a glob covers the cases the issue names.
10. **No file paths inside a version.** Retention deletes a version whole. One without
    some of its files is broken for clients, and its checksums and metadata would
    name files that are gone. In generic repositories the path is the unit already.

## Alternatives

- **Matching by the format's version order** (`<2.0`). Another feature, with a parser for
  each format. Not asked for.
- **Patterns in `protect.versions`.** It takes exact versions and stays so. Hosted npm
  and PyPI versions cannot contain `*`, `?`, `[` or `\`, so there patterns would only
  protect more. It is also allowed on proxies, where some formats take the version as the
  upstream writes it and only whitespace and control characters are refused, so an
  existing entry could change its meaning.
- **Refusing a pattern that can match nothing**, such as one with capitals where a format
  has none. Such a pattern deletes nothing, and the dry run shows it.

## Consequences

- A pattern wider than meant (`1*` matches `10.0.0`) deletes more than meant. Arming,
  the dry run, the brake and `explain`, which names the pattern that matched, are there for it.
- A repository still has one block, so nightlies and releases cannot have different
  rules in the same repository.
- Earlier releases refuse a block with the key, and the chart refuses it with their tags.

| Predicate | Test |
|---|---|
| Validation, by type and format | `config.TestRetentionValidation`, `config.TestRetentionVersionsFormats` |
| The plan, the dry run and the re-check agree with each other and with a separate reading of the rules, alone and with `release_type`, `packages` and `order` | `retention.TestVersionsAgree`, `retention.TestVersionsAgreeOCI` |
| A subset of what the block deletes without the key | the same two |
| A newer matching version or tag that goes between plan and delete | `retention.TestVersionsRecheck`, `retention.TestVersionsRecheckOCI`, `meta` store tests on PostgreSQL |
| SNAPSHOT builds of other versions stay | `retention.TestVersionsSnapshotBuilds` |
| npm and crane against a server | `e2e.TestRetentionVersions` |
