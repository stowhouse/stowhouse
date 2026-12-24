# 0113 Rules for some stages and some packages

Date: 2026-12-24
Status: Accepted (issue #397). Amends ADR 0024 (a rule may name fewer stages
than its type has).

## Context

A rule applied to every package of a repository that names it, at every stage
its type is judged at (ADR 0024). Two ordinary wishes could not be said: "block
promotion, but only warn on download", since `dry_run` is of the whole rule,
and "this licence rule is for `acme-*` only", short of an exception for
everything else.

The configuration is frozen for 1.x (ADR 0061): keys may be added, and a file
without them must mean what it meant.

## Decision

### Two keys

```yaml
- name: no-gpl-in-prod
  type: licence
  stages: [promote]        # download, publish, promote
  packages: ["acme-*"]     # the path pattern syntax of tokens and package lists
  licence: {deny: [GPL-3.0-only]}
```

1. **Left out, a key narrows nothing.** So an old file, its cached decisions
   and its rule set hash stay as they are.
2. **An empty list is refused**, in the file, the API and an import. It could
   be read as "never" or as "all", and either reading surprises somebody.
3. **`download` is one stage**, where the engine has two (`metadata` for a
   listing, `artifact` for a download). With two names, a rule could hide a
   version it serves, or list one it refuses. That is still possible for a
   rule type that answers differently at the two, as before, but not by
   configuration. Two finer names could be added later.
4. **Warning at one stage and blocking at another is two rules**, one of them
   in `dry_run`. A dry-run setting for each stage would be a third key that
   overlaps with `dry_run`, and an audit event would no longer say by the
   rule's name what was enforced.
5. **Patterns match as a `package-list` deny entry does**: PyPI and crate names
   normalized, letter case ignored, Docker Hub's official images by either
   name. A rule that restricts must not be avoided by another spelling.

### What cannot be narrowed

6. **`osv-malicious` and `dependency-confusion` take neither key.** Approvals,
   `allow_similar` and `internal_names` already make the exceptions they need,
   and a hole in either is not seen until somebody uses it. Allowing it later is compatible; forbidding it later is not.
   Checksum and signature verification of upstream content is not a rule and
   cannot be named at all.
7. Every other type can be narrowed: `min-age`, `osv-vulnerability`,
   `vulnerability`, `licence`, `package-list`, `provenance`, `signature` and
   `wasm`.

### What can never have an effect is refused

8. At the rule: a stage its type is never judged at (`min-age` and
   `osv-vulnerability` at `publish`), one named twice, a malformed pattern.
9. At the repository that names the rule: a rule whose stages never happen
   there (`publish` or `promote` on a proxy, `download` on a hosted generic
   repository), and a pattern that no package of the format can match. A rule
   shared by repositories of several formats must therefore have patterns that
   can match in each, or be split.

### A rule that does not apply

10. It is not evaluated, so it asks for no fact, starts no first-seen clock and
    cannot fail closed. Readiness does not wait for a feed that only a rule
    for `promote` or `publish` reads.
11. The state of its data is not in the key of a cached decision either. The
    keys hold what applies: the hash of the rule set, which has the two new
    keys when they are set, the state of the rules that judge this package at
    this stage, and the stage where one of them may answer differently.
12. A policy evaluation (ADR 0091) answers what a download gets, so it lists
    the rules that judge a download of the package and no other. The licence
    report and the gate of a finding do the same.

## Consequences

- A promotion is judged at `promote` and then at `publish` (ADR 0035). A rule
  for `[publish]` thus applies to promotions as well, and "block a direct
  publish, but let a promotion pass" cannot be said; `deployment: read_only`
  says it. A rule for `[promote]` does not stop a direct publish.
- Imports and replication judge a version as a promotion, but an image only at
  `publish`. A rule for `[promote]` alone does not see an imported image, nor
  the parts of a promoted one that are judged only as a publish.
- The previous release refuses a file, a runtime rule or a bundle with the new
  keys.

## Not done

- **Excluding packages** (`acme-*` but not `acme-tools`): approvals and a
  type's own exceptions cover it.
- **An ecosystem beside a pattern**: a rule is named by repositories, which
  have one.
