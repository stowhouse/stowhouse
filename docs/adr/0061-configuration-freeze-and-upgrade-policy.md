# 0061 Configuration schema freeze, deprecation policy and upgrade order

Date: 2026-12-21
Status: Accepted

## Context

ADR 0007 made the configuration file a public contract, and the loader
is strict (unknown keys are errors). v1.0 means "M0-M3 stable,
configuration schema frozen, upgrade path tested from the previous two
minor releases" (issue #141). Every slice that adds a configuration key has
landed, so the schema can be frozen now. Four things were open: how the
freeze is enforced, what it forbids, how a key is retired, and how the
upgrade is tested. They were decided with the weighted matrices below
(correctness and safety 0.35, compatibility with existing deployments and
contracts 0.25, operating cost 0.20, implementation risk and size 0.20;
scores 1 to 5).

## Decision

### 1. The freeze is enforced by a golden record of the whole schema

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. A test walks the `Config` type and records every key, its type and the defaults a parsed file gets** | 5 | 5 | 4 | 4 | **4.60** |
| B. Only the example files are tested | 2 | 4 | 5 | 5 | 3.65 |
| C. A generated JSON Schema file checked in | 4 | 5 | 3 | 2 | 3.70 |

- A: the walk follows the same `yaml` tags the strict decoder uses, so a
  key cannot be added, removed, renamed or retyped, nor a default
  changed, without `internal/config/testdata/schema.golden` changing in the
  same diff (`TestSchemaGolden`; rewrite with `-update`). It needs no new
  dependency, and the diff is what a reviewer reads.
- B: an example shows a few keys; removing an unlisted key passes.
- C: a second artefact to keep in step, a generator, and nothing in it that
  A's record lacks.

### 2. The rule: additive only within 1.x

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. A minor may add keys; nothing is removed, renamed, retyped or given another default before 2.0** | 5 | 5 | 4 | 4 | **4.60** |
| B. Nothing may change, even additions, until 2.0 | 5 | 5 | 1 | 5 | 4.00 |
| C. Removal allowed after one deprecated minor | 3 | 2 | 4 | 4 | 3.05 |

- A: every release so far added keys (the record shows it), and a
  file valid for a previous minor stays valid. B would stop features for
  no gain in safety, since a new key with a default that keeps the old
  behaviour cannot break an existing file. C breaks files at a minor.

The rule, for 1.x:

- A key may be added when omitting it keeps the behaviour of the previous
  minor. A new required key is a break.
- A key is never removed, renamed, or given a type that rejects a value
  the previous type accepted. A value the loader accepted stays accepted.
- A default changes only when the change cannot alter what a file that omits
  the key already does. A default that does is a new key.
- A new validation rule may refuse only what was already unsafe or did not
  work, and says so in the release notes and in `docs/operations.md`.
- `version: 1` stays the only value accepted. `SchemaVersion` changes only at
  2.0, with an upgrade path (ADR 0007).
- The loader stays strict. An older binary refuses a newer file's new keys;
  that is a deliberate rollback edit, not a silent downgrade.

### 3. Deprecation: a key is retired at the next major, after at least two minors

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. Mark deprecated in a minor, keep it working with a startup warning, remove at the next major, never earlier than two minors after the mark** | 5 | 5 | 3 | 4 | **4.40** |
| B. Never remove | 4 | 5 | 2 | 5 | 4.05 |
| C. Remove after one minor | 3 | 2 | 4 | 4 | 3.05 |

A and B are within 0.35, not within 0.2, so A wins on score; B is the
fallback if no 2.0 is planned. In A a deprecated key is listed in
`docs/operations.md` with its replacement, the loader logs one warning
naming it, and the golden record marks it, so the retirement is in a diff.
Nothing is deprecated at 1.0.

### 4. The upgrade test uses the examples the two previous minors shipped

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. The `examples/stowhouse.yaml` of the v0.8.0 and v0.9.0 tags as fixtures (`testdata/upgrade`), loaded by the current loader; migrations of those releases pinned by hash and applied in order on a database** | 5 | 5 | 4 | 4 | **4.60** |
| B. Hand-written old-style files | 3 | 4 | 4 | 4 | 3.55 |
| C. Run the old binaries in CI | 5 | 5 | 1 | 1 | 3.50 |

- A: the fixtures are the real files (extracted with `git show`), so
  the test cannot drift from what users copied. `TestUpgradeFromPreviousMinors`
  loads them; `TestReleasedMigrationsUnchanged` fails if a migration a release
  shipped is edited, renumbered or removed; `TestMigrateFromPreviousMinors`
  (Postgres) builds the schema of each minor since v0.8.0 in order, writes rows
  in each and upgrades to this build. `TestUpgradeReleasesAreCovered` fails when
  a release has a fixture and no schema there.
- The configuration needs no migration step: both files load as schema version 1.
  The only state that migrates is the database.
- At each release, the maintainer copies its `examples/stowhouse.yaml` to
  `testdata/upgrade/stowhouse-<tag>.yaml`, adds the release's new
  migrations to `testdata/released_migrations.sha256`, and drops a
  fixture that is more than two minors old (the 1.0 one is kept). Tagging is
  the owner's release process and is not part of this change.

### 5. Migration order: upgrade targets before sources

Bundle and replication records are decoded strictly: a build refuses a record
kind or field it does not know. A release that changes a record (the
oci claims of #135, the bundle records of #117 and the SBOM encoding) therefore
breaks a target that is older than its source. For the whole of 1.x:

- **Upgrade replication targets, and installations that import bundles,
  before their sources.** A target on an older release stops applying a feed
  at the first page carrying the new record (the round fails, the cursor does
  not move, `stowhouse_replication_lag_seconds` grows) and `stowhouse import`
  refuses the bundle. Upgrading the target resumes from its cursor; nothing
  is lost.
- Replicas of one installation upgrade in any order; migrations are additive
  and a replica of the previous release keeps working beside the new one
  (ADR 0017, the rolling-upgrade rule of each migration).
- Each release's notes in `docs/operations.md` say whether it changes a record;
  the order above is not repeated per release.

## Consequences

- A schema change shows in the diff of `schema.golden`, and the reviewer
  checks it against the rule above.
- The two checks that cannot run without a database or a tag are
  `TestMigrateFromPreviousMinors` (CI Postgres) and the release step that
  adds the fixture.
- The rule can be tightened later; loosening it is a 2.0 decision.
