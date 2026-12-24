# 0017 Runtime policy rules and versioned restore

Date: 2026-11-24
Status: Accepted. Amends ADR 0014: policy rules may also be created at
runtime, and a past version of a runtime repository or rule can be
restored.

## Context

ADR 0014 made proxy repositories runtime state, but left policy rules in
the file. An admin who adds a remote in the UI still needs a pull request
and a rollout to give it a different minimum age. Admins asked to manage
remotes and policies from the UI, with versioning.

ADR 0014 already records every change with its full settings, but there is
no way to see what a change did or to undo it, and a deleted repository
can only be found through its name. Undoing a change by hand means
retyping the old settings, which is how mistakes get made twice.

Rules and repositories reference each other: a repository names the rules
in its policy. Several replicas write and apply runtime state, so a rule
deleted on one replica while a repository naming it is saved on another
must not leave a repository that names nothing.

## Decision

- **Same switch.** Runtime rules are on when `runtime_repositories.enabled`
  is. There is no second switch. Off, the file is the only source of rules,
  as before.
- **Same schema as the file.** A runtime rule is a `config.Rule` (name,
  type `osv-malicious` or `min-age`, `min_age`, `on_error`, `dry_run`),
  stored as JSON with the file's field names (`min_age: "72h0m0s"`) and
  its defaults applied. It is validated by the code that validates the
  file's rules, with field paths relative to the rule (`min_age`,
  `on_error`). There is no second rule set.
- **The file wins.** A runtime rule may not take the name of a rule in the
  file. File rules are read-only through the API and UI (`source: file`).
  File repositories may name only file rules, so the file still validates
  on its own at startup. Runtime repositories may name rules of both kinds.
- **Effective configuration.** The effective configuration is the file
  with the valid runtime rules appended to `policy.rules`. A runtime
  repository is validated against it, by the same merged validation as in
  ADR 0014.
- **One generation.** Rules live in `runtime_rules` and
  `runtime_rule_changes`, shaped like the repository tables, and share the
  `runtime_repository_generation` row. One counter covers all runtime
  state, so one poll sees both kinds and a version never repeats across
  them. Updates and deletes carry `If-Match` as for repositories.
- **References are checked in the write transaction.** A runtime
  repository row stores the runtime rules it names (`rule_refs`). Inside
  the write transaction, after the generation row lock that serialises all
  writers, a delete of a rule that a runtime repository names fails and
  names those repositories (409), and a create, update or restore of a
  repository naming a runtime rule that no longer exists fails on that
  policy entry. No race between replicas can leave a dangling reference.
- **Additive migration.** Migration `0006_runtime_rules.sql` only adds:
  the two rule tables, the `rule_refs` column (default empty), a nullable
  `restored_from` on both change tables, and `restore` as a further
  allowed action. A v0.3.0 replica runs beside the new code during a
  rolling upgrade: it writes repositories without `rule_refs` and never
  writes `restore`.
- **Restore.** Restoring change N writes its stored settings back. If the
  object exists, it is an update and needs `If-Match` with the current
  version; if it does not, it is a create with no `If-Match`, and a create
  of a name that exists is a conflict. Restoring a delete restores the
  settings it removed. The settings are validated like any write, against
  today's file and rules, so a restore that no longer validates is a 400
  with fields. The history records action `restore` with
  `restored_from: N`.
- **Diff.** The server computes a change's diff: the settings as
  pretty-printed JSON (two-space indent, sorted keys) against the previous
  change of the same object (nothing for the first), as a line diff in Go
  with no new dependency. The UI shows it with `+` and `-` lines and no
  JavaScript.
- **Changes log.** One log lists the changes of both kinds, newest first,
  optionally of one kind. It orders by time, then kind, then ID, all
  descending, and pages with an opaque `before` cursor over those three, so
  the two tables' separate ID sequences never collide.
- **Every replica applies rules.** The reloader reads repositories and
  rules in one snapshot, builds the effective configuration and rebuilds
  a runtime repository's handler when its stored settings, or the stored
  settings of a runtime rule it names, changed. A rule edit rebuilds
  exactly the repositories naming it and never a file repository. A stored
  rule that no longer validates (say the file now has a rule of its name)
  is left out, logged and set in `stowhouse_runtime_rule_invalid{rule}`;
  the repositories naming it become invalid in turn. Neither stops a
  replica.
- **API and UI.** `/api/v1/rules` and `/api/v1/rules/{name}` (list,
  create, get, replace, delete, history), with `source`, effective
  settings and `used_by` (repositories of both kinds naming the rule).
  `.../history/{id}` on repositories and rules returns one change with its
  previous settings and the diff; `POST .../history/{id}/restore` restores
  it (200 when it replaced the object, 201 when it re-created it).
  `GET /api/v1/changes` is the changes log and `GET /api/v1/export/rules`
  exports the runtime rules as a `policy: rules:` block. The UI adds
  *Policies* (`/ui/policies`), rule pages (`/ui/rules/<name>`, with
  `edit` and `delete`), version pages with a Restore form, and *Changes*
  (`/ui/changes`). Writes need the admin role, as in ADR 0015.
- **No fixed segment under a name prefix.** As ADR 0015 rules for
  repositories, nothing fixed goes directly under `/api/v1/rules/` or
  `/ui/rules/`, where it would shadow a rule of that name. So the rules
  export is `/api/v1/export/rules` and the new rule form is
  `/ui/policies/new`.

## Consequences

- An admin can change what a remote allows within one poll interval, with
  no rollout, and undo it the same way. The file still wins every name, and
  `GET /api/v1/export/rules` moves rules into Git.
- Every past version stays reachable: a deleted remote or rule can be found
  in the changes log and restored, and the diff shows what a restore will
  change before it is made.
- A file change can invalidate a runtime rule, and with it every runtime
  repository naming it. Those repositories are not served until the file or
  the rule is fixed; the metrics and logs name both.
- A rule in use cannot be deleted. Remove it from each repository's policy
  first; the 409 names them.
- Hosted and group repositories, runtime tokens and RBAC, and OSV and other
  global settings at runtime are later M3 work, on the same mechanism.

## Amendment: proposing an edit of a file rule (2026-12-17)

File rules stay read-only: nothing changes one at runtime, and the file
still wins. But an admin who wants to change one had to write its YAML by
hand. A file rule's edit page (`/ui/rules/<name>/edit`, the runtime
rule's edit path, so no new segment goes under `/ui/rules/`) now takes the
same form and answers with the edited rule as a `policy: rules:` block, as
the rules export writes it, and a line diff against the rule now, from the
same diff as the version pages. The edit is validated by the file's own
validation with the edit in place of the rule (`config.MergeFileRule`,
beside `MergeRuntimeRule`), which also checks the file's repositories
naming it, and by the same check of runtime repositories naming the rule
that an update of a runtime rule makes. It stores, applies and audits
nothing, and adds no admin API endpoint: the UI calls the API service in
process, as ADR 0015 has it, and `PUT /api/v1/rules/{name}` on a file rule
is still 409. The edit takes effect when the file is updated and rolled
out.
