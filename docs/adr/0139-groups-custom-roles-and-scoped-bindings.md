# 0139 Groups of users, custom roles and role bindings with a scope

Date: 2026-12-25
Status: Accepted. Amends ADR 0063, which rejected custom roles and bound roles
to one repository and one user or claim value at a time.
Builds on ADR 0062 (users), 0063 (role bindings, the cap on personal tokens),
0020 (scopes and path patterns of tokens), 0087 and 0136 (groups of a directory and of a
reverse proxy) and 0134 (agent runs).

## Context

ADR 0063 gave a person one of three roles on one repository. Three things were
missing for an installation with many teams and many repositories:

- **Groups.** A role could be given to one user or to everybody whose last
  sign-in had a claim value. There was no group that stowhouse itself knows: no
  place to put a local user and an SSO user together, nothing a later
  provisioning protocol could write to, and a team's access was one binding per
  repository per claim value.
- **Roles other than the three.** "May delete but not publish", "may read the
  audit log and nothing else" could not be said.
- **More than one repository, less than one repository.** A team that owns
  `npm-*` needed a binding for each, and one more whenever a repository was
  added. Nobody could be held to `@acme/*` in a shared repository, although
  tokens have had path patterns since ADR 0020.

All of it is authorization for people. The core must stay small enough to
review: one result from the store, one function that turns it into rights.

## Decision

One additive model, behind the existing key `auth.repository_roles.enabled`.
No new configuration key. A binding made before this ADR is stored, read and
resolved as before, and the tests of ADR 0063 run unchanged.

### Actions

A role is a set of actions on a repository. The vocabulary is what the code
checks today, and nothing it cannot enforce:

| Action | Allows | Where it is checked |
|---|---|---|
| `read` | read, browse, search | package clients, tokens, API, UI |
| `write` | publish | package clients, tokens, UI upload |
| `annotate` | change custom properties | API, UI |
| `promote` | promote into the repository | API, UI |
| `delete` | delete, yank, move a version out | package clients, tokens, API, UI |
| `audit` | the repository's audit log, and who a decision was for | API, UI |

The built-in roles are these sets and behave exactly as before: `reader` is
`read`; `publisher` adds `write`, `annotate` and `promote`; `maintainer` adds
`delete` and `audit`. They cannot be changed or deleted.

A custom role is a name and a set. Two rules keep a set honest: it must have
`read`, because every other action shows the repository; and `write` needs
`annotate` and `promote`, because a token with the write scope does both and a
personal token must not do more than its owner.

A token has three scopes on a repository, and they follow from the actions:
`read`, `write`, `delete`. `annotate`, `promote` and `audit` without `write`
count in the API and the UI, for a signed-in person, and for no token.

### Groups of users

A group ("user group" in the API and UI, because a group repository is
something else) has a stable numeric id, a unique name, a description, an
optional unique external id, members and mappings.

- **Members** are users, local or SSO, that an admin adds.
- **A mapping** names a claim value of an issuer: a value of an OIDC groups
  claim, the DN of a directory's group, a group a reverse proxy sends. Whoever
  held it at their last sign-in is a member, for as long as that sign-in is
  their last. It is the rule claim bindings have (ADR 0063): the values are
  recorded at sign-in, and count only while `claims_as_of` is the last sign-in.
  A mapped value is recorded whether or not the group has a binding yet.

A binding's subject can be a group. Deleting a group deletes its members, its
mappings and the bindings on it. Deleting a user removes their memberships.

### Scope

A binding is on one repository, as before, or it has a scope:

- `repositories`: up to 50 names or patterns of names, in the syntax of a
  token's path patterns (`npm-*`; `*` is every repository);
- `paths`: optional patterns of packages or paths, the same syntax;
- `exclude_paths`: optional patterns taken out again.

A binding with a scope is on names. It has no foreign key to a repository: it
covers one created later under a matching name, is not deleted with one, and a
subject may have several. It is stored with the source `pattern`, beside
`file` and `runtime`.

A grant is allowed at a path when the repository's name matches, the path
matches one of `paths` (or there are none) and none of `exclude_paths`. Grants
only add. An exclusion takes nothing from what another binding gives.

### One result, two readers

`meta.BoundRoles` is what the store returns for a user: the bindings on the
user, on the claim values of their last sign-in and on their groups, each with
the actions of its role as they are now. `BoundRoles.Access` turns it into
`meta.Access`: the built-in roles on single repositories as before (`Roles`),
and everything else as grants of actions on patterns (`Grants`). Two places
read it.

- **`internal/auth`** (package clients, tokens, a session's own package
  requests). `NewOwnerAccess` makes the rights of a person from it. Every
  check asks with a repository and a path, so grants limited to paths work
  here. A personal token is cut down to its owner's rights each time tokens
  load, as before; the owner's rights are read again at every poll, and a
  change in a custom role's actions or a group's members is a change like any
  other. The token of an agent run is cut to its parent's at each use
  (ADR 0134), so it follows too.
- **`internal/api`** (admin API, UI, MCP, which is made of API requests).
  `AuthorizeRepository` asks what the identity's bindings allow on the whole
  of a repository. The session manager reads the user's roles on every
  request and expands patterns of names against the repositories served now.

**A grant limited to paths counts only in the first.** The API and the UI
decide by repository and show all of one: packages, search, SBOMs, findings.
Filtering each of those by path would be a change to every query, and one
missed is a leak. So such a grant lets its holder sign in and make tokens, and
shows them nothing of the repository in the API and UI. The form says so.

### Where the answer is no

- A custom role this release cannot read (unknown actions), a group that is
  gone, a source it does not know: grants nothing.
- With the key off, nothing here grants anything. Creating and changing are
  refused; reading and deleting work, so an operator can clean up.
- A custom role that a binding names cannot be deleted.
- A group repository takes only `reader`, as before, and no custom role.
- Changing a repository's settings, rules, members, retention or quota stays
  with admins. There is no `manage` action: an upstream URL, a rule and a
  group's members are each a way to change what everybody else is served, so
  handing them out per repository is a different decision from this one.
- Reads and writes of groups, custom roles and bindings are for admins only.

### Admin API, UI, audit

`/api/v1/roles` and `/api/v1/user-groups` (with `/members`), and new optional
fields on `/api/v1/role-bindings`; `GET /api/v1/me` gains `grants`. UI pages
under `/ui/roles` and `/ui/user-groups`. Audit events `custom_role_create`,
`custom_role_update`, `custom_role_delete`, `user_group_create`,
`user_group_update`, `user_group_delete`, `user_group_member_add` and
`user_group_member_remove`, with the admin as principal.

### Rolling upgrade and rollback

Migration `0069_groups_custom_roles` adds four tables and nullable columns on
`role_bindings`, and widens three of its CHECK constraints. A replica of the
previous release reads the rows it knows as before. A row of a new kind gives
nothing there: a binding on a group has neither a user nor a claim value; a
custom role is a role it does not know; a binding with a scope has a source it
does not know. So during a rollout a new binding may not yet count on an old
replica, and never counts for more. Create them once every replica runs this
release. Before a rollback nothing needs removing.

## How a project would attach

Projects are not built. The shape they would take on this model: a project is
a name, a set of repository name patterns, and groups. Its bindings are
bindings with a scope whose `repositories` lie within the project's patterns.
A project admin is someone allowed to write bindings, groups and custom-role
assignments whose scope is within the project's, and nothing else; the check
is "is this scope within that one", on the same patterns. Nothing stored here
would have to change: `role_bindings` would gain a nullable `project_id`, and
`user_groups` likewise.

*Amended 2026-12-25:* projects are ADR 0156, built differently: a row per
repository instead of patterns, memberships instead of scoped bindings, and
no `project_id` on bindings or groups.

## What was deliberately not built

- **SCIM, SAML, WebAuthn.** Out of scope. Groups have a stable id, an
  `external_id` and a store interface (`meta.UserGroups`) for SCIM to use.
  *Amended 2026-12-25:* SCIM is ADR 0141, which uses exactly these; SAML is
  ADR 0138.
- **A `manage` action**, above. *Amended 2026-12-25:* still none; ADR 0156
  lets a project's administrator change the repositories of their project,
  as a membership checked by the admin API and within limits, not as an
  action a role can hold.
- **Token scopes for `annotate`, `promote` and `audit`** alone.
- **Paths in the API and UI**, above; and **paths on reads through a proxy or
  group repository**, where the guard has no path, as for tokens (ADR 0020).
- **Deny rules.** `exclude_paths` narrows its own binding. Nothing takes away
  what another binding or a global role gives.
- **Bindings in the configuration file.** Role bindings have never been there.
- **Bundles.** Role bindings are not carried by export and import, so the new
  tables are not either.
- **Importing permissions** from another product. `stowhouse migrate` still
  reports them for a person to grant again.
- **Nested groups.**

## Consequences

- Whoever controls a mapped group in the identity provider controls what the
  user group gives. The form says so, as the binding form does.
- A binding on `*` with `maintainer` is close to an admin of content. It is one
  row, audited, and listed with `GET /api/v1/role-bindings?scoped=true`.
- A pattern covers a repository created later. That is the point, and it means
  a name chosen carelessly gives the new repository to somebody.
- Losing a mapped group counts at the next sign-in, as with claim bindings.
  Removal of a member added by hand counts at the next request, and for tokens
  within one poll.
- A person with only path-limited grants signs in and sees no repository.

## Alternatives

- **A policy language** (rules with conditions). More than was asked, and
  nobody could say by reading it who may delete from a repository.
- **Separate tables for group bindings and scoped bindings.** One table keeps
  one id space, one list and one page; the constraints say which columns go
  together.
- **Expanding patterns when a binding is written.** Simple to check, wrong the
  moment a repository is added.
- **Mappings as bindings on claim values, with groups only for manual
  members.** Then a team would be two things to keep in step.
