# 0156 Projects with delegated administration

Date: 2026-12-25
Status: Accepted. Amends ADR 0139, which said projects are not built and
sketched them as name patterns, and its "no `manage` action" for what a
project's administrator does inside a project (below).
Builds on ADR 0139 (groups of users, custom roles, bindings), 0063 (roles per
repository, the cap on tokens), 0141 (SCIM), 0062 (users), 0017 (runtime
repositories), 0032 (group repositories), 0044 (usage and quotas) and 0020
(token scopes).

## Context

A registry shared by several teams had one kind of administrator: an admin of
everything. Roles on repositories (ADR 0063, 0139) let a team publish and
read, but creating a repository, giving a colleague a role, minting a CI token
and reading the team's audit log all needed an admin of the whole registry, so
either the platform team did every such change or the teams' leads were made
admins, who can then read every repository, change every rule and make
anybody an admin.

The dangerous part is what a "repository administrator" can do with the
settings of a repository: a proxy fetches from the address its settings name
(a request from inside the network to wherever its administrator points), it
can carry credentials the server reads from its environment, a repository can
be opened to anonymous reads, taken out of policy with `dry_run` or an empty
rule list, and a group can republish another team's repository under its own
name. Delegation that does not bound these is a privilege escalation.

## Decision

A **project** is a set of repositories with members of its own. It is off by
default (`projects.enabled`), needs `auth.repository_roles.enabled`, and is
made and changed at runtime through the admin API and the web UI; the
configuration file only turns it on and sets the limits.

### The project

A project has a key (2 to 16 lowercase letters and digits starting with a
letter, never changed), a name, a description, an optional storage quota over
all its repositories and an optional limit on how many it has. Only an admin
of the registry creates and deletes projects and sets the quota and the
limit; a project's administrator changes the name and the description.

**Membership of a repository is a row, not a pattern.** ADR 0139 imagined a
project as patterns of repository names. A row per repository
(`project_repositories`, the repository's name as its key, so a repository is
in at most one project) was chosen instead, because an admin must be able to
put an existing repository into a project without renaming it, and because
"is this repository in the project" is then one lookup that cannot be widened
by somebody creating a repository whose name happens to match. The key is
still a naming rule: a repository created inside the project is named
`<key>-…`, as is a token of the project. A repository of the configuration
file can be assigned too; its row counts only while the file defines it, and a
runtime repository's row goes with the repository.

Three tables (migration 0079): `projects`, `project_repositories`,
`project_members`, and a nullable `robot_tokens.project`. Both stores have
them and the conformance tests run on both. None is carried by a bundle:
memberships are access, which bundles never carry (ADR 0139).

### Members and the project's administrator

A member is a user or a user group (ADR 0139) with a role: `reader`,
`publisher`, `maintainer`, a custom role, or `admin`. The role counts on
every repository of the project, exactly as a binding of that role on each of
them would, and is read where bindings are read (`meta.BoundRoles`), so
everything that follows roles follows memberships: sessions at every request,
tokens of the member within the poll interval, the removal of a user, a
disabled user, the cap on personal tokens.

`admin` is the **project administrator**: the actions of a maintainer on the
project's repositories, and the administration below. It is not a global
role, not a custom-role action and not expressible as a binding: it is a
membership, checked by the admin API against the project the path names. The
global roles stay `admin`, `viewer` and `none`; a project's administrator has
`none`.

Inside their project, and nowhere else, a project's administrator:

- creates, changes and deletes runtime repositories, within the limits below;
- adds and removes members and changes their roles, administrators included;
- creates and deletes role bindings of a user, a user group or an identity
  provider's group on **one repository of the project**, with a built-in or
  custom role;
- creates, rotates and revokes the project's tokens;
- shares a repository with other projects;
- reads the project's usage, and its own changes (members, repositories,
  shares, settings);
- as a maintainer of each repository: its audit log, trash, findings,
  inspection, deletes and promotions, on the routes those already have.

What they cannot do, each with a test (`internal/api/projects_bounds_test.go`,
both stores):

- **Give a role on the registry.** The only roles a member or a binding takes
  are roles on repositories and the project's own `admin`; the routes that set
  a global role are an admin's.
- **Bind outside the project.** A binding made through the project names one
  repository, which the server reads from the store to be the project's; a
  pattern of names, paths, another project's repository, one of no project and
  one shared *with* the project are refused. A binding that is not the
  project's is missing when changed or deleted through it.
- **Change what a role means.** Custom roles are the registry's; the routes
  that create, change and delete them are an admin's. A project's
  administrator uses them by name.
- **Raise their own rights.** A maintainer's actions on the project's
  repositories are the most a role on a repository gives, so no role they
  hand out is above their own. They cannot change the project's quota or
  limit, assign or take out a repository, change the instance's rules, or act
  on another project, whose key answers 404 as a missing one does.

A project's administrator can make another member an administrator. That is
deliberate: a team must be able to replace its lead without the platform
team, and the new administrator gets nothing the old one did not have.

**The admin API accepts sessions for this, not tokens.** A bearer token on the
admin API still needs the `admin` or `viewer` scope (ADR 0020), which a
project's administrator cannot have, so they use the web UI or a session. A
token that administers a project would be a new kind of credential and is not
built.

### Limits on delegated repositories

`projects.repositories` in the configuration file says what a project's
administrator may make; an admin is not bound by it.

- `formats`: the formats allowed (default: all). A format whose repositories
  need a block of their own is created by an admin and then changed by the
  project.
- `types`: default `hosted` and `group`. `proxy` must be listed **and**
  `upstreams` must list the URLs a project's proxy may have, compared exactly
  but for a trailing slash. There is no "any upstream" setting: a proxy is a
  request from inside the network to an address its administrator chooses,
  and a way to serve content no rule of the instance was written for. An
  installation that wants free proxies makes its leads admins, knowingly.
- `required_policy`: rules every such repository lists first, in this order.

Beyond that, a project's administrator sets only the name, format, type,
`upstream.url` and its timeouts, sizes, breaker, patterns and offline mode,
and the `hosted`, `group`, `policy`, `retention`, `quota`, `cache` and `trash`
blocks. Everything else (upstream credentials, `proxy_url`,
`artifact_hosts`, CA and client certificates, `anonymous_read`, `dry_run`,
replication, a format's own block) must be absent from a new repository, and
in an update exactly what is stored,
so what an admin set stays while the project changes the rest. Leaving a
stored setting out is a change of it and is refused: an absent
`anonymous_read` or `dry_run` means the instance's setting, which may be laxer
than the `false` an admin stored. A `true` an admin stored in either can be
taken back but not set again, so what an admin opened can be closed. Defaults
that follow from the format or the upstream's URL may change with it where an
admin set nothing. An update may add rules to
the policy and reorder none: every rule stored stays, in order, so a project
makes its repositories stricter and never laxer.

Which blob store a repository uses is not a guard rail because there is no
such setting: every repository uses the one store.

### Is there a project-level policy?

No. Rules stay instance-wide and an instance admin's. What is built is
narrower and sufficient for "a project can be stricter, never laxer": the
instance requires rules (`required_policy`), and a project's administrator
adds rules of the instance to their repositories and cannot remove one. A
project defining rules of its own would need rules with an owner, a
namespace, their own history and a decision on what a shared repository
applies to another project's readers; that is a feature of its own.

### Sharing and groups

A repository's administrator shares it, read-only, with named projects or
with every project. Members of those projects then have the `reader` role on
it, and nothing else: not its audit log, not its settings, no binding.

A group repository of a project may have as members only repositories of the
project and repositories shared with it. This is checked whenever any caller,
an admin included, creates or changes such a group, so a group cannot
republish what its project may not read. Ending a share, or taking a
repository out of its project, is refused (409) while a group of another
project still has it. A repository of no project cannot be a member of a
project's group; put it in a project and share it with all. Writes through a
group are authorized on the member written to (ADR 0032), so sharing never
gives a write.

### Tokens

A project's token is a service token with a project: its name starts with the
key, it names repositories of the project one by one (no patterns), and its
scopes are `read`, `write` and `delete`. At every use it is cut to the
repositories that are the project's now, so it stops for a repository that
leaves the project although it still names it. Deleting the project revokes
its tokens. It is never accepted on the admin API.

### Quota and usage

A project's quota is checked beside each repository's own, on the same paths
(uploads to hosted repositories and promotions): a repository may hold what
it holds plus what the project has left. The project's usage is the sum of
its repositories' (ADR 0044), read every 15 seconds per replica, so the quota
is soft by what is uploaded within that time, as a repository's quota is soft
between concurrent uploads. Restoring from the trash and importing a bundle or
replicating do not check it; they do not check a repository's own quota
either. Gauges: `stowhouse_project_usage_bytes`,
`stowhouse_project_quota_bytes`, `stowhouse_project_repositories`, by
`project`.

### SSO and SCIM

A member is a user or a user group, and a user group has members added by
hand, mapped from an identity provider's group at sign-in (OIDC, SAML, LDAP,
a reverse proxy) or provisioned over SCIM (ADR 0141). So a project's roles
follow the identity provider with nothing new stored. The project's pages and
`GET /projects/{key}/groups` list the groups with who manages them, and the
members list marks provisioned and mapped groups. Bindings on one repository
also take an identity provider's group directly, as ADR 0063's do.

### API, UI, audit

28 operations under `/api/v1/projects`, in the OpenAPI document. They are new
routes rather than new rules on the existing ones: the registry's own routes
(`/repositories`, `/role-bindings`, `/tokens`, `/roles`, `/users`, `/rules`)
answer a project's administrator exactly as they answer anyone with roles on
some repositories. The web UI has a list of projects and a project's page.
`/api/v1/me` lists the caller's projects.

Every change of a project, its repositories' places, its shares and its
members is an audit event (`project_create`, `project_update`,
`project_delete`, `project_repository_add`, `project_repository_remove`,
`project_repository_share`, `project_member_add`, `project_member_update`,
`project_member_remove`) with the project as its subject, and
`GET /projects/{key}/audit` reads them. Repositories, bindings and tokens made
through a project write the events they always wrote.

There is no command-line subcommand: `stowhouse admin` holds only the
break-glass commands for users, and roles, groups and bindings have none.

### Off by default, and off again

With `projects.enabled` false the routes and pages answer 404, memberships
stored earlier give nothing (they are taken out where roles are read: in
sessions, for token owners and in the token cap), project tokens give nothing,
and no quota is applied. Nothing else reads the tables.

## What was deliberately not built

- **Project-level policy rules**, above.
- **Moving a repository between projects with a rename.** A repository's name
  is its URL for every client and its key in every table; an admin assigns an
  existing repository to a project as it is named, and takes it out again.
- **Project-scoped webhooks.** Webhook subscriptions are the instance's and
  carry no owner; a project's own would need delivery secrets and failure
  pages per project. The audit events exist and are forwarded as any other.
- **Project administrators on the admin API with a token**, above.
- **History, restore, cache invalidation and starting a retention run** of a
  repository for a project's administrator: those routes stay an admin's.
  Retention and trash *settings* are part of the repository and theirs.
- **Looking up users by name.** A project's administrator adds a user by id
  or, better, a group; listing the registry's users stays an admin's.
- **Projects in the configuration file.** They are runtime objects.
- **The project quota on trash restore, bundle import and replication**,
  above.
- **A per-project blob store**: there is one store.

## Consequences

- An installation can hand a team its repositories, members and tokens
  without handing it the registry. What a project's administrator can reach
  is bounded by the limits in the file, which an instance admin reads in one
  place.
- A second way to get a role exists beside bindings. It is read in the same
  function, and the walk of every admin API route as five callers
  (`TestProjectsWalk`) runs on both stores.
- During a rollout a replica of the previous release does not know the
  tables, ignores memberships and refuses a configuration with `projects`;
  turn it on once every replica runs this release. To roll back, remove the
  key first.
