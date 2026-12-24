# 0063 Per-repository roles for users

Date: 2026-12-22
Status: Accepted (issue #332). Amends ADR 0016 (role mapping at
sign-in), ADR 0020 (what a token's grants can express) and ADR 0062 (which
sign-ins disable a user, how a personal token is capped). Leaves ADR 0023
(workload identity federation) and configuration tokens unchanged.

## Context

A user is an admin or a viewer of the whole registry (ADR 0062). The owner
wants roles per repository, for example a person who can publish to one
hosted repository and read the rest. What the code does today:

- **Two permission checks, and only one knows repositories.**
  `auth.Authorize` (`internal/auth/authorize.go`) decides repository
  requests from a token's scopes, repositories and paths. `api.Authorize`
  (`internal/api/service.go`) decides the admin API and web UI from a role
  alone: admin everything, viewer `ActionRead`, any other role nothing.
- **A session cannot publish with a package client.** The repository guards
  accept tokens only (`internal/auth/auth.go`, `check`). A person publishes
  with a token, and only an admin can mint one (`ActionTokens`), so the
  viewer cap in `internal/admin/users.go` is never reached through the API.
- **A token is one set of scopes over one set of repositories.** It cannot
  say "write A, read B" (`entry` in `auth.go`). A Docker client holds one
  credential per host, so two tokens are no answer for OCI.
- **A sign-in that matches no group disables the user**
  (`serveCallback`, `internal/session/session.go`). Entra group overage
  yields no values (`Claims.Values`, `internal/oidc/oidc.go`), so it does
  the same. No operation enables a user again.
- **Names are reused with their content.** A deleted and re-created hosted
  repository serves its old content (ADR 0018).

## Decision

### 1. Roles are bundles of the existing scopes

| Role | Scopes on the repository | In the API and UI, on that repository |
|---|---|---|
| `reader` | `read` | browse, search, client configuration, SBOMs, findings |
| `publisher` | `read`, `write` | as reader; promote into it |
| `maintainer` | `read`, `write`, `delete` | as publisher; delete content, move out of it, its audit log |

Each role contains the one before it. `read` comes with `publisher` because
npm reads the packument before it publishes (ADR 0020). No role gives
`admin`, `viewer` or `replicate` (which bypasses read-time policy, ADR
0045). Repository settings, rules, approvals, held names, releasing a name
claim, federation, retention, GC and other people's tokens stay with the
global admin: each can weaken policy or reach other repositories. (A released
claim lets a group take that name from a proxy again, ADR 0019.)

Rejected: *custom roles*, a second permission language nobody has asked for;
*a repository admin who edits settings*, because an upstream URL or a rule
list is a trust decision for the whole registry; *path patterns on a role*,
which tokens keep.

### 2. A binding names one existing repository

A binding is (subject, repository, role), at most one per subject and
repository. Several repositories are several rows.

- **Deletion ends it.** A binding to a runtime repository has a foreign key
  to `runtime_repositories (name)` with `ON DELETE CASCADE`. A repository
  re-created, or restored from history (ADR 0017), starts with no bindings.
  The database does this, so a previous-release replica that deletes a
  repository does it too. The delete page shows how many bindings will go.
- **File repositories have no delete event.** Their bindings are stored as
  `source = file` and grant only while the file declares the name. Removing
  and re-adding the name brings them back, because the operator owns the
  file; the UI lists bindings that currently grant nothing. A runtime
  repository that takes the name later gets none of them, and the reverse.
  *Amended 2026-12-22 (slice 3):* one place decides this. The store returns a
  user's bindings as `meta.BoundRoles`, which shows no role until `Resolve` is
  given the names the file declares: a file binding counts only for a declared
  name, a runtime one only for a name that is not declared (the file wins a
  clash, ADR 0014). A subject has at most one binding per name whatever its
  source, so one left over from the other source must be deleted first.
- *Added 2026-12-22 (slice 3):* editing a repository, restoring an older
  version of one that exists, and an import that replaces it all update its
  row and keep its bindings. Only a delete ends them.
- **Group repositories.** A read of a group reads every member through it
  (`WithReadAuthorized`), and a write is decided on the writable member. So a
  group takes `reader` only, and publishing through a group needs `publisher`
  on the member. Reader on a group gives nothing on a member's own URL.
  Adding a member widens every reader of the group: the group form says so.

Rejected: *globs*, because a repository created later joins silently and
naming a repository becomes a grant; *named sets of repositories*, one more
object to administer, which can be added later as another target; *names with
no link to the repository*, as tokens have (ADR 0014), because old bindings
would open whatever takes the name next, old content included.

### 3. Bindings are rows in stowhouse; the IdP supplies the subject

A binding's subject is one of:

- **a claim value**: a string in `ui.oidc.groups_claim` for the configured
  issuer, that is an Entra app role value or a group. The normal case.
- **a user**: a row in `users`. For local users, and for SSO users who have
  signed in before.

At sign-in the values that some binding names are written to the user row
(`claim_values`) with the time of that sign-in (`claims_as_of`). Values
nobody bound are not stored. A user's bindings are those on the user plus
those on the stored values; the highest role per repository wins. Admins
write bindings through `/api/v1/role-bindings` and the UI, and every write is
audited with the admin, subject, repository and role.
*Added 2026-12-22 (slice 6):* only admins read bindings too; a viewer gets
403, as for the users. The server sets the source and the issuer, so neither
is in a request. With the key off, a role cannot be changed either; listing
and deleting work. A role change is one statement and takes no `If-Match`:
the last one wins, and its audit event has the role it replaced. The event's
repository is its name (`rolebinding:<repository>`), not `repo`, so the
per-repository audit log a maintainer reads (section 6) does not show who
else has access. Viewers, who read the whole log, see the events.

Losing a binding acts at once (section 7). Losing a group acts at the next
sign-in, and so does a new binding on a group the person was in already.

**Entra.** Use app roles and `groups_claim: roles`, as `docs/ui.md` says now.
A sign-in with overage says nothing about membership, so it is **refused
without disabling the user or changing the row**. (Today it disables them.)
It counts as overage only when `_claim_names` names the configured claim.
`Claims.Values` checks only that `_claim_names` is present, so with
`groups_claim: roles` a leaver with many groups and no app role would look
like overage and never be disabled. stowhouse does not call Microsoft Graph
for the full list.

Rejected: *the grant inside the claim value*
(`stowhouse:npm-internal:publisher`), because whoever can name a group in the
IdP could grant access, with no audit here and no link to deletion; *user
rows only*, because nobody could be granted access before a first sign-in
that is refused; *a Graph lookup*, a new credential and an outage at sign-in.

### 4. Global roles are the baseline; `none` is a new one

| Global role | Without bindings | Bindings add |
|---|---|---|
| `admin` | everything | nothing |
| `viewer` | reads the whole registry and its settings, as today | `write` or `delete` on named repositories |
| `none` | no access | only the named repositories |

Bindings only add. There is no deny: someone who should see only some
repositories must be in no viewer group. The owner's example is a viewer with
`publisher` on one repository.

At sign-in:

1. An admin or viewer group matches: as today.
2. No group matches, but a binding does: the user is stored with role `none`
   and gets a session.
3. Neither: refused, and an existing row is disabled, as ADR 0062 says.
4. Overage: refused, and nothing changes.
5. *Added 2026-12-22 (slice 6):* no group matches, and a binding does but
   grants nothing now, because the key is off (section 9) or the file no
   longer declares the repository: refused, not disabled, and no token is
   revoked. A row that exists is set to role `none`, else the person's open
   sessions and tokens would keep an admin or viewer role the IdP took away.
   No row is created for a person who has none.

A local user may have role `none`. They are refused, with the answer a wrong
password gets, while no binding grants them anything, and are not disabled.
The bootstrap user is always an admin.

`none` is stored, never `viewer` with a flag: every existing check refuses a
role it does not know (`api.Authorize`, `caller` in
`internal/promote/http.go`, `capPersonalScopes`), so code that has not heard
of bindings fails closed. A user with role `none` whose last binding is
removed loses access at once and is disabled only if they sign in again. An
admin operation to enable a user is needed before this ships.

With `auth.anonymous_read` on, everyone can read every repository by its URL
(ADR 0020). `reader` then limits only the API and UI. The bindings page says
so. *Amended 2026-12-22 (ADR 0070):* anonymous read is decided per
repository, so this holds for each repository open to anonymous reads. It
stays apart from roles: bindings and token grants neither open a repository
nor close one, and a group is open only while every member is.

### 5. Tokens: grants per repository, compiled when tokens load

**Minting.** A user with any role or binding may mint, list and revoke their
own personal tokens. Only an admin sees or revokes others', or mints with
`admin`. The request gains an optional
`grants: [{repositories, scopes}]`, so one token can write A and read B.
Every scope on every repository named must be held by the owner now, read
from the database, else the mint fails with a field error. `"*"` is allowed
only for a scope held everywhere (`read` for a viewer). A user with role
`none` may not put `viewer` on a token; the API is for their session.

*Added 2026-12-22 (slice 4):*

- Only a session mints or revokes for its user. A personal token does not, or
  a leaked one could replace itself before it is revoked.
- With the key on, a viewer sees their own tokens only, where today they see
  all, and so does a personal token with `viewer`. A `viewer` token without an
  owner still sees all: an admin issued it, and `terraform plan` needs it.
- Another's token answers 404. A repository the owner has no role on gives the
  same field error whether it exists or not. A taken name still answers 409,
  so a name can be probed: names are unique because they are principals in
  the audit log.
- `grants` needs the key, and works for service tokens. An admin's token is
  stored in the old form unless the request has `grants`; anyone else's always
  in the new one.
- In answers, `repositories` and `scopes` of a new-form token are the union
  of its grants, so that a client that does not know `grants` shows too much
  rather than nothing.
- Someone who is not an admin has at most 100 active tokens, each with at most
  100 paths. No token has more than 100 `grants`. Every replica holds every
  token in memory and reads them all when one changes, so a security review
  could make each reload slow with padded tokens. Revoked ones are no longer
  read. Nothing limits how often someone mints and revokes; each leaves a row.
- A token is not named `system`, the principal of stowhouse's own events, nor
  by someone who is not an admin as the subject of a person who signed in.

**Use.** The effective grant is the token's grants **intersected with** the
owner's current ones, and `admin` and `viewer` need that global role. It is
computed when a replica loads its token set, not per request:

- `ListRobotTokens` reads the generation, the tokens, their owners and the
  bindings in its one repeatable-read transaction.
- `entry` holds a scope set per repository in place of one scope set and one
  repository set. `Authorize`, `mayWrite`, `RequireAll` and `Identify` read
  `entry`'s fields directly today. All four must go through one method, or a
  capped token keeps its old rights in the one that was missed.
- *Amended 2026-12-22:* no triggers. ADR 0062's cap, built after this was
  written, already re-reads the owners of personal tokens in each poll and
  rebuilds the set when one changed. That read also returns their bindings, so
  it covers every case below, also changes a previous-release replica makes.
  As first proposed: triggers bump `robot_token_generation` when a binding changes, and when a
  user's role, disabled state or claim values change, or when a sign-in
  leaves `claims_as_of` behind (section 9). An unchanged sign-in does not.
  The replica that made the change reloads at once and the others
  within `runtime_repositories.poll_interval` (5 s by default).
- *Added 2026-12-22 (slice 4):* with the key off, a token in the new form has
  no rights, also a service token: the same as on a previous release.
- *Added 2026-12-22 (slice 4):* an owner who is not among those read, or whose
  role this release does not know, gives nothing, bindings included.
- A request still costs a map lookup and no query. A replica that cannot
  reach the database keeps its last set, as it does for a revoke today.

The inactive-owner limit of ADR 0062 applies first: an inactive owner has no
grants. *Amended 2026-12-22:* a disabled owner's tokens are revoked unless an
admin kept them; kept ones work within the owner's current grants (ADR 0062).

Rejected: *checking only at mint*, since removing a binding would not touch
tokens already issued; *a query per request*, which ADR 0020 rules out;
*rewriting token rows when a binding changes*, which races with mints and
loses what the token was issued for.

### 6. The API and UI: refuse by default, then list what is scoped

`api.Authorize` keeps its meaning, "registry-wide", so an endpoint nobody
revisits answers 403 to role `none`. A second function,
`api.AuthorizeRepository(id, action, repo)`, is used by exactly these:

| Endpoint | For a caller limited to bindings |
|---|---|
| repositories list, get | Bound ones only: name, format, type, URL. Not the configuration, which names upstreams, rules and members |
| packages, versions, hosted content, client configuration, usage of one repository | Bound repositories |
| search, SBOMs, vulnerabilities, SARIF | Filtered in the query, before paging. `mayReadRepository` (`internal/api/search.go`) is the hook and all four already pass through it |
| search in a bound group | Members' packages, labelled with the group, not the member |
| audit | `maintainer`, and only with `repo` set; 403 without it |
| promotions list | Both source and target readable. Today only the target is checked (`List`, `internal/promote/promote.go`), which would show the source's name |
| own tokens, `me` | Own tokens; `me` gains `role: none` and the bindings |
| everything else | 403 |

- An unreadable repository answers **404** in the API and UI, as a missing one
  does, and counts and cursors cover only what was filtered in. On
  `/repository/` and `/v2/` a token still gets 403, which clients rely on, so
  a token holder can test whether a guessed name exists.
- The policy decision shown beside a version or search result is an audit
  event. Below `maintainer` it is shown without its principal and client
  address.
- The UI hides controls through one global `CanWrite`
  (`internal/ui/ui.go`). It becomes a question per repository and action.
  This is display only; the service checks again.
- The UI's promote handler passes a `promote.Caller` with no `Authorize`,
  which means "allow everything" (`promoteVersion`, `internal/ui/promote.go`).
  It is safe only behind today's admin check and **must** pass a real one
  before that check is relaxed. *Amended 2026-12-22 (slice 6):* its promotions
  log had no check at all, since every session was at least a viewer. It now
  asks for `ActionRead`, and a test walks every UI route as role `none`.

*Added 2026-12-22 (slice 5), as built:*

- **An audit event of one repository can name others.** A promotion's reason
  names the other side, an import's its bundle or source, a refused
  promotion's whatever failed, and a dependency-confusion reason the hosted
  repositories that claim a name, or a similar internal name. For a caller
  without a global role these parts are replaced ("a repository you cannot
  read", or the kind of refusal), in the audit log and wherever a decision or
  a promotion's refusal is shown. The stored event is whole.
- **What a group's member decided** is shown in search as the verdict alone,
  without rule or reason, which are the member's configuration.
- **SBOMs and findings of a bound group are refused** (400 on `repo`): they
  are stored and reported per member, so listing them names it, and an empty
  answer would say that there are none.
- **Promoting is a 403, never a 404**, when either side lacks the role, so
  the answer does not tell a hidden repository from a missing one. So is the
  audit log of a repository the caller does not maintain.
- **Both sides of a promotion must be readable for tokens too**, as the table
  says; a token that reads only the target no longer sees the source's name.
  The error for a target that is a replica no longer holds its source's URL.
- `AuthorizeRepository` also serves global viewers with a role: they gain
  promote, delete and move there, and lose nothing they read.
- Storage and retention pages checked the caller only through the repository
  list, which now answers role `none`. They ask for `ActionRead` themselves.
- **Still visible:** who published a file or promoted a version (`created_by`,
  `promoted_by`), which clients see in package metadata or need to follow up;
  and, for a gated finding, the name of the rule on the caller's own
  repository. Also the private name patterns and checksum database settings
  in a Go repository's client configuration, which the client needs. An
  SBOM's uploader is not shown: an SBOM belongs to bytes, which another
  repository may hold too.
- **A refusal on `/repository/` and `/v2/` is not shortened.** It gives the
  rule and the whole reason, which can name the claiming hosted repository or
  an upstream. Whoever has a role can make a token and see it, so shortening
  the reason in the API and UI keeps these names out of sight, not secret.

*Added 2026-12-22, after a security review:*

- The reason of a rule that could not decide ends at the verdict for a caller
  without a global role, as the error can name the upstream. So do an
  approval's ID and text, internal name patterns, and any URL.
- The promotions list leaves out in the query what a token may not read, too.
- A form or JSON body must arrive within 15 seconds. The caller is checked
  before it is read, so a request held open could otherwise be completed long
  after its sender lost the role.
- A repository is not made a group while a binding on it gives more than
  `reader`. The configuration file can still do so; the binding then gives
  what `reader` does, since a group holds nothing to publish to or delete.

### 7. Open sessions

`loadSession` already reads the user row on every request. The same read
returns the bindings, and the global role is the lesser of the one on the user
row and the copy in the session (a session with no user row keeps its own). A
changed binding or a lower role therefore holds from the next request on every
replica, with no sessions to delete. A higher global role takes a new sign-in
(ADR 0062), also for the tokens a session mints. A user left with nothing is refused and the session ends. The IdP's
side is still seen only at sign-in, bounded by `ui.session_ttl`.

### 8. What does not change

- **Configuration tokens, service tokens and federated workloads** have no
  owner, so nothing caps them. They already carry repositories and are never
  a binding's subject.
- **Promotion** already asks for `read` on the source, `write` on the target
  and, for a move, `delete` on the source. Roles fit that as they are, and the
  target's policy still judges the copy.
- **Policy approvals and held names** stay with admins, to read (admins and
  viewers) and to decide (admins). A maintainer who could approve their own
  package would be the only control on it. An approval may also cover `*`.

### 9. Migration and rolling upgrade

Additive, with `lock_timeout` as in migration 0041:

- new table `role_bindings`;
- nullable `users.claim_values` and `users.claims_as_of`, and
  `robot_tokens.grants` (jsonb);
- *amended 2026-12-22:* no generation triggers (section 5);
- the `users.role` CHECK widened to admit `none`. This replaces a constraint
  rather than adding one, but accepts every value it did before.

A new key, `auth.repository_roles.enabled` (default false), turns on creating
bindings, `none` sign-ins and self-service minting. **Finish the rollout
first, then set it.** The strict loader (ADR 0061) means a previous release
refuses a file that has the key.

If a previous-release replica runs beside enabled ones anyway:

| It meets | It does |
|---|---|
| A session with role `none` | Refuses everything |
| A personal token of a non-admin | Grants nothing: the grants are in the new column, and `repositories` and `scopes` are stored empty |
| A personal token of an admin | Honours it as stored, as today. If the owner is demoted meanwhile, this replica does not narrow it beyond what its own release does |
| A sign-in by a user with only bindings | Refuses, **and disables the user**; an admin must enable them |
| A sign-in by a viewer | Updates `last_sign_in_at` but not `claims_as_of`. Claim bindings count only while the two are equal, so they stop until a sign-in on a new replica |
| Deletion of a repository | The cascade removes its bindings |

With the key off, a new replica ignores bindings but does not disable a user
who has one. A rollback makes tokens stored in the new form stop working;
they work again after the upgrade.

## Threats

| # | STRIDE | Threat | Answer |
|---|---|---|---|
| 1 | E | A binding outlives its repository and opens the next one with that name, old content included | Foreign key with cascade; `source` separates file from runtime (2) |
| 2 | E | A token keeps rights its owner lost | Intersection at load; owners and bindings re-read in each poll (5, as amended) |
| 3 | E | One check reads the token's raw scopes and misses the cap | One method on `entry`; a test per check: `Authorize`, `mayWrite`, `RequireAll`, `Identify` |
| 4 | E | An endpoint is forgotten and serves role `none` | Registry-wide check refuses by default; a test walks every route (6) |
| 5 | E | The UI's promote handler allows everything | Real `Authorize` before the admin check is relaxed (6) |
| 6 | E | A maintainer approves their own refused package | Approvals and held names stay admin-only (8) |
| 7 | E | Someone creates an IdP group whose name is bound | Only admins bind values. Prefer app roles or object IDs to display names; the docs must say so |
| 8 | S | Local and SSO users are confused, or a value comes from another issuer | Bindings use the user ID, or the value with its issuer |
| 9 | T | A mid-rollout replica grants more than the owner has | New-form tokens are empty to it; `none` is unknown to it (9) |
| 10 | R | Access changed and nobody knows who did it | Binding writes are audited. A cascade is shown by the repository's delete record |
| 11 | I | Names, upstreams or packages leak through lists, search, counts, errors or the audit log | Filter in the query; reduced repository view; 404; audit only per repository (6) |
| 12 | I | Reader on a group shows more after a member is added | Inherent in groups (ADR 0020); stated on the form |
| 13 | D | Sign-ins or binding edits make every replica reload constantly | One reload per poll interval, and only when an owner really changed |
| 14 | D | Entra overage or a half-done rollout disables real users | Overage no longer disables; the key is set after the rollout; an enable operation |

**Residual.** A leaver keeps access until the session ends and their tokens
reach the inactive-owner limit, as in ADR 0062. A replica cut off from the
database keeps its last grants. A token holder can probe repository names.

## Implementation slices

Each merges alone; nothing is reachable until slice 6 adds the key.

1. **Enable a user; overage does not disable.** *Exit:* a disabled SSO user
   is enabled through the API and signs in; an overage sign-in is refused and
   leaves the row byte for byte as it was.
2. **Per-repository `entry`.** A refactor with no change in behaviour.
   *Exit:* existing auth tests pass unchanged; a table test runs all four
   checks for a "write A, read B" entry.
3. **Schema and store.** *Exit:* on Postgres, the previous release's delete
   statement removes a repository's bindings; a re-created one has none.
   *Amended 2026-12-22:* the exit on triggers is dropped with them.
4. **Token cap and `grants`.** *Exit:* with two replicas, removing a binding
   makes a push with an existing token fail on both within one poll interval,
   with no query per request (a counting store); the previous release's
   loader gives a new-form token no rights.
5. **Scoped API and UI.** *Exit:* a test walks every route in `openapi.yaml`
   as role `none` with one binding and fails on any route not classified; no
   response contains the name of an unbound repository.
6. **Sign-in, bindings API and UI, self-service tokens, the key.** *Exit:*
   end to end with the fake IdP: a person with only `publisher` on one npm
   repository signs in, mints a token, publishes there, gets 403 on another,
   and loses both UI and token when the binding is removed.
7. **Docs and threat model.** Entra app roles per team, upgrade order.
   *Exit:* the documented steps are run against a real Entra tenant.

## Decisions for the owner

The owner accepted all five recommendations on 2026-12-22.

1. Which roles? **Recommended: `reader`, `publisher`, `maintainer`**, with
   repository settings left to admins.
2. May users who are not admins mint their own tokens? **Recommended: yes,
   capped by their own rights.** Without this a publisher cannot publish.
   Plain viewers would gain it too, for `read` and `viewer`.
3. May a maintainer give others access to their repository? **Recommended: not
   at first.** Admins bind; most changes happen in the IdP group anyway.
4. Should bindings also be allowed in the configuration file, for GitOps?
   **Recommended: later, if asked for.** The API can be automated, and a file
   form is additive.
5. May a maintainer read their repository's audit log? It shows other
   people's principals and client addresses. **Recommended: yes**, for that
   repository only.

## Consequences

- A person can be limited to some repositories, which no user role can do
  today.
- There are two places to look for "who can do this": global groups in the
  file and bindings in the database. The user page must show the result of
  both.
- `role` in `/api/v1/me` and in the user list gains the value `none`. ADR 0046
  allows new fields but does not mention new enum values; the change needs a
  minor version of the contract and a check of the Terraform provider.
- Reloading tokens now also reads owners and bindings, and happens after user
  changes as well as token changes. *Measured 2026-12-22 (slice 4):* with
  5,000 personal tokens of 1,000 owners with 5,000 bindings, on a local
  Postgres, a poll takes about 20 ms when nothing changed (it reads owners
  and bindings) and about 95 ms when a binding did (it reads and rebuilds
  everything), on 4 shared vCPUs at 2.8 GHz
  (`BenchmarkTokenReload`, `internal/auth`). At the default interval of 5 s
  that is 0.4% and 2% of the time, off the request path.
- Moving a runtime repository into the file drops its bindings, because that
  is a delete. They must be created again.
