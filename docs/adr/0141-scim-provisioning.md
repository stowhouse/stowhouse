# 0141 SCIM 2.0 provisioning of users and groups

Date: 2026-12-25
Status: Accepted. Amends ADR 0062, 0138 and 0139, which left SCIM out, and the
"leaver" rule of ADR 0062 for provisioned users (below).
Builds on ADR 0062 (users), 0071 (deleting a user), 0063 (role bindings and the
cap on personal tokens), 0114 and 0138 (OpenID Connect and SAML identity
providers), 0139 (groups of users) and 0020 (token scopes).

## Context

A user of a single sign-on provider existed here only after their first
sign-in, and stowhouse learned that somebody had left only if they tried to
sign in again. ADR 0062 said so, bounded the damage (a sign-in with no role
disables the user; personal tokens expire without an owner sign-in) and named
SCIM as what anything stronger needs. Meanwhile an admin could not give access
to a person who had not signed in yet, and a team's membership was either a
claim value read at sign-in or a list kept by hand.

Identity providers (Okta, Microsoft Entra ID and others) push users and groups
to applications with SCIM 2.0 (RFC 7643 and 7644): they create a user when
somebody is assigned, change them, deactivate them when they leave, and keep
groups and their members in step.

## Decision

stowhouse is a SCIM 2.0 service provider at `/scim/v2`, off by default
(`scim.enabled`). It has `Users` and `Groups`, with create, read, replace,
PATCH, delete, list with a filter and paging, and the three discovery
documents. The protocol lives in `internal/scim`; every write goes through
`internal/admin`, the same service the admin API and the UI use, so
deprovisioning is the existing disable and delete and not a second copy.

### Who may call it

Each provisioning client is an entry of `scim.clients`: a name, the name of a
token, the issuer of the identity provider whose users it provisions, and
which SCIM attribute holds the subject (below).

The token is an ordinary stowhouse token with a new scope, `scim`. The scope
is narrow in both directions:

- It grants nothing else. It is not part of `admin`, opens no repository, not
  the admin API, not the metrics. A token with it must have it as its only
  scope, with `repositories: ["*"]` and no paths; the configuration, the admin
  API and federation rules all refuse anything else.
- Nothing else grants it. An admin token is answered 403 at `/scim/v2`, as is a
  token with the scope that no client names. A personal token cannot have the
  scope, whatever its owner's role: a provisioning credential must not stop
  working because the admin who made it left, and must not be something a
  person carries.

So the credential rotates like any token (two digests in the file, or revoke
and create for a service token), can be tied to the provider's addresses with
`allowed_cidrs`, counts against the failure budget and the request limits of
every other endpoint that takes a token, and shows in the audit log as
`scim:<client>`. Every route needs it, the discovery documents too.

### One user row: the join rule

A provisioned user must be the user who later signs in, or the provisioning
would be for nothing: bindings and group memberships would sit on a row nobody
ever becomes.

Users of single sign-on are keyed by `(issuer, subject)` (ADR 0062). The
issuer of a client is fixed by its configuration: `ui.oidc.issuer`, the issuer
of an entry of `ui.oidc_providers`, or `saml:<name>` for an entry of
`ui.saml_providers`. The subject is what that provider sends at sign-in: the
`sub` claim for OpenID Connect, the NameID or the provider's
`subject_attribute` for SAML. `scim.clients[].subject_attribute` says which
SCIM attribute carries the same value: `externalId` or `userName`.

**The rule: the SCIM user is the SSO user of the client's issuer whose subject
equals the value of that attribute, byte for byte.** There is no default,
because a wrong guess makes users that nobody signs in as; the operator must
look at what their provider sends and say it. One client provisions one
issuer, and an issuer has at most one client.

What follows from the rule:

- `POST /Users` for somebody who never signed in creates the row, with no
  role. An admin can put it in groups and bind it before the person arrives.
- `POST /Users` for somebody who signed in before adopts their row with
  everything on it. A row deleted earlier comes back as ADR 0071 leaves it:
  no role, no token, no binding.
- The attribute that is the subject cannot change afterwards (400
  `mutability`). Changing it would hand the row to whoever signs in with the
  new value. A person whose identifier changes at the provider is deleted and
  created.
- A client sees and changes only users of its issuer that a client
  provisioned. Local users, users of a directory or a reverse proxy, users of
  other issuers and SSO users who merely signed in are 404 to it.
- SCIM never creates a local user, never sets or stores a password (a
  `password` attribute is ignored and never returned), and never sets a
  role. The global role still comes from the provider's groups at sign-in
  (`admin_groups`, `viewer_groups`); a SCIM group named like an admin group is
  a group of users and nothing more, and no role binding can give `admin`.

With OpenID Connect the subject is always `sub`. Where a provider makes `sub`
an opaque value per application that its SCIM client cannot send (Entra ID
does), the join cannot be made over OpenID Connect; use SAML with that
provider, where the subject is an attribute of the operator's choosing.

### Deactivation and deletion

`active: false`, by PUT or PATCH, calls the existing leaver path
(`DisableLeaver`): the user is disabled, their sessions end and every token
they own is revoked, audited as `user_disable` and `token_revoke` with the
client as principal. A deactivation is applied before the rest of the request
is checked, so a bad attribute beside it does not delay it.

- **Sessions** are refused at the next request on every replica: each
  request reads the user row.
- **Personal tokens** are revoked in the store at once. The replica that
  handled the request refuses them at once; the others within
  `runtime_repositories.poll_interval` (5 s by default), because requests with
  a token never query the store (ADR 0022). This is the same bound every other
  revocation has.

`active: true` enables the user again. Their sessions and tokens do not come
back.

`DELETE /Users/{id}` disables the same way and then deletes the user as an
admin does (ADR 0071): the row stays with `deleted_at` so that audit events
keep naming a person, with no role, token, binding or group membership; the
client no longer sees it (404), and the SCIM attributes are dropped. A later
`POST` for the same subject brings the row back empty. This is a hard delete
as far as the client can tell and a soft one in the store, which is what ADR
0071 decided for every delete.

**The identity provider wins.** The last-admin guard does not apply to SCIM
(as it does not to a leaver's sign-in): a provider that deactivates the last
admin is believed. And a client can enable a user that an admin disabled by
hand, because the protocol sends the whole state and stowhouse cannot tell a
decision from a resync. To keep a provisioned person out, remove them at the
provider. The UI says so on the user's page.

**The leaver rule for provisioned users.** ADR 0062 disables an SSO user whose
sign-in matches no role and no binding. A provisioned user is often in exactly
that state, between being assigned and being given access. For a user with
`provisioned_by` that sign-in is still refused and still takes away the global
role they had, but it does not disable them: whether they are active is the
provider's to say.

### Groups

A group made over SCIM is an ADR 0139 user group with `managed_by` set to the
client. SCIM `displayName` is its name, `externalId` its `external_id`, and
its members are rows of `user_group_members`, so a change of members counts at
the member's next request and for their tokens within one poll, as any other.
Members are users the same client's issuer provisioned; anybody else, and a
group as a member, is refused (400 `invalidValue`).

- **Managed groups are the client's.** The admin API and the UI refuse to
  rename them, change their mappings or members (409 `read_only`), and to
  delete them while the client is configured (the provider would only make
  them again). Role bindings on them are made by admins as on any group: the
  provider says who is in the team, the admin says what the team may do.
- **Groups made by hand are not the client's.** A client cannot read, change
  or delete them, and a `POST` with the name or external ID of one is 409: SCIM
  never takes a group over.
- **Mappings and SCIM do not mix on one group.** A managed group has no
  mappings from claim values, so its members are exactly what the provider
  pushed. Both sources can feed the same access by binding both groups.

A PATCH of members is applied as a change (add these, remove those) inside one
transaction with the group row locked, never as a list read and written back,
so two requests that each add a member both do.

### Protocol

- Media type `application/scim+json`; `application/json` is accepted in
  requests. Errors are the RFC's Error message with `scimType`.
- Filters are parsed in full (RFC 7644 section 3.4.2.2, bounded in length and
  depth, with a fuzz target) and evaluated only where `eq` on `userName`,
  `externalId`, `id` (users) or `displayName`, `externalId`, `id`,
  `members.value` (groups) are joined by `and`. Anything else is 400
  `invalidFilter` and never a silent full list. `userName` compares without
  case, as it is unique without case.
- `startIndex` and `count` page lists; at most 200 a page. `attributes` and
  `excludedAttributes` work on top-level attributes, which is what makes
  `excludedAttributes=members` cheap for large groups.
- PATCH takes the RFC's forms and those the two large providers send: operation
  names in any case, a value without a path whose keys are attributes or
  paths, booleans as `"True"` and `"False"`, a replace through a filter that
  matches nothing, and removal of members listed in the value. Attributes
  stowhouse does not keep are ignored, as in a PUT. A PATCH of a group answers
  204 unless the request asks for attributes.
- Bodies are limited to 1 MiB and 10 000 members a request.
- `ServiceProviderConfig` says what is true: patch and filter supported; bulk,
  sort, ETags and password change not.
- Metrics: `stowhouse_scim_requests_total{client,resource,operation,status}`.
- Audit: `user_provision` (with `adopted`), `user_provision_update`, and the
  existing `user_disable`, `user_enable`, `user_delete`, `token_revoke` and
  `user_group_*` events, all with principal `scim:<client>`.

### Store, configuration, upgrade

Migration 0073 adds `users.provisioned_by`, `user_groups.managed_by` and the
table `scim_users` (what the client said: `userName`, `externalId`, given and
family name), with unique indexes on `(issuer, lower(user_name))` and
`(issuer, external_id)`. All columns are nullable and the table starts empty.
The in-memory store has the same behaviour and passes the same conformance
tests.

`scim.enabled` needs `auth.repository_roles.enabled` (and so the web UI): a
provisioned user gets everything from bindings. The admin API gains two
optional answer fields, `provisioned_by` on a user and `managed_by` on a user
group, and 409 `read_only` on four operations; SCIM itself is not in the
OpenAPI document, which describes `/api/v1`: the RFCs and the three discovery
documents describe it. No new dependency.

A replica of the previous release does not serve `/scim/v2`, lets an admin
change a managed group and disables a provisioned user who signs in with no
access, so enable SCIM once every replica runs this release. Rolling back
needs nothing removed.

## What was deliberately not built

- **Bulk operations**, `/Me`, `POST /.search`, sorting, ETags and password
  change. `ServiceProviderConfig` says so, and the paths answer 404.
- **Filters beyond equality**, and `or`. No provider needs them to provision.
- **The enterprise user extension** (manager, department) and attributes such
  as `title` or `phoneNumbers`: ignored on write and not returned.
- **Nested groups.** As ADR 0139.
- **Taking over a group made by hand**, or handing a managed group back to
  admins without deleting it.
- **Provisioning users of a directory, a reverse proxy or local users.** Those
  have their own source of truth.
- **A configurable OpenID Connect subject claim**, which would let the join be
  made with Entra ID over OpenID Connect. It changes who a person is at
  sign-in and deserves its own decision.
- **An outbound SCIM client**, projects or tenants, and Helm chart support
  beyond what the chart's free-form configuration already carries.
- **Giving a global role over SCIM.** On purpose, not for lack of time.

## Consequences

- Whoever holds a client's token can disable every provisioned user of that
  issuer, the last admin included, and fill or empty the groups that bindings
  name. It cannot make an admin, cannot touch other users or groups, and
  cannot read packages. Keep it as carefully as an admin token, give it
  `allowed_cidrs`, and keep a local admin or an admin token as the way back in.
- A wrong `subject_attribute` produces users nobody signs in as. The symptom
  is a person who is provisioned, bound and still "not authorised", and two
  rows for them once they are also let in by a global group.
- An admin's manual disable of a provisioned user holds only until the
  provider says `active: true` again.
- Revoked personal tokens work on other replicas for up to one poll interval.
- A provider that resends every member of a 10 000 member group in one PUT
  holds the group's row lock for that transaction.

## Alternatives

- **Reuse the `admin` scope.** Simplest, and it would put a credential that can
  do everything into an identity provider's settings page.
- **A separate SCIM identifier column and a mapping table, with no fixed join
  rule.** The row would still need the subject before the first sign-in, so
  the rule would exist anyway, only unwritten.
- **Matching on email.** Email is display only here (ADR 0062) and is not
  unique; a join on it would let one provider take another's user.
- **Letting mappings and SCIM both feed one group.** Then "who is in this
  group" has two answers and a removal by the provider might not remove.
- **A SCIM library.** The server side is small once the filter grammar is
  written, and the PATCH quirks are where the work is; a dependency would not
  have covered them.
