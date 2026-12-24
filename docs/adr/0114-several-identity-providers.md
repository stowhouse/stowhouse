# 0114 Several identity providers at once

Date: 2026-12-24
Status: Accepted (issue #395, in part). Amends ADR 0016 (one OpenID Connect
issuer). Builds on ADR 0061 (the frozen configuration schema), 0062 (users),
0063 (role bindings), 0085 (sign-in audit events) and 0087 (LDAP).

## Context

`ui.oidc` names one issuer. A company with a partner, or in the middle of a
move from one identity provider to another, has two, and has to put a broker
such as Dex or Keycloak in front of stowhouse. Users are keyed by issuer and
subject since ADR 0062, so the data was ready for more.

With several issuers comes a new attack, the mix-up (RFC 9700, section 4.4): a
person starts a sign-in with a provider that is hostile or taken over, which
has them approve it at an honest one, and the relying party sends the honest
provider's code to the hostile one, or takes one provider's answer for the
other's.

## Decision

### Configuration

`ui.oidc_providers` is a list beside `ui.oidc`, or in place of it. An entry has
the keys of `ui.oidc` and a `name`. Both take an optional `display_name`.

- **`ui.oidc` stays what it was.** ADR 0061 forbids giving a key a type that
  rejects what it took before. A key that takes either an object or a list
  would keep files valid, but every reader of the schema (the Helm chart's,
  the golden record, people) would have to know two shapes.
- `name` is a name like a repository's, unique. `default` is taken: it stands
  for `ui.oidc`.
- No two providers may have the same issuer (one person would have two sets
  of groups), the same `client_secret_env` (each provider would be sent the
  other's secret) or the same name on the sign-in page.
- `client_secret_env` has no default in the list.
- At most 20 entries.

### An answer belongs to the provider that was asked

Four checks, each of which would do for most cases:

1. **A redirect URI for each provider:** `/ui/auth/callback` for `ui.oidc`, as
   before, and `/ui/auth/callback/<name>`. The handler there knows its provider
   from the path and talks to no other. RFC 9700 names this as a defence.
2. **The stored state is bound to the issuer.** Its key is the hash of the
   issuer and the state. At another provider's callback nothing is found, and
   the sign-in ends before a code is sent anywhere. `ui.oidc` keeps the hash of
   the state alone, so a replica of the previous release can finish a sign-in
   that this one started. The binding needs no column and so no migration.
3. **`iss` in the answer** (RFC 9207): if it is there it must be the
   provider's issuer, for an error too. If it is missing although discovery
   promises it, the answer is refused, but only where there are several
   providers. Keycloak can be told to leave it out while its discovery document
   still promises it, and an install with one provider, where nothing can be
   mixed up, must not break over that.
4. **The ID token** must have the provider's issuer, client ID, signature and
   nonce, as before.

Register at each provider its own redirect URI and no other. A wildcard gives
the first check away.

### Who a person is

A person is `(issuer, subject)`, as before. The same person at two providers
is two users, and nothing links them by email or name (ADR 0062). Two providers
may use one subject for two people, though, and the principal in the audit log
was the bare subject. Some checks compare principals as well, such as who
started a push. So for people of `ui.oidc_providers` **the principal is
`sso:<name>:<sub>`**. For `ui.oidc` it stays the subject, so that no existing
row changes its meaning. No token's name can have a `:`.

Reasons in the audit log name the provider: `single sign-on (partner): no role`.

### Roles

Each provider has its own `groups_claim`, `admin_groups` and `viewer_groups`.
A group of one name at two providers is two groups. **Whoever runs a provider
with `admin_groups` can make themselves an admin**: give a partner's provider
`viewer_groups` or role bindings only.

A role binding on a claim value has had an issuer since ADR 0063. The API's
optional `issuer` now also takes that of an entry of the list. Left out, it is
that of `ui.oidc`; without `ui.oidc` it is the only one there is, and with
several it is an error. The form asks where there is a choice.

A person without a role is refused, and disabled if they have a user, for that
provider's user alone.

### The sign-in page

With one provider `/ui/auth/login` leads straight to it, as before. With
several it is a page with a link for each, and for the directory and local
users if they are on. The links have `provider=<name>`, which can also be used
to go straight to one. With `ui.ldap`, its form stays the first page and has the
same links. The page writes nothing, so the limit on sign-ins started applies to
the links only.

The page tells strangers the providers' names. The redirect told them the
issuer already.

A provider that is down fails its own sign-ins. Each has its own discovery
document and keys, fetched when first needed; a node starts without them.

## Consequences

- The previous release refuses a file with the new keys: finish the rollout
  first, and remove them before a rollback.
- Moving a provider from `ui.oidc` to the list keeps its users, tokens and
  bindings, which hang on the issuer. The redirect URI changes, and so does the
  principal in the audit log from then on.
- A provider that is taken out of the list: its people cannot sign in, and
  their open sessions and tokens go on until they end or the users are disabled,
  as after a change of `ui.oidc.issuer`. Its admins no longer count for the rule
  that the last admin stays (ADR 0071).

## Left out: a header set by a reverse proxy

(Decided since, by ADR 0136.)

Issue #395 also asks for sign-in by a header (`X-Remote-User` and the like) that
an authenticating proxy sets. It is not part of this decision. Anyone who
reaches the server past the proxy could name themselves anybody, so it needs a
design of its own: off by default, only from peers listed for it, judged by the
address of the connection and never by `X-Forwarded-For`, a refusal of the
header from everybody else, a proxy that proves itself by more than an address
where pods share a network, and a source for roles. Proxies that can set such
a header mostly speak OpenID Connect to a provider, which stowhouse can use
directly.

## Alternatives

- **A broker (Dex, Keycloak)**, as until now. Still right where people should be
  linked across providers.
- **One redirect URI, with the provider in the stored state.** Needs a column,
  and gives up the first check: a provider without `iss` in its answers would
  not be told from another.
- **The provider's name in the `state` parameter.** The browser and the provider
  can change it.
- **A choice by the domain of an email address.** It needs a form before the
  sign-in and a list of domains, and domains do not map to issuers one to one.
