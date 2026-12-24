# 0071 Managing users: create, role, reset, unlock, delete

Date: 2026-12-23
Status: Accepted (issue #343). Amends ADR 0062 (users: a user can now be
deleted, and an enable, an unlock and a one-time password are no longer the
only recovery) and ADR 0063 (a user's own bindings go with the user).
Amended by [0120](0120-local-mfa.md): an admin can also remove a second factor,
an unlock clears its lockout too, and a reset of the password leaves it; and by
[0122](0122-sessions-and-password-expiry.md): an admin can see and end sessions, their own too.

## Context

ADR 0062 lists, disables and enables users. Creating a local user, changing
a role and setting a password needed SQL, a lockout needed a command, and
nobody could be deleted. Nothing stopped an admin from disabling the last
admin either. Email reset stays rejected (ADR 0062, "Recovery").

## Decision

**One service, three ways in.** The admin API, the user pages and `stowhouse
admin` call the same `internal/admin` functions, so the rules and audit
events cannot differ. All of it is for admins. Tokens with the `admin` scope
may do it too: they can already mint admin tokens, so refusing them would
protect nothing.

**One admin always stays.** The last enabled admin who can sign in cannot be
disabled, deleted or demoted, by any of the three. "Can sign in" is read from
the configuration: local admins count while `ui.local_users.enabled`, SSO
admins while their issuer is `ui.oidc.issuer`, and nobody while the UI is
off. The check and the write are one transaction that first locks the row of
every admin that counts, in ID order. Two admins who remove each other at the
same moment therefore take turns, and the second is refused. Counting first
and writing afterwards would let both through; the test that does this on
Postgres fails without the lock.

- What the identity provider says is not held to it: a sign-in that matches
  no role still disables the person (ADR 0062), the last admin included.
- An SSO admin who left the company but has not signed in since still counts,
  as does a locked admin. Stowhouse cannot know the first, and the second
  ends by itself.

**Delete keeps the row.** The row stays with `deleted_at`, disabled, with the
role `none` and no password. In the same transaction the user's sessions and
role bindings are deleted and their tokens revoked. The audit log and tokens
refer to people by user ID and by `local:<username>`, so:

- a username is never given to somebody else, in any case of its letters. A
  new "alice" would otherwise be the old one in every audit row;
- the display name and email stay, to say who the old rows are about. An
  operator who has to erase them does so in the database;
- lists leave deleted users out unless asked (`?deleted=true`).

Removing the row was rejected: the ID in an audit row would name nobody, and
the username would be free.

A deleted local user is gone for good. A deleted SSO user cannot sign in
either, since the person still exists at the identity provider and a delete
that lasts until their next sign-in would be none. An admin brings them back
by enabling them: with no token, no binding and the role `none` until the
sign-in computes one.

**Roles.** Only a local user's role can be set. An SSO user's is computed at
every sign-in, so a change here would be undone by the next one. A change
ends the sessions. Tokens stay: they are capped by the owner's role at every
use (ADR 0063), so a demotion holds without revoking them. `none` is accepted
only while `auth.repository_roles.enabled`.

**Passwords an admin sets are for one use.** At creation, at a reset and from
the command line, the user must change the password at the next sign-in, and
until then their session can do nothing else. There is no option to skip it:
the admin knows the password, and the audit log should name one person. It is
hashed with the parameters and the per-replica cap of the sign-in form (one
shared hasher), and is never returned, logged or audited; no error quotes it.

- A reset ends the sessions and clears a lockout. A disabled user stays
  disabled. Tokens stay unless `revoke_tokens` is true: most resets are for a
  forgotten password, and revoking breaks CI jobs with no way back. The form
  says when to do it.
- A password change and the rehash at sign-in now write only if the stored
  hash is still the one they checked, so neither undoes a reset.
- Nobody resets their own password this way. The password page asks for the
  current one, and a stolen session or token must not get around that.
- While `ui.local_users.enabled` is false, creating and resetting are refused:
  the password could not be used.

**The command line is for when nobody can sign in.** `stowhouse admin` works
on the database, with the server up or down. It reads a password from a file
or stdin, never from an argument, where `ps` and the shell history would show
it. Whoever runs it has the database already, so it asks for no other
credential. It opens the audit output before it writes.

**Audit.** `user_create`, `user_role_change`, `user_password_reset`,
`user_unlock` and `user_delete`, with the user ID as the name (`user_unlock`
keeps `local:<username>`, which it had). The reason has the role before and
after. A token revoked with it has its own `token_revoke`; the role bindings
a delete removes have no event of their own, as when a repository is deleted.

## Consequences

- An install with one admin must create or enable a second before the first
  can be removed. Where the local break-glass admin is the only one, that
  includes disabling it: turn `ui.local_users` off instead.
- During a rolling upgrade a replica of the previous release sees a deleted
  user as a disabled one and refuses them. A constraint on the table makes
  its enable fail. It does not know the last-admin rule, so finish the
  rollout before relying on it.
- A bootstrap value (ADR 0062) that names a deleted user is refused; choose
  another username.
- The answers never say whether a user is locked out, so the unlock button is
  always there. `stowhouse admin list` does say it.
