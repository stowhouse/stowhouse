# 0085 Audit events of sign-ins, refused sign-ins, lockouts and sign-outs

Date: 2026-12-23
Status: Accepted (issue #367). Builds on ADR 0016 (sign-in and sessions),
ADR 0062 (users), ADR 0069 (npm login) and ADR 0071 (user management). ADR 0087
adds a third place that checks a password, the LDAP form, and its reasons.
[0120](0120-local-mfa.md) adds the codes of a second factor: wrong ones are
`user_sign_in_refuse` and `user_lockout`, and changes have the `user_mfa_*` events.
[0122](0122-sessions-and-password-expiry.md) adds `user_session_end`.

## Context

`user_sign_in` was audited for local users only. Single sign-ons, refused
sign-ins, lockouts and sign-outs were lines of the operational log, which many
installs keep for days and not beside the audit log.

A refused sign-in differs from every event so far: **anyone who reaches the
form can cause one, as often as they like**, and choose what is typed. An
event for each would let a stranger fill the table and `audit.output`, push
other events out of the bounded queue, and write into the log.

## Decision

### Events

All have the ecosystem `user` and no repository, as the user events before
them. `principal` is who proved to be somebody; `name` (`package` in the API)
is the user concerned.

| Action | When | `principal` | `name` |
|---|---|---|---|
| `user_sign_in` | a session starts, by password or, new, single sign-on; the reason says which and the role | the user | the user |
| `user_sign_in_refuse` | a sign-in is refused; the reason says why | `anonymous`; the subject once an ID token was verified; the user if the password was right and only a role is missing | the user, or `unknown` |
| `user_lockout` | a wrong password locks the account; the reason has for how long and after how many | `anonymous` | the user |
| `user_sign_out` | a person signs out | the user | the user |
| `user_password_change_refuse` | the current password given to change it is wrong | the user | the user |

The names follow `promote_refuse` and `hosted_refuse`. A guess at root's
password is not something root did, so a search for root's name as the
principal does not find it, and one for it as the package does.

An SSO user's `name` is the user ID, as in the events of ADR 0071: a subject
may have a space or an `@`, which no name may, and the row would be lost. The
principal is the subject, as for everything else the person does.

**Reasons are coarse and from a fixed list**: `local sign-in:` with `unknown
user`, `wrong password`, `locked`, `disabled`, `no role`, `invalid stored
hash` or `too many attempts from this client`; `single sign-on:` with `no
role`, `role bindings not in effect`, `disabled`, `groups not listed, so the
role is unknown`, `ID token rejected`, `code exchange failed`, `no
authorization code`, `the identity provider refused (<code>)` or `too many
sign-ins started`. For a locked or disabled account the event does not say
whether the password was right.

**Not events:**

- Requests that are no attempt: a form without its CSRF token, and a callback
  whose state this browser or server does not know. They name nobody, and
  cost a stranger nothing to send.
- A 500 or 503 of stowhouse itself, such as no free hash slot. The
  operational log has them.
- Sessions that end by an admin's or the user's own act: `user_disable`,
  `user_delete`, `user_role_change`, `user_password_reset` and
  `user_password_change` are audited already and always end them.
- Sessions that expire, or that a new local sign-in in the same browser
  replaces. Nobody signed out.

**Password paths.** The sign-in form and the password change are the only two
places that check a password. npm's password login is refused unread (ADR
0069), and `stowhouse admin` asks for none. Refused tokens are not sign-ins:
they stay in the access log and `stowhouse_auth_failures_total`.

### The bound

Each replica counts refusals in windows of 10 minutes, which start with a
refusal.

- **The first of each kind is recorded at once**, with its address. A kind is
  the action, the user and the reason, from any address; where no user is
  concerned, the subject or else the address takes the user's place.
- **The others are counted.** When the window ends, each kind that has any
  gets one more event: `local sign-in: wrong password: 41 more since
  2026-12-23T10:00:00Z, from 3 addresses`, with the address if there was only
  one. In the line on `audit.output`, `attempts` is the number an event stands
  for, 1 for a first one.
- **At most 50 kinds are told apart** in each of three groups: refusals that
  concern no user, refusals of a user, and lockouts. What is beyond is one
  number per group, under `others, not listed one by one`. The groups are apart
  so that made-up usernames do not hide guesses at a real account.

So a replica writes at most 303 such events in 10 minutes, whatever it is
sent, to the table and to `audit.output` alike. The values are constants: no
key, until someone needs another number.

**What is lost.** The time and address of each repeat, and in a flood of more
than 50 kinds which ones were beyond. The operational log still has a line
for every refused password, with its address. A crash loses the numbers of
the open window, not the first events; a normal stop writes them.

Sign-ins and sign-outs are not bounded: each takes valid credentials.

### What is stored

Never a password, code, state, token, CSRF token or session ID. Beyond that:

- **An unknown username is `unknown`.** It may be a password in the wrong
  box. The operational log has a short hash of it; the audit log does not get
  even that, because it is kept longer, forwarded and read by viewers, and a
  hash of a password can be guessed at. A known user is named as stored, not
  as typed.
- The error code of a provider is in a URL the browser can edit. Codes from
  RFC 6749 and OpenID Connect are recorded, others as `another error`.
- A subject comes from a verified ID token. It is cut at 255 bytes, OpenID
  Connect's limit, and characters that do not print are replaced.
- The client address is `audit.ClientIP`'s, which believes
  `X-Forwarded-For` only from `server.trusted_proxies`. User agents are not
  recorded.

### No enumeration

A refused password is audited before the fixed wait of ADR 0062, so the time
of the event is inside it, as that of the write that counts the failure is.
The page is the same as before. The events do tell whoever may read the audit
log, viewers included, which local accounts exist and when one was locked.
Viewers could read that of sign-ins and unlocks already.

### When the write fails

As for `user_sign_in` until now: the sign-in goes on or stays refused, and
the failure is logged and, for a row, counted
(`stowhouse_audit_dropped_total`, `stowhouse_audit_store_errors_total`).
Refusing sign-ins while the audit log is down would lock out the admin who
has to repair it.

## Consequences

- An alert on any `user_sign_in` now also fires for single sign-ons. Match
  the name `local:<username>` for the break-glass admin.
- Each replica has windows of its own, so N replicas write up to N times as
  many events. A lockout is recorded once, by the replica that counted the
  failure, as the count is in the database.
- During a rolling upgrade, replicas of the previous release record only what
  they did. Rows of both read the same everywhere; there is no migration.
- An SSO subject may be a string such as `anonymous` or `local:root`. The name,
  a number, and the reason tell such a person apart.

## Alternatives

- **A row for each refusal, limited by the per-client budget.** 20 and then one
  every 3 seconds is 28,800 rows a day from one address, without a limit on
  addresses.
- **Lockouts only.** No row for guesses at names nobody has, for the first
  four at each account, or for single sign-on.
- **Counting in Postgres**, one number for all replicas. It gives every
  stranger's request a write, which is what the bound is against.
- **An unknown username when it looks like a name.** Many passwords do.
