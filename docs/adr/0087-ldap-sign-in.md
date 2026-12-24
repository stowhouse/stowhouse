# 0087 Sign-in with an LDAP or Active Directory account

Date: 2026-12-23
Status: Accepted (issue #366). Amends ADR 0016 (OIDC as the only outside way
to sign in) and ADR 0085 (the places that check a password). Builds on ADR
0006 and 0010 (dependencies), 0062 (users) and 0063 (roles on repositories).

## Context

Some installs have a directory and no OpenID Connect provider in front of it.
They can use local users, which ADR 0062 means for one break-glass admin, or
run Keycloak or Dex for stowhouse alone.

LDAP is a weaker way in than OIDC, and that does not change here: stowhouse
sees everybody's directory password, there is no second factor, and each guess
at the form is a guess at the directory, which may lock the account. **Where
there is an identity provider, use it.**

## Decision

`ui.ldap` adds a sign-in form, `/ui/auth/ldap`, beside or in place of
`ui.oidc` and `ui.local_users`. It is for the web UI. Package clients go on
using tokens; a directory password is never accepted from them.

### A client of our own

`internal/ldap` is about 1,650 lines, comments included, on the standard library: simple bind,
search, StartTLS, and the filter and DN syntax they need. The alternative was
`github.com/go-ldap/ldap/v3`, and the case for it is a good one: it is MIT
licensed, widely used, and **already in the binary**, with
`github.com/go-asn1-ber/asn1-ber`, because `notation-go` parses certificate
names with it. Using it would have added no module to `go.sum`.

What decided it is what each does with hostile bytes:

- `asn1-ber` (1.5.7, the version in `go.sum`) decodes nested elements by
  recursion without a limit on depth. A server that sends `30 80` over and
  over ends in `fatal error: stack overflow`, which Go cannot recover from: the
  process dies, with every request in it. We tried it. The bound on a packet's
  length is a variable of the package, 2 GiB by default, for the whole process.
- With `ldap://` the answer to StartTLS comes **before** TLS, so anyone on the
  path can send those bytes.
- The library has no contexts, so a deadline over a sign-in with several steps
  and servers has to be built around it.

Ours reads one message of at most 1 MiB, checks each length against what
is left, and never recurses. Three fuzz targets cover the message decoder, the
filter parser and the DN parser. The costs are ours: a protocol to maintain,
and no Kerberos, paging or controls for free. If more than this is ever needed,
the library is the better base, behind the same three calls.

### Transport

- `ldaps://`, or `ldap://` with StartTLS, which is required: a server that
  refuses it is an error, never a reason to go on in the clear. Bytes that
  came before the handshake are an error too.
- TLS 1.2 or later, the certificate checked against the host in the URL and
  the system's authorities, or only those of `ca_file`.
- `insecure_plaintext: true` leaves out StartTLS. It is the one way to send a
  password in the clear, also to loopback, and each start logs a warning.
- Referrals are not followed, aliases not dereferenced: either would let the
  directory's content choose where passwords go.
- Each step has `timeout` (5 s), a whole sign-in 20 s. Eight run at once per
  replica; one that waits over 2 s for a turn gets a 503.
- `urls` are tried in order, one that failed in the last 30 s last. **Only
  until the person's password is sent**: it goes to one server, once, so that
  one typing mistake is one mistake in the directory's count.

### Search, then bind

The service account (`bind_dn`) searches under `user_base_dn` with
`user_filter`, and the one entry found is bound to with what was typed.

- **An empty password is refused before anything is sent**, in the sign-in
  and again in the function that binds. A bind with a DN and no password is
  "unauthenticated" (RFC 4513, 5.1.2), and many servers answer it with
  success.
- **What is typed is never part of a filter's text.** The filter is parsed
  when the configuration is read; a name is put into the parsed form as a
  value. There is nothing to escape and so nothing to forget.
- More than one entry is a refusal.
- **No bind DN template** (`uid={username},ou=people,...`). It saves the service
  account, but `ada`, `ADA` and `ada ` would then be three people to the limit
  on wrong passwords below, and a DN needs escaping of its own.
- The service account's password is in a variable (`bind_password_env`) or a
  file (`bind_password_file`, read at each sign-in, so it can be rotated).

### Who a person is

A person is `(issuer, subject)`, as with OIDC: the issuer is `ldap:<name>`, with
`ui.ldap.name`, and the subject the value of `id_attribute`: `entryUUID`, or
`objectGUID` with Active Directory. Users have the existing kind `sso`.

- Somebody renamed or moved stays the same user. **An account made anew under
  an old name is a new user**, without the old one's tokens and bindings. A DN
  as the identifier would break both, and is refused.
- An identity provider's issuer is a URL, so the same person through both is
  two users. A local user `ada` and the directory's `ada` are two as well, with
  forms of their own; nothing links users by name or email (ADR 0062).
- Changing `name` or `id_attribute` makes everybody a new user, as a new OIDC
  issuer does.
- The principal in the audit log is the identifier, as it is the `sub` with
  OIDC. The Users page has the name.
- No migration: the tables have had an issuer since ADR 0062.

### Groups and roles

`admin_groups` and `viewer_groups` are DNs, compared without regard to ASCII
letter case and spaces around separators. They are DNs and not names because in
many directories somebody who runs one branch can create a group with any `cn`
in it.

Groups come from the person's entry (`group_attribute`, `memberOf`), or from a
search under `group_base_dn` with `group_filter`. With Active Directory, `memberOf`
has direct groups only; the filter
`(member:1.2.840.113556.1.4.1941:={dn})` finds nested ones.

Then everything is as for OIDC, in the same code: the role is set at each
sign-in, a person with neither a group nor a binding is refused, disabled if
they have a user, and loses their tokens. **Except when the list is known to be
incomplete**: Active Directory sends more than 1,500 values in parts, and a
server may stop a search at its limit (ours is 1,000 groups). The sign-in is
then refused and the user left as they are, like Entra ID's overage. So is one
whose group search failed.

A role binding on a claim value (ADR 0063) can name a group of the directory:
the value is its DN and the issuer `ldap:<name>`. `POST /api/v1/role-bindings`
takes an optional `issuer` for when both are configured; without it, the value
is the identity provider's, as before.

### Accounts the directory refuses

A disabled, expired or locked account is refused by the directory at the bind.
The log and the audit reason name the cause where Active Directory gives a
code. The user in stowhouse is **not** disabled for it: a stranger's guess
gets the same kind of answer.

So, as with OIDC, somebody who leaves keeps an open session for up to
`ui.session_ttl`, and personal tokens until
`auth.personal_token_owner_idle_timeout`. To end both at once, disable the
user. Nothing asks the directory in between.

### Guesses

**The directory's lockout.** Without a limit, anyone who reaches the form could
lock anybody out of everything the directory is for. Each replica therefore
passes on at most `max_failures` (3) wrong passwords for one person, and then
none until `failure_window` (15 minutes) has passed since the last. Counted from
the first, a guess every five minutes would never reach the limit here but add
up in Active Directory, which forgets only after a quiet period. The attempt is counted before it is made, under
the entry's identifier, so neither many at once nor another spelling of the
name gets around it. After that the person is refused without their account
being touched; the right password before that starts the count again.

What remains:

- N replicas pass on up to N times as many. Keep `replicas x max_failures`
  under the directory's threshold and `failure_window` at least as long as the
  time in which it counts, or `(N - 1) x max_failures + 1` times as long for a
  directory that forgets only after a quiet period: guesses that alternate
  between replicas can otherwise keep it from ever being quiet.
- A stranger can keep a person from signing in to stowhouse with the directory,
  for as long as they go on. It costs that person nothing else: sessions,
  tokens, single sign-on and local users are not affected.
- The count is in memory: a restart clears it, and there is no command to.

There is also the budget per client of the local form, 20 and then one every 3
seconds, but a separate one: guesses at the directory leave a local admin theirs.

**No enumeration.** Every refusal is the same page and status. A name nobody
has costs the directory the same steps as a wrong password: search, then a
bind, to a DN that does not exist. How long a directory takes is not ours to
fix, so a refusal is not answered some time after it but at the next whole
second after the form arrived. A directory that needs more than a second for
one and less for the other would still show; so would one so loaded that times
scatter around the second.

### The pages, and a directory that is down

`/ui/auth/login` leads to the directory's form when there is one. That form has
links to single sign-on and to the local form, and they to it. With OIDC and no
directory nothing changes.

There is one form for each kind of account rather than one that tries both:
the local admin's password must not go to the directory, nor somebody's
directory password be hashed against a local user of the name.

A node starts with the directory down. While it is, the form answers 503,
alike for everybody, and still has the links; the local form does not depend
on the directory. A break-glass local admin is as useful here as with OIDC.

### Audit and logs

The events of ADR 0085, with the reasons `directory sign-in:` and `unknown
user`, `more than one entry matches`, `the entry has no usable identifier`,
`wrong password`, `disabled in the directory`, `account expired in the
directory`, `the password has expired or must be changed`, `locked in the
directory`, `not permitted at this time or from here`, `refused by the
directory`, `too many wrong passwords, not passed on to the directory`, `groups
not listed, so the role is unknown`, `no role`, `role bindings not in effect`,
`disabled` or `too many attempts from this client`. `user_lockout` is recorded
when `max_failures` is reached. An outage is not an event.

The log has a line for each refusal with the address, a short hash of what was
typed and the entry's identifier. Neither the log nor a page has the password,
what was typed, the service account's DN or password, or the server's own text,
which may quote a DN. The settings page withholds `bind_dn`.

ADR 0085 calls the local form and the password change the only two places that
check a password. This is the third.

## Consequences

- Set `ui.ldap` when every replica runs this release: the previous one refuses
  a file with a key it does not know. After a rollback the directory's users
  are single sign-on users of an issuer that is not configured: they cannot
  sign in, and their tokens go on.
- Admins of the directory count for the rule that the last admin stays (ADR
  0071).
- `username_attribute` is used for `{username}` in a group filter. People must not be
  able to change their own, or they could take another's groups. `{dn}` is safer.
- `userPrincipalName` and `mail` in `user_filter` have the same risk where people
  may edit them.
- A person's primary group in Active Directory (as a rule, Domain Users) is not
  in `memberOf` and gives nothing.

## Left out

- Kerberos, NTLM, SASL and client certificates.
- Anonymous search. Active Directory does not allow it, and a directory
  that does shows its people to everyone.
- Asking the directory again during a session, or for tokens. It needs its own
  answer to "the directory is down".
- Paging, for people with more than 1,000 groups.
- Metrics of the directory. The log has each failure.
- Identifiers that are bytes other than `objectGUID` (eDirectory's `GUID`).

## Alternatives

- **Dex or Keycloak in front**, as until now. Still the better choice where a
  second factor is wanted.
- **One form for local and directory accounts.** See above.
- **A new user kind `ldap`.** Every place that asks whether somebody is a local
  user would have to learn it, in a replica of the previous release as well.
- **The count of wrong passwords in Postgres**, one for all replicas. Exact, but
  each stranger's guess would be a write, and the limit would fail with the
  database. Lowering `max_failures` does nearly as well.
