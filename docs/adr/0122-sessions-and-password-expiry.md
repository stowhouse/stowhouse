# 0122 Listing and ending sessions, and an optional expiry of passwords

Date: 2026-12-24
Status: Accepted (issue #406). Amends 0016 (a session has an id, an address and a
browser), 0062 (passwords of local users may expire), 0071 (admins see and end
sessions), 0085 (a new audit event) and 0120 (an expired password takes the
place of a one-time one in its order).

## Context

Sessions are rows in PostgreSQL (ADR 0016), but nobody could see them. A user
who had left a browser signed in somewhere could only change the password, which
a single sign-on user does elsewhere. An admin could end somebody's sessions
only as a side effect: a disable, a reset, another role.

Some operators are also bound by rules that demand a periodic change of
passwords. NIST SP 800-63B, which ADR 0062 follows, advises against it: people
then choose weaker passwords, and a stolen one is used long before it expires.

## Decision

### Sessions

1. **A session has a number of its own**, which pages, URLs, the API and the
   audit log use. The stored hash would open nothing, but it is the key by which a
   cookie is found, and no one needs to see it. The number is only looked up
   together with its user, so another user's is "not found".
2. **Shown**: when it was signed in, last seen (up to a minute behind), the
   second factor, the client address and the browser. The last two are new and
   are what lets people recognise a session. They are those of the sign-in and
   are not updated.
3. **As little personal data as will do.** The browser is one of a few fixed
   names ("Firefox on Windows"), never the header. Both are in the session's row
   and go with it. The audit log has the address of a sign-in already.
4. **Everybody sees and ends their own**, at `/ui/sessions`: one, or all others.
   Role `none` too. The API does not offer this: a token has no session, and is
   not the way to one.
5. **Admins see and end anybody's**, on the user's page, with
   `GET` and `DELETE /api/v1/users/{id}/sessions` and
   `DELETE /api/v1/users/{id}/sessions/{session}`, and with `stowhouse admin
   sessions` and `end-sessions`. For themselves as well: ADR 0071 and 0120 refuse
   a reset of one's own password or second factor because a stolen session would
   gain by it. It gains nothing by ending sessions.
6. **Ending one's current session is signing out**, and the list offers it as that.
7. **Ending any session here also removes the user's npm logins that nobody has
   collected and sign-ins that wait for a code**, as ending all does. They may be
   the work of the session that is ended, and starting again costs little.
   An ordinary sign-out leaves them, as before.
8. **No password is asked.** Somebody with a stolen session can end the owner's
   others. The owner signs in again, sees the stranger and ends it. A question
   would hinder the owner, and a single sign-on user has no password to give.
   Ending a session does not keep out somebody who knows the password; the pages
   say so, and changing it ends every session.
9. **One audit event**, `user_session_end`, whose reason has the session's number,
   `all` or `others`.
10. At most 200 sessions are listed. Ending all, or all others, has no such limit.
    The idle and absolute lifetimes stay as they are.

### Expiry of passwords

11. **`ui.local_users.password_max_age`**, off by default, at least 24 hours. The
    documentation says that NIST advises against it.
12. **An expired password still signs in, and then only changes itself.** It is the
    state of a one-time password (ADR 0062), with its page. So the last
    break-glass admin is never shut out, and needs no exemption. The order of ADR
    0120 holds: password, code, change of password, enrolment.
13. **It is computed on every request**, not written to the user. So it reaches
    open sessions, and turning the key off undoes it.
14. **The clock starts when the password is set.** When the existing ones were set
    is not known, so for them it starts at the migration: turning the key on does
    not expire everybody at once, nor spare anybody for good. A stronger
    hash of the same password, made at a sign-in, does not count as a change.
15. **Tokens are not affected**, as with a one-time password. SSO and LDAP
    users have no password here.

## Alternatives

- **Showing the hash, or a part of it.** See 1.
- **Storing the `User-Agent` header.** It identifies people better than they need
  to be, and is text chosen by a stranger.
- **Updating the address on each request.** It would show a stolen cookie in
  use, but records where people are all day.
- **A password for ending sessions.** See 8.
- **Counting from the creation of the user.** Turning the key on would expire most
  passwords at once, also those changed last week.
- **A history of old passwords, or a warning ahead.** Neither was asked for.
  The user's page shows admins the date.

## Consequences

- Migration 0063 adds four columns. The number is an identity column, so
  the table of sessions is rewritten, which is small.
- **A replica of the previous release** numbers its sessions too, since the
  database does, but records no address or browser: they show as "not recorded".
  A session ended on a new replica is ended on it as well.
- That replica does not know the expiry, and leaves the date as it is when a
  password changes there. Such a password expires early, never late. It refuses the
  new key, so set the key after the rollout.
- A cookie stolen and used elsewhere looks like the owner's session. Only a
  "last seen" that does not fit gives it away.
