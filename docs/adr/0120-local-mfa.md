# 0120 A second factor for local users: TOTP and recovery codes

Date: 2026-12-24
Status: Accepted (issue #403). Settles question 5 of ADR 0062 (MFA of local
users, deferred there). Amends 0071 (an admin can remove somebody's second
factor; an unlock clears its lockout too) and 0085 (new audit events). Amended by
[0122](0122-sessions-and-password-expiry.md): a password that has expired is changed
where a one-time one is.

## Context

A local user signs in with a password alone. The break-glass admin is such a
user, and with no identity provider everybody is. A password that was guessed,
reused or phished is then the whole registry. People who sign in through an
identity provider have its second factor and are not part of this; nor are the
users of an LDAP directory (ADR 0087).

This is a time-based code from an authenticator app (TOTP, RFC 6238), with
recovery codes. WebAuthn is a later step, and nothing here is in its way: what
waits between the password and the session, the record of how a session was
signed in, the recovery codes, the reset and the requirement are not about TOTP.

## Decision

### Signing in

1. **The password, then the code, then the session.** The right password of a
   user with a second factor starts no session. It writes a row in a table of
   its own (`mfa_sign_ins`) and sets a cookie of its own; the database has only
   the cookie's hash. The row is good for 5 minutes and one sign-in, and for
   nothing but the page that asks for the code.
2. **Not a session with a flag.** The state "must change the password" is a
   session that may do little, and every replica knows that state. A session
   that waits for a code would be a full one to a replica of the previous
   release, and to any code that forgets to ask.
3. **The order is password, code, change of password, enrolment.** Someone whose
   password an admin has just reset still needs their code, so whoever set the
   password cannot use it. A user who must do both changes the password first,
   since somebody else may know it.
4. **A refused code has one answer**, 250 ms after the check like a password
   (ADR 0062): wrong, used, and locked read the same. The step itself does tell
   that the password was right. Hiding that would mean asking everybody for a
   code, also those who have none, and telling them at the end that something was
   wrong. Whoever gets that far has the password, and the code is what stops
   them. Every such refusal is an audit event, so it also tells the operator.

### Codes

5. **SHA-1, 6 digits, 30 seconds, a secret of 160 bits**: the one combination
   that every app has. SHA-1 is sound in HMAC.
6. **One step of drift each way**, so a code works for up to 90 seconds.
7. **A code works once.** The step of the last code is stored, and only a later
   one is accepted. The check reads and writes the row in one transaction that
   locks it, so of two requests with one code, on any replicas, one wins. The
   code that completes the enrolment counts.
8. **Guesses are limited three times**: by the budget per client that password
   attempts have; by that row lock, one at a time for each user; and by a
   lockout per user after 5 wrong codes in a row, 2 seconds and then
   doubling up to an hour. A guess is right in 3 of a million cases. At one per
   hour that is under 3 % in a year of guessing by somebody who has the password.
   The counter is apart from the password's, so that strangers cannot reach it
   and a wrong code does not show in the first step.
9. **A lockout does not hold for recovery codes**, or somebody with the password
   could keep the user out.

### The secret

10. **Encrypted with a key from the environment.** Everything else stowhouse
    keeps of a credential is a hash, but a TOTP secret must be read back. The
    repository has signing keys and upstream credentials, all named in the
    configuration by variable, and this follows them:
    `ui.local_users.mfa.key_envs` names one or two variables with 32 bytes in
    base64. AES-256-GCM, with the user's id as associated data, so a secret moved
    to another user's row does not open.
11. **Without a key nobody can enrol.** Storing it in the clear was the
    alternative, and then a copy of the database would hold second factors. A
    variable that is named and missing or malformed stops the server, as a
    missing client secret does.
12. **Rotation** is with two keys: the first encrypts, both decrypt, and at
    startup each server encrypts again what is not under the first.
13. **If no key opens a secret** the user's codes cannot be checked. The password
    alone still does not let them in: they need a recovery code or a reset. The
    server warns at startup, with the number of users.

### Enrolment and recovery codes

14. **The new secret waits in the page**, encrypted and bound to the user and the
    session, for 10 minutes. So nothing is stored for who does not finish, and
    the old app works until the new one has shown a right code.
15. **The page has the key as text, the `otpauth` address and a QR code**, an SVG
    drawn by a small encoder in `internal/qr`. The content security policy stays
    as it is, and no script, dependency or service sees the secret.
16. **Ten recovery codes of 80 bits**, shown once. SHA-256 is enough for a random
    value of that size, as for tokens. Using one deletes its row, so it works
    once. New ones replace all. A sign-in with one ends on the page that says how
    many are left.
17. **Changing any of it needs the password again, and a code** (or a recovery
    code) from who has a second factor: another app, new recovery codes, turning
    it off. Each ends the user's other sessions and gives this browser a new one.
    A change of the password asks for no code: the session has shown one, and the
    form asks for the current password. The second factor stays.

### Requiring it

18. **`ui.local_users.mfa.required_for: none | admins | all`**, by default `none`.
    `admins` are those with the global role admin. Someone who has yet to
    enrol can sign in, and then only change the password, enrol and sign out.
    Their tokens go on working. Who is required cannot turn it off.
19. **What it cannot do**: whoever signs in first with a stolen password enrols
    their own app. So a one-time password still goes over a channel you trust.

### Losing it

20. **An admin's reset** (`DELETE /api/v1/users/{id}/mfa`, a button on the user's
    page) removes the secret and the recovery codes and ends the sessions.
    Not for one's own user, because a stolen admin session would be enough: the
    page for that asks for password and code. **`stowhouse admin reset-mfa`** is
    the same on the database, for the break-glass admin who has lost everything.
21. **A reset of the password leaves the second factor**, and the other way round.
    An admin who does both can sign in as that user, as before; both are audited.
22. **The bootstrap creates an admin without one.** It runs only when there is no
    local admin, and with `required_for` they enrol at the first sign-in.

### Everything else that takes a password or a session

| Where | What it does |
|---|---|
| `POST /ui/auth/local` | asks for the code before there is a session |
| `POST /ui/auth/password` | needs a session, so the code was given; asks for the current password |
| The UI and the API with a session cookie, including making tokens and uploads | the session is refused if the user has a second factor and it was started without one, or if they must enrol |
| `npm login` with username and password (`PUT /-/user/...`) | refused with 403, as before (ADR 0069) |
| `npm login --auth-type=web` | approved in the UI, in a session |
| Basic auth, on repositories and the API | takes tokens, never a local user's password |
| `POST /ui/auth/ldap` | directory users only |
| `stowhouse admin` | needs the configuration and the database, which hold more than a password opens |
| `stowhouse artifact`, tokens of any kind | a token is a credential of its own and stays as it is |

### Records

23. **Audit events**: `user_mfa_enrol`, `user_mfa_disable`,
    `user_mfa_recovery_codes`, `user_mfa_reset` and `user_mfa_refuse` (a wrong
    password or code where a change asks for them). `user_sign_in` says how
    the second step was done; a wrong code is `user_sign_in_refuse`, and a lockout
    `user_lockout`. No event, log line or error has a secret or a code. There are
    no metrics, as there are none of the first step.
24. **Bundles and replication carry none of it**: they carry no users.

## Alternatives

- **A secret derived from a server key and the user id.** Nothing to store, but
  a new app for one user would need a counter, and a new key would end them all.
- **Codes by email or SMS.** Another service, and weaker.
- **Remembering a browser.** Another long-lived credential in a cookie. A
  session lasts `ui.session_ttl` anyway.
- **Counting wrong codes on the password's counter.** A lockout would then show
  in the first step that the password was right.
- **argon2id for recovery codes.** It protects what people choose; these are
  random.

## Consequences

- **A replica of the previous release asks for the password only.** It does not
  know the table. The session it starts has no mark of a second factor, so every
  new replica refuses and deletes it, but the old one honours it until it
  is gone. Finish the rollout before anyone enrols. The new key in the
  configuration enforces that, because the previous release refuses it.
- Migration 0062 adds two nullable columns and three tables.
- The clocks of the servers must be right within a few seconds of the users'.
- Losing the key costs every user their app, not their account.
- A TOTP code can be phished by a page that passes it on at once. WebAuthn would
  end that.
