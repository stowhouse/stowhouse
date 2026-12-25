# Threat model: users, local sign-in and token ownership

Input to ADR 0062 (issue #325). Method: STRIDE over each new trust boundary.
Written against the code at v0.9.2: `internal/session` (sign-in, sessions),
`internal/oidc`, `internal/auth` (tokens, federation, the failure limiter),
`internal/admin` (tokens API), `internal/meta` (`robot_tokens`, sessions).

## What exists today

- A person is an OIDC session: `meta.Session{Subject, Role, ...}`, with the
  role fixed at sign-in from the IdP's groups or roles claim. There is no
  user row. The principal in audit rows is the IdP `sub`.
- A machine is a token: a config-file token (no creator), a robot token
  (`robot_tokens.created_by` is free text) or a federated workload
  (short-lived, no user).
- `auth.limiter` charges only failed authentications, per client address
  (IPv4, or the /64 of an IPv6 address): burst 20, one more attempt every 3 s.

## Assets

1. The admin role: it mints tokens, edits repositories and policy, and
   restores changes.
2. Stored password hashes (new).
3. The first-admin bootstrap secret (new), valid until used.
4. Token ownership records (new): they decide whose tokens a disable revokes.
5. Audit integrity: the principal on a row must say who acted.

## Boundaries and threats

| # | Boundary | STRIDE | Threat | Mitigation in the design |
|---|---|---|---|---|
| 1 | `POST /ui/auth/local` | S | Online guessing of an admin password | Reuse `auth.limiter` per client plus a per-account lockout window that never reveals whether the account exists; argon2id; minimum length 12, no composition rules (NIST 800-63B) |
| 2 | same | I | Username enumeration by response body, status or **time** | One response for unknown user and wrong password; hash a dummy value for unknown users so the time matches, and answer every refusal a fixed 250 ms after the hash, so the failed-attempt write of a known user does not show; tests of both in CI |
| 3 | same | D | Hash flooding: each attempt costs about 19 MiB and 20 ms. Pod limit is 1Gi, shared with the 256 MiB group-merge budget | Bound concurrent hashes with a semaphore (default 2) and queue with a short deadline, then 503; measured in the ADR |
| 4 | same, and `POST /ui/auth/password` | T | CSRF on login or on password change | Existing CSRF token and Origin check apply to every state-changing UI request; login form carries a pre-session CSRF token |
| 5 | Session | E | A local session outliving a disable | Disable deletes the user's sessions in the same transaction, and every session request reads the user row (`disabled_at`, `must_change_password`), so a session created by a sign-in racing the disable is refused at once and a must-change flag holds from the first request. Deliberately not tied to the `LastSeen` write, which happens about once a minute |
| 6 | Bootstrap | E | Anyone who reaches a fresh instance first becomes admin | No open "create first admin" page. Bootstrap needs a secret the operator supplies out of band; it works only while no local admin exists, once, and is audited |
| 7 | Bootstrap | I | The bootstrap secret in config, logs or history | Env var holding an argon2id hash, never a plaintext; the log names that bootstrap ran, never the value |
| 8 | SSO to user mapping | S | A local user and an SSO user with the same email or display name are treated as one | Users are keyed by `(issuer, subject)` for SSO and by username for local; email is display only and never links accounts. Linking, if wanted, is an explicit admin action |
| 9 | SSO to user mapping | E | IdP role change not reflected | Role is recomputed from claims at every sign-in and written to the user row, which also caps the user's existing sessions; an SSO user with no matching role is not created |
| 10 | Token ownership | E | A token minted by a user who is later disabled keeps working | Ownership column; disable offers revoke-all for that owner (default decided in the ADR); tokens with no owner are service tokens and never auto-revoked |
| 11 | Personal tokens | E | A user mints a token with more than their role allows | Scopes of a personal token are capped by the owner's role at creation and again at use |
| 12 | Audit | R | A row names a token but not the person behind it | Audit principal stays the token name; a new `owner` attribute is added beside it, never in place of it |
| 13 | Federation | D | Password guessing from a shared address drains the per-client failure budget that federated exchange and token pulls use (`auth.limiter` is shared), so CI gets 429 | `/ui/auth/local` gets its own limiter instance; federation code is not touched; its e2e and audit goldens must pass untouched |
| 14 | Migration | D | A rolling upgrade: old replicas run beside the new schema | Additive only: new tables and nullable columns, `lock_timeout` on the migration; old code never reads them and its inserts leave the columns NULL |
| 15 | Password change or reset | E | Recovery becomes the weakest path | No email reset. Recovery is an admin setting a one-time password that must be changed at next sign-in, or re-running bootstrap while no local admin exists |
| 16 | Bootstrap | E | Disable the break-glass admin, restart, and the env var recreates it with a password already shared | `bootstrap_used` records the SHA-256 of each value consumed; a used value never runs again |
| 17 | Bootstrap | I | The hash in a Secret or a GitOps repo is guessed offline | Parser requires at least the default argon2id cost; docs require a long random password |
| 18 | Sign-in | D | A few clients hold the hash slots and local login answers 503 while the IdP is down | Per-client budget is charged before a slot is taken; slots are few and short |
| 19 | Lockout | I/D | A locked account answers faster than an unknown one; one guess per window keeps an admin locked out | A locked account still hashes, and every refusal has one body and one time (row 2), so a lockout shows for no one and unknown usernames need no simulated one; an out-of-band unlock command (`kubectl exec`), not the endpoint under attack |
| 20 | Sessions | S/E | Session fixation; a password change leaves other sessions alive; a must-change session does everything else | New session ID at sign-in and at password change; a change ends other sessions; a must-change session can only change the password |
| 21 | Admin reset | R | An admin who sets a user's password can act as them | Audited as an admin acting on that user; one-time password only, change forced; the password is in no log, answer or audit row, and the command line takes it from stdin or a file only |
| 22 | Logs | I/T | A failed username as typed is a password in the wrong box, or a log-injection payload | Log the client and a hash of the username, never the text; the audit log has not even the hash (ADR 0085) |
| 23 | SSO | S | Issuer strings that differ by a trailing slash create duplicate users | Compare exactly as configured; an upgrade note says changing the issuer makes new users |
| 24 | SSO | E | A leaver never signs in again, so their row keeps the old role and their personal tokens keep working | A sign-in with no matching role disables the row and revokes their tokens (Entra group overage, where the role is unknown, only refuses); personal tokens expire after N days without an owner sign-in; real deprovisioning is SCIM (ADR 0141, off by default): the identity provider deactivates the user, which ends their sessions at the next request and revokes their tokens within one poll; a provisioned user is refused but not disabled by such a sign-in |
| 25 | Rollout | E | Tokens minted by an old replica have no owner and escape revoke-all | Finish the rollout before relying on revoke-all |
| 26 | Sessions | T | Disable matched sessions by `subject`, and a local username equals an SSO subject | `sessions.user_id`; local principals are `local:<username>` |
| 27 | User management | D | The last admin is disabled, deleted or demoted, or two admins remove each other at once | Refused in one transaction that locks every admin who can sign in (ADR 0071); a sign-in the identity provider gives no role is exempt |
| 28 | User management | S/R | A new user takes a deleted user's name and with it their audit rows, tokens or role bindings | The row stays and its username is never reused; bindings are deleted and tokens revoked in the same transaction |
| 29 | Admin reset | E | A stolen admin session sets its own password, or a change begun with the old password undoes a reset | Resetting oneself is refused; a password write needs the hash it checked to be the stored one |
| 30 | Audit | D/R | Anyone can have sign-ins refused: a flood fills the audit table and output, or hides a guess at a real account among made-up names | Per replica and 10 minutes, one event for the first of each kind and one with the number of the others; at most 50 kinds each for no user, users and lockouts (ADR 0085) |

## Several identity providers (ADR 0114)

| STRIDE | Threat | Mitigation |
|---|---|---|
| S | Mix-up: one provider's answer is taken for another's, or a code is sent to the wrong one | A redirect URI for each; the login state is found only under the issuer it was started with; `iss` in the answer is checked; the ID token has the issuer, client ID and nonce |
| S/R | Two providers give two people one subject | Users are keyed by issuer and subject; principals of `ui.oidc_providers` are `sso:<name>:<sub>` |
| E | A partner's provider sends a group with the name of an admin group | Groups and role bindings count for one issuer only. A provider that has `admin_groups` is trusted with them |
| I | A provider learns another's client secret | Two providers with one `client_secret_env` are refused |

## Sign-in with a directory account (ADR 0087)

New boundaries: `POST /ui/auth/ldap`, and the connection to an LDAP server,
whose answers are parsed.

| STRIDE | Threat | Mitigation |
|---|---|---|
| S | An empty password, which many servers answer with success | Refused before a connection is made, and again where a bind is sent |
| S/E | A username that changes the search (`*`, `)(uid=*`) and finds somebody else | It is put into the parsed filter as a value, never into text; more than one match is refused |
| S | A new account under a leaver's name inherits their user, tokens and bindings | Users are keyed by `entryUUID` or `objectGUID`; a DN is refused as the identifier |
| S | A directory's user passes for a local user or an identity provider's | The issuer is `ldap:<name>`, which no URL is; local users are of another kind and have another form |
| E | A group of the same `cn` made in a branch somebody runs | Groups are compared by DN |
| E/D | A shortened list of groups gives a wrong role, or disables somebody | An incomplete list refuses the sign-in and changes nothing |
| I | Passwords on the network, or sent to a server that is not the directory | TLS checked against `ca_file`; StartTLS never optional unless `insecure_plaintext`; no referrals; a password goes to one server |
| I | Usernames found by answer or time | One page and status; the same number of requests to the directory; answers at whole seconds |
| I | The service account's DN or password, or a person's password, in logs or pages | Errors have result codes and never the server's text; what was typed appears as a hash |
| D | Strangers lock people out of the directory | At most `max_failures` wrong passwords per person, window and replica reach it |
| D | A directory that is slow, down or hostile | Time limits per step and in all, 8 sign-ins at once, messages of at most 1 MiB, no recursion, fuzzed; local sign-in does not depend on it |

Residual: stowhouse handles directory passwords, so whoever controls a node can
read them. With N replicas N times `max_failures` reach the directory. A stranger
can keep a person from signing in to stowhouse with the directory. Somebody
removed from the directory keeps an open session until `ui.session_ttl` and
tokens until the inactive-owner limit, unless an admin disables them. No second
factor.

## Sign-in by a reverse proxy (ADR 0136)

New boundary: the headers that `ui.proxy_sign_in` names, on `/ui/auth/proxy`.

| STRIDE | Threat | Mitigation |
|---|---|---|
| S/E | Somebody sends the headers straight to the server | Believed only from a connection of `allowed_peers` and with the secret, both; `X-Forwarded-For` has no say |
| S/E | A client's own header passes through the proxy beside the proxy's | A header that is there twice, or in another spelling such as `X_Remote_User`, is refused |
| S/E | Another process or pod at a listed address | It lacks the secret: at least 32 characters, compared in constant time; a weak or missing one stops the server from starting |
| S | A person of the proxy passes for a local, directory or single sign-on user | The issuer is `proxy:<name>` and the principal `proxy:<name>:<user>`; a bare subject that begins so is refused |
| S | A disabled person comes back in another spelling | Names are ASCII, in lower case |
| S | Another site signs somebody in (login CSRF) | A form with a pre-session CSRF cookie and an origin check; `GET` signs nobody in |
| R | Two people at one browser act in one session | The session ends when the proxy names another |
| I | The secret or the headers in logs, pages or requests to upstreams | Taken out of every request before anything else sees it; refusals do not quote them; the variable's name is redacted in the settings |
| D | A stranger ends sessions, or fills the audit log | Headers without the proofs end nothing; refusals are summed up as all others (threat 30) |

Residual: whoever has the secret and a listed address, so whoever controls the
proxy, is anybody. A proxy that passes on a client's header in place of its own
cannot be told from an honest one. A session outlives the person's at the proxy.

## Sign-in with SAML (ADR 0138)

New boundary: the form another site posts to `/ui/auth/saml/<name>/acs`, which
anybody can send, and the identity provider's metadata.

| STRIDE | Threat | Mitigation |
|---|---|---|
| S/E | Signature wrapping: the signed assertion is moved and a forged one is put where it is read | Exactly one assertion, as the child of the response; a signature only as the child of what it signs, referring to it by an ID that is there once; the person is read from the bytes that were verified, not from the document |
| S/E | An unsigned assertion in a signed-looking answer, or a second assertion | The assertion or the response around it must verify; any other assertion anywhere refuses the answer |
| S | A comment in the name ID cuts it short for one reader (`ada@example.com<!---->.evil.example`) | A comment anywhere refuses the answer, before any XML parser reads it; values with child elements are refused |
| S/E | A forged signature with a weak algorithm or key | SHA-1, DSA and HMAC are refused by name; RSA under 2048 bits is dropped from the metadata |
| S/E | The answer brings its own certificate | Only certificates of the metadata verify, while they are valid |
| I/D | Entities: files read, or a small document that expands | A document type refuses the answer; size, depth and element count are bounded |
| S | An answer made for another service, another address or another time | Audience, recipient, destination and issuer are compared exactly; times allow `clock_skew` |
| S | A captured answer is posted again | Each assertion ID signs in once on any replica, kept until the assertion has expired |
| S | Another site signs the victim in as the attacker (login CSRF), or an answer is used in another browser | The answer must come with the cookie of the sign-in, match its stored state, and answer its request; unsolicited answers are off by default |
| S | A person of a SAML provider passes for another kind of user | The issuer is `saml:<name>`; a bare subject that begins so is refused |
| E | The cross-site form does something as a signed-in user | It reads no session; all it can do is start one for whom a verified assertion names |
| D | A stranger posts garbage, or fills the audit log | Bodies are bounded and refused before any signature work unless shaped right; unsolicited answers count against the sign-in limit; refusals are summed up as all others (threat 30) |

Residual: whoever has the identity provider's signing key, or can change the
metadata file or what the metadata URL answers, is anybody. With
`allow_idp_initiated` a valid answer signs in whichever browser posts it. A
session outlives the person's at the identity provider; there is no single
logout. The signature check is a library's (goxmldsig), behind the checks above.

## Client certificates (ADR 0142)

New boundary: the TLS handshake of the server's own listener, and
`/ui/auth/certificate`.

| STRIDE | Threat | Mitigation |
|---|---|---|
| S/E | A certificate of another authority, expired, not valid yet, or made for servers | No connection: the handshake verifies against `ca_file`, the dates and the extended key usage; each request verifies again |
| S/E | Somebody sends a certificate in a header, straight to the server or through a proxy | No header is read; only the connection's own certificate counts |
| S/E | A certificate is revoked, or its authority removed, while a connection or a resumed TLS session lives | Each request is verified against the files as they are; a good answer is kept 5 minutes at most and dropped when the files change |
| S/E | A revocation list is withheld or left to go stale so that a revoked certificate passes | With `crl_file`, an issuer without a current list signed by it refuses all its certificates; lists that cover only part are refused |
| E | A certificate that verifies but that no rule names gets a default right | It is a principal with no grants, answered 403; anonymous read is all it has |
| E | A second authority in `ca_file` issues a name a rule trusts | `issuer_spki_sha256` and `issuer_subject` match against the verified chain; the operator must set them (hardening) |
| E | A name with a wildcard-like or odd form matches a wider pattern | Names are compared as the certificate has them, `*` stops at `/`; a matched name that a log line cannot show gets no rule |
| S | A person by certificate passes for a local, directory, proxy or single sign-on user, or a machine for a person | Principals are `cert:<rule>:<name>`; a rule and the sign-in cannot share a name; a bare subject that begins `cert:` is refused elsewhere |
| S | Another site signs somebody in with the certificate their browser sends by itself (login CSRF) | A form with a pre-session CSRF cookie and an origin check; `GET` signs nobody in; a certificate is no session for `/ui/` or state-changing UI requests |
| R | Nobody can tell which certificate acted | `client_certificate` and `user_sign_in` events carry subject, serial number and SHA-256; the principal is in every event |
| D | Certificates that do not verify fill the audit log, or lock out a rule | They fail in the handshake, before any request; refusals at request time count against the client address as wrong tokens do; events are one per certificate and result in 5 minutes |
| D | A damaged `ca_file` or `crl_file` shuts everybody out | The previous content stays in force; the metric and log say so |

## Roles per repository (ADR 0063)

Someone may hold a role on single repositories through a binding, on their
user or on a claim value. The ADR has the full table; in short:

| STRIDE | Threat | Mitigation |
|---|---|---|
| E | Someone creates or joins an identity provider group whose value is bound | Only admins bind values; the form and the docs say who then controls the access, and to prefer app roles or object IDs. Every write is audited |
| S | A value of another issuer counts, or a local user passes for an SSO one | A binding is on the user's id, or on the value together with its issuer, which the server sets |
| E | A binding outlives its repository and opens the next one of the name | A foreign key deletes a runtime repository's bindings with it; bindings of the file and of runtime repositories never stand in for each other |
| E | A session or token keeps a role that was taken away | Sessions read the user's roles on every request; tokens are capped by them in each poll |
| E | An endpoint forgets about role `none` | Every registry-wide check refuses a role it does not know; tests walk every API and UI route |
| I | The bindings show who may do what | Listing them is for admins only. Viewers do read binding events in the audit log, as they read all of it; a repository's own log does not have them |
| I | A group repository gains a member, and its readers read more | Inherent in groups; the group's form says so |
| D | A half-done rollout or a wrong key disables people | The key is set after the rollout; a binding not in effect refuses without disabling; an admin can enable a user |

Residual: losing a group counts only at the next sign-in, so a leaver keeps
access until the session ends and their tokens reach the inactive-owner limit.

## User groups, custom roles and scopes (ADR 0139)

| STRIDE | Threat | Mitigation |
|---|---|---|
| E | A custom role says more than the code checks, or less | The six actions are the checks that exist. `read` is required; `write` requires `annotate` and `promote`, which a token's write scope does. Tests compare each built-in role, action by action, with what it did before |
| E | A personal token, or an agent run made from it, does more than its owner | The owner's rights come from the same result as their session's, read again at each poll; the token is cut to them, paths included. Tests take each right away (membership, binding, group, an action of the role) and see the token lose it |
| E | A grant limited to paths shows the rest of the repository in the API or UI | Such a grant counts for nothing there. It counts where a path is asked about |
| E | A pattern gives a repository that did not exist when it was written | Intended, and said in the form and the docs. `?scoped=true` lists such bindings; each write is audited with its patterns |
| E | A replica of the previous release reads a new kind of binding as more than it is | It has no user or claim value, a role, or a source that release knows, and grants nothing there |
| E | Someone joins the identity provider's group a mapping names | Only admins write mappings; the value counts with its issuer, and only while the person's last sign-in had it. The form says who then controls the access |
| E | A member removed from a group, or a group deleted, keeps what it gave | Sessions read memberships at every request; tokens within one poll. Deleting a group deletes its bindings |
| E | A group or role is recreated under an old name and inherits bindings | Bindings hold a group's id, which is never reused, and a role's row, which cannot be deleted while a binding names it |
| I | Groups and roles show who may do what | Reading them is for admins only; tests walk every API and UI route as a viewer and as a maintainer of one repository |
| R | Somebody denies a change of membership or of a role | Eight audit events, with the admin as principal |

Residual: a role limited to paths does not limit reads through a proxy or group
repository, as a token's paths do not. A binding of `maintainer` on `*` is
nearly an admin of content, by design of whoever wrote it.

## The second factor of local users (ADR 0120)

New boundaries: `/ui/auth/code` between the password and the session,
`/ui/auth/mfa` where a user changes their own, and the key that encrypts the
secrets.

| STRIDE | Threat | Mitigation |
|---|---|---|
| E | What waits for the code is taken for a session, by code that forgets to ask or by an older replica | It is a row in another table under another cookie, never a session |
| E | An older replica signs an enrolled user in with the password alone | The session has no mark of a second factor, so new replicas refuse and delete it; the old one honours it until it is gone. Finish the rollout first |
| S | Somebody with the password guesses codes, on many addresses or replicas | Budget per client; one check at a time per user, under a row lock; after 5 wrong codes a lockout that doubles up to an hour |
| S | A code is seen or phished and used again | It works once, on all replicas. **Not** stopped: a page that passes a code on at once, before the user's own is used |
| I | The second step says that the password was right | Accepted: who gets there has the password. Each refused code is audited and tells the operator |
| I | Answer or time tells a wrong code from a used one or a lockout | One page and status, 250 ms after the check |
| D | Somebody with the password keeps the user locked out | Recovery codes pass the lockout; an admin can clear it |
| I | A copy of the database gives the secrets away | AES-256-GCM with a key that is not in it, bound to the user; without a key nobody can enrol. Recovery codes are random and stored as hashes |
| T | A stolen session changes or turns off the second factor | Needs password and code again, and a CSRF token; it ends the other sessions |
| E | A stolen admin session resets its own second factor | Refused for one's own user |
| E | An admin resets somebody's password and second factor and signs in as them | Possible, as with the password alone before; both are audited, and the user is signed out |
| E | Somebody with a stolen password enrols before the user does | Not stopped. Enrol at once; `required_for` and `must_change_password` shorten the time |
| I | Secrets or codes in logs, audit events, errors or a browser's cache | Never written; pages are `no-store`; a test reads the logs |

## Security keys of local users (ADR 0142)

New boundary: what a browser posts as the answer of a WebAuthn authenticator, at
`/ui/auth/key` and `/ui/auth/mfa/keys/add`.

| STRIDE | Threat | Mitigation |
|---|---|---|
| S | A phishing site relays the password and asks the user's key | The browser signs the origin it shows; an answer for another origin or relying party is refused |
| S | An answer is replayed | The challenge is random, sealed for one sign-in (or one session and set of keys) and a few minutes; a sign-in ends with its first good answer; a counter that did not rise is refused |
| S | A signature of another key, or changed data | Verified with the stored public key over the authenticator data and the hash of the client data, as received |
| S/E | Somebody with a stolen session adds a key of theirs | Adding needs the password and a code again, and the registration is bound to that session; it is audited (`user_mfa_key_add`) |
| S | A copied key | A counter that does not rise refuses the sign-in and is audited; keys that sync have no counter (residual) |
| E | A weak or odd key is registered | ES256 on P-256, Ed25519 and RSA of 2048 bits or more only; points off the curve are refused |
| T | Hostile CBOR or JSON in the answer | Sizes are bounded; no indefinite lengths, tags or duplicate keys; trailing bytes are refused; fuzzed |
| T | The page's script is replaced or something is injected into it | One static script of this origin under `script-src 'self'`; the options are an escaped attribute, nothing is evaluated |
| R | Which key signed in | `user_sign_in` names the key; adding and removing are audited |
| I | The credential IDs of a user are told to strangers | The list is on the page only after the password |
| D | A lost key locks the user out | The app's codes and the recovery codes always work beside it; an admin's reset removes all |
| D | Answers are sent to wear down the server or lock a user | The client's budget of attempts applies; a refused key locks nothing |

## Sessions and expiring passwords (ADR 0122)

| STRIDE | Threat | Mitigation |
|---|---|---|
| E | Someone ends or lists another user's sessions by guessing a number | The user comes from the caller's own session, and the number is looked up together with the user; only admins name another user |
| S | What names a session opens it | It is a number from a sequence. The cookie, its hash and the form token are in no page, answer, event or log line |
| D | A stolen session ends the owner's others, again and again | They sign in again and end the stolen one. It gains nothing lasting |
| E | A session is ended, and an npm login it approved is collected afterwards | Uncollected npm logins and sign-ins that wait for a code go with it. A token already collected stays: revoke it |
| E | An ended session goes on on another replica | Every request reads the row, on replicas of the previous release too |
| S | The owner does not recognise a stolen cookie in the list | **Not** stopped: address and browser are those of the sign-in. The page says so |
| I | The list tells admins where people are | Only the sign-in, a coarse browser name, and no longer than the session |
| R | Somebody denies having ended sessions | `user_session_end`, with who did it and whose they were |
| D | Expiry shuts out the last admin, or everybody at once | An expired password signs in to be changed; existing ones count from the migration |
| E | A thief with an expired password changes it | Possible, as with one that has not expired. A second factor stops it: the code comes first |

## SCIM provisioning (ADR 0141)

Off by default. An identity provider's client creates, changes and deactivates
users of its issuer and manages groups, with a token whose only scope is `scim`.

| STRIDE | Threat | Mitigation |
|---|---|---|
| E | The provisioning token is used as an admin token, or an admin token as a provisioning one | The scope is not part of `admin` and opens nothing but `/scim/v2`; an admin, repository or personal token is answered 403 there; the configuration and the admin API refuse a token that mixes the scope with another |
| E | A stolen provisioning token makes an admin | SCIM sets no role and no password and creates no local user; the global role comes from the provider's groups at sign-in; no role binding gives `admin` |
| E | A client takes over somebody else's user or group | It sees only users of its own issuer that were provisioned, and groups it made; everything else is 404, and the name or external ID of a group made by hand is 409 |
| S | A user is provisioned so that an attacker signs in as them | The row is keyed by the configured issuer and the subject; the attribute that is the subject cannot change after creation; who signs in is still decided by the identity provider |
| D | A stolen or misconfigured client deactivates everybody, the last admin included | **Not** stopped: the provider is believed. Limit the token to the provider's addresses, keep a break-glass local admin or admin token, alert on `user_disable` by `scim:*` |
| E | A deactivated person keeps working | Sessions are refused at the next request on every replica; personal tokens at once on the replica that handled the request and within `runtime_repositories.poll_interval` on the others |
| E | An admin disables a provisioned user and the provider enables them again | **Not** stopped: the client's `active: true` wins. Remove the person at the provider; the user's page says so |
| I | The endpoint tells a caller about users, tokens or passwords | Every route needs the token; answers hold what the client sent, an id and `active`; a `password` attribute is ignored, never stored, logged or returned |
| D | Large or malformed requests | 1 MiB a body, 10 000 members a request, filters bounded in length and depth and fuzzed, the failure budget and request limits of every token endpoint |
| R | Nobody can say who provisioned or removed a person | Every change is an audit event with principal `scim:<client>` |

## Out of scope here

Passwordless local accounts.

## Residual risks the ADR must state

- A local admin is a second way in. Without a second factor (ADR 0120, optional
  unless `required_for` says so) it is weaker than the SSO path where the IdP
  enforces MFA. Mitigation is policy: keep exactly one break-glass local
  admin, long random password, and alert on its use through the audit log.
- Per-client limiting cannot stop a distributed guesser. The per-account
  lockout does, at the cost of letting an attacker lock an account out. The
  break-glass admin therefore locks for a short, growing window, never
  permanently.
