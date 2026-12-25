# 0062 Users: local and SSO accounts, token ownership

Date: 2026-12-21
Status: Accepted (issue #325); amended 2026-12-22 (marked in place) and
by [0071](0071-user-management.md) (create, role change, reset and delete; the last admin stays),
[0120](0120-local-mfa.md) (a second factor for local users) and
[0122](0122-sessions-and-password-expiry.md) (an optional expiry of passwords, off by default).
Amends ADR 0016 (sessions) and ADR 0020 (robot tokens). Leaves ADR 0023 (workload identity federation) unchanged.

## Context

A person has no record in stowhouse. A web UI sign-in is an OIDC session
keyed by the IdP's `sub`, with a role fixed at sign-in (ADR 0016). A machine
is a token with no owner (ADR 0020: `robot_tokens.created_by` is a label). So:

- With the IdP down or misconfigured, nobody can sign in or mint a token.
- A token does not belong to a person. Nothing revokes a leaver's tokens.
- An install with no OIDC has no admin.
- Audit rows name a token, not who stood behind it.

The threat model is `docs/threat-model-users.md`.

## Decision

**Three kinds of identity.**

1. **Local user**: username, argon2id password hash and a role, stored in
   Postgres. Meant for one break-glass admin and for installs with no IdP.
2. **SSO user**: the existing OIDC sign-in, now written to a user row on
   first sign-in, keyed by `(issuer, subject)`. The role is recomputed from
   claims at every sign-in. Email and name are display only and never link
   accounts. A person with no matching role gets no row.
3. **Workload identity federation**: unchanged. No new column, no new check
   on its path. A federated principal has no user.

**Tokens.** `robot_tokens` gains a nullable `owner_user_id`. A token with an
owner is a personal or user-minted token; a token with none is a service
token. Config-file tokens stay as they are and read as service tokens. A
personal token's scopes are capped by its owner's role at creation and again
at use. Audit rows keep the token name as the principal and add the owner.

**Migration.** Additive only (the rule in migration 0007): new tables and one
nullable column; a previous-release replica never reads them and its inserts
leave the column NULL. `created_by` is kept.

**Password storage.** argon2id, PHC string format
(`$argon2id$v=19$m=19456,t=2,p=1$salt$hash`), parameters in the string so
they can be raised later and old hashes rehashed on sign-in. Defaults are the
OWASP minimum, `m=19456` (19 MiB), `t=2`, `p=1`. Minimum password length 12, no
composition rules, a maximum of 1024 bytes (NIST SP 800-63B).

*Measured on this Mac (18 cores; each row in its own process, peak RSS from
`getrusage`):*

| Parameters | 1 hash | 8 at once, 18 CPUs | 8 at once, 1 CPU | Peak RSS, 8 at once |
|---|---|---|---|---|
| m=19 MiB t=2 p=1 | 25 ms | 24 ms | 126 ms | 159 MiB |
| m=45 MiB t=1 p=1 | 20 ms | 31 ms | 157 ms | 367 MiB |
| m=64 MiB t=3 p=4 (RFC 9106 second choice) | 24 ms | 67 ms | 707 ms | 520 MiB |

Memory grows linearly with concurrent hashes, and the pod limit is 1Gi with a
256 MiB group-merge budget. Eight concurrent RFC 9106 hashes would take half
the limit. So the parameters matter less than a **cap on concurrent hashes**.
A semaphore of 2 (configurable), with a short queue deadline and then 503,
bounds the cost at about 40 MiB with the OWASP minimum. A stored hash is
checked at the memory it declares, so the parser also refuses `m` above
64 MiB: the worst case is then 2 x 64 MiB, never more, whatever a corrupt row
says. (An earlier draft allowed 256 MiB and so did not bound the cost; the
review caught it.) On one CPU the single-hash time did not rise (21 ms). The
chart sets a CPU request of 100m and no CPU limit, so the pod is not throttled
to 100m; the real latency on the pod is not measured here and is a handoff
check. These numbers are from a laptop.

**Sign-in.** `POST /ui/auth/local` takes username and password, and
`POST /ui/auth/password` changes a password (*amended 2026-12-22:* this said
`/ui/login`; these are the paths released in v0.10.0). One response for
an unknown user and a wrong password; an unknown user costs the same hash as a
wrong password (`VerifyUnknown`), and an over-long password costs neither, on
both paths. The timing match holds only while stored hashes are at the
Hasher's parameters, so every successful sign-in applies a rehash. The login
endpoint gets **its own** failure limiter instance, never the token or
federation one: a shared address (an office NAT, CI egress) guessing
passwords must not drain the budget that federated exchanges and token pulls
use. The per-client budget is charged before a hash slot is taken, so a few
clients cannot hold the slots and turn the break-glass path into 503. A
per-account lockout window (short, growing) applies on top; a locked account
still hashes, and an unknown username gets the same simulated lockout, so
locked is not faster than unknown. *Amended 2026-12-22:* there is no simulated
lockout. Locked, disabled, unknown and wrong-password sign-ins already got
one status and body at the cost of one hash, so no client could see a
lockout, real or simulated. What it could see was the write that counts a
failure, which only an enabled, unlocked user causes: up to five or so
slower answers and then a fast one. Every refusal is now answered 250 ms
after its hash is done, with that write inside the 250 ms. This keeps no state
about names an attacker chooses and is the same on every replica. The write
no longer ends with the request, so hanging up does not avoid the count, and
one that fails is logged and answered as any refusal. What remains visible: a
write slower than 250 ms, and a stored hash that costs more than the
default (a bootstrap value may), which takes longer to check. The existing CSRF and Origin checks apply.
The session ID is replaced at sign-in and at password change; a password
change ends the user's other sessions; a session of a user who must change the
password may do nothing else. A disabled user cannot sign in, and a disable
deletes that user's sessions, by `sessions.user_id`, in the same transaction.
*Amended 2026-12-22:* a session's user row is read on every request, not on
the once-a-minute `LastSeen` write as the threat model first said. A
must-change flag has to hold from the first request, and a session that a
sign-in racing the disable creates just after the delete has to be refused at
once, not up to a minute later. The cost is one primary-key lookup per
session request, next to the session lookup already made; token requests to
the registries do not make it. `LastSeen` is still written at most once a
minute, since that is a write.
Logs name a failed attempt by client and by a hash of the username, never the
username as typed (people paste passwords into that box).

**Principals.** A local user's audit principal is `local:<username>`
(usernames cannot contain `:`). An SSO user keeps the bare IdP subject, and
tokens keep their names, so no existing row changes meaning. The SSO issuer is
compared exactly as configured: a trailing-slash change is a new issuer and so
new users, which an upgrade note must say.

**Bootstrap.** The first local admin is created from an env var holding an
argon2id hash of a secret the operator chose (`STOWHOUSE_BOOTSTRAP_ADMIN`:
`username:<PHC hash>`). It works only while no local admin exists, and at most
once per value: the SHA-256 of the value goes into `bootstrap_used`, so
disabling the break-glass admin and restarting does not bring it back with a
password already shared. A changed value is a new bootstrap. The value sits in
a Secret, so it can be guessed at offline: the parser requires at least the
default cost and the docs say to use a long random password. It is audited. There is no "create the first admin" page. A one-time token
printed at startup was rejected: it puts a usable secret in the log, which the
audit and Alloy pipelines ship elsewhere. This is reasoning about where
secrets travel; it was not measured. The verification and single-use rules are
covered by tests in `internal/users`.

**Recovery.** No email reset. An admin sets a one-time password that must be
changed at the next sign-in (audited as an admin acting on that user), or a
new bootstrap value is supplied. A locked break-glass admin needs a way
around the lockout that does not go through the endpoint under attack: a
`stowhouse admin unlock` command run with `kubectl exec`, in a later slice.
*Amended 2026-12-22:* shipped; see docs/operations.md, "Unlocking a local
user". *Amended 2026-12-23:* the one-time password shipped too, and unlock is
also in the admin API and the UI (ADR 0071).

**Enabling a disabled user.** *Added 2026-12-22:* the decision had no way
back from a disable. An admin enables a user with `POST
/api/v1/users/{id}/enable`, audited as `user_enable`. It gives back sign-in
only: sessions stay ended (one that a sign-in racing the disable left behind
is deleted), revoked tokens stay revoked, and an SSO role is still computed
at the next sign-in. A lockout is left as it is: it ends by itself within
minutes, clearing it is `admin unlock`, and an enable that also reset the
guess counter would do two things under one audit row.

**Leavers.** An SSO user's role is recomputed only when they sign in, and a
leaver never does. So: a sign-in that matches no role **disables** the
existing row, not just refuses a new one; personal tokens expire after N days
with no owner sign-in (default for the owner to set, recommended 30), and the
"capped by role at use" check reads that row. Anything stronger needs SCIM,
which is out of scope, and this ADR says so rather than imply otherwise.
*Amended 2026-12-25:* SCIM is ADR 0141. A user that a SCIM client provisioned
is not disabled by a sign-in that matches no role, only refused: the identity
provider says whether they are active.
*Amended 2026-12-22:* Entra group overage (`_claim_names` names the groups
claim) is not "matches no role": the role is unknown, so the sign-in is
refused and the row left alone. v0.10.0 disabled such a person. A token
without the claim at all still disables, because Entra and others omit an
empty claim, so for a leaver it is the usual sign. The cost: a mistyped
`groups_claim` disables whoever signs in until it is fixed.
*Amended 2026-12-22, decided by the owner:* that disable also **revokes the
person's tokens**, as an admin's does by default (decision 2), and both are
audited with principal `system`. It revokes the tokens of a user who was
already disabled too, even ones an admin kept: having no role is the stronger
sign. A revoke cannot be undone, so the mistyped `groups_claim` above also
costs whoever signs in their tokens.

**Amendment, 2026-12-22: both checks at use are implemented** (#325; the
operator's view is in `docs/operations.md`, "Personal tokens").

- *Cap.* `auth.PersonalTokenScope` is the one rule, for minting and for use.
  Scopes over the cap are dropped, never replaced, so the token still
  authenticates and gets 403 for what its owner may no longer do.
- *Owner activity.* `auth.personal_token_owner_idle_timeout`, off by default
  because tokens minted in the UI for CI are owned since v0.10.0, and 30 days
  recommended. The clock starts at the last sign-in, or at the user's
  creation for one who never signed in. It is compared at each use, so it
  needs no job and writes nothing; a sign-in restores the token. The key is
  under `auth`, not `ui.local_users`, as it covers SSO owners.
- *Propagation.* A replica that holds a personal token reads the owners of
  the unrevoked tokens in each poll, one more small query, and rebuilds its
  set when one changed. The alternative, bumping the token generation at
  each sign-in, was rejected: a previous-release replica would not bump it
  during a rolling upgrade, and sign-ins would contend for that row.
- *Disabled owners.* A disable alone refuses no token: those the admin kept
  (`revoke_tokens: false`) keep working under the same two checks, so with
  the timeout on they stop too, as a disabled owner cannot sign in. A sign-in
  with no matching role revokes them (see "Leavers").

## Decisions for the owner

These were product choices no experiment settles. The owner answered them on
2026-12-21.

1. Can one person be both a local and an SSO user? **No linking.** Two
   separate users, and the admin can disable either.
2. Does disabling a user revoke the tokens they own? **Yes by default**, with
   a per-disable "keep tokens" option (`revoke_tokens: false`).
3. Same email on a local and an SSO user. **Never linked, never merged**,
   shown side by side in the user list.
4. Roles beyond admin and viewer. **Per-repository roles are wanted.** They
   are not part of this change. The two roles stay until a separate design
   (follow-up issue) settles how a role binds to a repository.
5. Local MFA. **Deferred.** A follow-up (TOTP, then WebAuthn); until then the
   local admin is a documented break-glass account, one only. *(TOTP and recovery
   codes: ADR 0120. WebAuthn is still to come.)*

## Consequences

- A local admin is a second way in, weaker than SSO with MFA. Keep exactly
  one, with a long random password, and alert on its use in the audit log.
- Per-account lockout lets an attacker lock the break-glass admin out for a
  short window. That is the cost of stopping distributed guessing.
- A previous-release replica ignores users entirely; during a rolling upgrade
  it keeps authenticating by OIDC session and token as today. Tokens it mints
  have no owner, so a disable never revokes them: finish the rollout before
  relying on revoke-all.
- The schema change is two new tables (`users`, `bootstrap_used`) and two
  nullable columns (`robot_tokens.owner_user_id`, `sessions.user_id`). Adding
  a nullable column with no default never rewrites the table. But
  `ADD COLUMN ... REFERENCES` takes ACCESS EXCLUSIVE on the altered table (it
  blocks every token lookup and sign-in until commit) and a weaker lock on
  `users`, then validates. The migration sets `lock_timeout` to 5 s so it
  fails fast instead of queueing; the migration test below must be run in CI
  against a real Postgres, which was not available here.
- Implementation slices, in order: user store and password hashing
  (`internal/users`); local sign-in and bootstrap; SSO mapping; token
  ownership and revoke-all; audit owner attribute; admin API and UI.

## Verification

Federation e2e and audit golden tests pass unchanged. (Federation shares no
code with this change except the failure limiter type, and the login endpoint
takes its own instance of it.) New: golden tests for
`/api/v1/me` for session, token and federated callers; a forward migration
test from a v0.9.2-shaped database that proves old tokens still work as
service tokens; a timing test on sign-in; a fuzz target on the password and
bootstrap parsers.

## Amendment: the owner in the audit log's rows (2026-12-22)

The owner was only in the audit log line. Migration 0042 adds a nullable
`audit_log.owner_user_id`, every row is written with it, and the audit API
shows it as `owner` (contract 1.28.0), absent without one. It is no foreign
key and has no index or CHECK: the log is a record of what was so, a check
would cost every owned row a lookup and could fail a whole batch, and
`audit_log` may be too large to scan. A previous-release replica leaves the
column NULL. Promotions, which the first slices missed, now carry the owner
in the line and the row. Replication does not: a target's puller has no
caller, and the source's user ids are not the target's. Garbage collection
and retention runs that an owned token starts carry the owner too, although
they run in the background.
