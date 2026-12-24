# 0083 Token rotation and maximum lifetime

Date: 2026-12-23
Status: Accepted. Amends ADR 0020: a robot token can be given a new secret in
place, and an administrator can cap how long robot tokens live. Issue #364.

## Context

Replacing the secret of a robot token took a new token under a new name,
because a revoked name is never reused (ADR 0020). Everything that refers to
the name, dashboards and audit queries among it, had to follow, and clients
had to move at one moment or two tokens had to be managed by hand. So tokens
were not rotated. Nothing made anyone do it either: a token created through
the API without an expiry lives for ever, and no setting forbids that.

## Decision

### Rotation

1. **`POST /api/v1/tokens/{name}/rotate` replaces the secret and nothing
   else.** Name, owner, repositories, scopes, grants, paths and creator stay,
   so no check of rights is made again, and none is needed: what a personal
   token may do is still capped at every use by what its owner may do (ADRs
   0062 and 0063). The new secret is in the answer, once. The store gets its
   SHA-256, and logs and the audit log get neither.
2. **The old secret works on for an overlap**: 24 hours by default, enough for
   nightly jobs and a working day, and 7 days at most, so that a rotation
   cannot be a way to have two secrets for good. `0` ends it at once, for a
   leaked one. The bounds are constants; nobody has asked for keys. The old
   secret never outlives the expiry it had, nor the token's new one.
3. **At most two secrets of a token work.** A rotation during the overlap of
   another is refused (409): it would end a secret that clients were promised.
   With an overlap of `0` it is allowed and ends both earlier ones. That is
   also the way out when the new secret was lost, or the old one turns out to
   have leaked.
4. **Revoke and expiry belong to the token, not to a secret.** They are in the
   token's row and end both secrets, on the replica that revokes at once and
   elsewhere within the poll interval, as before. A revoked or expired token
   cannot be rotated.
5. **Who may.** A service token: whoever may create one, which is an admin,
   and an admin's service token for itself too, since it can create any other.
   A personal token: only its owner, in a signed-in session.
   - *Not an admin*, who would then hold a secret whose use is recorded as
     another person's. An admin revokes it.
   - *Not the token itself.* Whoever steals one could renew it, and lock the
     owner's clients out. ADR 0063 forbids it to create tokens for the same
     reason.
   - A token that the caller may not see is missing (404), as elsewhere.
   - A session that has less than its user's current role is refused, as it
     would be handed more than it has.
6. **Of concurrent rotations one wins.** The write names the digest it
   replaces, and is refused (409) if that is no longer the token's. In the web
   UI the form also names the last rotation, so posting it twice, or reloading
   the answer, rotates once.
7. **The expiry starts again**, with the lifetime the token was last given,
   counted from now. Otherwise a rotation would leave a token that is about to
   end, or need its expiry named every time. The caller may name another. In
   either case the maximum below holds, so rotating does not get round it; it
   can go on for ever, but each time with a new secret, which is its purpose.

### How a secret is looked up

8. `robot_tokens` gains `rotated_at`, `previous_sha256` and
   `previous_expires_at` (migration `token_rotation`). `sha256` is always the
   newest digest. In a replica's memory the token has one entry per working
   secret, so a request costs one lookup in one map and one constant-time
   comparison, as before, and no query. The end of an overlap needs no poll:
   the entry carries its own expiry. A secret ended at once is never loaded,
   so that does not depend on a clock.

### Lifetime

9. **`auth.max_token_lifetime`** caps how long a robot token may live from its
   creation or last rotation. A request for longer, or for none
   (`"expires_in": "never"`), is refused rather than shortened, so that nobody
   finds out when it ends. **`auth.default_token_lifetime`** is what a token
   gets when none is asked for; without it that is the maximum. Both are off
   by default and at least `1h`, so that a typo in the unit is refused.
10. **It holds on every route**, because it is applied where tokens are made:
    the API, the web UI and `npm login`, whose tokens keep their 90 days
    unless the default or the maximum says otherwise. Admins and their tokens
    are not exempt: theirs are the most worth stealing. Not covered are
    configuration tokens, which have no expiry and are written by whoever sets
    the maximum, and platform tokens, which have a limit of their own (ADR
    0023). Exchanged tokens live for an hour at most. Bootstrap creates a
    user, not a token.
11. **Tokens that exist keep working.** Refusing them, or capping them at use,
    would stop running CI the moment the key is set. They are reported
    instead: in the log, in the API (`exceeds_max_lifetime`) and on the token
    pages. Rotating one brings it within. A cap at use, and expiry with an
    idle owner, are issue #325.
12. **The clock is the replica's**, as for every expiry so far. A clock that is
    behind lets a secret live longer by as much.

### Rolling upgrade

13. A replica of the previous release reads `sha256` only. From its next poll
    after a rotation it accepts the new secret and refuses the old one,
    whatever the overlap. It never accepts an old secret for longer than the
    poll interval, but clients that still have it are refused there. So the
    rollout is finished first. The reverse, keeping the old digest in
    `sha256`, would have made such a replica accept a leaked secret and refuse
    the new one. Its revoke ends both secrets. Tests run its statements
    against the migrated schema.
14. The two keys are set after the rollout, since a previous release refuses a
    file with keys it does not know.

## Consequences

- A restore from a backup undoes rotations: old secrets work again, and new
  ones do not. The restore procedure says so.
- `last_used_at` is the token's, not a secret's, so stowhouse does not tell
  whether every client has moved before the overlap ends.
- A token rotated without an answer reaching the caller (a broken connection)
  has a secret nobody knows. The old one works until the overlap ends, and
  another rotation with `0` puts it right. With an overlap of `0` the first
  time, clients are out until then.
- `expires_in: "never"` is new, as a request that says nothing may now mean
  something else.

## Alternatives

- **A new row per secret.** It allows any number of secrets, with a last use
  each, but revoking would have to end several rows, and a previous release
  would show and count each as a token.
- **Let a name be reused after a revoke.** The audit log's principal would no
  longer name one token.
- **Shorten a request that is too long.** It answers 201 to something else
  than was asked, and the pipeline fails on the day it ends.
- **End the older secret when rotating during an overlap.** Two rotations in a
  row, a retry for one, would cut off every client.
