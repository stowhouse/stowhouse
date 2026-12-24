# 0052 Policy approvals

Date: 2026-12-17
Status: Accepted; amended 2026-12-19 (runtime store, admin API, web UI and audit events, issue #273) and by
[0101](0101-vulnerability-waivers-and-vex.md) (an approval may name an advisory instead of rules: a waiver)

## Context

Policy runs in the request path (ADR 0003): a version a rule refuses is
dropped from metadata and its artifact answers 403. For a resolver that
is enough, since it picks another version. For a lockfile install it is
not. On 2026-12-17 a managed installer's `npm ci` failed with `403 ...
refused by stowhouse policy rule min-age` for a version published six
days earlier: the lockfile pins the version, so the filtered packument
cannot help.

Until now the only ways through were repository dry-run (ADR 0013), which
stops every rule refusing anything, or removing the rule. The licence
rule has `exceptions` and the dependency-confusion rule `allow_similar`
(ADR 0031, ADR 0032), but each is a parameter of one rule type, changes
the rule set hash and so re-evaluates every cached decision, and has no
expiry. min-age, the rule that most often needs an exception, has none.

This is the first way to serve a version a rule refuses without dry-run,
so it is decided here rather than added to one rule type.

## Decision

1. **An approval is data beside the rules, not a rule parameter.** It
   has an ID, a repository (or `*`), an optional ecosystem, a package
   name pattern (`MatchPathPattern`, as licence `exceptions`), optional
   exact versions, the names of the rules it bypasses, a reason and an
   expiry. Reason and expiry are required: an approval that cannot say
   why, or that never ends, is a rule change and belongs in the rules.
2. **The engine applies it, not the rule.** A rule is evaluated as
   before. When its outcome refuses (Deny or Hold, including a
   fail-closed error) and an approval covers the version and names the
   rule, the rule's effective verdict becomes Allow, as for a dry-run
   rule: `RuleResult.Outcome` keeps what the rule concluded,
   `RuleResult.Approval` names the approval, and the reason reads
   `approved by <id> (<reason>) until <expiry>; rule <name> would deny:
   <rule's reason>`. That reason is what the audit log and a cached
   decision record. No rule type needs code for approvals.
3. **A name approval bypasses only rules that judge time or trust.** A
   rule type declares `NameApprovable` (min-age today; first-seen, #149,
   when it exists). An approval without versions bypasses only such
   rules. Every other rule, osv-malicious above all, yields only to an
   approval that lists the exact version: approving `@acme/*` past
   min-age must not serve a release of it that OSV later flags.
4. **Approvals apply to serving only**: the metadata and artifact stages
   and the per-file upload-time check. A publish or a promotion is a
   write into a repository and is judged without them. A dry-run rule
   refuses nothing, so approvals do not touch its findings.
5. **Cached decisions are keyed by the approvals that cover them.** The
   decision cache key (ADR 0024) gains a token: a hash of the live
   approvals that cover the version and name a rule of the repository
   they may bypass. Adding, changing, revoking or expiring an approval
   changes the key of exactly the versions it covers, on every replica
   that sees the new set, with no invalidation message and no deletion;
   the old entries expire as usual. A version no approval covers keeps
   the key it had, so nothing is re-evaluated on upgrade. An allow made
   under an approval expires no later than the approval.
6. **The engine reads approvals from an `ApprovalSource`** that answers
   from memory on every evaluation. Approvals in the YAML configuration
   (`policy.approvals`) are one source. The runtime source follows the
   held names queue (ADR 0032 as amended, ADR 0017): rows in the
   metadata store, an in-memory copy per replica refreshed on a short
   interval and at once on the replica that wrote, served through the
   admin API and the web UI beside held names, every add, change and
   revoke audited with its principal. An invalid approval from any
   source is ignored, never widened.
7. `rules` and `repository` in a YAML approval are not checked against
   the configured names, since both may be defined at runtime (ADR 0014,
   ADR 0017). A name nothing has matches nothing.

## Consequences

- A refused, pinned version can be let through for one package and one
  rule, with a recorded reason and an end date, instead of turning a
  rule off for a repository.
- Each evaluation reads the approval list before the cache lookup and
  matches it against the version: linear in the number of approvals,
  per version of a listing. This is fine for tens or hundreds; a larger
  set needs an index by name.
- With only the YAML source, an approval takes a configuration change
  and a restart of every replica. The exit criterion "within a minute on
  every replica" needs the runtime source of decision 6, which is not
  built yet; neither are the audit events for add, change, expiry and
  revoke. Until then the audit trail of an approval is the decision
  reason of each version served under it, and the configuration's own
  history.
- An approval listing an exact version can serve a version OSV flags as
  malicious. That is deliberate (a false positive must be overridable)
  and is why the reason and the expiry are required.
- The runtime store needs a migration; it should extend or sit beside
  `0025_held_names.sql`.

## Amendment (2026-12-19): the runtime source (issue #273)

Decision 6's runtime source is built. What the Consequences above call
not built yet (the runtime source, the audit events, the exit criterion
"within a minute on every replica") is delivered by this amendment, and
the last consequence is settled: the store sits beside
`0025_held_names.sql`, in a migration of its own.

1. **Store.** `policy_approvals` has one row per runtime approval, keyed
   by the operator-chosen `id`, with who added, last changed and revoked
   it; `policy_approval_generation` is the single row every add, change
   and revocation bumps in the same transaction. A row is never deleted:
   revoking sets `revoked_at`, and an `id` is never used again, also not
   one of the configuration file at the time of the add. A decision
   reason and an audit event name an approval by its `id` alone, so a
   reused `id` would make old records point at a different exception.
   A revoked approval cannot be changed; an expired one can (extending
   it is a change).
2. **Replicas.** Each replica holds the configuration's approvals
   followed by the live runtime ones in memory, as one immutable slice
   the engines read. It polls the generation row and reloads only when it
   moved; the replica that took a write applies it at once. The poll
   interval is `runtime_repositories.poll_interval`, capped at 30
   seconds: that key has no upper bound, and the exit criterion is a
   minute. An expiry needs no load, since the engine compares each
   approval's expiry with the clock.
3. **Admin API and web UI.** `GET` and `POST /api/v1/approvals`, `GET`
   and `PUT /api/v1/approvals/{id}`, `POST /api/v1/approvals/{id}/revoke`
   (ADR 0046: additive, a minor version). Reading is for every identified
   caller, writing for admins. A write validates as the file's approvals
   do, and its expiry must be in the future. There is no `If-Match`, as
   for held names: an approval is small, each write is audited with its
   principal, and an equal write changes nothing. The web UI lists them
   on a tab beside the held names queue, with the file's approvals
   read-only below.
4. **Audit events**: `approval_add`, `approval_change` and
   `approval_revoke`, with the admin as the principal, the coordinates
   `approval:<id>`, the approval's repository, the rules it bypasses and
   a reason saying what it covers, why and until when. An expiry is
   `approval_expire`. Nobody performs an expiry, so its principal is
   `system` and its reason names who last wrote the approval. So that it
   is audited once and not once per replica, the store records it
   (`expired_at`) in one `UPDATE` that returns each expiry to a single
   caller; a replica asks at start, when its set changed, and when an
   approval it holds passed its expiry. The generation does not move. A
   change clears the record, so an extended approval's next expiry is
   audited again.
5. **Rendered listings.** The Maven `maven-metadata.xml` cache (30
   seconds) and the rpm filtered `primary` cache (10 minutes) were keyed
   by the rule set hash alone, so they showed an approval's effect only
   when they expired. `Engine.ApprovalState` is a token of the live
   approvals that could change an answer for a package (Maven) or for
   the repository (rpm, whose listing holds every package); it is part
   of both keys, so a listing follows an add, a change, a revocation and
   an expiry as the decisions do (decision 5).
6. **Versions per ecosystem.** An approval's `versions` are compared as
   written, except for PyPI: every PEP 440 spelling of a release is one
   version there (`1.0.post1`, `1.0-1`, `1.0.0.post1`), to pip and to the
   index, and a hosted PyPI repository keys a release the same way. A
   version that is not PEP 440 matches only as written. No other
   ecosystem is normalised: Maven's `1.0` and `1.0.0` compare equal in
   its version order but are different artifacts, and npm, Cargo and Go
   registries serve canonical versions only, so normalising there could
   only widen an approval. This supersedes "compared as written" for
   PyPI alone.
7. **One cache query per listing.** A listing whose versions are approved
   one by one has a decision cache key per version (decision 5), which
   cost one `GetDecisions` query per key. `GetDecisionsKeyed` reads any
   number of (version, key) pairs in one statement; a listing with one
   key, the usual case, uses `GetDecisions` as before.
8. **First-seen (#149)** did not become a rule type. It is a mode of
   `min-age` (ADR 0011 as amended): the rule counts from the later of
   the publish time and the first sight of the version. `min-age` is
   `NameApprovable`, so a name approval already bypasses a refusal
   counted from first sight, and the rule still records the first sight
   of an approved version. No second `NameApprovable` type exists.
9. **Bundles** (ADR 0039) do not carry runtime approvals: each is a
   dated exception an admin of one installation granted for its rules
   and repositories.

Still true: matching is linear in the number of live approvals per
version. Revoked and expired runtime approvals are not loaded, so the
set the engines read stays the live one.
