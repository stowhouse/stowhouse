# 0032 Dependency-confusion rules for proxy repositories

Date: 2026-11-26
Status: Accepted. Amended 2026-12-22 by ADR 0070: a refusal on a proxy open
to anonymous reads does not name a closed hosted repository or what it holds.

## Context

Dependency confusion is a public package published under a name an
organisation uses internally, usually with a higher version, so that a
resolver that sees both picks the public one. ADR 0019 closes this inside
a group: a name any hosted member has, or has ever claimed, or that
matches the group's `exclusive` patterns, is never asked of a proxy
member. It does nothing for a client pointed straight at a proxy
repository, which many are (a CI job's `.npmrc`, a `PIP_INDEX_URL`, a
lockfile written before the group existed), and it does nothing for a
typosquat: `acme-tol` beside the internal `acme-tool`.

M4 adds a `dependency-confusion` rule type for proxies (decision M4,
PLAN M4-DC-1). ADR 0024 made rule types registrations with typed
parameter blocks, so the rule is new files plus one store method. Three
facts shape it:

- A proxy judges every version of a listing at once (`EvaluateMany`), and
  a packument holds hundreds of versions. A rule that asked the database
  about the name once per version would cost hundreds of queries per
  `npm install` of one package.
- Hosted claims (`hosted_names`, ADR 0019) record every name an npm or
  PyPI publish has taken, kept through unpublish and delete until an admin
  releases it. They are the authoritative list of internal names: a name
  that is claimed but has nothing published is exactly the case the
  "Keep unpublished and reserved names internal" change fixed for groups,
  and must count here too.
- Registries treat different spellings as one name: PyPI by PEP 503
  (`Acme_Lib`, `acme.lib` and `acme-lib` are one project), crates.io
  case-insensitively with `-` and `_` alike. npm names are case-sensitive
  for old packages and carry their scope; Go module paths are
  case-sensitive.

## Decision

- **Shape.** A rule of type `dependency-confusion` with a
  `dependency_confusion:` block:
  - `internal_names`: name patterns in the token path pattern syntax
    (`config.MatchPathPattern`: '/'-separated segments, `*` and `?` in a
    segment, `**` for any number of segments) that the proxy never
    serves, published internally or not: `@acme/*`, `acme-*`.
  - `hosted_claims: true`: refuse a name that any hosted repository of
    the proxy's format has claimed.
  - `similar_to_internal`: `hold` (the default), `deny` or `off`, for a
    name one edit from an internal name (below).
  - `allow_similar`: name patterns exempt from `similar_to_internal`,
    for public packages that merely resemble an internal name.

  Validation requires the block and at least one of `internal_names` and
  `hosted_claims`, checks every pattern, refuses an explicit `hold` or
  `deny` with nothing to compare against (no claims and no literal
  internal name), and refuses `allow_similar` with similarity off.
- **Proxy repositories only.** A hosted repository holds the names the
  rule protects and would refuse its own packages, and a group has no
  policy of its own (ADR 0019). So a repository other than a proxy that
  names such a rule fails validation, at its `policy` entry, from the
  file and at runtime alike. This needed one generic addition to
  `config.RuleType`, `CheckRepository`, called for every repository whose
  policy names a rule of the type; the M4 slices may use it the same way
  (for example a rule that only makes sense on hosted repositories).
- **Names compare normalized per ecosystem.** The name the client asked
  for and every claimed name are folded to one form per format, and
  patterns match that form:

  | Format | Name folded to | Patterns |
  |---|---|---|
  | pypi | PEP 503: lowercase, every run of `-`, `_`, `.` one `-` (`osv.NormalizeName`) | validated to be in that form |
  | cargo | lowercase, `_` as `-` (`osv.NormalizeName`; crates.io refuses names differing only so) | validated to be in that form |
  | npm | lowercase, scope included (`@acme/tool`) | folded to lowercase too |
  | go, oci, others | unchanged (Go module paths are case-sensitive; OCI names are lowercase by spec) | as written |

  npm folds case because the registry takes only lowercase new names but
  serves legacy mixed-case ones (`JSONStream`): a case variant of an
  internal name must be that name, denied by `internal_names` and
  `hosted_claims`, not merely held as similar. For PyPI and Cargo
  proxies validation refuses a pattern that could never match (capitals,
  `_`, or for PyPI `.`), as `group.exclusive` does, rather than
  normalizing the pattern behind the operator's back; npm patterns are
  folded because case there is a spelling, not a different name.
- **Order of checks.** `internal_names` first (deny, naming the
  pattern), then the claims (deny, naming the claiming repositories),
  then similarity, then allow. A deny's reason says it is dependency
  confusion, so the 403 and the audit event explain themselves.
- **Hosted claims are one query, cached per ecosystem.** The policy
  engine gets an `Options.Claims` source (`policy.ClaimSource`). The
  server's lists the hosted repositories of the format the router serves
  at that moment (file and runtime) and calls the new store method
  `ListHostedClaimsIn(repos)`, one `SELECT … FROM hosted_names WHERE repo
  = ANY($1)`, which the existing primary key `(repo, name)` serves with
  one index probe per repository. No migration and no new index are
  needed. Each engine keeps the result per ecosystem for 30 seconds
  (`DefaultClaimSetTTL`) as a map from normalized name to claiming
  repositories plus a similarity index. Concurrent evaluations of one
  ecosystem share one load (singleflight by ecosystem), so a cold listing
  does not stampede the database; each waits only as long as its own
  request's context allows, and the load runs detached from any one
  request, bounded at 30 seconds. A listing of any size therefore costs
  at most one query per 30 seconds per proxy; each version is a map
  lookup. A failed load is remembered for 2 seconds, so a sick database
  gets one query per ecosystem per engine in that time rather than one
  per request; meanwhile the rule's `on_error` decides (fail-closed by
  default refuses).
- **A claim made on this replica takes effect at once.** The server's
  metadata store is wrapped so that a successful publish that claims its
  name, and an admin's claim release, move an in-process claim
  generation (`ClaimSource.ClaimGeneration`). A cached claim set loaded
  under an older generation is not reused, so the next evaluation on
  this replica reloads: publishing internal `acme-newtool` and then
  installing it through the proxy on the same replica is refused at
  once. Other replicas do not see the generation move and converge
  within the 30-second claim set lifetime. A group in front of the proxy
  closes that window anyway (ADR 0019), since it asks the hosted members
  directly. A rule with
  `hosted_claims` and no source fails `policy.New` (`ErrNoClaims`), so a
  wiring mistake stops startup instead of allowing everything.
- **Claims change cached decisions through the state token.** The rule's
  `StateToken` is empty when it does not read claims (its answer depends
  only on the name and its configuration). With claims it names what the
  claims say about this one name: `claimed`, `similar=<internal name>` or
  `none`. A new claim of `tool` therefore misses the cached allows of
  `tool` as soon as the claim set reloads, without waiting for
  `decision_cache_ttl`, and does not disturb any other name's cached
  decisions.
- **Similarity is optimal string alignment distance 1.** A name is
  similar to an internal one when, compared in lowercase, one rune is
  inserted, deleted or substituted, or two adjacent runes are swapped
  (`reqeusts`), or it differs only in case. Swaps are included because
  they are the most common typing error and Levenshtein distance counts
  them as two. Internal names are the claimed names (when
  `hosted_claims` is on) and the `internal_names` entries without
  wildcards; a pattern stands for many names and cannot be measured
  against. Internal names under 4 runes are not compared: distance 1
  around `ui` covers most two- and three-letter names a registry has,
  so they would hold unrelated packages rather than catch typosquats.
  Internal names over 256 runes are not compared either (npm's limit is
  214), which bounds the index's memory, and a requested name more than
  one rune longer than the longest internal name costs no lookup at all,
  so a client cannot make a request expensive with a long name. The
  lookup is a symmetric-delete index (each internal name with one rune
  deleted, and the position), O(length of the name) map probes however
  many internal names there are. A fuzz target holds the index to the
  direct definition.
- **What "hold" means.** `hold` answers the existing `Hold` verdict
  (ADR 0003): refused now, pending something other than time. Format
  handlers treat it exactly as `Deny`: the version is left out of
  metadata, its download is 403, a group stops at it. What differs is
  intent, visible wherever the verdict is: the audit event's `decision` and
  the policy metrics' `verdict` label say `hold`, and the reason names the internal name
  it resembles and says it is held until an operator lists it in
  `allow_similar`. A hold has no expiry (`ValidUntil` is zero). It ends
  when an operator decides: adding the name to `allow_similar` (or
  setting `similar_to_internal: off`) changes the rule's parameters and
  so the rule set hash, which misses every cached decision; releasing the
  internal claim changes the name's state token. `deny` is for operators
  who would rather not review: a typosquat is refused with the same
  reason and no expectation of release. Hold is the default because a
  near-miss is evidence, not proof, and the person who can tell is the
  operator who owns the internal name. There is no approval queue: that
  is the manual-approval work M2 left for later, and `allow_similar` is
  the decision record until then.
- **Stages.** The rule applies at the metadata and artifact stages and
  answers the same at both (`StageInvariant`), so a listing's cached
  decision serves the download that follows. It does not judge a publish
  (proxies take none) or a promotion (a promotion goes into a hosted
  repository, where the name is internal by construction).

## Consequences

- A proxy can refuse internal names on its own, without a group in front
  of it: `npm install @acme/tool` against the npm proxy is refused even if
  the `@acme` scope is registered publicly by someone else.
- A name claimed in a hosted repository is refused by every proxy of the
  same format with `hosted_claims`: at once on the replica that took the
  publish, within 30 seconds on the others (the claim set's lifetime),
  and stays refused through unpublish until an
  admin releases the claim.
- Claims of a hosted repository that is not served at the moment (a
  runtime repository whose configuration failed to build) do not count
  until it is served again; such a repository is already reported as
  invalid. A configuration file's hosted repositories are always served.
- Similarity can hold a legitimate public package. The reason says which
  internal name it resembles and how to release it; operators can trial
  the rule with `dry_run: true` and read the would-refuse findings first.
- Each proxy engine with `hosted_claims` holds its ecosystem's claimed
  names in memory, about the names' total length several times over for
  the similarity index; thousands of internal names cost a few MiB.
- Only npm and PyPI publishes claim names (ADR 0019). Go and Cargo
  proxies have no hosted counterpart, so for them only `internal_names`
  and its literal names apply.
- The store gained `ListHostedClaimsIn`; Postgres and the in-memory test
  store pass the same conformance test.

## Amendment: an approval queue for held names (2026-12-16)

`allow_similar` is a poor decision record. Only someone who can edit the
rule can use it, which for a rule in the file means a pull request and a
rollout. It records nothing about who decided or why. Nothing lists the
names that are waiting. Issue #158 adds the manual-approval queue that the
hold section above left for later.

- **The queue is a table of held names.** Migration
  `0025_held_names.sql` adds `held_names`. It has one row per rule,
  ecosystem and normalized name. A row records the proxy that last held
  the name, the internal name it resembles, the reason, and when the name
  was first and last held. Its `decision` is empty while pending, then
  `approved` or `refused`, with the deciding admin, the time and an
  optional note. The row's `version` is the review generation of its last
  decision. One `held_name_generation` row works like
  `robot_token_generation`: every decision moves it in the same
  transaction, and its row lock serialises the deciders. The migration only
  adds things. A replica that runs the previous version ignores both
  tables.
- **A hold puts its name in the queue.** When a dependency-confusion rule
  answers `hold`, it hands the name to the engine's review source
  (`policy.Options.Reviews`). It does not wait for the store. The server's
  source writes the row in the background through a bounded queue, as the
  audit recorder does. A full queue drops the row, and the next evaluation
  of the name that misses the cache holds it again. Each replica writes one
  name at most once a minute. A write upserts the row: it moves
  `last_held_at` and the description, never the decision and never the
  generation. A dry-run hold is queued too, so operators who trial the rule
  can clear the queue before they enforce it. A client cannot fill the
  queue with names it makes up. Only names one edit from an internal name
  are held, and a proxy judges only a listing that its upstream returns.
- **A decision answers in place of the hold.** `approved` allows the name
  for that rule and ecosystem, like an `allow_similar` entry: the reason
  names the admin. `refused` denies it, with a reason that names the admin
  and the internal name. A decision affects only the similarity check. A
  name that matches `internal_names` or a hosted claim is still denied
  whatever was decided, so an approval can never let an internal name
  through. A decision can be changed in either direction. Nothing puts a
  name back to pending: to look at a name again, refuse it.
- **Decisions reach every replica within the poll interval.** Each replica
  keeps the decided rows in memory. Every poll interval
  (`runtime_repositories.poll_interval`, else 5 seconds, as for robot
  tokens) it reads the generation, one single-row query, and reloads the
  rows only when the generation has moved. The replica that takes the
  decision applies it at once. Evaluation never queries the store.
- **Decisions change cached decisions through the state token.** With
  similarity on, the rule's state token is the claims token followed by
  the decision for this name, when the name is similar (`similar=<internal
  name>;approved`). The token is no longer empty for a rule that compares
  similarity without claims, so a rule's cached decisions miss once on
  upgrade. A decision then misses exactly the cached decisions of its own
  name, on each replica once that replica has the decision.
- **Rule names identify decisions.** A row is keyed by rule name. A rule
  that is deleted and created again under the same name gets its earlier
  decisions back. A rule under a new name starts with an empty queue.
- **Admin API (additive, ADR 0046).** `GET /api/v1/held-names` pages the
  queue newest first with an opaque `next_before` cursor. Its filters are
  `state` (`pending`, the default, then `approved`, `refused` or `all`) and
  `rule`. `GET /api/v1/held-names/{id}` reads one row. `POST
  /api/v1/held-names/{id}/approve` and `.../refuse` decide, and take an
  optional JSON body `{"note": "..."}`. A row is identified by its numeric
  ID, because a name can contain `/` and a rule can apply to two
  ecosystems. A decision needs no `If-Match`. It is an action, like a
  restore. A repeat of the decision that is already stored answers 200,
  writes nothing and audits nothing, so a retry is safe. Deciding needs the
  admin role. A viewer, by session or `viewer` token, gets 403
  `forbidden`. The new authorization action is `ActionReviewNames`.
- **Audited.** Each decision is an audit event (`held_name_approve`,
  `held_name_refuse`) on the name's coordinates. The event's repository is
  the proxy that last held the name, its rule is the rule, its principal
  is the admin, and its reason gives the decision, the internal name and
  the note. Holds stay audited as before, as decisions with verdict `hold`
  that name the rule.
- **Web UI (ADR 0015).** The page *Held names* (`/ui/held-names`) lists
  the queue with a state filter. Admins get Approve and Refuse forms, plain
  POST forms with the CSRF token and no JavaScript.
- **Bundles do not carry the queue.** A target's proxies hold names and
  have them reviewed themselves. Both tables are listed in
  `bundle.NeverCarried`.

`allow_similar` stays. It is the right tool for a pattern of names, and for
a decision that should be in the configuration file under review.
