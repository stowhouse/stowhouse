# 0013 Repository dry-run for dogfooding

Date: 2026-11-22
Status: Accepted

## Context

M2 is dogfooding: stowhouse starts serving a real cluster beside the
proxy it replaces. Turning policy on the day traffic moves would break
installs nobody has looked at yet (a build pinned to a version under the
minimum age, a fail-closed rule while the OSV feed is still syncing). M1
already had `dry_run` per rule, but a repository mixes several rules and
the question an operator asks is per repository: "what would this one
refuse if it enforced?"

## Decision

- A repository's effective dry-run is its own `dry_run` when set,
  otherwise `policy.dry_run` (default false). In dry-run every rule is
  evaluated as if its own `dry_run` were true, and nothing is refused,
  including by a `fail-closed` rule that cannot decide.
- Every would-refuse is visible where the operator already looks: an audit
  `decision` line with `"decision":"allow"` and `"dry_run":true` naming the
  rules, `stowhouse_policy_decisions_total{dry_run="true"}`, the
  `stowhouse_policy_dry_run{repo}` gauge, a startup WARN, and a
  `Stowhouse-Policy: dry-run would-refuse ...` response header.
- The setting is part of the decision cache key, so switching a repository
  to enforcing takes effect on the next request on every replica, without
  waiting out cached decisions.
- Readiness ignores repositories in dry-run (an unsynced feed cannot
  refuse anything there).

## Consequences

- Moving traffic and enforcing policy are separate steps: an operator
  moves a cluster to stowhouse in dry-run, reviews the would-refuse lines,
  fixes or accepts each one, then flips the repository to enforcing.
- A repository in dry-run protects nothing. The gauge and the startup WARN
  exist so that one left in dry-run by mistake is noticed: alert on
  `stowhouse_policy_dry_run == 1` once dogfooding is meant to be over.
