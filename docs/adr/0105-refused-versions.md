# 0105 Refused versions, and the approval for one of them

Date: 2026-12-24
Status: Accepted. Issue #389.

## Context

A developer whose install is refused asks an admin for an exception. The admin
finds the refusal in the audit log, one row for each time it happened, works
out which rule to name, and types repository, package, version and rule into
the approval form ([ADR 0052](0052-policy-approvals.md)). Nothing shows what is refused most, or where an
exception would be worth it. Three things make a naive answer wrong:

- A package's listing leaves refused versions out, and records a decision for
  each. A client that listed a package asked for none of them.
- A recorded refusal is about the past. The version may have come of age, or
  the rule may have changed.
- An audit row names the one rule that decided. Others may refuse the version
  too, and an approval that does not name them changes nothing.

## Decision

1. **The view adds up the audit log.** `GET /api/v1/refused` and `/ui/refused`
   group the `deny` and `hold` decisions by repository and version: how often,
   by which rules, first and last, and the last reason. There is no table of
   its own to keep in step, and nothing is added to a request.

2. **A decision records what was asked for.** `audit_log.listed` (migration
   0060) is true for a version judged as one of a listing and false for one a
   client named. NULL is "not recorded": rows from before, and those of a
   replica of the previous release. The view counts the three apart, and shows
   by default only versions that somebody asked for. The engine marks what
   `EvaluateMany` judges as listed; a handler that judges a document about one
   version with it (a gemspec, a mirror's `<version>.json`) says otherwise, and
   so does Go's `@latest`, whose client named no version. Names that a proxy's
   `upstream.include` and `exclude` refuse are left out unless one asks for the
   rule `upstream:patterns`: no approval helps with them, and a reader can make
   up as many as they like.

3. **The query is bounded, whatever the log's size.** It reads the last seven
   days unless told otherwise, and never more than the 500,000 newest events,
   by the primary key or the index on the time. When that cuts the window
   short the answer says so, and from when on it counted. There is no new
   index: one on refusals would cost every insert, and building it blocks the
   inserts of a large log. A page's cursor holds the newest event of the first
   page, so a refusal that arrives meanwhile moves nothing between pages.

4. **A row does not say whether the version is still refused.** Its detail
   does: `GET /api/v1/refused/{id}` evaluates that one version, with the
   service of [ADR 0091](0091-policy-evaluation.md), without asking the upstream and
   within the limits it shares with the evaluation endpoint. An evaluation for
   each row of a page would be up to 200 of them for a look. "Not known" is an
   answer: metadata that is not cached, and an apt or rpm version, which only
   its file's path names.

5. **The detail proposes only what would work**, from the current evaluation:

   | Policy says now | Proposed |
   |---|---|
   | allowed | nothing; after a checksum mismatch or the like, a note that only a download repeats that check |
   | refused by rules | an approval of the exact version that names every enforced rule that refuses it |
   | refused by vulnerability rules for one and the same advisory | a waiver of that advisory for the version ([ADR 0101](0101-vulnerability-waivers-and-vex.md)) first, the approval second |
   | a rule failed, and `on_error` refuses | nothing: an approval would hide the error |
   | a possible typosquat | the held names queue ([ADR 0032](0032-dependency-confusion-rules.md)) |
   | a check of stowhouse's own, or the upstream patterns | nothing: no approval bypasses them |
   | not known | as above for the recorded rule, with a note that it may not be enough |

   The scope is always the one version, also for a rule that may be approved by
   name (`min-age`): whoever wants more widens it in the form. Dry-run rules
   refuse nothing and take no part. A waiver of an advisory known to be
   exploited needs `known_exploited`; the proposal says so, and the form does
   not tick it.

6. **The proposal is not an approval.** It is the fields of a
   body for `POST /api/v1/approvals` without the id, the reason and the expiry,
   beside its `kind`, and in the UI a link
   to the approval form with those fields filled in. The form, its CSRF token,
   its validation and its audit events are the ones there were.

7. **Who sees it.** Whoever may read the audit log: admins, viewers, and a
   repository's maintainer for that repository, with the reasons redacted as
   there. A refusal elsewhere is a 404. No answer has a principal or client
   address: the audit log has them. Only who may write approvals is shown the
   buttons.

## Consequences

- On PostgreSQL 16, 3 million events of 30 days, a fifth of them refusals of
  100,000 versions: 0.2 to 0.3 seconds for every repository, under 0.1 for
  one, 1 ms for one package. Without the limit on events, 30 days take 2.4
  seconds.
- On a busy server 500,000 events may be less than a week. The answer says so;
  a filter by repository does not reach further back.
- A client that resolves from the listing (`npm install x@1.2.3`, pip) never
  requests a version the listing lacks, even one its user named. stowhouse
  cannot tell that from any other listing, so the view undercounts demand
  rather than invent it, and the page says so.
- The counts are of requests, not of people: a client that retries counts
  again. Rows that the audit queue dropped are not counted.
- After the upgrade, refusals already recorded appear only with the listed
  ones, as "unrecorded".

## Left out

- Requests for an exception by developers, and notifications.
- Refused publishes and promotions, which no approval lets through.
- Approving several versions at once.
