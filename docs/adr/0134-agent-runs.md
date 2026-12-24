# 0134 Tokens and an audit trail for each run of an agent

Date: 2026-12-24
Status: Accepted (issue #523). Adds to ADR 0012 (tokens), 0020 (robot tokens), 0023
(workload identity and token exchange), 0062 (personal tokens), 0063 (who sees
what), 0097 (download links), 0128 (request limits) and 0130 (address ranges).

## Context

A coding agent installs packages with the token of whoever started it. The audit log
then has that person's or that CI job's token and not which run asked, and the
only way to stop one run is to revoke the token for all of them. What a run
installed cannot be listed either.

A replica answers most requests with a token without asking the database: it keeps the
digests in memory and polls a generation counter. That has to stay so.

## Decision

1. **A run has a token of its own.** With `auth.agent_runs.enabled`, the holder of
   a token calls `POST /api/v1/agent-runs` with the name of the agent and an ID
   for the run, and gets a token (`stwr_`...) that is shown once. It ends after
   `default_lifetime` (1h) or what the request says, up to `max_lifetime` (24h, at
   most 7 days), and never after its parent or `auth.max_token_lifetime`.
2. **Rows in PostgreSQL**, in a table of their own, with the SHA-256 of the token. See
   the alternatives.
3. **A run is never wider than its parent, at each use.** The row has what was asked for
   and a key that finds the parent. Each request finds the parent as this replica
   knows it at that moment, in memory, and the run may do what both allow: repositories,
   scopes and paths. The address ranges are the parent's, and so are the owner and
   what the owner may do. When the parent is revoked, expires, is
   suspended, leaves the configuration or loses its secret to a rotation (after its
   overlap), its runs stop working. The run needs no write for that.
4. **Read, write and delete only.** A run never has `admin`, `viewer` or `replicate`, so
   it does not reach the admin API. An admin token's run may read, write and delete.
5. **Parents** are configuration tokens, robot tokens (personal ones too) and
   exchanged workload tokens. The run of a workload is bound to its rule, the rule's
   fingerprint and the subject by a keyed digest, and ends when the exchanged token would.
   A workload's platform token has to be exchanged first. A web UI session is no
   parent: a session ends with a sign-out on one replica and cannot be looked up
   without a query for each request. **A run makes no runs**, so there is one step
   to check and one to revoke.
6. **The principal stays the parent's.** The run stands beside it: `agent_run` (its
   number), `agent_name` and `run_id` in every audit event and access log line
   that its token caused, in the API, the CSV export, the audit page and the events
   that are forwarded. Rules, rate limits and dashboards that name a principal keep working.
   Making and revoking a run are events of who did it (`agent_run_create`,
   `agent_run_revoke`), with the labels in the reason.
7. **The labels are claims, not proof.** The caller chooses them. The number is
   stowhouse's own, and says which token was used. The labels are 1 to 64
   (agent) and 1 to 128 (run) ASCII letters, digits and `._:/-`, beginning with a letter or
   digit. So none is a formula in a spreadsheet, a second log line or markup.
8. **Filters are indexed.** `GET /api/v1/audit` takes `agent_run`, `agent_name` and
   `run_id`. A small table beside the audit log, kept by triggers, has a row for each
   event of a run and the indexes. An index on the audit log itself would lock out its writers
   while it is built, and a log can have hundreds of millions of rows. An event of no run
   costs nothing more.
9. **Lookups.** The first request with a run's token on a replica reads one row by
   its digest, one at a time. After that the replica knows it, and each poll
   asks in one query which of the known runs still work. The replica that revokes a run
   refuses it at once, the others within `runtime_repositories.poll_interval` (5s), as with
   robot tokens. When the database is down, runs that a replica knows keep working until
   they expire, and others are refused.
10. **Who sees and revokes.** Who may see a robot token (ADR 0063) sees the runs of its
    kind, and who may revoke it revokes them: an admin all, a user those of their own
    tokens. A token also lists and revokes the runs made with it. What a run
    *did* is in the audit log, for who may read that, under the same rules as before.
11. **Bounds.** At most `max_active` (100) active runs for each principal, and 1000 made
    in an hour. `server.rate_limits.per_agent_run` limits each run by itself. A request
    past it takes nothing from the parent's limit, and the parent's limit holds for its
    runs too. Rows are deleted 30 days after the expiry by the job `agent-run-gc`; the audit events
    keep their labels.
12. **What a run leads to ends with it.** A download link (ADR 0097) that a run was
    given names the run and stops working with it. `npm logout` with a run's token is
    refused, as it would revoke the parent.

## For the owner to confirm

- **Rows and not stateless tokens** (2, below).
- **Off by default.** An older replica does not know the tokens, and it is a new way to
  make credentials.
- **Lifetimes**: 1h by default, 24h at most, and 7 days as the most that can be set.
- **Who may make runs**: the holder of any token that reads, a viewer's personal one
  included. It gives nothing that the token does not. A token with only the scope `viewer` cannot,
  as it holds nothing a run may have.
- **The labels** are free text within the characters above and are not proven.
- **No publish quota for a run.** Quotas (ADR 0044) count what a repository or a namespace
  stores. How much one token published is counted nowhere, so this would need a second
  model. A run without `write` publishes nothing, and `per_agent_run` limits its requests.
- **One request limit for all runs**, in the configuration, and none chosen when a run is made.

## Alternatives

- **Stateless signed tokens with a list of the revoked.** No row for each run and no read on
  first use. But the list is a table that every replica polls, so revoking is no faster.
  It needs a signing key on every replica, which only some installations
  have, and a table all the same for listing the runs and for the limit on active ones.
- **Rows in `robot_tokens`.** It has everything but the parent. A replica of the previous
  release would accept such a token as a full one that no parent narrows. Each new run
  would also make every replica read all tokens again.
- **A header with the run ID and the same token.** Nothing to build into clients that send only
  a token, which is most of them, and nothing to revoke.
- **A principal for each run** (`ci/agent/42`). Rules and limits by name, and the counts by
  principal, would no longer match.

## Consequences

- A client needs only to put another token where its token was. Whoever starts an agent makes the
  run, and gives the agent the run's token and not its own.
- An agent that holds the parent's token can use that and leave no label. stowhouse cannot see
  that. A repository with anonymous read can be read without any token.
- A replica of the previous release refuses the tokens, so turn this on when every replica runs this
  one. A rolling upgrade leaves events without labels only where the old release would
  have refused the token anyway.
- Bundles and replication carry neither runs nor the audit log.
