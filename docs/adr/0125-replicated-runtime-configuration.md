# 0125 Taking over another installation's runtime configuration

Date: 2026-12-24
Status: Accepted (issue #415, first part). Amends 0014 and 0017 (a runtime
repository or rule can be another installation's) and 0045 (more than hosted
content is replicated). Builds on 0039 (record lines) and 0058 (signing keys).

## Context

Replication (ADR 0045) copies the content of hosted repositories. What admins
create at runtime, they create again by hand at the second site. Taking it over
must not let the source's admins open or weaken the second site.

What is created at runtime, and what becomes of it:

| State | Here | Why |
|---|---|---|
| Policy rules, proxy repositories, group repositories | **replicated** | What a site is configured with; they hold no secret |
| Content of hosted repositories | as before | ADR 0045 |
| Users, password hashes, authenticator secrets, recovery codes; robot tokens' hashes; sessions, npm logins | **never** | Whoever has them can sign in, or try to, at both sites |
| Signing keys and upstream credentials | **never** | Not in the database; a repository names them, and the names are sent |
| Histories, generations, audit log, webhook deliveries, usage, scans, runs, caches, locks | **never** | Each site's own record, or derived |
| Workload identity rules, role bindings | later | They grant access; a binding names people and groups of the source's identity provider |
| Approvals, held-name decisions, VEX | later | They let versions through that a rule refuses |
| Hosted repositories created at runtime | later | Need the content pulled too, by a repository the file does not name |
| Build records | later | They describe content, not configuration |
| Webhooks, storage, everything else in the file | no question | The file is deployed at each site (ADR 0007) |

## Decision

1. **The target pulls a snapshot.** `GET /api/v1/replication/config` answers with
   every runtime rule and proxy, group or hosted repository as the record lines of
   a bundle, without the names of the people who made them. It is small, so there
   is no cursor, no feed and no tombstone: what is not in it does not exist at the
   source. The number of records is sent beside it, so a cut answer is no delete.
2. **Both sides opt in.** The source with `replication.serve_config`, and a
   credential with `replicate` on `"*"`; the answer is never filtered by what a
   credential may read, since a shorter one would delete. The target with
   `replication.config`, which lists name patterns for `rules` and `repositories`
   and takes nothing by default.
3. **The target's file is the limit of what the source can do.** A repository is
   refused if it fetches from a host not in `upstream_hosts`, or if it does one of
   these and `allow` does not name it: `anonymous_read`, `dry_run`, `credentials`
   (names a credential of the target), `signing_keys` (signs with a key of the
   target), `unverified` (http, or a check of the upstream's data turned off).
   `required_policy` must be given: rules of the target's file that go before the
   source's own in every repository taken over. A group is refused unless all of
   its members come from the source, because who may read a group reads its members.
   A test lists every field of a repository, and fails when one is added without a
   decision here.
4. **What the target has wins.** A name in its file, or an object an admin made
   there, is never overwritten, also not by an equal one. A rule or repository that
   something made there uses is neither changed nor deleted by the source.
5. **What is taken over is read-only at the target** (`409`, `read_only`), marked in
   a column, and shown as replicated. When the file no longer lists its name it is an
   ordinary runtime object: that is also the way to take the site over in an
   emergency. The mark only counts with `replication.config`.
6. **Each object is applied or refused by itself**, through the validation of any
   other write: rules, proxies, groups, then deletes the other way round. A refused
   change leaves the version that was let in. Refusals are listed with a reason in
   the API and the UI, counted, and audited when they first appear.
7. **A snapshot is read whole or not at all.** An unknown kind or version, a line
   twice or a wrong count refuses it: a part of it could be the part that restricts.
   An unknown setting in one object refuses only that object.
8. **Trust is ADR 0045's and 0058's.** The installation is pinned at the first round,
   an older generation is refused, and with `trusted_keys` the source's signature is
   needed, over a nonce and under a context of its own, so that a feed page and a
   snapshot cannot stand in for each other.
9. **It does not chain.** A source leaves out what it takes from a source itself. Two
   sites that follow each other do not keep alive what both have deleted.

## Alternatives

- **Push.** The source would need a route to every target and a credential that
  writes configuration there: a break-in at the source would be one at every
  target. It also needs a queue, retries and state per target, and answers no
  question above. Not built.
- **A change feed, as for content.** Deletes need tombstones, those a horizon, and
  that a re-seed. A few hundred records do not need it.
- **Applying what `stowhouse import` applies.** Import is run by an operator who has
  read the bundle's summary, and creates objects that belong to the target.
- **Replicating users and tokens.** See the table. If it is ever wanted, a shared
  identity provider and workload identity do it without a copied secret.

## Consequences

- The source's admins can still choose, within the target's limits, which versions
  are let through beyond `required_policy`, and can remove a repository from the
  target, role bindings on it included.
- The names of credentials, signing keys and environment variables in a repository
  are sent to whoever has the credential.
- Bundles do not change: an object taken over is exported like any other, and
  imported as an object of the installation that imports it.
- Migration 0064 adds a column with a default to two tables, and a table of one row.

| Predicate | Test |
|---|---|
| Every limit of decision 3, each with the one key that lifts it; no field undecided | `config.TestReplicatedRepositoryCheck`, `config.TestReplicatedRepositoryFields`, `config.TestReplicatedPolicy` |
| Hostile and conflicting objects are refused one by one; order; in use; read-only; let go | `admin.TestApplyReplicated*`, `admin.TestReplicatedReadOnly` |
| Who gets the snapshot, and what is not in it | `replication.TestServeConfig` |
| Cut, changed, forged, replayed, rolled back or from elsewhere: nothing applied | `replication.TestConfigPullerRefuses`, `replication.TestConfigPullerRollback` |
| Two sites, the target with two replicas, on PostgreSQL | `server.TestConfigReplicationPostgres` |
| Two sites with npm, configured through the API of one | `e2e.TestConfigReplication` |
