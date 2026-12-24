# 0055 Fleet-wide vulnerability findings: an index of findings, SARIF export and a full rescan on request

Date: 2026-12-19
Status: Accepted

## Context

ADR 0042 keeps the latest findings of each scanner per SBOM in
`scan_results.findings`, one JSON array of up to 100,000 findings per
row, and shows them per version. Nothing answers "what is vulnerable
across everything I can read": the question a security team asks first,
and the one issue #185 asks a page, an API and a SARIF export for.

Three things were open:

- how to list, filter and count findings across repositories without
  expanding every JSON array for every page;
- what "blocked" means for a finding, given that rules decide when a
  version is requested, published or promoted and not when it is scanned;
- whether an administrator may ask for a rescan now, and how that stays
  one at a time across replicas.

Each choice below was scored on four criteria: correctness and safety
(weight 0.35), compatibility with existing deployments and contracts
(0.25), operating cost and performance (0.20), and implementation risk
and size (0.20), 1 to 5 each. Where two options came within 0.2 the one
that is easier to reverse was taken.

Measurements are from PostgreSQL 16 on a development machine with
20,000 SBOMs held by one proxy repository, one result of 50 findings for
each and two results of 100,000 findings: 1,100,000 indexed findings.

## Decision

### 1. Findings are indexed in a table a trigger keeps

`scan_findings` holds one row per element of `scan_results.findings`
(the SBOM, the scanner, the position, the advisory and its aliases, the
severity as a rank, the component, the fixed versions and when it was
first detected), and `scan_finding_counts` holds each result's count per
severity. An `AFTER INSERT OR UPDATE OF findings` trigger on
`scan_results` replaces a result's rows when its findings change; rows go
with their result (`ON DELETE CASCADE`). The migration fills both tables
from the stored results.

| Option | Correctness 0.35 | Compatibility 0.25 | Cost 0.20 | Risk 0.20 | Total |
| --- | --- | --- | --- | --- | --- |
| A. Expand the JSON arrays per request | 3 | 5 | 2 | 5 | 3.70 |
| **B. Table kept by a trigger** | 5 | 4 | 4 | 3 | **4.15** |
| C. Table written by `PutScanResult` in Go | 3 | 3 | 4 | 3 | 3.20 |
| D. Counts table only; lists expand the JSON | 3 | 4 | 3 | 4 | 3.45 |

- A: no schema change, but the first page costs 241 ms and grows with
  every stored finding, with or without a filter, and there is nowhere to
  keep when a finding was first seen, which the page shows.
- B: the first page costs 2.7 ms, a page filtered by severity 1.7 ms, by
  advisory 3.7 ms, by package 2.4 ms, and the summary 168 ms. A replica
  of the previous release, which knows nothing of the index, still keeps
  it right during a rolling upgrade, because the trigger fires on its
  writes too (`TestPostgresScanFindingsBackfill`). The cost is on the
  write: storing a 50-finding result takes 3.4 ms instead of 1.8 ms, a
  100,000-finding result 5.4 s instead of 2.2 s, and the index took 470
  MB for 1.1 million findings beside 42 MB of `scan_results`. Scans are
  written by one replica, a few at a time, and take seconds each, so the
  write cost is not what bounds a round. The migration's backfill and
  index builds run inside its transaction.
- C: the same reads as B, but a previous-release replica that holds the
  rescan lock during a rolling upgrade writes results the index never
  sees, until the next change of each.
- D: fixes the summary and leaves every list as slow as A.

The listing reads `scan_findings` in the order of its index (severity,
then newest SBOM, scanner, position) and asks of each row which of the
caller's repositories hold the SBOM's bytes, so a page costs the rows it
returns. Only the configured scanners' results are listed, as the
vulnerability rule counts only those (ADR 0042). An SBOM whose bytes
several repositories hold is listed under each and counted once in the
summary.

A finding is *detected* when a successful scan of the SBOM by that
scanner first reports it (the same identifier, package, version and
purl), and keeps that time while every later successful scan still
reports it. For results stored before the migration that time was not
recorded, so it is the result's last scan.

### 2. Pages are an offset, capped at 100,000

| Option | Correctness 0.35 | Compatibility 0.25 | Cost 0.20 | Risk 0.20 | Total |
| --- | --- | --- | --- | --- | --- |
| **A. `offset` and `next_offset`, capped** | 3 | 5 | 3 | 5 | **3.90** |
| B. Opaque keyset cursor | 4 | 3 | 5 | 3 | 3.75 |

- A: what the nine other lists of `/api/v1` do (`next_offset` in
  `openapi.yaml`). A scan that lands between two requests can shift
  rows across the page boundary. The deepest page allowed costs 2.3 s
  unfiltered (271 ms filtered by severity), because skipped rows are
  still read; the cap bounds that, and a request past it is refused with
  advice to narrow the filters.
- B: stable under writes and the same cost at any depth, but a second
  paging style for clients, and a cursor over four sort keys and a
  repeated row per holding repository.

The two are within 0.2. The offset is the easier to reverse: a cursor
can be added beside it later as an addition, while a cursor published
now could not be withdrawn under ADR 0046.

### 3. Filters are exact: severity, repository, package, advisory, fix available

| Option | Correctness 0.35 | Compatibility 0.25 | Cost 0.20 | Risk 0.20 | Total |
| --- | --- | --- | --- | --- | --- |
| A. One free-text `q`, substring match | 4 | 4 | 2 | 3 | 3.40 |
| **B. Exact `advisory` (ID or alias, any case) and exact `package`** | 4 | 5 | 5 | 4 | **4.45** |
| C. Prefix match on the advisory | 4 | 5 | 4 | 3 | 4.05 |

- A: without the optional `pg_trgm` extension (operations.md, Search) a
  substring match reads every finding for every page.
- B: both are index lookups (the GIN index on the lower-cased
  identifiers, `sboms_coordinates`), 3.7 ms and 2.4 ms. Advisory
  identifiers are pasted whole; `package` is the package the SBOM
  describes, as on the SBOMs page.
- C: needs a third index for little over B.

### 4. "Blocked" is a refusal on record

A finding's gate status is `blocked` when the repository's latest
recorded decision on the version is an enforced refusal by a
vulnerability rule and that rule, as configured now, refuses this
finding (its severity is above `max_severity`, it is not `ignore`d, and
`fixable_only` does not excuse it). Otherwise it is `open`.

| Option | Correctness 0.35 | Compatibility 0.25 | Cost 0.20 | Risk 0.20 | Total |
| --- | --- | --- | --- | --- | --- |
| **A. From the decision log only** | 3 | 5 | 4 | 5 | **4.10** |
| B. The log, plus "will block" predicted from the rules | 3 | 5 | 4 | 4 | 3.90 |
| C. Evaluate the policy for every listed version | 4 | 4 | 2 | 2 | 3.20 |

- A: states only what happened. Its weakness is that a critical finding
  nobody has asked for since the scan reads `open`; the page words that
  as "No refusal on record".
- B: closes that gap with a prediction that can be wrong the other way:
  an approval (ADR 0052), `on_unscanned`, a group's member or a rule
  changed a moment later all alter the real decision, and the page would
  claim a block that does not happen.
- C: exact, but runs every rule (OSV lookups, plugins) for each row of a
  page and would write decisions nobody asked for.

A and B are within 0.2; A is the easier to reverse (a status can be
added to the enum later, not removed).

The decisions are read as the versions view reads them: the latest
decision event of each version among the package's most recent 200 in
the repository.

### 5. Blocked promotions are counted from the audit log

The summary counts the `promote_refuse` rows of the last 30 days whose
rule is a vulnerability rule, in the repositories the caller may read.
A refused promotion now stores the refusing rule in its audit row (it
was only in the reason text and the log line).

| Option | Correctness 0.35 | Compatibility 0.25 | Cost 0.20 | Risk 0.20 | Total |
| --- | --- | --- | --- | --- | --- |
| **A. Count `promote_refuse` audit rows** | 4 | 4 | 4 | 4 | **4.00** |
| B. Count versions with a blocked finding | 2 | 5 | 2 | 3 | 2.95 |
| C. A table of refused promotions written with the refusal | 5 | 3 | 4 | 2 | 3.70 |

- A: a partial index on `audit_log (occurred_at) WHERE action =
  'promote_refuse'` keeps the count off the bulk of the log. Audit rows
  are written through a bounded queue and can be dropped under
  back-pressure (operations.md, Audit log), and refusals from before
  this release carry no rule, so they are not counted.
- B: counts something else (versions, not promotions).
- C: exact, at the price of a table and a write path for one number.

### 6. An administrator may ask for a full rescan; the loop does it

`POST /api/v1/vulnerabilities/rescan` (admin scope) records a request in
`scan_state` (when and by whom) and is audited as `scan_rescan`. The
rescan loop, which already runs under the `scan-rescan` advisory lock on
one replica at a time, treats every result last attempted before the
request as due, and marks the request finished after a round that works
through the queue of every scanner without a store or lock failure (a
scan that fails is an attempt, recorded like any other). A second
request while one is
pending is refused with 409 `busy`; without `scan.enabled` the answer is
409 `disabled`.

| Option | Correctness 0.35 | Compatibility 0.25 | Cost 0.20 | Risk 0.20 | Total |
| --- | --- | --- | --- | --- | --- |
| **A. A stored request the loop works through** | 4 | 5 | 4 | 3 | **4.05** |
| B. Scan inside the API request | 2 | 5 | 2 | 2 | 2.75 |
| C. Reset attempt times or delete results | 2 | 4 | 3 | 4 | 3.10 |

- A: one at a time for free, survives a restart, and costs one round,
  which a scanner database update already costs several times a day. The
  request time and the attempt times come from different replicas'
  clocks, so a result attempted just before the request, by a replica
  whose clock runs ahead, can read as attempted after it and be left to
  the next database change or `interval`: at most the clock difference
  is missed.
- B: a round takes minutes to hours, longer than any HTTP request should
  live, and dies with the replica that serves it.
- C: deleting results moves the scan generation and makes every
  vulnerability rule see unscanned versions until the rescan lands;
  resetting attempt times loses when each was last attempted.

Not offering a rescan at all was not scored: the issue lists the form
under its work, and on these four criteria doing nothing always wins on
cost and risk.

### 7. SARIF is exported in pages of at most 25,000 results

`GET /api/v1/vulnerabilities.sarif` returns the same filtered set as a
SARIF 2.1.0 log with one run: `tool.driver.name` is `stowhouse`, each
advisory is a rule with a `security-severity` (9.5 critical, 8.0 high,
5.5 medium, 2.0 low, 0.1 negligible, 0.0 unknown), each finding a result
whose physical location is the artifact (`<repository>/<path>`) and
whose logical location is the affected component.

| Option | Correctness 0.35 | Compatibility 0.25 | Cost 0.20 | Risk 0.20 | Total |
| --- | --- | --- | --- | --- | --- |
| A. The whole set in one response | 4 | 4 | 2 | 3 | 3.40 |
| **B. `limit` (default 5,000, at most 25,000) and `offset`** | 4 | 5 | 4 | 4 | **4.25** |
| C. An export job fetched later | 4 | 3 | 4 | 2 | 3.35 |

- A: a million findings in one document, built in memory.
- B: 25,001 rows read in 701 ms. The response says where the next page
  starts in the `Stowhouse-Next-Offset` header and in the run's
  property bag. The default and the maximum follow the limits code
  scanning services commonly put on an upload (results shown, results
  accepted).
- C: new state and a second request for what one bounded GET does.

## Consequences

- Migration `0036_scan_findings.sql` adds two tables, two functions, a
  trigger, three columns on `scan_state` and an index on `audit_log`. It
  is additive, so replicas of the previous release keep working beside
  it. Its backfill and the index on `audit_log` are built inside the
  migration transaction: on a large installation, upgrade in a quiet
  window (operations.md, Upgrades).
- `scan_findings` roughly holds 430 bytes per finding. It is derived
  data: bundles do not carry it (`internal/bundle/kinds.go`), and it can
  be rebuilt from `scan_results`.
- The API gains four routes and the contract's minor version moves
  (ADR 0046). `scan_rescan` is a new audit action; its coordinates are
  `scan:rescan`.
- A full rescan requested while replicas of the previous release still
  run starts when a replica of this release next holds the lock.
- The page (`/ui/vulnerabilities`) draws the severity distribution with
  CSS classes only, since the content security policy allows no inline
  style and no script is needed.
