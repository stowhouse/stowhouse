# 0077 The audit log's retention, forwarding and export

Date: 2026-12-23
Status: Accepted (issue #356). Builds on ADR 0004 (stateless replicas),
ADR 0007 (configuration as code), ADR 0009 (Postgres), ADR 0014 (the SSRF
guard), ADR 0055 (findings), ADR 0061 (configuration freeze) and ADR 0068
(webhooks).

## Context

Every decision and every artifact served is a line on `audit.output` and a
row of `audit_log`. The rows only ever grew: operators were told to delete
old ones by hand. The rows could leave the database only through a JSON API
in pages, and the lines only through whatever collects a container's output.

Three things make this more than a `DELETE` and a `POST`:

- The rows are evidence. Deleting them must be asked for, and recorded.
- Some pages read the rows as **state**, not as history. A plain delete
  would make a refused version look like one nobody ever asked for.
- Names, versions and user agents in them come from clients. They end up in
  a syslog stream, or in a spreadsheet, that trusts what it reads.

## Decision

### 1. Nothing changes unless it is configured

`audit.retention` is 0, which keeps every row, and `audit.forward` is empty.
Both are read from the file at startup. There is no preview or arming as for
package retention (ADR 0044): the first run after `audit.retention` is set
deletes what is older. The shortest retention is 30 days, because the
vulnerability summary counts the refused promotions of that long.

### 2. What is deleted, and what stays

Rows older than the retention are deleted, but for those that tell the
current state:

| Reader | What it takes from the rows | What stays for it |
|---|---|---|
| Versions view, gate status of findings (ADR 0055) | the latest decision on each version, in the package's newest 200 decisions | the latest decision on a version while it is `deny` or `hold` |
| Search (ADR 0026) | the package's newest decision | that one |
| Vulnerability summary | refused promotions of 30 days | the shortest retention covers them |
| Audit page, API and export | history | nothing |

What stays loses its principal, client address and owner: it says that a
version is refused and why, not who asked two years ago. So the retention
also bounds how long personal data is kept.

An old `allow` that is not its package's newest decision goes. The versions
view then shows no decision for that version, as for one never asked for. To
keep one row for every version ever served would be to keep most of the
table.

**No decision depends on the rows.** Policy judges each request from the
rules, the approvals, the held names, the first-seen times and the advisory
data, which have tables of their own. What keeps a repeated refusal from
being recorded or sent again (24 hours per replica; a webhook's window) is in
memory. Webhook deliveries have a table of their own. Migration 0037 read
`audit_log`, once, when it ran.

### 3. How it deletes

- One replica at a time, under an advisory lock, at start and every 6 hours.
- It walks the primary key upwards, 1000 rows at a time, and each batch is a
  statement of its own, with 50 ms between them. Inserts take no lock it
  holds. The space is reused after (auto)vacuum, not given back to the
  system. No new index: the walk uses the primary key, the end of the walk
  the index on `occurred_at`, the state the index on `(repo, name, id)`.
- **In ID order**, so that a refusal is judged while the later decision that
  replaced it is still there. A run may stop anywhere, and does not change
  the state then either.
- The database's clock decides what is old, and the `DELETE` checks it once
  more.
- **It is audited** as `audit_prune` by `system`: once before the first row
  goes, and once at the end, also of a run that failed, with the number
  deleted. If the first cannot be written as a line, nothing is deleted. A
  run that deletes nothing records nothing.

The lines on `audit.output` are not touched. They stay the record of truth.

### 4. Forwarding: the table is the queue

`audit.forward` lists up to ten sinks. Each has a stored position in
`audit_log`; a replica that holds the sink's lock reads the rows after it,
sends them in order and then moves the position.

- **A request never waits for a sink and never fails because of one.**
  Nothing is added to the path of a request, nor to the insert.
- **At least once, from the table.** A crash between the sending and the
  moved position, or an answer that is lost, sends the last batch (up to 500
  events, about 1 MiB) again. `id` is the same then. The position moves only
  from where the sender found it, so two replicas that overlap repeat events
  and never skip any.
- **An outage delays events and loses none**, until the retention deletes
  them. Attempts go on, 5 seconds to 5 minutes apart, for ever.
- **The retention does not wait for a sink.** Otherwise a receiver that is
  gone would switch the retention off without a word. What a sink had not
  got is counted (`stowhouse_audit_forward_lost_total`, reason `pruned`) and
  logged as an error.
- **What has no row is not forwarded**: an event dropped because the queue to
  the database was full, or that could not be inserted. These are counted
  already (`stowhouse_audit_dropped_total`,
  `stowhouse_audit_store_errors_total`), and their lines were written.
- **Settling.** IDs are given when an insert starts, so a smaller one can
  appear after a larger one, and a position past it would skip it. So only
  IDs that were given at least 10 seconds ago are forwarded, twice the time
  after which an insert is given up. Events arrive 10 to 25 seconds late. An
  insert that Postgres finishes later than that, after its client gave up,
  would be missed.
- **A new sink starts with now**, not with years of history; the export has
  those. A sink that is removed and comes back under its name goes on where
  it was; one under a new name is new.
- An event that a receiver refuses for its size (413) even alone is skipped,
  counted (reason `too_large`) and logged. No other answer skips one: a
  wrong credential is an outage.

The webhook outbox (ADR 0068) is not used. It holds a row per event and
receiver, which is right for a few publishes and would double the writes of
every download. Its patterns are: a lock, a stored state, retries with
backoff, and the same rules for addresses.

### 5. HTTP and syslog

- **`https`**: a POST of JSON lines, any 2xx is success. The value of an
  `Authorization` header comes from an environment variable the sink names,
  which no repository's credentials may name then. Redirects are failures.
- **`syslog+tls`**: RFC 5424 messages framed by their length (RFC 5425).
  Syslog has no acknowledgement. The sender closes its side and waits up to
  two seconds for the receiver to do so too; a reset is a failure, silence is
  not. **So a receiver that crashes can lose a batch without a trace**, which
  HTTP cannot.
- `http` and `syslog+tcp` only with `allow_private_addresses`. Without that
  key a sink may not connect to an internal address, checked at every
  connection (`internal/netguard`), although it is in the file: the same rule
  as for webhooks. UDP is not offered: it loses events and says nothing.
- **Injection.** An event is JSON, whose strings escape control characters,
  so it is one line. In syslog everything outside printable ASCII is escaped
  too: there is no newline, terminal sequence or bidirectional character to
  forge another message with, and the frame's length says where it ends. A
  message is at most 8192 bytes, for which the reason is cut and `truncated`
  set.
- Errors in the log do not have the sink's URL, which may hold a token, nor
  what the receiver answered but for the status.

### 6. Filters and CSV

`GET /api/v1/audit` takes `version`, `principal`, `action`, `since` and
`until`, and `format=csv`, which answers with every selected event. The audit
page has the filters and a button.

- The authorization and the redaction are the listing's: a maintainer
  exports one repository's log, and reasons do not name repositories they may
  not read.
- It reads 1000 events at a time, by ID downwards, and sends them before it
  reads more, so memory does not grow with the log. At most four run on a
  replica; more get 429.
- **No snapshot.** A transaction held open for as long as a client takes
  would keep vacuum from cleaning any table. Rows are never changed but by
  the retention, and new ones have higher IDs, so an export is what was there
  when it started, less what the retention deletes while it runs.
- A failure on the way cuts the connection: half a log must not look like
  all of it.
- **Formulas.** A value that starts with `=`, `+`, `-`, `@`, a tab, a line
  break, or the full-width form of one of the four signs gets an apostrophe
  in front (OWASP's advice). `@scope/name` is `'@scope/name` in the file. A
  program should read the JSON.

## Consequences

- A sink receives client addresses and user names. Whoever runs it needs to
  be told.
- A refusal stays, without who asked, for as long as nothing newer is decided
  on the version: the table still grows, by at most 200 rows per package and
  repository.
- The new filters have no index of their own (each would cost a write per
  download): on a large log, one for a rare principal without a repository
  or dates reads much of the table.
- Every replica reads each sink's position every few seconds.
- The release before this one refuses a file with the new keys (ADR 0061), so
  the rollout comes first. Its replicas do not mind that rows go.
- After a restore from a backup, IDs are given again. A receiver should tell
  events apart by `id` and `time`.

## Alternatives

- **Partitions by month, dropped whole.** The cheapest delete. It needs the
  table rewritten in an upgrade, partition keys in the primary key, and does
  not fit rows that stay. It can come later under the same key.
- **A table for the state, history deleted plainly.** Cleaner to read. It
  adds a write to every decision, and a migration that reads the whole log.
- **Forwarding from memory as events happen.** No delay. A restart or an
  outage longer than the buffer loses events.
- **Waiting for sinks before deleting.** See 4.

## Left out

- **Signed checkpoints** (the issue's optional part): whoever has the
  database can still change rows unnoticed. Lines or events shipped elsewhere
  are the defence until then. Built since: ADR 0146.
- Syslog over UDP, client certificates, filters per sink, and a page with the
  sinks' state; metrics have it.
