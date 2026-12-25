# 0146 More events, runtime webhooks, mail and a tamper-evident audit log

Date: 2026-12-25
Status: Accepted. Builds on ADR 0004 (stateless replicas), ADR 0009
(Postgres), ADR 0014 (the SSRF guard), ADR 0033 (WASM policy plugins), ADR
0058 (signing keys from the environment), ADR 0068 (webhooks) and ADR 0077
(the audit log's retention and forwarding). It takes up what ADR 0068 and
ADR 0077 left out: webhooks made through the API, and signed checkpoints.

## Context

Webhooks sent six event types, from a list in the configuration file. A
repository manager is asked for more: to tell a chat that a quota is nearly
full, a ticket system that a token expires, a security team by mail that a
secret was found, and an auditor that the log was not edited. Four things
were missing: most events, a way to add a receiver without a restart, mail,
and evidence that audit rows are what was written.

## Decision

### 1. Events: the same envelope, more types

The payload keeps `version` 1. A type added is not a change of version (ADR
0068 section 4): receivers ignore what they do not know. The types are
listed in `docs/operations.md` with their `data`.

- **Written with the change.** Runtime repositories and rules, approvals and
  waivers, properties, trash, builds, releases, tokens, users, lockouts,
  group members, role bindings, the end of a retention run and of an
  inspection are written to the outbox in the transaction that makes the
  change, like the first six. Several store methods that were one statement
  became a transaction for this.
- **Noticed.** `token.expiring`, `quota.threshold_crossed` and the breaker
  events have no transaction to ride in: nothing is written when time
  passes, usage is counted lazily, and a breaker lives in one replica's
  memory. A sweep on every replica notices them every ten minutes and
  writes them with an id derived from what they say (the token and its
  expiry; the repository, threshold and day), so the outbox's unique key
  makes one delivery of what several replicas saw. Breaker events carry the
  replica and are one per replica, because that is what happened.
- **An event about no repository** goes only to webhooks without a
  `repositories` filter. A webhook scoped to one team's repositories must
  not learn of every token and user.
- **Payloads hold no credential**: a token event has the name, owner, scopes
  and expiry; a property event the keys; a secret finding where and never
  what. The tests search the stored bodies for the digest and the hash.
- `repositories` takes `*` and `?`. A pattern of only wildcards is refused,
  as `*` was before.

Not sent, and why: approval **updates** (a note or an expiry moved; the
grant and the end are the events that matter, and an update that extends an
expiry would need a second "granted"); replication lag (a metric, with no
edge that is not a threshold somebody must choose; alert on the metric);
SSO deprovisioning without SCIM (stowhouse is not told); changes of the
configuration file.

### 2. Webhooks at runtime, and where their secrets are

`webhooks.runtime.enabled` adds create, update, delete to the admin API and
the UI. ADR 0068 said this needs stored secrets, "which stowhouse does not
have". It has since: TOTP secrets are sealed with AES-256-GCM under keys
from the environment (`internal/mfa`, ADR 0120). A
signing secret is the same kind of thing, a secret the server must be able
to **use**, so it cannot be hashed, and it is stored the same way: sealed
under the first key of `webhooks.runtime.key_envs`, with the webhook's name
as additional data so that a sealed secret copied to another row does not
open. Keys of their own, not the MFA keys: who may rotate one need not be
who may rotate the other.

- The secret is returned once, by the request that generated it. A secret
  the caller sent is never echoed. The URL is write-only too: a chat's
  incoming webhook URL is its credential. Lists show scheme and host.
- Runtime webhooks are `https` only and never get `allow_private_addresses`:
  the URL is checked with `netguard` when saved, and the delivery goes
  through the guarded dialer, which checks the address it connects to.
  Saving is a convenience check; delivery is the control (DNS can change).
  An admin of stowhouse is not thereby an HTTP client inside the cluster.
- A row has a `version` for optimistic writes. There is **no history and no
  restore**, unlike runtime repositories (ADR 0017): a history of rows with
  sealed secrets is a list of old secrets, and a webhook is quick to write
  again. Writes are audit events without URL or secret.
- Replicas poll a generation counter every 5 seconds. A replica that cannot
  open a secret leaves that webhook out and says so.
- A name of the file cannot be taken; if the file later takes a runtime
  webhook's name, the file wins.
- Bundles and replication do not carry them: the secrets are sealed with
  this installation's key.

### 3. Mail through the same outbox

A notification rule is a webhook whose transport is SMTP: it is planned by
the same filters, written to the same table as `mail:<rule>`, retried with
the same backoff, dies and is redelivered the same way. No second queue.

- `net/smtp` of the standard library, no dependency. STARTTLS is required
  when configured and never downgraded; implicit TLS for port 465; a
  password goes over a clear connection only to loopback. PLAIN and LOGIN.
- Recipients are fixed addresses, users with a role on the event's
  repository, and the actor. They are resolved **at delivery**, not when
  the event is written: the transaction would otherwise read role bindings
  for every event, and a retry a day later should not mail somebody who
  left. The price: a recipient added meanwhile gets an older event.
- One message per delivery, addresses as envelope recipients only, a fixed
  `To`. Header values are stripped of CR and LF and the body is
  quoted-printable: nothing from a package name reaches a header.
- Digest rules are not drained by the delivery loop; a timer aligned to the
  clock claims what waits and sends one mail.
- The per-address rate limit is in memory, per replica. A shared one would
  be a table written for every mail to save a user from at most
  replicas-times the limit.
- `/ui/notifications` shows a user the rules that reach them. There are no
  per-user preferences: who is told about a secret in an image is not the
  recipient's choice.
- `actor` resolves local users and token owners. An SSO actor acting with
  somebody else's token is not found.

**Chat.** There is no Slack or Teams integration. Their incoming webhooks
take a JSON body of their own, so a webhook may have a `body_template`: Go
`text/template` over the event as a map, one function (`json`), at most 4
KiB, no `define` or `template` nodes (no recursion), output capped at 64
KiB and required to be valid JSON, or the event is dropped and counted.
`text/template` on a map of plain values calls no methods, so a template
can read the event and nothing else.

### 4. The audit chain: one chain, sealed after the fact

Audit rows are written by every replica, asynchronously, in batches (ADR
0077). Two designs fit that:

- **A chain per replica**, each row hashing its writer's previous row at
  insert. No coordination, but replicas are stateless and anonymous (ADR
  0004): a chain per pod name is a new chain at every restart and rollout,
  hundreds of short chains whose ends nobody attests, and deleting a whole
  chain, or the tail of a dead replica's, is invisible. Verification would
  need a registry of chains, which is the single point this avoids.
- **One chain, sealed afterwards.** Rows are inserted as before. One
  replica at a time, under an advisory lock, gives the rows without a link
  a sequence number and a hash, in batches.

The second is built. The insert path is untouched: no lock, no extra
column, no extra index on `audit_log`; the links are a table of their own
(`audit_chain`: seq, audit id, hash). In the test six writers insert 6,000
rows in about 120 ms beside three sealers. The cost is a window: a row is
unprotected from its insert until it is sealed, about two seconds. A
per-replica chain has no such window; it has the worse holes above.

- **Order.** IDs are given when an insert starts, so a row can appear after
  one with a larger ID. The sealer assigns its **own** `seq` in the order
  it finds rows; a late row gets a later place. It remembers an ID below
  which it need not look again only once that ID is older than twice the
  write timeout, as the forwarder does.
- **No fork.** The advisory lock picks the sealer; the row lock on the one
  state row is what makes it safe. Two sealers that both believe they hold
  the lock take turns (tested).
- **Hash.** SHA-256 over the previous hash and the row as JSON with a fixed
  field order, documented so that a receiver can recompute it.
- **Checkpoints.** Every `checkpoint_interval` the head is signed with an
  Ed25519 key from the environment, parsed as the keys of ADR 0058 are
  (`internal/bundle`): seq, hash, largest row ID and the **database's**
  time. Without a signature the chain proves nothing against somebody who
  can write the database, since they can rehash everything; with it they
  can rewrite only after the last checkpoint. Keys are required when the
  chain is on.
- **The end of the log** can still be cut together with its checkpoints.
  Nothing inside one database prevents that. So each checkpoint is also an
  audit event, forwarded lines carry `chain_seq` and `chain_hash`, and
  `verify -expect SEQ:HASH` checks against what a receiver kept. With the
  chain on, the forwarder waits for a row's link (seconds).
- **Retention.** ADR 0077 deletes rows and strips kept ones. Both would
  break links. While the chain is active, the store itself refuses to
  delete or strip a row that has a link or waits for one; retention first
  moves an **anchor** to the newest checkpoint whose signed time is before
  the cutoff and drops the links up to it. Every row before a checkpoint
  was written before the checkpoint's time, so all of them are expired by
  the database's clock, whatever their own timestamps claim. Verification
  starts at the anchor's signature. Kept decisions from before the anchor
  are no longer covered. Somebody who moves the anchor to a newer
  checkpoint to hide rows is reported as a warning (anchor newer than the
  retention allows) and not as a break, because a retention that was
  shorter once looks the same.
- **Verify** walks from the anchor, reports the first broken link by kind
  (`hash`, `missing_row`, `gap`, `checkpoint`, `truncated`, `anchor`,
  `expected`), and only reads. `stowhouse audit verify` reads the database
  without a server, so that the thing checked is not the thing checking;
  `GET /api/v1/audit/chain` is the same for a dashboard.
- The memory store implements the chain too, for tests; it has no
  retention.

### 5. No scripting, no event stream

**Code that runs on events is not built.** WASM policy plugins (ADR 0033)
stay the only place where an operator's code runs inside stowhouse, and
they are safe because of what they are: a pure function from a JSON
document to a verdict, with no host capabilities, a memory and time bound,
and a result that can only refuse. An event handler is the opposite in
every respect. It exists to have effects, so it needs capabilities
(network, or the admin API with some identity); it runs after the fact, so
its failures need a queue, retries and a dead-letter state of their own;
its output is an action, so a bug deletes or publishes; and it runs on a
replica, so its CPU and memory are the registry's. Each of these needs a
design: a capability model, an identity for the plugin that is not its
author's, quotas, and an answer to who audits the code. Until someone needs
it more than a small receiver they run themselves, a webhook to that
receiver is the extension point: the code runs where its author can deploy,
observe and break it.

**No persistent event stream** (Kafka, NATS, a replayable feed): the outbox
is a delivery queue with a retention, not a log with offsets. A consumer
that needs replay reads the audit log, which is one.

## Consequences

- An installation that turns nothing on writes nothing new: the outbox
  plans events only for webhooks that want them, and the chain tables stay
  empty.
- More transactions write to the outbox. A webhook with many event types
  and a dead receiver fills `max_pending` sooner; drops are counted.
- The signing secrets of runtime webhooks are in backups, sealed. Losing
  the key loses the webhooks' secrets, not the webhooks.
- Mail recipients are computed late; the audit log says a mail was sent to
  a rule, not to whom.
- With the chain on, audit retention lags by up to a checkpoint interval,
  forwarding by the sealer's two seconds, and a sealer that stops (no
  replica holds the lock) stops both: alert on
  `stowhouse_audit_chain_head_seq`.
- Turning the chain on over a large log chains all of it once.
- The release before this one refuses a file with the new keys (ADR 0061)
  and does not know the new event types: roll out first.

## Alternatives

- **Hash at insert under a lock.** A true chain with no window. Every
  audit batch of every replica would queue on one lock; the audit path is
  on every download.
- **A Merkle tree with inclusion proofs** (a transparency log). Proves a
  single row to a third party cheaply. Nobody asked to prove single rows;
  the chain is a tenth of the code. The checkpoint format leaves room.
- **Hash columns on `audit_log`.** One table less. Adding an index to a
  table of that size locks it during an upgrade, and every installation
  would pay for a feature that is off.
- **Mail as a separate sender with its own table.** Simpler rules, a second
  retry machine to keep correct.
- **Runtime webhooks with a secret reference** (an env name) instead of a
  stored secret. Nothing sealed, but then a restart per webhook, which is
  what this was meant to remove.

## Left out

- HTML mail, mail templates, bounce handling, per-user notification
  preferences, a shared rate limit.
- A history and restore of runtime webhooks; carrying them in bundles.
- Events for approval updates, replication lag, and per-finding secret
  events (a secret is in `finding.detected` and counted in
  `inspection.finished`).
- Witnessing checkpoints at a third party (a transparency log or a
  timestamping service), and chaining the JSON lines of `audit.output`.
- A chart value for the keys: they come in with `extraEnv`.
