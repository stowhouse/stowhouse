# 0068 Webhooks: signed event deliveries from a Postgres outbox

Date: 2026-12-23
Status: Accepted (issue #344). Builds on ADR 0004 (stateless replicas),
ADR 0007 (configuration as code), ADR 0014 (the SSRF guard), ADR 0042 (scan
results) and ADR 0061 (configuration freeze).

## Context

Other systems want to know when something changes: a deployment that waits
for a package, a chat channel for refusals, a ticket for a new finding. Today
they poll the API or read the audit log's lines.

An event has to be neither lost nor invented: a publish that rolls back must
send nothing, and one that commits must send its event even if the replica
dies the moment after. Replicas share nothing but Postgres. A registry also
holds credentials and sits inside a network, so what it sends, and where, is
part of the threat model.

## Decision

### 1. Webhooks are defined in the configuration file only

`webhooks.endpoints` lists them: name, URL, event types, repositories and a
reference to the signing secret. A webhook sends data to a host of its
author's choice and names a server secret, the reason replication is
file-only too (ADR 0045). Webhooks created through the API or the UI would
need stored secrets, which stowhouse does not have; they are left out, not
ruled out.

### 2. An outbox, written in the change's own transaction

Each delivery (one event for one webhook) is a row of `webhook_deliveries`.
The store methods that change content write the rows as the last statement of
their transaction. So an event exists exactly when its change does.

- Go code writes them, not a trigger: a trigger does not know who acted, nor
  a promotion from a publish, nor a repository's ecosystem.
- **If the row cannot be written, the change fails.** The write goes to the
  same database in the same transaction, so this adds no new way to fail in
  practice, and the alternative is to lose the event silently.
- **If the outbox is full, the event is dropped and the change succeeds.** A
  receiver that has been down for days must not stop publishes. Drops are
  counted and logged.
- **Refusals have no transaction**: nothing changes. They are gathered in
  memory (section 6) and can be lost when a replica dies. The audit log has
  every one.

Events and when they are sent:

| Type | Sent for |
|---|---|
| `package.published` | A publish into a hosted repository, or a push of a manifest or tag. PyPI and Maven publish file by file, so each file is an event |
| `package.deleted` | A version, file, package, image or tag deleted by a client, an admin or retention (`reason: retention`) |
| `package.promoted` | A promotion. A move is this one event with `moved: true`, not also a deletion |
| `package.refused` | A version refused or held by policy on a read, or a refused publish, promotion or import |
| `finding.detected` | A scan that reports findings for the first time about an artifact, one event per scan and artifact |
| `webhook.test` | An admin's request, to one webhook |

Cache fills and evictions, dist-tag changes and deprecations are not events.
Content applied by replication or a bundle import into a running server is a
publish there. `stowhouse import` run as a command sends nothing: it runs no
webhooks.

The body is JSON with `version: 1`, fixed when the event is written, at most
64 KiB; long lists are cut and carry a count. Fields may be added within a
version. It names the actor (a user's subject or a token's name) and never a
token, a client address or a secret.

### 3. At least once, in no particular order

A delivery is repeated until the receiver answers 2xx. A replica can die
between the answer and its record, so **a receiver can get an event twice**
and must use the event's `id`, which is the same in every attempt, every
redelivery and for every webhook.

**Order is not promised.** Attempts run in parallel, on several replicas, and
a failed one comes back later. `time` in the body says when the event was
written; a receiver that needs the current state asks for it.

### 4. Leases

A replica takes up to 8 due rows per webhook with `FOR UPDATE SKIP LOCKED`,
which counts the attempt, writes a random `lease_token` and moves
`next_attempt_at` to the end of the lease: twice the timeout plus 30 seconds.
The transaction ends before the request starts. Another replica does not see
the row as due until then; if the holder dies, it becomes due by itself. The
outcome is recorded only with the same `lease_token`, so a replica that hung
past its lease changes nothing. A row whose last allowed attempt died with
its replica is dead. The database's clock decides. A replica that stops
normally gives its rows back, uncounted.

### 5. Retries, the dead state and bounds

Anything but a 2xx is a failure: another status, a redirect, a timeout, a
refused address. The next attempt waits 30 seconds, doubling to 4 hours, give
or take a fifth. After `max_attempts` (12, about 12 hours) the delivery is
dead, and only an admin's redelivery sends it again.

`max_pending` (10000 per webhook) bounds what waits. Writers do not see each
other's uncommitted rows, so it can be passed by as many as are being written
at once. Finished rows are deleted after `retention` (7 days), and so are
pending rows of a webhook that is no longer configured.

### 6. Refusals are coalesced

A blocked package can be asked for thousands of times a minute, and one
listing can refuse hundreds of versions. So `package.refused` is sent **once
per repository, package, rule and kind of operation in a window** of
`refusal_window` (one hour, aligned to the clock). It lists up to 20 of the
versions refused in the first seconds. The rest of the window sends nothing.

- A request only takes a mutex and touches a map. It never waits for the
  database, and there is nothing to do when no webhook wants refusals.
- The event's id is a hash of what was refused and the window, so replicas
  that see the same refusal write one row.
- Memory is bounded (2000 waiting, 20000 remembered per replica); beyond it
  refusals are dropped and counted. Refusals may fill only half of
  `max_pending`, so that they never crowd out a publish.

A receiver that must see every refusal should read the audit log. A dry-run
rule's findings are not refusals and send nothing.

### 7. Signatures

Every delivery is signed; there is no unsigned mode. The format is the
[Standard Webhooks](https://www.standardwebhooks.com/) specification's, so
receivers can use its libraries: `webhook-id`, `webhook-timestamp` and
`webhook-signature: v1,<base64>`, an HMAC-SHA256 over
`<id>.<timestamp>.<body>`. The timestamp is the attempt's, and a receiver
refuses an old one, which stops a replay. The id stops one within the
tolerance.

The secret comes from an environment variable or a file, as other secrets do.
It must be at least 24 bytes and readable at startup, or the server does not
start. The file is read for each delivery, so replacing it rotates the secret.
It is never in an answer, a page, a log line or a metric.

### 8. Outbound requests

- **Internal addresses are refused** (`internal/netguard`), when the name is
  resolved and again when the socket connects, unless the webhook sets
  `allow_private_addresses`. Upstreams in the file are not guarded, only
  runtime ones; a webhook in the file is, because it carries data out and
  because one line then says that an internal receiver is meant.
- `https` is required, except with `allow_private_addresses`.
- No redirect is followed: the answer would choose where the event goes.
- One timeout (10 seconds) covers the whole attempt. At most 4 KiB of the
  answer is read, and thrown away: only the status is kept.
- Through an HTTP proxy the connection goes to the proxy, which resolves the
  name; the guard then checks only what the name resolves to here, and the
  proxy's own rules are the remaining control.

A URL's path and query often hold a token. The API and the UI show only its
scheme and host, and an error text never repeats it.

### 9. Who sees and does what

Admins and viewers see webhooks and deliveries with their bodies, as they see
the audit log. A failed attempt's error text can name internal addresses, so
viewers get a fixed text. Sending a test event or a delivery again is for
admins, and audited (`webhook_test`, `webhook_redeliver`). People with only a
role on single repositories (ADR 0063) see none of it: a delivery can name
other repositories.

## Consequences

- A change of content costs one insert per webhook that wants it, and a count
  of what waits, bounded by `max_pending`. Without webhooks it costs nothing.
- While replicas of the previous release run beside new ones, what happens on
  those sends no event.
- A webhook added today sends nothing about yesterday. A scan of an artifact
  scanned before reports only findings that are new.

## Alternatives considered

- **Sending from the request.** Simple, but it loses the event when the
  process dies, sends one for a change that rolls back, and makes a publish
  as slow as the receiver.
- **`LISTEN`/`NOTIFY`, or the replication feed.** A notification is gone when
  nobody listens. The feed has no actor and no refusals, and exists only on a
  replication source.
- **A row per refusal.** A client in a loop would fill the outbox and write
  to the database on every refused download.
- **An own signature header.** Receivers would have to write what libraries
  for the common format already do.
