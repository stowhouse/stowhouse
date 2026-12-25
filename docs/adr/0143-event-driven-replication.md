# 0143 Event-driven replication: the source notifies, the target still pulls

Date: 2026-12-25
Status: Accepted. Amends ADR 0045, whose section 7 said "Pull, not push".

## Context

Replication between installations (ADR 0045) is a pull: every `interval` a target
asks its source for the change feed past its cursor. A publish reaches the mirror
after half an interval on average, and a short interval is a request per repository
per replica every few seconds whether or not anything changed. Products that push
(Artifactory's event-based push replication, Nexus's replication) deliver within
seconds, and "is the artifact on the mirror yet" is the question a release pipeline
asks next.

ADR 0045 chose the pull for reasons that still hold: the source keeps no state per
target and holds no credential for it, a target catches up after any outage from its
cursor, and what a target applies it has fetched itself, with its own credential,
under its own rules. Pushing content would give all of that up: the source would hold
write credentials for every mirror, a mirror would expose a write path, and a lost
push would need a redelivery queue.

Two more things were open. ADR 0045 was written when stowhouse hosted npm, PyPI, OCI
and generic repositories; ten formats came later, and nothing said, or tested, that
they replicate. And nothing showed an operator how far behind a mirror is except a
gauge on each replica.

## Decision

1. **A notification is a hint to pull, and carries nothing else.** A source that
   lists a target tells it "the feed of repository R has reached position N". The
   target then runs the pull it would have run at its next interval. The pull is
   the only path content, metadata and deletes take. A notification that is lost,
   late, duplicated, replayed or forged costs latency, or one read of the cursor,
   and cannot change what a target holds. ADR 0045's guarantees are unchanged,
   and so is its sentence that the source needs no credentials for a target. What
   changes is "needs no route to it": a source that notifies needs one, and an
   installation without one leaves notifications off and loses nothing.

2. **The source knows its targets from its own file.**

   ```yaml
   replication:
     source: true
     notify:
       - name: eu
         url: https://stowhouse.eu.example.com
         repositories: [npm-internal]
         secret_env: STOWHOUSE_REPLICATION_NOTIFY_SECRET   # or secret_file
         allow_private_addresses: false
         timeout: 10s
         check_interval: 5s
   ```

   No table and no registration protocol: nothing is stored per target. Each
   source replica remembers, in memory, the position it last told each target.
   At most 32 targets. Off by default.

3. **Notifications are signed with a secret both sides hold**, in the scheme
   webhooks use (ADR 0068, Standard Webhooks: HMAC-SHA256 over an id, the time and
   the body). `internal/webhook` exports its signing and verifying for this; no new
   scheme and no new dependency. The target names the secret on each replicated
   repository (`notify_secret_env` or `notify_secret_file`), and serves
   `POST /api/v1/replication/notify` only if at least one repository has one. The
   feed's signing keys (ADR 0058) were not used: they are Ed25519 keys that prove
   what a page says to a target that does not trust a relay, and a target without
   `trusted_keys` has none of the source's keys; a shared secret is what a webhook
   receiver already is.

   The body is `{"install_id", "repository", "head", "changed_at"}`, at most 4 KiB.
   The target answers 401, with one message and after the same work, to a
   notification that is unsigned, signed with another secret, older or newer than
   five minutes, or that names a repository it does not replicate: the endpoint
   takes no token and does not say which repositories exist. A notification whose
   `install_id` is not the one the repository's cursor belongs to is answered
   `ignored`; the pull would refuse that source anyway.

4. **Replay needs no nonce store.** A notification is idempotent by what it says:
   a target whose cursor has reached `head` answers `current` and starts nothing.
   Within the five minutes a captured notification can make a target ask its
   source once, which the interval does anyway. A `head` beyond the feed's end
   cannot hold a target: a round that reads to the end of the feed has done what
   any notification could ask.

5. **The outbound call is guarded as a webhook's is.** It goes to the configured
   URL only, through `netguard`: no redirects, no credentials in the URL, and a
   name that resolves to a loopback, private, link-local or metadata address is
   refused at connect time unless `allow_private_addresses` is set. The answer is
   read to 64 KiB. Plain http to another machine is allowed, as for webhooks,
   because the body holds no secret and no content.

6. **Bursts are told of once.** The source waits 100 ms after a change and sends
   the newest position. The target keeps one pending notification per repository
   (the highest position) in a channel of one.

7. **Several replicas on either side.** On the source, the replica that served a
   write tells the targets at once; the others see the new position at
   `check_interval` (default 5 s) and tell again, which costs a target that has
   pulled one cursor read. Coordinating the replicas so that only one tells would
   need shared state for a saving of one small request. A starting replica tells
   every target its current positions, which makes good a notification lost to a
   restart. On the target, the replica that receives a notification pulls. If
   another replica holds the repository's lock, that round may have asked the
   source before the change, so the notified replica looks at the stored cursor
   and tries again until it has reached the position, for at most one interval.
   A notified pull that fails is tried again at growing distances (to 30 s) for at
   most one interval, because the source will not repeat news it delivered. A
   target that cannot be reached is retried at doubling distances up to five
   minutes.

8. **Lag is stored, and shown.** `replication_state` gains `source_head` (the
   feed's highest position when the target last asked) and `caught_up_at` (when a
   round last left the target with all the feed had); migration 0074. Lag is the
   time since `caught_up_at`. `GET /api/v1/replication/status` returns cursor,
   head, how far behind and lag for each replicated repository, and on a source
   the targets it notifies (without their URLs); the repository's page shows the
   same. Because the row is shared, every replica answers alike. Metrics: accepted
   and refused notifications, sent notifications by result, and two histograms,
   from a notification's arrival and from the source's recording of the change to
   the target holding it.

9. **"Replicate now" is a notification asked for by hand.**
   `POST /api/v1/replication/push` on the source (admin) notifies the targets
   whether or not they were told, and returns each target's answer: the cursor of
   each of its repositories that replicate the one asked about. With
   `wait_seconds` (at most 20 a request) it asks again until they have caught up.
   `stowhouse replication push [-wait D] [REPO...]` does the same and exits 1
   when a target could not be told or is still behind. It is named push because
   that is what operators look for; it pushes a position, never content.

10. **Every hosted format replicates, and is now tested to.** No format needed a
    change: the feed is written by triggers on the tables all hosted formats share,
    the applier writes those tables through bundle import's path, which checks
    each file's path with the format's own rule, and every format generates its
    indexes from them. What was missing was proof.
    `TestReplicationFormats` publishes Maven (a release and SNAPSHOT builds), apt,
    rpm, apk, NuGet, Helm, conda, RubyGems, Composer, pub, Swift, Conan and Terraform on one
    installation and fetches each from another through the format's protocol, with
    the real client where the machine has one. `docs/operations.md` has the matrix.

11. **A signed index is the target's, signed with the target's key.** apt, rpm,
    apk and Terraform sign what they generate. A target generates its indexes from
    what it holds and signs them with its own key; the source's signatures are not
    mirrored. A target can hold less than its source at any moment (a version its
    policy refuses, a record on the retry list, a page not yet applied), so the
    source's signature would be over an index the target does not serve. Mirroring
    it would also need byte-identical index generation across releases for ever,
    or the source's private key on every mirror. Clients of a mirror trust the
    mirror's key; an operator who wants one key everywhere configures the same key
    on each installation, and that is then their decision about where the private
    key lives. Signatures inside the content (an rpm's own, a Helm `.prov`,
    provenance, cosign) are content and arrive unchanged.

12. **Credentials and access are not replicated, in any form.** Tokens (robot,
    personal, agent-run), users, groups, custom roles, role bindings, sessions,
    workload identity and client certificate rules, upstream credentials and
    signing keys stay where they were made. A mirror decides who reads it. A
    feature that copied them would turn a compromise of one installation, or of
    the feed's path, into one of all, and nothing in the feed or in a notification
    carries them.

The trash (ADR 0137) and content inspection (ADR 0140) are unchanged: a delete
the feed brings is final on a target, and a target inspects what it holds itself.

## What was deliberately not built

- **Pushing content.** See the context. The name "push" is used for decision 9
  only.
- **Bi-directional or multi-master ("federated") repositories.** A replicated
  repository stays read-only (`hosted.deployment: read_only`), and two
  installations that accept publishes to the same repository are refused as
  before: the second's first pull finds content and stops (`not_empty`). This is
  the largest thing not built here, and a correct design needs all of the
  following, none of which the feed has today.
  - *An identity for a change that is more than a position in one source's feed.*
    The cursor is a sequence number of one installation. With two writers a change
    needs an origin and a version of its own (a vector clock per key, or a hybrid
    logical clock with the origin as a tie-break), carried in the record, so that a
    change is not echoed back to where it came from and two sites can tell
    "newer" from "concurrent".
  - *Conflict rules per format.* Most formats make a version immutable (npm,
    PyPI files, Maven releases, Cargo, NuGet, Go, gems, Conan revisions, images by
    digest). There, two sites publishing the same version with different bytes is
    a conflict that can be detected (the digests differ) and cannot be merged: one
    site's clients already installed the other bytes. The honest outcomes are to
    refuse the second at replication time and alert, or to reserve a version to
    the site that first claims it, which needs agreement between sites before the
    publish returns. The mutable parts need a rule each: npm dist-tags, OCI tags
    and Maven SNAPSHOT builds can take last-writer-wins by the logical clock;
    generic files that may be overwritten likewise; apt's assignment of a package
    to distributions is a set that merges. Deprecations, yanks and custom
    properties are fields, with last-writer-wins per field.
  - *Delete against publish.* Today a delete is a tombstone in one feed and a
    target obeys it. With two writers a delete at one site and a publish of the
    same key at the other are concurrent, and the order they are applied in must
    not decide the outcome. That needs tombstones that carry the clock of what
    they deleted (so a later publish survives an earlier delete and not the other
    way round), kept until every site has seen them, where today's tombstone
    pruning (`tombstone_retention`) assumes one source and a re-seed for a target
    that fell behind. Retention would have to run at one site, or be a delete like
    any other.
  - *Policy.* A target applies its own rules and may refuse a record. Two sites
    with different rules would never converge, and a refusal at one would have to
    be carried as state, not as an entry on a retry list.
  - *Name claims, quotas and releases* span repositories and are decided per
    installation today.
  Immutable-version formats make most conflicts detectable, which makes an
  active-active design feasible. It is a new replication protocol and not an
  option of this one, and a version of it that resolves conflicts silently would
  serve different bytes for one version at two sites. Until it exists: one site
  publishes and the others mirror, or each site has its own hosted repository and
  a group over its own and the mirrors of the others.
- **Build records and release records** (ADR 0112, 0127) on the mirror. They do
  not fit the feed: it is per repository and authorized per repository by the
  `replicate` scope, and a release spans repositories, names them as the source
  does (a target may use other names, `source_repo`), and records promotions by
  ids of the source's promotion log; a build record is a statement of the
  source's CI, bound to who may record under its name there. Carrying them needs
  a feed of its own with its own authorization, name mapping, and a rule for a
  release whose repositories a target replicates only in part. What does work: a
  promotion is an ordinary publish into the repositories it promotes to, so where
  those are replicated the promoted content is on the mirror, and the release's
  signed manifest can be saved on the source (`stowhouse release manifest`) and
  verified anywhere (`stowhouse release verify`).
- **Targets that register themselves** with a source, or discovery of targets
  from the credentials that read the feed. Both put state about targets, and a
  URL a caller chose, on the source: the route to request forgery that a URL in
  the operator's file does not open.
- **A notification over the target's own connection** (long polling or a stream
  on the feed), which would need no route from source to target. It holds a
  connection per repository and replica open on the source, through every proxy
  in between. It remains the way to serve a target behind NAT, should one need
  seconds.
- **Exactly-once notification**, a queue, or a delivery log. The interval is the
  redelivery.
- **Rate limiting of the notify endpoint.** It is outside `server.rate_limits`,
  as the feed is; a refused request costs a read of 4 KiB and one HMAC.
- **Replicating repositories created at runtime**, and listing targets through
  the admin API: both keys are in the file only.
- **A shorter retry after a failed interval round.** A round that fails without a
  notification still waits for the interval, as before.

## Alternatives

- **Short intervals.** They work, and cost a request per repository per replica
  per interval for ever, on both sides.
- **Reusing webhooks as they are** (an operator points a webhook of the source at
  the target). The events are per package and carry names; the receiver would
  have to map them to repositories, and the delivery queue and its retries are
  more than a hint needs. The signing is reused.
- **Authenticating notifications with a token of the target.** The source would
  hold a credential for every mirror, which ADR 0045 avoided on purpose. A shared
  secret that only makes a mirror pull is worth nothing else.
- **Mirroring the source's signed indexes.** See decision 11.

## Consequences

- A publish is on a notified mirror in about the time of one pull, and an
  operator can set long intervals. A long interval makes a lost notification, or
  an error that outlasts the retries of decision 7, cost that interval.
- A source that notifies needs a route to its targets, and one more secret per
  target. The secret is in two places and is rotated in both.
- The target has one more unauthenticated endpoint, when a repository has a
  secret. It can make the target pull and cannot make it accept anything.
- Each source replica sends its own notification of a change; a target with many
  repositories and a source with many replicas sees that many small requests.
- `replication_state` has two more columns. A target of the previous release
  ignores them, and answers a notification with 404.
- The format matrix is now a tested statement. A new hosted format must be added
  to `TestReplicationFormats`.
