# 0058 Signed replication feed pages

Date: 2026-12-19
Status: Accepted. Builds on ADR 0045 (replication) and ADR 0039 section 3
(the bundle signature and its keys). Issue #168.

## Context

ADR 0045 authenticates the change feed with TLS and a bearer credential,
per request (its section 6), and ADR 0039 section 8 says the feed "does
not reuse the manifest signature": both leave "signed feed pages, for a
feed relayed through an untrusted party" as a follow-up. That is enough
while the TLS connection of the target ends at the source. It is not when
something the target's operator does not trust sits in between and ends
the connection itself: a reverse proxy or API gateway run by another team
or company, a TLS-inspecting forward proxy at the edge of a DMZ, a
transfer service between two organisations. Call it the **relay**.

What the target takes from an answer today, and what a relay could do
with each:

| Taken from the answer | Read in | A relay that changes it |
|---|---|---|
| The page body (record lines) | `Puller.decodePage` | writes any version, file digest, dist-tag, tag or delete into the replica; the blobs it then serves match the digests it wrote |
| `Stowhouse-Feed-Next` | `Puller.fetchPage` | moves the cursor past changes the target never applies, deletes among them |
| `Stowhouse-Feed-Head` | `Puller.page` | hides lag |
| `Stowhouse-Feed-Horizon` | stored as `bootstrap_horizon` before the first page | makes a later prune look like the one the target started under |
| `Stowhouse-Install-Id` | compared with the stored one | none worth having (a change stops the loop) |
| The request's `after`, `limit`, `bootstrap` | sent by the target, read by the source | a page for another cursor; a `bootstrap` that turns a `410` into a page |
| A blob's bytes | `blob.Put(ctx, r, expected)` | nothing: the digest is checked as it is stored, and the digest comes from a record |
| An earlier answer, sent again | | re-applies an old page (below) |

Facts that shape the decision:

- **A page is built whole in memory and sent with its length** (ADR 0045
  section 2), so its digest is known before the first byte is sent.
- **Blobs are already verified by digest,** and every digest the target
  fetches comes from a record line of the page. Authenticating the page
  authenticates the blobs.
- **The target's writes are judged by its own rules** (ADR 0045 section
  7). That limits what forged content is admitted; it does not make a
  forged delete or a skipped cursor safe.
- **Everything the target does with a non-200 answer applies nothing:**
  the round fails, the cursor stays, and a retried refusal whose blob
  answers `404` is parked, not dropped.
- **The bundle signature exists:** Ed25519, PKCS#8 and PKIX PEM keys, key
  ids, a list of signatures for rotation, standard library only
  (`internal/bundle/sign.go`).
- **Old pages are not harmless.** The feed holds the latest change per
  key, so a page for cursor A read at an earlier time is a consistent
  earlier view: applying it and moving to its `next` loses nothing, since
  every later change has a higher sequence number. But a relay that keeps
  answering with old pages keeps a replica serving what the source has
  deleted, for as long as it likes, with answers that all verify.

## Decision

### 1. What is signed: a statement that binds the page to the request

A source that has signing keys adds one header to every `200` feed
answer:

```
Stowhouse-Feed-Signature: <base64 of {"statement": "<base64>", "signatures": [{"alg": "ed25519", "key_id": "<hex>", "sig": "<base64>"}]}>
```

`statement` is the exact bytes of this JSON object:

```json
{"v": 1, "install_id": "…", "repo": "npm-internal",
 "after": 120, "limit": 500, "bootstrap": -1, "nonce": "…",
 "next": 164, "head": 164, "horizon": 0,
 "body_sha256": "<hex SHA-256 of the body as sent>"}
```

- `repo`, `after`, `limit`, `bootstrap` and `nonce` are the request as the
  **source** received it (`bootstrap` is -1 when the request named none,
  `nonce` is empty when it named none);
- `install_id`, `next`, `head` and `horizon` are the values of the four
  headers;
- `body_sha256` covers every byte of the body.

Each signature is Ed25519 over the bytes `stowhouse-feed-page-v1\n`
followed by the statement's bytes. The prefix separates these signatures
from a bundle's, which are over `bundle.json` and can never begin with
it, so one key may serve both without a signature of one kind passing as
the other. The signature entry is ADR 0039's (`bundle.Signature`), the
key id the same SHA-256 of the PKIX public key.

The body, its media type and the four headers do not change. A target of
an earlier release, or one that trusts no keys, ignores the new header.

**The blob endpoint is not signed.** A blob is stored only under a digest
a signed record names, and `blob.Put` checks it.

**Answers other than `200` are not signed.** Each of them makes the target
apply nothing and keep its cursor, which a relay can bring about anyway by
not answering. The one that asks an operator to act, the `410` with
`reseed_required`, says in the target's error that it was not signed when
the target verifies pages, so nobody empties a replica on a relay's word.

### 2. Freshness: a nonce in the request

A target that verifies sends `nonce=<random>` with every feed request (26
characters from `crypto/rand`), and accepts the answer only when the
signed statement carries that nonce. An answer therefore verifies for one
request only: a recorded page cannot be sent again, to this target or
another, and no clock is compared. The source accepts a nonce of 1 to 64
characters of `A-Z a-z 0-9 - _` and refuses any other with `400`; it
signs whatever nonce it was given, also none.

What remains to a relay is delay within one request (bounded by the
target's response-header and idle timeouts, ADR 0045 section 7) and not
answering at all, which `stowhouse_replication_lag_seconds` shows.

The price: the relay must be online and pass the query string and the
response header through. A store-and-forward path (a diode, a courier)
cannot carry a nonce; that path is a bundle's (ADR 0039), which is signed
as a whole.

### 3. The target: `trusted_keys` makes the signature required

```yaml
- name: npm-internal
  format: npm
  type: hosted
  replication:
    source_url: https://relay.partner.example/stowhouse
    trusted_keys: [/etc/stowhouse/feed-signing.pub]   # PKIX PEM Ed25519, as import's --trusted-key
```

With `trusted_keys` (1 to 8 files, read when the server starts; a file
that is missing or not one Ed25519 public key stops the start), the
puller:

1. sends the nonce;
2. refuses an answer without the header, with a header over 16 KiB, with
   an envelope or statement that does not decode strictly, or in which no
   signature verifies under a trusted key. As for a bundle, one signature
   that verifies is enough and others may fail (a retired key's);
3. refuses a statement whose `v` is not 1, or whose `repo`, `after`,
   `limit`, `bootstrap` or `nonce` differ from what it sent;
4. takes the install id, `next`, `head` and `horizon` **from the
   statement**. The four headers are not read: a relay may change or drop
   them;
5. hashes the body as it reads it and compares the digest with
   `body_sha256` once the page is decoded, before a blob is fetched, a
   state row is written or a line is applied.

Any of these fails the round with `reason="signature"`
(`ErrSignature`); the cursor stays and nothing is applied, as for any
failed page. Step 5 comes after decoding because the page is read as a
stream and never held as bytes; the decoders are strict, bounded and
fuzzed (ADR 0045 section 7), and a body that fails to decode is reported
as `decode`, also when the cause is a relay's change.

Without `trusted_keys` nothing changes: no nonce is sent and the header is
ignored.

### 4. The source: `replication.signing_key_envs`

```yaml
replication:
  source: true
  signing_key_envs: [STOWHOUSE_FEED_SIGNING_KEY]   # each holds a PKCS#8 PEM Ed25519 private key
```

1 to 8 names of environment variables, as `stowhouse export
--signing-key-env` takes them; it needs `source: true`. Every page is
signed with every key, so a new key is added on the source, then trusted
on the targets, then the old one removed, with no page refused in between.
A variable that is unset or does not hold a key stops the server at start,
and the key's value is never logged; its key id is, once, at start. The
names join the variables `runtime_repositories.credential_env` may not
list.

Signing costs one SHA-256 over the page (at most about 48 MiB) and one
Ed25519 signature per key, on a request that already reads the page from
the database.

### 5. What this does and does not give

Given: a target with `trusted_keys` applies only pages its source built
for the request it made, whole and unchanged, whoever carried them.

Not given:

- **Confidentiality.** The relay reads every record and blob.
- **The credential.** The relay sees the bearer credential the target
  sends, unless the relay holds its own for the source and the target one
  for the relay. With it the relay can read the feed and blobs of the
  repositories it grants, which it can read in passing anyway, and nothing
  else: `replicate` grants no write (ADR 0045 section 6). Use a credential
  that grants `replicate` on the relayed repositories only.
- **Availability.** A relay can fail any round.
- **A check on the source.** A source whose key is stolen or that is
  itself compromised signs what it likes; the target's own rules still
  judge every unit (ADR 0045 section 7).

### Alternatives

The scores are in the pull request that adds this ADR; in short:

- **Where the signature travels.** A response header over a statement
  with the body's digest (chosen); the page wrapped in a signed envelope
  body or closed by a signature line (every target of an earlier release
  refuses the page; a line kind the record format does not have); HTTP
  Message Signatures (RFC 9421: a canonicalisation of header fields and a
  `Content-Digest` to implement and fuzz for one endpoint, and the request
  binding still needs its own field); one signature per record (does not
  cover the cursor, the horizon or which records are absent, so a relay
  could still drop a delete).
- **Freshness.** None (a relay can hold a replica at any earlier state
  for good); a signed time with a largest age on the target (needs the two
  clocks to agree, and still allows replay inside the window); a nonce
  (chosen: exact, no clock; costs store-and-forward relays, which bundles
  serve).
- **Keys.** The bundle key format with its own configuration keys and a
  context prefix (chosen); sigstore keyless (needs Fulcio, Rekor and a
  fresh trusted root on both sides of a link that is there because the
  sides are apart: ADR 0039's reason); deriving trust from the source's
  TLS certificate (the relay ends TLS, so the target never sees it).
- **An unsigned page on a target with `trusted_keys`.** Refused (chosen);
  accepted with a warning during a migration (a relay that strips the
  header would then turn verification off).
- **Signing error answers.** Not signed (chosen, section 1); signed (a
  second statement shape and signing on the paths that answer before the
  feed is read, for answers that apply nothing).

## Consequences

- Replication can cross a party that ends TLS, with one variable on the
  source and one key file on each target. Nothing changes for
  installations that set neither.
- A relay that changes, replays or strips anything makes the round fail
  with `stowhouse_replication_errors_total{reason="signature"}`; it does
  not clear by itself and belongs with the alerts that need a person.
- **Rollout order:** every replica of the source gets the key first (a
  replica without it answers unsigned pages, which a verifying target
  refuses round by round until it reaches one that signs); then the
  targets set `trusted_keys`.
- A relay must forward the query string and `Stowhouse-Feed-Signature`,
  and must not rewrite the body (no recompression that changes the bytes
  the target reads: `Content-Encoding` handled by the HTTP client is
  undone before hashing, a rewritten body is not).
- API contract: the feed gains the `nonce` parameter and the
  `Stowhouse-Feed-Signature` header, and a repository's `replication`
  block `trusted_keys`. No migration: the target stores nothing new.
- New configuration keys `replication.signing_key_envs` (top level) and
  `replication.trusted_keys` (repository). No new dependencies.
- Not done: signing a page with a sigstore identity, the follow-up ADR
  0039 section 9 already records for bundles; it would be another entry
  kind in `signatures`.

| Predicate | Test |
|---|---|
| A statement signed by one key opens under it and under no other; any changed byte of the header, the statement or a signature is refused; a bundle's signature is not a page's | `replication.TestSignStatement` |
| Envelope and statement decode strictly; bounds; fuzz | `replication.TestOpenSignatureRefusals`, `replication.FuzzOpenSignature` |
| A source with keys signs every page over the request it received and the body it sent; one without sends no header; a bad nonce is `400` | `replication.TestSourceSignsPages` |
| A verifying target replicates through a relay that passes everything on, and takes the cursor from the statement when the relay rewrites the headers | `replication.TestSignedFeedThroughRelay` |
| A relay that changes the body, strips or forges the signature, replays an earlier answer, or changes `after`, `limit`, `bootstrap` or the repository of the request is refused: nothing applied, no state written, cursor kept, `reason="signature"` | `replication.TestSignedFeedRefusals` |
| An unsigned source is refused by a verifying target; a signing source is accepted by a target that trusts no keys | `replication.TestSignedFeedCompatibility` |
| Rotation: two signing keys, a target trusting either | `replication.TestSignedFeedRotation` |
| An unsigned `410` says so | `replication.TestSignedFeedReseedUnsigned` |
| Keys from the environment and from files; every refusal; no key material in an error | `replication.TestSignerFromEnv`, `replication.TestLoadVerifier` |
| Configuration: `signing_key_envs` and `trusted_keys`, their refusals, the reserved variables, the clone | `config.TestReplicationSigningConfig` |
| Two nodes and a tampering relay in between | `server.TestReplicationSignedThroughRelay` |
| A source whose signing variable is unset, or a target whose key file is missing, does not start | `server.TestReplicationSigningStartup` |
