# 0115 Maven OpenPGP signatures and npm registry signatures

Date: 2026-12-24
Status: Accepted (issue #396). Extends ADR 0034 (the `signature` rule) and
ADR 0024 (stages, evidence). Amends ADR 0027, which left the signature
beside a Maven file unverified.

## Context

The `signature` rule verifies sigstore bundles and Notary Project
signatures. Two ecosystems publish older signatures on nearly everything
they hold, and stowhouse passed both through unread:

- Maven Central requires a detached OpenPGP signature, `<file>.asc`, beside
  every file. Maven itself does not check it.
- An npm registry signs `<name>@<version>:<dist.integrity>` of every version
  with ECDSA P-256, lists the signatures in `dist.signatures` and its keys at
  `/-/npm/v1/keys`. `npm install` does not check it; only
  `npm audit signatures` does.

## Decision

### 1. Two more blocks of the `signature` rule

`signature.pgp` applies to Maven repositories, `signature.npm_registry` to
npm repositories, and each is ignored elsewhere, where the rule judges
bundles as before. A rule needs at least one kind of signer. With several, an
artifact is allowed on any one that verifies. A rule without the new blocks
takes the same path as before and gives the same verdicts.

The signatures are not stored as attestations: they are not bundles, and the
artifacts they belong to already carry them. The format handler hands them to
the rule in the request's context, with functions that fetch only when a rule
asks and no cached decision answers.

### 2. A wrong signature refuses; an absent one follows a setting

`missing: refuse` (the default) or `allow`. Whatever it says, a signature that
is malformed, does not verify, or is by a key the rule does not trust is
refused, and `on_error` cannot turn that into an allow. When nobody can say
whether there is a signature (upstream is down), `on_error` decides, and
`missing` does not apply.

`missing: allow` stops a mistake, not an attacker: whoever can replace a file
can also remove its signature.

### 3. Maven: keys per groupId

OpenPGP does not say which key may sign which artifact, so the rule does.
`trusted_keys` maps groupId patterns to keys: a groupId, `com.acme.*` for
those below it, or `*`. The most specific pattern decides alone, so a key
trusted for `*` does not sign for a groupId with an entry of its own.
`unlisted_groups` (default `refuse`) covers a groupId that no pattern matches.
Keys are written in the rule, armored. They are therefore part of the rule
set's hash, and a changed key takes effect at once. Nothing is fetched from a
key server: a key server says that a key exists, not that it is the
publisher's.

The verification is `internal/pgp`'s, as for apt and rpm: no SHA-1 or MD5, no
DSA, RSA of 2048 bits or more, and the key valid when the signature was made.
Old artifacts on Central are often signed with DSA or SHA-1. They are refused.

### 4. Maven: the rule needs the bytes

A signature covers the file, not a digest that upstream states. A proxy
therefore judges a file twice when a rule has a `pgp` block. Before the fetch
every other rule judges, and the `pgp` part passes with a verdict that is
cached apart from the file's (`VersionInfo.ContentPending`), so a version that
another rule refuses is still never fetched. After the fetch, the rule judges
the stored file with its digest and the `.asc`, fetched through the same
client (SSRF guard, checksum check, 64 KiB bound) and cached as a file of the
version. Nothing reaches the client before the second verdict.
`Engine.NeedsContent` tells the handler; without the block nothing changes,
and no `.asc` is requested.

A question about a version (ADR 0091) gets the second verdict too when the
file is in the cache. Otherwise its answer is `unknown`, naming the file,
because content is never fetched to answer.

Signature files themselves (`.asc`, `.sigstore`, `.sigstore.json`) are served
without one of their own.

### 5. Maven hosted: judged when read, checked when signed

`mvn deploy` uploads each file in its own request, and the `.asc` after the
file it signs. Refusing a file for its missing signature would refuse every
deploy. So:

| Moment | Check |
|---|---|
| PUT of a file | Accepted. A groupId without a key is refused, unless allowed. |
| PUT of its `.asc` | Verified against the stored file. A wrong one is refused with 403 and not stored. |
| PUT of an `.asc` before its file | Accepted, and judged when the file is read. |
| Download | Judged with the stored `.asc`. Without one, `missing` decides. |
| Promotion, bundle import | Every file is judged with the `.asc` that comes with it. |

A deploy that fails halfway leaves files that nobody can download, which is
the safe way round. With `missing: allow`, a file whose wrong signature was
refused is served as unsigned. A refusal is never remembered for a hosted file
(`refusal_ttl`), since its signature may be the next request.

A promotion out of a proxy's cache takes what the cache holds: the `.asc` is
there when the proxy has the rule, or when a client asked for it.

### 6. npm: where the keys come from

Either `keys`, pinned in the rule, or `fetch_keys: true`, which reads the
upstream's `/-/npm/v1/keys`. One must be chosen; there is no default, because
they protect against different things.

- **Pinned keys** protect against anyone who does not hold the registry's
  signing key: a mirror or proxy between stowhouse and the registry that
  changes a version, and a compromised upstream.
- **Fetched keys** come from where the packument and the tarball come from.
  Whoever controls that upstream can replace the key, the signature and the
  tarball together, and the rule allows it. They catch corruption, a mirror
  that passes the keys on unchanged, and a change to a cached packument alone.

Neither says anything about who wrote the package: the registry signs what it
was given. That is what the `provenance` rule is for.

A signature by a pinned or listed key must verify, and there must be one. A
signature by an unknown key is passed over when another verifies, so that a
registry can start to sign with its next key; alone, it is refused. An
upstream that lists no keys has nothing to check against, so `missing`
decides. Keys that cannot be read are an error (`on_error`).

A key with `expires` signs only versions published before that time, which is
the rule of npm's own client. npmjs.org's first key expired in 2025 and most
of the registry is signed with it. The publish time comes from the packument
and is not signed: whoever holds an expired key can date a version back. Leave
an expired key out of `keys` to refuse what it signed.

The signature covers `dist.integrity`, so the rule requires that to have the
SHA-512 the tarball is checked against. A version with only a SHA-1 is
refused.

### 7. Listings

A listing (packument, `maven-metadata.xml`) shows every version, whether it is
signed or not, and the refusal comes at the download, as ADR 0034 decided for
bundles. Judging a listing by signature would cost a fetch per version for
Maven.

## Consequences

- A hosted npm repository has no registry signatures, so its versions follow
  `missing`. Use the block on proxies.
- With a `pgp` rule the first download of a Maven file costs a second upstream
  request, and the file is read once more to verify it. The verdict is then
  cached for `decision_cache_ttl`. A refused file is judged again at each
  request unless `refusal_ttl` is set.
- An upstream that wrongly answers 404 for an `.asc` makes the file unsigned.
  With `missing: refuse` that is a refusal that heals.
- A key removed at the upstream (`fetch_keys`) counts once the cached key
  document (`metadata_ttl`) and the cached verdict expire.
- Deleting an `.asc` from a hosted repository takes effect when the cached
  verdict expires. The bytes it allowed are the bytes that were signed.

## Alternatives

- **Fetching Maven keys from a key server, or trust on first use.** Neither
  says that a key belongs to the publisher.
- **Refusing a hosted file until its signature arrives in the same request.**
  Maven's protocol has no such request.
- **A `maven-pgp` and an `npm-signature` rule type.** One rule that accepts
  "a sigstore bundle or an OpenPGP signature" would be impossible, since every
  rule must allow.
- **Checking signatures in listings.** See section 7. It can be added for npm,
  whose packument has the signatures.
