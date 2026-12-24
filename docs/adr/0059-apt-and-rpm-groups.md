# 0059 apt and rpm group repositories: merged indexes signed by the group's own key

Date: 2026-12-21
Status: Accepted; amended below (two signing keys and named ones, 2026-12-24, ADR 0111;
source packages, updateinfo, comps, flat and multi-path members, 2026-12-24, ADR 0123)

## Context

ADRs 0048 and 0050 gave apt and rpm hosted repositories, and ADRs 0037 and
0047 the proxies. Both kept `type: group` refused for the two formats, for
one reason: a group serves one index over several members, and an index
that lists a hosted package and a Debian or Fedora package at once cannot
carry the upstream's signature. It must be signed by stowhouse, which turns
the proxies' pass-through trust model into "stowhouse vouches for upstream
packages". Issue #132 (GRP-2) asks for that decision, and for the group:
one URL that serves an internal package from a hosted member and a public
one from a proxy to `apt-get` and `dnf`, and does not serve a public
package published under an internal name (dependency confusion, ADR 0019).

The npm, PyPI, Maven and OCI groups (`internal/group`) merge per-request
documents and stream artifacts. An apt or rpm client instead reads a few
large, signed, mutually consistent index files (Release and its Packages,
repomd.xml and its primary, filelists and other) and then asks for packages
by the paths those indexes list. The group therefore has to build the
indexes, not relay one member's, and has to answer package requests from
what its own indexes list.

Every choice below was settled with a weighted matrix (correctness and
safety 0.35, compatibility with existing deployments and contracts 0.25,
operating cost and performance 0.20, implementation risk and size 0.20;
scores 1 to 5; within 0.2 the option easier to reverse).

## Decision

### 1. Who signs a merged index

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. The group's own key (`signing_key_env`)** | 5 | 5 | 4 | 4 | **4.60** |
| B. The key of the writable hosted member | 3 | 3 | 5 | 4 | 3.60 |
| C. Unsigned merged indexes (clients set `trusted=yes`, `repo_gpgcheck=0`) | 1 | 3 | 5 | 5 | 3.10 |

- A: a group that holds its own key can be rotated, and revoked, without
  touching a hosted member; a client trusts the group's key for exactly the
  set of packages the group serves. The configuration is the one hosted
  repositories have (`apt.signing_key_env`, `rpm.signing_key_env`); the
  key is read at startup and its fingerprint logged.
- B: two repositories would share a key, a group without a writable member
  would have none, and revoking the member's key would break the group.
- C: apt refuses an unsigned repository unless the client switches checks
  off, and the checks are the point of the index.

Chosen: A. Proxy members keep verifying upstream before the merge: a group
reads a member only through the member's own handler, which has verified
the Release (apt) or repomd.xml (rpm) against the member's keyring and each
index file against the digest that Release lists. Stowhouse's signature
therefore means "every package listed here was listed by an index its
member verified", the statement the proxy already makes by serving it. The
group's public key is served at `archive-key.asc` (apt) and
`repodata/repomd.xml.key` (rpm), as on hosted repositories. Package files
keep the checks of their member (checksum against the verified index,
policy, audit).

### 2. How a group reads its members

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. In process, through each member's handler** | 5 | 5 | 4 | 4 | **4.60** |
| B. Members' stores and upstream clients directly | 3 | 4 | 4 | 1 | 3.05 |
| C. Relay the first member's index, no merge | 2 | 5 | 5 | 5 | 3.95 |

- A: `internal/group` already hands members in-process requests with the
  group's authorization; a member's policy, quota, claims, verification and
  audit stay where they are. A refusal, a missing member and an upstream
  failure are told apart by the status as for the other formats.
- B would reimplement verification and policy of two formats in a third
  place.
- C serves hosted or public packages, never both: the exit criterion
  fails.

Chosen: A. A group builds an index by asking each member, in order, for
its own indexes below the group's mount, merging, and signing the result.
A hosted member that fails fails the request (without it the group cannot
tell an internal name from a public one); a proxy member that fails with an
error also fails it (a signed index that silently lacks a member's packages
is not the index the operator configured); a member that answers 404 for a
distribution simply has nothing there.

### 3. Names owned by hosted members

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. A name a hosted member lists, has claimed or an exclusive pattern matches is left out of every proxy's contribution** | 5 | 4 | 4 | 4 | **4.35** |
| B. Only the versions a hosted member lists are hosted's; proxies add the rest | 1 | 5 | 5 | 4 | 3.40 |
| C. Merge everything; higher version wins (apt and dnf pick it) | 1 | 5 | 5 | 5 | 3.60 |

- A is the rule of `internal/group` (ADR 0019): a name that exists in a
  hosted member, as content or as a claim, is never asked of a proxy.
- B and C let `acme-lib 99.0` from a public archive outrank the internal
  `acme-lib 1.4`: the attack the rule exists for.

Chosen: A. Hosted members are asked first. The names they own are those of
their own indexes, those in `meta.HostedClaim` (a publish now claims the
name, as npm, PyPI and Maven publishes do: a name stays claimed after every
version is deleted, until an admin releases it) and those the group's
`exclusive` patterns match (now accepted for apt and rpm groups; an apt
name is lowercase). Among the remaining entries the first member to list a
package (apt: `Package`, `Version`, `Architecture`; rpm: name, epoch,
version, release, architecture) or a file path keeps it; later duplicates
are left out, so hosted first.

Apt publishes and rpm publishes claim their package name from this release
on. Bundle export, import and replication carry the claim records for the
two formats (`needClaim`), so a replication target must run this release
before its source publishes to a hosted apt or rpm repository.

### 4. Package files are served from the member the merged index names

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. A path listed by the group's index is asked of the member that contributed it** | 5 | 5 | 4 | 4 | **4.60** |
| B. Ask members in order until one has the path | 3 | 5 | 4 | 5 | 4.10 |
| C. Rewrite each Filename or location to name its member | 4 | 2 | 4 | 3 | 3.30 |

- A: a request for a path the index does not list is 404, so a public
  package under an internal name cannot be fetched by guessing its URL, and
  two members holding one path with different bytes cannot swap them.
- B serves a proxy's file where an earlier hosted member happens to lack the
  path.
- C changes the paths clients cache and breaks mirrors of the group.

Chosen: A. The group keeps, per snapshot, the member of every path it
listed. A path not in the cached snapshots makes the group look at its
members again (at most once a second) before it answers 404. The member
receives the client's request unchanged (method, `Range`, conditionals), so
its checks, policy refusal (403) and audit are those of a direct request.
`apt-get` and `dnf` therefore see the same status for a refused version as
on the proxy. Source packages (`.dsc` and tarballs) are not merged: a group
serves binary packages only (not done, below).

### 5. Index freshness, determinism and by-hash

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. A snapshot per distribution (apt) or per group (rpm), keyed by the members' own index digests; a request for a Release or an index not by hash revalidates the key; bytes are a function of the members' indexes; replaced indexes stay served by hash from memory for an hour** | 4 | 5 | 4 | 4 | **4.25** |
| B. Rebuild on a timer | 3 | 5 | 3 | 5 | 3.90 |
| C. Share replaced indexes in the database (ADR 0054) | 5 | 3 | 3 | 2 | 3.50 |

- A: a publish to a hosted member changes its Release (apt) or repomd.xml
  (rpm), so the next request builds a new snapshot; nothing is served
  stale. The Release `Date` is the newest of the members' (never backwards,
  and equal on every replica), `Valid-Until` the earliest member's, and the
  rpm `revision` the newest member's: two replicas that see the same member
  indexes build the same Packages, Release and repomd bytes (only the
  signature's creation time differs). By-hash serves an index a publish
  just replaced to a client that read the older InRelease (the history of
  hosted apt repositories, `keepSuperseded`).
- C needs a table and a migration for a group's output, which is derivable
  from its members; ADR 0054 shares hosted indexes because they cannot be
  rebuilt after a publish. A group's can, but not from members that have
  moved on: with several replicas a by-hash request that reaches a replica
  that never built the earlier snapshot is a 404, apt retries the update
  (not done, below).

### 6. Configuration

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. `apt.signing_key_env` and `apt.distributions` on the group; `rpm.signing_key_env`; nothing else new** | 5 | 5 | 5 | 4 | **4.80** |
| B. Also `components` and `architectures` per group | 4 | 4 | 4 | 3 | 3.80 |
| C. Distributions taken from the members | 3 | 4 | 4 | 3 | 3.45 |

- A: an operator names the distributions the group signs (a Release is a
  per-distribution document) and the key; components and architectures are
  what the members list, so nothing can disagree with a member. The keys
  exist already, so the schema v1.0 freezes gains no field.
- C would let a member's configuration change what a group signs.

Chosen: A. An apt group refuses `keyring_files`, `keys`, `flat`,
`component` and `components`. An rpm group refuses `keyring_files`, `keys`,
`paths` and `allow_sha1`. Members of an apt group cannot be flat
repositories, and members of an rpm group cannot use `rpm.paths`: the group
merges one `dists/` or one `repodata/` per member. Like hosted repositories,
apt and rpm groups are configured in the file only: `signing_key_env` is
refused in a runtime repository. Writes (`PUT` and `DELETE`) go to
`writable_member`, as in every group.

### 7. What the rpm merge carries

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. primary, filelists and other, merged and regenerated; other data types left out** | 4 | 4 | 4 | 4 | **4.00** |
| B. Only primary | 3 | 2 | 5 | 5 | 3.55 |
| C. Everything, including updateinfo and comps (merged by id) | 4 | 5 | 2 | 1 | 3.25 |

- A: dnf needs primary for resolution, filelists for file dependencies and
  `dnf provides /path`, and other for `dnf changelog`; the three can be
  merged by splitting at `<package>` elements, dropping the ones the rules
  above leave out, and writing one document each. A proxy's filtered
  primary (`filter_metadata`, ADR 0047) is what the member serves, so a
  version its policy refuses stays out of the group's index too: filtered,
  signed proxy metadata for rpm falls out of the same code.
- C: updateinfo and comps are free-form XML with ids and references; no
  member of a group holds the only copy a client needs.

Chosen: A. sqlite, zchunk, updateinfo, comps (`group`), modules and
prestodelta entries of the members are not part of the group's repomd.xml.
A hosted member's uploaded `updateinfo.xml` and `comps.xml` stay served by
that member itself, not by the group (not done, below). Packages are
identified by their `pkgid`: a filelists or other entry belongs to the group
only when its primary entry does.

### 8. apt indexes of proxies are not filtered

Apt policy runs at download (ADR 0037): a refused version stays listed and
the download is a 403, so that apt fails instead of resolving another
version. A group keeps that: it lists what its members list and leaves the
refusal to the member that serves the file. (The rpm proxy filters its
primary, so an rpm group inherits the filtering.)

## Consequences

- One URL serves an internal package from a hosted member and a public one
  from a proxy; a public package under an internal name is neither listed
  nor served (tests: unit, and `apt-get` and `dnf` against a group in
  `test/e2e`).
- Operators configure one more secret per group (the armored signing key,
  which may be the hosted members' key) and distribute its public half
  (`archive-key.asc`, `repodata/repomd.xml.key`) to clients.
- A group request fetches its members' indexes in process, so a group's
  latency and memory follow the members' (the bounds are ADR 0019's: 128 MiB
  buffered per request, and `server.group_merge_memory` shared by the server). An rpm group of a
  full Fedora or EL repository is bounded by it: merged documents are
  generated while members' compressed documents are held; a document larger
  than the bound is a 502 that says so, and such a repository should be
  mirrored into a hosted member instead.
- Publishes to hosted apt and rpm repositories now claim the package name.
  An existing repository has claims for new publishes only; its older names
  are protected by being listed, which is what a group checks first.
- The admin API contract does not change: the repository specification
  already carries `apt` and `rpm` blocks and `group`.
- Not done here:
  - **Source packages** (`.dsc`, tarballs, `Sources` indexes) and
    `Contents`, `Translation` and other auxiliary indexes of members are not
    merged; a group serves binary packages of the distributions it lists.
  - **By-hash across replicas** of an index a replica never built (ADR
    0054's shared table for hosted repositories): a client that spans two
    replicas during a change retries the update.
  - **updateinfo, comps, modules** in a group's repomd.xml (above).
  - **Runtime apt and rpm groups**, as for hosted repositories.
  - Apt proxy index filtering (above).

## Amendment: two signing keys, and named ones (2026-12-24)

Decided in ADR 0111: a group can sign with two keys while one replaces the other,
and can be created at runtime when it names a key of the configuration file in
`apt.signing_key` or `rpm.signing_key`.

## Amendment: source packages, updateinfo, comps and more members (2026-12-24)

Decided in ADR 0123: a group also merges its members' source packages, `updateinfo`
and `comps` by the rules above, and takes flat apt repositories and rpm proxies with
`rpm.paths` as members, except paths with `$releasever` or `$basearch`. Sections 4, 6
and 7 say otherwise only as history. `Contents`, `Translation`, `modules` and
`prestodelta` stay out.
