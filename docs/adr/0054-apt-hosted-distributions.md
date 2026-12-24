# 0054 apt hosted repositories: several distributions and components, indexes shared between replicas

Date: 2026-12-19
Status: Accepted

## Context

ADR 0048 gave a hosted apt repository exactly one distribution with one
component, and its by-hash amendment kept the indexes a publish replaced
in each replica's memory. Two things were left of APT-3 (issue #271):

- Teams build the same package for several releases of their base image
  (`bookworm`, `trixie`) and split packages into components. With one
  distribution per repository that takes a repository, a signing key and
  a client configuration per release.
- With more than one replica the publish-during-update race stayed open.
  A client reads `InRelease` from replica A, a publish lands, and its
  index request, by hash, reaches replica B, which only ever built the
  later state: 404, and apt reports the update as failed.

Both need state that outlives a request and is the same on every replica.
The questions are where a package's distribution and component are
recorded, how an upload names them, how the configuration lists them, and
where the replaced indexes are kept. Each was decided with the weighted
matrix below (correctness and safety 0.35, compatibility with existing
deployments and contracts 0.25, operating cost and performance 0.20,
implementation risk and size 0.20; scores 1 to 5).

## Decision

### 1. A package's distribution and component are its stored path

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| A. Columns on `hosted_files` | 4 | 3 | 4 | 2 | 3.35 |
| B. A membership table over a shared pool | 4 | 2 | 3 | 1 | 2.70 |
| **C. The stored path** | 4 | 5 | 4 | 5 | **4.45** |

- A: a migration, and a new field in the bundle record
  (`internal/bundle/record`), the export snapshot and the replication
  feed (ADR 0045). A target of the previous release would drop the field
  and index every package in one distribution.
- B: Debian's own model (one pool, a file listed by several
  distributions), but one file name must then hold the same bytes in every
  distribution, so a package rebuilt per release under one version is a
  409; it also needs routes to add a stored file to a distribution and to
  take it out.
- C: `hosted_files` is keyed by `(repo, path)` (`internal/meta/hosted.go`),
  and bundles, replication, retention, quotas and garbage collection
  already carry paths. Nothing they do changes.

Chosen: C. The first distribution listed keeps the layout a repository
with one distribution has, `pool/<component>/<prefix>/<package>/<file>`;
every other distribution has a pool of its own,
`pool/<dist>/<component>/<prefix>/<package>/<file>`. The two cannot be
confused: they differ in length. A repository that had one distribution
therefore keeps every path, and its `Release` and `Packages` bytes, when
a second distribution is added after the first. The longer form is also
read for the first distribution, so the packages of a distribution that
is moved to the front of the list stay in it.

A `.deb` uploaded to two distributions is two files of one hosted version
(`apt:<Package>@<Version>`), sharing one blob when the bytes are the
same.

### 2. An upload names its place in its path

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. `PUT dists/<dist>/<component>/.../<file>.deb`** | 5 | 4 | 5 | 5 | **4.75** |
| B. Query parameters | 4 | 4 | 5 | 4 | 4.20 |
| C. Unnamed uploads go to the first distribution | 2 | 5 | 5 | 5 | 3.95 |

- A: the place is in the request path, which access logs record, and
  `curl -T` needs no other flag; it is the layout a client already knows
  from `sources.list`.
- B: the same information in a second place of the URL, for which the
  hosted routes have no convention.
- C: a package published to the wrong release is installed by machines
  that should not get it; nothing reports it.

Chosen: A. The package's own pool path is accepted too (a redeploy to the
`Location` of the first upload). A repository with one distribution and
one component still takes an upload at any path, as before. With several,
an upload that names no place is a 400 that says where to upload, and a
distribution or component that is not configured is a 400 naming the
configured ones. The answer carries `distribution` and `component`.

### 3. `apt.components` beside `apt.component`

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. A `components` list; `component` kept** | 4 | 5 | 5 | 5 | **4.65** |
| B. `component` takes a string or a list | 4 | 3 | 5 | 3 | 3.75 |
| C. A list of components per distribution | 4 | 4 | 4 | 2 | 3.60 |

- B changes the type of a field of the admin API's `RepositorySpec`, which
  ADR 0046 keeps additive.
- C nests the configuration and is schema that v1.0 would freeze; nothing
  asked for distributions with different components.

Chosen: A. `apt.distributions` takes one or more names, each one path
segment, none twice. `apt.components` lists the components every
distribution has; it and `component` exclude each other, and with neither
the one component is `main`. Proxies still refuse both.

### 4. Indexes per distribution

Each distribution has its own `Release` (`Suite` and `Codename` are its
name, `Components` lists every component), `InRelease` and `Release.gpg`,
signed with the repository's one key, and a `Packages` and `Packages.gz`
per component and architecture, also by hash. A distribution's indexes are
built from its own packages and cached on their own, so a publish to one
does not rebuild the others. The `Release` `Date` still counts the
repository's last deletion or promotion (ADR 0048), which is repository
wide: a deletion in one distribution moves the `Date` of all of them
forward, never back.

### 5. Replaced indexes are shared in a table, bytes inline

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. A table holding the bytes** | 4 | 4 | 3 | 4 | **3.80** |
| B. A table of blob store digests | 4 | 4 | 4 | 2 | 3.60 |
| C. Rows of the `documents` cache | 2 | 5 | 2 | 3 | 2.95 |
| D. Keep them per replica | 1 | 5 | 5 | 5 | 3.60 |

- A: migration `hosted_indexes`, additive. The database holds, per
  distribution, the current indexes and at most 64 MiB of replaced ones.
- B: the bytes go where large bytes belong, but the column is a blob
  reference (ADR 0038): a guard token on every write, a trigger, an index,
  the garbage collector's conformance suite, and pins that must outlive
  the row.
- C: `documents` has no listing and no expiry for a positive row
  (`internal/meta/meta.go`), so a replaced index would keep its blob for
  ever, and the proxy cache export would carry it.
- D: the race stays open.

A and B are within 0.2: A is chosen as the one that is easier to reverse
(a table of derived content can be dropped; a registered blob reference
cannot be unregistered while rows exist).

### 6. An index is shared while some replica reports it current

| Option | Correct. 0.35 | Compat. 0.25 | Cost 0.20 | Risk 0.20 | Total |
|---|---|---|---|---|---|
| **A. Replicas report their current indexes** | 5 | 5 | 4 | 4 | **4.60** |
| B. The replica that builds the next state marks the previous one | 3 | 5 | 5 | 3 | 3.90 |

- B needs an order between builds. Two replicas that list the packages a
  moment apart can build the two states in either order, and the one that
  built the older state last would mark the newer one as replaced.

Chosen: A. Every row of `hosted_indexes` is an index at its by-hash path
with `current_at`, the last time a replica reported it as one of the
distribution's current indexes. A replica reports when it builds, and
again every 5 minutes while it serves the unchanged indexes; it stores the
bodies the table does not hold yet. A by-hash request that the replica's
own snapshot cannot answer is answered from the table while
`current_at` is less than 65 minutes old: the hour of ADR 0048's window
plus one report interval, so at least an hour after any replica last
served the `InRelease` that lists the index. The same report removes the
distribution's rows that are older than that, and the least recently
current ones over 64 MiB.

The replica's own memory is still asked first and keeps what it replaced
itself (ADR 0048's by-hash amendment), so a failure of the table costs
nothing a single replica had before: the report is logged and tried again
on the next request, and the indexes are served either way.

## Consequences

- Migration `hosted_indexes` (one table, additive). A replica of the
  previous release never reads or writes it; during a rolling upgrade the
  replicas of the new release share their indexes and the old ones keep
  theirs in memory. A repository with one distribution serves the same
  bytes on both.
- The table is derived content: it is not exported in bundles, not in the
  replication feed and not counted against a quota. A target of
  replication generates and shares its own indexes.
- Bundles, replication and promotion (ADR 0035) carry distributions and
  components as paths. The importing or replicating installation, or the
  repository promoted into, must be configured with the same
  distributions, the first one first, and components: a package whose
  place is not configured is stored and not indexed, and is neither served
  nor deletable through the repository until it is.
- Reordering `apt.distributions` so that another distribution comes first
  moves the packages stored in the short layout to the new first
  distribution. Add distributions after the first, and keep the first
  first.
- An index larger than 64 MiB is not shared; the replica that built it
  serves it by hash alone, as before.
- Retention works on versions: a version removed by `keep_last` or
  `older_than` goes from every distribution that holds a file of it. A
  file stored in two distributions counts twice against a quota, though
  its bytes are stored once.
- `DELETE` of a pool path removes the package from that distribution only.
- The admin API contract gains `apt.components` (minor version).
- Still not done: per-component `Release` files and distributions whose
  name has more than one path segment. Apt groups (#132) were built in ADR
  0059 over this distribution model; source packages, `Contents` and
  `Translation` indexes: ADR 0060.
