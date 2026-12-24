# 0014 Runtime repositories

Date: 2026-11-23
Status: Accepted. Amends ADR 0007: repositories may also be created at
runtime, as versioned and audited state in the metadata store. Amended by
ADR 0017: policy rules may also be created at runtime, and past versions
can be restored. Amended by ADRs 0018 and 0019: runtime repositories may
also be hosted and group repositories. Amended by ADR 0125: they may be taken
over from another installation, and are then read-only.

## Context

M3's exit test has an admin add an npm remote in the web UI and a client
install through it within a minute on every replica, with no restart. ADR
0007 made the file the whole of a node's settings, and a Kubernetes
ConfigMap change needs a rollout. Adding a remote should not need a pull
request and a rollout, but it must not become click-ops state that cannot
be reproduced or reviewed either.

Several replicas serve one cluster (ADR 0009), so a change made on one has
to reach the others without any process-local state, and a request must
never see half a change.

## Decision

- **Opt in.** `runtime_repositories.enabled` (default false) turns the
  feature on. Off, the file is the only source of repositories, as before.
- **Same schema as the file.** A runtime repository is a
  `config.Repository` stored in Postgres as JSON with the YAML field names,
  so it exports losslessly to the file schema. It is stored with its
  defaults applied, as validated at write time, so a later change of a
  default does not silently change a stored repository. This slice creates proxy
  repositories only; hosted and group repositories reuse the mechanism
  later.
- **The file wins.** A runtime repository may not take the name of a
  repository in the file, and file repositories are read-only through the
  admin API and UI (shown with `source: file`). Rules, OSV, auth and every
  other setting stay file-only.
- **Same validation.** A candidate runtime repository is validated merged
  with the file configuration, by the same code that validates the file
  (rule names exist, defaults applied, go and cargo defaults). There is no
  second rule set.
- **Versioned and audited.** Table `runtime_repositories` holds name, spec,
  a version and who created and last changed it. Every write appends a row
  to `runtime_repository_changes` (create, update or delete, with the spec
  and the actor) and bumps a single-row generation counter, all in one
  transaction. Updates and deletes carry the version they expect (HTTP
  `If-Match`); a mismatch, or a create of an existing name, is a conflict.
  A write's version is the generation it bumped the counter to, so a
  version never repeats for a name: after a delete and a recreate, an
  `If-Match` read before the delete conflicts instead of overwriting the
  new repository.
- **Every replica applies it.** Each replica reads the generation every
  `runtime_repositories.poll_interval` (default 5s). When it changes, the
  replica loads all runtime repositories, validates each against its
  current file, builds handlers only for added or changed specs and swaps
  the whole name-to-handler map through an atomic pointer, as auth does for
  tokens. The replica that made a write applies it at once. A stored spec
  that no longer validates (say a file change removed a rule it names) is
  skipped with an error log and a metric; it never crashes a replica or
  blocks startup.
- **One routing path.** `/repository/<name>/` dispatches through that map
  for file and runtime repositories alike. Requests in flight on a removed
  or replaced repository finish on the old handler. Per-repository metrics
  cover repositories added at runtime.
- **No SSRF by admin.** Unless `runtime_repositories.allow_private_upstreams`
  is true, a runtime repository's upstream (and go checksum database) may
  not resolve to loopback, private, link-local, unique-local, unspecified,
  multicast or shared (100.64.0.0/10) addresses. This is checked when the
  repository is written, for a clear error, and again when each connection
  is dialled, because DNS can change after the write. File repositories are
  not restricted: the operator owns the file. The write-time check covers
  `artifact_hosts` too. Behind an HTTP proxy the dial goes to the proxy,
  which resolves the upstream itself, so there only the write-time check
  and the proxy's own egress policy apply.
- **Tokens.** With runtime repositories on, a token may name a repository
  that does not exist yet; it grants nothing until that repository exists.
  `*` covers runtime repositories.
- **Export.** `GET /api/v1/export/repositories` returns the runtime
  repositories as a `repositories:` list that can be pasted into the file.

## Consequences

- A running instance is reproducible from its file and its stores (ADR
  0007 still holds), but the repository list is no longer in the file
  alone. Teams that want everything in Git export and commit, then delete
  the runtime copies; the history table shows who changed what meanwhile.
- A change reaches every replica within one poll interval. The poll is one
  indexed single-row read per replica per interval.
- A file change can invalidate a stored repository. It is then not served
  until the file or the repository is fixed; the metric and log name it.
- An admin can make the server fetch from any public host. The SSRF guard
  keeps internal addresses out by default; opening it is a deliberate line
  in the file.
