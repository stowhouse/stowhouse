# 0070 Anonymous read per repository

Date: 2026-12-22
Status: Accepted. Amends ADR 0012 and ADR 0020 (one global anonymous read
switch), ADR 0021 (`GET /v2/` without credentials) and ADR 0063 (what
`reader` limits while anonymous read is on).

## Context

ADR 0012 has one switch, `auth.anonymous_read`, for every repository. A
common layout is a public proxy anyone on the network may read beside
hosted repositories that need a token (#349). With one switch the operator
either hands a token to every reader of public packages or opens the
internal ones.

## Decision

- **An override, not a second system.** A repository may set
  `anonymous_read`: `true` opens it, `false` closes it, unset inherits
  `auth.anonymous_read`. It works the same for repositories in the file and
  at runtime. Nothing changes for an install that does not set it. The rule
  that a file with `auth.anonymous_read: false` declares a token, a tokens
  file or a federation rule stays, whatever its repositories set.
- **One place decides.** `auth.Authorize` and the guards ask one set of open
  repositories, computed by `config.AnonymousReadFor`. The server replaces
  it whole just before it swaps in a changed set of routes, on each replica
  by the existing runtime repository poll (ADR 0014). A repository the set
  does not name is closed.
- **Read only.** The override grants `ActionRead` and nothing else.
  Publishing, deleting, the replication feed, the admin API and `/metrics`
  with `require_token` ask for credentials as before. As in ADR 0020, a
  valid token is not refused a read anyone may do, and a wrong credential
  is still 401.
  Roles (ADR 0063) are a separate, additive layer: they say what a known
  user or token may do, this says what anyone may. Neither changes the
  other, and closing a repository is what makes `reader` on it count at its
  registry URL.
- **A group is open only while every member is.** A read of a group is a
  read of its members (ADR 0019), so an open group with a closed member
  would publish that member. Two alternatives were refused. Letting the
  group's setting win makes a single line on a group open repositories
  that say they are closed. Leaving closed members out for anonymous
  readers is worse: the group would no longer know which names are
  internal, and would ask a public proxy for them, which is dependency
  confusion. So one closed member closes the whole group to anonymous
  readers, with the same 401 for every path, which names no member. It is
  not a validation error, because closing a repository must never be
  refused, nor stop a group from being served, on account of a group that
  names it. The node logs a WARN, and the admin API and the repository's
  page show the effective value. A member read through a group is checked
  as well as the group.
- **`GET /v2/` challenges unless every oci repository is open.** The
  request names no repository, so open and closed ones side by side must
  share an answer. The docker daemon's registry client (`docker/distribution`)
  reads challenges only from a 401 of this endpoint: after a 200 it never
  sends a stored login, and a closed repository fails even after `docker
  login`. After a 401 with a Basic challenge it refuses to go on without a
  login, so with a closed oci repository beside an open one it needs a
  login (any valid token) for the open one too. The first failure has no
  workaround and the second has one, so the answer is the challenge.
  containerd, containers/image, crane and oras pull from the open
  repository without credentials in both cases. A token service in
  the style of Docker Hub would serve the docker daemon too; ADR 0021
  decided against one, and this does not reopen that.
- **Refusals do not name closed repositories.** A `dependency-confusion`
  rule (ADR 0032) explains a refusal by naming the hosted repository, and
  for a look-alike the internal package it resembles. On a proxy open to
  anonymous reads, a repository that is closed, and a name only closed
  repositories claim, are left out of the reason. The refusal itself stays.
  The reason is also what the audit log records; the held names queue still
  records the internal name for admins.

## Consequences

- Opening a repository is one line, and so is closing one under a global
  `anonymous_read: true`. Groups that name a closed one close with it.
- That an open proxy refuses a name still tells an anonymous reader that
  the name is internal (or close to one). Not refusing it would serve the
  public package under the internal name.
- Metadata and artifacts were never `Cache-Control: public`, but a shared
  cache may keep a response to a request without credentials. Closing a
  repository does not recall what such a cache already holds.
- A replica of a release before this one refuses to decode a runtime
  repository that sets `anonymous_read` and does not serve it. Set it once
  every replica is upgraded.
