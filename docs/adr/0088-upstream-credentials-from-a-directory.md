# 0088 Upstream credentials from a directory, bound to their hosts

Date: 2026-12-23
Status: Accepted (issue #369). Amends ADR 0022 (authentication to
upstreams). Builds on ADR 0014 (runtime repositories), ADR 0012 (the tokens
file) and ADR 0061 (configuration freeze).

## Context

A repository can be added while the server runs (ADR 0014), but its
credentials cannot. ADR 0022 reads them from environment variables: a
runtime repository may use the variables listed in
`runtime_repositories.credential_env`, and a new variable, a changed value
or a longer list each need new pods. That defeats the purpose of runtime
repositories for private upstreams.

`credential_env` also has a weakness ADR 0022 documents and accepts: any
admin can point a listed variable at an upstream of their own and read its
value there.

The issue offers a directory of mounted secret files, or secrets encrypted
in the database. ADR 0022 decided against secrets in the file or database,
and that stands: the server would need a key from somewhere, and backups,
replicas and exports would carry secrets. Every platform we run on can put
a file in front of a process and change it.

## Decision

### 1. A directory, named once

```yaml
upstream_credentials:
  dir: /etc/stowhouse/upstream-credentials
  check_interval: 30s
```

A repository uses a credential with `upstream.credentials: {name:
npm-corp}`, instead of the `_env` keys. The block is at the top level and
not under `runtime_repositories`, because repositories of the file gain as
much from rotation without a restart.

### 2. One file per credential, which says where it may go

`npm-corp.yaml`:

```yaml
hosts: [npm.corp.example]
username: svc-stowhouse
password: "..."
# or: token: "..."            Authorization: Bearer
# or: header: X-Api-Key       a header of the upstream's own
#     value: "..."
repositories: [npm-corp]      # optional
```

- **One file, not one per field.** Username, password and hosts change
  together or not at all, whatever puts the file there. As one key of a
  Kubernetes Secret it also travels with its binding: who may write the
  secret decides where it goes.
- **`hosts` is required.** Each entry is an exact host name or IP address,
  for port 443 unless it names another. There are no wildcards and no
  "any".
- **`repositories`** optionally names the repositories that may use it.
- Files that do not end in `.yaml`, and names starting with a dot, are
  ignored. So the directory may be a Secret mount with its `..data` links,
  `/run/secrets` of Docker, or systemd's credentials directory, and may hold
  other secrets.

### 3. The binding is what makes this safe to offer

Whoever creates a runtime repository chooses its upstream URL. They must not
thereby read a secret. So a credential is sent only when all of this holds:

| Where it would go | Rule |
|---|---|
| The upstream | Its host and port are in `hosts`; https, or http on loopback |
| A redirect on the upstream's origin | As ADR 0022: it goes along |
| A redirect to another origin | Never, even to a host in `hosts` or `artifact_hosts` |
| A bearer challenge's token realm | Username and password only, when the realm passes ADR 0022's rules **and** is in `hosts` |
| A go repository's checksum database | Never |

- It is checked when a repository is written (400, naming the field) and
  again for every request, against the file as it is then. A stored
  specification, a bundle import or a direct database write gets no further
  than the API does, and narrowing `hosts` takes effect at the next read.
- `net/http` drops `Authorization` on a redirect to another host, but takes
  any other header along. The client removes a header credential itself.
- A token or header credential answers no challenge.
- A host name outside ASCII never matches.

| | `credential_env` | `upstream_credentials` |
|---|---|---|
| Who decides which secrets are usable | The configuration file | Who writes the directory |
| Where an admin can send one | Any host | The hosts in its file |
| Which repositories | Any | Any, or those in its file |
| Add, rotate, revoke | New pods | Change the file |

**What remains.** An admin can create a repository on an allowed host, with
any path, and read through stowhouse whatever the credential can read there.
On a host with many tenants (`ghcr.io`, a shared Artifactory) that is more
than one team's packages. `repositories` narrows it: an admin can still
repoint a repository of that name within the host. The remedy is the
upstream's: a read-only credential with the least rights. An allowed host
that echoes request headers, or that hands its responses to others, can
leak what it is sent; that is the host's to answer for. `credential_env`
stays as it was, for compatibility; it is not bound to hosts, and the
documentation recommends the directory.

### 4. Reading files that others write

- **Names** have the syntax of repository names: no slash, no leading dot,
  at most 64 characters. A name is looked up among the files read, never
  joined to a path.
- **Links** are followed only inside the directory (`os.Root`). A Secret
  mount needs that much; a link out of it is refused.
- Only regular files of at most 64 KiB are read; a named pipe does not
  block.
- One final line break is removed from a value, since editors and block
  scalars add one. Any other control character is refused, not repaired. A
  token is visible ASCII, a header value printable ASCII, a username has no
  colon.
- A header may not be one that frames the message, chooses the response or
  belongs to a proxy (`Host`, `Content-*`, `Transfer-Encoding`, `Range`,
  `If-*`, `Accept*`, `Proxy-*`, `Cookie` and the like).
- Errors name the key and the line, never content, not even an unknown key:
  a file that is not what it should be may be a bare secret.

### 5. Reload

The directory is read every `check_interval`, like the tokens file, and
once more when an admin writes a repository that names a credential. A
Secret update takes the kubelet's sync period (about a minute) plus the
interval.

| What happened | Effect |
|---|---|
| A file changed | The next request uses it |
| A file cannot be used any more | Its previous content stays in use; logged once per distinct error |
| A file was removed | The credential is gone at once: that is how one is revoked |
| The directory cannot be read | Everything stays as loaded |
| The directory cannot be read at start | The node does not start, as with `tokens_file` |
| A file is missing or unusable at start | The node starts, and the repositories naming it have no credential |

- **Without its credential a repository sends nothing.** It never falls back
  to an anonymous request, which a public registry might answer with
  someone else's package of the same name. It serves what is cached, stale
  within `max_stale`, and 503 otherwise. The circuit breaker does not count
  it, so recovery is immediate. This differs from an unset variable, which
  stops the node (file) or the repository (runtime): a file can appear a
  moment later.
  Such a repository can still be changed, for example taken offline, as long
  as the credential's name, the upstream's URL and the token realms stay.
- **A change drops what the old credential led to**: cached bearer tokens,
  a refused token's waiting period, and 404s, since many registries answer
  404 for what a credential may not see. A 404 remembered in the database is
  ignored by a replica that has seen a newer credential. A replica that
  starts later honours it for `negative_ttl`.
- A 401 or 403 is not cached and needs nothing.
- Requests in flight finish with what they were sent with. Connections stay
  open: the credential is in each request, not in the connection.
- **Replicas see a change at different times**, up to a minute or two apart.
  Rotate with an overlap: create the new credential, update the file, wait,
  then revoke the old one. Without an overlap uncached requests fail for
  that long, and metadata is served stale.

### 6. What is shown

- `GET /api/v1/upstream-credentials` lists names, kinds, hosts,
  repositories and problems, **to admins only**: they can name one, and to
  others the list only says what there is to attack. It is this replica's
  view. Neither values nor their hashes, lengths or prefixes are shown: a
  short password can be guessed from a hash.
- The remote form offers the usable credentials with their hosts. Because
  the binding is checked, it lets an admin change the URL of such a
  repository, which it refuses for credentials from the environment.
- A repository whose credential cannot be used has `credential_problem`.
  It is still served, and still a member of its groups, unlike one with a
  `problem`.
- `/api/v1/settings` shows the directory's path, as it does that of the
  tokens file.
- Starting to use a credential, or using it for another origin, is audited
  as `upstream_credential_use` with the admin, the repository, the
  credential's name and the origin. Other changes to a repository are in
  its history as before. A change to a file is logged by name; stowhouse
  does not know who made it.

### 7. Elsewhere

- **Groups and promotion** reach upstreams through their member proxies and
  inherit all of this.
- **Replication targets** keep `token_env` and `token_file`. The source is
  named in the configuration file, and `token_file` is already read again.
- **Bundle import** checks a named credential against the directory on the
  machine it runs on, unless `-skip-credential-env-check`.
- **`check-config`** prints each credential's state as a comment, and does
  not fail on one: the machine it runs on may not have them.
- **Chart**: `upstreamCredentials.existingSecret` is mounted at the
  directory, not with `subPath`, which never sees an update.

## Consequences

- No migration and no new dependency.
- During a rolling upgrade, a replica of a release without `name` finds a
  stored repository that uses it invalid and does not serve it. Upgrade
  every replica before using it. The same holds for a downgrade.
- An unusable file goes unnoticed until its credential is needed, unless
  someone watches `stowhouse_upstream_credentials{state="invalid"}`.
- Anyone who can write the directory can widen `hosts`. They hold the
  secret anyway.

## Not done

- `stowhouse migrate -proxy-credentials` still maps to environment
  variables.
- The ways for the private key of a client certificate and for an HTTP
  proxy's credentials (ADR 0076) are unchanged.
- Fetching from a secret manager. A CSI driver or an operator writes the
  directory.
- An event when a credential is about to expire: the file does not say.
