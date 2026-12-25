# 0155 Operations and packaging depth

Date: 2026-12-25
Status: Accepted. Builds on ADR 0006 (dependencies), 0018 and 0023 (workload
identity), 0061 (the frozen configuration schema), 0093 (the TLS listener),
0111 (signing keys by name), 0133 (the MCP server), 0138 (SAML) and 0142
(client certificates).

Seven gaps in running and packaging stowhouse, compared with Nexus and
Artifactory, decided together. Each section says what was built, what was
found to exist already, and what was left out.

## Context

An operator of Nexus or Artifactory can raise the log level of a running
server, run the command-line client on Windows, keep signing keys in a key
service, install every feature from the Helm chart, find sizing guidance,
and copy an example for their CI platform. stowhouse had none of the first
two, kept every signing key in a replica's environment, had two features the
chart could not install, no sizing page, and CI examples for three platforms.

## Decision

Everything new is off by default, and no dependency is added.

### 1. The log level changes while the server runs

`GET`, `PUT` and `DELETE /api/v1/log-level` (admins), and a form on the
settings page, set a level for every replica: `level`, optional per-component
levels and an optional expiry of at most 7 days.

- **One row in Postgres** (`runtime_log_level`, migration 0080) holds the
  override with a generation. Each replica reads it at start and polls it at
  `runtime_repositories.poll_interval`; a replica that takes the change
  applies it at once. Polling is how every other runtime setting reaches the
  replicas, so no new mechanism was added.
- **`log.level` of the file stays the default** and is the level again when
  the override is removed or expires. Nothing writes the file.
- **The expiry is evaluated by each replica** against its own clock. An
  expired override is ignored; the row stays until it is replaced or deleted.
- **A component is a message prefix** (`auth`, `apt`, `upstream`, ...): the
  text before the first colon of a log line. The code has no logger per
  package, and adding one everywhere was out of scope. At most 16 components.
- **Audited** as `log_level_set` with the principal, the level and the
  expiry. Removing the override is audited the same way. The expiry itself
  passing is not an event: nothing happens at that moment on any one replica.
- The handler filters records; the JSON handler below it is opened at the
  lowest level. A debug line that is filtered costs the check and no more.

Not built: a metric of the level in force, and a level per repository.

### 2. The client commands are built for Windows

Releases include `windows/amd64` and `windows/arm64` zip archives.

- **The Windows binary is a client.** `serve`, `gc`, `blobs`, `export`,
  `import`, `migrate`, `retention`, `audit`, `admin`, `support-bundle` and the
  server half of `replication` refuse to start there with a message that says
  so. The server depends on POSIX behaviour (signals, process groups for
  scanners, permission bits on key files, atomic rename over an open file)
  that nobody has checked on Windows; refusing is more honest than a server
  that starts and misbehaves.
- What did not compile was the scanner's process-group handling, which moved
  behind a build tag.
- `sandbox setup` writes the POSIX layout of each client's configuration and
  warns, on Windows, about the clients that read theirs from elsewhere.
- **CI cross-compiles** (`make windows-check`): `go build ./...` for both
  architectures and `go vet` of the client packages. Tests of the server
  packages use POSIX calls and are not vetted for Windows.
- Path handling of local file names was already written for Windows
  (`checkLocalName`, with its tests running on Linux), and stays as it was.

**Nothing was run on Windows.** The binaries compile; that is all that is
known.

### 3. A signing key can stay in HashiCorp Vault

`signing_keys[].vault` names a key of a Transit mount instead of `key_envs`.
stowhouse reads the public key at start and asks Vault for each signature.

- **`internal/kms`** is the backend: a `crypto.Signer` over Vault's HTTP API,
  on the standard library. It supports RSA, ECDSA and Ed25519 keys, pins the
  key version, verifies every signature with the public key before returning
  it, and tells a Vault that cannot serve (`ErrUnavailable`: transport
  errors, 5xx, 429, 412) from a request that is refused (`ErrKey`).
- **OpenPGP needs RSA.** The OpenPGP library signs through `crypto.Signer`
  for RSA only: an ECDSA key packet needs a curve type the library does not
  export, and Ed25519 needs the private key itself. `pgp.NewRemoteSigner`
  therefore accepts RSA of 2048 bits or more. The OpenPGP key is built around
  the Transit public key with a `user_id` and a `created` time from the
  configuration, so every replica derives the same key and fingerprint; the
  self-certification is signed by Vault at start and verified.
- **apk indexes** are signed by the same backend through
  `apksign.NewRemoteSigner` (RSA PKCS#1 v1.5 over SHA-256).
- **The version is always named** (`versions: [1]`, or two during a
  replacement), because the public key clients hold is one version's. A
  rotation in Vault changes nothing until the configuration lists it.
- **The token** comes from an environment variable or from a file read for
  every request. stowhouse does not log in to Vault: Vault Agent and the
  Vault Secrets Operator write such a file, and a login of our own (AppRole,
  Kubernetes) would be a second implementation of what they do.
- **At start** each key is opened and probed. A repository of the file whose
  key cannot be opened keeps the server from starting. Keys are not opened
  again while the process runs.
- **While Vault is unavailable**, a hosted apt or rpm repository serves the
  index it signed last, retries every 15 s, and sets
  `stowhouse_signed_index_stale`. A replica with no signed index answers 500.
  Groups, filtered proxies and apk repositories do not keep a stale index and
  answer 500. No path serves an unsigned index. A refused token or a wrong
  signature is never treated as an outage.
- Metrics: `stowhouse_kms_requests_total`,
  `stowhouse_kms_request_duration_seconds`, `stowhouse_signed_index_stale`.

Not built, and why:

- **AWS KMS, Google Cloud KMS, Azure Key Vault.** No SDK of theirs is a
  dependency, and each needs its request signing or token flow. The backend
  interface is `crypto.Signer` with the two error classes; another service is
  one more implementation of it and a block beside `vault`.
- **The Ed25519 keys** of releases, bundles, replication feeds and audit
  checkpoints. The backend signs Ed25519, but those consumers hold an
  `ed25519.PrivateKey` and would each need to take a `crypto.Signer` and a
  failure mode of its own.
- **The Terraform provider signing key**, and registry tokens, which are
  HMAC.
- Stale serving for groups, proxies and apk.

**Tested against a fake of the Transit API** (`internal/kms/kmstest`) written
from Vault's documentation. No Vault server was run.

### 4. The Helm chart installs SAML and client certificates

- The values schema closes `config.ui` and did not list `saml_providers`
  (ADR 0138). It does now, a UI with only SAML providers renders, and the
  image guard covers the key.
- `tls.clientCA` mounts the authorities of `server.tls.client_auth` (ADR
  0142) from a Secret or ConfigMap in the directory of `ca_file`, with the
  revocation lists beside them.
- The chart refuses `client_auth.mode: require` while a probe is an
  `httpGet`: the kubelet has no client certificate, so no pod would become
  ready.
- `signing_keys[].vault` has an image guard.

The configuration schema record was compared with the values schema: of the
objects the values schema closes, `ui.saml_providers` was the only key
missing. Most of `config` is passed through unchecked by the chart, so that
comparison says nothing about keys that need a mount or a Secret the chart
does not make; those use `extraEnv` and `extraVolumes`, as before.

### 5. A sizing page that says what is not known

`docs/sizing.md` lists what decides replicas, memory, connections and
scratch space, from defaults in the code and the chart, and gives the
results of the repository's Go benchmarks run once on one 4-core virtual
machine. It states that no end-to-end throughput has been measured, and
lists what was not measured. The load generator in `test/load` belongs to
the high-availability test and needs a cluster; it was not run.

No number in it is a recommendation for a number of users.

### 6. CI platforms

Existing and left as they are: GitHub Actions, GitLab CI/CD (`id_tokens`)
and Jenkins (the OIDC plugin with Credentials Binding).

Added to `docs/ci.md`, each with a federation rule, what to pin, which
claims a rule cannot match, and an example pipeline: CircleCI, Buildkite,
Bitbucket Pipelines and Azure Pipelines. `load.sh` runs `setup.sh` from a
step's own shell.

- **No presets.** The code has a check for GitHub Actions rules and none for
  other issuers, and this adds none: a wrong preset for a platform nobody
  here could run would be worse than a documented rule.
- **Azure Pipelines** issues OIDC tokens only for service connections, with
  the fixed audience of Microsoft Entra. A rule can match one by `sub`, and
  that rule is documented with the caveat; the example uses a robot token in
  a secret variable.
- **Rules match string claims only.** CircleCI's `ssh-rerun` (boolean) and
  `context-ids` (list), and Buildkite's and Jenkins's `build_number`, cannot
  be matched. Changing that is a change to the federation rule syntax and is
  not part of this.

The test reads each rule from `docs/ci.md` and checks it against tokens made
up with the claims the platform documents. The claim names are from the
platforms' documentation as known when this was written. Nothing was run on
a platform.

### 7. No MCP registry

Not built. The existing MCP code (ADR 0133) is a server of tools for agents:
JSON-RPC over one endpoint, each tool a request to the admin API. A registry
of approved MCP servers is a different interface and shares none of it. It
would take:

- a decision on which registry API to serve (the MCP registry's `/v0`
  listing of `server.json` documents is the candidate, and it was still
  changing);
- a store of approved servers: either configuration keys (new schema, chart
  guard, examples) or a table with an admin API and UI, with audit;
- validation of each entry against the `server.json` schema, and of the
  packages it names against the repositories that hold them, which is the
  point of having the registry in an artifact manager;
- read authorization by token, pagination, and tests against a real client.

That is a feature of its own, not a small addition.

## Consequences

- One migration (0080) and one new table.
- A replica's log level is no longer only what its file says. The admin API
  and the settings page show the override.
- A Vault outage delays new packages from appearing in hosted apt and rpm
  indexes instead of taking the repository down, and takes groups and apk
  repositories down until it ends.
- An OpenPGP key in Vault is an RSA key. Sites that require Ed25519 or ECDSA
  package signing keep the key in the environment.
- The Windows archives are client-only and untested on Windows.
- The chart refuses a configuration (`mode: require` with `httpGet` probes)
  that it accepted before and that could not work.
