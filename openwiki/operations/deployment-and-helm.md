---
type: operations
title: Deployment, Helm chart and observability
description: What a stowhouse deployment needs and how a node behaves at run time — topology on PostgreSQL and S3, the CLI, liveness and readiness, timeouts and SIGTERM drain, base_url and trusted proxies, forward-only upgrades, Prometheus metrics, JSON logs and the access log — and what the Helm chart in charts/stowhouse renders, secures and refuses to render.
tags: [operations, deployment, kubernetes, helm, readiness, metrics, logging, upgrades, postgres, s3]
generated: { by: "claude-code", at: "2026-12-06T03:02:30.900Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-16a9361c3bc17ea1187f6fca
    resource: repo://charts/stowhouse/examples/production.yaml
  - id: openwiki-source-35b40dd855b11ccfc209f678
    resource: repo://charts/stowhouse/examples/terraform.yaml
  - id: openwiki-source-0b4850b576f01dd80a10b2b9
    resource: repo://charts/stowhouse/templates/_helpers.tpl
  - id: openwiki-source-756994882c233d4061c9e2df
    resource: repo://charts/stowhouse/templates/deployment.yaml
  - id: openwiki-source-b9637c04fb0463d462f90c3d
    resource: repo://charts/stowhouse/templates/networkpolicy.yaml
  - id: openwiki-source-9a0bc217d54d0cf0ceaf5e89
    resource: repo://charts/stowhouse/values.yaml
  - id: openwiki-source-bf6e8d132d138491a34f1d08
    resource: repo://cmd/stowhouse/main.go
  - id: openwiki-source-7f01e395ad87548d42e967ec
    resource: repo://docs/adr/0010-hand-written-sigv4-and-prometheus-exposition.md
  - id: openwiki-source-57f3abd221321445e7b8fc64
    resource: repo://docs/helm.md
  - id: openwiki-source-d1a506dbe5374546142e2cfd
    resource: repo://docs/operations.md
  - id: openwiki-source-16f68579fb09044345d1dc67
    resource: repo://internal/server/ready.go
  - id: openwiki-source-7d4ac4eaf17b216fdc5fd692
    resource: repo://internal/server/server.go
---

# Deployment, Helm chart and observability

The authoritative operator guides are `docs/operations.md` (run-time
behaviour), `docs/helm.md` (the chart) and `docs/ui.md` (UI and admin API);
`examples/stowhouse.yaml` documents every setting and default. This page
summarizes them.

## CLI

| Command | Does |
|---|---|
| `stowhouse serve -config FILE [-listen ADDR]` | Runs a node |
| `stowhouse check-config -config FILE` | Validates and prints the effective config, naming each secret env var and whether it is set (never its value) |
| `stowhouse token new` / `token hash` | Generates a token and its SHA-256, or hashes one from stdin |
| `stowhouse gc -config FILE [-delete]` | Runs blob garbage collection once, a dry run unless `-delete`; `gc explain`, `gc check`, `gc reset-marker` and `gc reset-enforce` inspect or repair it (ADR 0038) |
| `stowhouse export` / `import` / `bundle` | Write, verify and apply a signed bundle of an installation's state for air-gapped transfer (ADR 0039) |
| `stowhouse retention` | Preview or run retention policies once (ADR 0040) |
| `stowhouse version` | Prints the build version |

The `gc`, `export`, `import` and `bundle` commands and their meaning are on [Storage lifecycle](lifecycle-gc-retention-quotas-bundles.md).

## Topology

Nodes are stateless; any number of replicas share one Postgres and one blob
store. Use S3 for more than one replica (`fs` only on a shared POSIX
filesystem with atomic rename). Cluster-once jobs take advisory locks, so
there is no leader. See [Storage](../architecture/storage-and-metadata.md).

- **Postgres**: DSN from `STOWHOUSE_POSTGRES_DSN` (or the name in `dsn_env`);
  the role needs `CREATE` on the schema; poolers only in session mode; size
  `max_connections` for `replicas × max_conns` (default 16), plus a few
  connections per replica for held cluster locks (they use a separate lock
  pool), plus headroom.
- **S3**: `s3:GetObject`, `PutObject`, `DeleteObject` (ListBucket optional);
  credentials from env vars only; `path_style: true` and `endpoint` for MinIO,
  Ceph, R2; a temp dir big enough for the largest artifact times concurrent
  misses; a bucket lifecycle rule aborting incomplete multipart uploads.
- **Egress**: the registries, `sum.golang.org`, `files.pythonhosted.org`,
  `static.crates.io`, the OSV bucket and, with the UI, the OIDC issuer.

## Endpoints and probes

| Path | Purpose |
|---|---|
| `/repository/<name>/` | Each repository (file or runtime) |
| `/ui/`, `/api/v1/` | Web UI and admin API, with `ui.enabled` |
| `/healthz` | Liveness: 200 while serving HTTP; checks nothing else, so a database outage never restarts pods |
| `/readyz` | Readiness: metadata store ping, the blob store's readiness probe blob, and the first OSV sync for enforcing fail-closed rules; 503 lists problems; each check bounded by 3 s |
| `/metrics` | Prometheus text (`metrics.path`), unauthenticated unless `metrics.require_token` |
| `/version` | Build version |

At startup each node writes a fixed tiny probe blob and refuses to start if it
cannot; `/readyz` then only reads it. Upstream registries are deliberately not
checked by readiness, so a shared upstream outage does not empty the load
balancer.

## Timeouts and shutdown

Artifacts stream without size limits (ADR 0008), so the HTTP server has **no
read or write timeout**: header read 10 s, idle keep-alive 120 s, upstream
fetch `upstream.timeout`, and a 30 s write deadline on the built-in endpoints.

On SIGTERM/SIGINT a node **drains**: `/readyz` answers 503 at once while
requests are still served for `server.shutdown_drain_delay` (default 5 s), then
the listener closes and in-flight requests get 10 s, then background jobs stop,
the audit queue is flushed (up to 10 s) and stores close. Set the termination
grace period to at least the drain delay plus 25 s; the chart adds an optional
`preStopSleepSeconds` to that sum.

## Reverse proxies

- Set `server.base_url` in production. Without it, rewritten metadata takes
  its links from `Host`, and metadata responses vary on `Host` and are
  `no-cache`. With the UI on, it is required and must be https.
- `server.trusted_proxies` lists CIDRs whose `X-Forwarded-*` headers are
  believed; by default the audit log records the TCP peer.

## Upgrades

Migrations run at startup, forward only, under an advisory lock; a binary older
than the schema refuses to start, so `helm rollback` across a migration fails
and rolling forward is the fix. Back up the database first. Migration 0005
builds two indexes that block audit and artifact inserts while building on a
large audit log; create them `CONCURRENTLY` beforehand or upgrade in a quiet
window. 0006 and 0007 are additive.

## Observability

- **Logs**: JSON (`log/slog`) on stderr, never containing the DSN, S3
  credentials, tokens or `Authorization`. The access log (`server.access_log`,
  default on) logs one line per request with method, path without query,
  repo, status, bytes, duration, principal, client IP and user agent; probes
  are left out unless `access_log_probes`.
- **Audit log**: see [Storage](../architecture/storage-and-metadata.md#audit-log).
- **Metrics** are hand-written text exposition (ADR 0010) with label values
  only from configuration and small fixed sets, and a per-family series cap
  (overflow counted in `stowhouse_metrics_series_overflow_total`). Families
  cover HTTP, policy verdicts, decisions and cache, dry-run, upstream requests
  and breaker state, cache results, OSV sync, blob bytes served, hosted
  uploads, group member requests, integrity failures, audit drops, auth
  failures, tokens-file reloads, runtime repository/rule validity, metadata
  and S3 retries (`stowhouse_metadata_retries_total`,
  `stowhouse_s3_retries_total`) and the search indexer's backlog
  (`stowhouse_search_index_work_total`, `stowhouse_search_index_pending`).
- **Suggested alerts**: breaker open for long; no OSV success over several
  intervals; audit drops or store errors; rising
  `auth_failures_total{reason=~"invalid|rate_limited"}`; any integrity failure;
  `stowhouse_policy_dry_run == 1` after dogfooding; any
  `stowhouse_runtime_repository_invalid` or `stowhouse_runtime_rule_invalid`.

## Helm chart (`charts/stowhouse`)

Chart 0.4.0 opts into file definitions and retains the default npm, PyPI,
Go and Cargo proxies and their policy rules. Older values that omit the
switch retain file definitions. Images through 0.6.0 receive the legacy
schema: the chart leaves `file_definitions_enabled` out of their ConfigMap,
inferring the schema from the image reference (a release tag of 0.6.0 or
older is legacy; any other tag, or a digest with no tag, is current), and
`image.configSchema` overrides the inference. To provision through Terraform with a compatible image, enable
the admin API and configure OIDC, then layer the Terraform values to clear
the file-defined resources and enable runtime repositories. See
[Terraform provisioning](../../examples/terraform/README.md).

The chart deploys a stateless Deployment that renders `config` into a
ConfigMap and reads secrets from Secrets you create (Postgres DSN, S3
credentials, a tokens file and, with the UI, the OIDC client secret).
`secrets.create` exists for development only.

- **Security**: UID/GID 65532, read-only root filesystem, all capabilities
  dropped, `RuntimeDefault` seccomp, no ServiceAccount token, PSA
  `restricted`. A writable `/tmp` (`tmp.sizeLimit`, default 4Gi) backs
  `TMPDIR`.
- **Objects**: Deployment (default 2 replicas), Service, ConfigMap, optional
  Secret, PVC (fs only), PodDisruptionBudget (`minAvailable: 1` when more than
  one replica), HPA, Ingress or Gateway API HTTPRoute, ServiceMonitor and
  NetworkPolicy (DNS, Postgres, S3, upstreams on 443 minus private ranges, and
  an OIDC issuer rule).
- **NetworkPolicy posture**: off by chart default, so an upgrade never starts
  denying traffic an existing install relies on, which leaves pod ingress and
  egress unrestricted; `examples/production.yaml` turns it on and the release
  notes warn while it is off. Each `egress.upstream.except` entry is rendered
  only under the `cidrs` blocks of its address family that strictly contain
  it, since the API server rejects an `except` outside its `cidr`;
  `make chart-test` checks the rendered rules that way.
- **Probes**: startup and liveness on `/healthz`, readiness on `/readyz`
  (10 s period, 3 failures). A first install waits for the OSV sync unless
  `osv.readiness_grace` is set.
- **Tokens** are mounted as a directory (never `subPath`) so Secret updates
  reach the pod and are reloaded without a restart; config changes roll pods
  via a checksum annotation.
- **High availability settings** (see [Replication and high availability](../architecture/replication-and-ha.md)): a PodDisruptionBudget (`minAvailable: 1` by default; the production example raises it), topology spread constraints on node and zone enabled by default, soft pod anti-affinity between replicas, and an optional `preStop` sleep so a load balancer can eject a pod before it drains.
- **Refuses to render** when the grace period is under preStop sleep + drain delay + 25 s;
  `fs` blobs lack persistence or would be shared by several replicas on a
  non-RWX volume; temp or audit paths are not writable; the tokens file is not
  in its own directory; a ServiceMonitor conflicts with metrics settings; an
  HTTPRoute lacks `parentRefs`; or the UI is on without `base_url`, an OIDC
  block, an OIDC secret, or a NetworkPolicy egress rule that could reach the
  issuer.
- **Values** are validated by `values.schema.json`; `config` itself is checked
  by `make chart-config-check` running `stowhouse check-config` on the rendered
  ConfigMap. Examples: `examples/production.yaml`, `examples/dev.yaml`,
  `examples/ui.yaml`.
- HTTPRoute and Ingress timeouts must allow long downloads
  (`httpRoute.timeouts.request: 0s`).
- The chart's `appVersion` (which `image.tag` defaults to) is bumped by hand
  per release; pin `image.digest` in production. `image.requireDigest: true`
  (set in `examples/production.yaml`, which pins the `appVersion` image by
  tag and digest) fails the render when the digest is empty; keep `tag`
  beside the digest, since the chart reads it to choose the config schema.
  `make chart-config-check` runs `charts/stowhouse/ci/image-config-check.sh`,
  which renders the config for each kind of image reference and validates it
  with the binary that image would run (a legacy v0.6.0 build or this tree).

## Related pages

- [Runtime configuration, admin API and web UI](../architecture/runtime-config-admin-api-and-ui.md)
- [Policy engine, OSV feed and dry-run](../concepts/policy-and-osv.md)
- [Build, test and release](../development/build-test-and-release.md)
