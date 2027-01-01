# Helm chart

`charts/stowhouse` deploys stowhouse on Kubernetes as a stateless
Deployment (ADR 0004) on PostgreSQL and an object store: S3, Azure Blob
Storage or Google Cloud Storage. It renders your stowhouse
configuration file into a ConfigMap, reads secrets from Secrets you
create, and runs PSA `restricted`. [operations.md](operations.md) covers
how a node behaves at run time. This page covers only what the chart adds.

## Install

1. Create the namespace and the three Secrets the chart reads. The chart
   never creates them unless `secrets.create` is set (see "Development").

   ```sh
   kubectl create namespace stowhouse
   kubectl -n stowhouse create secret generic stowhouse-postgres \
     --from-literal=dsn='postgres://stowhouse:...@db.example.com:5432/stowhouse?sslmode=verify-full'
   kubectl -n stowhouse create secret generic stowhouse-s3 \
     --from-literal=access-key-id=... --from-literal=secret-access-key=...
   stowhouse token new   # line 1: the token for clients, line 2: its sha256
   cat > tokens.yaml <<'EOF'
   tokens:
     - {name: ci, sha256: "<line 2>", repositories: ["*"]}
   EOF
   kubectl -n stowhouse create secret generic stowhouse-tokens --from-file=tokens.yaml
   ```

   These steps use S3. For the other stores see "Azure Blob Storage and
   Google Cloud Storage" below.

   Without a local binary, run `docker run --rm ghcr.io/stowhouse/stowhouse:<version> token new`.
   The tokens file must exist before the first pod starts. `tokens: []` is
   a valid file. `examples/production.yaml` also requires a token on
   `/metrics`: add Prometheus's token to the file and create the fourth
   Secret, `stowhouse-metrics-token` ("Metrics" below).

2. Write a values file. Start from
   [`examples/production.yaml`](../charts/stowhouse/examples/production.yaml)
   (2 replicas, Postgres + S3, tokens file, Gateway API HTTPRoute,
   ServiceMonitor, PrometheusRule, NetworkPolicy). Set `config.server.base_url`
   and replace the NetworkPolicy's example namespaces, labels and CIDR with
   your PostgreSQL, S3 and gateway ("NetworkPolicy" below).

3. Validate the configuration and install:

   ```sh
   helm template stowhouse charts/stowhouse -f values.yaml >/dev/null   # chart checks
   helm upgrade --install stowhouse charts/stowhouse -n stowhouse -f values.yaml
   ```

   The release notes print the client configuration for each repository
   and the token commands.

## Upgrade to chart 0.4.0

The chart preserves the default npm, PyPI, Go and Cargo proxies and their
policy rules. Its values set `config.file_definitions_enabled: true` so
custom repositories and rules continue to load. The chart also defaults the
flag to true when older release values omit it, including with
`--reuse-values`. In standalone server config, set the flag explicitly.
Runtime repository management remains off by default. When enabled, a token
may name a valid repository name that will be created later.

The chart omits the flag from the ConfigMap for images that use the older
config schema, which are the released images through 0.6.0.
The default image uses the current schema. The chart infers the schema from the image reference:
a release tag of 0.6.0 or older is legacy and any other tag is current. A
digest with no tag is current, because the digest selects the binary and
the default tag only names the chart's `appVersion`. Set `image.tag` to the
release, or `image.configSchema` to `legacy` or `current`, when the
inference is wrong, for example for a legacy image behind a tag such as
`stable`. To disable file definitions and provision with Terraform, use
the default image or another compatible release. Layer the
[Terraform values](../charts/stowhouse/examples/terraform.yaml) after your
production and OIDC values and follow the
[Terraform setup and migration guide](../examples/terraform/README.md).

## Values

`values.schema.json` validates the chart values. Typos and unknown keys
are errors. It does not validate `config`. `stowhouse check-config` does
that, and CI runs it on the ConfigMap the chart renders
(`make chart-config-check`).

| Key | Default | Notes |
|---|---|---|
| `config` | S3 + Postgres with four file-defined proxies | The stowhouse configuration ([examples/stowhouse.yaml](../examples/stowhouse.yaml)). Helm **merges** your map into the default, so to drop a default block set it to `null` (for example `storage.blob.s3: null` when you switch to `fs`). Set `config.file_definitions_enabled: true` to declare repositories or policy rules in values. For an API-managed deployment, see [Terraform](../examples/terraform/README.md). |
| `replicaCount` | `2` | Ignored with `autoscaling.enabled`. `examples/production.yaml` runs 3 (operations.md, "High availability"). |
| `image.repository` / `tag` / `digest` | `ghcr.io/stowhouse/stowhouse` / appVersion / none | Set `digest` (`sha256:...`) to pin the image, after `cosign verify`. A digest without a `tag` runs a current image: set `tag` to the release when the digest is 0.6.0 or older. |
| `image.requireDigest` | `false` | Fails the render when `image.digest` is empty. `examples/production.yaml` sets it. See [Image digest](#image-digest). |
| `image.configSchema` | inferred | `legacy` or `current` states which config schema the image reads (see [Upgrade to chart 0.4.0](#upgrade-to-chart-040)). Needed only for an image behind a tag that is not a release version. |
| `postgres.existingSecret` / `key` | `<fullname>-postgres` / `dsn` | Feeds the variable named by `config.storage.metadata.postgres.dsn_env`. |
| `s3.existingSecret` and `*Key` | `<fullname>-s3`, `access-key-id`, `secret-access-key`, `session-token` | Feeds the `*_env` variables of `config.storage.blob.s3`. The session token key is optional. Not read when `config.storage.blob.s3.credentials` names a role source (`web-identity`, `pod-identity`, `instance-metadata`): see [S3 credentials from a role](#s3-credentials-from-a-role). |
| `azure.existingSecret` / `accountKeyKey` | `<fullname>-azure` / `account-key` | Feeds the variable named by `config.storage.blob.azure.account_key_env`. Read only with `credentials: shared-key`. |
| `gcs.existingSecret` / `keyFileKey` | `<fullname>-gcs` / `key.json` | Mounted read-only at `config.storage.blob.gcs.key_file`, whose directory must hold nothing else. Read only with `credentials: service-account-key`. |
| `oidc.existingSecret` / `key` | none / `client-secret` | The OIDC client secret, when `config.ui.enabled`; feeds the variable named by `config.ui.oidc.client_secret_env`. Required with `ui.oidc` or `ui.oidc_providers`: no default name. The client secret of an entry of `ui.oidc_providers` is under `<key>-<name>`. See "Web UI". |
| `ldap.existingSecret` / `key` | none / `bind-password` | The LDAP service account's password, with `config.ui.ldap`; feeds the variable named by `config.ui.ldap.bind_password_env`. Required then, unless `config.ui.ldap.bind_password_file` is set. See "Web UI". |
| `proxySignIn.existingSecret` / `key` | none / `proxy-secret` | The secret the reverse proxy sends, with `config.ui.proxy_sign_in`; feeds the variable named by `config.ui.proxy_sign_in.secret_env`. Required then. See "Web UI". |
| `smtp.existingSecret` / `key` | none / `password` | The mail server's password, with `config.notifications.smtp`; feeds the variable named by `config.notifications.smtp.password_env`, which must then be set. Optional. See "Email notifications". |
| `tokens.existingSecret` / `key` | `<fullname>-tokens` / `tokens.yaml` | Mounted read-only as a directory at `dir(config.auth.tokens_file)`, never with `subPath`, so Secret updates reach the pod and stowhouse reloads them without a restart. |
| `upstreamCredentials.existingSecret` | none | Credentials for private upstreams (ADR 0088), one key `NAME.yaml` each, mounted read-only as a directory at `config.upstream_credentials.dir`, which must be set. Adding or rotating one needs no restart. See operations.md, "Upstream credentials from a directory". To mount the directory another way (a CSI driver), leave this empty and use `extraVolumes`. |
| `tls.existingSecret` / `certKey` / `keyKey` | none / `tls.crt` / `tls.key` | The certificate for `config.server.tls`, mounted read-only as a directory where that says. See "TLS in the pods". |
| `tls.clientCA.existingSecret` / `existingConfigMap` / `caKey` / `crlKey` | none / none / `ca.crt` / none | The certificate authorities of `config.server.tls.client_auth`, from one of the two objects, mounted read-only as a directory where `ca_file` says. See "Client certificates". |
| `extraEnv` / `extraEnvFrom` | none | Extra container environment. Use it with `valueFrom.secretKeyRef` (or `envFrom` a Secret) to feed the variables a repository's `upstream.credentials` names (ADR 0022); the chart has no dedicated Secret for them. |
| `tmp.sizeLimit` / `medium` | `4Gi` / disk | The writable `/tmp` (`TMPDIR`). See "Disk". |
| `persistence.*` | off | Only for `storage.blob.type: fs`. See "Filesystem blobs". |
| `terminationGracePeriodSeconds` | `45` | See "Shutdown". |
| `preStopSleepSeconds` | `0` | A preStop hook that sleeps this long (the kubelet's built-in sleep action) before SIGTERM; 0 means none. See "Shutdown". |
| `startupProbe`, `livenessProbe`, `readinessProbe` | `/healthz`, `/healthz`, `/readyz` (every 5 s, 2 failures) | See "Probes". |
| `service.port` | `80` | Targets the container port parsed from `config.server.listen`. |
| `service.externalTrafficPolicy` | none | `Local` or `Cluster`, for `service.type` `LoadBalancer` or `NodePort`. `Local` keeps the clients' addresses. See "TLS in the pods". |
| `ingress.*` | off | A standard `networking.k8s.io/v1` Ingress. Its default path `/` also routes `/metrics` (see "Metrics"). |
| `httpRoute.*` | off | A Gateway API `HTTPRoute`. `parentRefs` is required. Its default match `/` also routes `/metrics`; `examples/production.yaml` lists the API prefixes instead (see "Metrics"). |
| `podDisruptionBudget.*` | on, `minAvailable: 1` | Rendered only when more than one replica runs. |
| `autoscaling.*` | off | An `autoscaling/v2` HPA on CPU (and optionally memory). |
| `topologySpread.enabled` / `topologySpreadConstraints` | on / hostname and zone, `ScheduleAnyway` | The chart adds its `labelSelector` to each constraint that has none. |
| `podAntiAffinity` | `soft` | Anti-affinity between replicas on the hostname when `affinity` is empty: `soft` (preferred), `hard` (required; a rollout with `maxSurge: 1` then needs a spare node) or `""` (none). |
| `serviceMonitor.*` | off | A prometheus-operator ServiceMonitor for `config.metrics.path`. |
| `prometheusRule.*` | off | A prometheus-operator PrometheusRule with stowhouse's alerts. See "Metrics". |
| `networkPolicy.*` | on (since chart 0.8.0) | See "NetworkPolicy". `enabled: false` means unrestricted pod ingress and egress. |
| `kubernetesIssuer.enabled` / `mountPath` / `expirationSeconds` | off / `/var/run/secrets/stowhouse/kubernetes` / 3600 | Workload identity against this cluster's own service account issuer (ADR 0023): mounts a projected token for the API server (`token`) and the cluster CA (`ca.crt`) for an `auth.federation` rule's `bearer_token_file` and `ca_file`, with `jwks_url: https://kubernetes.default.svc/openid/v1/jwks`. With the NetworkPolicy on, allow the API server in `egress.extra`. See docs/operations.md, "Workload identity". |
| `secrets.create` | `false` | Development only. |

The pod runs as UID/GID 65532, non-root, with a read-only root filesystem,
all capabilities dropped, no privilege escalation and the `RuntimeDefault`
seccomp profile. It has no ServiceAccount token (stowhouse never calls the
Kubernetes API) unless `kubernetesIssuer.enabled`, which mounts one used
only to read the API server's signing keys, and no service-link
environment variables.

The chart refuses to render (with a message naming the fix) when:

- `terminationGracePeriodSeconds` is less than `preStopSleepSeconds` plus
  `server.shutdown_drain_delay` plus 25 s;
- `storage.blob.type` is `fs` without `persistence.enabled`, with
  `fs.path` outside `persistence.mountPath`, or with more than one replica
  (or an HPA) on a volume that is not `ReadWriteMany`;
- `storage.blob.<type>.temp_dir` or a file `audit.output` is not on a writable
  volume;
- `auth.tokens_file` is not in a directory of its own;
- `upstreamCredentials.existingSecret` is set and
  `upstream_credentials.dir` is not, or is not a directory of its own;
- `tls.existingSecret` is set and `server.tls` is not, or its two files are not
  in one directory of their own; `server.tls` is set with a release tag that
  does not know it, with a probe whose scheme is `HTTP`, or with the
  ServiceMonitor but no `serviceMonitor.tlsConfig`;
- `metrics.require_token` is set without `auth.tokens`, `auth.tokens_file`
  or `auth.federation` (stowhouse would refuse to start);
- the ServiceMonitor is enabled but `metrics.enabled` is false, or
  `metrics.require_token` is set without `serviceMonitor.authorization`;
- the PrometheusRule is enabled but `metrics.enabled` is false;
- the HTTPRoute is enabled without `parentRefs`;
- `image.requireDigest` is set without `image.digest`;
- `ui.enabled` is set without `server.base_url`, a `ui.oidc` block, or
  `oidc.existingSecret` (`secrets.oidcClientSecret` with `secrets.create`),
  or with a NetworkPolicy that has no egress rule that could reach the
  issuer (`egress.upstream.cidrs`, `egress.oidc` and `egress.extra` all
  empty). `ui.oidc` may be missing with `ui.oidc_providers`, `ui.ldap`, `ui.proxy_sign_in` or `ui.local_users.enabled`. `ui.saml_providers` ([ADR 0138](adr/0138-saml-single-sign-on.md)) is enough too, and needs no client secret: see "SAML sign-in";
- `ui.local_users.mfa` or `ui.local_users.password_max_age` is set with a release
  tag of the image up to 0.11.0, which does not know the key. The variables of
  `mfa.key_envs` come from a Secret of yours, through `extraEnv`;
- `replication.config` or `replication.serve_config` is set with a release tag
  of the image up to 0.11.0, which does not know the key;
- a setting that came with 0.13.0 is set with a release tag of the image up to
  0.12.1, which does not start with it: `trash`, `oci`, `query`, `projects`,
  `notifications`, `inspect`, `scim`, `server.tls.client_auth`,
  `auth.client_certificates`, `ui.saml_providers`, `ui.certificate_sign_in`,
  `ui.local_users.mfa.security_keys`, `replication.notify`, `webhooks.runtime`,
  `audit.chain`, `vault` of a signing key, `body_template` or an event newer
  than 0.12.1 of a webhook, and of a repository `trash`, `notify_secret_env` or
  `notify_secret_file` in `replication`, or the format `huggingface`, `gitlfs`,
  `pub`, `swift`, `ansible`, `hex` or `cran`;
- `server.metadata_cache_memory` is set, to any value, with a release tag of the
  image up to 0.13.1, which does not start with it;
- `releases.signing_key_envs` or the webhook event `release.promoted` is set with
  a release tag of the image up to 0.11.0, which does not know them;
- `server.rate_limits`, `auth.agent_runs`, or `allowed_cidrs` of a token or a federation rule, is set with
  a release tag of the image up to 0.11.0, which does not know the key;
- `ui.ldap` is set without `ldap.existingSecret` (`secrets.ldapBindPassword`
  with `secrets.create`) or `bind_password_file`, or with a NetworkPolicy
  whose `egress.ldap` and `egress.extra` are empty;
- `ui.proxy_sign_in` is set without `proxySignIn.existingSecret`
  (`secrets.proxySignInSecret` with `secrets.create`), or with a release tag of the
  image up to 0.11.0, which does not know the key;
- `smtp.existingSecret` (`secrets.smtpPassword` with `secrets.create`) is set
  without `notifications.smtp.password_env`.

## Image digest

A tag is mutable: whoever can push to the registry path, or a mistaken
re-tag, changes what a release runs without a change to your values. A
digest names one image. Pin production by digest:

```yaml
image:
  tag: "0.13.1"
  digest: sha256:d16d5b4f36b764de4853aa73e84c7dd9a0c4dbe4ea0a8ab89a5361ea161a45e4
  requireDigest: true
```

The pod then pulls `repository:tag@digest`, and the container runtime
checks the digest, not the tag. Keep `tag` beside the digest: it labels the
release and the chart reads it to choose the config schema ("Upgrade to
chart 0.4.0"). A digest alone runs as a current image.

- **Verify first.** Run `cosign verify` on the digest before it goes into
  values. Use the digest of the image index, the one the tag points at.
- **Enforce it.** `image.requireDigest: true` fails `helm template`,
  `install` and `upgrade` when `image.digest` is empty, so a values file
  that loses the pin cannot deploy. It defaults to `false` so a bare
  `helm install` of the default tag keeps working; the release notes warn
  whenever the digest is empty.
- **Move both together.** To upgrade, change `tag` and `digest` in the same
  commit of your values, from the digest of the new release. `examples/production.yaml` shows the pair for
  the chart's `appVersion`. Maintainers update it with `appVersion`
  ("Releasing the chart"). A release automation that bumps only one of the
  two deploys a tag that does not match its digest: the digest wins, and
  `image.tag` then mislabels the pod.

## base_url

Set `config.server.base_url` to the URL clients use (the Gateway or
Ingress hostname, https). Without it, rewritten metadata takes its links
from each request's `Host` header. Every metadata response must then vary
on `Host` and is marked `no-cache`, so a shared cache cannot hand one
client's links to another (operations.md, "Reverse proxies and client
addresses"). The release notes warn while it is unset. If the gateway's
`X-Forwarded-For` should reach the audit log and the `allowed_cidrs` of tokens, list the addresses the
gateway's pods connect from in `config.server.trusted_proxies`. Keep the range
as narrow as you can: whoever connects from it, such as another pod when it is
the whole cluster's pod network, can choose the client address they are logged
and limited under.

## Web UI

The web UI, admin API and runtime repositories ([ui.md](ui.md)) are
configured in `config.ui` and `config.runtime_repositories` like any other
setting. `values.schema.json` types those two blocks, because the chart
reads them. (Of `config.auth` it checks only that
`personal_token_owner_idle_timeout`, `max_token_lifetime` and
`default_token_lifetime` are durations and `repository_roles`
holds nothing but a boolean `enabled`.) The chart adds the client secret: create a Secret and name it in
`oidc.existingSecret`, and the chart sets the variable
`config.ui.oidc.client_secret_env` names from its `oidc.key`.

```sh
kubectl -n stowhouse create secret generic stowhouse-oidc \
  --from-literal=client-secret='<client secret>'
helm upgrade --install stowhouse charts/stowhouse -n stowhouse \
  -f charts/stowhouse/examples/production.yaml \
  -f charts/stowhouse/examples/ui.yaml
```

[`examples/ui.yaml`](../charts/stowhouse/examples/ui.yaml) layers the UI
with Microsoft Entra ID sign-in (app roles) and runtime repositories on the
production example. Register `<config.server.base_url>/ui/auth/callback` as
the redirect URI with your provider; the release notes print it. Behind an
Ingress or Gateway, route `/ui/` and `/api/v1/` to stowhouse with the rest
(the default `/` prefix does).

**Several identity providers.** The client secret of each entry of
`config.ui.oidc_providers` ([ui.md](ui.md#several-identity-providers)) is in the
same Secret, under `<oidc.key>-<name>`, and the chart sets the entry's
`client_secret_env` from it. For one called `partner`, add
`--from-literal=client-secret-partner='<client secret>'` above. List every issuer
on a private address in `networkPolicy.egress.oidc`.

`config.ui.title` and `config.ui.banner` ([ui.md](ui.md#title-and-banner)) need
an image newer than 0.11.0, and the chart refuses an older release tag.

**LDAP and Active Directory.** With a `config.ui.ldap` block
([ui.md](ui.md#ldap-and-active-directory)), alone or beside `ui.oidc`, put the
service account's password in a Secret, name it in `ldap.existingSecret`, and
list the servers in `networkPolicy.egress.ldap`:

```sh
kubectl -n stowhouse create secret generic stowhouse-ldap \
  --from-literal=bind-password='<service account password>'
helm upgrade --install stowhouse charts/stowhouse -n stowhouse \
  -f charts/stowhouse/examples/production.yaml \
  -f charts/stowhouse/examples/ldap.yaml
```

[`examples/ldap.yaml`](../charts/stowhouse/examples/ldap.yaml) is for Active
Directory. Mount a private authority's certificate through `extraVolumes` and
`extraVolumeMounts` and name it in `ca_file`.

**Email notifications.** With a `config.notifications` block
([operations.md](operations.md#email-notifications)), put the mail server's
password in a Secret, name it in `smtp.existingSecret`, and list the server in
`networkPolicy.egress.smtp`:

```sh
kubectl -n stowhouse create secret generic stowhouse-smtp \
  --from-literal=password='<mail server password>'
```

```yaml
config:
  notifications:
    smtp:
      host: smtp.example.com
      username: stowhouse
      password_env: STOWHOUSE_SMTP_PASSWORD
      from: stowhouse <noreply@example.com>
smtp:
  existingSecret: stowhouse-smtp
networkPolicy:
  egress:
    smtp:
      cidrs: [10.30.0.25/32]
```

`password_env` has no default name, and the chart refuses
`smtp.existingSecret` without it. `smtp.existingSecret` is optional: leave it
empty for a server that needs no password, for a `password_file` you mount
through `extraVolumes`, or when `extraEnv` already sets the variable. It
needs an image newer than 0.12.1, as `config.notifications` does.

**Sign-in by a reverse proxy.** With a `config.ui.proxy_sign_in` block, which
[ui.md](ui.md#sign-in-by-a-reverse-proxy) tells you to read first, put the secret
the proxy sends in a Secret and name it in `proxySignIn.existingSecret`:

```sh
kubectl -n stowhouse create secret generic stowhouse-proxy-sign-in \
  --from-literal=proxy-secret="$(openssl rand -hex 32)"
```

```yaml
config:
  ui:
    enabled: true
    proxy_sign_in:
      allowed_peers: [10.42.0.0/16]   # the pods of the ingress controller
      admin_groups: [stowhouse-admins]
proxySignIn:
  existingSecret: stowhouse-proxy-sign-in
```

A pod's address changes, so `allowed_peers` is a range that other pods have too:
let only the controller's connect, with `networkPolicy.ingress`, and encrypt the
way with [TLS in the pods](#tls-in-the-pods).

Every pod needs the client secret even though only the replica that
receives a callback uses it: a sign-in may finish on any replica.

## Disk

The root filesystem is read-only. The chart mounts an `emptyDir` at `/tmp`
and sets `TMPDIR=/tmp`. stowhouse writes there:

- the OSV export of each ecosystem while it syncs (about 220 MB for npm,
  at most `osv.max_download_bytes`);
- each upload to the object store while it is hashed
  (`storage.blob.<type>.temp_dir`; set it to `/tmp`, as the default values
  do, or leave it empty for `TMPDIR`);
- each Go module zip while it is checked against the checksum database (up
  to 500 MiB);
- with an object store, each upload to a hosted repository while it is
  hashed, and a PyPI upload whose file comes before its form fields (up to
  `hosted.max_upload_bytes`, default 512 MiB, or 10 GiB for an oci
  repository, where each image layer, each chunk of a chunked layer
  upload and the final assembly of a chunked upload is one such upload).

Several of these run at once, one per concurrent cache miss.
`tmp.sizeLimit` (default `4Gi`) bounds the volume. The kubelet evicts a
pod that goes over it. Raise it for heavy Go or large-artifact traffic, and
make sure nodes have that much ephemeral storage. `tmp.medium: Memory`
puts it in RAM, where it counts against the memory limit.

## Filesystem blobs

`storage.blob.type: fs` needs `persistence.enabled: true`. The chart makes
a PersistentVolumeClaim (kept on uninstall, `helm.sh/resource-policy:
keep`) or uses `persistence.existingClaim`, mounted at
`persistence.mountPath`, and `fs.path` must be under it. On a
`ReadWriteOnce` volume the chart allows one replica only and uses the
`Recreate` strategy, so each upgrade has a short outage. Use an object store for more
than one replica, or a `ReadWriteMany` volume on a POSIX filesystem with
atomic rename (operations.md, "Topology").

With hosted repositories the blob store holds the only copy of what was
published, not a cache: back it up together with PostgreSQL
(operations.md, "Hosted repositories").

## S3 credentials from a role

With `config.storage.blob.s3.credentials` set to `web-identity`,
`pod-identity` or `instance-metadata` (docs/operations.md, "S3 credentials
from a role") the chart reads no S3 Secret: the three key variables are not
set on the container, `secrets.create` writes no S3 keys, and the `s3`
values block is ignored.

```yaml
serviceAccount:
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/stowhouse
config:
  storage:
    blob:
      s3:
        credentials: web-identity
```

- **IRSA (`web-identity`).** The annotation above is all the chart needs;
  the EKS webhook adds the token volume and the `AWS_ROLE_ARN` and
  `AWS_WEB_IDENTITY_TOKEN_FILE` variables. The default upstream policy allows public STS over HTTPS.
  For private STS endpoints, or when upstream egress is restricted, allow
  the STS endpoint explicitly in `networkPolicy.egress.extra`.
- **Pod Identity (`pod-identity`).** Create the pod identity association
  for the release's service account. With the NetworkPolicy on, allow the
  agent in `networkPolicy.egress.extra`:

  ```yaml
  networkPolicy:
    egress:
      extra:
        - to: [{ ipBlock: { cidr: 169.254.170.23/32 } }]
          ports: [{ port: 80, protocol: TCP }]
  ```

- **Instance profile (`instance-metadata`).** Allow `169.254.169.254/32`
  port 80 the same way, and set the instance's metadata hop limit to 2.
  Some CNIs do not apply NetworkPolicy to link-local destinations at all;
  check with the policy log.

## S3 encryption

`config.storage.blob.s3.sse` asks S3 to encrypt with a key you name
(docs/operations.md, "S3 encryption"). It needs a stowhouse image newer than
0.11.0; the chart refuses an older release tag.

```yaml
config:
  storage:
    blob:
      s3:
        sse:
          type: sse-kms
          kms_key_id: arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab
          bucket_key: true
```

S3 calls KMS, not the pods, so the NetworkPolicy needs no rule for it. The
pods' role, or the user whose keys they have, needs permission to use the key.

## Downloads from the object store

`config.storage.blob.signed_urls` and `oci.redirect_downloads` of a repository
have clients fetch image layers from the store itself (docs/operations.md,
"Downloads from the object store"). They need a stowhouse image newer than
0.11.0; the chart refuses an older release tag. Turn
them on in an upgrade of their own, after the one that brings the new image: a
pod of the older release does not start with a key it does not know.

```yaml
config:
  storage:
    blob:
      signed_urls:
        endpoint: https://s3.eu-west-1.amazonaws.com
  repositories:
    - {name: images, format: oci, type: hosted, oci: {redirect_downloads: true}}
```

The clients, such as the nodes that pull the images, must reach that address.

## Agent sandboxes

`config.profiles` names the repositories the clients of an agent sandbox are configured
for (docs/operations.md, "Agent sandboxes"). It needs a stowhouse image newer than
0.11.0; the chart refuses an older release tag.

```yaml
config:
  profiles:
    - name: agents
      repositories: {npm: npm-all, pypi: pypi-all}
```

Sandboxes in the same cluster may reach DNS and stowhouse, and nothing else:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: sandbox-egress
  namespace: sandboxes
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}
          podSelector: {matchLabels: {k8s-app: kube-dns}}
      ports: [{port: 53, protocol: UDP}, {port: 53, protocol: TCP}]
    - to:
        - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: stowhouse}}
          podSelector: {matchLabels: {app.kubernetes.io/name: stowhouse}}
      ports: [{port: http, protocol: TCP}]
```

This is for sandboxes that connect to the Service. Clients are sent to `server.base_url`: when
that is the address of a Gateway or an Ingress, allow the controller's pods and port in place of
stowhouse's. `networkPolicy.ingress.namespaces` has to list the sandboxes' namespace if it is set.
DNS itself can carry data out; a policy cannot stop that.

## SBOMs of upstream images

`oci.index_upstream_sboms` of an oci proxy indexes the SBOMs attached to the images
it caches (docs/operations.md, "SBOMs of upstream images"). It needs a stowhouse
image newer than 0.11.0; the chart refuses an older release tag. Turn it on in an upgrade of its own, after the one that brings the new
image.
The pods need no other egress than before: they sign a URL and do not open it.

## Azure Blob Storage and Google Cloud Storage

These need a stowhouse image newer than 0.11.0; the chart refuses an older
release tag. Set `s3: null` as well, because Helm
merges your values into the default S3 block. The container or bucket must
exist; docs/operations.md, "Azure Blob Storage" and "Google Cloud Storage",
has the permissions.

**AKS with workload identity.** The webhook adds the token and its variables
to pods with the label:

```yaml
serviceAccount:
  annotations:
    azure.workload.identity/client-id: 11111111-2222-3333-4444-555555555555
podLabels:
  azure.workload.identity/use: "true"
config:
  storage:
    blob:
      type: azure
      s3: null
      azure:
        account: stowhouseblobs
        container: blobs
        credentials: workload-identity
        temp_dir: /tmp
```

**GKE with Workload Identity Federation.** Either annotate the service account
as below, or grant the role on the bucket to the Kubernetes service account
itself and leave the annotation out:

```yaml
serviceAccount:
  annotations:
    iam.gke.io/gcp-service-account: stowhouse@project.iam.gserviceaccount.com
config:
  storage:
    blob:
      type: gcs
      s3: null
      gcs:
        bucket: stowhouse-blobs
        credentials: metadata-server
        temp_dir: /tmp
```

**With a key**, create the Secret and name the source. For GCS also set
`key_file`, for example `/etc/stowhouse/gcs/key.json`; the chart mounts the
Secret there.

```sh
kubectl -n stowhouse create secret generic stowhouse-azure --from-file=account-key=./account-key
kubectl -n stowhouse create secret generic stowhouse-gcs --from-file=key.json=./key.json
```

**NetworkPolicy.** `networkPolicy.egress.s3` is the rule for the object store
of every type, despite its name. Tokens need more:

- `workload-identity` and `service-account-key` reach
  `login.microsoftonline.com` (or its equivalent in another cloud) and
  `oauth2.googleapis.com` on 443, through the upstream rule unless you
  narrowed it.
- `managed-identity` and `metadata-server` need the metadata server, which the
  defaults exclude. GKE's own server listens on more than one address:

  ```yaml
  networkPolicy:
    egress:
      extra:
        - to: [{ ipBlock: { cidr: 169.254.169.254/32 } }]
          ports: [{ port: 80, protocol: TCP }]
        # GKE with Workload Identity Federation
        - to: [{ ipBlock: { cidr: 169.254.169.252/32 } }]
          ports: [{ port: 987, protocol: TCP }, { port: 988, protocol: TCP }]
  ```

## Moving the blobs to another store

Follow docs/operations.md, "Moving the blobs to another store"; each of its
configuration changes is a `helm upgrade`. While `config.storage.blob_move` is
set:

- `persistence` stays on as long as either store is `fs`, and with a volume that
  is not `ReadWriteMany` the release stays at one replica with the `Recreate`
  strategy. Raise `replicaCount` and turn `persistence` off with the change that
  removes `blob_move`. The chart's own volume claim is kept then
  (`helm.sh/resource-policy: keep`): delete it when you no longer need it.
- The `s3`, `azure` and `gcs` Secrets are for the store of their type, in either
  place. With two stores of one type they are for `config.storage.blob`: give the
  other its variables with `extraEnv`, or its key file with `extraVolumes`, and
  mind that the two change places with the switch.
- `networkPolicy.egress.s3` is one rule for both. List the addresses of both.
- Both stores of type `fs` must be under `persistence.mountPath`.

Run the copy in a pod, which has the configuration and the credentials:

```sh
kubectl -n stowhouse exec deploy/stowhouse -- stowhouse blobs copy -config /etc/stowhouse/config/stowhouse.yaml
```

A copy of many hours is better a Job with the same image, configuration and
Secrets: a pod that is replaced ends an `exec`. Either way, run it again to go on.

## Cloud registry credentials from a role

An oci proxy with a cloud block in `upstream.credentials`
(docs/operations.md, "Cloud registries") uses the release's service account:

```yaml
serviceAccount:
  annotations:
    # aws_ecr: {source: web-identity}
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/stowhouse
    # google_artifact_registry on GKE
    # iam.gke.io/gcp-service-account: stowhouse@project.iam.gserviceaccount.com
    # azure_acr: {source: workload-identity}
    # azure.workload.identity/client-id: 11111111-2222-3333-4444-555555555555
# podLabels:                              # AKS injects the token only with this
#   azure.workload.identity/use: "true"
```

- A registry's credentials and the blob store share the pod's identity when
  both use one, so it needs the permissions of both.
- With `aws_ecr: {source: env}` feed the variables through `extraEnv`: the
  `s3` values set theirs only for the blob store.
- With the NetworkPolicy on, `google_artifact_registry`, `azure_acr` with
  `managed-identity` and `aws_ecr` with `instance-metadata` need
  `169.254.169.254/32` port 80 in `networkPolicy.egress.extra`, and
  `pod-identity` `169.254.170.23/32`, as above.

## Probes

- **startupProbe** on `/healthz`, every 5 s, up to 60 failures (5 minutes).
  `/healthz` answers once the stores are open, the schema is migrated and
  the readiness probe blob is written, so the startup probe covers a slow
  first migration. It does not wait for the OSV sync.
- **livenessProbe** on `/healthz`. It checks nothing but the process, so a
  database outage never restarts pods.
- **readinessProbe** on `/readyz`, every 5 s, 2 failures. `/readyz` fails
  on its first check after the replica loses Postgres or the blob store, so
  a broken replica leaves the Service within about 10 s. With an enforced
  `fail-closed` `osv-malicious` or `osv-vulnerability` rule, readiness
  stays false until the cluster's first OSV sync of that ecosystem (minutes
  on a new install: the npm export is about 220 MB). That is deliberate: until then the rule
  refuses every version. Feed state is shared, so once any replica has
  synced, new pods become ready as soon as they start. A rolling upgrade
  of a running cluster does not wait for a sync. On a first install,
  `helm install --wait` needs a timeout long enough for the sync, or set
  `config.osv.readiness_grace`. Egress to
  `osv-vulnerabilities.storage.googleapis.com` (or `osv.url`) is required.
  The same holds for the KEV and EPSS feeds of `config.exploit_feeds`, from
  `www.cisa.gov` and `epss.empiricalsecurity.com`, when such a rule has `kev`
  or `epss_above`.

## Shutdown

stowhouse drains itself on SIGTERM and needs no preStop hook. `/readyz`
turns 503 at once, requests are served for `server.shutdown_drain_delay`
while endpoints drop the pod, in-flight requests get 10 s more, then the
audit queue is flushed and the stores closed (up to 10 s).
`terminationGracePeriodSeconds` must be at least the drain delay plus 25 s,
plus `preStopSleepSeconds` when set. The chart checks this. Set
`preStopSleepSeconds` only for a load balancer that must see the endpoint
removed before the drain starts. Make the drain delay at least the readiness
probe's period times its failure threshold if you also have an external
load balancer that probes `/readyz`.

## Exposure

- **HTTPRoute** (Envoy Gateway and other Gateway API implementations):
  set `httpRoute.enabled`, `parentRefs` and `hostnames`. Artifacts stream
  for as long as they take, so a request timeout cuts off large downloads
  (a 500 MiB Go module zip on a slow link). `httpRoute.timeouts.request:
  0s` disables it, as the Gateway API spec defines for zero. Check that
  your implementation honours it. Terminate TLS at the Gateway: the go
  command sends credentials over https only.
- **Ingress**: the controller's proxy timeouts cut off long downloads the
  same way (for ingress-nginx, raise
  `nginx.ingress.kubernetes.io/proxy-read-timeout`).
- The Service is ClusterIP on port 80 to the container's named port
  `http`.

### TLS in the pods

The pods speak plain http unless `config.server.tls` is set
([ADR 0093](adr/0093-native-tls-listener.md)). Set it for TLS up to the pod
behind a Gateway or Ingress, or to do without one behind a load balancer that
passes connections on. [`examples/tls.yaml`](../charts/stowhouse/examples/tls.yaml)
is the second, on top of `production.yaml`.

```yaml
config:
  server:
    base_url: https://stowhouse.example.com
    tls:
      cert_file: /etc/stowhouse/tls/tls.crt
      key_file: /etc/stowhouse/tls/tls.key
tls:
  existingSecret: stowhouse-tls       # type kubernetes.io/tls, as from cert-manager
service:
  port: 443
```

- The Secret is mounted in the directory of the two files, which must hold
  nothing else. A renewed certificate reaches the pods when the kubelet
  updates the volume, within about a minute, and needs no restart. Without
  `tls.existingSecret`, mount the files yourself with `extraVolumes`, for
  example from a CSI driver.
- The probes get `scheme: HTTPS`; the kubelet does not check the certificate.
  The Service's port keeps its name `http`, and gets `appProtocol: https`.
- Some Gateways and Ingress controllers do not go by `appProtocol`. An
  HTTPRoute needs a `BackendTLSPolicy` for the Service, with the CA and a name
  in the certificate; ingress-nginx the annotation
  `nginx.ingress.kubernetes.io/backend-protocol: HTTPS`. The chart creates
  neither, and the release notes remind you.
- With `serviceMonitor.enabled`, set `serviceMonitor.tlsConfig`: Prometheus
  connects to the pod's address, so it needs `serverName`, a name in the
  certificate, and `ca` for a private CA.
- Without a proxy, nothing tells the pods a client's address but the connection.
  With `service.type: LoadBalancer`, set `service.externalTrafficPolicy: Local`,
  as the example does. By default a node may pass the connection on under its
  own address, and then a NetworkPolicy that lets only the clients' networks in
  drops it, and otherwise the audit log and the limit on failed
  authentication see the node. With `Local` only nodes with a ready pod take
  connections. A load balancer that opens connections of its own shows its own
  address all the same.
- Turning it on or off changes what the port speaks. During that rollout the
  Service has pods of both kinds, and some requests fail.
- It needs an image newer than 0.11.0; the chart refuses an older release tag.

### Client certificates

`config.server.tls.client_auth` makes the pods ask clients for a certificate
([ADR 0142](adr/0142-client-certificates-and-webauthn.md); operations.md,
"Client certificates"). The authorities that issue them come from a Secret or
a ConfigMap of yours:

```yaml
config:
  server:
    tls:
      cert_file: /etc/stowhouse/tls/tls.crt
      key_file: /etc/stowhouse/tls/tls.key
      client_auth:
        mode: request
        ca_file: /etc/stowhouse/client-ca/ca.crt
tls:
  existingSecret: stowhouse-tls
  clientCA:
    existingConfigMap: client-cas     # or existingSecret
    caKey: ca.crt
```

- The object is mounted in the directory of `ca_file`, which must be a
  directory of its own: not the one of the server's certificate. A changed
  bundle reaches the pods when the kubelet updates the volume and is used
  without a restart.
- `tls.clientCA.crlKey` is the key of the revocation lists in the same
  object. `client_auth.crl_file` must then be set, in the same directory.
- Without `tls.clientCA`, mount the files yourself with `extraVolumes`.
- **`mode: require` is refused while a probe is an `httpGet`**: the kubelet
  presents no certificate, so no probe would succeed and no pod would become
  ready. Keep `request`, with which a client without a certificate needs a
  token as before. Prometheus needs a certificate with `require` as well.
- The pods must terminate TLS themselves for this. Behind an Ingress or a
  Gateway that terminates it, the pods never see the client's certificate.

### SAML sign-in

`config.ui.saml_providers` is accepted by the values schema and written to
the configuration file as it is:

```yaml
config:
  server: {base_url: https://stowhouse.example.com}
  ui:
    enabled: true
    saml_providers:
      - name: corp
        idp_entity_id: https://idp.example.com/metadata
        idp_metadata_url: https://idp.example.com/metadata
        admin_groups: [stowhouse-admins]
```

- No Secret is needed unless requests are signed. A request signing key
  comes from `request_signing_key_env`, with `extraEnv` from a Secret of
  yours, or from `request_signing_key_file`, mounted with `extraVolumes`.
  `idp_metadata_file` is mounted the same way.
- With `networkPolicy.enabled`, the pods must reach `idp_metadata_url`. The
  default egress reaches public addresses. An identity provider on a private
  address needs a rule in `networkPolicy.egress.extra`, and the chart refuses
  a provider that only has `idp_metadata_url` when no egress rule could
  reach it.
- It needs an image newer than 0.12.1; the chart refuses an older release
  tag.
## Metrics

`serviceMonitor.enabled` scrapes `config.metrics.path` on the `http` port.
The ServiceMonitor needs the prometheus-operator CRDs and whatever labels
your Prometheus selects (`serviceMonitor.labels`).

`/metrics` is served on the same port as the API, so whatever reaches the
API reaches it, and it is unauthenticated unless
`config.metrics.require_token` (stowhouse's default is off). Two things keep
it private, and `examples/production.yaml` does both:

- **Routes that leave it out.** The default `httpRoute.matches` and
  `ingress.hosts[].paths` are `/`, which routes `/metrics` through the
  Gateway or Ingress too. List the client-facing prefixes instead:

  | Prefix | Serves |
  |---|---|
  | `/repository` | every package repository |
  | `/v2` | OCI repositories |
  | `/api/v1` | SBOM and attestation uploads, promotions, policy evaluation, the replication feed and, with the UI, the admin API |
  | `/auth/workload-token` (Exact) | workload token exchange, only with `config.auth.token_exchange.key_file` |
  | `/ui` and `/` (Exact) | the web UI, its OIDC sign-in under `/ui/auth`, and the redirect to it, only with `config.ui.enabled` |

  `/healthz`, `/readyz` and `/version` need no route: the kubelet and
  Prometheus reach the pods directly. The NetworkPolicy does not replace
  this, since it must let the Gateway's namespace in. The release notes
  warn when the metrics path is unauthenticated and a route may reach it.
  Without a Gateway or Ingress ([TLS in the pods](#tls-in-the-pods)) there is
  no route to leave out, so use the token.
- **A token.** With `config.metrics.require_token: true` only a token for
  every repository may scrape: `repositories: ["*"]` with the `read` scope
  (the default) or `admin`. Give Prometheus a token of its own with
  `read` only, never `write`, `delete` or `admin`: it can read every
  repository's packages, so keep it out of anything but Prometheus. The
  chart refuses `require_token` without `config.auth.tokens`,
  `tokens_file` or `federation`, as stowhouse does.

  ```sh
  stowhouse token new > prometheus.txt   # line 1: the token, line 2: its sha256
  # add to the tokens file (the stowhouse-tokens Secret):
  #   - {name: prometheus, sha256: "<line 2>", repositories: ["*"]}
  head -1 prometheus.txt | tr -d '\n' | kubectl -n stowhouse create secret generic \
    stowhouse-metrics-token --from-file=token=/dev/stdin
  rm prometheus.txt
  ```

  Point `serviceMonitor.authorization.secretName` (and `key`, default
  `token`) at that Secret, in the ServiceMonitor's namespace; the chart
  refuses `require_token` with a ServiceMonitor but no authorization. The
  ServiceMonitor scrapes with `scheme: http` unless the pods have
  [TLS](#tls-in-the-pods), so the bearer token crosses
  the pod network in plain text: the NetworkPolicy's ingress rule limits
  which namespaces can connect, and a CNI with transparent encryption
  (WireGuard in Cilium or Calico) or a mesh with mTLS also keeps it off the
  wire.

`prometheusRule.enabled` adds a PrometheusRule (label it for your
Prometheus's `ruleSelector` with `prometheusRule.labels`). Its alerts select
this release's series with `namespace="<release namespace>",job="<fullname>"`,
what the chart's ServiceMonitor produces; scrape another way and set
`prometheusRule.selector` to the matchers that pick its series.

| Alert | Severity | Fires when |
|---|---|---|
| `StowhouseTargetMissing` | critical | no `up` series for 10 m (no pod, or the ServiceMonitor selects nothing) |
| `StowhouseTargetDown` | critical | a pod fails its scrape for 5 m |
| `StowhouseNotReady` | critical | a pod's `/readyz` has failed for 5 m (`stowhouse_ready == 0`) |
| `StowhouseReplicasUnavailable` | warning | fewer available replicas than desired for 10 m (needs kube-state-metrics; silent without it) |
| `StowhouseServerErrors` | critical | a repository answers more than `serverErrorRatio` (5%) 5xx for 10 m |
| `StowhouseUpstreamBreakerOpen` | warning | a repository's upstream breaker has not closed for `breakerOpenFor` + 2 m (17 m by default; the expression needs 2 m of samples) |
| `StowhouseServingStale` | warning | expired metadata served for `serveStaleFor` (30 m) |
| `StowhouseUpstreamErrors` | warning | more than `upstreamErrorRatio` (20%) of upstream requests fail or get 5xx for 15 m |
| `StowhouseIntegrityFailure` | critical | any fetched artifact failed its published digest in 30 m |
| `StowhouseOSVFeedStale` | warning | the newest successful OSV sync any replica knows of is older than `osvStaleAfter` (3 h). A replica starts with the shared feed state's last success, so a restart does not hide a stale feed; an ecosystem that never synced has no series (readiness reports it instead) |
| `StowhouseExploitFeedStale` | warning | the same for the KEV and EPSS feeds, older than `exploitFeedStaleAfter` (1 d); silent unless `config.exploit_feeds` enables one |
| `StowhouseMetadataStoreErrors` | critical | PostgreSQL failed a readiness check at least once in every 2-minute window for 5 m; clears about 2 m after the last failure |
| `StowhouseAuditStoreErrors` | warning | audit rows failed to write or were dropped |
| `StowhouseDamagedBlobs` | critical | the integrity scrub has an open finding: a stored blob does not match its digest, is missing or cannot be read (silent unless `config.gc.scrub.enabled`) |
| `StowhouseAuditForwardStalled` | warning | an audit sink (`audit.forward`) has been more than 30 m behind for 5 m, or lost events in the last hour; silent without sinks |
| `StowhouseTLSCertificateExpiring` | critical | the certificate a pod serves with ends within `tlsExpiresWithin` (14 d); only with `config.server.tls` |
| `StowhouseTLSCertificateReloadFailed` | warning | a pod could not use the certificate it was given for 10 m and goes on with the previous one; only with `config.server.tls` |
| `StowhouseBlobStoreErrors` | critical | the blob store failed a readiness check at least once in every 2-minute window for 5 m |

The store alerts count readiness checks, which each replica runs every
10 s on its own as well as on every `/readyz` request, so they do not
depend on the kubelet's probe period. The per-repository counters these
alerts take `increase()` of start at 0 when the repository is built, so a
first integrity failure or stale answer is seen.

`prometheusRule.ruleLabels` adds labels to every alert (routing),
`prometheusRule.runbookURL` sets each alert's `runbook_url`, and
`prometheusRule.extraRules` appends rules of your own as a group.

## Blob garbage collection

Garbage collection is configured in `config.gc` like any other block, and
is off by default (ADR 0038). With several replicas, every pod schedules
runs and the cluster lock lets one of them run at a time. Before setting
`config.gc.mode: delete`, finish the rollout of the release to every pod,
then run the checks in docs/operations.md, "Blob garbage collection", for
example with `kubectl exec deploy/stowhouse -- stowhouse gc check -config
/etc/stowhouse/config/stowhouse.yaml`. With an S3 blob store, the credentials need
`s3:ListBucket` and `s3:DeleteObject`; docs/operations.md has the Azure and
Google Cloud equivalents.

`config.gc.scrub.enabled` turns on the background integrity scrub (ADR 0080):
one pod at a time reads every blob back at a limited rate and reports damaged
ones, with the alert `StowhouseDamagedBlobs`. On S3 it costs one GET per blob
and the transfer per cycle; see docs/operations.md, "Blob integrity scrub".

## Offline bundles

`stowhouse export` (ADR 0039) reads the same database and blob store as the
pods, so run it as a one-off pod or Job from the release's image with its
configuration and Secrets, plus a Secret holding the Ed25519 signing key in
an environment variable named by `-signing-key-env`; the chart does not
render one. Never pass the key on a command line. The root filesystem is
read-only, so write to a mounted volume or to stdout (`-out -`).
`stowhouse import` runs the same way on the air-gapped cluster, with the
bundle on a mounted volume (it must be a seekable file, not stdin), the
trusted public key from a ConfigMap or Secret, and a writable `TMPDIR`
(an `emptyDir`) for its blob offset index. See docs/operations.md,
"Offline bundles".

## Replication

A replicated repository (ADR 0045) is a `replication` block on a hosted
repository under `config.repositories`; every pod runs the pull loop and
the cluster lock `replication:<repo>` lets one pull at a time. For a
workload identity credential, mount a projected service account token
with the source's audience and point `token_file` at it (it is re-read on
every request, so the kubelet's rotation needs nothing else):

```yaml
extraVolumes:
  - name: replication-token
    projected:
      sources:
        - serviceAccountToken: {audience: "https://stowhouse.us.example.com", expirationSeconds: 3600, path: token}
extraVolumeMounts:
  - {name: replication-token, mountPath: /var/run/secrets/stowhouse/replication, readOnly: true}
```

For a source token instead, feed the variable `token_env` names through
`extraEnv` from a Secret. The source needs no chart change: it sets
`replication: {source: true}` in `config`, and its `replicate` grant is
a token or federation rule in `config.auth`. A source that signs its
feed (`replication.signing_key_envs`, ADR 0058) gets each key through
`extraEnv` from a Secret, and a target mounts the public keys its
`trusted_keys` name as it mounts the token. See
docs/operations.md, "Replication".

Change notifications (ADR 0143): a source's `config.replication.notify`
and a target's `notify_secret_env` each name a variable that comes through
`extraEnv` from a Secret holding the same value on both sides (or a mounted
file, with `secret_file` and `notify_secret_file`). The source's pods must
reach the target's URL: with the NetworkPolicy on the source, allow that in
`networkPolicy.egress`, and on the target let the source in through the
Ingress or Gateway that serves `/api/v1`. For a target in the same cluster
or on a private network, set `allow_private_addresses: true` on the entry.

Taking over the runtime repositories and rules of another installation
(`config.replication.config`, ADR 0125) works alike: its token comes through
`extraEnv` or a mounted file, and one pod at a time pulls. The upstreams of
what it takes over must be reachable from here: with the NetworkPolicy, list a
private one in `networkPolicy.egress`, as for any runtime repository.

## Retention policies

Retention is configured in `config.retention` and in each repository's
`retention` block under `config.repositories`, and is off by default (ADR
0040). Every pod schedules runs and the cluster lock `retention` lets one
of them run at a time. Retention deletes metadata only; garbage
collection frees the bytes. Read a dry-run report or
`kubectl exec deploy/stowhouse -- stowhouse retention explain -config
/etc/stowhouse/config/stowhouse.yaml REPO PACKAGE` before setting
`config.retention.mode: delete`; see docs/operations.md, "Retention
policies".

## Storage quotas

Quotas (`quota.max_bytes` and `quota.namespaces` on hosted repositories), cache budgets
(`cache.max_bytes` on proxies) and `config.usage.reconcile_interval` pass
through `config` unchanged and are off by default (ADR 0044). Every pod
schedules the usage reconcile and the cluster lock `usage-reconcile` lets
one run at a time; cache eviction runs as part of retention, so it needs
`config.retention.enabled`, unless the proxy sets `cache.evict_interval`,
which every pod then schedules under the cluster lock `cache-evict`. See docs/operations.md, "Storage quotas".

## Vulnerability scanners

`config.scan` (ADR 0042) runs a Trivy or Grype binary inside the
stowhouse container; the image has none. Copy one in from the scanner's
own image with an init container, and give the scanner a writable cache
for its database:

```yaml
initContainers:
  - name: trivy
    image: aquasec/trivy:0.58.1   # pin by digest in production
    command: [cp, /usr/local/bin/trivy, /scanners/trivy]
    volumeMounts: [{name: scanners, mountPath: /scanners}]
extraVolumes:
  - {name: scanners, emptyDir: {}}
  - {name: trivy-cache, emptyDir: {sizeLimit: 2Gi}}
extraVolumeMounts:
  - {name: scanners, mountPath: /opt/scanners, readOnly: true}
  - {name: trivy-cache, mountPath: /var/cache/trivy}
extraEnv:
  - {name: TRIVY_CACHE_DIR, value: /var/cache/trivy}
config:
  scan:
    enabled: true
    sandbox: required   # where the nodes have Landlock; see below
    scanners:
      - {name: trivy, driver: trivy, path: /opt/scanners/trivy}
```

The scanner downloads its database (Trivy from `mirror.gcr.io` or
`ghcr.io`, Grype from `grype.anchore.io`): allow those in
`networkPolicy.egress.extra`, or run a Trivy server and pass
`args: [--server, http://trivy:4954]`, which needs egress to the server
only. A Trivy client in server mode reports no database version, so
stowhouse rescans on `scan.interval` alone rather than on each database
update. Each replica holds its own database copy, and one replica scans
at a time. The scanner runs with a `HOME` inside the
private directory of each scan, so it reads no configuration from the
container's home (a `.grype.yaml`, `.trivy/`): stowhouse fixes the
scanner's output, exit code and ignore list and refuses `args` and `env`
that would change them. Its default cache is in that directory too and
goes with the scan, so keep the database on a volume with
`TRIVY_CACHE_DIR` (above) or, for Grype, `GRYPE_DB_CACHE_DIR`.

The scanner parses attacker-controlled SBOMs and runs in the stowhouse
container as the stowhouse user, so treat it as trusted as stowhouse
itself: pin its image by digest. Each run is confined with Landlock
(ADR 0051) through a hidden helper, `stowhouse __scan-sandbox`, which
executes the scanner in its place: it may read the system directories,
its own directory and its document, write only its private directory,
`/dev/null` and the cache named by `TRIVY_CACHE_DIR` or
`GRYPE_DB_CACHE_DIR` (picked up automatically), and not the
configuration, token files, mounted secrets or the blob store. The
`config.scan` keys:

- `sandbox`: `auto` (default) confines where the kernel has Landlock and
  otherwise logs one warning at startup and scans unconfined; `required`
  fails startup without it; `off` runs the scanner directly. Run
  `required` in production when the nodes support it: Linux 5.13 or
  later with Landlock in the active LSM list (5.19 or later so database
  updates can move files between directories), and a seccomp profile
  that allows the `landlock_*` calls (current containerd's
  `RuntimeDefault` should). The startup error, or the `auto` warning,
  names what is missing.
- `sandbox_allow_read`, `sandbox_allow_write`: extra clean absolute paths,
  for a cache passed in `args` (`--cache-dir`) or a certificate bundle
  named by `SSL_CERT_FILE` outside `/etc/ssl` and `/etc/pki`.
- `sandbox_allow_connect_ports`: the TCP ports the scanner may connect
  to, default `[443]`; add the Trivy server's port (`[443, 4954]`) in
  server mode, or `[]` with `--skip-db-update`. It needs Linux 6.7 and is
  per port, not per host: the NetworkPolicy still decides which hosts the
  pod reaches.

## NetworkPolicy

> **Warning:** with `networkPolicy.enabled: false` the chart renders no
> policy, so the pods accept connections from any source and may connect to
> any destination, unless the cluster applies another policy (a default-deny
> `NetworkPolicy` in the namespace, a Cilium or Calico cluster-wide policy).
> A vulnerability in a parser or an upstream fetch then reaches your whole
> network. Run production with it on.

`networkPolicy.enabled` renders one policy for the pods. It is on by
default (since chart 0.8.0): stowhouse parses untrusted package metadata
and archives and fetches from the internet, so the pods get only the
destinations they need unless you opt out. The defaults cannot name your
database, so the Postgres rule allows port 5432 to any destination until
you scope it.
[`examples/production.yaml`](../charts/stowhouse/examples/production.yaml)
scopes every destination ("Production posture" below). The release notes
warn when the policy is off. The policy:

- **Ingress** to the HTTP port from `ingress.namespaces` (by
  `kubernetes.io/metadata.name`) and `ingress.from` peers: the Gateway or
  Ingress controller's namespace, and Prometheus. With both empty, any
  source may reach the HTTP port. Kubelet probes come from the node; most
  CNIs allow them regardless.
- **Egress**: DNS to `kube-dns` in `kube-system`; Postgres
  (`egress.postgres.cidrs` / `to`, port 5432); the object store, S3 or
  another, unless blobs are on a filesystem (`egress.s3`, port 443); and the upstreams on port 443 to
  `egress.upstream.cidrs` (default the whole internet, minus private,
  link-local and cloud-metadata ranges). With no `cidrs` and no `to`, the
  Postgres rule allows the port to any destination. The dedicated object-store
  rule is omitted. Public HTTPS endpoints use the upstream rule by default.
  Set `egress.s3.cidrs` or `egress.s3.to` for endpoints outside that rule,
  including private endpoints and stores on custom ports.
  Each `egress.upstream.except` entry is placed under every `cidrs` block
  of the same address family that strictly contains it (host bits are
  ignored, the value is emitted as written, duplicates once) and left out
  of the others, since the Kubernetes API rejects an `except` outside its
  `cidr`. A `cidrs` block that an `except` entry equals or contains gets
  no peer (fail-closed); with no peer left, the upstream rule is omitted
  rather than rendered without `to`. An invalid CIDR in either list fails
  the render, naming the value and the key.
- **The OIDC issuer**, with `config.ui.enabled`: the pods fetch its
  discovery document and its key set (the document's `jwks_uri`, on another
  host at some providers) and call its token endpoint (the browser, not the pod,
  visits the authorization endpoint). A public issuer such as Microsoft
  Entra ID (`login.microsoftonline.com`) is reached through the upstream
  rule above, which allows 443 to the internet. An issuer on a private
  address (an in-cluster Keycloak, Authentik or Dex) is not: list it in
  `egress.oidc.cidrs` or `egress.oidc.to` (with `egress.oidc.ports`,
  default 443). The chart refuses a policy with no rule that could reach
  the issuer.
- **The LDAP servers**, with `config.ui.ldap`: list them in `egress.ldap.cidrs`
  or `egress.ldap.to`, with `egress.ldap.ports` (default 636; 389 for `ldap://`).
  No other rule covers them, and the chart refuses a policy without one.
- **The mail server**, with `config.notifications.smtp`: list it in
  `egress.smtp.cidrs` or `egress.smtp.to`, with `egress.smtp.ports` (default
  587; 465 for `tls: implicit`). No other rule covers those ports. The chart
  does not refuse a policy without one, since a rule in `egress.extra` serves
  as well, but no mail leaves the pods until one of the two is there.
- **Sigstore TUF refresh**, with `config.supply_chain.sigstore.tuf_refresh`
  (off by default): the pods fetch the trusted root from `tuf_url`
  (`tuf-repo-cdn.sigstore.dev`), reached through the upstream rule. With
  it off, the embedded root or a `trusted_root_file` mounted through
  `extraVolumes` / `extraVolumeMounts` needs no egress.
- **apt repositories** reach their archive through the upstream rule. Their
  `apt.keyring_files` must exist in the pod: mount them from a ConfigMap
  through `extraVolumes` /
  `extraVolumeMounts`, or put the armored keys inline in `apt.keys`
  (docs/operations.md, "apt repositories"). A hosted apt repository's
  signing key comes from the environment variable its
  `apt.signing_key_env` names: set it with `extraEnv` and a
  `valueFrom.secretKeyRef` (docs/operations.md, "Hosted apt repositories").
  The variables of `apt.signing_key_envs` and of `config.signing_keys` are
  set the same way (docs/operations.md, "Replacing a signing key").
- **rpm repositories** reach their repository through the upstream rule;
  their `rpm.keyring_files` are mounted the same way, or put inline in
  `rpm.keys` (docs/operations.md, "rpm repositories"). A hosted rpm
  repository's signing key comes from the environment variable its
  `rpm.signing_key_env` names, set the same way as apt's
  (docs/operations.md, "Hosted rpm repositories").
- **Runtime repositories** on private addresses (with
  `config.runtime_repositories.allow_private_upstreams`) need their own
  `egress.extra` rule; public ones use the upstream rule.

The upstreams are hostnames: the registries, `sum.golang.org` for every go
repository's checksum database, `static.crates.io`,
`files.pythonhosted.org`, the OSV bucket and the exploit feeds' hosts. A plain NetworkPolicy matches
IP blocks only. To allow exactly those hosts, use a CNI with FQDN policies
(Cilium `toFQDNs`, Calico Enterprise, Antrea) and add your own policy or
`egress.extra` entries. stowhouse's own `artifact_hosts` guard already
stops upstream metadata from steering it to other hosts.

### Upstream proxy and certificates

A repository's `upstream.ca_file`, `client_cert_file` and `client_key_file`
([ADR 0076](adr/0076-proxy-network-settings-and-offline.md)) are files in the
pod. Mount them from a Secret, and take the proxy's credentials from another:

```yaml
extraVolumes:
  - name: partner-tls
    secret: {secretName: partner-tls}      # tls.crt, tls.key, ca.crt
extraVolumeMounts:
  - {name: partner-tls, mountPath: /etc/stowhouse/upstream, readOnly: true}
extraEnv:
  - name: PARTNER_PROXY_USER
    valueFrom: {secretKeyRef: {name: partner-proxy, key: username}}
  - name: PARTNER_PROXY_PASSWORD
    valueFrom: {secretKeyRef: {name: partner-proxy, key: password}}
networkPolicy:
  egress:
    extra:
      - to: [{ipBlock: {cidr: 10.0.5.10/32}}]   # the proxy
        ports: [{port: 3128, protocol: TCP}]
```

Mount the Secret as a directory, not with `subPath`: a renewed certificate
(cert-manager's, for example) then reaches the pod and is used without a
restart.

### Upgrading from chart 0.7.0 or earlier

Chart 0.8.0 turns the policy on for releases that never set
`networkPolicy.enabled`. Most installs need nothing: DNS, PostgreSQL on
5432, S3 on 443 and public upstreams on 443 stay allowed. Before upgrading,
list what the defaults do not cover, or the pods lose it on the first new
replica:

- an upstream on a private address: runtime repositories with
  `config.runtime_repositories.allow_private_upstreams`, or a file-defined
  repository pointing at an internal registry (`egress.extra`);
- S3 or MinIO on a port other than 443 (`egress.s3.ports`), or PostgreSQL
  on a port other than 5432 (`egress.postgres.port`);
- an OIDC issuer on a private address (`egress.oidc`);
- a Trivy server or a private scanner database mirror (`egress.extra`,
  "Scanner egress" below);
- the Kubernetes API server for `kubernetesIssuer` (`egress.extra`);
- audit sinks (`audit.forward`) on a private address or on a port other than
  443, such as syslog's 6514 (`egress.extra`; feed `authorization_env` with
  `extraEnv` from a Secret);
- clients, the Gateway or Ingress controller and Prometheus already reach
  the HTTP port, since `ingress.namespaces` and `ingress.from` default to
  any source.

Preview the policy with `helm template ... --show-only
templates/networkpolicy.yaml` and, after the upgrade, watch the CNI's
policy log for denied connections. To keep the old behaviour, set
`networkPolicy.enabled: false` explicitly ("Opting out").

### Without FQDN policies

A plain NetworkPolicy cannot name `registry.npmjs.org`, so the default
upstream rule allows 443 to the whole internet outside private ranges. To
narrow it without an FQDN-capable CNI:

- **Fixed egress.** Send the pods' outbound traffic through a NAT gateway
  or an egress proxy with fixed addresses, and set `egress.upstream.cidrs`
  to those addresses only (for example `[203.0.113.10/32]`, with
  `except: []`). The proxy then enforces the host allow-list. For an HTTP
  proxy, set `HTTPS_PROXY` with `extraEnv` and list its port in
  `egress.upstream.ports`.
- **Published ranges.** Some upstreams publish their address ranges (CDN
  and cloud provider lists). Listing them in `egress.upstream.cidrs` works
  but needs updating when the lists change, and a CDN range is shared with
  every other site on that CDN.

Scope PostgreSQL and S3 the same way rather than leaving them open to any
destination: an in-cluster service as a `to` peer (`namespaceSelector` and
`podSelector` in one entry, so both must match), a managed service as
`cidrs` (the database's address as a `/32`, the VPC endpoint's or
object-store subnet's range). A hostname that resolves to changing public
addresses (an S3 regional endpoint) cannot be pinned by CIDR: use a VPC or
private endpoint with fixed addresses, or an FQDN policy.

### Scanner egress

Vulnerability rescans run the scanner binary inside the stowhouse pod
("Vulnerability scanners" above), so the scanner shares this policy. Its
database hosts (`mirror.gcr.io` or `ghcr.io` for Trivy,
`grype.anchore.io` for Grype) are public and on 443, so the default
upstream rule reaches them; with narrowed `egress.upstream.cidrs`, a
private mirror or a Trivy server, add them in `egress.extra`. Anything you
allow for the scanner, stowhouse's own process can reach too. The
stronger isolation is a separate scanner workload with its own policy
(ADR 0051).

### Production posture

Start from the `networkPolicy` block of `examples/production.yaml` and give
each destination its narrowest form. With the policy on, anything not
listed is denied. Set PostgreSQL CIDRs or peers in production to replace
the default rule that allows its port to every destination.

```yaml
networkPolicy:
  enabled: true
  ingress:
    # Only the gateway's and Prometheus's namespaces reach the HTTP port.
    # With namespaces and from both empty, any source may.
    namespaces: [envoy-gateway-system, monitoring]
  egress:
    # DNS: the resolver's pods, port 53 UDP and TCP. For NodeLocal DNSCache
    # or a resolver in another namespace, change namespace and podLabels.
    dns:
      enabled: true
      namespace: kube-system
      podLabels:
        k8s-app: kube-dns
    # PostgreSQL: the database's pods (namespace and pod labels in one peer
    # entry, so both must match), or its address as a /32 for a managed
    # database: cidrs: [10.20.30.40/32]
    postgres:
      to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: databases
          podSelector:
            matchLabels:
              cnpg.io/cluster: stowhouse
      port: 5432
    # S3: the store's address, or in-cluster MinIO as a peer entry like
    # PostgreSQL's. For Azure and GCS too; ignored with fs.
    s3:
      cidrs: [10.10.80.0/24]
      ports: [443]
    # Upstream registries on 443: the internet minus private, link-local and
    # cloud-metadata ranges (the chart default). A plain NetworkPolicy cannot
    # name hosts, so this is as narrow as it gets without an FQDN-capable
    # CNI (below); with fixed egress addresses (a NAT gateway or proxy), list
    # only those in cidrs.
    upstream:
      cidrs: [0.0.0.0/0, "::/0"]
      except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, fc00::/7, fe80::/10]
      ports: [443]
    # OIDC, with config.ui.enabled: an issuer on a public address is
    # reached through upstream above. A private one (in-cluster Keycloak)
    # gets its own rule, and nothing else on that address.
    oidc:
      to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: keycloak
          podSelector:
            matchLabels:
              app.kubernetes.io/name: keycloak
      ports: [8443]
```

Check the rendered policy before you roll it out, and watch for denied
connections after (the CNI's policy log, Hubble for Cilium):
`helm template stowhouse charts/stowhouse -f values.yaml --show-only templates/networkpolicy.yaml`.
Destinations the chart does not know about go in `egress.extra`: the API
server for `kubernetesIssuer`, a Trivy server, a private upstream.

### Opting out

A CNI that does not enforce NetworkPolicy (Flannel on its own, without a
policy controller) silently ignores the policy, so the pods stay open
whether or not the chart renders it. Where you must opt out, set it explicitly
in your values file:

```yaml
networkPolicy:
  enabled: false   # this cluster's CNI cannot enforce NetworkPolicy
```

and enforce the same isolation another way: a policy at the cluster level,
security groups on the nodes or a service mesh authorization policy. The
chart cannot tell which of these applies, so it prints the warning above in
the release notes on every install and upgrade while the policy is off.

## Upgrades

- **Configuration** changes roll the pods (the pod template carries a
  checksum of `config`). Tokens file changes do not need a roll.
- **Schema migrations** run at startup under a Postgres advisory lock, so
  the first new pod migrates once and the others wait. Rolling upgrades
  (the default `maxSurge: 1`, `maxUnavailable: 0`) are safe on an object store. The
  web UI release's migration 0005 builds two indexes that block audit and
  artifact inserts while they build: on a large audit log, upgrade in a
  quiet window (operations.md, "Upgrades"). `stowhouse migrate status`, run
  as a Job from the new image before the upgrade, lists the pending migrations
  and which of them block writes; the same section has the manifest.
- **Rollback**: migrations are forward only. A binary older than the
  database schema refuses to start ("metadata schema is newer than this build"). So
  `helm rollback` across a release that added a migration leaves the old
  pods failing while the database stays at the new schema. Check the
  release notes for schema changes before upgrading, and take a database
  backup first (operations.md, "Backup and restore"). Rolling forward is the supported fix.
- `appVersion` is the stowhouse release the chart version deploys. Pin
  `image.digest` in production so that a re-tagged image cannot change
  what runs.

### Releasing the chart

The chart is not published by the release workflow: it is installed from
a checkout (`helm install ... ./charts/stowhouse`). Releases bump it by
hand, in the same pull request that prepares the tag:

1. Set `appVersion` in [`Chart.yaml`](../charts/stowhouse/Chart.yaml) to
   the release being tagged, without the `v` (`"0.2.0"` for `v0.2.0`).
   `image.tag` defaults to it, so a forgotten bump deploys the previous
   image. Set the same release as `image.tag`, with its `image.digest`, in
   [`examples/production.yaml`](../charts/stowhouse/examples/production.yaml)
   ("Image digest").
2. Bump the chart `version` (SemVer, independent of stowhouse's) when a
   template or default value changed: minor for a new value or object,
   major for a change that needs operator action.
3. Run `make chart-lint chart-config-check`.

A packaged chart (`helm package --app-version` from the tag) can join the
GoReleaser assets (`.github/workflows/release.yml`).

## Development

[`examples/dev.yaml`](../charts/stowhouse/examples/dev.yaml) runs one
replica on a `ReadWriteOnce` volume (`fs` blobs), with policy in dry-run
and `secrets.create: true`. With `secrets.create`, the chart creates one
Secret from `secrets.postgresDSN`, `secrets.s3*` (or `secrets.azureAccountKey`,
`secrets.gcsKeyFile`), `secrets.tokensFile` and,
with the UI on, `secrets.oidcClientSecret`.
These values are stored in plain text in the Helm release (its values and
history), and the release notes print a warning. Never use it in
production.

## Chart checks

```sh
make chart-lint          # helm lint --strict, helm template and kubeconform -strict (Kubernetes 1.36) for every values set
make chart-config-check  # render the ConfigMap for every values set and run stowhouse check-config on it
```

The values sets are the chart defaults, `examples/production.yaml`,
`examples/dev.yaml`, "full" (production plus Ingress and HPA) and "ui"
(production plus `examples/ui.yaml` and an OIDC egress rule).

Both install pinned `helm` and `kubeconform` into `./bin` with `go
install`, like the other tools (ADR 0006). kubeconform downloads the
Kubernetes and CRD (HTTPRoute, ServiceMonitor, PrometheusRule) JSON schemas from GitHub at
pinned commits. Override `KUBECONFORM_SCHEMAS` to point it at a local
mirror.
