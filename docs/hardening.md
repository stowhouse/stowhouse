# Hardening guide

What to review before stowhouse serves production, area by area: the
configuration key, its default and what changing it does.
[operations.md](operations.md) is the reference for every feature,
[helm.md](helm.md) for the chart, [supply-chain.md](supply-chain.md) for
provenance and signatures, and
[threat-model-users.md](threat-model-users.md) for users and sign-in. This
page links to them and does not repeat them. To report a vulnerability, see
[SECURITY.md](../SECURITY.md).

`stowhouse check-config -config FILE` validates a file and prints the
effective configuration with every default filled in. Run it on each change:
an unknown key is an error, so a mistyped setting is never silently ignored.

## Checklist

The defaults are already closed for anonymous read, token scopes, private
upstreams of runtime repositories, redeploys and undecided rules. These need
an action from you:

- [ ] Clients connect by https: to a proxy you run, and only that proxy
  reaches the listener, or to stowhouse itself with `server.tls`
  ([TLS](#tls-and-the-reverse-proxy)).
- [ ] `server.base_url` is the https URL that clients use, and
  `server.trusted_proxies` lists only the proxies.
- [ ] `/metrics`, `/healthz`, `/readyz` and `/version` are not routed to
  clients, and `metrics.require_token` is `true`
  ([Metrics](#metrics-and-probes)).
- [ ] Every client has its own token or workload identity, with the narrowest
  repositories, scopes and expiry ([Tokens](#tokens-and-workload-identity)).
- [ ] Every proxy repository lists rules in `policy`; none is in dry-run by
  accident ([Policy](#policy-fail-open-or-fail-closed)).
- [ ] The audit log leaves the node ([Audit log](#audit-log)).
- [ ] PostgreSQL uses `sslmode=verify-full` and a role of its own, and the
  bucket policy covers one prefix ([Stores](#postgresql-and-s3)).
- [ ] The image is pinned by a verified digest, and the NetworkPolicy names
  your database, object store and gateway ([Kubernetes](#kubernetes)).

## A closed baseline

This file is valid as it is. The sections below explain it, and their YAML
merges into it.

```yaml
version: 1
file_definitions_enabled: true
server:
  listen: "127.0.0.1:8080"                    # the proxy runs on this host
  base_url: "https://stowhouse.example.com"
  trusted_proxies: ["127.0.0.1/32"]           # the proxy, and nothing else
storage:
  blob:
    type: s3
    s3: {region: eu-west-1, bucket: stowhouse-blobs, prefix: prod/, credentials: web-identity}
  metadata:
    type: postgres
    postgres: {dsn_env: STOWHOUSE_POSTGRES_DSN, schema: stowhouse}
repositories:
  - name: npm
    format: npm
    type: proxy
    upstream: {url: "https://registry.npmjs.org"}
    policy: [osv-malicious, min-age]
  - name: npm-internal
    format: npm
    type: hosted
policy:
  rules:
    - {name: osv-malicious, type: osv-malicious, on_error: fail-closed}
    - {name: min-age, type: min-age, min_age: 7d, on_error: fail-closed}
auth:
  anonymous_read: false
  tokens:
    # Placeholder digests: use line 2 of `stowhouse token new`.
    - {name: developers, sha256: "1111111111111111111111111111111111111111111111111111111111111111", repositories: [npm, npm-internal]}
    - {name: prometheus, sha256: "2222222222222222222222222222222222222222222222222222222222222222", repositories: ["*"]}
metrics:
  require_token: true
audit:
  output: stdout
```

## TLS and the reverse proxy

stowhouse serves plain HTTP unless `server.tls` is set, so tokens and session
cookies cross the network in the clear until that, or a proxy, Ingress or
Gateway, adds TLS. [`examples/reverse-proxy`](../examples/reverse-proxy) has
nginx and Caddy configurations that follow this section.

| Key | Default | Set it to |
|---|---|---|
| `server.listen` | `:8080`, every interface | A loopback address when the proxy is on the same host. In a pod keep the default and restrict who connects with the NetworkPolicy. |
| `server.base_url` | unset: links come from the request's `Host` header | The https URL clients use. The `Host` header then has no influence on any response. |
| `server.tls` | unset: plain HTTP | A certificate and key, where no proxy adds TLS, or where the network between it and stowhouse is not yours alone ([TLS](operations.md#tls)). |
| `server.trusted_proxies` | none: forwarded headers are ignored | Only the addresses your proxies connect from. |

- **Keep `trusted_proxies` narrow.** The client address in the audit log, the
  limit on failed sign-ins and the `allowed_cidrs` of tokens all follow it. Whoever connects from a
  trusted prefix chooses the address they are counted, logged and accepted under, so
  never list a range that also holds clients. Without it, everyone behind the
  proxy shares one address, one budget of failures and one limit of
  `server.rate_limits.anonymous`.
- **With `server.tls`:** let only the server's user and group read the key
  (0640), and alert before the certificate ends. TLS 1.2 is the least, and
  plain http is refused, not redirected. stowhouse does not send
  `Strict-Transport-Security`. Without a proxy, nothing keeps clients from
  `/metrics`, `/healthz`, `/readyz` and `/version`: set
  `metrics.require_token`.
- **At the proxy:** append the peer address to `X-Forwarded-For`, and
  overwrite `X-Forwarded-Proto` and `X-Forwarded-Host` instead of passing on
  what the client sent. Send `Strict-Transport-Security` there, where TLS
  ends. Do not log the `Authorization` header.
- **Do not cache authenticated responses** in the proxy or a CDN
  ([Authentication](operations.md#authentication), "Caching").
- stowhouse has no read or write timeout, because downloads may be long. Set
  the proxy's idle timeout for slow clients
  ([Timeouts and shutdown](operations.md#timeouts-and-shutdown)).
- Route only the prefixes clients need: `/repository/`, `/v2/`, `/api/v1/`
  and, with the web UI, `/ui/` and `/` (helm.md,
  ["Metrics"](helm.md#metrics)).

More: [Reverse proxies and client addresses](operations.md#reverse-proxies-and-client-addresses).

## Anonymous read

`auth.anonymous_read` (default `false`) decides whether a request without
credentials may read. `true` opens **every** repository, hosted ones and
runtime ones included; there is no setting per repository, and each start
logs a warning. Leave it off, and run a second installation if you need a
public mirror. Anonymous clients can never write, and a wrong credential is
refused even with it on.

## Tokens and workload identity

| Kind | Expires | Revoked by |
|---|---|---|
| Workload identity (`auth.federation`) | With the platform's token; one valid for longer than `max_token_lifetime` (default `1h`, at most `24h`) is refused | Removing or narrowing the rule |
| Exchanged token (`auth.token_exchange`, off by default) | After `token_lifetime` (default `15m`, 1m to 1h) | Its rule, or replacing `key_file` and restarting |
| Robot token (admin API or web UI) | At its expiry; **never, if the API request gives none and neither `auth.default_token_lifetime` nor `auth.max_token_lifetime` is set**. The web UI's form starts at 90 days. | `DELETE /api/v1/tokens/<name>`, on every replica within `runtime_repositories.poll_interval` (default `5s`) |
| Agent run (`auth.agent_runs`, off by default) | After `default_lifetime` (1h), up to `max_lifetime` (24h), and with the token that made it | `DELETE /api/v1/agent-runs/<id>`, on every replica within `runtime_repositories.poll_interval` |
| `auth.tokens`, `auth.tokens_file` | Never: there is no expiry field | Removing the entry. The tokens file is read again every `tokens_file_check_interval` (default `30s`); `auth.tokens` needs a restart. |

1. **Prefer workload identity** for CI and pods, so there is no secret to
   leak.
2. **Name repositories** instead of `["*"]`, which also grants every
   repository added later.
3. **Keep the scopes apart.** `read` is the default. Give CI
   `[read, write]` with `paths`, and `delete` only to what cleans up.
   `replicate` reads a repository past its read-time policy, so give it only
   to a replication target.
4. **Treat `admin` as root:** it can mint any other token. Use `viewer` for
   dashboards and `terraform plan`.
5. **Always send `expires_in`** when you create a robot token through the
   API.
6. **Prefer `auth.tokens_file`** from a Secret to digests in the
   configuration file. A token goes to a client through its secret store,
   never through a command line.

```yaml
auth:
  federation:
    - name: acme-release
      issuer: https://token.actions.githubusercontent.com
      audience: https://stowhouse.example.com   # unique to this installation
      claims:
        # IDs do not move when a name is released and registered again.
        repository_owner_id: "1234567"
        repository_id: "7654321"
        ref: refs/heads/main
      max_token_lifetime: 1h
      repositories: [npm-internal]
      scopes: [read, write]
      paths: ["@acme/*"]
```

Validation makes a GitHub rule pin the owner. It cannot know other shared
issuers (gitlab.com, a cloud provider): pin the tenant there yourself, or any
of its customers can match your rule.

Failed authentications are limited for each client address: 20 in a row, then
one every 3 seconds. This is not configurable. Alert on
`stowhouse_auth_failures_total{reason=~"invalid|address|rate_limited"}`.

Give a token that is only used from known networks, such as the CI runners',
`allowed_cidrs`: found elsewhere, it is refused, and the audit log says so
(`token_refuse`). It does not replace an expiry, and is worth as much as
`server.trusted_proxies` is narrow
([Address ranges of tokens](operations.md#address-ranges-of-tokens)).

Do not give an agent your own token. Make it one for the run
([Tokens for agent runs](operations.md#tokens-for-agent-runs)), with the repositories it
needs and only `read` unless it publishes: it ends soon, can be revoked by itself, and the audit
log says what it fetched.

Other requests are not limited by default. If one client could take the capacity
of all, set `server.rate_limits`, above all `anonymous` when a repository is open
to everyone. It does not replace a limit in front of stowhouse against a flood from
many addresses ([Request rate limits](operations.md#request-rate-limits)).

More: [Tokens](operations.md#tokens),
[Workload identity](operations.md#workload-identity).

## Web UI, sign-in and cookies

`ui.enabled` (default `false`) mounts the web UI and the admin API. Leave it
off if the file is your only source of configuration.

```yaml
ui:
  enabled: true
  session_ttl: 8h
  session_idle_timeout: 30m
  oidc:
    issuer: https://login.example.com/realms/main
    client_id: stowhouse
    client_secret_env: STOWHOUSE_OIDC_CLIENT_SECRET
    admin_groups: [stowhouse-admins]
    viewer_groups: [stowhouse-viewers]
auth:
  personal_token_owner_idle_timeout: 30d
```

- **Origin and cookies follow `server.base_url`**, which must be https with
  the UI on (plain http only for a loopback host). Every change made with a
  session needs its CSRF token and an `Origin` or `Referer` equal to it, so
  the proxy must pass both headers through. On https the cookies are
  `__Host-` cookies: `Secure`, `HttpOnly`, `SameSite=Lax`, no `Domain`. There
  is no setting that loosens them, and the proxy must not rewrite them.
- **Uploads.** A session can publish files through the upload form (ADR
  0084), with the rights a token of that person would have, so a stolen
  session of an admin or publisher can too. `read_only` repositories take
  none. Each upload is in the audit log under the person's name.
- **Sessions.** `session_ttl` (default `12h`) is the absolute lifetime and
  `session_idle_timeout` (default `1h`) the idle one. A role is read from the
  ID token only at sign-in, so `session_ttl` is also how long someone removed
  from a group can stay an admin. To cut them off at once, disable the user.
- **Groups.** Keep `admin_groups` small and require multi-factor
  authentication at the identity provider: stowhouse has none of its own.
- **Several identity providers.** Whoever runs a provider in
  `ui.oidc_providers` decides who is in its groups, so give one that is not
  yours no `admin_groups`. Register each redirect URI in full, without a wildcard
  ([ui.md](ui.md#several-identity-providers)).
- **SAML** ([ui.md](ui.md#saml)). Prefer OpenID Connect where the identity
  provider has both. With `ui.saml_providers`: have the assertion signed with
  RSA-SHA256 or better, keep `allow_idp_initiated` off, send a name ID that is
  never given to a second person, and guard the metadata file as you guard a
  key, since it says whose signatures are believed.
- **Personal tokens.** `auth.personal_token_owner_idle_timeout` (default off,
  at least `24h`) suspends the tokens of a person who has not signed in for
  that long. Read [Tokens](operations.md#tokens) first if CI uses tokens that
  were made in the UI.

- **Token lifetime.** Set `auth.max_token_lifetime` (default off; `90d` is a
  reasonable start), so that no robot token lives for ever and everyone has to
  rotate. Tokens from before it keep working until you rotate or revoke them;
  the log names them.
- **A leaked robot token**: rotate it with an overlap of 0, which ends the old
  secret at once, or revoke it. See
  [Rotating a token](operations.md#rotating-a-token).

### LDAP and Active Directory

`ui.ldap` ([ui.md](ui.md#ldap-and-active-directory)) lets people sign in with a
directory password. It is weaker than `ui.oidc`: stowhouse sees the password and
there is no second factor. If you use it:

- **Use `ldaps://`, or `ldap://`, which requires StartTLS**, and name your own
  authority in `ca_file`. Leave `insecure_plaintext` off.
- **Give the service account read access to people and groups only**, and its
  password in a Secret. Anyone who has it can read what it can.
- **Keep `replicas x max_failures` below the directory's lockout threshold**, or
  strangers can lock people out of the directory through the form. With several
  replicas and Active Directory, raise `failure_window` too
  ([how far](ui.md#ldap-and-active-directory)).
- **Do not put `/ui/auth/ldap` on the internet.** Every guess there is a guess at
  the directory.
- **Look at who can edit the groups** in `admin_groups`, and groups nested in them.
- Keep a local admin for when the directory is down.

### Sign-in by a reverse proxy

`ui.proxy_sign_in` ([ui.md](ui.md#sign-in-by-a-reverse-proxy)) believes a header.
Prefer `ui.oidc`. If you use it:

- **Let nothing but the proxy reach the server.** List in `allowed_peers` the
  proxy alone, as `/32` or `/128` where its address is fixed. In Kubernetes that
  is a range of pods, so also restrict who may connect with
  `networkPolicy.ingress`.
- **Have the proxy remove the headers from what clients send**, on every path,
  and check it: `curl -i -H 'X-Remote-User: x' https://<proxy>/ui/auth/proxy` must
  end at the proxy's own login, and a browser that is signed in there and sends
  the header too must still sign in as you.
- **Treat the secret as an admin password.** It is one, from a listed address.
  Keep it out of the proxy's main configuration file and its logs, and use
  `server.tls` if it leaves the machine.
- **Alert on `user_sign_in_refuse`** with a `reason` that starts with `reverse
  proxy sign-in`.
- **Keep `session_ttl` short.** The proxy cannot end a session here.
- Require multi-factor authentication at the proxy, and keep a local admin for
  when it is down.

### Client certificates

`server.tls.client_auth` ([operations.md](operations.md#client-certificates))
lets a certificate stand in for a token, and with `ui.certificate_sign_in` for
a person's sign-in.

- **Give `ca_file` a private authority that issues client certificates only.**
  Every certificate below an authority in the file verifies. With a public
  authority there, or the one that issues your servers' certificates, anybody
  who holds one of those is a client; only the extended key usage stands
  between, and a certificate without that extension passes.
- **Pin the authority in each rule** (`issuer_spki_sha256`) when the file has
  more than one, so the authority for laptops cannot issue the build's name.
- **Match the narrowest name.** A SPIFFE ID or a DNS name your authority issues
  to one workload; `common_name` is free text in many authorities.
- **Set `match` in `ui.certificate_sign_in`**, or every machine certificate is a
  person's sign-in if its organization matches a group.
- **Decide how a certificate ends** before one leaks: lifetimes of hours or
  days, or `crl_file` with a job that replaces it well before the lists'
  next update. A stale list refuses everybody.
- **Do not end TLS in front of it and forward the certificate in a header.**
  stowhouse reads no such header. Pass TLS through instead.
- With `mode: require`, probes and the metrics scrape need certificates. It
  shuts out clients without one before they can guess a token; it is not what
  authorises anybody, the rules are.
- A web session started with a certificate outlives it. Disable the user too.

### Local users and the bootstrap hash

`ui.local_users.enabled` (default `false`) adds password sign-in. It is meant
for one break-glass admin and, without a second factor of its own, is weaker than
single sign-on with one ([residual risks](threat-model-users.md#residual-risks-the-adr-must-state)).
If you need it:

1. Generate the password, do not choose it, and keep it in a password
   manager. Hash it with the `argon2` command, so that only the hash reaches
   the cluster:

   ```sh
   PASSWORD=$(openssl rand -base64 33)
   HASH=$(printf %s "$PASSWORD" | argon2 "$(openssl rand -hex 16)" -id -t 2 -k 19456 -p 1 -e)
   printf 'breakglass:%s\n' "$HASH"   # the value of STOWHOUSE_BOOTSTRAP_ADMIN
   ```

2. Put the value in a Secret and name the variable in
   `ui.local_users.bootstrap_admin_env` (default
   `STOWHOUSE_BOOTSTRAP_ADMIN`). Whoever reads the hash can guess at it
   offline, so a cheaper hash than the one above is refused at startup.
3. Remove the variable once the audit log has the `user_bootstrap` row with
   `created local admin`. A used value never works again.
4. Alert on `user_sign_in`, `user_sign_in_refuse` and `user_lockout` for
   `local:breakglass`.
5. Turn on [two-step sign-in](ui.md#two-step-sign-in) and require it at least of
   admins (`ui.local_users.mfa`: `key_envs` and `required_for: admins`). Keep the key
   in a Secret, apart from the database's backups. Keep the break-glass admin's
   recovery codes where the password is not. With
   [security keys](ui.md#security-keys) on (`mfa.security_keys.enabled`), give the
   admins a hardware key each: an answer of a key cannot be phished as a code can.
   `user_verification: required` if a key left in a laptop should not be enough
   beside the password.
6. Leave `ui.local_users.password_max_age` off unless a rule you are bound by
   demands it: NIST SP 800-63B advises against periodic changes. An expired password
   still signs in, to be changed, so it does not shut out the break-glass admin.

Everybody can see where they are signed in and end it at `/ui/sessions`; an admin can
for every user ([Your sessions](ui.md#your-sessions)).

More: [Local users](ui.md#local-users), [Security model](ui.md#security-model).

## Upstreams and SSRF

Two guards keep stowhouse from being steered to internal addresses:

- **Every repository** (`internal/urlguard`): artifact URLs and redirects may
  lead only to the upstream's own scheme and host, or over https on port 443
  to a host in `upstream.artifact_hosts`. A redirect from https to http is
  never followed.
- **Repositories and federation rules made at runtime**
  (`internal/netguard`): the host may not resolve to a loopback, private,
  link-local, shared or other internal address. That is checked when the
  object is saved and again at each connection. Repositories in the file are
  not checked, because the operator owns the file. [Webhooks](operations.md#webhooks)
  and [audit sinks](operations.md#forwarding)
  are checked at each connection although they are in the file, unless one
  sets `allow_private_addresses`.

| Key | Default | Advice |
|---|---|---|
| `upstream.url` | none | Always https. Plain http is accepted, but not together with `credentials`. |
| `upstream.artifact_hosts` | The public registry's file host for pypi, cargo, go and Docker Hub, and GitHub's API and archives (`api.github.com`, `codeload.github.com`) for Packagist, which keeps no files; otherwise none | Add single hosts. Avoid one where anyone can publish, such as a shared object store. A Helm index often names GitHub releases (`github.com` and `release-assets.githubusercontent.com`): anyone can publish there, so allow them only for an index whose entries carry digests. |
| `upstream.token_realm_hosts` | none | These hosts receive the upstream credentials. |
| `upstream.max_metadata_bytes`, `upstream.max_artifact_bytes` | `0`, no limit; artifacts of cargo 50 MiB, maven 2 GiB and generic 5 GiB | Set both for an upstream you do not trust. |
| `upstream.proxy_url` | none: `HTTPS_PROXY` | The proxy sees every host name asked for, and the content of plain http. With `proxy_password_env`, use an https proxy: over http the password crosses the network in the clear. |
| `upstream.ca_file` | none: the system's roots | It can vouch for any host the repository contacts, not only the upstream. Keep the bundle to the CAs that repository needs. |
| `upstream.client_cert_file`, `upstream.client_key_file` | none | Presented to the upstream's own origin only. Make the key readable by the server alone. |
| `runtime_repositories.enabled` | `false` | Leave it off if admins do not need it. |
| `runtime_repositories.allow_private_upstreams` | `false` | Leave it off: `true` removes the second guard for every admin. Declare an internal registry in the file instead. |
| `webhooks.endpoints[].allow_private_addresses` | `false` | Set it only on a webhook whose receiver is on your own network; it also allows http. |
| `audit.forward[].allow_private_addresses` | `false` | The same for an audit sink; it also allows http and syslog without TLS. The events name users and client addresses. |
| `runtime_repositories.credential_env` | none | Any admin can send a listed variable to a host of their choice. List only read-only credentials made for this, or use `upstream_credentials.dir` instead. |
| `upstream.credentials.aws_ecr`, `google_artifact_registry`, `azure_acr` | none | They use the server's own cloud identity. Everyone who may read the proxy can pull what that identity can, so give it pull access to the registries stowhouse serves and nothing more, and limit the proxy with `upstream.include`. Refused for runtime repositories. |
| `upstream_credentials.dir` | none | Each credential goes only to the `hosts` in its file ([ADR 0088](adr/0088-upstream-credentials-from-a-directory.md)). Any admin can still read through a repository what the credential can read there: use read-only credentials, and set `repositories` in the file for a host you share with others. Only the server should be able to read the directory, and only those who manage the secrets to write it. |
| `signing_keys[].repositories` | required | List the repositories by name. With `"*"` any admin can create an apt, rpm or apk repository that signs with the key ([ADR 0111](adr/0111-signing-key-rotation.md)), and clients that trust the key accept what it lists. |

With `HTTPS_PROXY` set, the proxy makes the connection for a runtime
repository, so only the check at save time applies. Deny internal addresses
at the proxy too. A runtime repository cannot choose a proxy, a CA bundle or
a client certificate itself
([ADR 0076](adr/0076-proxy-network-settings-and-offline.md)).

Some checks are on by default and should stay on: `maven.require_checksums`,
`apt.check_valid_until` and `rpm.verify_repomd` (all `true`), and
`rpm.allow_sha1` (`false`).

More: [Upstream artifact hosts](operations.md#upstream-artifact-hosts-ssrf-guard),
[Upstream authentication](operations.md#upstream-authentication).

## Policy: fail open or fail closed

A repository without a `policy` list applies no rule at all. A group has no
rules of its own; each member's rules apply.

| Setting | Default | What the open side lets through |
|---|---|---|
| `policy.rules[].on_error` | `fail-closed` | `fail-open` serves a version the rule could not judge: no publish time, evidence that cannot be read, a WASM plugin that failed |
| `policy.dry_run`, `repositories[].dry_run`, `policy.rules[].dry_run` | `false` | Everything the rules would refuse. A repository's own `dry_run` wins over `policy.dry_run`. |
| `policy.rules[].stages`, `policy.rules[].packages` | all | Everything at the other stages, and every other package. A rule for `promote` alone does not stop a direct publish or see imported images ([operations](operations.md#rules-for-some-stages-and-packages)). |
| `licence.on_unknown` | `warn` | Versions with no licence, or one that does not parse. An allow list needs `deny`. |
| `licence.sources` | none | Maven versions and images are of unknown licence. With `sbom`, whoever may publish a version to a hosted repository can state its licence, where its metadata does not. |
| `vulnerability.on_unscanned` | `warn` | Versions with no SBOM or an unfinished scan |
| `vulnerability.vex_from` | none | With it, whoever holds a token of a name listed can clear findings. Never name one that publishes the packages, nor one that does not exist yet. If its token leaks, remove the name here: revoking the token keeps its documents in force. |
| `grace` (both vulnerability rules) | `0` | A new advisory is only reported for that long, and on a new installation every advisory is new. `kev: true` exempts known exploited ones ([operations](operations.md#conditions-cvss-kev-epss-and-a-grace-period)) |
| `dependency_confusion.similar_to_internal` | `hold` | `off` serves names one edit away from an internal one |
| `provenance.require`, `signature.require` | `verified` | `present` checks no signature, so anyone can satisfy it |
| `signing_grace` (both rules) | `0` | The pusher may read their unsigned image for that long |
| `osv.vulnerabilities` | `false` | Without it, and an `osv-vulnerability` rule, proxied versions with known vulnerabilities are served ([operations](operations.md#known-vulnerabilities-of-proxied-packages)) |
| `osv.readiness_grace` | `0` | Only readiness: the node takes traffic before the first OSV sync, and `on_error` decides |
| `exploit_feeds.readiness_grace` | `0` | The same for the first sync of the KEV and EPSS feeds |

The quickstart and the chart set `on_error: fail-open` for `min-age`, so a
version whose publish time is unknown is served. The baseline above refuses
it.

Failing closed costs availability: until the first OSV sync, a fail-closed
`osv-malicious` rule refuses everything and the node is not ready. After that
the last good data stays in use however old it gets, so alert on
`stowhouse_osv_last_success_timestamp_seconds`.

```yaml
repositories:
  - name: npm
    format: npm
    type: proxy
    upstream: {url: "https://registry.npmjs.org"}
    policy: [osv-malicious, min-age, internal-names]
  - name: npm-internal
    format: npm
    type: hosted
    hosted: {deployment: disable_redeploy}   # the default: no overwriting
policy:
  rules:
    - {name: osv-malicious, type: osv-malicious, on_error: fail-closed}
    - {name: min-age, type: min-age, min_age: 7d, on_error: fail-closed}
    - name: internal-names
      type: dependency-confusion
      on_error: fail-closed
      dependency_confusion: {internal_names: ["@acme/*"], hosted_claims: true}
```

- **Exceptions.** Use a dated approval for exact `versions`
  ([Policy approvals](operations.md#policy-approvals)), not a rule in
  dry-run.
- **Hosted OCI tags** can move unless `oci.immutable_tags` (default none)
  matches them.
- **Replication** checks no signature on the feed unless
  `replication.trusted_keys` is set, and `replication.skip_publish_policy`
  (default `false`) skips the target's publish rules.
- **Taking over another site's configuration** (`replication.config`) lets that
  site's admins create repositories in yours. List exact `upstream_hosts`, put the
  rules you rely on in `required_policy`, set `trusted_keys`, and leave `allow`
  empty; each value of it gives them one more way to open or weaken your site
  ([Taking over the runtime configuration](operations.md#taking-over-the-runtime-configuration)).
- **Bundles:** import with `-trusted-key`, never `-allow-unsigned`.
- **An upstream you no longer trust** can be cut off at once with
  `upstream.offline` ([Taking a proxy offline](operations.md#taking-a-proxy-offline)).
  What was cached before is still served: deny known bad versions by policy.
- Alert when `stowhouse_policy_dry_run` is `1` for a repository that should
  enforce, and on any `stowhouse_integrity_failures_total`.

For "only signed and attested artifacts reach production", follow
[supply-chain.md](supply-chain.md).

## Scanner sandbox

`scan.enabled` (default `false`) runs a Trivy or Grype binary that parses
SBOMs you did not write, as the same user as stowhouse.

| Key | Default | Set it to |
|---|---|---|
| `scan.sandbox` | `auto`: without Landlock it logs one warning and scans unconfined | `required`: the node does not start without Landlock |
| `scan.sandbox_allow_connect_ports` | `[443]` | `[]` when the scanner updates nothing itself. Enforced from Linux 6.7. |
| `scan.sandbox_allow_read`, `scan.sandbox_allow_write` | none | Single directories, never one that holds the configuration, tokens or blobs |
| `scan.scanners[].env` | none | Nothing secret: only `PATH`, `TMPDIR`, the scanner's own variables and these reach it |

```yaml
scan:
  enabled: true
  sandbox: required
  scanners:
    - {name: trivy, driver: trivy, path: /opt/scanners/trivy}
```

Pin the scanner's image by digest: the sandbox limits the binary, but its
report is believed. More:
[Vulnerability rescans](operations.md#vulnerability-rescans),
[helm.md](helm.md#vulnerability-scanners).

## Audit log

`audit.output` (default `stderr`) takes `stderr`, `stdout` or an absolute
path (created with mode 0600). The line written there is the record of truth.
The row in the `audit_log` table is a copy that is dropped when the queue is
full.

- **Ship the lines to storage that stowhouse cannot change.** The database
  role owns the table, so whoever takes over the node can edit it.
  `audit.forward` sends the rows to a SIEM over https or syslog with TLS
  ([Forwarding](operations.md#forwarding)); an event that has no row, because
  the queue was full, is only in the lines. Neither is signed.
- `audit.retention` (default `0`, keep everything) deletes old rows. Set it to
  what your policy asks for, both ways: it also bounds how long user names and
  client addresses are kept. Alert on `audit_prune` events you do not expect.
- With `stdout` the audit lines are apart from the operational log, which
  goes to stderr.
- Alert on `token_create`, `token_rotate`, `token_refuse`, `federation_create`,
  `federation_update`, `approval_add`, `upstream_credential_use`,
  `user_bootstrap`, `user_create`, `user_role_change`, `user_password_reset`,
  `user_mfa_reset`, `user_mfa_disable`, `user_lockout`, and `user_sign_in` of a local user (its name starts with
  `local:`), and
  on `stowhouse_audit_dropped_total` and
  `stowhouse_audit_store_errors_total`.
- Leave `server.access_log` on (the default). Refused tokens (401) are
  there and in the operational log, not in the audit log, except for a valid
  token used from outside its `allowed_cidrs`. Refused sign-ins to
  the web UI are in the audit log, but repeated ones only as a number
  ([Sign-ins](operations.md#sign-ins-in-the-audit-log)); keep the operational
  log if you need the address of each. `log.level` `warn` or `error` turns
  the access log off too.
- Leave `upstream.forward_traceparent` off for upstreams outside your
  organization, and `profiling.listen` unset when you are not profiling
  ([Profiles](operations.md#profiles)).

More: [Audit log](operations.md#audit-log).

## Metrics and probes

- `metrics.require_token` (default `false`) makes the endpoint ask for a
  token with repositories `["*"]` and the `read` or `admin` scope. Give
  Prometheus its own `read` token. That token can also read every package, so
  protect it like one.
- The metrics share the listener with the API, so a proxy that routes `/`
  publishes them. `metrics.enabled: false` removes the endpoint.
- `/healthz`, `/readyz` and `/version` never ask for a token. They are for
  the kubelet and your monitoring: do not route them to clients.

More: [Metrics](operations.md#metrics).

## PostgreSQL and S3

**PostgreSQL.** Use `sslmode=verify-full` in the connection string. Give
stowhouse a role that owns one schema and nothing else:

```sql
CREATE ROLE stowhouse LOGIN PASSWORD '...' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE DATABASE stowhouse;
REVOKE ALL ON DATABASE stowhouse FROM PUBLIC;
GRANT CONNECT ON DATABASE stowhouse TO stowhouse;
-- connected to the new database:
CREATE SCHEMA stowhouse AUTHORIZATION stowhouse;
```

Then set `storage.metadata.postgres.schema: stowhouse` (default `public`).
stowhouse creates and migrates its own tables at startup, so the role needs
`CREATE` on that schema. It needs no extension, and no `CREATE` on the
database as long as the schema exists. The database holds the digests of
robot tokens and sessions, the password hashes of local users and their
authenticator secrets (encrypted), so protect its backups as well.

**S3.** Prefer a role (`storage.blob.s3.credentials`: `web-identity` or
`pod-identity`) to the default `env`, which reads long-lived keys. Limit the
policy to one bucket and prefix:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"],
      "Resource": "arn:aws:s3:::stowhouse-blobs/prod/*"
    },
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::stowhouse-blobs",
      "Condition": {"StringLike": {"s3:prefix": "prod/*"}}
    }
  ]
}
```

Only [blob garbage collection](operations.md#blob-garbage-collection) uses
`s3:DeleteObject` and needs `s3:ListBucket`: leave both out if you never run
it. Block public access on the bucket, and use an https `endpoint`: plain
http is accepted.

To hold the key the blobs are encrypted with, set `storage.blob.s3.sse` or
the bucket's default encryption ([S3 encryption](operations.md#s3-encryption)).
Whoever may read the bucket then also needs the key. Give stowhouse only these
two actions, on that key, and only through S3:

```json
{
  "Effect": "Allow",
  "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
  "Resource": "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab",
  "Condition": {"StringEquals": {"kms:ViaService": "s3.eu-west-1.amazonaws.com"}}
}
```

The key is now as important as the blobs: when it is deleted, everything
encrypted with it is lost, backups made by S3 replication or versioning with
the same key included.

**Azure Blob Storage.** Use `workload-identity`, or `managed-identity` on a
machine that runs nothing else, and then disable shared key access on the
account: its key can do anything in it. Assign "Storage Blob Data
Contributor" on the one container, not the account. A role cannot be limited
to a prefix without an extra condition, so give stowhouse a container of its
own. Disable anonymous blob access, and require TLS.

**Google Cloud Storage.** Use `metadata-server` where there is one; a service
account key file does not expire by itself. Give stowhouse a service account
and a bucket of its own, and grant `roles/storage.objectUser` on that bucket,
not on the project. Enforce public access prevention.

Both encrypt everything at rest. For a key of your own, set a customer-managed
key on the storage account or its encryption scope, or a default Cloud KMS key
on the bucket: stowhouse has no setting for it.

**Downloads from the object store**
([operations](operations.md#downloads-from-the-object-store)) are off. If you turn
them on, a signed URL reads one blob for `lifetime`, for whoever has it, and
nothing in stowhouse can take it back. Keep `lifetime` at a few minutes. Give the
store a host of its own, not below stowhouse's. The bucket stays private, but it must
be reachable by the clients: keep public access blocked, which signed URLs do not
need. With S3, a bucket policy can bound their age (`s3:signatureAge`). On Azure the
identity also needs "Storage Blob Delegator" on the account, which grants no data by
itself. Proxies that log full URLs, such as one that inspects TLS, log
credentials.

**While the blobs move** to another store
([operations](operations.md#moving-the-blobs-to-another-store)), stowhouse can
write to and delete from both. Afterwards take its rights to the old store away,
and remove the old keys.

**Filesystem blobs.** Give `storage.blob.fs.path` a directory that only the
stowhouse user can write.

More: [PostgreSQL](operations.md#postgresql), [S3](operations.md#s3),
[Azure Blob Storage](operations.md#azure-blob-storage),
[Google Cloud Storage](operations.md#google-cloud-storage).

## Kubernetes

The chart already runs the pod as UID 65532 with a read-only root filesystem,
no capabilities, no privilege escalation, the `RuntimeDefault` seccomp
profile and no service account token. Do not loosen `podSecurityContext` or
`securityContext`. Start from
[`examples/production.yaml`](../charts/stowhouse/examples/production.yaml)
and check these values:

| Value | Default | Production |
|---|---|---|
| `image.digest`, `image.requireDigest` | none, `false` | The digest you verified (below), and `true` |
| `networkPolicy.enabled` | `true` | Keep it, on a CNI that enforces it |
| `networkPolicy.ingress.namespaces`, `.from` | empty: any source reaches the HTTP port | The gateway's and Prometheus's namespaces |
| `networkPolicy.egress.postgres`, `.s3` | the port, to any destination | Your database and object store |
| `networkPolicy.egress.upstream` | 443 to the internet, without private and link-local ranges | An egress proxy, or a CNI with FQDN policies |
| `httpRoute.matches`, `ingress.hosts[].paths` | `/`, which includes `/metrics` | The client prefixes |
| `config.metrics.require_token` | `false` | `true`, with `serviceMonitor.authorization` |
| `secrets.create` | `false` | Keep it: `true` stores secrets in the Helm release |
| `kubernetesIssuer.enabled` | `false` | Only for workload identity from this cluster |
| `resources.limits.memory` | `1Gi` | Keep a limit |

The ServiceMonitor scrapes over plain HTTP, so Prometheus's token crosses the
pod network unencrypted unless the CNI or a mesh encrypts it. Feed secrets,
the bootstrap hash included, through `extraEnv` with `secretKeyRef`: `config`
is rendered into a ConfigMap.

More: [NetworkPolicy](helm.md#networkpolicy),
[Production posture](helm.md#production-posture),
[Image digest](helm.md#image-digest).

## FIPS 140-3

If you must use a validated cryptographic module, build the variant that links a
frozen version of Go's. [fips.md](fips.md) says how, how to prove the mode, and
which functions use algorithms outside the module: passwords of local users
among them.

## Verify a release

The release workflow signs `checksums.txt` and the image with cosign, using
its own identity and no key. Check for that exact workflow and tag, so that a
signature made by another workflow or for another version does not pass:

```sh
VERSION=0.10.0
IDENTITY="https://github.com/stowhouse/stowhouse/.github/workflows/release.yml@refs/tags/v$VERSION"
ISSUER=https://token.actions.githubusercontent.com

# Binaries: the signature covers checksums.txt, which covers the archives.
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  checksums.txt
sha256sum --check --ignore-missing checksums.txt

# Image: verify the digest, then deploy that digest and not the tag.
cosign verify \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  "ghcr.io/stowhouse/stowhouse@$DIGEST"
```

`$DIGEST` is the `sha256:...` of the image index that the release's tag
points at.
