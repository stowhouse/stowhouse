# 0076 Proxy repositories: offline switch, HTTP proxy, CA bundle, client certificate

Date: 2026-12-23
Status: Accepted (issue #350). Builds on ADR 0014 (runtime repositories),
ADR 0019 (groups), ADR 0022 (authentication to upstreams), ADR 0044 (cache
eviction) and ADR 0061 (configuration freeze).

## Context

How the server reaches an upstream was the same for every repository: the
process's `HTTPS_PROXY`, `NO_PROXY` and `SSL_CERT_FILE`. An operator whose
one internal registry has a private CA, wants a client certificate or sits
behind another proxy had to change the whole process, and a client
certificate was not possible at all. Nor was there a way to stop asking an
upstream: one that is compromised, or a site cut off on purpose, was served
stale for `max_stale` and then not at all.

## Decision

New keys in a proxy's `upstream` block, all optional; omitting them changes
nothing:

| Key | Meaning |
|---|---|
| `offline` | Serve what is cached, never contact the upstream |
| `proxy_url` | HTTP proxy, `http://` or `https://` |
| `proxy_username_env`, `proxy_password_env` | Variables holding its credentials |
| `ca_file` | PEM bundle of further certificate authorities |
| `client_cert_file`, `client_key_file` | PEM client certificate and key |

### 1. What each network setting applies to

A repository contacts its upstream, `artifact_hosts`, the targets of
redirects, bearer token realms and, for go, a checksum database.

| Setting | Applies to |
|---|---|
| Proxy | Every connection of the repository |
| Proxy credentials | The proxy only, in `Proxy-Authorization` |
| CA bundle | Every TLS connection of the repository, that to an https proxy included |
| Client certificate | The origin (scheme, host, port) of `upstream.url` only |

- **The client certificate follows the rule of ADR 0022's credentials.** It
  identifies the server, and a TLS server learns it by asking. It is kept
  in a transport of its own, used for requests to the upstream's origin; an
  artifact host, a redirect's target or a realm elsewhere gets another
  transport, without it, and so another connection pool. `net/http` uses one
  TLS configuration for an https proxy and the host behind it, so for that
  transport the handshake with the proxy is made in the dialer, without the
  certificate. It needs an https upstream.
- **`proxy_url` replaces the environment's choice**, `NO_PROXY` included,
  for that repository. Without it the environment decides, as before. There
  is no word for "no proxy here": `NO_PROXY` says that.
- **`ca_file` adds to the system's roots.** A proxy talks to several hosts,
  and one internal registry's CA must not make its public CDN or realm
  untrusted; an intercepting proxy's CA is likewise wanted beside the rest.
  Federation's `ca_file` (ADR 0023) replaces the roots, because there one
  issuer is contacted and its keys decide who may sign in. The roots are
  Go's: the image's bundle, or `SSL_CERT_FILE`.
- There is no switch that turns verification off.

### 2. The SSRF checks stay where they were

With a proxy the address dialled is the proxy's, and the proxy resolves the
upstream's name. So:

- **What may be asked for** is decided by URL before the transport sees a
  request: the upstream, a redirect, an artifact URL and a realm must pass
  `internal/urlguard`'s allowlist, proxy or not. A refused URL is never put
  to the proxy.
- **What may be dialled** is checked by `internal/netguard` for runtime
  repositories only (ADR 0014), and these cannot set a proxy. The transport
  of this ADR is built from the guarded one and keeps its dialer, which
  exempts only the environment's proxy: a `proxy_url` that got there anyway
  is dialled under the guard, and an internal address refused.
- **The proxy's own address is not checked** for a repository in the file,
  as the upstream's is not: the operator owns the file, and a proxy is
  usually internal.

### 3. Runtime repositories may set `offline` and nothing else

A file path or a variable name is a handle on the server's file system or
environment, and a proxy of an admin's choice would see every request and
pass the guard of section 2 by. The API, the UI and bundle import refuse the
other keys, as they refuse `apt.keyring_files`. The variables of proxy
credentials may not be listed in `runtime_repositories.credential_env`
either.

### 4. Files are read again, variables are not

While a repository is in use its files are read again at most every 10
seconds. When their content changed, new requests use new connections with
it. A bundle or pair that cannot be used, such as a certificate whose key is
not there yet, is logged once and the last good one stays. A node does not
start with files it cannot use, and `check-config` reads them too. Proxy
credentials are read once, as every credential in the environment (ADR
0022).

### 5. Offline

- **Metadata of any age is served**, past `metadata_ttl` and `max_stale`,
  which bound how long an outage is papered over. Here someone decided. A
  cached 404 counts while it is fresh (`negative_ttl`) and no longer.
- **Anything else is 503** with a message that names the setting. Not 404:
  the package may well exist, clients (Maven) remember a 404, and a group
  takes it for an answer. In a group the next proxy is asked, and the 503
  is the answer when none has it.
- **Nothing is written.** No 404 is cached, no fetch time moves, the
  breaker does not count, so a proxy that comes back online behaves as if
  only time had passed.
- **No request leaves**, by two means: the client answers from the cache
  before it would fetch, and its transport refuses every request.
- **Policy is evaluated as always.** A rule that needs a fact from upstream
  that is not cached, or evidence that is no longer fresh, behaves as in an
  outage (`on_error`). An apt `Release` past its `Valid-Until` stays refused
  while `apt.check_valid_until` is on: that is a defence against replays,
  and switching it off is a decision of its own.
- **Retention and eviction delete nothing** from an offline proxy, `-force`
  included. They report, and say why, since what they delete could not be
  fetched again. Nothing is fetched, so the cache does not grow meanwhile.
- **Readiness is unaffected**, as by an upstream that is down.
- **It shows.** `stowhouse_upstream_offline{repo}`, a warning at start, a
  badge in the UI, and `result="offline"` rather than `stale` in
  `stowhouse_cache_results_total`, which the chart alerts on.
- **Switching at runtime** is an update of a runtime repository, in the API
  or the form: versioned, recorded with its author in the change history
  that ADR 0014 keeps for every such change, and applied by the other
  replicas at their next poll. It is not a line of the audit log, as no
  change of a repository is. A repository in the
  file is switched in the file, with a restart, as all of its settings.

A runtime repository stored with `offline: true` is unknown to a release
before this one, which does not serve it: upgrade every replica, and
bundle targets, before using it. One without it is stored as before.

## Rejected

- *404 for what is not cached*, see above; *504*, which clients and load
  balancers take for a slow server.
- *Offline as an unlimited `max_stale`*, which still asks the upstream first
  and waits for `timeout` on each document until the breaker opens.
- *Credentials in `proxy_url`*: the file never holds a secret (ADR 0007).
- *Presenting the client certificate to `artifact_hosts` or realms too.* A
  registry whose realm is on another host and wants the certificate is not
  served; a list of such hosts can be added if one turns up.

## Not done

- A runtime switch for repositories in the file.
- SOCKS proxies, and proxy authentication other than Basic.
- `proxy_url`, `ca_file` and client certificates for the OSV feeds,
  webhooks, OIDC, Sigstore and S3, which are not repositories: they use the
  process's settings.
- A metric for the client certificate's expiry; an expired one is logged
  when it is loaded.
