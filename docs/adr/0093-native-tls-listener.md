# 0093 An optional TLS listener

Date: 2026-12-23
Status: Accepted (issue #374). Builds on ADR 0061 (configuration freeze) and
ADR 0088 (reading mounted files again while the server runs).

## Context

stowhouse served plain HTTP only, and left TLS to an Ingress, a Gateway or a
proxy. That fits a cluster that has one. It leaves out a single host without a
proxy, where tokens would cross the network in the clear, and clusters that
want TLS up to the pod. The go command sends no credentials over http at all.

Those who do run a proxy on a bare host had no example to start from, and the
defaults of nginx do not suit a registry: a body of at most 1 MB, each upload
written to disk first, and a minute of silence allowed.

## Decision

### 1. One block, one listener

```yaml
server:
  listen: ":8443"
  base_url: "https://stowhouse.example.com:8443"
  tls:
    cert_file: /etc/stowhouse/tls/tls.crt   # with its intermediates
    key_file: /etc/stowhouse/tls/tls.key
```

With the block, `server.listen` speaks https and nothing else. There is still
one listener, so `/healthz`, `/readyz` and `/metrics` are https too. A second
one for them would have to be closed to clients again, and probes and
Prometheus both speak https.

Plain http on that port gets net/http's 400, "Client sent an HTTP request to
an HTTPS server". **There is no redirect from http.** A client that is
configured with http sends its token in the clear with every request; a
redirect would make that work, and nobody would notice.

`server.base_url` must then be https. Without it, links are https because the
connection is. A proxy in front that connects by https works as one that
connects by http does, with `trusted_proxies`.

### 2. Reloading by reading again

The two files are read every 10 s, and new connections get a pair that has
changed. Connections that are open keep theirs, so no transfer breaks. This
works with a file replaced in place, a renamed one, and the symlink that
Kubernetes swaps, without a file watcher's special cases and without a signal
that someone has to send.

- The certificate and key must belong together. Read between the two writes
  of a renewal, they do not: the last good pair stays, and the next reading
  finds both.
- A certificate file that ends inside a certificate, as one caught while it
  is written can, is not used. One that ends between two cannot be told from a
  complete one, and is presented without the rest until the next reading. So
  the files should be renamed into place, as Kubernetes and the documented
  certbot hook do.
- A pair that is expired or not valid yet does not take the place of one that
  is valid. It is taken when it becomes valid or the one in use ends.
- A pair that cannot be used is logged once, and counted for every reading in
  `stowhouse_tls_certificate_reloads_total{outcome="error"}`.
- At the start there is no last good pair, so the server does not start.
  `check-config` reads the files as well.
- With nothing valid to keep, a certificate that has expired is served, with a
  warning. Refusing it at
  the start would turn a problem of some clients into an outage for all.
  `stowhouse_tls_certificate_expiry_timestamp_seconds` is there to alert on.
- A key that every user of the machine may read is a warning, not an error:
  0644 is what Kubernetes gives a mounted Secret by default.

### 3. Protocol

TLS 1.2 at least, with Go's choice of cipher suites, which has nothing without
forward secrecy. Old build images have package clients without TLS 1.3. There
is no key for versions and suites: Go's defaults move with its releases, and a
list in a configuration file does not.

HTTP/2 is on. A connection has at most 100 requests at a time and may have
4 MiB of upload under way. net/http's 1 MiB limits an upload to 20 MB/s at a
round trip of 50 ms.

### 4. No HSTS from stowhouse

`Strict-Transport-Security` holds for every port of a host name, for as long
as it says. On a host with other services over http it would break those, and
stowhouse cannot know. The example proxies send it, where the operator sees
the line.

### 5. The chart

`tls.existingSecret` is a Secret of the type `kubernetes.io/tls`, mounted where
`config.server.tls` says. Probes, the Service's `appProtocol`, the
ServiceMonitor's scheme and two alerts follow from the configuration. The
chart asks for `serviceMonitor.tlsConfig`, because Prometheus connects to an
address that no certificate names. `service.externalTrafficPolicy: Local` keeps
the clients' addresses behind a load balancer that passes connections on,
which the audit log and a NetworkPolicy of the clients' networks need. It does not configure an Ingress or a
Gateway to connect by https: that differs by controller, and the release notes
say so.

### 6. Example proxies that are tested

`examples/reverse-proxy` has a file for nginx and one for Caddy. The e2e tests
run those files, with only names, paths and ports replaced, against the real
programs when they are on PATH.

## Left out

- **Client certificates** as a way to sign in are
  [#420](https://github.com/stowhouse/stowhouse/issues/420). `server.tls` has
  room for a key with their CA.
- **ACME.** It needs a public name or DNS access, state that replicas share,
  and is what certbot, Caddy and cert-manager do.
- **Several certificates by name.** One certificate can have several names.

## Consequences

- A release from before this one refuses a file with `server.tls`.
- With a load balancer that passes connections on, an HTTP/2 client stays with
  one replica for as long as its connection lasts.
- TLS costs CPU in stowhouse that a proxy paid before.
