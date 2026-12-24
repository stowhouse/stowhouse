# 0117 Request IDs, trace context, log level, profiles and a support bundle

Date: 2026-12-24
Status: Accepted (issue #400). Builds on ADR 0006 (dependencies), ADR 0010
(hand-written exposition), ADR 0061 (configuration freeze) and ADR 0076
(upstream network settings).

## Context

Metrics and the access log say that something is slow or fails. They do not
lead from one request to the lines about it, or to the CI job that sent it.
The log level is fixed, there is no way to profile a running server, and
someone who asks for help has to collect the version, schema, job state and
configuration by hand, and to take the secrets out by hand.

## Decision

### 1. No tracing SDK

The OpenTelemetry SDK and an exporter bring dozens of modules (ADR 0006).
stowhouse records no spans. It takes part in a trace that others record:
it logs the trace ID and can pass the header on.

### 2. A request ID in every answer and every line

- Each response has `X-Request-Id`. A client's own ID is used if there is
  one such header with 1 to 64 letters, digits, `-`, `_` and `.`. Anything
  else is replaced by 128 random bits, not repaired.
- The logger adds `request_id`, and `trace_id` if there is one, to every
  line logged with the request's context, the access log's among them. An
  error and its request are found with one search.
- A client can choose an ID that others use. It is a search term, never an
  input to a decision, and the audit log does not have it.
- It is not sent upstream.

### 3. `traceparent`: logged when valid, passed on when asked

The header is parsed as W3C Trace Context says; anything else is ignored. A
later version is read as version 00.

**`upstream.forward_traceparent` is per repository and off by default.** Most
upstreams are public registries. The trace ID would let such a registry tie
together the requests of one build, whichever package they ask for, and gives
it an internal identifier for nothing: it records no spans we could see. An
upstream inside the organization is the case where it helps, and only the
operator knows which repositories have one. So:

- It goes to the upstream URL's own origin only, as credentials do: not to
  `artifact_hosts`, a redirect elsewhere, a token realm, or a checksum
  database on another origin.
- Only repositories in the file may set it. An admin who can create a
  runtime repository should not decide what leaves the installation. This can
  be relaxed later; the reverse could not.
- The header goes on as it came. A new parent ID would name a span that
  nobody recorded, and cut the trace in two.
- `tracestate` and `baggage` are never read or passed on. Baggage is
  free-form application data, and nothing here uses either.
- Requests that wait for the same upstream fetch share it, and it carries the
  trace of the first. Background work has no trace.

### 4. `log.level`

`debug`, `info` (default, as before), `warn` or `error`, for the operational
log of `stowhouse serve`. The access log's lines have level info, so `warn`
drops them. The audit log is separate and not affected. At `debug` every
request to an upstream is logged with its host, status and duration, without
the path, query or error text, any of which may hold a token. There is no
way to change the level without a restart (ADR 0007).

### 5. Profiles on a listener of their own

`profiling.listen` (default empty: off) serves `net/http/pprof`.

- It takes a loopback IP address only. Names are refused, `localhost` too,
  since a resolver decides what they are. The address really bound is checked
  again.
- A request must name a loopback host, so that a web page open on the
  machine cannot read profiles through DNS rebinding.
- `cmdline` is left out.
- Importing `net/http/pprof` registers it on `http.DefaultServeMux`. Nothing
  serves that mux; a test holds the source to it. The main listener has no
  profiles, whatever the configuration.
- There is no token: who can connect to loopback is on the machine, or in
  the pod. In Kubernetes, `kubectl port-forward` reaches it.
- A listener that cannot start stops the node, like the main one.

### 6. `stowhouse support-bundle`

A command writes one ZIP file: `manifest.json`, `config.yaml`,
`schema.json`, `jobs.json`, `metrics.txt`. The file goes to people outside
the installation, so each part is made from a list of what may be in it:

| Part | What decides |
|---|---|
| Configuration | A list of key paths whose strings are shown. URLs are cut to scheme, host and port. Numbers, booleans and durations are shown. All else is `(withheld)`. |
| Job records | SQL that names its columns. Of an error only that there is one. No principals, URLs or event bodies. |
| Metrics | Lines of the families `stowhouse_`, `go_` and `process_` |
| Problems | Printed to the operator, never written into the file |

- **An allow-list, not the settings view.** `GET /api/v1/settings` (ADR
  0015) withholds by key name and shows a URL's path. That is right for
  people signed in. Here a key added later is withheld until someone lists
  it, and a webhook's path, which often is its secret, is cut.
- The name in an `_env` key is withheld too, because a secret pasted there by
  mistake can be a valid name. The bundle says whether the variable is set.
- **A command, not an endpoint.** It works when the server does not, which is
  when it is needed. No part is required but the configuration: a database
  that is down is reported and left out.
- It opens the database read-only and never migrates it, like `migrate
  status`. A database of another release is read as far as it goes.
- The metrics are in the server's memory, so it asks the running server. It
  follows no redirect and uses no proxy. A token (`-metrics-token-env`) goes
  only over https or to loopback. With `server.tls` (ADR 0093) the server is
  asked over https: its own certificate is trusted beside the system's roots,
  and must be for the host of `server.base_url`, or of `-server` when given.
- The file is created with mode 0600 and never replaces anything; there is
  no `-force`.

## Consequences

- No migration, no new dependency. All settings are additive with today's
  behaviour as default; the previous release refuses a file that has them.
- Every response is some 48 bytes longer.
- The bundle names repositories, hosts, webhooks and audit sinks. It holds no
  secret, but it is not public; the command says to read it before sending.

## Not done

- Spans and an exporter. That needs a decision on the dependency first.
- The request ID in the audit log: a column and a migration.
- Logs in the bundle. They go to stderr, and the platform keeps them.
- Runtime repositories, rules and users in the bundle.
- A log viewer and a page to change log levels.
