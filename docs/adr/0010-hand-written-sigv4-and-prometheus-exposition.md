# 0010 Hand-written SigV4 client and Prometheus exposition

Date: 2026-11-21
Status: Accepted. Amended by ADR 0082, which revisits it for two more blob
stores: Azure Blob Storage and Google Cloud Storage are hand-written too, and
share with S3 everything but the protocol. Amended by ADR 0086: server-side
encryption with S3's or KMS's keys, still by hand. Amended by ADR 0126:
presigned URLs, for downloads that clients fetch from the store.

## Context

M1 needs two integrations that usually come from large libraries: an S3
blob store, normally built on the AWS SDK for Go, and Prometheus metrics,
normally built on `prometheus/client_golang`.

ADR 0006 puts the standard library first and allows a dependency only when
writing the code ourselves would cost more than auditing and tracking it.
Each of these libraries pulls in dozens of transitive modules. Every one of
them is supply-chain surface that has to pass the two-week age rule on each
bump and shows up in `govulncheck`. stowhouse uses a small, stable part of
each:

- S3: PUT, GET, HEAD and DELETE of whole objects, plus multipart upload for
  large ones. Requests are signed with AWS Signature Version 4 using the
  Authorization header, path-style or virtual-host addressing. The payload
  hash is always known before sending, because each Put spools the object to
  a temporary file while it hashes it.
- Prometheus: counters, gauges and histograms with fixed label names,
  written in text exposition format 0.0.4. That format has been stable since
  2014, and every Prometheus-compatible scraper reads it.

## Decision

- `internal/blob` has its own SigV4 signer (`sigv4.go`), written against the
  published AWS specification, and an S3 client on `net/http`. It covers
  exactly what the backend sends: single-chunk payloads with a known SHA-256,
  and session tokens. Presigned URLs, `aws-chunked` streaming uploads, SigV4a
  and the SDK's credential chain (SSO, profiles) are left out. Credentials
  come from the environment variables the configuration names (ADR 0007),
  or from a role (see "Amendment: credentials from a role").
- The signer is tested against the worked examples in the AWS S3 SigV4
  documentation. The client is tested against an `httptest` fake S3 that
  checks signatures.
- `internal/metrics` writes the text exposition format by hand. Updates use
  atomics, label names are fixed when a family is registered, and each
  family has a cap on its number of series. Runtime and process metrics come
  from `runtime/metrics`. A strict exposition parser in the tests checks the
  output, and a fuzz target runs it over arbitrary label values and help
  text.
- Neither package depends on anything outside the standard library.

## Consequences

- stowhouse has two direct third-party dependencies (pgx and one YAML
  library), and neither SDK's dozens of transitive modules.
- We own the S3 compatibility work. A provider quirk (an endpoint that wants
  a different addressing style, or a missing `s3:ListBucket` permission that
  turns a missing key into 403, which Put and readiness now tolerate) has
  to be handled and documented here, not in an upstream SDK.
  docs/operations.md lists the requirements.
- Credentials from instance roles (EC2 instance metadata, EKS pod identity,
  IRSA web identity) were not supported at first. They were added as the
  contained change to `internal/blob` this ADR expected; see the amendment
  below.
- OpenMetrics, exemplars and native histograms are not available. If they
  are needed later, extending the writer is cheaper than adopting
  client_golang.
- If either surface grows a lot (for example S3 Select or server-side
  encryption with customer keys), revisit this ADR rather than growing the
  hand-written code without limit.

## Amendment: credentials from a role

Date: 2026-12-17

Static keys in a Secret are the thing most AWS installs are told not to
have, so the blob store now also takes temporary credentials from a role
([#148](https://github.com/stowhouse/stowhouse/issues/148)). The choice
above stands: no AWS SDK, standard library only.

- `storage.blob.s3.credentials` names one source: `env` (the default,
  unchanged), `web-identity` (IRSA: STS `AssumeRoleWithWebIdentity` with the
  projected service account token), `pod-identity` (the EKS Pod Identity
  agent) or `instance-metadata` (EC2, IMDSv2). Each is one or three small
  HTTP exchanges written in `internal/blob/s3creds.go`; none needs a signed
  request, so the SigV4 signer is unchanged apart from taking the
  credentials per request.
- **No chain.** The SDK tries sources in order and uses the first that
  answers. We name the source in the file (ADR 0007): a pod that was meant
  to use its own role must not quietly run on the node's instance role
  because a variable was missing. The settings of each source default to
  the environment variables EKS injects, so the file stays one line.
- **Left out:** ECS task roles (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`),
  IMDSv1, `AssumeRole` chaining from one role to another, SSO and shared
  profile files, and STS calls that would need signing.
- **Network guard.** The Pod Identity agent and instance metadata are
  exactly the addresses `internal/netguard` keeps runtime repositories away
  from. The guard is not loosened: `netguard.MetadataAllowed` is a second,
  disjoint list (link-local, `fd00:ec2::/32`, loopback) and the credential
  client may connect only to an IP literal on it, checked when the
  configuration is read and again by the dialer, with no proxy and no
  redirects. The SDK also accepts any https host for the container
  credentials URL; we do not, because EKS never sets one. The STS endpoint
  is operator configuration like the S3 endpoint: https, proxy honoured,
  private (VPC endpoint) addresses allowed, redirects refused, and the
  token sent in the request body rather than the URL.
- **Expiry.** A cache in front of the source refreshes 5 minutes before
  the expiry, lets one caller fetch while the others keep signing with the
  current credentials, survives a failed refresh until the credentials
  really expire, and remembers a failure for 5 seconds so a broken endpoint
  is not called once per S3 request. S3's `ExpiredToken` drops the cached
  credentials and the request is retried. A credentials failure is not
  retried as an S3 transport failure.
- **Secrets.** No credential, token or credential response body is
  formatted into an error or a log line; decoding errors are replaced by
  fixed text because the decoder may quote its input.
- Tests run each source against an `httptest` fake of its endpoint, and the
  store end to end against a fake STS and a fake S3 that rotates the keys
  it accepts.

This is about 550 lines we own. If the list of sources grows past these
(SSO, profiles, role chaining), revisit the ADR rather than rebuilding the
SDK's chain.
