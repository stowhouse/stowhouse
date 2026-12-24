# 0079 The OCI catalog, and credentials for cloud registries

Date: 2026-12-23
Status: Accepted. Extends ADR 0021, 0030 and 0041 with `/v2/_catalog`, and
ADR 0022 with credentials that are fetched instead of configured.

## Context

Two things a registry is expected to do were missing (#355).

`GET /v2/_catalog` lists a registry's images. It is not part of the OCI
distribution spec; the `distribution` project documents it, and crane,
skopeo's `sync`, scanners and registry browsers use it. In stowhouse one
host carries every repository, so a plain listing would show each caller
the names of images they may not pull.

Amazon ECR, Google Artifact Registry and Azure Container Registry take a
username and password like any registry, but the password lives for one to
twelve hours. ADR 0022 reads credentials from the environment once, so
these registries needed a job that rewrote a Secret and restarted the pods.
The server usually runs with a cloud identity that can fetch the password
itself.

## Decision: the catalog

- **It lists what the caller may pull, and nothing else.** Every name is
  checked as a pull of it would be: the caller's repositories, scopes,
  roles and path patterns, and anonymous reads (ADR 0063, 0070). (Path
  patterns do not limit reads of a proxy, so they do not limit its list.) A
  repository or image that is left out is not hinted at: no count, no
  marker, no error. A valid token that may read no oci repository gets an
  empty list, not a refusal, which would say that there are some.
- **Without credentials** it lists the repositories open to anonymous reads,
  with a Basic challenge in the header beside the 200, so a client that
  has a login can tell that it would see more. With no open repository it
  is the 401 every other request gets. A wrong credential is always 401.
- **Names are the ones clients pull**: `<repository>/<image>`, in byte
  order over the whole host.
- **Paging** is that of `distribution`: `n`, `last` and a `Link` header with
  `rel="next"`. Without `n` a page is 1000 names, which is also the most; a
  larger `n` gets 1000 and a link. `last` need not be a name that exists,
  or that the caller may see, and is never commented on.
- **What each kind lists.** A hosted repository: the images that have a
  manifest. A proxy: the images it has a manifest of in its cache, minus
  those `include` and `exclude` refuse now; the upstream is never asked,
  because Docker Hub has no catalog and another registry's would list what
  the proxy's credentials see, not what this caller may. A group: what its
  members list, once per name, without a proxy's names that the group would
  not take from it (a hosted member's claim, `group.exclusive`).
- **Policy does not filter it**, as it does not filter tag listings (ADR
  0021): rules judge a manifest, and the catalog names images. Judging every
  manifest of every image for a listing has no bound.
- **The cost is bounded.** Names are read with an index scan that skips from
  one name to the next, not over every version. The image prefixes a
  caller's path patterns start with narrow it. A request looks at no more
  than 100 000 names; when a caller's patterns match few of them, the page
  is short and has a link, as the protocol allows. When none did, a link
  would have to name an image the caller may not know of, so it is a 400
  that says to use a pattern with a fixed start. Answers are `Cache-Control: no-store`, since they depend on
  the caller.

## Decision: cloud credentials

- **A block per cloud under `upstream.credentials`**, beside the variables
  of ADR 0022 and exclusive with them and each other:

  | Block | Registry | Identity |
  |---|---|---|
  | `aws_ecr: {source: ...}` | `<account>.dkr.ecr.<region>.amazonaws.com`, its FIPS form, and China's `.amazonaws.com.cn` | `web-identity`, `pod-identity`, `instance-metadata` or `env`, as the S3 blob store (ADR 0010) |
  | `google_artifact_registry: {}` | `<location>-docker.pkg.dev`, `gcr.io` and its regional hosts | The service account of the metadata server: GKE Workload Identity, Compute Engine, Cloud Run |
  | `azure_acr: {source: ...}` | `<name>.azurecr.io`, `.azurecr.us`, `.azurecr.cn` | `workload-identity` or `managed-identity` |

  The keys are new and optional, so a file valid before means the same (ADR
  0061). The source is named, never guessed: a chain that falls through to
  the node's role when the pod's fails is an escalation nobody sees.
- **By hand, not by SDK** (ADR 0010). ECR is one signed `POST`
  (`GetAuthorizationToken`) with the SigV4 and credential sources the S3
  store has. Google is one metadata `GET`; the access token is the password
  of `oauth2accesstoken`. Azure is a token from Entra or the metadata
  service, exchanged at the registry's `/oauth2/exchange` for a refresh
  token, which is the password of the null UUID.
- **The rest is ADR 0022.** The result is a username and password. They are
  sent as Basic, or to a bearer realm, on the registry's own origin only.
  A redirect to another host, as ECR's to S3 for each layer, carries none.
- **Refresh.** A password is fetched on first use, held in each replica's
  memory, and fetched again five minutes before it expires, by one request
  however many callers wait. A failed refresh leaves the current one in use
  and logs a warning. If the registry answers 401 to a password more than a
  minute old, the next request fetches another.
- **No password means the upstream is unavailable**, not that it refused:
  cached content is served stale and the breaker counts the failure. The
  registry is not asked without credentials instead.
- **ECR's layer bucket is the default of `artifact_hosts`** for a proxy with
  `aws_ecr`, as Docker Hub's CDN hosts are for Docker Hub (ADR 0030).
  Without it every layer would be refused.

### Where the identity can go

The identity is the server's own. It may be able to read every private
image of the account, and more. So:

- **The host decides, by a pattern that matches the whole of it.** The
  upstream URL must be `https`, without a port, path or user, and its host
  must be exactly a registry of the block's cloud. It is checked when the
  configuration is read and again when the client is built. Looking for
  `amazonaws.com` in the name would accept
  `registry.amazonaws.com.evil.example`.
- **Every other endpoint follows from that host**: the ECR API and STS of
  its region, the Entra authority of its cloud, the exchange on the registry
  itself. `AZURE_AUTHORITY_HOST` is ignored for that reason.
  `web_identity.sts_endpoint` can be set in the file, as for S3. Requests to
  them take the repository's `proxy_url` and `ca_file` (ADR 0076) like those
  to the registry, never its client certificate.
- **`token_realm_hosts` cannot be combined with a cloud block**: these
  registries' realms are on their own origin.
- **Metadata endpoints** are dialed only at the addresses ADR 0010's sources
  allow (link-local, the EC2 IPv6 prefix, loopback), without a proxy or
  redirects.
- **Runtime repositories cannot use a cloud block, and there is no opt-in.**
  `runtime_repositories.credential_env` (ADR 0022) is a list of credentials
  made for admins to use. The server's identity is not: an admin of
  stowhouse could aim it at any registry it can read, in any account, and
  pull what they have no right to in the cloud. A host allowlist would not
  help much, for one ECR host holds every image of an account. The refusal
  is in `MergeRuntimeRepository`, so it covers the API, the UI, stored
  repositories and bundle imports. An admin who needs such a proxy asks the
  operator to put it in the file.
- **Nothing secret is logged or put in an error.** An error has the
  endpoint's role, the status, and an error code when it has the shape of
  one; never what the endpoint wrote.

## Not included

- ECR Public, ECR's dual-stack `on.aws` hosts, AWS's isolated partitions,
  and the relative credentials URI of ECS tasks (use `env` there).
- Google service account key files and workload identity federation from
  outside Google Cloud. A key works today as `username_env` and
  `password_env` with the username `_json_key_base64`.
- Azure client secrets, Arc and App Service identities. A registry's token
  or a service principal works as `username_env` and `password_env`.
- Cloud blocks for other formats (CodeArtifact, Artifact Registry's npm and
  Python repositories). The package that fetches the credentials does not
  depend on oci, but each host pattern and token needs its own check.

## Consequences

- An operator grants the server's role read access to the registry
  (`ecr:GetAuthorizationToken` and the pull actions, Artifact Registry
  Reader, AcrPull). Everyone who may read the proxy can then pull whatever
  that role can: `include` and the role's own scope limit it.
- The protocols are implemented against the providers' published client code
  and tested against fakes. No test runs against a real cloud.
- A registry behind a custom domain cannot use a cloud block, since its host
  does not say what it is.
