# 0082 Azure Blob Storage and Google Cloud Storage blob stores

Date: 2026-12-23
Status: Accepted. Amends ADR 0010, which asked to be revisited when the
hand-written S3 client's surface grew. Extended by ADR 0121: blobs move between any
two stores while the server runs. Extended by ADR 0126: signed URLs.

## Context

Blobs live on a filesystem or in S3. An install on Azure had to run MinIO
or a shared filesystem, and one on Google Cloud had to use the S3
interoperability API with long-lived HMAC keys
([#359](https://github.com/stowhouse/stowhouse/issues/359)). Neither could use
the identity its pods already have.

A blob store is where a mistake costs the most: a truncated object that
looks complete is served to every client, and a listing that is wrong makes
garbage collection (ADR 0038) delete live content.

## Decision

`storage.blob.type` takes `azure` and `gcs`, each with a block of its own.

### Still by hand

ADR 0010 said to revisit the choice if the surface grew. It has, by two
protocols, and the answer is the same, for these reasons:

- Each store uses seven or eight requests of its service, all of them old
  and stable. The Azure and Google storage SDKs would bring their identity,
  transport and telemetry modules, dozens of them, and each its own retry,
  redirect and credential rules to turn off.
- What is delicate is not in the SDKs: when a blob may become visible, the
  deadline that keeps a late delete from removing a new upload (ADR 0038), and
  which errors mean "not there".
- That part is now written once. Spooling, hashing, pins, retries, response
  limits and listing checks are shared by the three remote stores; `cloud.go`
  holds what Azure and GCS have in common; `azure.go` and `gcs.go` are only
  the two protocols, about 440 lines each. The tokens come from
  `internal/cloudtoken`, shared with the registry credentials of ADR 0079.

The limit ADR 0010 set still stands. A fourth protocol, or a feature that
needs much of one (client-side encryption, storage tiers, signed URLs handed
to clients), is a reason to look at it again.

### Same promises as S3

- **A blob is visible only when it is whole and verified.** A Put spools the
  content to a local file while hashing it, and refuses it if the digest is
  not the expected one, before the first request. The bytes are hashed again as
  they are sent, and compared before the request that makes the object
  appear.
- **The service checks each upload too.** Neither can check SHA-256. Azure
  gets a `Content-MD5` with every request that carries content. GCS gets the
  CRC32C of the whole object in its metadata and refuses to create an object
  that does not match.
- **Two uploads of one digest at once** both succeed. On Azure the block IDs
  are derived from the position, so both stage the same blocks; a commit that
  finds its blocks gone, because the other one committed first, uploads
  again. On GCS each upload is a session of its own.
- **Abandoned uploads.** GCS sessions are canceled when an upload fails and
  expire after a week. Azure has no request to discard blocks; it drops
  uncommitted ones after a week.
- **"Not there" is said only when it is known.** A missing container or
  bucket is an error, never a missing blob. So is a 403. In the check before
  an upload to GCS, which answers 403 for a missing object to an identity
  that may not list, it only means that the blob is uploaded.
- **Listing for GC fails rather than guesses.** A page that is not what the
  service documents (another kind of document, an unreadable size, a repeated
  marker) ends the run, and nothing more is deleted. A name out of order is
  left out, and so kept. A blob without a modification time is never a
  candidate.
- **Retries** follow the S3 store: no answer, 408, 429, 5xx and the codes
  each service documents as transient, up to three times, with
  `Retry-After` honoured up to 10 seconds. An upload in parts repeats the
  part. A GCS session is asked how much it has before it is continued.
- **No blob is held in memory**: uploads are read from the spool file and
  downloads are streamed.

### Azure

- REST version `2023-11-03`. Put Blob up to 64 MiB, above it Put Block and
  Put Block List. Azure allows 50 000 blocks, so blocks grow for a very large
  blob.
- `credentials` is `workload-identity`, `managed-identity` or `shared-key`.
  It has no default. The first two get an Entra token for
  `https://storage.azure.com/`; the third signs each request with the
  account key, which is read from the variable `account_key_env` names and is
  never sent.
- `cloud` picks the endpoint suffix and the Entra authority together.
  `AZURE_AUTHORITY_HOST` is ignored, as in ADR 0079.
- A private endpoint keeps the default host name, so it needs no setting.
  `endpoint` is for a custom domain or an emulator.
- `$web` and `$root` are refused as containers: they exist to be public.

### Google Cloud Storage

- The JSON API. One multipart request up to 64 MiB, above it a resumable
  upload in chunks. The XML API is close to S3's, but the JSON API is the one
  that documents a checksum in the request for both kinds of upload.
- `credentials` is `metadata-server` or `service-account-key`, with no
  default. The first is the service account of the pod or the machine: GKE
  Workload Identity, Compute Engine, Cloud Run.
- **Key files are supported**, unlike in ADR 0079. There, a key already
  worked as a password. Here, without it, an installation outside Google
  Cloud could not use GCS at all. The grant is one JWT signed with RS256,
  which the standard library does. The file is read again for every token, so
  a rotated key needs no restart. Its `token_uri` must be Google's own: the
  file would otherwise choose where a signed assertion goes.
- The scope is `devstorage.read_write`. It cannot change a bucket's policy.

### Where credentials go

- A token goes to the configured endpoint and nowhere else. Redirects are
  not followed. The URL that GCS returns for an upload session contributes its
  path and query, never its host.
- An endpoint must be https when requests carry a token, except on a loopback
  address. With `shared-key` plain http is accepted, as it is for S3.
- Metadata addresses are dialed only where ADR 0010's sources may.
- Errors and logs have the service's code, the status and the request id.
  Tokens, keys, signatures and upload session ids are never in them; an
  answer that repeats one is not quoted.
- The identity source is named, never searched for, so a pod that was meant to
  use its own identity cannot quietly use its node's.

## Not included

- Shared access signatures, anonymous access, Entra client secrets and
  certificates, Azure Arc and App Service identities.
- Workload identity federation into Google Cloud from outside
  (`external_account` files), and universes other than `googleapis.com`.
- Customer-supplied encryption keys. Keys that the service manages for the
  account, container or bucket need nothing from stowhouse.
- Moving blobs from one store to another. The keys are the same in all of
  them, so a copy with the cloud's own tool is enough (operations.md).

## Consequences

- The configuration keys are new and optional, so a file valid before means
  the same (ADR 0061). The previous release refuses them. There is no
  migration.
- `stowhouse_blob_store_retries_total{store}` counts retries for each remote
  store. `stowhouse_s3_retries_total` stays and counts those of S3.
- The protocols were written from the providers' published client code and
  tested against fakes that check signatures, tokens and checksums, and once
  against the emulators Azurite and fake-gcs-server. No test runs against a
  real account. `TestLiveStore` runs the same checks on whatever store a
  configuration file names, so an operator can run it on a real one.
- Permission errors, account features such as a hierarchical namespace, and
  the services' real throttling are therefore known only from documentation.
