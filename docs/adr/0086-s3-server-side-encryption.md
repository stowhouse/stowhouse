# 0086 S3 server-side encryption

Date: 2026-12-23
Status: Accepted. Amends ADR 0010, which named encryption with customer keys
as a reason to look at the hand-written client again.

## Context

stowhouse sent no encryption header to S3, so blobs got the bucket's default
encryption ([#368](https://github.com/stowhouse/stowhouse/issues/368)). That
is enough for whoever controls the bucket. It is not when a bucket policy
refuses uploads that do not name the key, or when installations share a bucket
and each has a key of its own.

An S3-compatible service that does not know the headers may ignore them and
answer 200. An operator would then believe that blobs are encrypted when they
are not.

## Decision

`storage.blob.s3.sse` has three keys: `type` (`sse-s3`, `sse-kms`, `dsse-kms`),
`kms_key_id` and `bucket_key`. All are optional. Without them every request is
the same, byte for byte, as before; a test pins the signatures.

- **The client stays by hand.** This is up to three headers on two operations.
  The signer already signs every header a request has.
- **`kms_key_id` is required with a KMS type.** S3 takes a request without it
  to mean the key AWS manages (`aws/s3`), not the bucket's default key. That
  is easy to get wrong and hard to notice, so the file names the key, as it
  names the source of credentials. `alias/aws/s3` is that key.
- **Which requests.** PutObject, for blobs and for the garbage collector's
  marker, and CreateMultipartUpload. Parts and the completion take the
  settings from the upload, and S3 refuses the headers on a read, so no other
  request has them.
- **The answer is checked.** S3 reports the encryption and the key's ARN. The
  type must be equal, and the last part of the key's name too. For an alias
  only the presence of a key can be checked. Anything else, silence included,
  fails the upload. A warning in a log would leave the operator with
  unencrypted blobs and a service that looks healthy.
  - A multipart upload is judged by the answer to its creation, or if that says
    nothing, as MinIO's does, by the answer to its first part. It is aborted
    before the object exists.
  - After a PutObject the object exists. It is not deleted: another writer may
    have stored the same digest and rely on it (ADR 0038). A second upload
    of it then finds it and succeeds.
  - So the check must fail before there is traffic: with `sse` set, the
    readiness probe is uploaded at every start even if it is stored. This also
    tests the key and the permission to use it.
- **`bucket_key` is a request, not a promise.** It changes what KMS costs, not
  who can read, so its answer is not checked. False sends nothing, and the
  bucket's setting applies.
- **Stored blobs are left alone.** A blob that is stored is not uploaded again
  because its encryption differs. That would need a second meaning for "stored"
  in the path every upload takes. operations.md has the command that encrypts
  them again in place.
- **KMS errors.** S3 passes them on with KMS's code, some with the prefix
  `KMS.`. Throttling comes as a 400 and is retried. The others are not, and keep
  the service's message. MinIO answers a read with 404 when the key is gone;
  that is an error and not a missing blob, or the garbage collector would
  take its marker for missing and claim the store.
- **ETags** were already opaque: a part's is handed back at the completion and
  nothing else reads one.
- **Validation** refuses a key with `sse-s3`, a bucket key with anything but
  `sse-kms`, and any character a key ID, ARN or alias cannot have, line breaks
  first among them. The message does not repeat a refused key, which may be
  key material pasted by mistake. Errors of stowhouse's own do not contain the
  key's ID; the service's may.

## Not included

- **SSE-C**, where the client sends the key with every request. It is a secret
  that would have to be on each GET, HEAD and part as well as the uploads,
  and be rotated by stowhouse, and losing it loses the blobs. It is what ADR
  0010 warned of. KMS gives the same control without it.
- **An encryption context.** S3 already binds each data key to the object's or
  the bucket's ARN. A context of our own would add a header and JSON encoding,
  for policies nobody has asked for.
- **Settings for Azure and Google Cloud.** Both encrypt always, and take a
  customer's key on the account, the container or the bucket.
- Encryption on the filesystem store: that is the disk's work.

## Consequences

- The keys are new and optional (ADR 0061). The previous release refuses a file
  that has them, and reads the blobs written with them. No migration.
- A service that encrypts but does not report it cannot be used with `sse`. Its
  bucket default can.
- The start uploads 26 bytes more when `sse` is set.
- The store is tested against a fake that treats the headers as AWS documents
  them, and once against MinIO with `sse-s3` and `sse-kms`. AWS itself, KMS's
  real errors, bucket keys and `dsse-kms`, which MinIO refuses, are known only
  from the documentation in AWS's published SDK. `TestLiveS3Encryption` checks a
  real bucket.
