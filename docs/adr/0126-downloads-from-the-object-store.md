# 0126 Downloads redirected to signed URLs of the object store

Date: 2026-12-24
Status: Accepted (issue #417). Amends ADR 0010, which left presigned URLs out,
0021 and 0030 (how a blob is answered), 0041 (a group passes a redirect on) and
0082. Uses 0121.

## Context

Every byte of a download streams through a replica. For container layers, which are
large and pulled by many nodes at once, that is most of the traffic, and the
object store could serve it. The three object stores can sign a URL that lets
whoever has it read one object for a while.

Such a URL is a credential. Once it is given out, stowhouse decides nothing more
about it and does not see it used.

## Decision

1. **Opt-in twice, off by default.** `signed_urls` in a store's block says where
   clients reach the store. `oci.redirect_downloads` of a hosted or proxy
   repository sends its downloads there. Nothing changes without both.
2. **Only blobs of `oci` repositories.** The distribution specification provides
   for the redirect, registries have done it for years, and clients check the
   digest of what they get. Manifests, tags and referrers stay with stowhouse:
   policy, access times and download counts are about them. In another format the
   key is refused. A group does what the member that has the blob does.
3. **After every decision.** Authentication, access and the repository's own
   checks come first, and the blob must be in the store. The first download through a
   proxy is fetched, checked against its digest and stored, and then redirected.
4. **Only a plain GET.** `HEAD`, conditional requests (the store has another
   `ETag`), blobs under `min_size` (1 MiB), blobs whose size is not that of the
   link, and code in the process that calls a handler are answered with the
   content. A `Range` goes along: clients repeat it to the store.
5. **The endpoint is required and never guessed.** It is part of the signature and
   often not the one stowhouse uses. It must be https, except on loopback. Refused
   are the host of `server.base_url` and names below it, because Go's `net/http`,
   and with it most clients, sends its `Authorization` header there too; and
   private IP addresses, to which crane and cosign follow no redirect. The host a
   client used is compared again for each request.
6. **Five minutes**, from one minute to one hour, and never longer than the
   credentials that sign. With less than a minute left stowhouse serves the blob. It
   is the time to start a download, not to finish it. Signatures are dated one
   minute back for clocks that differ.
7. **The store's answer is fixed by the signature**: `application/octet-stream`, an
   attachment, and `no-store` except from Google Cloud Storage, which has no
   parameter for it. A layer cannot be a page on the store's domain. None of the
   stores has a parameter for `nosniff`.
8. **The URL is in the `Location` header and nowhere else.** The redirect says
   `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. Errors about
   redirects of an upstream, which may be another stowhouse, leave the query out.
9. **Who can sign.** S3 with any of its credentials. Azure with the account key, or
   with an identity through a user delegation key, kept for six hours. Google
   Cloud Storage with a service account key; `metadata-server` is refused, since it
   needs a call to the IAM API for every URL. A filesystem is refused.
10. **A store that cannot sign fails the start.** Later a failure is logged and
    counted, and stowhouse serves the blob.
11. **During a move** (ADR 0121) the store that has the blob signs. If it has no
    `signed_urls`, stowhouse serves the blob.
12. **The audit log keeps its line** for each download, with `redirected` and size
    0, and `stowhouse_blob_redirects_total` counts them.

## Alternatives

- **Every format.** Clients of the others follow a redirect too, but npm, pip, Maven
  and others do not always have a digest to check, uv first sends a `HEAD`, which a URL
  signed for `GET` refuses, and most of the files are small. The key can be
  given to another format later.
- **Redirecting by default when the store can.** An upgrade would send clients to
  a host that they may not reach.
- **Falling back when the client cannot reach the store.** stowhouse does not learn
  of it.
- **A CDN in front of the bucket** with signatures of its own (CloudFront). Another
  protocol for each vendor.
- **The vendors' SDKs.** ADR 0010 holds: it is one function per store, tested
  against URLs that the SDKs made.

## Consequences

- A revoked token, a changed rule or a deleted image does not take back a URL that
  was given out: it reads its one blob until it expires.
- stowhouse no longer knows whether a redirected download succeeded, or how many
  bytes it had. The store's access log does.
- A damaged object is found by the client and by the scrub, not by the download.
- Clients, and proxies that have this one as their upstream, must reach and trust
  another host.
- A release before this one refuses a file with the new keys, and does not serve a
  runtime repository that has the option.
