# 0067 Helm classic chart repositories: proxy, hosted and group

Date: 2026-12-23
Status: Accepted (issue #345)

## Context

Helm charts already pass through oci repositories (ADR 0021, 0030). Many
public charts are still published only as a classic repository: a static
`index.yaml` naming `.tgz` archives, on any web server. Teams that use them
bypass stowhouse, or copy charts by hand.

The format is thin. The index is one document for the whole repository,
unsigned, and may exceed 10 MB. It names archives by relative or absolute
URL, often on another host (GitHub releases). It has an optional SHA-256
per version and a `created` time. There is no upload protocol: ChartMuseum's
`POST /api/charts` is the one clients know (`helm cm-push`).

## Decision

### Names and versions

1. **Format `helm`, coordinates `helm:<chart>@<version>`.** The package is
   the chart name, compared as written: letters, digits, `.`, `_` and `-`,
   at most 250, starting with neither `.` nor `-`, so that a name is a safe
   path segment and never reads as an option.
2. **A version is SemVer 2, with an optional leading `v`,** kept as spelled,
   build metadata included. Helm itself coerces `1.0` to `1.0.0`; stowhouse
   does not, because rules and lists would then judge a version nobody
   published. Two versions Helm takes for one (they differ in `v` or build
   metadata) cannot both be hosted, and are one version in a group.
3. **An unusable index entry is dropped and logged, not an error:** another
   name than its key, a version that is not SemVer, a malformed digest, a
   YAML alias, no http(s) URL (`oci://` charts belong to an oci repository,
   under its policy), more than 1 MiB. One bad entry of a large public
   index must not take the rest away. An index whose structure cannot be
   read is a 502.

### Proxy

4. **Every URL is rewritten to `charts/<chart>/<chart>-<version>.tgz`,
   relative to the index.** A relative URL does not depend on the request's
   Host, so it cannot be poisoned and is the same in every member of a
   group. `.prov` is the same path with `.prov` added.
5. **Other hosts use `upstream.artifact_hosts`,** as every format does. The
   first URL of an entry on an allowed host is taken. When none is allowed
   the version stays listed and its download is a 502 that names the host:
   leaving it out would hide why. There is no default host: GitHub serves
   anyone's files, so allowing it is the operator's choice. The connection
   passes the same address guard as every upstream request.
6. **The index's digest is checked before a byte is trusted.** A mismatch is
   a 502, counted as an integrity failure and audited as a denial by the
   built-in rule `helm:digest`. The colon keeps the name out of the space
   operators name rules in (ADR 0061). Helm itself checks this digest only
   with `--verify`.
7. **Without a digest, the first download is kept.** Refusing would block
   many small repositories, whose index was not made by `helm repo index`.
   The archive is pinned to the bytes first downloaded and served as
   revalidatable, not immutable.
8. **`min-age` counts from the first time this repository saw the version,
   not from `created`.** The publisher writes `created`, and `helm repo
   index` without `--merge` sets it to now for every version on every run:
   it is neither proof of age nor stable. Apt has the same problem and the
   same answer (ADR 0011 as amended). `created` is passed on to clients.
   The cost is that a new proxy with `min-age` serves nothing until the age
   has passed, unless versions are approved.
9. **Policy filters the index and judges each download again.** A refused
   version is not listed, so `helm search` and version ranges choose one
   that can be had. The refusals are audited once per version and rule set,
   not per read. Charts that `upstream.include` and `exclude` (ADR 0064) keep
   out are left out without an audit event, and refused when asked for.
10. **The index is split, not parsed whole.** A YAML tree takes many times
    the document's size, and aliases let a small one expand without limit.
    The reader follows the layout `helm repo index` writes, one bounded
    entry at a time, and refuses aliases. An index that is JSON is split as
    JSON. Any other layout is parsed as a tree up to 4 MiB. Bounds: 64 MiB,
    200,000 versions, 1 MiB for an entry or a line.
11. **The served index is JSON, which is YAML,** one chart per line. Helm
    reads JSON several times faster. It is generated from known fields only,
    in a fixed order, so equal content gives equal bytes and one ETag, and
    it is kept compressed.

### Rules that cannot apply

12. **Validation refuses `osv-malicious`** (OSV has no Helm ecosystem) and
    **`vulnerability`** (a chart holds no packages to scan, only image
    names). A rule that could never refuse would look like protection.
    `licence` reads the `artifacthub.io/license` annotation, since
    Chart.yaml has no field for it. `package-list` takes SemVer ranges.
    `provenance` and `signature` have no evidence for charts and so refuse
    every version, as for apt and rpm. A `.prov` signature is verified by
    the client, which has the keys (`helm pull --verify`).

### Hosted

13. **`PUT <chart>-<version>.tgz`, and ChartMuseum's `POST api/charts`.**
    PUT is what every other file-based format here takes. The push form
    exists for `helm cm-push`; the index's `serverInfo.contextPath` tells
    the plugin where the API is. Only the multipart form with a file name
    is accepted: authorization needs the chart's name before the body is
    read. `?force` is ignored, since `hosted.deployment` decides about
    replacing a version.
14. **The archive must be the chart its file name says.** Its Chart.yaml
    name and version are compared with the request. Everything must be below
    one directory named as the chart. Links, special files, absolute paths
    and `..` are refused. Bounds: 100 MiB decompressed (Helm's own limit),
    20,000 files, 1 MiB for Chart.yaml. Nothing is written to disk.
15. **Versions are immutable by default,** as in every hosted format.
    Under `allow_redeploy` a replaced chart loses its old `.prov`.
16. **A `.prov` must state its chart's SHA-256** and follows its chart. The
    signature is not verified.
17. **The index is generated on read and rebuilt only for charts that
    changed.** `created` is the upload time and `generated` the last change,
    so replicas write the same document.

### Group

18. **Hosted members first, then the listed order.** A chart name that a
    hosted member serves or has claimed, or that `group.exclusive` matches,
    never comes from a proxy, whatever the version. Otherwise versions are
    merged and the first member that has one keeps it.
19. **A refusal is final.** A version an earlier member's policy refuses, or
    a chart an earlier proxy's patterns keep out, is not taken from a later
    member. Members tell the group with internal headers, which no client
    response carries.
20. **A failing member fails the index.** Helm would take a shorter index
    for the whole truth and resolve a range to another version. A download
    asks members only up to the one that answers it.

## Consequences

- An index is read whole for every change, and held compressed per
  repository; a proxy also holds its parsed entries.
- The admin API's cache invalidation works for a whole helm repository. A
  single package has no document of its own, as for apt and rpm.
- Package search finds hosted charts. Proxied ones are not indexed, as for
  apt and rpm.
- A release without this format refuses a file with `format: helm`, and a
  replication target must be upgraded before its source sends charts.

## Alternatives rejected

- **Passing the upstream index through.** Clients would download from the
  upstream's URLs, past policy.
- **Trusting `created` when it is older than the first-seen time.** A
  publisher could backdate a malicious release past `min-age`.
- **Converting charts to OCI artifacts.** Clients would need other URLs,
  and signatures over the archive would no longer match what is stored.
- **Fetching a missing digest's archive to compute one.** It would download
  every chart to serve an index.
