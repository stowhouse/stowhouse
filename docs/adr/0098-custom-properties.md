# 0098 Custom properties of hosted versions and files

Date: 2026-12-23
Status: Accepted. Issue #378. Amends 0039, 0045 and 0075.

## Context

A pipeline wants to note beside a package where it came from (build number,
commit, ticket) and to find packages by it. What stowhouse stores of a version
is what the format's client declared, and nothing can be added later.

## Decision

### What has properties

1. **A version, and in a generic repository a file.** A property is a key with
   one text value. A build produces a version, so that is what it describes;
   its files do not get properties of their own, which would raise the question
   which of the two counts. A generic file has no version and would be left
   with nothing, so there the file has them. Properties asked for a file that
   belongs to a version are a 400 that names the version's route.
2. **Hosted repositories only, and not OCI**, where annotations and attached
   artifacts do this already in the registry's own protocol, and travel with
   the image. A proxy's cache can be evicted at any time.
3. **Bounds**: 32 properties; a key of 1 to 64 letters, digits, `.`, `_` and
   `-`, beginning with a letter or digit, case-sensitive; a value of at most
   1024 bytes of printable text on one line, or empty; 8 KiB in all. Control
   and invisible formatting characters are refused, so that a value cannot
   show as something else in a terminal or a page. No `=` or space in a key
   keeps `key=value` unambiguous.

### Who

4. **Reading takes what reading the package takes**, with the repository's
   credentials, and nothing where it is read anonymously.
5. **Changing takes `write` on the package**, within the token's `paths`: who
   can publish it can describe it. No scope of its own: the pipeline that
   publishes has `write` already. In the UI it is the role that may publish
   there (publisher, maintainer, admin). The API takes no session cookie, so
   there is no request to forge; the UI's form has the CSRF token of every
   form. `write` does not imply `read`: the answer to a token without `read`
   leaves the properties out.
6. **A `read_only` repository takes none** (405), a replica included.
   `disable_redeploy` does not stop a change: the properties are no part of
   what was published.
7. **They describe and decide nothing.** Policy, approvals, permissions,
   retention, promotion and search order never read them. Otherwise a token
   that may only publish could set `approved=true` and let itself through. A
   later rule that wants facts about a build should read a signed attestation.
8. **Audited as `hosted_properties`, with the keys and not the values**, as is
   every error: somebody will put a secret in one by mistake, and the audit log
   is kept longest. A change that changes nothing is not audited. No webhook.

### How

9. **A nullable `jsonb` column on `hosted_versions` and `hosted_files`**
   (migration 0057), not a table. Then a delete, retention, a promotion's move,
   the replication feed's triggers, an export's snapshot and a backup include
   them with nothing to forget. A replica of the previous release publishes and
   deletes beside the new one during a rolling upgrade; what it overwrites
   keeps its old properties.
10. **`GET` and `PATCH`, a JSON merge patch** (RFC 7396): `{"a":"1","b":null}`
    sets `a` and removes `b`. The row is locked, so two pipelines that set
    different keys both succeed. No `If-Match`.

### Lifecycle

| Event | Properties |
| --- | --- |
| Version or file deleted, by anyone or by retention | gone, in the same transaction |
| Version published again with other bytes, or one of its files replaced | cleared: they described other bytes |
| A file added to a version (a wheel after the sdist), or the same files published again | kept |
| Generic file replaced | cleared, or kept if the bytes are the same |
| Promotion, copied or moved | taken along, in place of those of a version it replaces |
| Export and import | in the record; see 11 |
| Replication | copied, removals too; see 12 |
| Backup and restore | in the database |

11. **Bundles (amends 0039).** `properties` is an optional field of the
    `hosted_version` and `hosted_file` records, left out when there are none,
    and their `v` stays 1. So an earlier importer reads every bundle without
    properties and refuses one with them, as it would a higher `v`; raising `v`
    would make it refuse all. Absent says nothing, since an earlier export
    could not have said it: a removal does not travel in a bundle. A target
    that has none gets the bundle's in every mode. One that has others is a
    conflict like any other, `replace` replaces them, and the version itself is
    not judged by policy again.
12. **Replication (amends 0045).** A target asks with `?properties=1`, and is
    sent the field always, `{}` for none. A target of an earlier release does
    not ask and is not sent what it would refuse; an earlier source ignores the
    question, and the target then keeps what it has.
13. **Search (amends 0075).** `GET /api/v1/search/assets?property=key=value`,
    up to five that must all match, exact and case-sensitive, alone or with the
    other filters. A partial GIN index (`jsonb_path_ops`) on each table answers
    it. Neither the presence of a key nor part of a value can be asked for:
    that index does not answer them.

    Measured on Postgres 16 with 500,000 versions, half of them with
    properties, and 1.2 million files; the indexes were 20 MB and 4 MB:

    | Property | Time |
    | --- | --- |
    | on one build | 0.2 ms |
    | two together | 0.5 ms |
    | on none | 0.1 ms |
    | on 5,000 versions (1 %) | 46 ms |
    | on 225,000 versions and 100,000 files | 0.8 s; 4.4 s through a group |

    The last reads the files' table in full, since it matches a good part of
    it. The search's limit of 10 seconds applies.

## Consequences

- Properties are not evidence. Anyone who can publish can write them, and
  nothing is signed.
- A change of properties is a change of the version for replication and for an
  incremental export: the record is sent again, without the bytes.
- A replication target upgraded after its source misses properties set in
  between, until the version changes again or the target is re-seeded. So does
  one that read a page from a node of the source not yet upgraded.

## Left out

OCI images; files of a version; proxies and groups; search for a key alone or
part of a value; properties in the search's answer; setting them in the publish
request; webhooks; retention or permissions by property; a command of the CLI.
