# 0137 A trash can for deleted hosted content

Date: 2026-12-25
Status: Accepted. Amends ADR 0038 and ADR 0040, which said there is no trash.

## Context

A delete in stowhouse was final. ADR 0038 said "There is no undo" and rejected a
trash prefix in the blob store. ADR 0040 said "Nothing is undoable" and rejected a
soft-delete, because every read path of every format would have to filter deleted
rows, garbage collection would have to count trash rows as references, and quotas
would have to decide whether the trash counts.

The cases that hurt are ordinary. An `npm unpublish` of the wrong version, a retention
block wider than meant, or a click in the UI removes the version that a lockfile in
production pins. The blobs are still in the store for `gc.sweep_delay`, but nothing
makes a row point at them again, and the row's metadata is gone. The recovery was a
point-in-time restore of the database, for one version. The owner of the project
asked for a trash can and for the rejection to go.

The three objections of ADR 0040 are answered here: the first by where the deleted
rows go, the other two by a decision each.

## Decision

1. **Deleted rows leave the live tables for a trash entry, in the delete's own
   transaction.** A delete of hosted content whose context carries a trash intent
   (`meta.WithTrash`) writes one row to `trash_entries` for each version, or file of
   no version, that it removes. The entry holds all that a restore writes: the
   version's row (metadata, deprecation, custom properties, publish time and
   publisher), its files (path, digests, size, content type, properties, time and
   publisher) and the npm dist-tags that named the version. No live table has a
   deleted row, so **no read path of any format knows of the trash**: an index, a
   packument, a listing, search and a group see a deleted version as they did
   before. A delete without the intent does what it always did.

2. **An entry is a blob reference.** `trash_blobs.digest` is a registered reference
   column (ADR 0038, `BlobRefColumns`), with its index and its guard trigger. A
   blob that only a trash entry names is not a candidate, and one that a restore or
   a purge released is collectable as any other, after `gc.sweep_delay`.
   - The delete keeps TX-1: the guard is the first statement of its transaction. It
     reads the digests of the files once before the transaction, the guard proves
     each by its existing reference, the `hosted_files` row, and holds its lock to
     the commit. A garbage collection decision therefore sees the file's row or the
     entry's, never neither. Files that changed in between fail the guard, nothing
     is deleted, and the delete reads again (five times at most).
   - The restore proves each digest by the entry's own row, locks the entry, writes
     the files as a publish does, and deletes the entry, in one transaction.

3. **Off by default, set for the installation and for a repository.**

   ```yaml
   trash:
     enabled: false        # every hosted repository that does not say otherwise
     retention: 14d        # 1h to 3650d
     purge_interval: 1h    # at least 1m
   repositories:
     - name: npm-internal
       trash: {enabled: true, retention: 30d}   # both optional
   ```

   The block is read from the file and applied on restart. A repository's block
   may be set at runtime as the rest of a repository is. Without either, nothing
   changes for an installation that upgrades.

4. **What is covered: hosted repositories of every format but oci**, that is npm,
   PyPI, generic, Maven, Go, Cargo, Helm, Terraform, Composer, Conan, NuGet, conda,
   RubyGems, apk, apt and rpm, and in them these deletes:

   | Delete | Cause in the entry |
   | --- | --- |
   | A client's own: `npm unpublish` of a version or a package, `DELETE` of a PyPI file, a generic file, a Maven artifact, and the delete or yank-by-delete request of each other format | `client` |
   | `DELETE /api/v1/hosted/{repo}/...` of a version or a file, `stowhouse artifact rm`, and the delete buttons of the UI | `admin` |
   | A retention delete of a version, a generic file or a Maven snapshot build, scheduled or by `stowhouse retention -delete` | `retention` |

   One entry is a version with the files deleted with it, or one file of no
   version. A package deleted whole makes an entry for each version. A delete that
   removes no file makes none.

5. **What is not covered, and behaves as before:**
   - **oci repositories.** An image is manifests, tags, blob links and referrers
     across repositories, with garbage of its own (ADR 0021). `trash.enabled: true`
     on one is refused at validation; the installation's switch skips them.
   - **Proxy caches.** They fill again from the upstream. `trash.enabled: true` on
     a proxy or a group is refused.
   - **Replication targets.** A target mirrors its source: what the source deletes
     is deleted there. Restore at the source. `trash.enabled: true` on a target
     is refused.
   - **Deletes that replication and a bundle import apply**, for the same reason.
   - **The source of a promotion with `move`.** The version is in the target.
   - **An overwrite** in a repository with `deployment: allow_redeploy`. It is a
     publish, not a delete; what it replaced is not kept.
   - **Deleting a repository**, which keeps its content (ADR 0018), and claims,
     dist-tag changes, deprecations, attestations, SBOMs, build records, releases
     and users: none of them is content that these deletes remove.

6. **Retention of the trash.** An entry expires `retention` after the delete. The
   time is fixed when the entry is made, so a later change of the setting affects
   later deletes only, and nobody shortens what was promised by editing a file. The
   job `trash-purge` deletes expired entries, on one replica at a time (cluster
   lock `trash-purge`), every `purge_interval`. It runs whether or not the trash is
   on, because entries outlive the setting and the repository. It is listed with
   the other background jobs and can be started by hand.

7. **The trash counts toward no quota and no usage figure.** Usage is what the
   repository serves (ADR 0044), and a delete must free quota at once: a team at
   its limit deletes to publish. The cost is visible elsewhere: the entries and
   bytes of each repository in the API, the UI and the metrics. The bytes are an
   upper bound, since an entry's blob may still be referenced by live content.
   The longest retention is 3650d so that no setting keeps blobs for ever by a
   typing error.

8. **Publishing while a copy is in the trash is allowed.** The trash reserves
   nothing: a version number or path is free once deleted, as it was before, and
   the deployment policy judges the publish against live content only. Several
   entries may have the same coordinates.

9. **A restore replaces nothing.**
   - If the file's path, or the version's number, is live again with other content,
     the restore fails with 409 `exists` and the entry stays. Delete the newer one
     first, or purge the entry.
   - Files deleted out of a version that still exists go back into it, if it is
     the same version (same publish time and publisher). A version of that number
     published since is another version.
   - A dist-tag is set again only if the package has no tag of that name. A tag
     that exists is left, and the answer lists it in `skipped_dist_tags`.
   - **The deployment policy is not asked.** It governs what clients publish, and
     an administrator's delete does not ask it either. With `disable_redeploy` a
     restore cannot overwrite, by the rule above.
   - The content comes back as it was published: same bytes, digests, publish time
     and publisher. Lockfiles and checksums stay valid.
   - A name restored into a repository is claimed again (ADR 0032).

10. **A restore counts against the quota**, of the repository and the namespace.
    Over it, the restore fails with 409 and the entry stays.

11. **Policy judges restored content as it judges content that was never
    deleted.** A restore deletes the cached decisions of what it restores, so the
    rules that judge a download (`osv-malicious`, `min-age` and the others that
    apply to reads), as they are now, decide at the next request. A version that
    became known as malicious while in the trash is restored and then refused. The
    rules that judge a publish only (`provenance`, `signature`) are not asked
    again: the content was admitted when it was published, and a rule added since
    does not judge the versions that stayed either. A restore that ran them would
    make the trash stricter than not deleting.

12. **Retention after a restore.** The restored version counts as arrived at the
    restore (the `imported_at` of ADR 0040), so `retention.min_age`, `older_than` and
    `unused_for` count from then, and the next retention run does not delete what was
    restored an hour ago. `keep_last` ranks by publish time as before; a block that
    deleted the version for that reason deletes it again once `min_age` has passed.
    Protect it, or change the block.

13. **Replication and bundles.** The trash tables are in no bundle and no feed. The
    delete is in the change feed as before, so a target deletes too. The restore is in
    the feed as a publish, so the target gets the version again, and webhooks say
    `package.published`. Each site has its own trash, and a target has none.

14. **Admin API**, additive (ADR 0046):

    | Request | Answer |
    | --- | --- |
    | `GET /api/v1/trash?repo=&package=&deleted_by=&cause=&since=&until=&before=&limit=` | Entries newest first, and what each repository holds |
    | `GET /api/v1/trash/{repo}/{id}` | One entry with its files and dist-tags |
    | `POST /api/v1/trash/{repo}/{id}/restore` | The entry restored; 409 `exists`, 409 over quota |
    | `DELETE /api/v1/trash/{repo}/{id}` | The entry purged |
    | `DELETE /api/v1/trash/{repo}` | The repository's trash emptied |

    **Rights are those of the delete** (`ActionDeleteContent`): an administrator, or
    a user who is maintainer of the repository, for that repository. The list
    without `repo` is for administrators. Viewers, publishers and repository tokens
    are refused. A client that could delete cannot restore or purge with its
    repository token: the trash is the administrator's safety net against a
    client's mistake, and purging is a second delete that the client must not have.

15. **Audit and metrics.** `trash_move` beside the delete's own event, `trash_restore`
    and `trash_purge` (with the reason `expired`, `manual` or `emptied`), each with
    the entry, its files and bytes. `stowhouse_trash_entries` and
    `stowhouse_trash_bytes` by repository, `stowhouse_trash_moved_total` by cause,
    `stowhouse_trash_restored_total`, `stowhouse_trash_purged_total` by reason.

16. **UI and CLI.** `/ui/trash` lists and filters entries, restores, and purges or
    empties after a confirmation page; the delete confirmations say whether the
    delete goes to the trash and for how long. `stowhouse trash ls | show | restore |
    purge | empty` are the API requests.

17. **Upgrade.** Migration 0069 adds two tables. A replica of the previous release
    writes no entries, and its garbage collection, which does not know the new
    reference column, deletes nothing while the migration is applied (ADR 0038,
    E-2). Turn the trash on once every replica runs this release.

## What was deliberately not built

- **A trash for oci**, proxies and replication targets (decision 5).
- **Keeping what an overwrite replaced.** It needs versions of a path, which is
  another feature.
- **Restore to another repository, or under another name.**
- **Restoring a whole package or a retention run in one request.** The list filters
  by package and by cause, and a script restores each entry.
- **A size limit of the trash**, or purging oldest first under pressure. Retention
  is the only limit; the metrics show the size.
- **Counting the trash in a quota** as an option.
- **Restore by repository tokens**, or a scope of its own.
- **Carrying the trash in bundles or replication.**
- **Search inside the trash**, and download from it. Restore, then read.

## Alternatives

- **A deleted flag on the live rows** (the soft-delete ADR 0040 rejected). Still
  rejected, for its reason: every read path of sixteen formats would filter, and one
  that forgets serves deleted content.
- **A trash prefix in the blob store** (rejected by ADR 0038). It copies bytes and
  restores no rows.
- **Relying on `gc.sweep_delay`.** The blobs are there, the rows are not.
- **An intent as a parameter of every delete method.** The context reaches the three
  callers' paths through one decorator of the hosted store and changes no signature
  that sixteen handlers call. An intent that is invalid fails the delete; it never
  deletes without the trash that was asked for.
- **Purging by the garbage collector.** Its run may be off, a dry run or braked.

## Consequences

- With the trash on, deleting frees quota at once and storage only after the entry's
  retention and then `gc.sweep_delay`. An operator who deletes to free disk space
  purges, or empties the repository's trash.
- **Deleting to remove something for good needs a purge.** Content that must go
  (a leaked secret, a legal request) is still restorable, and its blob readable in
  the store, until the entry is purged and the blob collected.
- A delete with the trash on reads the files once more and writes an entry: one more
  query and one row for each version.
- A repository's entries outlive it. They are listed, purged and expire; a restore
  needs the repository back.
- A database restored to a point in time restores its trash with it, and the rules
  of ADR 0038 for that apply unchanged.

| Predicate | Test |
|---|---|
| A delete with the intent keeps version, files, properties and dist-tags, and a restore puts back the same; without the intent nothing is kept; an invalid intent deletes nothing | `meta.TestPostgresTrash`, `meta_test.TestInMemoryTrash` (version round trip, no intent, invalid intent, file of no version, files of one version, package) |
| A blob that only an entry references is no candidate and is not swept, also with the delete fence set; after a purge it is collectable; a restore under a pending delete of the blob is safe | the same, `GCKeepsTrashedBlob` and `GCFenceAndRestore`; `trash_blobs.digest` in the guard conformance and static tests of ADR 0038 |
| Concurrent delete, restore and purge leave one outcome | the same, `Concurrent` |
| A republished version or path makes the restore a conflict; a dist-tag is not moved; the quota is enforced | the same, `RepublishedConflict`, `DistTagNotMoved`, `Quota` |
| Retention deletes go to the trash, and a restored version is aged from the restore | the same, `RetentionDeletes`, `RestoreDatesRetention`; `retention.TestRetentionDeletesGoToTrash`, `retention.TestRetentionTrashOff` |
| The settings, their limits, and the refusal on oci, proxies and replication targets | `config.TestParseTrash`, `config.TestTrashValidation` |
| Which deletes carry the intent, expiry, purge job, audit events | `trash.TestEnabled`, `trash.TestHostedStore`, `trash.TestRestorePurgeEmpty`, `trash.TestPurgeOnce` |
| The API, its conflicts, and that viewers, publishers, repository tokens and other repositories' maintainers are refused | `api.TestTrashAPI`, `api.TestTrashAPIConflictsAndPurge`, `api.TestTrashAPIOffAndRefusals`, the role walks of `api` and `ui` |
| The page, its confirmations and refusals | `ui.TestTrashPage`, `ui.TestTrashPageRefusals`, `ui.TestTrashOffPages` |
| Every hosted format but oci: delete, restore, and the repository is as before | `server.TestTrashEveryHostedFormat` |
| A real npm: publish, unpublish, install fails, restore, install works; purge is final | `e2e.TestTrashNPM` |
| The commands | `main.TestTrashCommands` |
