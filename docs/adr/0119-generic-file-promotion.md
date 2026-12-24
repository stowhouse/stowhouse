# 0119 Copying and moving generic files between repositories

Date: 2026-12-24
Status: Accepted (issue #401). Extends ADR 0035 (promotion), whose engine,
rights, log and events it uses. Amends 0106 (item 3) and 0112 (items 13
and 17).

## Context

Promotion copies or moves a version. A generic file has none, so it was
refused, and a pipeline that keeps installers or archives in a staging
repository had to download and upload them again: the bytes cross the network
twice, the upload time and properties are lost, and nothing records where the
file came from.

## Decision

### The request

1. **`POST /api/v1/promotions/files`** with `from`, `to`, `path` and
   optionally `to_path` and `move`. It is a route of its own because its answer
   is a list, a folder may be done in part, and `package` and `version` would
   have to become optional. Behind it is the same service. The older route
   refuses a generic repository as before, and names this one.
2. **A path with `/` at its end is a folder**: every file below it. The root is
   not a folder here: it is most likely a script whose variable is empty.
3. **`to_path` is a new path, and with `/` at its end a folder to go into**;
   `/` alone is the root. Without it, paths stay. A folder needs a folder, and
   its files keep their paths below it.
4. **Between two hosted generic repositories only.** Not within one: the
   promotions log, its audit events and the quota are about two repositories,
   and a rename inside one is another feature. Not out of a proxy's cache, which holds
   files without the time and rules that a version's promotion relies on.

### One file

5. **One transaction** copies the row, deletes the source's for a move, and
   writes the log. The bytes are not touched: both rows name the same blob. The
   transaction takes the garbage collector's guard for that blob, locks both
   rows, always in the same order, and checks that the source is still the file
   that was judged (else 409). So a file is in the source or in the target at
   every moment, whatever crashes.
6. **The rights are promotion's**: `read` on the source path, `write` on the
   target path and, to move, `delete` on the source path.
7. **The target's rules judge the target path**, at the promote and then at the
   publish stage, with the file's digest and upload time. So `min-age` counts
   from the upload into the source, and `packages: ["drafts/**"]` (0113) is
   about where the file goes. Approvals do not apply, as to no promotion. In
   dry-run the findings are reported.
8. **What the target holds decides.** The same bytes are `unchanged`: the row,
   its time and its properties stay, and nothing is logged; a move then only
   removes the source's, and is logged. Other bytes are 409, or replaced with
   `allow_redeploy`. A `read_only` target takes promotions, a `read_only`
   source gives nothing up, a replica takes none.
9. **The copy keeps** upload time, uploader, type, checksums and properties. It
   claims its path as an upload does, counts in the target's quotas, and starts
   without downloads; a move drops the source's count with its row.

### A folder

10. **Checked whole, then written file by file**, as a build is (0112, items 15
    and 16). First every right, then for every file the rules and what the target
    holds. If one fails, nothing is promoted, and the answer names each
    that failed, up to 100. Then one file after another, each judged again, until
    one fails: those before it stay. Repeating the request does the rest, for a
    copy because what is there is `unchanged`, for a move because what was moved
    is gone from the source.
11. **A folder with a file the caller may not read is 403**, without the file's
    name; one of which they may read nothing is 404. A folder is never copied
    with holes. Files added while it is copied are not part of it.
12. **Bounds**: 10,000 files, as for a folder's archive and deletion, and five
    minutes, after which it stops between two files with a 503. A client that
    goes away stops it there too.

### The rest of the server

13. **One log.** A file's row in the promotions log has its target path as
    `package`, an empty `version`, and `source_path` where that differs. Who may
    not read both paths does not see it. No migration: `source_path` is in the
    row's list of files.
14. **Audit events** are `promote` in both repositories, each with its own path,
    and `promote_refuse` in the target. **Webhooks** get one
    `package.promoted` for each file, with `source_path`.
15. **Retention** counts a promoted file's age from its last promotion into the
    repository, as for a version. Else an old file would be deleted the
    night after it was promoted. `protect.promoted` stays for versions: it is on
    by default, and would keep every promoted file for ever.
16. **Replication and bundles** carry the files. The log's rows of files stay
    behind, since those rows travel with a version.
17. **A build's generic files are promoted with it**, to the same path, while
    they are what the build recorded. A generic repository may still be in `skip`.
18. **`stowhouse artifact promote -files`** and a form in the UI. `-files` is
    needed because `PACKAGE@VERSION` is also a valid path.

## Alternatives

- **One transaction for a folder.** It would hold the locks and the quota
  counters of up to 10,000 files while rules are judged, and a rollback cannot
  take back what a client downloaded meanwhile (0112).
- **A job in the background.** It needs a table, a status route and
  a way to cancel; the bounds make it unnecessary for now.
- **Patterns.** A folder is what builds make, and a pattern that matches too
  much would move it. `artifact ls` with a loop is left.

## Consequences

- An older replica answers the new route with 404 or 405, lists a file's
  promotion with an empty version, and its retention counts a promoted file's
  age from the upload.
- Rules that need a version or an advisory database, such as `osv-malicious`,
  still cannot be used on generic repositories.
- Copying within one repository, a dry run and moving OCI images are not built.
