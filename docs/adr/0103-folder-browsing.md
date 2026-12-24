# 0103 Browsing hosted repositories by folder

Date: 2026-12-24
Status: Accepted. Issue #384. Amends 0015.

## Context

The Files tab of a hosted repository was one list of every path, with a filter
by prefix. In a repository of some size nobody finds a file that way without
knowing its path. A generic repository lists folders on its own URL (ADR 0018),
but as JSON for scripts, and it reads every file below a folder to do so, up to
100 000.

## Decision

### What is shown

1. **The Files tab opens at the root folder**, for every hosted format but OCI:
   the path as links, then the level's folders, with how many files are below
   each, and its files, with size, date, digest, the version they belong to and
   a download link. The list of all files stays, for a prefix. A URL with
   `prefix` or `after` and without `dir` still opens it, so bookmarks work.
2. **OCI repositories do not take part.** They hold images by name, tag and
   digest; layers have no path. The tab says so and the API answers 400, rather
   than showing an empty repository.
3. **The same listing is in the API**: `GET /api/v1/hosted/{repo}/tree` with
   `path`, `after` and `limit`. It is a route of its own because `/files` answers
   files, and an added kind of entry would break its readers (ADR 0046).
4. **A folder exists while a file is below it.** One without is a 404, as is the
   path of a file.

### How a level is read

5. **By skipping through the primary key** `(repo, path)`, whose order is that
   of bytes. A recursive query takes the first path at or after a bound. If it
   is a file of the level, the next bound is just after it; if it is below a
   folder `dir/`, the next bound is `dir0`, `0` being the byte after `/`. So a
   level costs one index descent for each entry, whatever is below. No
   migration, no table of folders to keep right on every publish and delete.
6. **Files are counted up to 1000**, then "over 1000". The count is the only
   part that depends on what is below a folder, and this bounds it.
7. **Bitmap and sequential scans are off for the query's transaction.** With a
   generic plan, Postgres does not know that a folder is large and would
   collect all of it before the limit of the count ends the scan.
8. **Files and folders come in one order, by path**, and a page continues after
   the last path, which for a folder ends in `/` and skips what is below it.
   Folders first would be the custom, but in a folder of 50 000 files finding
   the next folder means reading them all, or an index for it.

Measured with Postgres 16 on 1.1 million files, one million of them in the
repository, with a generic plan (`EXPLAIN ANALYZE`, ms). "Fresh" is before the
first vacuum, when each counted file is also read from the table:

| Level | 50 entries, fresh | 50, vacuumed | 500, fresh | 500, vacuumed |
| --- | --- | --- | --- | --- |
| root, 5 entries | 21 | 1.6 | | |
| 3000 folders of 100 files | 15 | 8 | 59 | 21 |
| 50 000 files | 1.0 | 1.0 | 8 | 7 |
| 50 000 folders of one file | 1.1 | 1.2 | 14 | 6 |
| 500 folders of 1200 files | 116 | 21 | 461 | 168 |

The last row is the worst case: every count runs to its limit. Without counts
it takes 2 and 12 ms. Grouping all paths by their first segment took 101 ms for
the 3000 folders and 213 ms for the root, and grows with the repository.

### Who sees which names

9. **Who may read the repository's content in the UI and API sees all folders.**
   Roles are given for whole repositories (ADR 0063), and a token with the
   `viewer` or `admin` scope cannot have `paths` (ADR 0020), so there is no
   reader here from whom a part would have to be hidden.
10. **A token limited to `paths` gets a 403 here**, as from the rest of the
    admin API. It has the listing at the repository's own URL, which checks each
    file and shows a folder only when a file in it may be read. That one stays
    as it is: a check for each file cannot skip files.

### Links and odd names

11. **The folder is a query parameter.** In a URL's path, browsers and proxies
    resolve `..`, merge `//` and decode `%2F`; here these are names like any
    other. An empty name shows as "(no name)". A path is at most 4096 bytes.
12. **The download link is the repository's own URL**, the one clients use, so
    policy, permissions and the download count apply as for them. It takes a
    token or password, not the UI's session, and the browser asks; the page
    says so unless the repository is read anonymously. Taking the session
    there would make the cookie a credential for package clients' routes; a
    download route in the UI would be a second way to a file, which has to
    repeat policy, permissions and counting. A path with an empty, `.` or
    `..` segment has no link, because a browser would ask for another path.

## Consequences

- A folder can change between two pages, as in the other lists: an entry added
  before the last one seen is missed.
- Deleting a file leads back to the root, not to its folder.
- Cached files of proxies are not browsed; their paths are those of upstream
  packages, which the package pages show.
