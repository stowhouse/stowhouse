# 0104 PyPI's JSON API, and the list of all projects on a proxy

Date: 2026-12-24
Status: Accepted. Issue #386. Amends the choice recorded in
`internal/format/pypi/pypi.go`, to serve neither.

## Context

stowhouse served PyPI's simple API only. PyPI has a second one,
`/pypi/<name>/json` and `/pypi/<name>/<version>/json`, that some tools read.
What they request, from their source in December 2026:

| Client | Requests | Can be pointed elsewhere |
| --- | --- | --- |
| pip-audit 2.10.1 | `https://pypi.org/pypi/<name>/<version>/json`, for `vulnerabilities` | no |
| Poetry 2.5.3 | `/simple/<name>/` and `/pypi/<name>/<version>/json` of its built-in PyPI source | no; a configured source uses the simple API |
| Safety 3.8.1 | `https://pypi.org/pypi/<name>/<version>/json`, for hashes when it rewrites requirements | no |
| Renovate | `<registry URL>/<name>/json`, then the simple API; a URL ending in `/simple/` uses the simple API at once | yes |
| Dependabot | for an index `…/simple/`: `…/pypi/<name>/json` and `…/pypi/<name>/<version>/json`, for links and maintainers | yes, by the index |
| uv, pip | nothing | |

So the path has to be `/pypi/` beside `/simple/`, as on pypi.org, Nexus and
Artifactory, and a client whose host is fixed needs a DNS name or a reverse
proxy in front.

The simple API's `/simple/`, the list of all projects, was a 404 on a proxy.
PyPI's had 976,463 names in 48 MB on 2026-12-24.

## Decision

### The document

1. **It is built, not passed on.** Versions and files come from the cached
   simple page and the evaluation the simple API uses. The two cannot disagree:
   a version, or a single file, that one hides the other hides.
   Rewriting PyPI's project document instead would mean a second multi-megabyte
   document per project that is refreshed at another time than the first.
2. **`info` is of the newest version served**: not yanked before yanked, final
   before prerelease, then PEP 440 order, as PyPI chooses its own. Never of a
   refused one, whose description could advertise it.
3. **Only the version described is asked of the upstream**, at
   `/pypi/<name>/<version>/json`: the document a licence rule already reads,
   under the same cache key, now bounded at 16 MiB. It gives `info`,
   `ownership` and `vulnerabilities`. A refused version is never asked about.
4. **A refused version is a 403** with the rule and the reason, as its download
   is, and so is a project whose every version is refused. An unknown one is
   404. pip-audit skips a 404 and stops at a 403; a refused version in an
   audited environment should not be skipped silently.
5. **Known members only, typed.** Anything else in the upstream's document is
   dropped, so a member added later cannot carry a refused version or an
   upstream URL past the filter. File URLs are stowhouse's; the project's own
   links in `info` stay as they are.
6. **What the simple API does not say is not made up.** `digests` has the
   page's hashes, `md5_digest` is null, `downloads` -1, `comment_text` empty;
   the package type and Python tag are read from the file name. A release
   without files, which PyPI lists as empty, is left out. `yanked`, upload
   times and `requires_python` are the page's.
7. Any spelling of a name or version is accepted without a redirect. The type
   is `application/json` whatever `Accept` says. The ETag is a hash of the
   rendered document, which is rendered twice rather than held.

### Vulnerabilities

8. **The upstream's advisories are passed on** for the version described. A
   list that cannot be read is a 502: it must not look like none.
9. **`fixed_in` leaves out versions that policy refuses**, since no refused
   version may show. These versions are judged without an audit entry: nobody
   asked for them. The cost is that an advisory whose fix is too young reads as
   one without a fix.
10. **No member, rather than an empty list, where nobody was asked**: hosted
    packages and upstreams without a JSON API. stowhouse's own OSV records are
    not turned into this format; they have their own report (ADR 0072).

### An upstream without a JSON API

11. **It is answered from the simple API**, not refused: 404, 410, 400, 405,
    406, 501, or an answer that is not this version's document (indexes that
    answer every path with a page). `info` is then read from the core metadata
    (PEP 658) of one served file, a wheel's if there is one, fetched and cached
    as a client's request for it is, and only if policy allows that download.
    Without it `info` has the name, version and `requires_python`.
12. **A failing upstream is an error**, never a reason for 11: a timeout, 5xx,
    401 or 403 would otherwise drop vulnerabilities and dependencies silently.

### Hosted repositories and groups

13. **A hosted release is described by what it was uploaded with.** No
    `last_serial`, and no pypi.org links.
14. **A group takes a name from the members the simple API takes it from** and
    shows the merged page's files. The member whose file of the described
    version comes first describes it. A version an earlier member refuses gets
    that member's refusal, also when a later member has it.

### The list of all projects of a proxy

15. **Off by default**, `pypi: {project_list: true}` turns it on. No installer
    asks for it and one client polling it costs 48 MB per `metadata_ttl`. The
    404 names the setting.
16. **Filtered by what the name alone decides**: `upstream.include` and
    `exclude`, and enforcing `dependency-confusion` rules (internal names,
    claims where the rule reads them, look-alikes held or denied). It leaves
    out just what a request for the project would refuse for its name. What
    other rules say of versions would take a million pages.
17. **Streamed**: the cached document is read, judged and written a thousand
    names at a time. At most 256 MiB is read from the upstream. Nothing is sent
    until 64 KiB are ready, so an upstream that answers something else is a
    502; one that breaks off later breaks the response off, never ends it well.
    No ETag, which would take a second pass.
18. **A group leaves it out** and lists its hosted members' projects, as
    before: a merge holds every member's answer in memory.
19. An upstream without a list, or with an HTML one only, gets a 404 or a 502
    that says so.

## Consequences

- Against pypi.org, the list took 3 s to a client, with a peak of 85 MB for the
  whole process.
- A first request for a project's document costs one more upstream request than
  its simple page.
- The document of a version that PyPI has and the page lacks files for is a 404
  here and a 200 there.
- The previous release refuses a configuration file with a `pypi` block.

## Left out

The XML-RPC API; `/pypi/<name>/` pages and `/rss`; OSV records as
`vulnerabilities`; the description in the fallback of 11; `last_serial` of a
group; per-version filtering of the project list; an HTML-only upstream list;
a field for `project_list` in the web form, which keeps the value on an edit.
