# 0091 Asking policy without downloading

Date: 2026-12-23
Status: Accepted. Issue #372.

## Context

A developer learns what policy refuses when an install fails, or finds a
version missing from a listing. Nothing answers "would this lockfile
install?" or "why is this version refused?" beforehand: `explain` exists for
garbage collection and retention only. A tool that computed the answer on its
own would be wrong wherever it differed from the code that serves a download,
and that code is spread out: each format gathers other facts, a group asks its
members in an order of its own, and approvals, `on_error`, dry run and the
decision cache all take part.

## Decision

### The answer is the download's

1. **`POST /api/v1/policy/evaluate` runs the repository's own handler**, in
   process, with a `HEAD` request for the file an install downloads: npm's
   tarball, a wheel, a module's zip, a crate, a jar (or the
   POM of a version without one), a chart, an image's manifest, a package
   file. The request passes the same authorization, the same upstream
   patterns, the same fact gathering and the same engine at the same stage,
   and in a group the same members in the same order. There is no second
   implementation of any of them.
2. **The request is an inquiry**: its context carries a marker (package
   `internal/inquiry`) that the components a request passes through honour.
   Under one the engine writes no decision, starts no first-seen clock and
   holds no name; the audit recorder, the metrics of what clients do, the last
   use and the download counts are not told; the upstream client opens no
   content. What the engines conclude, and which facts they could not get, is
   reported to the inquiry, and that is the answer.
3. **Not the engine's batch path**, which the issue proposed. It serves
   listings. Rules that need the artifact's own facts (licences of PyPI and
   Cargo, signatures, provenance, a file's upload time) only hint there, so a
   version it lets through can be refused at download. It would also need the
   facts gathered by code of its own per format.
4. **Every rule is shown**, also when the verdict comes from the decision
   cache: what it concludes, whether that is enforced, the approval that
   overrides it (ADR 0052), dry run marked as such (ADR 0013), and when it
   changes by itself. A cached decision stays the verdict, since a download
   gets it too. The reason of a refusal is word for word the client's.
5. **A PyPI release is several files**, each judged by its own digest and
   upload time. Each file of the release is asked about. The release is
   `allowed` when one is, because an installer picks among those left, and
   the files are listed when they differ. A Terraform provider is judged by its
   zip for linux_amd64, or for the first of the other common platforms that it has:
   the platforms of a version differ in their digest alone.

   What is served without a version being judged is never `allowed`: an apt or
   rpm path that is an index, or another version's file, is `not_found`, and
   anything else `unknown`. A repository without rules does judge, by none, and
   allows.

### What is not known is said

6. **By default no upstream is asked.** Otherwise a token that may read could
   have the server fetch thousands of documents with one request. Metadata in
   the cache is used at any age and marked `stale`; what is not there makes
   the outcome `unknown`, naming what is missing.
7. **`"fetch": true` lets metadata be fetched**, and cached as for an install,
   for 100 versions at most. It takes no further right: whoever may read can
   already cause each of these fetches with a `GET`.
8. **Content is never fetched to answer.** A crate's licence is in the crate,
   so it is `unknown` until somebody downloads it.
9. **`unknown` is an outcome, not a guess.** `on_error` is not applied to a
   fact that was merely not asked for: a fail-open rule would call the version
   allowed, a fail-closed one refused, and either could be wrong. A missing
   fact that cannot change the verdict (a dry-run rule's, an approved one's,
   or any when another rule refuses) does not make it unknown.

### Who may ask, and how much

10. **The credentials repositories take**, as for promotion (ADR 0035), with
    `read` on the repository, so that a CI job asks with the token it installs
    with. No session cookie, since nothing in the web UI asks, and nothing
    anonymous, also where reading is: a question costs more than the read it is
    about.
11. **Nothing is told that a download would not tell.** Access is checked
    before the repository is looked up, so a missing one and an unreadable one
    answer alike (403). Within one, the handler applies a token's paths where
    it applies them to a pull. A group's answer does not name the member. The
    reasons of rules that do not refuse are not shown to clients today, so a
    token limited to some repositories gets them with the names of others
    removed (as in ADR 0063). It learns that an approval overrides a rule, not
    which. An answer of `forbidden` is not counted or logged as a refused
    request.
12. **Bounds**, all constants until someone needs a setting: 1000 versions a
    request, 100 with `fetch`, a body of 1 MiB; 4 versions at once in a
    request; 60 seconds a request, after which what is left is `unknown`; 4
    requests at once on a replica, 3 of them of one principal so that none
    keeps the others out, and `503` with `Retry-After` for one more.
13. **The request is logged, not audited.** The audit log records what was
    served, refused and changed (ADR 0077), and refusals in it feed webhooks
    and the held-names review. A question is none of these. Each request leaves
    one log line with the principal, the repository and the counts.

### The command

14. **`stowhouse policy explain` is a client of the API**, unlike the other
    `explain`s, which open the database: a developer and a CI job have neither
    the configuration nor access to it. The token comes from a variable or a
    file, never from an argument, is not sent on across a redirect, and goes
    over plain http to another machine only with `-allow-plain-http`, as for
    `migrate`.
15. **Lockfiles are read on the client**, so the server parses none: npm's
    `package-lock.json` (2 and 3), `pnpm-lock.yaml` (6 and 9), `uv.lock`,
    `poetry.lock`, `requirements.txt`, `go.sum` and `Cargo.lock`, and
    `composer.lock` since ADR 0102 and `conan.lock` since ADR 0110. A lockfile
    is as trustworthy as whoever opened the pull request: the readers bound
    size, nesting and the number of packages, and fail on what they do not
    follow. They need no new dependency; the TOML reader of the cargo format
    became `internal/toml`.
16. **What is not asked about is listed as skipped**: git, URL, file and
    workspace dependencies, and packages of a registry other than the public
    one, the server or a `-registry`. So is an npm package whose URL at such
    a registry is not the archive of its name and version, since that is not
    what would be judged. Skipping does not change the exit status, unless it
    leaves nothing of a lockfile to ask: that is no "all allowed", and is 5.
17. **Exit status**: 0 all allowed, 4 one refused, 5 none refused and one
    unknown (or everything skipped), 1 an error or a version that is not found, 2 usage. 3 stays "the
    lock is held" of the other commands. `-allow-unknown` makes 5 a 0.

## Where the answer can differ from a later download

- Time passes: a rule, an approval, an advisory, a tag or an age changes, or
  a stale document is refreshed. This is why `stale` and `valid_until` exist.
- `allowed` is about policy. Whether the upstream still has the content, and
  whether it matches its checksum or signature index, shows only when it is
  fetched. For a Go module under rules that need no fact, not even the
  version's existence is checked.
- A minimum age that counts from first sight (Go, OCI, Helm, apt, conda) is
  computed as if the version were first seen now, and the question does not
  start that clock. Only a download does. An image asked about by digest has
  its manifest cached as a document for that reason, not as the artifact a pull
  indexes.
- An OCI image is judged by the manifest its tag or digest names. A client
  then asks for the manifest of its platform, which is judged on its own.

## Consequences

- A new side effect in the path of a request has to ask `inquiry.Active`. The
  test that compares the store, the audit log and the metrics before and after
  is what notices one that does not.
- `meta.FirstSeen` gained `PeekFirstSeen`. There is no migration.
- The command is a convenience, not a gate: a lockfile can name another
  registry, whose packages are then skipped. What enforces policy is that
  installs go through stowhouse.

## Left out

yarn.lock (two formats), Maven and Gradle dependency lists (their coordinates
can be passed on stdin), npm 6 lockfiles, Pipfile.lock and pdm.lock, a UI
page, a scan of installed trees, and generic repositories, whose files have no
version for policy to judge.

## Amendment: the nearest version, and lockfiles in tool calls (2026-12-24)

ADR 0133 adds `POST /api/v1/policy/nearest`, which evaluates the versions around a
refused one under the rules and limits of this ADR. Its MCP server also reads a
lockfile of at most 1 MiB that a tool call holds, with the readers of point 15.
