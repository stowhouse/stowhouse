# 0106 A command line client for files: `stowhouse artifact`

Date: 2026-12-24
Status: Accepted. Issue #388. Builds on 0018, 0035, 0075, 0091, 0094, 0095, 0103.

## Context

A pipeline that stores build output in a generic repository did it with curl:
one call for each file, a checksum by hand, a loop for a tree, and an own way
of retrying, of checking what came back and of deleting a folder. Other
artifact servers ship a client for that (such as `jf rt`). The server
already has everything such a client needs.

## Decision

`stowhouse artifact put|get|ls|rm|search|promote`, in the binary that is there,
made of `internal/client`. It uses routes that exist, and needs no server
configuration, no database and no migration.

### Which repositories

1. **`put` and `rm` write to generic repositories**, hosted ones and groups
   with a `writable_member`. For any other format they refuse and name what
   publishes there (when the token may know the format, else examples). A
   package is more than its file: npm has a manifest, Maven its metadata and
   checksums, and an upload that does half of it is worse than none.
2. **`get` and `ls` read every hosted repository but OCI ones**, whose content
   has no paths. A generic one is asked at its own URL, so a token that may read
   part of it sees that part. The others are listed by the admin API, which
   takes the `viewer` scope and `ui.enabled`; the client says so when it is
   refused. What a proxy caches is not listed, but a path spelled out is
   downloaded from any repository.
3. **`search` is the file search (0075)** and takes `viewer` as well.
   **`promote` is `POST /api/v1/promotions` (0035)**, with a token that reads
   the source and writes the target. Generic files have no versions and are not
   promoted (since [0119](0119-generic-file-promotion.md) `promote -files` does, by path).
4. **The kind of a repository is found out with the token at hand.** The route
   of the latest version (0094) answers 400 for the formats that have none, and
   a generic group lists its root. So `put` and `rm` need `read` as well.

### Naming files

5. **A spec is `REPO/PATH`**, `REPO/FOLDER/` for everything below a folder, or
   a pattern: `*` and `?` within a segment, `**` as a whole segment for any
   number of them, as in the configuration's path patterns. Nothing else is
   special; `[` is a letter. Case counts. A repository's name takes no wildcard
   and stands never alone where files are meant: `REPO/**` says it.
6. **An empty segment, `.` and `..` are refused**, not cleaned up.
   `rm "files/$DIR/**"` with `DIR` unset is an error and not the whole
   repository.
7. **The folder before the first wildcard is asked for; the pattern is matched
   here.** The admin API also gets the literal start of the name as its prefix;
   a generic repository is read folder by folder, and folders no match can be in
   are left out. A folder the server lists only in part (over 100 000 files) is
   an error, never a part taken for the whole.
8. **What a match is called at the other end is its path below that folder**,
   for `put` and `get` alike. A directory given to `put` keeps its name;
   with a `/` at its end only what is in it goes. Two files that would get one
   name are refused.
9. **No spec file.** `jf` has JSON files of patterns and targets. Several sources or
   specs in one command do what the issue asks for, and a second language to
   learn, document and keep stable does not earn its keep. `-json` is for the
   scripts that need more.

### Credentials

10. **The token comes from an environment variable** (`STOWHOUSE_TOKEN`, or
    `-token-env`), a file or stdin (`-token-file`), as in `policy explain`. There
    is no flag for it: arguments show in the process list. No message repeats
    it. Without one, the server is asked anonymously; a variable or file that
    is named and empty is an error.
11. **It goes to the URL's scheme, host and port only.** A `GET` follows a
    redirect within them. Any other redirect is an error that names the origin
    it leads to and not its query, which may be a signature. stowhouse serves
    blobs itself, so none is needed.
12. **Plain http to another machine is refused with a token** unless
    `-allow-plain-http` is given, as in `migrate` (0074).

### Integrity

13. **`put` hashes first and sends `X-Checksum-Sha256`**, so the server checks
    what it stores, and wants the same digest in the answer. The plan is
    complete before the first byte is sent: a source that is missing, cannot be
    a path of the server's, or is a link out of its directory stops everything.
    A 409 for a file that is there with the same digest is `unchanged`, so a
    command can be run again, and so an upload whose answer was lost can.
14. **`get` checks against the digest the server states**, in the listing or
    the answer's headers, and refuses a file that has none. It writes to
    `.stowhouse-<random>.part` beside the target, syncs, and only then gives it
    its name. A file that is there with the right digest is not downloaded; one
    with another is an error without `-overwrite`, also when it appears
    meanwhile (a hard link does not replace, a rename does).

### Paths on this machine

15. **Names come from the server, which is not trusted with the disk.** Each is
    checked as a relative path of plain segments, with no backslash or control
    character, and on Windows no drive, stream, device name or name that loses
    its end. Everything is opened through `os.Root`, so a symbolic link in the
    target directory leads nowhere outside.
16. **Two names that are one to the file system are found by the file itself**:
    before a file is written, what is there under its name is compared
    (`os.SameFile`) with what this run wrote. That covers case, accents and
    linked directories without a table of what each file system folds, and
    holds with `-overwrite`.
17. **Control characters are replaced in all output**, as elsewhere in the CLI;
    `-json` escapes them.

### Deleting

18. **`rm` takes a pattern or a folder only with `-recursive`**, and `-dry-run`
    prints what would go. Everything is listed before anything is deleted, and
    each file is deleted by its own path, so what is reported is what was
    deleted, and a file added meanwhile stays. Flags count wherever they stand:
    `rm SPEC -dry-run` deletes nothing.

### Transfer

19. **Four files at a time**, `-parallel` up to 32. The work is by file; one
    large file is not split.
20. **Only what may be repeated is**: reading, `PUT` with a digest, `DELETE`,
    five times at most, after 429, 502, 503, 504 or a broken connection, with
    `Retry-After` honoured up to 30 seconds. A promotion is sent once. An
    interrupted download starts over.
21. **One failure does not stop the others**, but a 401 does: every other file
    would meet it, and the server slows down who guesses. Ctrl-C ends the
    transfers under way, removes their part files and lists the rest as not
    attempted; a second one kills.
22. **Exit status 0, 1 and 2**: done, something failed or was not found, wrong
    usage. Failures go to stderr, each with what the server says, so that the
    rule and reason of a refusal reach the reader. `-json` prints one object
    with every file's status in a fixed order.

### One client

23. **`policy explain` moves onto `internal/client`**, which replaces the
    client it had. The generated Go client is not used: it is made at release
    in a module of its own (0095), covers the JSON API and not the repositories'
    own URLs, and has none of the rules above. `migrate` keeps its reader of
    other products' servers.

### Platforms

24. **The release is not changed.** Its binaries for Linux and macOS, amd64 and
    arm64, contain the client. There is none for Windows: the server's scanner
    package does not compile there. `internal/client` does, and has the rules
    for its names, so a small client binary of its own is possible later.
    Windows users have WSL or the container image until then.

## Consequences

- The client is as large as the server's binary. One download serves both.
- A token with `read` cannot list an npm or Maven repository from the command
  line. That is the admin API's rule and is not loosened here.
- Listing a generic repository costs a request for each folder.
- The names of flags, the statuses and the `-json` output are an interface now.
- `policy explain` still sends its token over plain http without being told to,
  as before: refusing would break who runs it so.
