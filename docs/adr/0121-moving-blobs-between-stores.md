# 0121 Moving the blobs to another store

Date: 2026-12-24
Status: Accepted (issue #404). Extends ADR 0038 (garbage collection, whose
ownership marker and session tags it uses), 0004 and 0082 (blob stores).
Extended by ADR 0126: redirected downloads, signed by the store that has the blob.

## Context

An installation that began on a filesystem and wants a second replica needs
its blobs in an object store, and one that changes its cloud needs them in
another. Until now that meant: stop every replica, copy with other tools,
change `storage.blob`, start. For terabytes that is a day of downtime.

Issue #404 also asks for several named stores, chosen per repository, and
calls "dual read, copy, switch" the useful slice.

One failure must not happen: a blob that the metadata references and that is
in neither store. A blob that is in the old store only, after the operator
was told to let that store go, is the same failure.

## Decision

### Two stores, for the time of a move

1. **`storage.blob_move`** names the second store: `to` before the switch, when
   `storage.blob` is still the old one, or `from` after it. It takes the same
   block as `storage.blob`. The operator changes the configuration twice more
   than for a plain change, and each change is one that replicas can roll
   through.
2. **Writes go to `storage.blob` only.** A read goes there first, and to the
   other store only when the first says that the blob is not there. Any other
   error is returned: to answer from the second store would hide that the
   first is broken. So replicas before and after the switch, running at the
   same time, each find what the other writes.
3. **`Put` never looks at the second store.** A blob that is uploaded again
   after the switch is stored in the new store, copied or not.
4. **A delete is in both stores**, and succeeds only when both have done it. A
   listing is the union, with the later of the two times, and so is the
   question for a blob's age right before a delete. So garbage collection
   (ADR 0038) runs during a move, and what it deletes does not come back from
   the other store. It wants its ownership marker in at least one store and
   accepts nobody else's in either.
5. **Everything that opens the blob store opens it this way**: the server, `gc`,
   `export`, `import`, `replication`, `retention`, `migrate`. The scrub (0080)
   reads what a client would be served.

### The copy

6. **`stowhouse blobs copy`** lists both stores and copies what the new one
   does not list with the same size. It needs no state of its own: a run that
   was interrupted is run again. Each blob is read with its digest checked and
   written by the store's own `Put`, which hashes it on the way and makes it
   appear whole or not at all. Of two copies with different sizes the new one
   is read, and written over only if it is damaged. Parallelism and bandwidth
   are bounded; one copy runs at a time (a cluster lock).
7. **It copies every blob the old store lists**, referenced or not. An upload in
   progress has a blob and no reference yet, and `import` may reference a blob
   it only looked at. What is garbage, garbage collection removes later.
8. **It deletes nothing**, in either store.
9. **Then it checks.** Before the switch the answer is "safe to switch": every
   blob was copied that could be, and nothing referenced is lost. After it the
   answer is "the old store is no longer needed", and that needs more: the old
   store lists nothing that the new one lacks, every referenced blob is there,
   and no process that writes to the old store is connected, or was during the
   check.

### The guard

10. **Each store holds a small object about the move** (`blob-move` in a
    directory, `<prefix>stowhouse-blob-move` in a bucket): the installation, and
    `incomplete` or `complete`. A process that opens two stores marks the one it
    does not write to as incomplete, before its first write to the other. Only
    the check of item 9 writes `complete`.
11. **A process with one store does not start on an incomplete one.** That stops
    a replica with the new store alone before the copy is complete, one with the
    old store after the switch, and a command run with a forgotten
    configuration file. The error names the other store.
12. **Database sessions say which store their process writes to**, and whether it
    reads both, in `application_name`, as they say already which guards they
    keep (ADR 0038). A process with two stores does not start while one is
    connected that reads only the other store: the first step was left out. One with
    one store does not start while one with two writes to the other. The
    check of item 9 refuses while a session writes elsewhere, or is of a
    release that does not say.
13. **Not a pair**: one store under two names (the marker written to one reads
    back from the other), a store of another installation, and a store that
    does not clearly say "not there" (S3 and Google Cloud Storage answer 403 without
    the right to list).
14. **A database with blobs and a store that was never used** is logged as an
    error, not refused. It is a move done the old way with a mistake in it, but
    also how an installation starts again after it lost its store.

### Not decided by this

15. **No several named stores.** Blobs are shared by digest between
    repositories: deduplication, a promotion that copies no bytes (0035, 0119),
    OCI cross-repository mounts and the collector's question "does anything
    reference this digest" all rest on one place per digest. With a store per
    repository each becomes a copy between stores or a set of places per
    digest, and moving a repository would be a second kind of this move. The
    wishes behind it (cheaper storage for old blobs, a store near the users)
    are met by the store's own tiers and by replication.

## Alternatives

- **Writing to both stores.** The switch could then be undone without a copy.
  But each upload would fail when either store does, or the stores would drift
  and need the same check in the end; and uploads would take the time of the
  slower one. Going back is the same move in the other direction.
- **A background job in the server.** It would need a state, a leader and an
  API. The command runs in a pod or next to the server, and its exit status is
  the answer.
- **Storing the state in the database.** A migration, and it would not see the
  case that matters most: a process whose configuration names the wrong store.
  The object travels with the store it is about.
- **Copying on read.** It moves what is read and never the rest.

## Consequences

- During a move, a read of a blob that is not copied yet costs one request more.
  `stowhouse_blob_fallback_reads_total` counts them.
- Both stores need the right to list, read, write and delete until the move is
  over: the markers and garbage collection write to both.
- When the first store fails, reads fail, though the second may have the blob.
- A release before this one refuses a file with `storage.blob_move`, ignores
  the marker, and is in the way of the final check while it is connected.
- The checks by session see processes connected to the database. Behind
  PgBouncer in transaction mode, or with an `application_name` that the pooler
  replaces, they do not; the markers still hold.
- There are no presigned or redirected downloads. If they come, they must be
  made by the store that has the blob.
