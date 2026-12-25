-- The trash can (ADR 0137). Additive only: a replica of the previous
-- release runs beside this schema during a rolling upgrade. It never
-- writes these tables, so what it deletes is not kept. Its blob garbage
-- collection does not know trash_blobs, and deletes nothing while this
-- migration is applied (ADR 0038, E-2: the schema must be the binary's).
-- See the upgrade note in operations.md before turning the trash on.

-- One row per deleted version (or file of no version) that a restore can
-- put back. content is everything the restore writes: the version's row,
-- its files and dist-tags, as JSON the store alone reads. Deleted rows
-- leave the hosted tables for this one, so no read path of any format
-- sees them.
CREATE TABLE trash_entries (
    id         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repo       text        NOT NULL,
    kind       text        NOT NULL CHECK (kind IN ('version', 'file')),
    name       text        NOT NULL COLLATE "C",
    version    text        NOT NULL COLLATE "C" DEFAULT '',
    deleted_at timestamptz NOT NULL,
    deleted_by text        NOT NULL,
    cause      text        NOT NULL CHECK (cause IN ('admin', 'client', 'retention')),
    expires_at timestamptz NOT NULL,
    files      integer     NOT NULL CHECK (files > 0),
    size       bigint      NOT NULL CHECK (size >= 0),
    content    jsonb       NOT NULL
);
-- The list is read newest first, by repository and by package; the purge
-- job finds what has expired.
CREATE INDEX trash_entries_repo ON trash_entries (repo, id);
CREATE INDEX trash_entries_name ON trash_entries (repo, name, id);
CREATE INDEX trash_entries_expires ON trash_entries (expires_at, id);

-- The blobs an entry's files are. This is what keeps them from blob
-- garbage collection while the entry lives: digest is a registered blob
-- reference (ADR 0038), guarded as every other one is (0013_gc.sql). The
-- rows go with their entry, at a restore or a purge.
CREATE TABLE trash_blobs (
    entry  bigint NOT NULL REFERENCES trash_entries (id) ON DELETE CASCADE,
    repo   text   NOT NULL,
    digest bytea  NOT NULL CHECK (octet_length(digest) = 32),
    PRIMARY KEY (entry, digest)
);
-- Garbage collection asks whether any row still refers to a blob.
CREATE INDEX trash_blobs_digest ON trash_blobs (digest);
CREATE TRIGGER trash_blobs_gc_guard BEFORE INSERT OR UPDATE OF digest ON trash_blobs
    FOR EACH ROW EXECUTE FUNCTION gc_guard_check('digest', 'scalar');
