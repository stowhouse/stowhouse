-- File locks of Git LFS repositories (ADR 0148): who holds which path of
-- which project. Additive only: a previous-release replica serves no gitlfs
-- repository and reads none of this.

-- project is the path below the repository's mount the lock was asked at;
-- path the file's path in the working tree, as the client sent it. A path
-- has at most one lock in a project. owner is the name of the token or
-- user that took the lock. id is the lock's ID in the API, as a decimal.
CREATE TABLE gitlfs_locks (
    id        bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repo      text        NOT NULL,
    project   text        NOT NULL,
    path      text        NOT NULL CHECK (path <> ''),
    owner     text        NOT NULL CHECK (owner <> ''),
    ref       text        NOT NULL DEFAULT '',
    locked_at timestamptz NOT NULL,
    UNIQUE (repo, project, path)
);
