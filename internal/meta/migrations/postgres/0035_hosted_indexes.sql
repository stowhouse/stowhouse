-- Generated indexes of hosted repositories, shared between replicas (ADR
-- 0054): a hosted apt repository's Packages indexes by their by-hash path,
-- so that a replica that never built an index a client's InRelease lists
-- still serves it after a publish replaced it.
--
-- A row is an index some replica served as current at current_at. It is
-- derived content: rebuilt from the stored packages, never exported,
-- replicated or counted against a quota, and removed by the replica that
-- next reports the repository's indexes once it is past its window.
--
-- Additive only: a replica of the previous release, running beside this
-- schema during a rolling upgrade, never reads or writes it and keeps the
-- indexes it superseded in its own memory.
CREATE TABLE hosted_indexes (
    repo       text COLLATE "C" NOT NULL,
    path       text COLLATE "C" NOT NULL,
    body       bytea       NOT NULL,
    current_at timestamptz NOT NULL,
    PRIMARY KEY (repo, path)
);
