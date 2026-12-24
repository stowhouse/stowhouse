-- The tombstone pruner's schedule and position (ADR 0045, amendment
-- "pruning without a rescan"). Additive only.
--
-- repository_changes_seq lets the pruner read the feed in sequence order
-- from the position it reached, across all repositories, instead of
-- scanning the whole table again for every batch. Every change writes one
-- more index entry.
CREATE UNIQUE INDEX repository_changes_seq_idx ON repository_changes (seq);

-- One row, shared by every replica of the source: when the next run may
-- start (a run that removes nothing moves it too) and the sequence number
-- below which every change has been examined. A change recorded later has a
-- higher number, so what lies below the position is never read again.
CREATE TABLE replication_prune_state (
    singleton boolean     NOT NULL PRIMARY KEY DEFAULT true CHECK (singleton),
    next_run  timestamptz NOT NULL,
    scanned   bigint      NOT NULL CHECK (scanned >= 0)
);
