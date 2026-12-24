-- Tombstone pruning and the re-seed horizon (REPL-3, ADR 0045 section 4).
-- Additive only.
--
-- A tombstone is a row of repository_changes whose key has no row: the
-- feed serves it as a delete. They were kept forever. The pruner removes
-- the ones older than the configured retention period and records, per
-- repository, the highest sequence number it removed: the horizon. A
-- target whose cursor is below the horizon may have missed a delete the
-- feed no longer holds, so the feed refuses its cursor with the code
-- reseed_required instead of letting it keep what the source deleted.
-- A repository with no row has horizon 0: nothing was ever pruned.
CREATE TABLE repository_change_horizons (
    repo      text COLLATE "C" PRIMARY KEY,
    horizon   bigint      NOT NULL CHECK (horizon >= 0),
    pruned_at timestamptz NOT NULL
);

-- A target's bootstrap horizon: the source's horizon as its first page
-- (cursor 0) reported it, stored before that page is applied. While the
-- source's horizon is still that one, the target may read below it: what
-- it holds was read after those tombstones were pruned, so it missed no
-- delete. The initial sync of a pruned repository needs this to get past
-- its first page; once the horizon moves, a cursor below it is refused.
-- Rows written before this column, or by a replica of the previous
-- release, hold 0: no horizon was known.
ALTER TABLE replication_state ADD COLUMN bootstrap_horizon bigint NOT NULL DEFAULT 0 CHECK (bootstrap_horizon >= 0);
