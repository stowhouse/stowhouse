-- Which dangling block a scan may clear (ADR 0038, B-3). Additive only: a
-- replica of the previous release reads and sets gc_state.dangling as
-- before and never reads the new column.

-- dangling_seq counts the times the block was set. A full scan reads it
-- before it begins and clears the block only while the count is the same:
-- a block set since is a finding the scan may have passed too early to
-- see. A replica of the previous release sets the block without counting,
-- so until the rollout is finished a scan can still clear one it set.
ALTER TABLE gc_state ADD COLUMN dangling_seq bigint NOT NULL DEFAULT 0;
