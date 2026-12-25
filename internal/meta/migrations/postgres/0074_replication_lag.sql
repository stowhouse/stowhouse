-- Replication lag kept with a target's state (ADR 0143). Additive only: a
-- replica of the previous release runs beside this schema during a rolling
-- upgrade. It names its columns when it writes replication_state, and so
-- leaves the new ones as they are; a round it runs moves the cursor
-- without them, and the next round of a replica of this release sets them
-- again.
--
-- source_head is the source feed's highest sequence number as the last
-- applied page reported it, and caught_up_at when a round last left the
-- target with everything the feed had. Both are for display and metrics:
-- nothing decides what to pull from them.
ALTER TABLE replication_state
    ADD COLUMN source_head  bigint NOT NULL DEFAULT 0 CHECK (source_head >= 0),
    ADD COLUMN caught_up_at timestamptz;
