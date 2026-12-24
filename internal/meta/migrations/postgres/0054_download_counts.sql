-- Download counts (ADR 0081). Additive only: a replica of the previous
-- release runs beside this schema during a rolling upgrade. Its access
-- flush names its columns, so it inserts rows with the defaults and leaves
-- a stored count alone; the downloads it serves are not counted.
--
-- Neither statement rewrites its table (constant and now() defaults,
-- Postgres 11 and later), but both take an exclusive lock: fail fast
-- instead of queueing downloads' flushes behind a long transaction.
SET LOCAL lock_timeout = '5s';

-- downloads is only ever added to, so replicas flushing one unit cannot
-- overwrite each other. last_downloaded is the time of the last download
-- counted, NULL for none; last_accessed also moves for uses that are no
-- download (a revalidation, a promotion, a bundle import). Neither is in an
-- index, so the updates stay HOT updates within the table's fillfactor.
ALTER TABLE access
    ADD COLUMN downloads       bigint NOT NULL DEFAULT 0,
    ADD COLUMN last_downloaded timestamptz;

-- When counting began: the time of this migration. A count says nothing
-- about downloads before it.
ALTER TABLE access_state ADD COLUMN counting_since timestamptz NOT NULL DEFAULT now();
