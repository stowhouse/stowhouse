-- How far each audit sink has got (ADR 0077). Additive only: a replica of the
-- previous release never reads the table.
--
-- The audit log itself is the queue: a sink has been sent every row up to
-- last_id. One replica at a time forwards to a sink, under an advisory lock,
-- and moves last_id only from the value it read, so two that overlap repeat
-- events and never skip any. A sink no longer configured keeps its row and
-- goes on from there when it comes back.
--
-- audit_log needs no new index: the forwarder and the retention both walk
-- its primary key.
CREATE TABLE audit_forwards (
    sink        text COLLATE "C" PRIMARY KEY CHECK (sink <> ''),
    last_id     bigint      NOT NULL CHECK (last_id >= 0),
    created_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at  timestamptz NOT NULL DEFAULT clock_timestamp()
);
