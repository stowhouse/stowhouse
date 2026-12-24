-- The last run of each background job that keeps no record of its own
-- (issue #399, ADR 0116). Additive only: a replica of the previous release
-- runs beside this schema during a rolling upgrade and never reads the
-- table; its runs are not recorded.

-- One row per job, replaced by every run, so the table stays as small as the
-- fixed list of jobs. Times are the database's. error is a reason from a
-- fixed list, never an error's text, and is empty for a run that succeeded.
CREATE TABLE job_runs (
    job             text        PRIMARY KEY CHECK (job <> ''),
    trigger         text        NOT NULL CHECK (trigger <> ''),
    started_at      timestamptz NOT NULL,
    finished_at     timestamptz NOT NULL,
    last_success_at timestamptz,
    error           text        NOT NULL DEFAULT '',
    CHECK (finished_at >= started_at)
);
