-- The blob integrity scrub (ADR 0080). Additive only: a previous-release
-- replica never reads the tables.
--
-- blob_scrub is one row: where the running cycle stands, so that any replica
-- carries on from there after a restart, and how the last whole cycle ended.
-- Only the holder of the blob-scrub lock writes it.
CREATE TABLE blob_scrub (
    only_row          boolean     PRIMARY KEY DEFAULT true CHECK (only_row),
    -- The running cycle: NULL started_at when none is. Digests up to and
    -- including position are done.
    started_at        timestamptz,
    position          bytea       CHECK (position IS NULL OR octet_length(position) = 32),
    blobs             bigint      NOT NULL DEFAULT 0 CHECK (blobs >= 0),
    bytes             bigint      NOT NULL DEFAULT 0 CHECK (bytes >= 0),
    mismatched        bigint      NOT NULL DEFAULT 0 CHECK (mismatched >= 0),
    missing           bigint      NOT NULL DEFAULT 0 CHECK (missing >= 0),
    unreadable        bigint      NOT NULL DEFAULT 0 CHECK (unreadable >= 0),
    -- The last cycle that reached the end.
    last_started_at   timestamptz,
    last_completed_at timestamptz,
    last_blobs        bigint      NOT NULL DEFAULT 0 CHECK (last_blobs >= 0),
    last_bytes        bigint      NOT NULL DEFAULT 0 CHECK (last_bytes >= 0),
    last_mismatched   bigint      NOT NULL DEFAULT 0 CHECK (last_mismatched >= 0),
    last_missing      bigint      NOT NULL DEFAULT 0 CHECK (last_missing >= 0),
    last_unreadable   bigint      NOT NULL DEFAULT 0 CHECK (last_unreadable >= 0),
    CHECK ((last_started_at IS NULL) = (last_completed_at IS NULL)),
    CHECK (started_at IS NOT NULL OR position IS NULL)
);

INSERT INTO blob_scrub DEFAULT VALUES;

-- Open findings: a row goes away when a later read of the blob is sound, or
-- nothing references the blob any more. The writer keeps at most a fixed
-- number of rows.
CREATE TABLE blob_scrub_findings (
    digest     bytea       PRIMARY KEY CHECK (octet_length(digest) = 32),
    problem    text        NOT NULL CHECK (problem IN ('mismatch', 'missing', 'unreadable')),
    detail     text        NOT NULL,
    found_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    checked_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX blob_scrub_findings_checked_at ON blob_scrub_findings (checked_at, digest);
