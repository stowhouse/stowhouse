-- Content inspection (ADR 0140): what stowhouse has looked inside.
-- Additive only: a replica of the previous release runs beside this schema
-- during a rolling upgrade and never reads or writes the table.
--
-- One row per artifact of a package version that an inspection attempted,
-- keyed as SBOMs are, by coordinates and artifact digest and not by
-- repository. The queue is everything the inspected repositories hold
-- without a row here that settles it: state 'done' or 'skipped' by an
-- extractor at least as new as the running one, or 'failed' and not yet
-- due again. extractor is a number, compared with <, so that during a
-- rolling upgrade the replicas of the previous release leave alone what a
-- newer one has inspected.
CREATE TABLE inspections (
    id              bigint           GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ecosystem       text COLLATE "C" NOT NULL,
    name            text COLLATE "C" NOT NULL,
    version         text COLLATE "C" NOT NULL,
    artifact_digest bytea            NOT NULL CHECK (octet_length(artifact_digest) = 32),
    state           text             NOT NULL CHECK (state IN ('done', 'skipped', 'failed')),
    extractor       integer          NOT NULL CHECK (extractor > 0),
    detail          text             NOT NULL,
    components      integer          NOT NULL CHECK (components >= 0),
    secrets         integer          NOT NULL CHECK (secrets >= 0),
    attempts        integer          NOT NULL CHECK (attempts >= 0),
    inspected_at    timestamptz      NOT NULL,
    UNIQUE (ecosystem, name, version, artifact_digest)
);

-- The lists of what was skipped and what failed, latest first. Most rows
-- are 'done' and are in neither.
CREATE INDEX inspections_open ON inspections (state, inspected_at DESC) WHERE state <> 'done';
