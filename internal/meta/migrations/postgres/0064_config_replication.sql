-- Runtime configuration taken over from a replication source (issue #415,
-- ADR 0125). Additive only: a previous-release replica neither reads nor
-- writes any of this.
SET LOCAL lock_timeout = '5s';

-- Whether the object was written from a replication source and by nobody here
-- since. A previous-release replica that edits such an object leaves it true;
-- the next round then writes the source's version over that edit.
ALTER TABLE runtime_repositories ADD COLUMN replicated boolean NOT NULL DEFAULT false;
ALTER TABLE runtime_rules ADD COLUMN replicated boolean NOT NULL DEFAULT false;

-- What the last round found, one row: the source installation it is pinned to,
-- the newest generation seen of it, and what is refused with the reason.
CREATE TABLE config_replication (
    singleton         boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    source_url        text NOT NULL,
    source_install_id text NOT NULL,
    generation        bigint NOT NULL CHECK (generation >= 0),
    last_success      timestamptz,
    last_error        text NOT NULL,
    refusals          jsonb NOT NULL,
    updated_at        timestamptz NOT NULL
);
