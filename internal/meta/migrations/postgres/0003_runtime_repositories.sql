-- Runtime repositories (ADR 0014): repositories created through the admin
-- API, stored as the JSON form of a config.Repository with the YAML field
-- names. version is the generation value of the write that last changed
-- the row, so it never repeats for a name, even across a delete and
-- recreate; writers compare it (optimistic concurrency).
CREATE TABLE runtime_repositories (
    name       text        NOT NULL PRIMARY KEY,
    spec       jsonb       NOT NULL CHECK (jsonb_typeof(spec) = 'object'),
    version    bigint      NOT NULL CHECK (version >= 1),
    created_by text        NOT NULL,
    created_at timestamptz NOT NULL,
    updated_by text        NOT NULL,
    updated_at timestamptz NOT NULL
);

-- Every write appends one row in the same transaction: the history an admin
-- reads back. spec is the repository after a create or update, and the
-- removed repository for a delete.
CREATE TABLE runtime_repository_changes (
    id     bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name   text        NOT NULL,
    action text        NOT NULL CHECK (action IN ('create', 'update', 'delete')),
    spec   jsonb       NOT NULL,
    actor  text        NOT NULL,
    at     timestamptz NOT NULL
);

CREATE INDEX runtime_repository_changes_name_id ON runtime_repository_changes (name, id);

-- One row, bumped by every write in the same transaction. Each replica polls
-- it and reloads the repositories only when it changed. The row lock the
-- bump takes also serialises writers.
CREATE TABLE runtime_repository_generation (
    singleton  boolean NOT NULL PRIMARY KEY DEFAULT true CHECK (singleton),
    generation bigint  NOT NULL
);

INSERT INTO runtime_repository_generation (singleton, generation) VALUES (true, 0);
