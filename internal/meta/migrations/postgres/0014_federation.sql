-- Runtime workload identity federation rules (M3, ADR 0023). Additive only:
-- a replica of the previous release runs beside this schema during a
-- rolling upgrade, never reads these tables and so trusts only the file's
-- rules.

-- One rule, stored as the JSON form of a config.FederationRule with the
-- YAML field names, shaped like runtime_rules. version is the generation
-- of the write that last changed the row, so it never repeats for a name,
-- even across a delete and a recreate; writers compare it (optimistic
-- concurrency, If-Match).
CREATE TABLE federation_rules (
    name       text COLLATE "C" NOT NULL PRIMARY KEY,
    spec       jsonb            NOT NULL CHECK (jsonb_typeof(spec) = 'object'),
    version    bigint           NOT NULL CHECK (version >= 1),
    created_by text             NOT NULL,
    created_at timestamptz      NOT NULL,
    updated_by text             NOT NULL,
    updated_at timestamptz      NOT NULL
);

-- Every write appends one row in the same transaction: the history an admin
-- reads back. spec is the rule after a create or update, and the removed
-- rule for a delete.
CREATE TABLE federation_rule_changes (
    id     bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name   text        NOT NULL,
    action text        NOT NULL CHECK (action IN ('create', 'update', 'delete')),
    spec   jsonb       NOT NULL,
    actor  text        NOT NULL,
    at     timestamptz NOT NULL
);

CREATE INDEX federation_rule_changes_name_id ON federation_rule_changes (name, id);

-- One row, bumped by every write in the same transaction, as
-- robot_token_generation is for robot tokens: each replica polls it and
-- reloads the rules only when it changed. The row lock the bump takes also
-- serialises writers.
CREATE TABLE federation_rule_generation (
    singleton  boolean NOT NULL PRIMARY KEY DEFAULT true CHECK (singleton),
    generation bigint  NOT NULL
);

INSERT INTO federation_rule_generation (singleton, generation) VALUES (true, 0);
