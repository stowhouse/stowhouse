-- Runtime policy rules and versioned restore. Additive only: a v0.3.0
-- replica runs beside this schema during a rolling upgrade, keeps writing
-- runtime repositories without rule_refs (the default, no runtime rules)
-- and never writes a 'restore' action.

-- Runtime policy rules, stored as the JSON form of a config.Rule with the
-- YAML field names, shaped like runtime_repositories. They share
-- runtime_repository_generation: one counter for all runtime state, so one
-- poll sees both kinds and a version never repeats across them.
CREATE TABLE runtime_rules (
    name       text        NOT NULL PRIMARY KEY,
    spec       jsonb       NOT NULL CHECK (jsonb_typeof(spec) = 'object'),
    version    bigint      NOT NULL CHECK (version >= 1),
    created_by text        NOT NULL,
    created_at timestamptz NOT NULL,
    updated_by text        NOT NULL,
    updated_at timestamptz NOT NULL
);

-- Every rule write appends one row in the same transaction, as for
-- repositories. restored_from is the change a 'restore' wrote back.
CREATE TABLE runtime_rule_changes (
    id            bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name          text        NOT NULL,
    action        text        NOT NULL CHECK (action IN ('create', 'update', 'delete', 'restore')),
    spec          jsonb       NOT NULL,
    actor         text        NOT NULL,
    at            timestamptz NOT NULL,
    restored_from bigint
);

CREATE INDEX runtime_rule_changes_name_id ON runtime_rule_changes (name, id);

-- The global changes log pages both tables newest first by (at, id).
CREATE INDEX runtime_rule_changes_at_id ON runtime_rule_changes (at, id);
CREATE INDEX runtime_repository_changes_at_id ON runtime_repository_changes (at, id);

-- The runtime rules a runtime repository names. Writers check them inside
-- the write transaction, after the generation row lock: a rule named here
-- cannot be deleted, and a repository cannot name a rule that is missing.
ALTER TABLE runtime_repositories ADD COLUMN rule_refs text[] NOT NULL DEFAULT '{}';

-- Restores of repositories: the action and the change written back.
ALTER TABLE runtime_repository_changes ADD COLUMN restored_from bigint;
ALTER TABLE runtime_repository_changes DROP CONSTRAINT runtime_repository_changes_action_check;
ALTER TABLE runtime_repository_changes ADD CONSTRAINT runtime_repository_changes_action_check
    CHECK (action IN ('create', 'update', 'delete', 'restore'));
