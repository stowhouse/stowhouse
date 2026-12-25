-- The log level set at runtime (ADR 0155), beside log.level of the
-- configuration file. Additive only: a replica of the previous release
-- never reads this table and logs at its file's level.

-- One row. level is debug, info, warn or error, or empty for the file's;
-- components maps a component (the text before the first colon of a log
-- message) to its level. expires_at, when set, is when every replica goes
-- back to its file's level without another write. generation is bumped by
-- every write: a replica applies the row when it is not the one it has.
CREATE TABLE runtime_log_level (
    only_row   boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    level      text        NOT NULL DEFAULT '',
    components jsonb       NOT NULL DEFAULT '{}',
    expires_at timestamptz,
    generation bigint      NOT NULL DEFAULT 0,
    updated_by text        NOT NULL DEFAULT '',
    updated_at timestamptz
);
INSERT INTO runtime_log_level DEFAULT VALUES;
