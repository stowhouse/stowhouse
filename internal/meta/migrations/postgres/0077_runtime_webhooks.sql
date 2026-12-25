-- Webhooks made at runtime (ADR 0146), beside those of the configuration
-- file. Additive only: a replica of the previous release never reads these
-- tables, and sends nothing for a webhook it does not know.

-- spec is the definition as JSON, without the signing secret. secret is
-- that secret sealed (AES-256-GCM) with a key of webhooks.runtime.key_envs,
-- which the database never holds: a copy of this table signs nothing.
-- version is the generation that last wrote the row; an update or a delete
-- names the version it read.
CREATE TABLE runtime_webhooks (
    name       text COLLATE "C" PRIMARY KEY CHECK (name <> ''),
    spec       jsonb       NOT NULL,
    secret     bytea       NOT NULL,
    version    bigint      NOT NULL,
    created_by text        NOT NULL,
    created_at timestamptz NOT NULL,
    updated_by text        NOT NULL,
    updated_at timestamptz NOT NULL
);

-- One row, bumped by every change: a replica reads its webhooks again when
-- the generation is not the one it has. Its lock serialises the writers.
CREATE TABLE runtime_webhook_generation (
    only_row   boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    generation bigint  NOT NULL
);
INSERT INTO runtime_webhook_generation (generation) VALUES (0);
