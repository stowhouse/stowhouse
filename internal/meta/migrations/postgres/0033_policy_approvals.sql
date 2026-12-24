-- Runtime policy approvals (ADR 0052 decision 6): the approvals an admin
-- adds through the admin API or the web UI, beside those of the YAML
-- configuration. One row per approval, by its operator-chosen id. A row is
-- never deleted, so an id is never reused and the audit log's references
-- to it stay unambiguous: revoking sets revoked_at, and the expiry sweep
-- sets expired_at once, on the replica whose update wins, which audits it.
--
-- Additive only: a replica of the previous release, running beside this
-- schema during a rolling upgrade, neither reads nor writes these tables.
CREATE TABLE policy_approvals (
    id          text        PRIMARY KEY,
    repo        text        NOT NULL,
    ecosystem   text        NOT NULL DEFAULT '',
    package     text        NOT NULL,
    versions    text[]      NOT NULL DEFAULT '{}',
    rules       text[]      NOT NULL,
    reason      text        NOT NULL,
    expires_at  timestamptz NOT NULL,
    created_by  text        NOT NULL,
    created_at  timestamptz NOT NULL,
    updated_by  text        NOT NULL,
    updated_at  timestamptz NOT NULL,
    revoked_by  text        NOT NULL DEFAULT '',
    revoked_at  timestamptz,
    revoke_note text        NOT NULL DEFAULT '',
    expired_at  timestamptz,
    version     bigint      NOT NULL
);

-- The expiry sweep and the load of the live approvals both read the rows
-- that are neither revoked nor recorded as expired.
CREATE INDEX policy_approvals_live ON policy_approvals (expires_at) WHERE revoked_at IS NULL AND expired_at IS NULL;

-- One row, bumped by every add, change and revoke in the same transaction,
-- as held_name_generation is for held names: each replica polls it and
-- reloads the approvals only when it changed. The row lock the bump takes
-- also serialises writers. An expiry does not move it: every replica
-- compares an approval's expiry with its own clock.
CREATE TABLE policy_approval_generation (
    singleton  boolean NOT NULL PRIMARY KEY DEFAULT true CHECK (singleton),
    generation bigint  NOT NULL
);

INSERT INTO policy_approval_generation (singleton, generation) VALUES (true, 0);
