-- Users and token ownership (ADR 0062, issue #325). Additive only: a
-- replica of the previous release runs beside this schema during a rolling
-- upgrade, never reads the users table, and its robot token inserts leave
-- the new columns NULL.

-- ADD COLUMN ... REFERENCES takes ACCESS EXCLUSIVE on the table it alters,
-- which blocks every token lookup and sign-in until it commits. Fail fast
-- instead of queueing behind a long transaction and blocking everything
-- behind us (the migration runs in one transaction, so LOCAL applies).
SET LOCAL lock_timeout = '5s';

-- A person who signs in to the web UI. Two kinds:
--   local: a username and an argon2id password hash (PHC string).
--   sso:   the identity provider's (issuer, subject); no password.
-- Email and display_name are for display. They never link accounts: a local
-- and an SSO user with the same email are two rows.
-- A user is disabled, never deleted, so a token's owner and the audit trail
-- stay resolvable.
CREATE TABLE users (
    id                   bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind                 text        NOT NULL CHECK (kind IN ('local', 'sso')),
    username             text COLLATE "C",
    issuer               text COLLATE "C",
    subject              text COLLATE "C",
    password_hash        text,
    role                 text        NOT NULL CHECK (role IN ('admin', 'viewer')),
    display_name         text        NOT NULL DEFAULT '',
    email                text        NOT NULL DEFAULT '',
    must_change_password boolean     NOT NULL DEFAULT false,
    failed_attempts      integer     NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    locked_until         timestamptz,
    created_at           timestamptz NOT NULL,
    last_sign_in_at      timestamptz,
    disabled_at          timestamptz,
    CONSTRAINT users_local_shape CHECK (
        kind <> 'local' OR (
            username IS NOT NULL AND username <> ''
            AND password_hash IS NOT NULL AND password_hash <> ''
            AND issuer IS NULL AND subject IS NULL)),
    CONSTRAINT users_sso_shape CHECK (
        kind <> 'sso' OR (
            issuer IS NOT NULL AND issuer <> ''
            AND subject IS NOT NULL AND subject <> ''
            AND username IS NULL AND password_hash IS NULL
            AND must_change_password = false))
);

-- A local username is case-insensitive and unique among local users, so two
-- replicas bootstrapping at once cannot both create the first admin.
CREATE UNIQUE INDEX users_local_username ON users (lower(username)) WHERE kind = 'local';

-- One row per identity provider subject.
CREATE UNIQUE INDEX users_sso_identity ON users (issuer, subject) WHERE kind = 'sso';

-- Who owns a robot token. NULL means a service token: no person behind it.
-- Existing rows stay NULL. Users are never deleted, so no ON DELETE action
-- is needed beyond the default refusal.
ALTER TABLE robot_tokens ADD COLUMN owner_user_id bigint REFERENCES users (id);

-- "Revoke every token this user owns" and the owner column of the list.
CREATE INDEX robot_tokens_owner ON robot_tokens (owner_user_id) WHERE owner_user_id IS NOT NULL;

-- Which user a web UI session belongs to. NULL for a session created before
-- this migration or by a previous-release replica, and for an SSO sign-in
-- until the user row exists. Disabling a user deletes sessions by this
-- column, never by subject: a local username and an SSO subject can be the
-- same string.
ALTER TABLE sessions ADD COLUMN user_id bigint REFERENCES users (id);

CREATE INDEX sessions_user ON sessions (user_id) WHERE user_id IS NOT NULL;

-- The bootstrap values already used, as the SHA-256 of the whole
-- STOWHOUSE_BOOTSTRAP_ADMIN value. A value in this table is never used again,
-- so disabling the break-glass admin and restarting does not bring it back
-- with a password the operator already shared. A new value is a new row.
CREATE TABLE bootstrap_used (
    value_sha256 bytea       NOT NULL PRIMARY KEY CHECK (octet_length(value_sha256) = 32),
    used_at      timestamptz NOT NULL
);
