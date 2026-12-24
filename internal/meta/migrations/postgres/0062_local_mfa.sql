-- A second factor for local users (issue #403, ADR 0120). Additive only: a
-- previous-release replica reads none of this, so while one runs it signs a
-- user in with the password alone. The session it makes has no mfa, which this
-- release does not accept for a user who has a second factor.
-- The foreign keys and columns lock users and sessions; fail fast instead of
-- queueing behind a long transaction (as migration 0041 does).
SET LOCAL lock_timeout = '5s';

-- Since when the user has a second factor, of whatever kind; NULL without.
ALTER TABLE users ADD COLUMN mfa_enrolled_at timestamptz
    CONSTRAINT users_mfa_local CHECK (mfa_enrolled_at IS NULL OR kind = 'local');

-- The second factor the session was signed in with ('totp', 'recovery');
-- NULL for none.
ALTER TABLE sessions ADD COLUMN mfa text;

-- An authenticator app. secret is encrypted with a key only the
-- configuration has, never readable here. last_step is the time step of the
-- last code used: a code counts once.
CREATE TABLE user_totp (
    user_id         bigint      PRIMARY KEY REFERENCES users (id),
    secret          bytea       NOT NULL,
    enrolled_at     timestamptz NOT NULL,
    last_step       bigint      NOT NULL,
    failed_attempts integer     NOT NULL DEFAULT 0,
    locked_until    timestamptz
);

-- Recovery codes not used yet, as hashes. Using one deletes its row.
CREATE TABLE user_recovery_codes (
    user_id bigint NOT NULL REFERENCES users (id),
    hash    bytea  NOT NULL CHECK (octet_length(hash) = 32),
    PRIMARY KEY (user_id, hash)
);

-- Sign-ins that passed the password and wait for the code. Not in sessions,
-- which a previous-release replica would take for a signed-in user. id_hash is
-- the hash of the cookie.
CREATE TABLE mfa_sign_ins (
    id_hash     text        PRIMARY KEY,
    user_id     bigint      NOT NULL REFERENCES users (id),
    return_path text        NOT NULL,
    created_at  timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL
);

CREATE INDEX mfa_sign_ins_user_id ON mfa_sign_ins (user_id);
CREATE INDEX mfa_sign_ins_expires_at ON mfa_sign_ins (expires_at);
