-- Security keys (WebAuthn credentials) of local users, a second factor beside
-- the authenticator app (issue #403, ADR 0142). Additive only: a
-- previous-release replica reads none of this and goes on asking for the
-- code of the app, which every user with a key still has.
-- The foreign key locks users; fail fast instead of queueing behind a long
-- transaction (as migration 0062 does).
SET LOCAL lock_timeout = '5s';

-- id is the credential ID the authenticator chose. public_key is public
-- (PKIX), algorithm its COSE algorithm. sign_count is the authenticator's
-- counter as last seen: an answer must raise it, unless both are 0.
CREATE TABLE user_security_keys (
    id              bytea       PRIMARY KEY CHECK (octet_length(id) BETWEEN 1 AND 1023),
    user_id         bigint      NOT NULL REFERENCES users (id),
    name            text        NOT NULL,
    public_key      bytea       NOT NULL,
    algorithm       integer     NOT NULL,
    sign_count      bigint      NOT NULL DEFAULT 0 CHECK (sign_count BETWEEN 0 AND 4294967295),
    backup_eligible boolean     NOT NULL,
    created_at      timestamptz NOT NULL,
    last_used_at    timestamptz
);

CREATE INDEX user_security_keys_user_id ON user_security_keys (user_id, created_at);
