-- Web UI sign-in (ADR 0016). Both tables live here rather than in a replica's
-- memory because a sign-in started on one replica may finish on another, and
-- a sign-out on one must end the session on all of them.

-- One row per sign-in in progress, from the redirect to the identity
-- provider until the callback takes it (once) or it expires (10 minutes).
-- state_hash is the hex SHA-256 of the state parameter; the state itself is
-- never stored.
CREATE TABLE login_states (
    state_hash  text        NOT NULL PRIMARY KEY,
    nonce       text        NOT NULL,
    verifier    text        NOT NULL,
    return_path text        NOT NULL,
    created_at  timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL
);

CREATE INDEX login_states_expires_at ON login_states (expires_at);

-- One row per signed-in browser. id_hash is the hex SHA-256 of the session
-- ID the cookie carries; the ID itself is never stored, so a database read
-- does not yield a usable cookie.
CREATE TABLE sessions (
    id_hash    text        NOT NULL PRIMARY KEY,
    subject    text        NOT NULL,
    name       text        NOT NULL,
    email      text        NOT NULL,
    role       text        NOT NULL,
    csrf_token text        NOT NULL,
    created_at timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE INDEX sessions_expires_at ON sessions (expires_at);
CREATE INDEX sessions_last_seen ON sessions (last_seen);
