-- npm logins in progress (ADR 0069). Additive only: a previous-release
-- replica never reads the table.
--
-- One row is one `npm login` waiting for a signed-in person to approve it in
-- the web UI. Only hashes of its two random values are stored: id_hash of
-- the one in the URL npm prints, poll_hash of the one npm polls with. No
-- token is ever here: it is minted for the poll that takes the row away.
-- The foreign key locks users; fail fast instead of queueing behind a long
-- transaction (as migration 0041 does).
SET LOCAL lock_timeout = '5s';

CREATE TABLE npm_logins (
    id_hash     text        PRIMARY KEY,
    poll_hash   text        NOT NULL UNIQUE,
    repository  text        NOT NULL CHECK (repository <> ''),
    client_ip   text        NOT NULL,
    user_agent  text        NOT NULL,
    created_at  timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL,
    -- Who approved it, NULL while it waits.
    user_id     bigint      REFERENCES users (id),
    principal   text,
    role        text,
    publish     boolean     NOT NULL DEFAULT false,
    CONSTRAINT npm_logins_approval CHECK (
        (user_id IS NULL AND principal IS NULL AND role IS NULL AND NOT publish)
        OR (user_id IS NOT NULL AND principal IS NOT NULL AND principal <> '' AND role IS NOT NULL AND role <> ''))
);

CREATE INDEX npm_logins_expires_at ON npm_logins (expires_at);
