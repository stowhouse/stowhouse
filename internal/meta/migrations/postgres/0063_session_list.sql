-- Sessions that can be listed and ended, and the age of local users'
-- passwords (issue #406, ADR 0122). Additive only: a previous-release replica
-- reads none of these columns.
-- Fail fast instead of queueing behind a long transaction (as migration 0041
-- does). The identity column rewrites sessions, which is small: a row goes with
-- its session.
SET LOCAL lock_timeout = '5s';

-- What people and URLs call a session: id_hash is made from the cookie and
-- stays in here. The default numbers a previous-release replica's rows too.
ALTER TABLE sessions ADD COLUMN id bigint GENERATED ALWAYS AS IDENTITY;

-- Where the session was signed in from: the client's address, and the browser
-- as one of a few names, never the header it sent. NULL in a session of a
-- previous-release replica.
ALTER TABLE sessions ADD COLUMN client_ip text;
ALTER TABLE sessions ADD COLUMN browser text;

-- When a local user's password was chosen. For the passwords there are now that
-- is not known, so it is the time of this migration: turning the expiry on
-- then expires nobody at once, and spares nobody for good. NULL in a user a
-- previous-release replica creates, whose password is as old as they are. That
-- replica does not move it when a password changes.
ALTER TABLE users ADD COLUMN password_changed_at timestamptz;
UPDATE users SET password_changed_at = now() WHERE kind = 'local' AND deleted_at IS NULL;
