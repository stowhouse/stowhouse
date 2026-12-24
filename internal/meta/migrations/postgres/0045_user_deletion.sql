-- Deleting a user (ADR 0071, issue #343). Additive only: a replica of the
-- previous release runs beside this schema during a rolling upgrade, reads a
-- deleted user as a disabled one, and so refuses it.

-- The foreign keys and lookups of every sign-in wait for the lock this takes
-- on users: fail fast instead of queueing (as migration 0041 does).
SET LOCAL lock_timeout = '5s';

-- When the user was deleted; NULL for one who was not. The row stays, so
-- that the owner of a token and the audit trail stay resolvable, and so that
-- its username is never given to somebody else: users_local_username still
-- covers it.
ALTER TABLE users ADD COLUMN deleted_at timestamptz;

-- A deleted user is disabled and has no role, also when a previous-release
-- replica, which does not know the column, tries to enable them.
ALTER TABLE users ADD CONSTRAINT users_deleted_shape CHECK (
    deleted_at IS NULL OR (disabled_at IS NOT NULL AND role = 'none'));
