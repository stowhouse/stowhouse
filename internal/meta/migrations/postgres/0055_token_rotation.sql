-- Rotating a robot token in place (ADR 0083, issue #364). Additive only: a
-- replica of the previous release runs beside this schema during a rolling
-- upgrade, never reads the new columns, and its statements leave them as they
-- are.

-- ADD COLUMN takes ACCESS EXCLUSIVE on robot_tokens. Fail fast instead of
-- queueing behind a long transaction and blocking everything behind us (as
-- migration 0041 does).
SET LOCAL lock_timeout = '5s';

-- sha256 is always the newest secret's digest, the only one a
-- previous-release replica knows: it accepts the new secret and refuses the
-- replaced one, never the other way round. previous_sha256 is the digest the
-- last rotation replaced, which this release accepts too until
-- previous_expires_at; when that is rotated_at, the rotation ended it at once.
-- All three are NULL for a token that was never rotated. A revoke and
-- expires_at are about the row, so they end both digests together.
ALTER TABLE robot_tokens ADD COLUMN rotated_at timestamptz;
ALTER TABLE robot_tokens ADD COLUMN previous_sha256 bytea;
ALTER TABLE robot_tokens ADD COLUMN previous_expires_at timestamptz;
ALTER TABLE robot_tokens ADD CONSTRAINT robot_tokens_rotation CHECK (
    (rotated_at IS NULL AND previous_sha256 IS NULL AND previous_expires_at IS NULL)
    OR (rotated_at IS NOT NULL AND previous_sha256 IS NOT NULL AND previous_expires_at IS NOT NULL
        AND octet_length(previous_sha256) = 32 AND previous_sha256 <> sha256 AND previous_expires_at >= rotated_at));
