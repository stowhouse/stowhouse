-- Address ranges a robot token is accepted from (ADR 0130, issue #420).
-- Additive only: a replica of the previous release runs beside this schema
-- during a rolling upgrade, never reads the column, and its statements
-- (rotate, revoke, touch) leave it as it is. It accepts such a token from
-- every address, which is why the ranges are to be set after the upgrade.

-- ADD COLUMN takes ACCESS EXCLUSIVE on robot_tokens. Fail fast instead of
-- queueing behind a long transaction and blocking everything behind us (as
-- migration 0041 does).
SET LOCAL lock_timeout = '5s';

-- NULL is every address. An empty list means nothing and is refused, so that
-- it cannot be read as either "nowhere" or "everywhere".
ALTER TABLE robot_tokens ADD COLUMN allowed_cidrs text[] CHECK (cardinality(allowed_cidrs) > 0);
