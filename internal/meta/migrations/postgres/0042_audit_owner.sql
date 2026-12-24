-- The owner of the robot token behind an audit row (ADR 0062, issue #325):
-- the users.id the audit log line shows as "owner". Additive only (the
-- rule in migration 0007): a replica of the previous release runs beside
-- this schema during a rolling upgrade, names its columns when it reads
-- and writes audit_log, and so leaves this one NULL.
--
-- NULL means no owner is recorded: a service token, a session, a federated
-- workload, stowhouse itself, or a row written before this migration or by
-- a previous-release replica.

-- ADD COLUMN takes ACCESS EXCLUSIVE, which waits for every open
-- transaction that touched audit_log and blocks every later one meanwhile.
-- Fail fast instead of queueing (as migration 0041 does).
SET LOCAL lock_timeout = '5s';

-- audit_log can be huge. A nullable column with no default changes only
-- the catalog: no rewrite and no scan. So:
--   no CHECK, which ADD COLUMN would validate by scanning the table;
--   no foreign key: it would cost a lookup and a row lock in users for
--   every owned row, make one bad id fail a whole batch of rows, and tie
--   the audit log's life to the users table's. The log is a record of what
--   was so when it was written;
--   no index: nothing filters by owner.
ALTER TABLE audit_log ADD COLUMN owner_user_id bigint;
