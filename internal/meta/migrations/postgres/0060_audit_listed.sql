-- Whether a policy decision was met while listing a package's versions, or
-- made for a request for that very version (ADR 0105). Additive only (the
-- rule in migration 0007): a replica of the previous release names its
-- columns when it reads and writes audit_log, and so leaves this one NULL.
--
-- NULL means it is not recorded: an event that is no decision, or a row
-- written before this migration or by a previous-release replica.

-- As migration 0042: fail fast instead of queueing behind an open
-- transaction, and change only the catalog, since audit_log can be huge.
-- There is no index either: the view of refused versions reads a bounded
-- range of the ones there are.
SET LOCAL lock_timeout = '5s';
ALTER TABLE audit_log ADD COLUMN listed boolean;
