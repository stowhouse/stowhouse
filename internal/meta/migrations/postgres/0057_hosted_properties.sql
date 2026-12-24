-- Custom properties of hosted versions and files (issue #378, ADR 0098).
-- Additive only: a replica of the previous release runs beside this schema
-- during a rolling upgrade, names its columns when it reads and writes, and
-- so neither sees a property nor drops one. It also keeps the properties of
-- a version it redeploys, which this release would clear.

-- ADD COLUMN closes a table to reads and writes, and keeps it closed until
-- the commit, so also while the indexes are built below. Each build reads its
-- table once and finds nothing to add. Fail fast instead of queueing behind an
-- open transaction, with every later reader behind this one.
SET LOCAL lock_timeout = '5s';

-- A JSON object of strings, or NULL for none. Nullable without a default
-- changes only the catalog, however many rows there are. hosted_files holds
-- the properties of files that belong to no version (a generic repository's);
-- those of any other file are its version's.
--
-- Being columns of the row they describe, they are deleted with it, their
-- changes are in the replication feed (migration 0022) and they are in a
-- transaction with every other change of the row, without a table, a
-- foreign key or a trigger of their own.
ALTER TABLE hosted_versions ADD COLUMN properties jsonb;
ALTER TABLE hosted_files ADD COLUMN properties jsonb;

-- For the file search (properties @> '{"key": "value"}'). Most rows have
-- none and are not in the index. fastupdate off: a search never has to read
-- a list of pending entries first.
CREATE INDEX hosted_versions_properties ON hosted_versions
    USING gin (properties jsonb_path_ops) WITH (fastupdate = off) WHERE properties IS NOT NULL;
CREATE INDEX hosted_files_properties ON hosted_files
    USING gin (properties jsonb_path_ops) WITH (fastupdate = off) WHERE properties IS NOT NULL;
