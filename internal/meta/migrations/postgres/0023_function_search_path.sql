-- Pin every function of the earlier migrations to the store's schema.
--
-- A function without its own search_path resolves the tables and functions
-- it names unqualified through its caller's search_path. The store's own
-- connections name only the store's schema, so its writes worked; any other
-- session that writes a table with its schema-qualified name and another
-- search_path (an admin's psql, a pooler, a test harness, a store in a
-- non-default schema reached from outside) fired triggers that could not
-- find gc_state, scan_state, repo_usage or usage_add, and its write failed
-- with SQLSTATE 42P01 or 42883.
--
-- Migrations run with the search_path set to the store's schema alone, so
-- SET search_path FROM CURRENT pins each function to that schema, as the
-- functions of later migrations do in their CREATE FUNCTION. The shipped
-- migrations that created these are left as they are: editing an applied
-- migration changes nothing in a database that has already run it.
-- Built-in functions stay reachable: pg_catalog is searched first whatever
-- search_path says, and the transition tables of statement triggers are not
-- looked up through it.

-- 0013_gc: the fail-closed guard of every blob reference column.
ALTER FUNCTION gc_guard_check() SET search_path FROM CURRENT;

-- 0019_scan_state: a deleted scan result moves the scan generation.
ALTER FUNCTION scan_results_deleted() SET search_path FROM CURRENT;

-- 0020_usage: per-repository usage and quotas.
ALTER FUNCTION usage_add(text, bigint, bigint) SET search_path FROM CURRENT;
ALTER FUNCTION usage_track() SET search_path FROM CURRENT;
