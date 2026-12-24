-- Paths of generic repositories are claimed in hosted_names from this
-- release on (ADR 0066): a generic group may have proxy members, and a path
-- published internally must not be taken from a proxy once it is deleted.
-- Every publish claims its path in its transaction. This claims the paths
-- that hold a file already, each for the file's writer and time. Only
-- generic files have no version.
--
-- Rows only: nothing a replica of the previous release fails on. A path
-- such a replica is the first to publish during a rolling upgrade has no
-- claim until it is published again.
INSERT INTO hosted_names (repo, name, claimed_at, claimed_by)
SELECT DISTINCT ON (repo, name) repo, name, created_at, created_by
FROM hosted_files
WHERE version IS NULL
ORDER BY repo, name, created_at, created_by
ON CONFLICT (repo, name) DO NOTHING;
