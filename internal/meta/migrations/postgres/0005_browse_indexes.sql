-- Browsing for the admin API and web UI (ADR 0015).

-- A repository's cached packages are listed by distinct name in byte order
-- after a cursor (ListPackages); this index makes a page a range scan. The
-- primary key leads with (repo, ecosystem, name) in the default collation,
-- which serves neither the byte order nor a prefix.
CREATE INDEX artifacts_repo_name ON artifacts (repo, name COLLATE "C");

-- A package's page shows its most recent policy decisions, newest first;
-- audit_log_repo_id alone would scan every event of the repository.
CREATE INDEX audit_log_repo_name_id ON audit_log (repo, name, id);
