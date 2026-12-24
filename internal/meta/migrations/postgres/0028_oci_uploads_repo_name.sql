-- Releasing a claim asks whether the name still has an upload session
-- (DeleteHostedClaim, for every format, with the claim row locked; ADR
-- 0041, as amended).
--
-- A migration of its own: CREATE INDEX blocks writes to oci_uploads until
-- its transaction commits. Here that is the build over the open upload
-- sessions, a small table; in migration 0027 it would also be the
-- backfill of every image name and the replication feed triggers that
-- backfill defers to commit, with every push waiting.
CREATE INDEX oci_uploads_repo_name ON oci_uploads (repo, name);
