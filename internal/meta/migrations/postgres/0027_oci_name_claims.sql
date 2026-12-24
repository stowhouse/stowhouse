-- OCI image names are claimed in hosted_names from this release on (ADR
-- 0041, as amended): every write that makes a name exist claims it in its
-- transaction. This claims the names that exist already, each for the
-- writer and time of its oldest manifest, blob link or upload session, so
-- that deleting an image pushed before the upgrade leaves its name
-- internal too.
--
-- Rows only (the index the release check uses is migration 0028, so that
-- its lock on oci_uploads is not held through this backfill and the feed
-- triggers it fires at commit), nothing a replica of the previous release fails on,
-- but such a replica, running beside this schema during a rolling upgrade,
-- does not know what the rows mean:
--   - it reads them like any claim: for hosted_claims rules on oci proxies,
--     into bundle exports and into the replication feed;
--   - its release looks only for hosted versions and files, so it releases
--     an oci claim while manifests, blobs or upload sessions remain. Do not
--     release oci claims until every replica runs this release;
--   - a name it is the first to write has no claim until a replica of this
--     release writes under it.
INSERT INTO hosted_names (repo, name, claimed_at, claimed_by)
SELECT DISTINCT ON (repo, name) repo, name, created_at, created_by
FROM (
    SELECT repo, name, created_at, created_by FROM oci_manifests
    UNION ALL
    SELECT repo, name, created_at, created_by FROM oci_blob_links
    UNION ALL
    SELECT repo, name, created_at, created_by FROM oci_uploads
) AS held
ORDER BY repo, name, created_at, created_by
ON CONFLICT (repo, name) DO NOTHING;
