-- Storage usage per repository and quotas (M5, ADR 0044). Additive: a
-- replica of the previous release runs beside this schema during a rolling
-- upgrade, never reads repo_usage, and inserts blob links without a size
-- (NULL: not measured, counted as 0 until the reconcile job measures it).
-- Its writes still fire the triggers below, so usage stays right.
--
-- repo_usage holds no blob reference: it is derived from the content
-- tables, which do.

-- The logical bytes and files of each repository: the sum of its rows'
-- sizes in hosted_files, artifacts, oci_manifests and oci_blob_links, kept
-- by the triggers below in the writing transaction. reconciled_at is when
-- the reconcile job last recomputed the row.
CREATE TABLE repo_usage (
    repo          text COLLATE "C" PRIMARY KEY,
    bytes         bigint      NOT NULL DEFAULT 0,
    files         bigint      NOT NULL DEFAULT 0,
    reconciled_at timestamptz
);

-- The size of the linked blob, so OCI repositories can be counted.
ALTER TABLE oci_blob_links ADD COLUMN size bigint CHECK (size IS NULL OR size >= 0);

-- The reconcile job finds the links still to measure.
CREATE INDEX oci_blob_links_unsized ON oci_blob_links (repo, name, digest) WHERE size IS NULL;

-- usage_add adds db bytes and df files to repo r. When the change adds
-- bytes and the transaction-local setting stowhouse.quota (a JSON object
-- of repository to max bytes, set by a write that enforces a quota) names
-- r, a total over the limit raises SQLSTATE SQ001, whose DETAIL is
-- "<bytes before> <bytes added> <limit>" and whose HINT is r. The upsert holds the row until
-- commit, so concurrent writers to one repository add to each other's
-- committed totals: no update is lost, and the check is exact.
CREATE FUNCTION usage_add(r text, db bigint, df bigint) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    total bigint;
    quota text;
    lim   bigint;
BEGIN
    INSERT INTO repo_usage AS u (repo, bytes, files) VALUES (r, db, df)
    ON CONFLICT (repo) DO UPDATE SET bytes = u.bytes + EXCLUDED.bytes, files = u.files + EXCLUDED.files
    RETURNING u.bytes INTO total;
    IF db <= 0 THEN
        RETURN;
    END IF;
    quota := nullif(current_setting('stowhouse.quota', true), '');
    IF quota IS NULL THEN
        RETURN;
    END IF;
    lim := (quota::jsonb ->> r)::bigint;
    IF lim IS NOT NULL AND total > lim THEN
        RAISE EXCEPTION USING ERRCODE = 'SQ001',
            MESSAGE = format('stowhouse: repository %s is over its storage quota', r),
            DETAIL = format('%s %s %s', total - db, db, lim),
            HINT = r;
    END IF;
END
$$;

-- usage_track is the statement-level trigger of every counted table: it
-- sums the statement's transition tables by repository and applies each
-- repository's difference, in repository order (so two statements that
-- touch the same repositories lock their usage rows in the same order).
-- An update that changes no size changes nothing.
CREATE FUNCTION usage_track() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    d record;
BEGIN
    IF TG_OP = 'INSERT' THEN
        FOR d IN SELECT repo, sum(coalesce(size, 0))::bigint AS b, count(*)::bigint AS f
                 FROM usage_new GROUP BY repo ORDER BY repo COLLATE "C" LOOP
            PERFORM usage_add(d.repo, d.b, d.f);
        END LOOP;
    ELSIF TG_OP = 'DELETE' THEN
        FOR d IN SELECT repo, -sum(coalesce(size, 0))::bigint AS b, -count(*)::bigint AS f
                 FROM usage_old GROUP BY repo ORDER BY repo COLLATE "C" LOOP
            PERFORM usage_add(d.repo, d.b, d.f);
        END LOOP;
    ELSE
        FOR d IN SELECT repo, sum(b)::bigint AS b, sum(f)::bigint AS f FROM (
                     SELECT repo, coalesce(size, 0) AS b, 1 AS f FROM usage_new
                     UNION ALL
                     SELECT repo, -coalesce(size, 0), -1 FROM usage_old) x
                 GROUP BY repo HAVING sum(b) <> 0 OR sum(f) <> 0 ORDER BY repo COLLATE "C" LOOP
            PERFORM usage_add(d.repo, d.b, d.f);
        END LOOP;
    END IF;
    RETURN NULL;
END
$$;

-- The triggers come before the backfill: CREATE TRIGGER blocks writes to
-- its table until this migration commits, so every write is either in the
-- backfill (committed before) or fires a trigger (after).
CREATE TRIGGER hosted_files_usage_ins AFTER INSERT ON hosted_files
    REFERENCING NEW TABLE AS usage_new FOR EACH STATEMENT EXECUTE FUNCTION usage_track();
CREATE TRIGGER hosted_files_usage_upd AFTER UPDATE ON hosted_files
    REFERENCING OLD TABLE AS usage_old NEW TABLE AS usage_new FOR EACH STATEMENT EXECUTE FUNCTION usage_track();
CREATE TRIGGER hosted_files_usage_del AFTER DELETE ON hosted_files
    REFERENCING OLD TABLE AS usage_old FOR EACH STATEMENT EXECUTE FUNCTION usage_track();

CREATE TRIGGER artifacts_usage_ins AFTER INSERT ON artifacts
    REFERENCING NEW TABLE AS usage_new FOR EACH STATEMENT EXECUTE FUNCTION usage_track();
CREATE TRIGGER artifacts_usage_upd AFTER UPDATE ON artifacts
    REFERENCING OLD TABLE AS usage_old NEW TABLE AS usage_new FOR EACH STATEMENT EXECUTE FUNCTION usage_track();
CREATE TRIGGER artifacts_usage_del AFTER DELETE ON artifacts
    REFERENCING OLD TABLE AS usage_old FOR EACH STATEMENT EXECUTE FUNCTION usage_track();

CREATE TRIGGER oci_manifests_usage_ins AFTER INSERT ON oci_manifests
    REFERENCING NEW TABLE AS usage_new FOR EACH STATEMENT EXECUTE FUNCTION usage_track();
CREATE TRIGGER oci_manifests_usage_upd AFTER UPDATE ON oci_manifests
    REFERENCING OLD TABLE AS usage_old NEW TABLE AS usage_new FOR EACH STATEMENT EXECUTE FUNCTION usage_track();
CREATE TRIGGER oci_manifests_usage_del AFTER DELETE ON oci_manifests
    REFERENCING OLD TABLE AS usage_old FOR EACH STATEMENT EXECUTE FUNCTION usage_track();

CREATE TRIGGER oci_blob_links_usage_ins AFTER INSERT ON oci_blob_links
    REFERENCING NEW TABLE AS usage_new FOR EACH STATEMENT EXECUTE FUNCTION usage_track();
CREATE TRIGGER oci_blob_links_usage_upd AFTER UPDATE ON oci_blob_links
    REFERENCING OLD TABLE AS usage_old NEW TABLE AS usage_new FOR EACH STATEMENT EXECUTE FUNCTION usage_track();
CREATE TRIGGER oci_blob_links_usage_del AFTER DELETE ON oci_blob_links
    REFERENCING OLD TABLE AS usage_old FOR EACH STATEMENT EXECUTE FUNCTION usage_track();

INSERT INTO repo_usage (repo, bytes, files)
SELECT repo, sum(b)::bigint, sum(f)::bigint FROM (
    SELECT repo COLLATE "C" AS repo, sum(size) AS b, count(*) AS f FROM hosted_files GROUP BY repo
    UNION ALL SELECT repo COLLATE "C", sum(size), count(*) FROM artifacts GROUP BY repo
    UNION ALL SELECT repo COLLATE "C", sum(size), count(*) FROM oci_manifests GROUP BY repo
    UNION ALL SELECT repo COLLATE "C", 0, count(*) FROM oci_blob_links GROUP BY repo) x
GROUP BY repo;
