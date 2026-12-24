-- Storage usage per repository and namespace, and namespace quotas (ADR
-- 0044, "Amendment: per-namespace quotas"). Additive: a replica of the
-- previous release never reads repo_namespace_usage and sets no namespace
-- limit, and its writes still fire the triggers below, so the counters
-- stay right during a rolling upgrade.
--
-- repo_namespace_usage holds no blob reference: it is derived from the
-- content tables, which do.

-- The logical bytes and files of each namespace of a hosted repository:
-- the sum of the sizes of its rows in hosted_files, oci_manifests and
-- oci_blob_links whose name is in the namespace, kept by the triggers
-- below in the writing transaction. Proxy content (artifacts) has no
-- namespace quota and is not counted here.
CREATE TABLE repo_namespace_usage (
    repo      text COLLATE "C" NOT NULL,
    namespace text COLLATE "C" NOT NULL,
    bytes     bigint NOT NULL DEFAULT 0,
    files     bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (repo, namespace)
);

-- usage_namespace is the fixed namespace of a name: its first path
-- segment, or the Maven groupId. An OCI image name always has one (the
-- whole name of an image without a slash). A hosted file's package name
-- has one when it has a slash, an npm scope ("@scope" of "@scope/pkg") or
-- a generic file's first directory, or else a colon, the groupId of a
-- Maven "groupId:artifactId". An unscoped npm package, a PyPI project, a
-- deb or rpm package and a generic file at the root have none (''), and
-- are counted in no namespace. meta.HostedNamespace and meta.OCINamespace
-- are the same rule in Go.
CREATE FUNCTION usage_namespace(name text, oci boolean) RETURNS text LANGUAGE sql IMMUTABLE
SET search_path FROM CURRENT AS $$
    SELECT CASE WHEN oci OR position('/' in name) > 0 THEN split_part(name, '/', 1)
                WHEN position(':' in name) > 0 THEN split_part(name, ':', 1)
                ELSE '' END
$$;

-- usage_namespace_add adds db bytes and df files to namespace ns of repo
-- r. When the change adds bytes and the transaction-local setting
-- stowhouse.namespace_quota (a JSON object of repository to an object of
-- namespace to max bytes, set by a write that enforces namespace quotas)
-- names ns under r, a total over the limit raises SQLSTATE SQ002, whose
-- DETAIL is "<bytes before> <bytes added> <limit> <namespace>" and whose
-- HINT is r. The row is only ever locked by a transaction that holds r's
-- repo_usage row (the usage_track trigger of the same statement fires
-- first and takes it, also for an update that changes no repository
-- total), so the check is exact.
CREATE FUNCTION usage_namespace_add(r text, ns text, db bigint, df bigint) RETURNS void LANGUAGE plpgsql
SET search_path FROM CURRENT AS $$
DECLARE
    total bigint;
    quota text;
    lim   bigint;
BEGIN
    INSERT INTO repo_namespace_usage AS u (repo, namespace, bytes, files) VALUES (r, ns, db, df)
    ON CONFLICT (repo, namespace) DO UPDATE SET bytes = u.bytes + EXCLUDED.bytes, files = u.files + EXCLUDED.files
    RETURNING u.bytes INTO total;
    IF db <= 0 THEN
        RETURN;
    END IF;
    quota := nullif(current_setting('stowhouse.namespace_quota', true), '');
    IF quota IS NULL THEN
        RETURN;
    END IF;
    lim := (quota::jsonb -> r ->> ns)::bigint;
    IF lim IS NOT NULL AND total > lim THEN
        RAISE EXCEPTION USING ERRCODE = 'SQ002',
            MESSAGE = format('stowhouse: namespace %s of repository %s is over its storage quota', ns, r),
            DETAIL = format('%s %s %s %s', total - db, db, lim, ns),
            HINT = r;
    END IF;
END
$$;

-- usage_track (0020_usage) is replaced so that an update takes the usage
-- row of every repository whose namespace counters it changes, and not
-- only of those whose totals it changes: a rename into another namespace
-- changes no repository total, and usage_namespace_track would take that
-- repository's row after the rows of the repositories that did change,
-- out of repository order. Two statements over the same repositories
-- could then wait on each other. Here every row a statement needs is
-- taken once, in repository order, before any namespace row.
--
-- The insert and delete branches, and the update of artifacts (proxy
-- content, in no namespace), are as in 0020_usage.
CREATE OR REPLACE FUNCTION usage_track() RETURNS trigger LANGUAGE plpgsql
SET search_path FROM CURRENT AS $$
DECLARE
    d   record;
    oci boolean := TG_TABLE_NAME <> 'hosted_files';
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
    ELSIF TG_TABLE_NAME = 'artifacts' THEN
        FOR d IN SELECT repo, sum(b)::bigint AS b, sum(f)::bigint AS f FROM (
                     SELECT repo, coalesce(size, 0) AS b, 1 AS f FROM usage_new
                     UNION ALL
                     SELECT repo, -coalesce(size, 0), -1 FROM usage_old) x
                 GROUP BY repo HAVING sum(b) <> 0 OR sum(f) <> 0 ORDER BY repo COLLATE "C" LOOP
            PERFORM usage_add(d.repo, d.b, d.f);
        END LOOP;
    ELSE
        -- moved: the statement changes a namespace counter of the
        -- repository. usage_add of nothing still takes the row.
        FOR d IN SELECT repo, sum(b)::bigint AS b, sum(f)::bigint AS f FROM (
                     SELECT repo, sum(b) AS b, sum(f) AS f, ns <> '' AND (sum(b) <> 0 OR sum(f) <> 0) AS moved FROM (
                         SELECT repo, usage_namespace(name, oci) AS ns, coalesce(size, 0) AS b, 1 AS f FROM usage_new
                         UNION ALL
                         SELECT repo, usage_namespace(name, oci), -coalesce(size, 0), -1 FROM usage_old) x
                     GROUP BY repo, ns) y
                 GROUP BY repo HAVING sum(b) <> 0 OR sum(f) <> 0 OR bool_or(moved) ORDER BY repo COLLATE "C" LOOP
            PERFORM usage_add(d.repo, d.b, d.f);
        END LOOP;
    END IF;
    RETURN NULL;
END
$$;

-- usage_namespace_track is the statement-level trigger of the hosted
-- counted tables; its argument is 'oci' for the OCI tables. It sums the
-- statement's transition tables by repository and namespace and applies
-- each difference, in (repository, namespace) order. An update that
-- changes no size changes nothing.
CREATE FUNCTION usage_namespace_track() RETURNS trigger LANGUAGE plpgsql
SET search_path FROM CURRENT AS $$
DECLARE
    d      record;
    oci    boolean := TG_ARGV[0] = 'oci';
    locked text;
BEGIN
    IF TG_OP = 'INSERT' THEN
        FOR d IN SELECT repo, ns, sum(b)::bigint AS b, sum(f)::bigint AS f FROM (
                     SELECT repo, usage_namespace(name, oci) AS ns, coalesce(size, 0) AS b, 1 AS f FROM usage_new) x
                 WHERE ns <> '' GROUP BY repo, ns ORDER BY repo COLLATE "C", ns COLLATE "C" LOOP
            PERFORM usage_namespace_add(d.repo, d.ns, d.b, d.f);
        END LOOP;
    ELSIF TG_OP = 'DELETE' THEN
        FOR d IN SELECT repo, ns, sum(b)::bigint AS b, sum(f)::bigint AS f FROM (
                     SELECT repo, usage_namespace(name, oci) AS ns, -coalesce(size, 0) AS b, -1 AS f FROM usage_old) x
                 WHERE ns <> '' GROUP BY repo, ns ORDER BY repo COLLATE "C", ns COLLATE "C" LOOP
            PERFORM usage_namespace_add(d.repo, d.ns, d.b, d.f);
        END LOOP;
    ELSE
        FOR d IN SELECT repo, ns, sum(b)::bigint AS b, sum(f)::bigint AS f FROM (
                     SELECT repo, usage_namespace(name, oci) AS ns, coalesce(size, 0) AS b, 1 AS f FROM usage_new
                     UNION ALL
                     SELECT repo, usage_namespace(name, oci), -coalesce(size, 0), -1 FROM usage_old) x
                 WHERE ns <> '' GROUP BY repo, ns HAVING sum(b) <> 0 OR sum(f) <> 0
                 ORDER BY repo COLLATE "C", ns COLLATE "C" LOOP
            -- usage_track above has taken the repository's usage row,
            -- in repository order. This repeats it for a write that ran
            -- usage_track as 0020_usage defined it, so that a namespace
            -- row is never written without it (reconcile relies on that);
            -- a row this transaction holds is not waited for.
            IF d.repo IS DISTINCT FROM locked THEN
                INSERT INTO repo_usage AS u (repo) VALUES (d.repo) ON CONFLICT (repo) DO UPDATE SET repo = u.repo;
                locked := d.repo;
            END IF;
            PERFORM usage_namespace_add(d.repo, d.ns, d.b, d.f);
        END LOOP;
    END IF;
    RETURN NULL;
END
$$;

-- The triggers are named to sort after the usage_track triggers of
-- 0020_usage ("usage_" sorts before "usagens_"): Postgres fires the
-- triggers of one event in name order, so a statement takes its
-- repository's repo_usage row before any namespace row.
--
-- They come before the backfill: CREATE TRIGGER blocks writes to its table
-- until this migration commits, so every write is either in the backfill
-- (committed before) or fires a trigger (after).
CREATE TRIGGER hosted_files_usagens_ins AFTER INSERT ON hosted_files
    REFERENCING NEW TABLE AS usage_new FOR EACH STATEMENT EXECUTE FUNCTION usage_namespace_track('hosted');
CREATE TRIGGER hosted_files_usagens_upd AFTER UPDATE ON hosted_files
    REFERENCING OLD TABLE AS usage_old NEW TABLE AS usage_new FOR EACH STATEMENT EXECUTE FUNCTION usage_namespace_track('hosted');
CREATE TRIGGER hosted_files_usagens_del AFTER DELETE ON hosted_files
    REFERENCING OLD TABLE AS usage_old FOR EACH STATEMENT EXECUTE FUNCTION usage_namespace_track('hosted');

CREATE TRIGGER oci_manifests_usagens_ins AFTER INSERT ON oci_manifests
    REFERENCING NEW TABLE AS usage_new FOR EACH STATEMENT EXECUTE FUNCTION usage_namespace_track('oci');
CREATE TRIGGER oci_manifests_usagens_upd AFTER UPDATE ON oci_manifests
    REFERENCING OLD TABLE AS usage_old NEW TABLE AS usage_new FOR EACH STATEMENT EXECUTE FUNCTION usage_namespace_track('oci');
CREATE TRIGGER oci_manifests_usagens_del AFTER DELETE ON oci_manifests
    REFERENCING OLD TABLE AS usage_old FOR EACH STATEMENT EXECUTE FUNCTION usage_namespace_track('oci');

CREATE TRIGGER oci_blob_links_usagens_ins AFTER INSERT ON oci_blob_links
    REFERENCING NEW TABLE AS usage_new FOR EACH STATEMENT EXECUTE FUNCTION usage_namespace_track('oci');
CREATE TRIGGER oci_blob_links_usagens_upd AFTER UPDATE ON oci_blob_links
    REFERENCING OLD TABLE AS usage_old NEW TABLE AS usage_new FOR EACH STATEMENT EXECUTE FUNCTION usage_namespace_track('oci');
CREATE TRIGGER oci_blob_links_usagens_del AFTER DELETE ON oci_blob_links
    REFERENCING OLD TABLE AS usage_old FOR EACH STATEMENT EXECUTE FUNCTION usage_namespace_track('oci');

INSERT INTO repo_namespace_usage (repo, namespace, bytes, files)
SELECT repo, ns, sum(b)::bigint, sum(f)::bigint FROM (
    SELECT repo COLLATE "C" AS repo, usage_namespace(name, false) COLLATE "C" AS ns, size AS b, 1 AS f FROM hosted_files
    UNION ALL SELECT repo COLLATE "C", usage_namespace(name, true) COLLATE "C", size, 1 FROM oci_manifests
    UNION ALL SELECT repo COLLATE "C", usage_namespace(name, true) COLLATE "C", coalesce(size, 0), 1 FROM oci_blob_links) x
WHERE ns <> ''
GROUP BY repo, ns;
