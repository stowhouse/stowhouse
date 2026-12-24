-- Quotas judge a transaction's net change at its commit, and refuse growth
-- while blob links are unmeasured (ADR 0044, amendment "The check at the
-- end of the transaction"). Additive: no table or column changes, and a
-- replica of the previous release, which sets the same two settings, is
-- held to its limits by the same deferred checks (it answers the refusal
-- of unmeasured links, SQLSTATE SQ003, as a failure).
--
-- Until now usage_add and usage_namespace_add raised as soon as one
-- statement took a counter over its limit. A publish writes one statement
-- per file, so a replacement of several files was refused on a total it
-- only passed through. The two functions now only count, and note what
-- the transaction has added so far; the limits are checked once, by
-- deferred constraint triggers on the two counter tables, when the
-- transaction commits.

-- usage_net_add adds db bytes to what this transaction has added to
-- namespace ns of repo r ('' for the repository itself) in the
-- transaction-local setting stowhouse.usage_net, a JSON object of
-- repository to an object of namespace to bytes. Like every setting it is
-- restored when a savepoint is rolled back, with the counter rows.
CREATE FUNCTION usage_net_add(r text, ns text, db bigint) RETURNS void LANGUAGE plpgsql
SET search_path FROM CURRENT AS $$
DECLARE
    net jsonb := coalesce(nullif(current_setting('stowhouse.usage_net', true), ''), '{}')::jsonb;
BEGIN
    net := jsonb_set(net, ARRAY[r],
        coalesce(net -> r, '{}'::jsonb) || jsonb_build_object(ns, coalesce((net -> r ->> ns)::bigint, 0) + db));
    PERFORM set_config('stowhouse.usage_net', net::text, true);
END
$$;

-- usage_add (0020_usage) adds db bytes and df files to repo r. It no
-- longer checks the limit: when the transaction enforces one for r
-- (stowhouse.quota names it), it notes the bytes for usage_quota_check.
-- The upsert holds the row until commit, as before, so the check at the
-- commit is exact.
CREATE OR REPLACE FUNCTION usage_add(r text, db bigint, df bigint) RETURNS void LANGUAGE plpgsql
SET search_path FROM CURRENT AS $$
DECLARE
    quota text;
BEGIN
    INSERT INTO repo_usage AS u (repo, bytes, files) VALUES (r, db, df)
    ON CONFLICT (repo) DO UPDATE SET bytes = u.bytes + EXCLUDED.bytes, files = u.files + EXCLUDED.files;
    IF db = 0 THEN
        RETURN;
    END IF;
    quota := nullif(current_setting('stowhouse.quota', true), '');
    IF quota IS NOT NULL AND quota::jsonb ? r THEN
        PERFORM usage_net_add(r, '', db);
    END IF;
END
$$;

-- usage_namespace_add (0029_namespace_quotas), likewise, for namespace ns
-- of repo r and the setting stowhouse.namespace_quota.
CREATE OR REPLACE FUNCTION usage_namespace_add(r text, ns text, db bigint, df bigint) RETURNS void LANGUAGE plpgsql
SET search_path FROM CURRENT AS $$
DECLARE
    quota text;
BEGIN
    INSERT INTO repo_namespace_usage AS u (repo, namespace, bytes, files) VALUES (r, ns, db, df)
    ON CONFLICT (repo, namespace) DO UPDATE SET bytes = u.bytes + EXCLUDED.bytes, files = u.files + EXCLUDED.files;
    IF db = 0 THEN
        RETURN;
    END IF;
    quota := nullif(current_setting('stowhouse.namespace_quota', true), '');
    IF quota IS NOT NULL AND quota::jsonb -> r ? ns THEN
        PERFORM usage_net_add(r, ns, db);
    END IF;
END
$$;

-- usage_quota_check is the deferred check of a repository's limit, run at
-- the commit for each write of its repo_usage row by a transaction that
-- set stowhouse.quota. A transaction that added bytes to the repository,
-- net of what it freed, is refused
--
--   * with SQLSTATE SQ001 when the repository's total is over its limit;
--     DETAIL is "<bytes before> <bytes added> <limit>" and HINT the
--     repository, as before, with the transaction's net change for the
--     bytes added;
--   * with SQLSTATE SQ003 when the repository holds a blob link whose
--     size was never measured (size IS NULL), which the total counts as
--     nothing: the limit cannot be checked until the usage reconcile has
--     measured it. DETAIL is "<limit>" and HINT the repository.
--
-- A transaction that frees bytes or adds none is never refused.
CREATE FUNCTION usage_quota_check() RETURNS trigger LANGUAGE plpgsql
SET search_path FROM CURRENT AS $$
DECLARE
    r     text := NEW.repo;
    quota text := nullif(current_setting('stowhouse.quota', true), '');
    lim   bigint;
    net   bigint;
    total bigint;
BEGIN
    IF quota IS NULL THEN
        RETURN NULL;
    END IF;
    lim := (quota::jsonb ->> r)::bigint;
    net := (nullif(current_setting('stowhouse.usage_net', true), '')::jsonb -> r ->> '')::bigint;
    IF lim IS NULL OR net IS NULL OR net <= 0 THEN
        RETURN NULL;
    END IF;
    SELECT bytes INTO total FROM repo_usage WHERE repo = r;
    IF total > lim THEN
        RAISE EXCEPTION USING ERRCODE = 'SQ001',
            MESSAGE = format('stowhouse: repository %s is over its storage quota', r),
            DETAIL = format('%s %s %s', total - net, net, lim),
            HINT = r;
    END IF;
    IF EXISTS (SELECT 1 FROM oci_blob_links WHERE repo = r AND size IS NULL) THEN
        RAISE EXCEPTION USING ERRCODE = 'SQ003',
            MESSAGE = format('stowhouse: repository %s holds blob links that are not measured yet', r),
            DETAIL = format('%s', lim),
            HINT = r;
    END IF;
    RETURN NULL;
END
$$;

-- usage_namespace_quota_check is the same for a namespace's limit and the
-- setting stowhouse.namespace_quota: SQLSTATE SQ002 with DETAIL "<bytes
-- before> <bytes added> <limit> <namespace>", or SQ003 with DETAIL
-- "<limit> <namespace>" while the namespace holds an unmeasured blob link.
CREATE FUNCTION usage_namespace_quota_check() RETURNS trigger LANGUAGE plpgsql
SET search_path FROM CURRENT AS $$
DECLARE
    r     text := NEW.repo;
    ns    text := NEW.namespace;
    quota text := nullif(current_setting('stowhouse.namespace_quota', true), '');
    lim   bigint;
    net   bigint;
    total bigint;
BEGIN
    IF quota IS NULL THEN
        RETURN NULL;
    END IF;
    lim := (quota::jsonb -> r ->> ns)::bigint;
    net := (nullif(current_setting('stowhouse.usage_net', true), '')::jsonb -> r ->> ns)::bigint;
    IF lim IS NULL OR net IS NULL OR net <= 0 THEN
        RETURN NULL;
    END IF;
    SELECT bytes INTO total FROM repo_namespace_usage WHERE repo = r AND namespace = ns;
    IF total > lim THEN
        RAISE EXCEPTION USING ERRCODE = 'SQ002',
            MESSAGE = format('stowhouse: namespace %s of repository %s is over its storage quota', ns, r),
            DETAIL = format('%s %s %s %s', total - net, net, lim, ns),
            HINT = r;
    END IF;
    IF EXISTS (SELECT 1 FROM oci_blob_links WHERE repo = r AND size IS NULL AND usage_namespace(name, true) = ns) THEN
        RAISE EXCEPTION USING ERRCODE = 'SQ003',
            MESSAGE = format('stowhouse: namespace %s of repository %s holds blob links that are not measured yet', ns, r),
            DETAIL = format('%s %s', lim, ns),
            HINT = r;
    END IF;
    RETURN NULL;
END
$$;

-- The checks are queued only by a transaction that enforces a limit (the
-- WHEN clause is evaluated when the row is written), so every other write
-- pays nothing at its commit. Deferred triggers fire in the order their
-- events were queued and a statement writes its repository's row before
-- any namespace row, so a write over both limits is still refused by the
-- repository's.
CREATE CONSTRAINT TRIGGER repo_usage_quota AFTER INSERT OR UPDATE ON repo_usage
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (nullif(current_setting('stowhouse.quota', true), '') IS NOT NULL)
    EXECUTE FUNCTION usage_quota_check();
CREATE CONSTRAINT TRIGGER repo_namespace_usage_quota AFTER INSERT OR UPDATE ON repo_namespace_usage
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (nullif(current_setting('stowhouse.namespace_quota', true), '') IS NOT NULL)
    EXECUTE FUNCTION usage_namespace_quota_check();
