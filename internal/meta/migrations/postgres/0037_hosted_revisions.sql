-- A revision marker per hosted repository (ADR 0048, ADR 0050): the time
-- of the last change to the repository's files, which never goes back.
-- The indexes stowhouse generates and signs for hosted apt and rpm
-- repositories are dated by it. apt, dnf and stowhouse's own rpm proxy
-- (ADR 0047) refuse signed metadata older than what they hold as a
-- replay, so the date must move forward on every change: an upload, a
-- deletion (a retention deletion included), a promotion in or out, and a
-- bundle import or replication, which keep the times their files were
-- first uploaded at and may replace a file with an older one.
--
-- Until this migration the date was the newest file's time together with
-- the newest deletion and import in the audit log and the newest
-- promotion. The audit log is written after the fact and best-effort (an
-- event is lost when its queue is full or its write fails), so a change
-- could be dated early for good. The marker is advanced by the triggers
-- below in the transaction of the write itself, whoever writes: a replica
-- of an earlier release beside this schema advances it too.
CREATE TABLE hosted_revisions (
    repo       text COLLATE "C" PRIMARY KEY,
    changed_at timestamptz NOT NULL
);

-- hosted_revision_advance moves the marker of repo r to the latest of
-- what it holds, the database's clock and at (the newest time a written
-- file carries: the publishing replica's clock, which may be ahead of the
-- database's). The upsert holds the row until commit, so the writers of
-- one repository advance it one after another, each from the value the
-- one before committed: the marker follows commit order, whatever order
-- the writes were timestamped in.
CREATE FUNCTION hosted_revision_advance(r text, at timestamptz) RETURNS void LANGUAGE sql
SET search_path FROM CURRENT AS $$
    INSERT INTO hosted_revisions AS h (repo, changed_at)
    VALUES (r, GREATEST(clock_timestamp(), at))
    ON CONFLICT (repo) DO UPDATE SET changed_at = GREATEST(h.changed_at, clock_timestamp(), at);
$$;

-- hosted_revision_track is the statement-level trigger of hosted_files: it
-- advances the marker of every repository the statement changed a row of,
-- in repository order (so two statements that touch the same repositories
-- lock their markers in the same order). A statement that changes no row
-- advances nothing.
CREATE FUNCTION hosted_revision_track() RETURNS trigger LANGUAGE plpgsql
SET search_path FROM CURRENT AS $$
DECLARE
    d record;
BEGIN
    IF TG_OP = 'DELETE' THEN
        FOR d IN SELECT repo FROM revision_old GROUP BY repo ORDER BY repo COLLATE "C" LOOP
            PERFORM hosted_revision_advance(d.repo, NULL);
        END LOOP;
    ELSE
        FOR d IN SELECT repo, max(created_at) AS at FROM revision_new GROUP BY repo ORDER BY repo COLLATE "C" LOOP
            PERFORM hosted_revision_advance(d.repo, d.at);
        END LOOP;
    END IF;
    RETURN NULL;
END
$$;

-- The triggers come before the backfill: CREATE TRIGGER blocks writes to
-- its table until this migration commits, so every write is either in the
-- backfill (committed before) or fires a trigger (after).
CREATE TRIGGER hosted_files_revision_ins AFTER INSERT ON hosted_files
    REFERENCING NEW TABLE AS revision_new FOR EACH STATEMENT EXECUTE FUNCTION hosted_revision_track();
CREATE TRIGGER hosted_files_revision_upd AFTER UPDATE ON hosted_files
    REFERENCING NEW TABLE AS revision_new FOR EACH STATEMENT EXECUTE FUNCTION hosted_revision_track();
CREATE TRIGGER hosted_files_revision_del AFTER DELETE ON hosted_files
    REFERENCING OLD TABLE AS revision_old FOR EACH STATEMENT EXECUTE FUNCTION hosted_revision_track();

-- The backfill is what the indexes were dated by until now, so no
-- repository's date goes back at the upgrade: the newest file, the newest
-- deletion and import the audit log still holds, and the newest promotion
-- into or out of the repository. Only repositories that hold or held
-- hosted files get a row (the audit log and the promotions log also name
-- proxy and OCI repositories, whose rows nothing would read).
INSERT INTO hosted_revisions (repo, changed_at)
SELECT repo, max(at) FROM (
    SELECT repo COLLATE "C" AS repo, max(created_at) AS at FROM hosted_files GROUP BY repo
    UNION ALL
    SELECT repo COLLATE "C", max(occurred_at) FROM audit_log
    WHERE action IN ('hosted_delete', 'import') GROUP BY repo
    UNION ALL
    SELECT source_repo, max(promoted_at) FROM promotions GROUP BY source_repo
    UNION ALL
    SELECT target_repo, max(promoted_at) FROM promotions GROUP BY target_repo
) x GROUP BY repo;
