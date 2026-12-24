-- Replication follow-ups (issue 146, ADR 0045 as amended). Additive only:
-- a replica of the previous release runs beside this schema during a
-- rolling upgrade, never reads the new columns, and writes rows without
-- them (their defaults then apply).

-- The promotions log travels with the versions and manifests it names
-- (ADR 0045 section 3): a log row written here records a change of every
-- hosted version (repo, name, version) and of every OCI manifest the row
-- lists (files with the path "manifests/sha256:<hex>") that either of its
-- repositories holds, so the feed sends them again with the row. A
-- promotion already changes the rows it copies or moves; this adds the
-- source side of a copy, whose rows a promotion leaves as they are, and
-- the rows of a log row a bundle import wrote. A row of a version neither
-- repository holds any more (the source side of a move) records nothing:
-- that key's change is its delete.
CREATE FUNCTION repository_promotion_changed(p_repo text, p_name text, p_version text, p_files jsonb) RETURNS void
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE
    r record;
BEGIN
    IF EXISTS (SELECT 1 FROM hosted_versions v WHERE v.repo = p_repo AND v.name = p_name AND v.version = p_version) THEN
        PERFORM repository_change(p_repo, 'hosted_version', ARRAY[p_repo, p_name, p_version]);
    END IF;
    FOR r IN SELECT m.digest FROM oci_manifests m
             WHERE m.repo = p_repo AND m.name = p_name AND digest_text(m.digest) IN (
                 SELECT substr(f->>'path', 11) FROM jsonb_array_elements(p_files) AS f
                 WHERE f->>'path' LIKE 'manifests/sha256:%') LOOP
        PERFORM repository_change(p_repo, 'oci_manifest', ARRAY[p_repo, p_name, digest_text(r.digest)]);
    END LOOP;
END
$$;

CREATE FUNCTION repository_changes_promotions() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF NOT repository_changes_enabled() THEN
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        PERFORM repository_promotion_changed(OLD.source_repo, OLD.name, OLD.version, OLD.files);
        PERFORM repository_promotion_changed(OLD.target_repo, OLD.name, OLD.version, OLD.files);
    END IF;
    IF TG_OP <> 'DELETE' THEN
        PERFORM repository_promotion_changed(NEW.source_repo, NEW.name, NEW.version, NEW.files);
        PERFORM repository_promotion_changed(NEW.target_repo, NEW.name, NEW.version, NEW.files);
    END IF;
    RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER repository_changes AFTER INSERT OR UPDATE OR DELETE ON promotions
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION repository_changes_promotions();

-- A parked refusal (ADR 0045 section 8): a retried record whose blob the
-- source answered 404 for. parked_at is when the blob was first found
-- gone and parked_until the time before which the puller does not ask
-- the source for it again, so a parked record costs no request per
-- round, on whichever replica pulls. Both NULL for a record that is not
-- parked, and for rows a replica of the previous release wrote.
ALTER TABLE replication_refusals ADD COLUMN parked_at timestamptz;
ALTER TABLE replication_refusals ADD COLUMN parked_until timestamptz;

-- How far a target has reported its clients' downloads back to its
-- source (ADR 0045 section 5): every access row of the repository with
-- last_accessed before this time has been sent. NULL: nothing was. The
-- puller's state writes leave the column as it is; only
-- SetReplicationAccessReported moves it.
ALTER TABLE replication_state ADD COLUMN access_reported_at timestamptz;
