-- The SHA-1 of a proxy's cached artifacts (issue #348, ADR 0075), so that
-- the asset search finds a cached file by it as it finds a hosted one.
-- Additive only: a replica of the previous release runs beside this schema
-- during a rolling upgrade, names its columns when it reads and writes
-- artifacts, and so leaves this one NULL.
--
-- NULL means the SHA-1 is not known: an artifact cached before this
-- migration or by a previous-release replica, or one a bundle import
-- brought. SHA-1 is for looking files up, never for checking them.

-- ADD COLUMN takes ACCESS EXCLUSIVE, which waits for every open
-- transaction that touched artifacts and blocks every later one meanwhile.
-- Fail fast instead of queueing (as migration 0042 does). The indexes are
-- a migration of their own, so that this lock is not held while they build.
SET LOCAL lock_timeout = '5s';

-- artifacts can be huge. A nullable column with no default changes only
-- the catalog: no rewrite and no scan. So no CHECK of its length, which
-- ADD COLUMN would validate by scanning the table.
ALTER TABLE artifacts ADD COLUMN sha1 bytea;

-- A previous-release replica that replaces an artifact's content sets its
-- digest and not its SHA-1, which would then be the old content's: forget
-- it. The current release sets both.
CREATE FUNCTION artifacts_sha1_reset() RETURNS trigger LANGUAGE plpgsql
SET search_path FROM CURRENT AS $$
BEGIN
    NEW.sha1 := NULL;
    RETURN NEW;
END
$$;
CREATE TRIGGER artifacts_sha1_reset BEFORE UPDATE OF digest ON artifacts
    FOR EACH ROW WHEN (NEW.digest IS DISTINCT FROM OLD.digest AND NEW.sha1 IS NOT DISTINCT FROM OLD.sha1 AND NEW.sha1 IS NOT NULL)
    EXECUTE FUNCTION artifacts_sha1_reset();
