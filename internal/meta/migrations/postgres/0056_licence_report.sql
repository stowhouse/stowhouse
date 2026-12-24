-- The licence report (issue #370, ADR 0089). Additive only: a replica of
-- the previous release runs beside this schema during a rolling upgrade
-- and names its columns when it reads and writes the tables here.

-- CREATE TRIGGER blocks writes to its table until the migration commits,
-- and ADD COLUMN reads too. Fail fast instead of queueing behind an open
-- transaction (as migration 0051 does).
SET LOCAL lock_timeout = '5s';

-- How many components of an SBOM have the same declared licences: the
-- report adds these up instead of reading every component. A component the
-- document lists more than once with the same name, version, purl and
-- licences counts once. first_ordinal is the first component's, and the
-- key because licences can be longer than an index entry.
CREATE TABLE sbom_licences (
    sbom_id       bigint  NOT NULL REFERENCES sboms (id) ON DELETE CASCADE,
    first_ordinal integer NOT NULL CHECK (first_ordinal >= 0),
    licences      text[]  NOT NULL,
    components    integer NOT NULL CHECK (components > 0),
    PRIMARY KEY (sbom_id, first_ordinal)
);

-- An SBOM's components are written once, by one statement, and never
-- changed, so a trigger on inserts keeps the rows whichever release wrote.
CREATE FUNCTION sbom_licences_sync() RETURNS trigger LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    INSERT INTO sbom_licences (sbom_id, first_ordinal, licences, components)
        SELECT sbom_id, min(ordinal), licences, count(DISTINCT (name, version, purl))
        FROM added GROUP BY sbom_id, licences;
    RETURN NULL;
END;
$$;
CREATE TRIGGER sbom_licences_sync AFTER INSERT ON sbom_components
    REFERENCING NEW TABLE AS added
    FOR EACH STATEMENT EXECUTE FUNCTION sbom_licences_sync();

-- The SBOMs stored before this migration.
INSERT INTO sbom_licences (sbom_id, first_ordinal, licences, components)
    SELECT sbom_id, min(ordinal), licences, count(DISTINCT (name, version, purl))
    FROM sbom_components GROUP BY sbom_id, licences;

-- The licences the package of a proxy's cached artifact declares, as the
-- licence rule reads them. NULL means that they are not recorded: a file
-- cached before this migration or by a previous-release replica, one whose
-- format has no such declaration, or one that did not say. An empty array
-- means that the package declares none. artifacts can be huge, and a
-- nullable column with no default changes only the catalog. It comes last,
-- so that its lock, which stops downloads, is held for a moment only.
ALTER TABLE artifacts ADD COLUMN licences text[];

-- A previous-release replica that replaces an artifact's content sets its
-- digest and not its licences, which would then be the old content's:
-- forget them. The current release records them again at the next download.
CREATE FUNCTION artifacts_licences_reset() RETURNS trigger LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    NEW.licences := NULL;
    RETURN NEW;
END
$$;
CREATE TRIGGER artifacts_licences_reset BEFORE UPDATE OF digest ON artifacts
    FOR EACH ROW WHEN (NEW.digest IS DISTINCT FROM OLD.digest AND NEW.licences IS NOT DISTINCT FROM OLD.licences AND NEW.licences IS NOT NULL)
    EXECUTE FUNCTION artifacts_licences_reset();
