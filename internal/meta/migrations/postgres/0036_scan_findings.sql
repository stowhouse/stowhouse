-- Fleet-wide vulnerability findings (ADR 0055). Additive only: a replica
-- of the previous release runs beside this schema during a rolling
-- upgrade, and the result writes it makes fire the trigger below like any
-- other, so the tables here follow scan_results whichever release wrote.
--
-- scan_results.findings holds up to 100,000 findings per row as one JSON
-- array. A listing across repositories that filters and orders by severity
-- cannot page through that: every page would expand every array. One row
-- per finding, kept by a trigger, makes a page an index scan.
--
-- A row is one element of scan_results.findings: ordinal is its position
-- (from 1), severity its rank in meta.Severities (0 unknown to 5
-- critical), ids its identifier and aliases in lower case, for a lookup
-- by any of them, and detected_at when a scan of this SBOM by this scanner
-- first reported it (the same identifier, package, version and purl) and
-- has reported it in every successful scan since.
CREATE TABLE scan_findings (
    sbom_id        bigint      NOT NULL,
    scanner        text        NOT NULL,
    ordinal        integer     NOT NULL CHECK (ordinal > 0),
    advisory       text        NOT NULL,
    aliases        text[]      NOT NULL,
    ids            text[]      NOT NULL,
    severity       smallint    NOT NULL CHECK (severity BETWEEN 0 AND 5),
    package        text        NOT NULL,
    version        text        NOT NULL,
    purl           text        NOT NULL,
    fixed_versions text[]      NOT NULL,
    fixable        boolean     NOT NULL,
    detected_at    timestamptz NOT NULL,
    PRIMARY KEY (sbom_id, scanner, ordinal),
    FOREIGN KEY (sbom_id, scanner) REFERENCES scan_results (sbom_id, scanner) ON DELETE CASCADE
);

-- The listing's order, most severe first and then newest SBOM: a page is
-- the head of this index, and a severity filter a range of it.
CREATE INDEX scan_findings_severity ON scan_findings (severity DESC, sbom_id DESC, scanner, ordinal);
-- A lookup by advisory identifier or alias.
CREATE INDEX scan_findings_ids ON scan_findings USING gin (ids);

-- How many findings of each severity a result holds, and how many of them
-- have a fix: the summary adds these up instead of counting findings, so
-- it reads at most six rows per result.
CREATE TABLE scan_finding_counts (
    sbom_id  bigint   NOT NULL,
    scanner  text     NOT NULL,
    severity smallint NOT NULL CHECK (severity BETWEEN 0 AND 5),
    findings integer  NOT NULL CHECK (findings > 0),
    fixable  integer  NOT NULL CHECK (fixable >= 0 AND fixable <= findings),
    PRIMARY KEY (sbom_id, scanner, severity),
    FOREIGN KEY (sbom_id, scanner) REFERENCES scan_results (sbom_id, scanner) ON DELETE CASCADE
);

-- scan_findings_rows is the rows of one result's findings. A severity
-- that is not one of the six (the store validates them, so none is) reads
-- as unknown rather than failing the scan's write.
CREATE FUNCTION scan_findings_rows(findings jsonb)
    RETURNS TABLE (ordinal integer, advisory text, aliases text[], ids text[], severity smallint, package text,
        version text, purl text, fixed_versions text[], fixable boolean)
    LANGUAGE sql IMMUTABLE SET search_path FROM CURRENT AS $$
    SELECT e.ord::integer, e.f->>'id',
        ARRAY(SELECT jsonb_array_elements_text(COALESCE(e.f->'aliases', '[]'::jsonb))),
        ARRAY(SELECT lower(e.f->>'id') UNION ALL
            SELECT lower(a) FROM jsonb_array_elements_text(COALESCE(e.f->'aliases', '[]'::jsonb)) AS a),
        COALESCE(array_position(ARRAY['unknown', 'negligible', 'low', 'medium', 'high', 'critical'], e.f->>'severity') - 1, 0)::smallint,
        e.f->>'package', COALESCE(e.f->>'version', ''), COALESCE(e.f->>'purl', ''),
        ARRAY(SELECT jsonb_array_elements_text(COALESCE(e.f->'fixed_versions', '[]'::jsonb))),
        jsonb_array_length(COALESCE(e.f->'fixed_versions', '[]'::jsonb)) > 0
    FROM jsonb_array_elements(findings) WITH ORDINALITY AS e(f, ord)
$$;

-- A result whose findings were written (an insert, or an update that sets
-- the column to another value) replaces its rows. A finding the result
-- already held keeps its detected_at; a new one takes the scan's time.
CREATE FUNCTION scan_findings_sync() RETURNS trigger LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.findings = OLD.findings THEN
        RETURN NULL;
    END IF;
    INSERT INTO scan_findings (sbom_id, scanner, ordinal, advisory, aliases, ids, severity, package, version, purl,
            fixed_versions, fixable, detected_at)
        SELECT NEW.sbom_id, NEW.scanner, n.ordinal, n.advisory, n.aliases, n.ids, n.severity, n.package, n.version, n.purl,
            n.fixed_versions, n.fixable, COALESCE(o.detected_at, NEW.scanned_at, NEW.attempted_at)
        FROM scan_findings_rows(NEW.findings) n
        LEFT JOIN (SELECT advisory, package, version, purl, min(detected_at) AS detected_at FROM scan_findings
                WHERE sbom_id = NEW.sbom_id AND scanner = NEW.scanner GROUP BY advisory, package, version, purl) o
            USING (advisory, package, version, purl)
    ON CONFLICT (sbom_id, scanner, ordinal) DO UPDATE SET
        advisory = EXCLUDED.advisory, aliases = EXCLUDED.aliases, ids = EXCLUDED.ids, severity = EXCLUDED.severity,
        package = EXCLUDED.package, version = EXCLUDED.version, purl = EXCLUDED.purl,
        fixed_versions = EXCLUDED.fixed_versions, fixable = EXCLUDED.fixable, detected_at = EXCLUDED.detected_at;
    DELETE FROM scan_findings WHERE sbom_id = NEW.sbom_id AND scanner = NEW.scanner
        AND ordinal > jsonb_array_length(NEW.findings);
    DELETE FROM scan_finding_counts WHERE sbom_id = NEW.sbom_id AND scanner = NEW.scanner;
    INSERT INTO scan_finding_counts (sbom_id, scanner, severity, findings, fixable)
        SELECT NEW.sbom_id, NEW.scanner, severity, count(*), count(*) FILTER (WHERE fixable)
        FROM scan_findings WHERE sbom_id = NEW.sbom_id AND scanner = NEW.scanner GROUP BY severity;
    RETURN NULL;
END;
$$;
CREATE TRIGGER scan_findings_sync AFTER INSERT OR UPDATE OF findings ON scan_results
    FOR EACH ROW EXECUTE FUNCTION scan_findings_sync();

-- The results stored before this migration. When each finding was first
-- reported was not recorded, so it is taken as the result's last scan.
INSERT INTO scan_findings (sbom_id, scanner, ordinal, advisory, aliases, ids, severity, package, version, purl,
        fixed_versions, fixable, detected_at)
    SELECT r.sbom_id, r.scanner, n.ordinal, n.advisory, n.aliases, n.ids, n.severity, n.package, n.version, n.purl,
        n.fixed_versions, n.fixable, r.scanned_at
    FROM scan_results r CROSS JOIN LATERAL scan_findings_rows(r.findings) n
    WHERE r.scanned_at IS NOT NULL;
INSERT INTO scan_finding_counts (sbom_id, scanner, severity, findings, fixable)
    SELECT sbom_id, scanner, severity, count(*), count(*) FILTER (WHERE fixable)
    FROM scan_findings GROUP BY sbom_id, scanner, severity;

-- A full rescan an admin asked for (ADR 0055): the rescan loop treats
-- every result last attempted before rescan_requested_at as due, and
-- records in rescan_finished_at the round that got through them. The
-- request is pending while rescan_finished_at is unset or earlier.
ALTER TABLE scan_state
    ADD COLUMN rescan_requested_at timestamptz,
    ADD COLUMN rescan_requested_by text NOT NULL DEFAULT '',
    ADD COLUMN rescan_finished_at  timestamptz,
    ADD CHECK (rescan_finished_at IS NULL OR rescan_requested_at IS NOT NULL);

-- The summary counts the promotions a vulnerability rule refused in a
-- recent window. Refusals are a small share of the log, which is mostly
-- serves and decisions, so the index stays small.
CREATE INDEX audit_log_promote_refuse ON audit_log (occurred_at) WHERE action = 'promote_refuse';
