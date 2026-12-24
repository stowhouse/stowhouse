-- Vulnerability scan results (M4, ADR 0042). Additive only: a replica of
-- the previous release runs beside this schema during a rolling upgrade
-- and never reads these objects.
--
-- scan_generation is drawn only when a result's findings change (or an
-- SBOM's first scan succeeds); its last value is the vulnerability rule's
-- state token, so it must only grow.
CREATE SEQUENCE scan_generation AS bigint MINVALUE 1;

-- One row per SBOM per configured scanner: the findings of the last
-- successful scan (scanned_at NULL and findings empty until one succeeds,
-- generation 0 then) and the last attempt, which a failure updates alone.
-- findings is a JSON array of meta.ScanFinding, at most 32 MiB as written.
CREATE TABLE scan_results (
    sbom_id            bigint      NOT NULL REFERENCES sboms (id) ON DELETE CASCADE,
    scanner            text        NOT NULL CHECK (scanner <> ''),
    driver             text        NOT NULL CHECK (driver <> ''),
    scanner_version    text        NOT NULL,
    db_version         text        NOT NULL,
    findings           jsonb       NOT NULL CHECK (jsonb_typeof(findings) = 'array'),
    generation         bigint      NOT NULL CHECK (generation >= 0),
    scanned_at         timestamptz,
    attempted_at       timestamptz NOT NULL,
    attempt_db_version text        NOT NULL,
    error              text        NOT NULL,
    PRIMARY KEY (sbom_id, scanner),
    CHECK ((scanned_at IS NULL) = (generation = 0))
);

-- The rescan loop pages through each scanner's results.
CREATE INDEX scan_results_scanner ON scan_results (scanner, sbom_id);
