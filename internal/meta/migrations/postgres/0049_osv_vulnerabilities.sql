-- OSV vulnerability records (ADR 0072). Additive only: a replica of the
-- previous release never reads or writes these tables, and goes on
-- replacing osv_malicious beside them.
--
-- The records are kept apart from osv_malicious, not as more rows of it: a
-- replica of the previous release replaces every row of an ecosystem there
-- with the malicious-package records alone.
--
-- One row per (advisory, package), like osv_malicious: id is COLLATE "C"
-- for the same reason, versions is a JSON array of strings and ranges a
-- JSON array of OSV ranges without the GIT ones. aliases are the advisory's
-- other identifiers, and severity its rank in meta.Severities (0 unknown to
-- 5 critical).
CREATE TABLE osv_vulnerabilities (
    ecosystem text     NOT NULL,
    name      text     NOT NULL,
    id        text     COLLATE "C" NOT NULL,
    aliases   text[]   NOT NULL,
    severity  smallint NOT NULL CHECK (severity BETWEEN 0 AND 5),
    summary   text     NOT NULL,
    modified  timestamptz,
    versions  jsonb    NOT NULL CHECK (jsonb_typeof(versions) = 'array'),
    ranges    jsonb    NOT NULL CHECK (jsonb_typeof(ranges) = 'array'),
    PRIMARY KEY (ecosystem, name, id)
);

-- What osv_feeds is for osv_malicious. The two are separate because they
-- can hold different exports: an installation that starts keeping
-- vulnerabilities has the malicious-package records of an export already,
-- and must download that export again although nothing in it changed.
CREATE TABLE osv_vulnerability_feeds (
    ecosystem     text        NOT NULL PRIMARY KEY,
    etag          bytea       NOT NULL,
    last_modified bytea       NOT NULL,
    last_attempt  timestamptz,
    last_success  timestamptz,
    last_error    text        NOT NULL,
    records       integer     NOT NULL CHECK (records >= 0)
);
