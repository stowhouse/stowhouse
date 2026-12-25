-- What a build was made from and where (ADR 0145): its dependencies, the
-- module of each artifact, when it finished, and what else the CI job said.
-- Additive only: a replica of the previous release runs beside this schema
-- during a rolling upgrade. It records builds without these columns, which
-- then read as a build that said nothing more, and never reads the table.
SET LOCAL lock_timeout = '5s';

-- details is a JSON object of vcs_url, branch, agent, agent_version,
-- environment (an object of strings) and issues (an array of {"key", "url",
-- "summary"}); NULL for none. It is read with the record. A query
-- (internal/meta/postgres_query.go) reads single keys of it and no index
-- serves that: builds are few beside files.
ALTER TABLE builds
    ADD COLUMN finished_at timestamptz,
    ADD COLUMN details     jsonb CHECK (details IS NULL OR jsonb_typeof(details) = 'object');

ALTER TABLE build_artifacts ADD COLUMN module text COLLATE "C" NOT NULL DEFAULT '';

-- What a build used. It names a package and, when the job knew them, the
-- repository it came from and the SHA-256 of its file. Nothing refers to
-- what is stored: a dependency may be held nowhere here, sha256 keeps no
-- blob alive, and the row goes with its build.
CREATE TABLE build_dependencies (
    build_id bigint           NOT NULL REFERENCES builds (id) ON DELETE CASCADE,
    position integer          NOT NULL,
    module   text COLLATE "C" NOT NULL,
    repo     text COLLATE "C" NOT NULL,
    name     text COLLATE "C" NOT NULL,
    version  text COLLATE "C" NOT NULL,
    sha256   bytea            CHECK (sha256 IS NULL OR octet_length(sha256) = 32),
    scope    text COLLATE "C" NOT NULL,
    PRIMARY KEY (build_id, position)
);

-- "Which builds used this package", and from a stored file to the builds
-- that used its bytes.
CREATE INDEX build_dependencies_unit ON build_dependencies (name, version);
CREATE INDEX build_dependencies_sha256 ON build_dependencies (sha256) WHERE sha256 IS NOT NULL;
