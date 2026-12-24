-- Sigstore attestations and signatures (M4, ADR 0025). Additive only: a
-- replica of the previous release runs beside this schema during a rolling
-- upgrade and never reads this table.
--
-- One row per bundle per artifact. artifact_digest is "<algorithm>:<hex>"
-- in the algorithm the ecosystem signs (sha512 for npm, sha256 for PyPI and
-- OCI); bundle_digest is the blob holding the bundle JSON, written before
-- the row, and bundle_size its length (at most 4 MiB, the parser's bound;
-- a version holds at most 64 rows, checked by the writer under an advisory
-- lock). predicate_type is '' for a plain signature. result is the last
-- verification's outcome; trusted_root_id and verified_at say which root it
-- used and when, both NULL until a verification runs, so a result reached
-- under another root is recognisably stale.
CREATE TABLE attestations (
    id              bigint           GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ecosystem       text COLLATE "C" NOT NULL,
    name            text COLLATE "C" NOT NULL,
    version         text COLLATE "C" NOT NULL,
    artifact_digest text COLLATE "C" NOT NULL,
    predicate_type  text             NOT NULL,
    bundle_digest   bytea            NOT NULL CHECK (octet_length(bundle_digest) = 32),
    bundle_size     bigint           NOT NULL CHECK (bundle_size > 0 AND bundle_size <= 4194304),
    source          text             NOT NULL,
    verified        boolean          NOT NULL,
    result          jsonb            NOT NULL CHECK (jsonb_typeof(result) = 'object'),
    trusted_root_id text,
    verified_at     timestamptz,
    created_at      timestamptz      NOT NULL,
    CHECK ((trusted_root_id IS NULL) = (verified_at IS NULL)),
    CHECK (NOT verified OR trusted_root_id IS NOT NULL),
    UNIQUE (ecosystem, name, version, artifact_digest, bundle_digest)
);

-- Promotion and verification look attestations up by the artifact's digest.
CREATE INDEX attestations_artifact_digest ON attestations (artifact_digest);

-- Garbage collection asks whether any row still refers to a blob.
CREATE INDEX attestations_bundle_digest ON attestations (bundle_digest);
