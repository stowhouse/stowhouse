-- Software bills of materials (M4, ADR 0036). Additive only: a replica of
-- the previous release runs beside this schema during a rolling upgrade
-- and never reads these tables.
--
-- One row per document per artifact of a version. artifact_digest is the
-- sha256 of the bytes the document describes (a hosted or cached file, an
-- OCI manifest); document_digest is the blob holding the document as
-- received, written before the row, and document_size its length (at most
-- 32 MiB, the parser's bound). components is the number of rows in
-- sbom_components (at most 50000). A version holds at most 32 documents,
-- checked by the writer under an advisory lock.
CREATE TABLE sboms (
    id              bigint           GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ecosystem       text COLLATE "C" NOT NULL,
    name            text COLLATE "C" NOT NULL,
    version         text COLLATE "C" NOT NULL,
    artifact_digest bytea            NOT NULL CHECK (octet_length(artifact_digest) = 32),
    format          text             NOT NULL CHECK (format IN ('spdx', 'cyclonedx')),
    spec_version    text             NOT NULL,
    document_name   text             NOT NULL,
    tool            text             NOT NULL,
    document_digest bytea            NOT NULL CHECK (octet_length(document_digest) = 32),
    document_size   bigint           NOT NULL CHECK (document_size > 0 AND document_size <= 33554432),
    components      integer          NOT NULL CHECK (components >= 0 AND components <= 50000),
    source          text             NOT NULL,
    created_at      timestamptz      NOT NULL,
    created_by      text             NOT NULL,
    UNIQUE (ecosystem, name, version, artifact_digest, document_digest)
);

-- Promotion copies a version's SBOMs by the artifact's digest.
CREATE INDEX sboms_artifact_digest ON sboms (artifact_digest);

-- Garbage collection asks whether any row still refers to a blob.
CREATE INDEX sboms_document_digest ON sboms (document_digest);

-- document_digest is a registered blob reference (ADR 0038): once delete
-- mode has enforced the guard, a row naming a blob no write proved present
-- is refused, as for every other registered column (0013_gc.sql).
CREATE TRIGGER sboms_gc_guard BEFORE INSERT OR UPDATE OF document_digest ON sboms
    FOR EACH ROW EXECUTE FUNCTION gc_guard_check('document_digest', 'scalar');

-- The components a document lists, in document order (ordinal from 0).
-- licences are SPDX identifiers or expressions as the document gives them.
CREATE TABLE sbom_components (
    sbom_id  bigint  NOT NULL REFERENCES sboms (id) ON DELETE CASCADE,
    ordinal  integer NOT NULL CHECK (ordinal >= 0),
    name     text    NOT NULL CHECK (name <> ''),
    version  text    NOT NULL,
    purl     text    NOT NULL,
    licences text[]  NOT NULL,
    PRIMARY KEY (sbom_id, ordinal)
);
