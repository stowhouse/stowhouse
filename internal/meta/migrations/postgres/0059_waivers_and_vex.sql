-- Waivers of single advisories (ADR 0101): a runtime policy approval with an
-- advisory. Additive only: a replica of the previous release runs beside
-- this schema during a rolling upgrade. It reads a waiver as an approval that
-- names no rule, which it ignores as invalid (ADR 0052 decision 6); the
-- check keeps it from giving a waiver rules, which would let the version past
-- those rules altogether.
ALTER TABLE policy_approvals
    ADD COLUMN advisory        text    NOT NULL DEFAULT '',
    ADD COLUMN known_exploited boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT policy_approvals_waiver
        CHECK ((advisory <> '') = (cardinality(rules) = 0) AND (advisory <> '' OR NOT known_exploited));

-- VEX documents attached to versions (ADR 0101), one row each, statements
-- included: a list of at most 5000, from a document of at most 1 MiB, which
-- is not kept itself. artifact_digest is the sha256 of the bytes the document
-- is about and document_digest that of the document. personal says that
-- created_by was a personal token, whose name proves nothing. A replica of the previous
-- release never reads the table.
CREATE TABLE vex_documents (
    id              bigint           GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ecosystem       text COLLATE "C" NOT NULL,
    name            text COLLATE "C" NOT NULL,
    version         text COLLATE "C" NOT NULL,
    artifact_digest bytea            NOT NULL CHECK (octet_length(artifact_digest) = 32),
    format          text             NOT NULL CHECK (format IN ('openvex', 'cyclonedx')),
    spec_version    text             NOT NULL,
    author          text             NOT NULL,
    document_digest bytea            NOT NULL CHECK (octet_length(document_digest) = 32),
    document_size   bigint           NOT NULL CHECK (document_size > 0 AND document_size <= 1048576),
    statements      jsonb            NOT NULL CHECK (jsonb_typeof(statements) = 'array'),
    source          text             NOT NULL,
    created_at      timestamptz      NOT NULL,
    created_by      text COLLATE "C" NOT NULL,
    personal        boolean          NOT NULL
);

CREATE INDEX vex_documents_version ON vex_documents (ecosystem, name, version, created_by);

-- A document that goes takes statements away, which changes what a
-- vulnerability rule decides, as a scan result does (0019). A new one moves
-- the generation in the transaction that writes it.
CREATE TRIGGER vex_documents_deleted AFTER DELETE ON vex_documents
    REFERENCING OLD TABLE AS deleted_results
    FOR EACH STATEMENT EXECUTE FUNCTION scan_results_deleted();
