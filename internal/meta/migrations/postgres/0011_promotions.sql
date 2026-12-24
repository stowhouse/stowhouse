-- Promotion between hosted repositories (M4, ADR 0035). Additive only: a
-- replica of the previous release runs beside this schema during a rolling
-- upgrade and never reads this table.
--
-- One row per promotion, written in the promotion's transaction with the
-- copied hosted_versions and hosted_files rows (and the move's deletes), so
-- the log never names a promotion that did not happen. files is a JSON
-- array of {"path", "sha256", "size"}: what was copied, for the audit trail.
-- It names blobs, but every one of them is also referenced by the copied
-- hosted_files rows while they exist; the log alone keeps no blob alive.
CREATE TABLE promotions (
    id          bigint           GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_repo text COLLATE "C" NOT NULL,
    target_repo text COLLATE "C" NOT NULL,
    name        text COLLATE "C" NOT NULL,
    version     text COLLATE "C" NOT NULL,
    moved       boolean          NOT NULL,
    replaced    boolean          NOT NULL,
    files       jsonb            NOT NULL CHECK (jsonb_typeof(files) = 'array'),
    promoted_at timestamptz      NOT NULL,
    promoted_by text             NOT NULL,
    CHECK (source_repo <> target_repo)
);

-- The log is read newest first, per repository (either side) or package.
CREATE INDEX promotions_source ON promotions (source_repo, id);
CREATE INDEX promotions_target ON promotions (target_repo, id);
CREATE INDEX promotions_name ON promotions (name, id);
