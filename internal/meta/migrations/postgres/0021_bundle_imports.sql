-- Bundle import (M5-BUNDLE-2, ADR 0039 sections 2, 4 and 6). Additive
-- only: a replica of the previous release runs beside this schema during a
-- rolling upgrade, never reads bundle_imports or promotions.origin, and
-- never writes the 'import' change action.
--
-- One row per import run. The verified bundle.json and bundle.sig are
-- stored as blobs (manifest_digest, signature_digest), so the target keeps
-- the exact signed manifest that produced its state; both are registered
-- blob references (ADR 0038). key_id is the trusted key whose signature
-- verified, '' for an unsigned bundle -allow-unsigned accepted. A resumed
-- run starts after the last committed position of the bundle's previous
-- unfinished run (progress_kind, progress_records), as an optimisation:
-- correctness never depends on it, every write being an idempotent upsert.
CREATE TABLE bundle_imports (
    id               bigint           GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    bundle_id        text COLLATE "C" NOT NULL,
    manifest_digest  bytea            NOT NULL CHECK (octet_length(manifest_digest) = 32),
    signature_digest bytea            NOT NULL CHECK (octet_length(signature_digest) = 32),
    key_id           text             NOT NULL,
    options          jsonb            NOT NULL CHECK (jsonb_typeof(options) = 'object'),
    state            text             NOT NULL CHECK (state IN ('running', 'done', 'failed')),
    progress_kind    text             NOT NULL,
    progress_records bigint           NOT NULL CHECK (progress_records >= 0),
    counts           jsonb            NOT NULL CHECK (jsonb_typeof(counts) = 'object'),
    error            text             NOT NULL,
    started_at       timestamptz      NOT NULL,
    finished_at      timestamptz,
    actor            text             NOT NULL
);

-- A resumed run finds the bundle's previous runs.
CREATE INDEX bundle_imports_bundle ON bundle_imports (bundle_id, id);

-- Garbage collection asks whether any row still refers to a blob.
CREATE INDEX bundle_imports_manifest_digest ON bundle_imports (manifest_digest);
CREATE INDEX bundle_imports_signature_digest ON bundle_imports (signature_digest);

-- Registered blob references (ADR 0038), guarded as every other one is
-- (0013_gc.sql).
CREATE TRIGGER bundle_imports_manifest_gc_guard BEFORE INSERT OR UPDATE OF manifest_digest ON bundle_imports
    FOR EACH ROW EXECUTE FUNCTION gc_guard_check('manifest_digest', 'scalar');
CREATE TRIGGER bundle_imports_signature_gc_guard BEFORE INSERT OR UPDATE OF signature_digest ON bundle_imports
    FOR EACH ROW EXECUTE FUNCTION gc_guard_check('signature_digest', 'scalar');

-- promotions has no natural key; an imported log row carries its origin
-- ("<source install id>/<source row id>", or the origin it was imported
-- with there), so a second import of the same row is recognised. Local
-- promotions have none.
ALTER TABLE promotions ADD COLUMN origin text COLLATE "C";
CREATE UNIQUE INDEX promotions_origin ON promotions (origin) WHERE origin IS NOT NULL;

-- Each imported runtime row appends one change with the action 'import'
-- (actor "import:<bundle id>"): the history says the object came from a
-- bundle, and restoring by change id never points at another
-- installation's ids.
ALTER TABLE runtime_repository_changes DROP CONSTRAINT runtime_repository_changes_action_check;
ALTER TABLE runtime_repository_changes ADD CONSTRAINT runtime_repository_changes_action_check
    CHECK (action IN ('create', 'update', 'delete', 'restore', 'import'));
ALTER TABLE runtime_rule_changes DROP CONSTRAINT runtime_rule_changes_action_check;
ALTER TABLE runtime_rule_changes ADD CONSTRAINT runtime_rule_changes_action_check
    CHECK (action IN ('create', 'update', 'delete', 'restore', 'import'));
ALTER TABLE federation_rule_changes DROP CONSTRAINT federation_rule_changes_action_check;
ALTER TABLE federation_rule_changes ADD CONSTRAINT federation_rule_changes_action_check
    CHECK (action IN ('create', 'update', 'delete', 'import'));

-- When a bundle import last wrote a unit: retention counts an imported
-- unit's age from it when later than the unit's own (source) time, so
-- imported content is not deleted by min_age or older_than on the next
-- run (ADR 0039, ADR 0040).
ALTER TABLE access ADD COLUMN imported_at timestamptz;
