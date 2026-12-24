-- Retention policies (M5, ADR 0040). Additive only: a replica of the
-- previous release runs beside this schema during a rolling upgrade, never
-- reads these tables, and inserts tags without updated_at (the column's
-- default then applies; ADR 0040 section 6 gates delete mode on such
-- replicas being gone).
--
-- None of these columns keeps a blob alive: access.version and
-- retention_items.version may name a manifest ("sha256:<hex>"), which its
-- own oci_manifests row keeps.

-- The last download of each unit: a hosted or cached version, a generic
-- file (version ''; name is its path) or an OCI manifest (version
-- "sha256:<hex>"). Written in batches, at most once per access.resolution
-- per key and replica. last_accessed is in no index and the fillfactor
-- leaves room on each page, so the updates are HOT updates.
CREATE TABLE access (
    repo          text COLLATE "C" NOT NULL,
    name          text COLLATE "C" NOT NULL,
    version       text COLLATE "C" NOT NULL,
    last_accessed timestamptz      NOT NULL,
    PRIMARY KEY (repo, name, version)
) WITH (fillfactor = 70);

-- When access tracking began, or last began again after being turned off:
-- content older than this counts as used then, so enabling an unused_for
-- rule never treats the whole history (or a gap in tracking) as unused.
-- enabled is whether the last replica to start had tracking on.
CREATE TABLE access_state (
    singleton      boolean     NOT NULL PRIMARY KEY DEFAULT true CHECK (singleton),
    tracking_since timestamptz NOT NULL,
    enabled        boolean     NOT NULL DEFAULT true
);

INSERT INTO access_state (singleton, tracking_since, enabled) VALUES (true, now(), true);

-- One row per retention run: its report. summary is the per-repository
-- report as JSON (meta.RetentionSummary).
CREATE TABLE retention_runs (
    id          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    started_at  timestamptz NOT NULL,
    finished_at timestamptz,
    mode        text        NOT NULL CHECK (mode IN ('dry-run', 'delete')),
    trigger     text        NOT NULL,
    principal   text        NOT NULL,
    state       text        NOT NULL CHECK (state IN ('running', 'done', 'failed')),
    forced      boolean     NOT NULL,
    summary     jsonb       NOT NULL CHECK (jsonb_typeof(summary) = 'object'),
    error       text        NOT NULL
);

CREATE INDEX retention_runs_started ON retention_runs (started_at);

-- The units a run deleted, would delete, kept on recheck or saw protected.
-- Kept units are counted in the summary, not listed.
CREATE TABLE retention_items (
    run_id    bigint           NOT NULL REFERENCES retention_runs (id) ON DELETE CASCADE,
    seq       bigint           GENERATED ALWAYS AS IDENTITY,
    repo      text COLLATE "C" NOT NULL,
    ecosystem text COLLATE "C" NOT NULL,
    kind      text             NOT NULL,
    name      text COLLATE "C" NOT NULL,
    version   text COLLATE "C" NOT NULL,
    action    text             NOT NULL,
    reason    text             NOT NULL,
    bytes     bigint           NOT NULL CHECK (bytes >= 0),
    age       timestamptz,
    last_used timestamptz,
    PRIMARY KEY (run_id, seq)
);

-- The facts sweep looks up the coordinates retention deleted.
CREATE INDEX retention_items_deleted ON retention_items (ecosystem, name, version) WHERE action = 'deleted';

-- Arming: when a run first reported on each repository's current block
-- (by its hash). A delete-mode run applies a block only once this is
-- retention.arm_after old.
CREATE TABLE retention_arming (
    repo       text COLLATE "C" NOT NULL PRIMARY KEY,
    block_hash text             NOT NULL,
    since      timestamptz      NOT NULL
);

-- When each tag was last pushed, which keep_last_tags ranks by. Existing
-- tags get the migration time, which makes them look newer: the safe
-- direction. Postgres 11 and later add the column without a rewrite.
ALTER TABLE oci_tags ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();
