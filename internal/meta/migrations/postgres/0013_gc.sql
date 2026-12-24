-- Online blob garbage collection (M5, ADR 0038). Additive only: a replica
-- of the previous release runs beside this schema during a rolling upgrade
-- and never reads these tables. Its writes keep working until a delete run
-- first sets gc_state.enforce, after which the gc_guard_check triggers
-- refuse them: ADR 0038's rule is to finish the rollout first.
--
-- Every time is set by the database's clock_timestamp(), never by a
-- replica's clock, and every protocol write is conditional on the state the
-- writer read.

-- A pin keeps a digest from being deleted while it lives: Put (and
-- PinBlob) records one before the blob becomes visible, and a write may
-- reference the blob only with its own live pin or an existing reference.
CREATE TABLE gc_pins (
    id         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    digest     bytea       NOT NULL CHECK (octet_length(digest) = 32),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE INDEX gc_pins_digest ON gc_pins (digest, expires_at);
CREATE INDEX gc_pins_expires ON gc_pins (expires_at);

-- A blob found unreferenced ('marked', since marked_at, continuously: any
-- pin or reference removes the row), or one a sweeper decided to delete
-- ('deleting', until deadline).
CREATE TABLE gc_candidates (
    digest    bytea       PRIMARY KEY CHECK (octet_length(digest) = 32),
    size      bigint      NOT NULL CHECK (size >= 0),
    mtime     timestamptz NOT NULL,
    marked_at timestamptz NOT NULL,
    state     text        NOT NULL CHECK (state IN ('marked', 'deleting')),
    run_id    bigint,
    deadline  timestamptz,
    CHECK ((state = 'deleting') = (deadline IS NOT NULL)),
    CHECK ((state = 'deleting') = (run_id IS NOT NULL))
);

CREATE INDEX gc_candidates_state ON gc_candidates (state, marked_at);

-- One row per run: its report.
CREATE TABLE gc_runs (
    id             bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    started_at     timestamptz NOT NULL,
    finished_at    timestamptz,
    mode           text        NOT NULL CHECK (mode IN ('dry-run', 'delete')),
    trigger        text        NOT NULL,
    principal      text        NOT NULL,
    listed         bigint      NOT NULL DEFAULT 0,
    listed_bytes   bigint      NOT NULL DEFAULT 0,
    eligible       bigint      NOT NULL DEFAULT 0,
    eligible_bytes bigint      NOT NULL DEFAULT 0,
    marked         bigint      NOT NULL DEFAULT 0,
    deleted        bigint      NOT NULL DEFAULT 0,
    deleted_bytes  bigint      NOT NULL DEFAULT 0,
    skipped        jsonb       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(skipped) = 'object'),
    forced         boolean     NOT NULL DEFAULT false,
    error          text        NOT NULL DEFAULT ''
);

CREATE INDEX gc_runs_started ON gc_runs (started_at);

-- Every delete, recorded as 'attempted' in the transaction that decides it,
-- before the DELETE is sent, and 'done' once it returned. A digest here is
-- uploaded again by the next Put however the store answers Exists.
CREATE TABLE gc_deleted (
    run_id       bigint      NOT NULL,
    digest       bytea       NOT NULL CHECK (octet_length(digest) = 32),
    size         bigint      NOT NULL CHECK (size >= 0),
    state        text        NOT NULL CHECK (state IN ('attempted', 'done')),
    attempted_at timestamptz NOT NULL,
    deleted_at   timestamptz,
    PRIMARY KEY (run_id, digest)
);

CREATE INDEX gc_deleted_digest ON gc_deleted (digest);
CREATE INDEX gc_deleted_attempted ON gc_deleted (attempted_at);

-- A pin that took over a 'deleting' row past its deadline (its sweeper
-- died): the post-delete check Stats these digests too.
CREATE TABLE gc_takeovers (
    id       bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    digest   bytea       NOT NULL CHECK (octet_length(digest) = 32),
    deadline timestamptz NOT NULL,
    taken_at timestamptz NOT NULL
);

CREATE INDEX gc_takeovers_digest ON gc_takeovers (digest);
CREATE INDEX gc_takeovers_taken ON gc_takeovers (taken_at);

-- The installation: its random id (which the ownership marker and ADR
-- 0039's bundles carry), the marker's epoch, whether a marker was ever
-- written, whether the reference trigger enforces, and a dangling-
-- reference block that stops delete runs until an operator clears it.
CREATE TABLE gc_state (
    singleton      boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    install_id     text    NOT NULL,
    epoch          bigint  NOT NULL DEFAULT 0 CHECK (epoch >= 0),
    marker_written boolean NOT NULL DEFAULT false,
    enforce        boolean NOT NULL DEFAULT false,
    dangling       text    NOT NULL DEFAULT ''
);

INSERT INTO gc_state (singleton, install_id) VALUES (true, gen_random_uuid()::text);

-- Fail-closed enforcement (E-1): once gc_state.enforce is set, a row may
-- add a digest to a registered column only in a transaction whose guard
-- listed that digest in the transaction-local setting stowhouse.gc_guard.
-- TG_ARGV: the column, and 'scalar' or 'array'. Values are read with
-- dynamic SQL and compared as hex, independent of bytea_output.
CREATE FUNCTION gc_guard_check() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    col     text := TG_ARGV[0];
    covered text;
    nv      bytea;
    ov      bytea;
    na      bytea[];
    oa      bytea[];
    d       bytea;
BEGIN
    IF NOT coalesce((SELECT enforce FROM gc_state), false) THEN
        RETURN NEW;
    END IF;
    covered := ',' || coalesce(current_setting('stowhouse.gc_guard', true), '') || ',';
    IF TG_ARGV[1] = 'array' THEN
        EXECUTE format('SELECT ($1).%I', col) INTO na USING NEW;
        IF TG_OP = 'UPDATE' THEN
            EXECUTE format('SELECT ($1).%I', col) INTO oa USING OLD;
        END IF;
        FOREACH d IN ARRAY coalesce(na, '{}'::bytea[]) LOOP
            IF (oa IS NULL OR NOT (d = ANY (oa)))
                AND position(',' || encode(d, 'hex') || ',' IN covered) = 0 THEN
                RAISE EXCEPTION USING ERRCODE = 'SG001',
                    MESSAGE = format('stowhouse: unguarded blob reference %s.%s %s', TG_TABLE_NAME, col, encode(d, 'hex'));
            END IF;
        END LOOP;
        RETURN NEW;
    END IF;
    EXECUTE format('SELECT ($1).%I', col) INTO nv USING NEW;
    IF nv IS NULL THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        EXECUTE format('SELECT ($1).%I', col) INTO ov USING OLD;
        IF ov IS NOT DISTINCT FROM nv THEN
            RETURN NEW;
        END IF;
    END IF;
    IF position(',' || encode(nv, 'hex') || ',' IN covered) = 0 THEN
        RAISE EXCEPTION USING ERRCODE = 'SG001',
            MESSAGE = format('stowhouse: unguarded blob reference %s.%s %s', TG_TABLE_NAME, col, encode(nv, 'hex'));
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER documents_gc_guard BEFORE INSERT OR UPDATE OF digest ON documents
    FOR EACH ROW EXECUTE FUNCTION gc_guard_check('digest', 'scalar');
CREATE TRIGGER artifacts_gc_guard BEFORE INSERT OR UPDATE OF digest ON artifacts
    FOR EACH ROW EXECUTE FUNCTION gc_guard_check('digest', 'scalar');
CREATE TRIGGER hosted_files_gc_guard BEFORE INSERT OR UPDATE OF digest ON hosted_files
    FOR EACH ROW EXECUTE FUNCTION gc_guard_check('digest', 'scalar');
CREATE TRIGGER oci_manifests_gc_guard BEFORE INSERT OR UPDATE OF digest ON oci_manifests
    FOR EACH ROW EXECUTE FUNCTION gc_guard_check('digest', 'scalar');
CREATE TRIGGER oci_blob_links_gc_guard BEFORE INSERT OR UPDATE OF digest ON oci_blob_links
    FOR EACH ROW EXECUTE FUNCTION gc_guard_check('digest', 'scalar');
CREATE TRIGGER oci_uploads_gc_guard BEFORE INSERT OR UPDATE OF chunks ON oci_uploads
    FOR EACH ROW EXECUTE FUNCTION gc_guard_check('chunks', 'array');
CREATE TRIGGER attestations_gc_guard BEFORE INSERT OR UPDATE OF bundle_digest ON attestations
    FOR EACH ROW EXECUTE FUNCTION gc_guard_check('bundle_digest', 'scalar');
