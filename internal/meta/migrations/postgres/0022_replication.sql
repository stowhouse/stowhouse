-- Replication between installations (M5, ADR 0045). Additive only.
--
-- repository_changes is the change feed: one row per record key of a
-- hosted or OCI repository that ever changed, holding the sequence number
-- of its latest change. Triggers write it, so every write path (publish,
-- delete, promotion, retention, the admin API, a replica of the previous
-- release during a rolling upgrade) feeds it. Whether a change is a put or
-- a delete is decided when the feed is read, from whether the key's row
-- exists in the reader's snapshot. key is the record key (ADR 0039
-- section 2) as text, digests in their "sha256:<hex>" form; it keeps no
-- blob alive.
CREATE SEQUENCE repository_changes_seq;

CREATE TABLE repository_changes (
    repo       text COLLATE "C"   NOT NULL,
    kind       text COLLATE "C"   NOT NULL,
    key        text[] COLLATE "C" NOT NULL,
    seq        bigint             NOT NULL,
    changed_at timestamptz        NOT NULL,
    PRIMARY KEY (repo, kind, key)
);

-- The feed reads a repository's changes in seq order.
CREATE UNIQUE INDEX repository_changes_feed ON repository_changes (repo, seq);

-- Whether this installation is a replication source. The triggers record
-- nothing until the first feed request enables it (EnableReplicationSource),
-- which then backfills every existing row in batches; backfilled records
-- that the backfill has finished. An installation that is never asked for
-- its feed keeps an empty feed and pays one shared advisory lock and one
-- lookup of this row per changed row at commit.
CREATE TABLE replication_source (
    singleton  boolean     NOT NULL PRIMARY KEY DEFAULT true CHECK (singleton),
    enabled    boolean     NOT NULL DEFAULT false,
    backfilled boolean     NOT NULL DEFAULT false,
    enabled_at timestamptz
);

INSERT INTO replication_source (singleton) VALUES (true);

-- Every function below runs with the search_path of this migration (SET
-- search_path FROM CURRENT: the store's schema), not its caller's: a
-- trigger fires for any session that writes a replicated table, which may
-- name the table with its schema and have another search_path (an admin's
-- psql, a pooler, a test), and must still find the feed's tables and
-- functions. current_schema() inside them is the store's schema too, so
-- the feed's lock key matches the one the store takes.

-- repository_changes_enabled is the first thing every feed trigger does. It
-- takes the feed's advisory lock in shared mode, held to commit (the
-- two-key form, which never collides with ADR 0009's one-key job locks),
-- and reports whether the installation is a source. Writers share the
-- lock, so they never wait for each other. A feed reader takes it
-- exclusively, for an instant, while it fixes its snapshot: every writer
-- that took a sequence number before then has committed (the exclusive
-- lock waited for it), and every later one takes a higher number, so the
-- snapshot holds every change up to the highest it sees. Enabling takes it
-- exclusively too, so no writer that read the flag as off commits after
-- the backfill's snapshot. The triggers are deferred to commit, so the
-- shared lock is held for the commit alone.
--
-- A READ COMMITTED writer reads the flag as of its trigger, after the
-- lock. A REPEATABLE READ or SERIALIZABLE writer reads it through the
-- snapshot it took at its first statement, which may predate enabling
-- while the backfill has already passed its rows: it records its changes
-- whatever the flag says. Such writers are rare (none of the store's
-- writes use them), and recording is always safe.
CREATE FUNCTION repository_changes_enabled() RETURNS boolean
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    PERFORM pg_advisory_xact_lock_shared(hashtext('stowhouse.repository_changes'), hashtext(current_schema()));
    RETURN current_setting('transaction_isolation') <> 'read committed'
        OR EXISTS (SELECT 1 FROM replication_source WHERE enabled);
END
$$;

-- repository_change records one change of a key: its latest sequence
-- number.
CREATE FUNCTION repository_change(p_repo text, p_kind text, p_key text[]) RETURNS void
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    INSERT INTO repository_changes (repo, kind, key, seq, changed_at)
    VALUES (p_repo, p_kind, p_key, nextval('repository_changes_seq'), clock_timestamp())
    ON CONFLICT (repo, kind, key) DO UPDATE SET seq = EXCLUDED.seq, changed_at = EXCLUDED.changed_at;
END
$$;

-- digest_text is a digest's text form, as record keys hold it.
CREATE FUNCTION digest_text(d bytea) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path FROM CURRENT AS $$ SELECT 'sha256:' || encode(d, 'hex') $$;

-- One trigger function per table maps a row (OLD on UPDATE and DELETE, NEW
-- on INSERT and UPDATE) to its record kind and key.
CREATE FUNCTION repository_changes_hosted_names() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF NOT repository_changes_enabled() THEN
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        PERFORM repository_change(OLD.repo, 'hosted_name', ARRAY[OLD.repo, OLD.name]);
    END IF;
    IF TG_OP <> 'DELETE' THEN
        PERFORM repository_change(NEW.repo, 'hosted_name', ARRAY[NEW.repo, NEW.name]);
    END IF;
    RETURN NULL;
END
$$;

CREATE FUNCTION repository_changes_hosted_versions() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF NOT repository_changes_enabled() THEN
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        PERFORM repository_change(OLD.repo, 'hosted_version', ARRAY[OLD.repo, OLD.name, OLD.version]);
    END IF;
    IF TG_OP <> 'DELETE' THEN
        PERFORM repository_change(NEW.repo, 'hosted_version', ARRAY[NEW.repo, NEW.name, NEW.version]);
    END IF;
    RETURN NULL;
END
$$;

-- A file of a version is nested in its hosted_version record; a file of no
-- version is a hosted_file record.
CREATE FUNCTION repository_changes_hosted_files() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF NOT repository_changes_enabled() THEN
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        IF OLD.version IS NULL THEN
            PERFORM repository_change(OLD.repo, 'hosted_file', ARRAY[OLD.repo, OLD.path]);
        ELSE
            PERFORM repository_change(OLD.repo, 'hosted_version', ARRAY[OLD.repo, OLD.name, OLD.version]);
        END IF;
    END IF;
    IF TG_OP <> 'DELETE' THEN
        IF NEW.version IS NULL THEN
            PERFORM repository_change(NEW.repo, 'hosted_file', ARRAY[NEW.repo, NEW.path]);
        ELSE
            PERFORM repository_change(NEW.repo, 'hosted_version', ARRAY[NEW.repo, NEW.name, NEW.version]);
        END IF;
    END IF;
    RETURN NULL;
END
$$;

CREATE FUNCTION repository_changes_hosted_dist_tags() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF NOT repository_changes_enabled() THEN
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        PERFORM repository_change(OLD.repo, 'hosted_dist_tag', ARRAY[OLD.repo, OLD.name, OLD.tag]);
    END IF;
    IF TG_OP <> 'DELETE' THEN
        PERFORM repository_change(NEW.repo, 'hosted_dist_tag', ARRAY[NEW.repo, NEW.name, NEW.tag]);
    END IF;
    RETURN NULL;
END
$$;

CREATE FUNCTION repository_changes_oci_blob_links() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF NOT repository_changes_enabled() THEN
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        PERFORM repository_change(OLD.repo, 'oci_blob_link', ARRAY[OLD.repo, OLD.name, digest_text(OLD.digest)]);
    END IF;
    IF TG_OP <> 'DELETE' THEN
        PERFORM repository_change(NEW.repo, 'oci_blob_link', ARRAY[NEW.repo, NEW.name, digest_text(NEW.digest)]);
    END IF;
    RETURN NULL;
END
$$;

CREATE FUNCTION repository_changes_oci_manifests() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF NOT repository_changes_enabled() THEN
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        PERFORM repository_change(OLD.repo, 'oci_manifest', ARRAY[OLD.repo, OLD.name, digest_text(OLD.digest)]);
    END IF;
    IF TG_OP <> 'DELETE' THEN
        PERFORM repository_change(NEW.repo, 'oci_manifest', ARRAY[NEW.repo, NEW.name, digest_text(NEW.digest)]);
    END IF;
    RETURN NULL;
END
$$;

-- A manifest's references are nested in its oci_manifest record.
CREATE FUNCTION repository_changes_oci_manifest_refs() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF NOT repository_changes_enabled() THEN
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        PERFORM repository_change(OLD.repo, 'oci_manifest', ARRAY[OLD.repo, OLD.name, digest_text(OLD.parent)]);
    END IF;
    IF TG_OP <> 'DELETE' THEN
        PERFORM repository_change(NEW.repo, 'oci_manifest', ARRAY[NEW.repo, NEW.name, digest_text(NEW.parent)]);
    END IF;
    RETURN NULL;
END
$$;

CREATE FUNCTION repository_changes_oci_tags() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF NOT repository_changes_enabled() THEN
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        PERFORM repository_change(OLD.repo, 'oci_tag', ARRAY[OLD.repo, OLD.name, OLD.tag]);
    END IF;
    IF TG_OP <> 'DELETE' THEN
        PERFORM repository_change(NEW.repo, 'oci_tag', ARRAY[NEW.repo, NEW.name, NEW.tag]);
    END IF;
    RETURN NULL;
END
$$;

-- repository_facts_changed records a change of every hosted version or
-- OCI manifest that holds the coordinates (ecosystem, name, version):
-- attestations and SBOMs travel with their versions (ADR 0045 section 3).
-- A hosted version matches by name and version in any ecosystem but oci;
-- an OCI manifest by name and its digest's text form in ecosystem oci.
CREATE FUNCTION repository_facts_changed(p_ecosystem text, p_name text, p_version text) RETURNS void
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE
    r record;
BEGIN
    IF p_ecosystem = 'oci' THEN
        IF p_version ~ '^sha256:[0-9a-f]{64}$' THEN
            FOR r IN SELECT m.repo, m.name, m.digest FROM oci_manifests m
                     WHERE m.digest = decode(substr(p_version, 8), 'hex') AND m.name = p_name LOOP
                PERFORM repository_change(r.repo, 'oci_manifest', ARRAY[r.repo, r.name, digest_text(r.digest)]);
            END LOOP;
        END IF;
    ELSE
        FOR r IN SELECT v.repo FROM hosted_versions v WHERE v.name = p_name AND v.version = p_version LOOP
            PERFORM repository_change(r.repo, 'hosted_version', ARRAY[r.repo, p_name, p_version]);
        END LOOP;
    END IF;
END
$$;

CREATE FUNCTION repository_changes_facts() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF NOT repository_changes_enabled() THEN
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        PERFORM repository_facts_changed(OLD.ecosystem, OLD.name, OLD.version);
    END IF;
    IF TG_OP <> 'DELETE' THEN
        PERFORM repository_facts_changed(NEW.ecosystem, NEW.name, NEW.version);
    END IF;
    RETURN NULL;
END
$$;

-- Deferred constraint triggers run at commit, after the transaction's
-- statements, so the feed's lock is held only for the commit.
CREATE CONSTRAINT TRIGGER repository_changes AFTER INSERT OR UPDATE OR DELETE ON hosted_names
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION repository_changes_hosted_names();
CREATE CONSTRAINT TRIGGER repository_changes AFTER INSERT OR UPDATE OR DELETE ON hosted_versions
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION repository_changes_hosted_versions();
CREATE CONSTRAINT TRIGGER repository_changes AFTER INSERT OR UPDATE OR DELETE ON hosted_files
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION repository_changes_hosted_files();
CREATE CONSTRAINT TRIGGER repository_changes AFTER INSERT OR UPDATE OR DELETE ON hosted_dist_tags
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION repository_changes_hosted_dist_tags();
CREATE CONSTRAINT TRIGGER repository_changes AFTER INSERT OR UPDATE OR DELETE ON oci_blob_links
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION repository_changes_oci_blob_links();
CREATE CONSTRAINT TRIGGER repository_changes AFTER INSERT OR UPDATE OR DELETE ON oci_manifests
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION repository_changes_oci_manifests();
CREATE CONSTRAINT TRIGGER repository_changes AFTER INSERT OR UPDATE OR DELETE ON oci_manifest_refs
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION repository_changes_oci_manifest_refs();
CREATE CONSTRAINT TRIGGER repository_changes AFTER INSERT OR UPDATE OR DELETE ON oci_tags
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION repository_changes_oci_tags();
CREATE CONSTRAINT TRIGGER repository_changes AFTER INSERT OR UPDATE OR DELETE ON attestations
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION repository_changes_facts();
CREATE CONSTRAINT TRIGGER repository_changes AFTER INSERT OR UPDATE OR DELETE ON sboms
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION repository_changes_facts();

-- A target's replication state, one row per replicated repository:
-- the cursor (the source's seq it has applied up to), the source
-- installation it belongs to, and the last round's outcome.
CREATE TABLE replication_state (
    repo              text COLLATE "C" PRIMARY KEY,
    source_url        text        NOT NULL,
    source_repo       text        NOT NULL,
    source_install_id text        NOT NULL,
    cursor            bigint      NOT NULL CHECK (cursor >= 0),
    last_success      timestamptz,
    last_error        text        NOT NULL DEFAULT '',
    updated_at        timestamptz NOT NULL
);

-- The puts a target's policy or quota refused, kept so the puller retries
-- them after a restart or on another replica (ADR 0045 section 7): the
-- record line as the target would apply it, the source sequence number
-- of the page it came in, the last reason and when it was first refused.
-- At most 1000 per repository; the puller replaces a repository's rows
-- whenever its list changes, before it moves the cursor.
CREATE TABLE replication_refusals (
    repo             text COLLATE "C"   NOT NULL REFERENCES replication_state (repo) ON DELETE CASCADE,
    ord              integer            NOT NULL CHECK (ord >= 0),
    kind             text COLLATE "C"   NOT NULL,
    key              text[] COLLATE "C" NOT NULL,
    seq              bigint             NOT NULL CHECK (seq >= 0),
    line             text               NOT NULL,
    reason           text               NOT NULL,
    first_refused_at timestamptz        NOT NULL,
    PRIMARY KEY (repo, ord),
    UNIQUE (repo, kind, key)
);
