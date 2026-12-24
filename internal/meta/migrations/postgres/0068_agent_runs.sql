-- Tokens of one agent run and the runs' labels in the audit log (ADR 0134,
-- issue #523). Additive only: a replica of the previous release runs beside
-- this schema during a rolling upgrade. It never reads agent_runs, and so
-- refuses the tokens of runs, and it names its columns when it reads and
-- writes audit_log, and so leaves the new ones NULL.

-- As migration 0042: ALTER TABLE and CREATE TRIGGER lock audit_log for a
-- moment. Fail fast instead of queueing behind an open transaction and
-- blocking everything behind us.
SET LOCAL lock_timeout = '5s';

-- One row per token of an agent run. Only the token's SHA-256 is stored. The
-- run may do no more than its parent, which is looked up at each use:
-- parent_key is the SHA-256 of the robot or configured token that made the
-- run or, with parent_rule, the name of a federation rule, a keyed digest of
-- the workload.
-- owner_user_id has no reference to users, as in audit_log: a run ends with
-- its parent, and its row is history then.
CREATE TABLE agent_runs (
    id            bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sha256        bytea       NOT NULL UNIQUE CHECK (octet_length(sha256) = 32),
    principal     text        NOT NULL,
    parent_key    bytea       NOT NULL CHECK (octet_length(parent_key) = 32),
    parent_rule   text,
    owner_user_id bigint,
    agent_name    text        NOT NULL,
    run_id        text        NOT NULL,
    repositories  text[]      NOT NULL CHECK (cardinality(repositories) > 0),
    scopes        text[]      NOT NULL CHECK (cardinality(scopes) > 0),
    paths         text[]      NOT NULL,
    created_at    timestamptz NOT NULL,
    expires_at    timestamptz NOT NULL CHECK (expires_at > created_at),
    revoked_at    timestamptz,
    revoked_by    text        NOT NULL DEFAULT ''
);
-- The lists are read newest first by whose run it is or by a label, and the
-- limits count one principal's runs. The runs that still work, and those to
-- delete, are found by when they end.
CREATE INDEX agent_runs_principal ON agent_runs (principal, id);
CREATE INDEX agent_runs_owner ON agent_runs (owner_user_id, id) WHERE owner_user_id IS NOT NULL;
CREATE INDEX agent_runs_agent ON agent_runs (agent_name, id);
CREATE INDEX agent_runs_run ON agent_runs (run_id, id);
CREATE INDEX agent_runs_expires ON agent_runs (expires_at);

-- NULL: the event was not caused by a run, or a previous-release replica
-- wrote it.
ALTER TABLE audit_log
    ADD COLUMN agent_run  bigint,
    ADD COLUMN agent_name text,
    ADD COLUMN run_id     text;

-- The events of runs, by label. An index on audit_log would have to read all
-- of it, which can be huge, while nothing could write to it. This table is
-- empty at first and has a row only for an event of a run.
CREATE TABLE audit_agent_events (
    agent_run  bigint NOT NULL,
    audit_id   bigint NOT NULL,
    agent_name text   NOT NULL,
    run_id     text   NOT NULL,
    PRIMARY KEY (audit_id)
);
CREATE INDEX audit_agent_events_run ON audit_agent_events (agent_run, audit_id);
CREATE INDEX audit_agent_events_agent ON audit_agent_events (agent_name, audit_id);
CREATE INDEX audit_agent_events_run_id ON audit_agent_events (run_id, audit_id);

-- Triggers keep it, so that it is right also when a previous-release replica
-- prunes the audit log. They fire only for events of runs.
CREATE FUNCTION audit_agent_events_add() RETURNS trigger LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    INSERT INTO audit_agent_events (agent_run, audit_id, agent_name, run_id)
        VALUES (NEW.agent_run, NEW.id, COALESCE(NEW.agent_name, ''), COALESCE(NEW.run_id, ''));
    RETURN NULL;
END;
$$;
CREATE FUNCTION audit_agent_events_remove() RETURNS trigger LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    DELETE FROM audit_agent_events WHERE audit_id = OLD.id;
    RETURN NULL;
END;
$$;
CREATE TRIGGER audit_agent_events_add AFTER INSERT ON audit_log
    FOR EACH ROW WHEN (NEW.agent_run IS NOT NULL) EXECUTE FUNCTION audit_agent_events_add();
CREATE TRIGGER audit_agent_events_delete AFTER DELETE ON audit_log
    FOR EACH ROW WHEN (OLD.agent_run IS NOT NULL) EXECUTE FUNCTION audit_agent_events_remove();
CREATE TRIGGER audit_agent_events_strip AFTER UPDATE OF agent_run ON audit_log
    FOR EACH ROW WHEN (OLD.agent_run IS NOT NULL AND NEW.agent_run IS NULL) EXECUTE FUNCTION audit_agent_events_remove();
