-- The scan generation as a transactional counter (ADR 0042). Additive
-- only: a replica of the previous release runs beside this schema during
-- a rolling upgrade.
--
-- 0018 drew the generation from the scan_generation sequence, but nextval
-- is not transactional: a reader could see a new generation before the
-- result that drew it committed, cache a decision under it from the old
-- findings, and keep serving it. scan_state holds the generation instead,
-- moved in the same transaction as the result write. It starts above
-- every value the sequence handed out, so it only grows. The sequence
-- stays for the previous release's replicas until a later migration drops
-- it. While both releases run, a result an old replica writes moves the
-- sequence but not scan_state, so a new replica can serve a decision
-- cached before that result until the rollout ends or the cached
-- decision's TTL expires, whichever comes first; an old replica likewise
-- does not see the new replicas' writes in its token.
CREATE TABLE scan_state (
    id         boolean PRIMARY KEY DEFAULT true CHECK (id),
    generation bigint  NOT NULL CHECK (generation >= 0)
);
INSERT INTO scan_state (id, generation)
    SELECT true, CASE WHEN is_called THEN last_value ELSE 0 END FROM scan_generation;

-- failures counts the failed attempts since the last success, for the
-- retry backoff of an SBOM no scan has succeeded on. The previous
-- release's inserts name their columns and so get 0.
ALTER TABLE scan_results ADD COLUMN failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0);

-- A deleted result (its SBOM swept by retention, cascading here) takes
-- findings away, so it moves the generation like a changed one: once per
-- deleting statement that removed any row, not once per row.
CREATE FUNCTION scan_results_deleted() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM deleted_results) THEN
        UPDATE scan_state SET generation = generation + 1;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER scan_results_deleted AFTER DELETE ON scan_results
    REFERENCING OLD TABLE AS deleted_results
    FOR EACH STATEMENT EXECUTE FUNCTION scan_results_deleted();
