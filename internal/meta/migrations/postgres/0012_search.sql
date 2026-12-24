-- Full-text package search (ADR 0026). Additive only: a replica of the
-- previous release runs beside this schema during a rolling upgrade and
-- never reads this table.
--
-- One row per package a repository has published (hosted) or stowhouse has
-- seen upstream (a proxy's cached metadata). tsv is computed by the store
-- on every write: the name's words (weight A), the keywords (B), the
-- description stemmed as English (C) and its plain words (D). words holds
-- the plain words of all three, unstemmed, which excluded query words
-- (-word) are checked against. Names are COLLATE "C", as everywhere else,
-- so ties order by byte.
CREATE TABLE package_search (
    repo        text COLLATE "C" NOT NULL,
    name        text COLLATE "C" NOT NULL,
    ecosystem   text             NOT NULL,
    version     text             NOT NULL,
    description text             NOT NULL,
    keywords    text[]           NOT NULL,
    updated_at  timestamptz      NOT NULL,
    tsv         tsvector         NOT NULL,
    words       tsvector         NOT NULL,
    PRIMARY KEY (repo, name)
);

CREATE INDEX package_search_tsv ON package_search USING gin (tsv);

-- A partial name is found by a substring match on the lowercased name. With
-- the pg_trgm extension installed (by the operator, before this migration
-- runs) a trigram index serves it; without, the match scans the rows of the
-- repositories searched. Search works either way and stowhouse never
-- creates the extension itself: a managed Postgres may not allow it, and an
-- extension is database-wide, not part of stowhouse's schema. The operator
-- class is qualified with the extension's schema, which need not be on the
-- search path.
DO $$
DECLARE
    trgm_schema text;
BEGIN
    SELECT n.nspname INTO trgm_schema
        FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
        WHERE e.extname = 'pg_trgm';
    IF trgm_schema IS NOT NULL THEN
        EXECUTE format('CREATE INDEX package_search_name_trgm ON package_search USING gin (lower(name) %I.gin_trgm_ops)', trgm_schema);
    END IF;
END
$$;
