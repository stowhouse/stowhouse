-- The Last-Modified date of each content a proxy has served at a path
-- (an apt pool file, ADR 0037 as amended): at most one content of a path
-- holds a given second, so a date names one content and a resumed download
-- (Range with a date If-Range) never joins bytes of two.
--
-- Additive only: a replica of the previous release, running beside this
-- schema during a rolling upgrade, never reads or writes it and keeps
-- sending the artifact row's created_at, with its own same-second check.
CREATE TABLE path_dates (
    repo     text        NOT NULL,
    path     text        NOT NULL,
    modified timestamptz NOT NULL,
    -- NULL marks a second no content may hold (the backfill below).
    digest   bytea       CHECK (digest IS NULL OR octet_length(digest) = 32),
    PRIMARY KEY (repo, path, modified),
    UNIQUE (repo, path, digest)
);

-- Until now the date of an apt pool file was its artifact row's created_at,
-- and two contents of one pool path (rows whose filename is
-- "<path>#sha256=<hex>") cached within one second shared it. Such a second
-- is closed here, so each of those contents is given a later second of its
-- own when it is next served, and a client still holding the shared date
-- gets the whole file. Every other cached file keeps its date: it is
-- recorded, from created_at, when the file is next served.
INSERT INTO path_dates (repo, path, modified, digest)
SELECT repo, split_part(filename, '#sha256=', 1), date_trunc('second', created_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC', NULL
FROM artifacts
WHERE ecosystem = 'apt' AND position('#sha256=' IN filename) > 1
GROUP BY 1, 2, 3
HAVING count(DISTINCT digest) > 1
ON CONFLICT DO NOTHING;
