-- OCI push (M3, ADR 0021): blob upload sessions and manifest annotations.
-- Additive only: a replica of the previous release runs beside this schema
-- during a rolling upgrade, never reads oci_uploads and ignores the new
-- column, whose default keeps its inserts valid.
--
-- One blob upload session. Its state is here and its data in the blob
-- store, so every replica can continue a session another one started:
-- each PATCH stores its chunk as a blob of its own and appends the chunk's
-- digest to chunks, as one compare-and-set on size (the bytes received),
-- so a chunk is applied once and in order. The final PUT claims the row
-- (claim, claimed_until: a short lease, so of two replicas finishing one
-- session exactly one does, and a replica that dies holding it blocks the
-- session only until the lease lapses), assembles the blob, and deletes
-- the row only once the blob is stored and linked; a failure releases the
-- claim so the client can retry. A session past expires_at is unknown and
-- is removed by the next sweep.
CREATE TABLE oci_uploads (
    id            text             PRIMARY KEY,
    repo          text COLLATE "C" NOT NULL,
    name          text COLLATE "C" NOT NULL,
    size          bigint           NOT NULL CHECK (size >= 0),
    chunks        bytea[]          NOT NULL,
    created_by    text             NOT NULL,
    created_at    timestamptz      NOT NULL,
    expires_at    timestamptz      NOT NULL,
    claim         text             NOT NULL DEFAULT '',
    claimed_until timestamptz
);

-- The sweep of expired sessions.
CREATE INDEX oci_uploads_expires ON oci_uploads (expires_at);

-- The cap on a principal's open sessions counts them.
CREATE INDEX oci_uploads_creator ON oci_uploads (created_by, expires_at);

-- Garbage collection asks whether a session still holds a chunk.
CREATE INDEX oci_uploads_chunks ON oci_uploads USING gin (chunks);

-- A manifest's annotations as a JSON object ('' for none, or for more than
-- the referrers API reports), which the referrers API reports in each
-- descriptor without reading the manifest.
ALTER TABLE oci_manifests ADD COLUMN annotations text NOT NULL DEFAULT '';
