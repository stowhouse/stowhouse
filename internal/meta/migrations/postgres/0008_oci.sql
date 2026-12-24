-- OCI repositories (M3, ADR 0021). Additive only: a replica of the previous
-- release runs beside this schema during a rolling upgrade and never reads
-- these tables.
--
-- Every manifest and blob is a blob of the content-addressed store under
-- its SHA-256 digest. These tables record which of them each image name of
-- a repository may serve, so that content stored for one image is
-- invisible to every other. Names and tags are COLLATE "C" (byte order),
-- like hosted content (migration 0007): tag listings page by keyset on
-- them.

-- One manifest held under an image name. subject is the digest of the
-- manifest it refers to (a signature, an SBOM), NULL for none;
-- artifact_type is '' for none.
CREATE TABLE oci_manifests (
    repo          text COLLATE "C" NOT NULL,
    name          text COLLATE "C" NOT NULL,
    digest        bytea            NOT NULL CHECK (octet_length(digest) = 32),
    media_type    text             NOT NULL,
    artifact_type text             NOT NULL,
    subject       bytea            CHECK (subject IS NULL OR octet_length(subject) = 32),
    size          bigint           NOT NULL CHECK (size >= 0),
    created_at    timestamptz      NOT NULL,
    created_by    text             NOT NULL,
    PRIMARY KEY (repo, name, digest)
);

-- The referrers API lists the manifests whose subject is a digest.
CREATE INDEX oci_manifests_subject ON oci_manifests (repo, name, subject) WHERE subject IS NOT NULL;

-- Garbage collection asks whether any row still refers to a blob.
CREATE INDEX oci_manifests_digest ON oci_manifests (digest);

-- A tag of an image, pointing at one of its manifests.
CREATE TABLE oci_tags (
    repo   text COLLATE "C" NOT NULL,
    name   text COLLATE "C" NOT NULL,
    tag    text COLLATE "C" NOT NULL,
    digest bytea            NOT NULL CHECK (octet_length(digest) = 32),
    PRIMARY KEY (repo, name, tag)
);

-- The tags pointing at a manifest (deleting a manifest deletes them).
CREATE INDEX oci_tags_digest ON oci_tags (repo, name, digest);

-- A blob (a config or a layer) readable under an image name.
CREATE TABLE oci_blob_links (
    repo       text COLLATE "C" NOT NULL,
    name       text COLLATE "C" NOT NULL,
    digest     bytea            NOT NULL CHECK (octet_length(digest) = 32),
    created_at timestamptz      NOT NULL,
    created_by text             NOT NULL,
    PRIMARY KEY (repo, name, digest)
);

CREATE INDEX oci_blob_links_digest ON oci_blob_links (digest);

-- What a manifest references: kind 'blob' (its config and layers, linked
-- under the same name) or 'manifest' (an index's children, held by the
-- same name).
CREATE TABLE oci_manifest_refs (
    repo   text COLLATE "C" NOT NULL,
    name   text COLLATE "C" NOT NULL,
    parent bytea            NOT NULL CHECK (octet_length(parent) = 32),
    kind   text             NOT NULL CHECK (kind IN ('blob', 'manifest')),
    child  bytea            NOT NULL CHECK (octet_length(child) = 32),
    PRIMARY KEY (repo, name, parent, kind, child)
);

-- Whether anything still references a blob or a manifest of an image
-- (deleting one that is referenced is refused).
CREATE INDEX oci_manifest_refs_child ON oci_manifest_refs (repo, name, kind, child);
