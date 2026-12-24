-- Releases (issue #418, ADR 0127): named sets of hosted versions, pinned by
-- digest and promoted in one transaction. Additive only: a replica of the
-- previous release runs beside this schema during a rolling upgrade and never
-- reads these tables.

-- Whose a release name is: whoever may publish this package (or, in a generic
-- repository, this path), the first entry of the name's first release. Who
-- creates a release of the name locks the row first, so they take turns.
CREATE TABLE release_names (
    name       text COLLATE "C" NOT NULL PRIMARY KEY,
    repo       text COLLATE "C" NOT NULL,
    package    text COLLATE "C" NOT NULL,
    claimed_at timestamptz      NOT NULL,
    claimed_by text COLLATE "C" NOT NULL
);

-- A release is written once and never changed. manifest is the document that
-- describes it, byte for byte as it was signed; signatures is NULL for a
-- release made without a signing key.
CREATE TABLE releases (
    id         bigint           GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name       text COLLATE "C" NOT NULL REFERENCES release_names (name),
    version    text COLLATE "C" NOT NULL,
    created_at timestamptz      NOT NULL,
    created_by text COLLATE "C" NOT NULL,
    manifest   bytea            NOT NULL,
    signatures bytea,
    UNIQUE (name, version)
);

CREATE INDEX releases_name_id ON releases (name, id);

-- What a release is made of, in the columns of build_artifacts. files names
-- blobs and keeps none alive, and there is no reference to the version.
CREATE TABLE release_entries (
    release_id bigint           NOT NULL REFERENCES releases (id) ON DELETE CASCADE,
    position   integer          NOT NULL,
    repo       text COLLATE "C" NOT NULL,
    ecosystem  text COLLATE "C" NOT NULL,
    name       text COLLATE "C" NOT NULL,
    version    text COLLATE "C" NOT NULL,
    tag        text COLLATE "C" NOT NULL,
    files      jsonb            NOT NULL CHECK (jsonb_typeof(files) = 'array'),
    PRIMARY KEY (release_id, position)
);

-- One row for each time a release was promoted, written in the transaction
-- that copied its versions. entries is a JSON array of {"to",
-- "promotion_id"} in the order of release_entries; promotion_id is a row of
-- promotions, or absent for what the target held already.
CREATE TABLE release_promotions (
    id          bigint           GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    release_id  bigint           NOT NULL REFERENCES releases (id) ON DELETE CASCADE,
    promoted_at timestamptz      NOT NULL,
    promoted_by text COLLATE "C" NOT NULL,
    entries     jsonb            NOT NULL CHECK (jsonb_typeof(entries) = 'array')
);

CREATE INDEX release_promotions_release ON release_promotions (release_id, id);
