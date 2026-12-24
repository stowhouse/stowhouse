-- Build records (issue #394, ADR 0112): which hosted artifacts one CI run
-- published. Additive only: a replica of the previous release runs beside
-- this schema during a rolling upgrade and never reads these tables.

-- Whose a build name is: whoever may publish this package (or, in a generic
-- repository, this path), the first artifact of the name's first build. The
-- row goes with the last build of the name. Every writer of a name's builds
-- locks it first, so they take turns.
CREATE TABLE build_names (
    name       text COLLATE "C" NOT NULL PRIMARY KEY,
    repo       text COLLATE "C" NOT NULL,
    package    text COLLATE "C" NOT NULL,
    claimed_at timestamptz      NOT NULL,
    claimed_by text COLLATE "C" NOT NULL
);

-- A record is written once and never changed. id is the order in which the
-- builds were recorded.
CREATE TABLE builds (
    id         bigint           GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name       text COLLATE "C" NOT NULL REFERENCES build_names (name),
    number     text COLLATE "C" NOT NULL,
    started_at timestamptz,
    url        text             NOT NULL,
    revision   text             NOT NULL,
    created_at timestamptz      NOT NULL,
    created_by text COLLATE "C" NOT NULL,
    UNIQUE (name, number)
);

CREATE INDEX builds_name_id ON builds (name, id);

-- What a build published. version is '' for a file of a generic repository,
-- whose path is the name, and "sha256:<hex>" for an image, with the tag it was
-- recorded by, if any. files is a JSON array of {"path", "sha256", "size"} by
-- path, as in promotions: what the version held when it was recorded. Like
-- there it names blobs and keeps none alive, and there is no reference to the
-- version: the record outlives it.
CREATE TABLE build_artifacts (
    build_id  bigint           NOT NULL REFERENCES builds (id) ON DELETE CASCADE,
    position  integer          NOT NULL,
    repo      text COLLATE "C" NOT NULL,
    ecosystem text COLLATE "C" NOT NULL,
    name      text COLLATE "C" NOT NULL,
    version   text COLLATE "C" NOT NULL,
    tag       text COLLATE "C" NOT NULL,
    files     jsonb            NOT NULL CHECK (jsonb_typeof(files) = 'array'),
    PRIMARY KEY (build_id, position)
);

-- From a version to its builds, and what retention protects in a repository.
CREATE INDEX build_artifacts_unit ON build_artifacts (repo, name, version);
CREATE INDEX build_artifacts_content ON build_artifacts (name, version);
