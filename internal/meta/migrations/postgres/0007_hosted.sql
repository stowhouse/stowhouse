-- Hosted repositories and runtime robot tokens (M3). Additive only: a
-- replica of the previous release runs beside this schema during a rolling
-- upgrade and never reads these tables.
--
-- Names, versions and paths are COLLATE "C" (byte order), as the browsing
-- queries compare them (see migration 0005): listings page by keyset on
-- them, and the primary keys then serve that order directly.

-- One published version of a package in a hosted repository. metadata is
-- the format's JSON object for the version (an npm version manifest as
-- published, without _attachments; PyPI core metadata from the upload);
-- the store does not interpret it. deprecated is the npm deprecation
-- message, '' when not deprecated.
CREATE TABLE hosted_versions (
    repo       text COLLATE "C" NOT NULL,
    name       text COLLATE "C" NOT NULL,
    version    text COLLATE "C" NOT NULL,
    metadata   jsonb            NOT NULL CHECK (jsonb_typeof(metadata) = 'object'),
    deprecated text             NOT NULL DEFAULT '',
    created_at timestamptz      NOT NULL,
    created_by text             NOT NULL,
    PRIMARY KEY (repo, name, version)
);

-- One stored file of a hosted repository, at its repository-relative path
-- (npm "<name>/-/<file>.tgz", PyPI "<name>/<version>/<file>", a generic
-- file's own path). name is the package the file belongs to (a generic
-- file's path); version is NULL for a file of no version. The bytes are the
-- blob of digest, written before the row.
CREATE TABLE hosted_files (
    repo         text COLLATE "C" NOT NULL,
    path         text COLLATE "C" NOT NULL,
    name         text COLLATE "C" NOT NULL,
    version      text COLLATE "C",
    digest       bytea            NOT NULL CHECK (octet_length(digest) = 32),
    size         bigint           NOT NULL CHECK (size >= 0),
    content_type text             NOT NULL,
    sha1         bytea            NOT NULL CHECK (octet_length(sha1) = 20),
    sha512       bytea            CHECK (sha512 IS NULL OR octet_length(sha512) = 64),
    created_at   timestamptz      NOT NULL,
    created_by   text             NOT NULL,
    PRIMARY KEY (repo, path)
);

-- A package's files (a PyPI project page, deleting a version or package).
CREATE INDEX hosted_files_repo_name ON hosted_files (repo, name, version);

-- Garbage collection asks whether any row still refers to a blob.
CREATE INDEX hosted_files_digest ON hosted_files (digest);

-- npm dist-tags. Each names a version of the package that exists: deleting
-- the version deletes its tags in the same transaction.
CREATE TABLE hosted_dist_tags (
    repo    text COLLATE "C" NOT NULL,
    name    text COLLATE "C" NOT NULL,
    tag     text COLLATE "C" NOT NULL,
    version text COLLATE "C" NOT NULL,
    PRIMARY KEY (repo, name, tag)
);

-- Package names a hosted repository has published (npm and PyPI): the
-- first publish of a name claims it, in the publish transaction, and
-- unpublishing or deleting every version leaves the claim. Group
-- repositories treat a claimed name as internal even with nothing
-- published under it, so the public package of that name never replaces
-- it; only an admin's explicit release removes a claim.
CREATE TABLE hosted_names (
    repo       text COLLATE "C" NOT NULL,
    name       text COLLATE "C" NOT NULL,
    claimed_at timestamptz      NOT NULL,
    claimed_by text             NOT NULL,
    PRIMARY KEY (repo, name)
);

-- Robot tokens created through the admin API. Only the SHA-256 of a token
-- is stored; the token itself is shown once, at creation. A revoked token
-- keeps its row (and its name) for the audit trail.
CREATE TABLE robot_tokens (
    id           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name         text        NOT NULL UNIQUE,
    sha256       bytea       NOT NULL UNIQUE CHECK (octet_length(sha256) = 32),
    repositories text[]      NOT NULL,
    scopes       text[]      NOT NULL,
    paths        text[]      NOT NULL,
    expires_at   timestamptz,
    created_at   timestamptz NOT NULL,
    created_by   text        NOT NULL,
    revoked_at   timestamptz,
    last_used_at timestamptz
);

-- One row, bumped by every create and revoke in the same transaction, so
-- each replica polls it and reloads the tokens only when it changed. Touches
-- (last_used_at) do not bump it.
CREATE TABLE robot_token_generation (
    singleton  boolean NOT NULL PRIMARY KEY DEFAULT true CHECK (singleton),
    generation bigint  NOT NULL
);

INSERT INTO robot_token_generation (singleton, generation) VALUES (true, 0);
