-- Per-repository roles for users (ADR 0063, issue #332). Additive only: a
-- replica of the previous release runs beside this schema during a rolling
-- upgrade, never reads role_bindings, and its statements leave the new
-- columns as they are.

-- The foreign keys and the changed CHECK take strong locks on users,
-- robot_tokens and runtime_repositories. Fail fast instead of queueing
-- behind a long transaction and blocking everything behind us (as
-- migration 0041 does).
SET LOCAL lock_timeout = '5s';

-- One row gives one subject one role on one repository. A subject is a
-- user, or a value of the identity provider's groups claim together with
-- the issuer that asserts it: the same value from another issuer is another
-- subject. A value is not tied to a user, so access can be granted before
-- anyone holding it has signed in.
CREATE TABLE role_bindings (
    id          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id     bigint      REFERENCES users (id),
    issuer      text COLLATE "C",
    claim_value text COLLATE "C",
    repository  text        NOT NULL CHECK (repository <> ''),
    -- Where the repository was declared when the binding was made: the
    -- configuration file or the runtime repositories. The two are different
    -- repositories even when their names are equal at different times.
    source      text        NOT NULL CHECK (source IN ('file', 'runtime')),
    role        text        NOT NULL CHECK (role IN ('reader', 'publisher', 'maintainer')),
    created_at  timestamptz NOT NULL,
    created_by  text        NOT NULL CHECK (created_by <> ''),
    -- The runtime repository, NULL for a file repository, which has no row
    -- to refer to. Generated, so it cannot disagree with the two columns it
    -- is made of. Deleting the repository deletes its bindings, whichever
    -- release deletes it, so a repository created later under the name
    -- starts with none. An update of the repository's row in place keeps
    -- them: no statement changes a repository's name.
    runtime_repository text GENERATED ALWAYS AS (CASE WHEN source = 'runtime' THEN repository END) STORED
        REFERENCES runtime_repositories (name) ON DELETE CASCADE,
    CONSTRAINT role_bindings_subject CHECK (
        (user_id IS NOT NULL AND issuer IS NULL AND claim_value IS NULL)
        OR (user_id IS NULL AND issuer IS NOT NULL AND issuer <> ''
            AND claim_value IS NOT NULL AND claim_value <> ''))
);

-- At most one binding per subject and repository. These also serve the
-- lookups by subject that every session request and sign-in makes.
CREATE UNIQUE INDEX role_bindings_user ON role_bindings (user_id, repository) WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX role_bindings_claim ON role_bindings (issuer, claim_value, repository) WHERE user_id IS NULL;

-- Listing and counting by repository.
CREATE INDEX role_bindings_repository ON role_bindings (repository, id);

-- The cascade's lookup.
CREATE INDEX role_bindings_runtime_repository ON role_bindings (runtime_repository) WHERE runtime_repository IS NOT NULL;

-- The claim values of the user's last sign-in that some binding named, and
-- the time of that sign-in. A previous-release replica moves last_sign_in_at
-- and leaves these, so bindings on claim values count only while
-- claims_as_of equals last_sign_in_at.
ALTER TABLE users
    ADD COLUMN claim_values text[] COLLATE "C",
    ADD COLUMN claims_as_of timestamptz;

-- 'none': no role on the registry as a whole, only what bindings give. The
-- new constraint accepts every value the old one did.
ALTER TABLE users DROP CONSTRAINT users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('admin', 'viewer', 'none'));

-- Grants per repository: [{"repositories": [...], "scopes": [...]}]. NULL
-- for a token whose repositories and scopes columns say it all. A token
-- with grants stores those two empty, so that a previous-release replica,
-- which does not read this column, gives it no rights.
ALTER TABLE robot_tokens ADD COLUMN grants jsonb CHECK (jsonb_typeof(grants) = 'array');
