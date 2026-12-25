-- Groups of users, custom roles and role bindings with a scope (ADR 0139).
-- Additive only: a replica of the previous release runs beside this schema
-- during a rolling upgrade. It never reads the new tables. Of role_bindings
-- it reads rows by user_id or by issuer and claim value, so a binding on a
-- group is no row of anybody's to it; it counts only the roles reader,
-- publisher and maintainer, so a binding of a custom role gives nothing;
-- and it counts only the sources file and runtime, so a binding with
-- patterns gives nothing. Nothing new is something it reads as more than
-- was granted.

-- The foreign keys and the replaced CHECKs take strong locks on users and
-- role_bindings. Fail fast instead of queueing behind a long transaction
-- and blocking everything behind us (as migration 0043 does).
SET LOCAL lock_timeout = '5s';

-- A named set of actions on a repository. The built-in roles reader,
-- publisher and maintainer have no row. actions holds names from a fixed
-- list that the code owns; a name a release does not know allows nothing
-- there.
CREATE TABLE custom_roles (
    id          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name        text COLLATE "C" NOT NULL UNIQUE
        CHECK (name <> '' AND name NOT IN ('reader', 'publisher', 'maintainer', 'admin', 'viewer', 'none')),
    description text        NOT NULL DEFAULT '',
    actions     text[] COLLATE "C" NOT NULL CHECK (cardinality(actions) > 0),
    created_at  timestamptz NOT NULL,
    created_by  text        NOT NULL CHECK (created_by <> ''),
    updated_at  timestamptz NOT NULL
);

-- A group of users. id is its stable identifier; the name can change.
-- external_id is the identifier a provisioning client knows it by.
CREATE TABLE user_groups (
    id          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name        text COLLATE "C" NOT NULL UNIQUE CHECK (name <> ''),
    description text        NOT NULL DEFAULT '',
    external_id text COLLATE "C" UNIQUE CHECK (external_id <> ''),
    created_at  timestamptz NOT NULL,
    created_by  text        NOT NULL CHECK (created_by <> ''),
    updated_at  timestamptz NOT NULL
);

-- The users added to a group. A user's row is never removed (ADR 0071);
-- deleting a user deletes their memberships in the same transaction.
CREATE TABLE user_group_members (
    group_id bigint      NOT NULL REFERENCES user_groups (id) ON DELETE CASCADE,
    user_id  bigint      NOT NULL REFERENCES users (id),
    added_at timestamptz NOT NULL,
    added_by text        NOT NULL CHECK (added_by <> ''),
    PRIMARY KEY (group_id, user_id)
);

-- The groups of a user, which every session request reads.
CREATE INDEX user_group_members_user ON user_group_members (user_id);

-- Everyone whose last sign-in carried claim_value of issuer is a member
-- too: an OIDC claim value, the DN of a directory's group, a value of the
-- reverse proxy's groups header.
CREATE TABLE user_group_mappings (
    group_id    bigint NOT NULL REFERENCES user_groups (id) ON DELETE CASCADE,
    issuer      text COLLATE "C" NOT NULL CHECK (issuer <> ''),
    claim_value text COLLATE "C" NOT NULL CHECK (claim_value <> ''),
    PRIMARY KEY (group_id, issuer, claim_value)
);

-- The groups of a sign-in's claim values.
CREATE INDEX user_group_mappings_value ON user_group_mappings (issuer, claim_value);

-- A binding's subject may be a group, its role a custom role, and its
-- target, with source 'pattern', patterns of repository names with
-- patterns of the paths in them. Deleting a group deletes its bindings;
-- a custom role cannot be deleted while a binding names it.
ALTER TABLE role_bindings
    ADD COLUMN group_id       bigint REFERENCES user_groups (id) ON DELETE CASCADE,
    ADD COLUMN custom_role_id bigint REFERENCES custom_roles (id),
    ADD COLUMN repositories   text[] COLLATE "C",
    ADD COLUMN paths          text[] COLLATE "C",
    ADD COLUMN exclude_paths  text[] COLLATE "C";

-- Each new constraint accepts every row the one it replaces did.
ALTER TABLE role_bindings DROP CONSTRAINT role_bindings_subject;
ALTER TABLE role_bindings ADD CONSTRAINT role_bindings_subject CHECK (
    (user_id IS NOT NULL AND issuer IS NULL AND claim_value IS NULL AND group_id IS NULL)
    OR (user_id IS NULL AND group_id IS NULL AND issuer IS NOT NULL AND issuer <> ''
        AND claim_value IS NOT NULL AND claim_value <> '')
    OR (group_id IS NOT NULL AND user_id IS NULL AND issuer IS NULL AND claim_value IS NULL));

ALTER TABLE role_bindings DROP CONSTRAINT role_bindings_role_check;
ALTER TABLE role_bindings ADD CONSTRAINT role_bindings_role_check CHECK (
    (custom_role_id IS NULL AND role IN ('reader', 'publisher', 'maintainer'))
    OR (custom_role_id IS NOT NULL AND role NOT IN ('reader', 'publisher', 'maintainer')));

-- With source 'pattern' the row is on names, not on one repository: the
-- generated runtime_repository is NULL for it, so no repository's delete
-- removes it. Its repository column holds the first pattern, because the
-- column is NOT NULL and a previous release lists it.
ALTER TABLE role_bindings DROP CONSTRAINT role_bindings_source_check;
ALTER TABLE role_bindings ADD CONSTRAINT role_bindings_source_check CHECK (source IN ('file', 'runtime', 'pattern'));
ALTER TABLE role_bindings ADD CONSTRAINT role_bindings_scope CHECK (
    (source = 'pattern' AND cardinality(repositories) > 0 AND paths IS NOT NULL AND exclude_paths IS NOT NULL)
    OR (source <> 'pattern' AND repositories IS NULL AND paths IS NULL AND exclude_paths IS NULL));

-- At most one binding per subject and repository, as before, but only
-- among those on one repository: a subject may have several with patterns.
-- A group gets the same. The lookups by subject that every session request
-- makes use the plain indexes.
DROP INDEX role_bindings_user;
DROP INDEX role_bindings_claim;
CREATE UNIQUE INDEX role_bindings_user ON role_bindings (user_id, repository) WHERE user_id IS NOT NULL AND source <> 'pattern';
CREATE UNIQUE INDEX role_bindings_claim ON role_bindings (issuer, claim_value, repository)
    WHERE issuer IS NOT NULL AND source <> 'pattern';
CREATE UNIQUE INDEX role_bindings_group ON role_bindings (group_id, repository) WHERE group_id IS NOT NULL AND source <> 'pattern';
CREATE INDEX role_bindings_by_user ON role_bindings (user_id) WHERE user_id IS NOT NULL;
CREATE INDEX role_bindings_by_claim ON role_bindings (issuer, claim_value) WHERE issuer IS NOT NULL;
CREATE INDEX role_bindings_by_group ON role_bindings (group_id) WHERE group_id IS NOT NULL;

-- Refusing to delete a custom role in use looks its bindings up.
CREATE INDEX role_bindings_custom_role ON role_bindings (custom_role_id) WHERE custom_role_id IS NOT NULL;
