-- Projects with an administrator of their own (ADR 0156). Additive only: a
-- replica of the previous release runs beside this schema during a rolling
-- upgrade. It never reads the new tables, so a membership gives nothing
-- there; and it reads robot_tokens without the new column, so a project's
-- token is to it a service token with the grants it was made with, which
-- name repositories of the project one by one.

-- The foreign keys take locks on users, user_groups, custom_roles and
-- runtime_repositories. Fail fast instead of queueing behind a long
-- transaction (as migration 0069 does).
SET LOCAL lock_timeout = '5s';

-- A project. key never changes; "<key>-" starts the name of every
-- repository made in the project, which is why a key has no '-'. A quota
-- or a limit of 0 is none.
CREATE TABLE projects (
    key              text COLLATE "C" PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9]{1,15}$'),
    name             text        NOT NULL CHECK (name <> ''),
    description      text        NOT NULL DEFAULT '',
    quota_bytes      bigint      NOT NULL DEFAULT 0 CHECK (quota_bytes >= 0),
    max_repositories integer     NOT NULL DEFAULT 0 CHECK (max_repositories >= 0),
    created_at       timestamptz NOT NULL,
    created_by       text        NOT NULL CHECK (created_by <> ''),
    updated_at       timestamptz NOT NULL
);

-- The project a repository name is in: at most one. source says where the
-- repository was declared when it was assigned, as role_bindings.source
-- does, and the row of a runtime repository goes with the repository,
-- whichever release deletes it, so one made later under the name starts
-- in no project. A project with repositories cannot be deleted.
-- shared_all and shared_with share the repository, read-only, with every
-- project or with those of the keys listed.
CREATE TABLE project_repositories (
    repository  text COLLATE "C" PRIMARY KEY CHECK (repository <> ''),
    project     text COLLATE "C" NOT NULL REFERENCES projects (key),
    source      text        NOT NULL CHECK (source IN ('file', 'runtime')),
    shared_all  boolean     NOT NULL DEFAULT false,
    shared_with text[] COLLATE "C" NOT NULL DEFAULT '{}',
    added_at    timestamptz NOT NULL,
    added_by    text        NOT NULL CHECK (added_by <> ''),
    runtime_repository text GENERATED ALWAYS AS (CASE WHEN source = 'runtime' THEN repository END) STORED
        REFERENCES runtime_repositories (name) ON DELETE CASCADE
);

CREATE INDEX project_repositories_project ON project_repositories (project);
-- The cascade's lookup.
CREATE INDEX project_repositories_runtime ON project_repositories (runtime_repository) WHERE runtime_repository IS NOT NULL;
-- The repositories shared with a project, which every session request of
-- a member reads.
CREATE INDEX project_repositories_shared ON project_repositories USING gin (shared_with) WHERE shared_with <> '{}';

-- A member of a project: a user or a group of users, with the role admin
-- (the project's administrator), a built-in role or a custom role on every
-- repository of the project. A user's row is never removed (ADR 0071);
-- deleting a user deletes their memberships in the same transaction. A
-- custom role cannot be deleted while a member names it.
CREATE TABLE project_members (
    id             bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project        text COLLATE "C" NOT NULL REFERENCES projects (key) ON DELETE CASCADE,
    user_id        bigint REFERENCES users (id),
    group_id       bigint REFERENCES user_groups (id) ON DELETE CASCADE,
    role           text        NOT NULL,
    custom_role_id bigint REFERENCES custom_roles (id),
    created_at     timestamptz NOT NULL,
    created_by     text        NOT NULL CHECK (created_by <> ''),
    CONSTRAINT project_members_subject CHECK ((user_id IS NULL) <> (group_id IS NULL)),
    CONSTRAINT project_members_role_check CHECK (
        (custom_role_id IS NULL AND role IN ('admin', 'reader', 'publisher', 'maintainer'))
        OR (custom_role_id IS NOT NULL AND role NOT IN ('admin', 'reader', 'publisher', 'maintainer')))
);

CREATE UNIQUE INDEX project_members_user ON project_members (project, user_id) WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX project_members_group ON project_members (project, group_id) WHERE group_id IS NOT NULL;
-- The memberships of a user and of their groups, which every session
-- request reads.
CREATE INDEX project_members_by_user ON project_members (user_id) WHERE user_id IS NOT NULL;
CREATE INDEX project_members_by_group ON project_members (group_id) WHERE group_id IS NOT NULL;
CREATE INDEX project_members_custom_role ON project_members (custom_role_id) WHERE custom_role_id IS NOT NULL;

-- A token of a project: a service token that the project's administrators
-- make and revoke, and that counts only on repositories the project has.
-- NULL for every other token. No foreign key: deleting a project revokes
-- its tokens and keeps their rows, as every revoke does.
ALTER TABLE robot_tokens ADD COLUMN project text COLLATE "C";
CREATE INDEX robot_tokens_project ON robot_tokens (project) WHERE project IS NOT NULL;
