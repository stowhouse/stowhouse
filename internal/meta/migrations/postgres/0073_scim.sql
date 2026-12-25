-- Provisioning of users and groups by an identity provider (SCIM 2.0, ADR
-- 0141). Additive only: a replica of the previous release runs beside this
-- schema during a rolling upgrade. It never reads the new table or the new
-- columns. A user a client provisioned before they first signed in is to it
-- an SSO user with the role none, which it refuses as it refuses any such
-- user; a group a client manages is to it a group like any other, which
-- its admin API would let an admin change. Finish the rollout before a
-- client provisions.

-- The new columns take a short lock on users and user_groups, which every
-- sign-in and session request reads. Fail fast instead of queueing behind
-- a long transaction (as migrations 0041 and 0069 do).
SET LOCAL lock_timeout = '5s';

-- The scim.clients entry that provisioned the user; NULL for one nobody
-- provisioned, and again once the user is deleted.
ALTER TABLE users ADD COLUMN provisioned_by text COLLATE "C" CHECK (provisioned_by <> '');

-- What a provisioning client said of a user that the users row has no
-- place for. issuer is the user's, repeated here so that a userName and an
-- externalId are unique among the users of one identity provider. A
-- userName is compared without the case of ASCII letters, as RFC 7643
-- asks of it. The row goes when the user is deleted.
CREATE TABLE scim_users (
    user_id     bigint      PRIMARY KEY REFERENCES users (id),
    issuer      text COLLATE "C" NOT NULL CHECK (issuer <> ''),
    user_name   text COLLATE "C" NOT NULL CHECK (user_name <> ''),
    external_id text COLLATE "C" CHECK (external_id <> ''),
    given_name  text        NOT NULL DEFAULT '',
    family_name text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL,
    updated_at  timestamptz NOT NULL
);

CREATE UNIQUE INDEX scim_users_user_name ON scim_users (issuer, lower(user_name));
CREATE UNIQUE INDEX scim_users_external_id ON scim_users (issuer, external_id) WHERE external_id IS NOT NULL;

-- The scim.clients entry that manages the group: its name, its external ID
-- and its members are then the client's to change, and no admin's. NULL
-- for a group an admin made, which no client sees.
ALTER TABLE user_groups ADD COLUMN managed_by text COLLATE "C" CHECK (managed_by <> '');

-- The groups of one client, which its lists read.
CREATE INDEX user_groups_managed_by ON user_groups (managed_by, id) WHERE managed_by IS NOT NULL;
