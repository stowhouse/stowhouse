-- Initial metadata schema. Tables are created unqualified, in the schema the
-- store's search_path names. Times are timestamptz (microsecond precision,
-- absolute instants); NULL means unknown. Digests are the 32 raw bytes of a
-- SHA-256; NULL means none. HTTP validators and Content-Type are bytea
-- because they are stored verbatim and upstream may send bytes that are not
-- valid UTF-8, which a text column rejects.

CREATE TABLE documents (
    repo          text        NOT NULL,
    key           text        NOT NULL,
    etag          bytea       NOT NULL,
    last_modified bytea       NOT NULL,
    content_type  bytea       NOT NULL,
    fetched_at    timestamptz NOT NULL,
    not_found     boolean     NOT NULL,
    digest        bytea,
    size          bigint      NOT NULL,
    PRIMARY KEY (repo, key),
    CHECK (digest IS NULL OR octet_length(digest) = 32),
    CHECK ((not_found AND digest IS NULL AND size = 0)
        OR (NOT not_found AND digest IS NOT NULL AND size >= 0))
);

-- Garbage collection asks whether any row still refers to a blob.
CREATE INDEX documents_digest ON documents (digest) WHERE digest IS NOT NULL;

-- The negative-cache sweep (DeleteExpiredNegatives) deletes cached 404s by
-- age; its WHERE clause must keep this exact predicate to use the index.
CREATE INDEX documents_negative_fetched ON documents (fetched_at) WHERE not_found;

CREATE TABLE artifacts (
    repo         text        NOT NULL,
    ecosystem    text        NOT NULL,
    name         text        NOT NULL,
    version      text        NOT NULL,
    filename     text        NOT NULL,
    digest       bytea       NOT NULL CHECK (octet_length(digest) = 32),
    size         bigint      NOT NULL CHECK (size >= 0),
    upstream_url text        NOT NULL,
    created_at   timestamptz NOT NULL,
    PRIMARY KEY (repo, ecosystem, name, version, filename)
);

CREATE INDEX artifacts_digest ON artifacts (digest);

CREATE TABLE policy_decisions (
    ecosystem  text        NOT NULL,
    name       text        NOT NULL,
    version    text        NOT NULL,
    rule_set   text        NOT NULL,
    verdict    text        NOT NULL,
    rule       text        NOT NULL,
    reason     text        NOT NULL,
    -- Names of the dry-run rules that would have refused, in evaluation
    -- order; empty when none.
    dry_run_findings text[] NOT NULL,
    decided_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (ecosystem, name, version, rule_set),
    CHECK (expires_at > decided_at)
);

-- Decision-cache GC deletes by expiry.
CREATE INDEX policy_decisions_expires_at ON policy_decisions (expires_at);

-- One row per (advisory, package). id is COLLATE "C" so that the primary key
-- orders records by ID bytewise, independent of the database's collation.
-- versions is a JSON array of strings and ranges a JSON array of OSV ranges,
-- stored as the OSV sync gives them.
CREATE TABLE osv_malicious (
    ecosystem text NOT NULL,
    name      text NOT NULL,
    id        text COLLATE "C" NOT NULL,
    summary   text NOT NULL,
    modified  timestamptz,
    versions  jsonb NOT NULL CHECK (jsonb_typeof(versions) = 'array'),
    ranges    jsonb NOT NULL CHECK (jsonb_typeof(ranges) = 'array'),
    PRIMARY KEY (ecosystem, name, id)
);

CREATE TABLE osv_feeds (
    ecosystem     text        NOT NULL PRIMARY KEY,
    etag          bytea       NOT NULL,
    last_modified bytea       NOT NULL,
    last_attempt  timestamptz,
    last_success  timestamptz,
    last_error    text        NOT NULL,
    records       integer     NOT NULL CHECK (records >= 0)
);

-- The audit log only grows. IDs come from an identity sequence, so they are
-- never reused and serve as a cursor. It is a plain table for M1: retention
-- (time-based deletion, or monthly range partitions on occurred_at so that
-- old months are dropped rather than deleted) is M5 work.
CREATE TABLE audit_log (
    id          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL,
    repo        text        NOT NULL,
    action      text        NOT NULL,
    ecosystem   text        NOT NULL,
    name        text        NOT NULL,
    version     text        NOT NULL,
    decision    text        NOT NULL,
    rule        text        NOT NULL,
    reason      text        NOT NULL,
    dry_run     boolean     NOT NULL,
    client_ip   text        NOT NULL
);

CREATE INDEX audit_log_occurred_at ON audit_log (occurred_at);
CREATE INDEX audit_log_repo_id ON audit_log (repo, id);
