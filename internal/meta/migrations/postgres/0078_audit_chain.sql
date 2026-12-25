-- The audit log's hash chain (ADR 0146). Additive only: a replica of the
-- previous release never reads these tables, and audit_log itself does not
-- change, so nothing here locks or rewrites it and an installation that
-- leaves audit.chain off pays nothing.
--
-- Audit rows are written by every replica, in batches, outside any order
-- that could be hashed as they are written. One replica at a time, under
-- an advisory lock and the lock of the one row of audit_chain_state, gives
-- the rows it finds a place in the chain afterwards: seq counts from 1
-- with no gap, and hash is the SHA-256 of the previous link's hash and the
-- row. A row that became visible late gets a later place than its ID
-- suggests.
CREATE TABLE audit_chain (
    seq      bigint PRIMARY KEY CHECK (seq > 0),
    audit_id bigint NOT NULL UNIQUE,
    hash     bytea  NOT NULL CHECK (octet_length(hash) = 32)
);

-- active: whether rows are being chained. While it is, the retention of the
--     audit log deletes and strips only rows at or before the anchor.
-- low_id: every audit row with an ID up to it that was visible has a link.
-- head_*: the last link, and the largest audit ID with a link.
-- anchor_*: the checkpoint the chain is verified from, after retention
--     deleted the links before it; anchor_id is that checkpoint's max_id.
CREATE TABLE audit_chain_state (
    one         boolean PRIMARY KEY DEFAULT true CHECK (one),
    active      boolean NOT NULL DEFAULT false,
    low_id      bigint  NOT NULL DEFAULT 0,
    head_seq    bigint  NOT NULL DEFAULT 0,
    head_hash   bytea   NOT NULL DEFAULT decode(repeat('00', 32), 'hex') CHECK (octet_length(head_hash) = 32),
    head_max_id bigint  NOT NULL DEFAULT 0,
    anchor_seq  bigint  NOT NULL DEFAULT 0,
    anchor_id   bigint  NOT NULL DEFAULT 0
);
INSERT INTO audit_chain_state DEFAULT VALUES;

-- A signed statement that the link seq had the hash at created_at, the
-- database's time. max_id is the largest audit ID with a link then.
CREATE TABLE audit_chain_checkpoints (
    seq        bigint PRIMARY KEY CHECK (seq > 0),
    hash       bytea       NOT NULL CHECK (octet_length(hash) = 32),
    max_id     bigint      NOT NULL,
    created_at timestamptz NOT NULL,
    key_id     text COLLATE "C" NOT NULL CHECK (key_id <> ''),
    signature  bytea       NOT NULL
);
