-- The webhook outbox (ADR 0068). Additive only: a replica of the previous
-- release beside this schema neither writes nor delivers events.
--
-- One row per event and webhook. A change of repository content writes its
-- rows in its own transaction, so an event exists exactly when the change
-- does. body is the JSON sent, byte for byte; it is never edited, so every
-- attempt sends the same event.
--
-- A pending row is due when next_attempt_at has passed. Taking one sets
-- lease_token and moves next_attempt_at past the attempt's deadline: the row
-- is not due for another replica while the attempt runs, and is due again by
-- itself when the replica dies. Only the holder of lease_token records an
-- outcome. The database's clock decides all of it.
CREATE TABLE webhook_deliveries (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    webhook         text COLLATE "C" NOT NULL,
    event_id        text COLLATE "C" NOT NULL,
    event           text        NOT NULL,
    body            text        NOT NULL,
    state           text        NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'delivered', 'dead')),
    attempts        integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_token     text        NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT clock_timestamp(),
    attempted_at    timestamptz,
    finished_at     timestamptz,
    status_code     integer     NOT NULL DEFAULT 0,
    error           text        NOT NULL DEFAULT '',
    CHECK ((state = 'pending') = (finished_at IS NULL)),
    -- An event is stored once per webhook. Refusals have an id made from what
    -- was refused and the hour, so replicas that see the same refusal agree.
    UNIQUE (webhook, event_id)
);

-- What is due, and how much is waiting (the bound on the outbox).
CREATE INDEX webhook_deliveries_due ON webhook_deliveries (webhook, next_attempt_at, id) WHERE state = 'pending';
CREATE INDEX webhook_deliveries_dead ON webhook_deliveries (webhook, id) WHERE state = 'dead';
-- The delivery list of one webhook, newest first.
CREATE INDEX webhook_deliveries_list ON webhook_deliveries (webhook, id);
CREATE INDEX webhook_deliveries_finished ON webhook_deliveries (finished_at) WHERE finished_at IS NOT NULL;
