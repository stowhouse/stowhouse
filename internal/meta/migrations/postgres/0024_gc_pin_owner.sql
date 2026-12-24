-- Who took a pin (REPL-4, ADR 0038 as amended), so a job can release its
-- own pins once the references they guarded have committed, instead of
-- leaving them to live out gc.pin_ttl, and an operator can release the
-- pins a stopped job left behind.
--
-- Additive only: a replica of the previous release, running beside this
-- schema during a rolling upgrade, inserts pins without an owner, and
-- they get the empty owner, which nobody releases: they expire as before.
ALTER TABLE gc_pins ADD COLUMN owner text NOT NULL DEFAULT '';

CREATE INDEX gc_pins_owner ON gc_pins (owner) WHERE owner <> '';
