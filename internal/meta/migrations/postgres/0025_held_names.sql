-- The approval queue of names a dependency-confusion rule held as possible
-- typosquats (ADR 0032, as amended). One row per rule, ecosystem and
-- normalized name: a hold inserts it or moves last_held_at and the
-- description; an admin's decision sets decision (empty while pending),
-- decided_by, decided_at and note, and stores the generation of the
-- decision as version.
--
-- Additive only: a replica of the previous release, running beside this
-- schema during a rolling upgrade, neither reads nor writes these tables.
CREATE TABLE held_names (
    id            bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rule          text        NOT NULL,
    ecosystem     text        NOT NULL,
    name          text        NOT NULL,
    repo          text        NOT NULL,
    similar_to    text        NOT NULL,
    reason        text        NOT NULL,
    first_held_at timestamptz NOT NULL,
    last_held_at  timestamptz NOT NULL,
    decision      text        NOT NULL DEFAULT '' CHECK (decision IN ('', 'approved', 'refused')),
    decided_by    text        NOT NULL DEFAULT '',
    decided_at    timestamptz,
    note          text        NOT NULL DEFAULT '',
    version       bigint      NOT NULL DEFAULT 0,
    UNIQUE (rule, ecosystem, name)
);

-- The queue pages newest first by state.
CREATE INDEX held_names_decision_id ON held_names (decision, id);

-- One row, bumped by every decision in the same transaction, as
-- robot_token_generation is for robot tokens: each replica polls it and
-- reloads the decisions only when it changed. Recording a hold does not
-- move it. The row lock the bump takes also serialises deciders.
CREATE TABLE held_name_generation (
    singleton  boolean NOT NULL PRIMARY KEY DEFAULT true CHECK (singleton),
    generation bigint  NOT NULL
);

INSERT INTO held_name_generation (singleton, generation) VALUES (true, 0);
