-- The time each proxy repository first saw a version upstream, which
-- min-age counts from for formats whose publish time the upstream does not
-- vouch for: Go (an author-set commit time) and apt (none). ADR 0011 as
-- amended.
--
-- Additive only: a replica of the previous release, running beside this
-- schema during a rolling upgrade, never reads or writes it and judges
-- min-age by the claimed publish time as before.
CREATE TABLE version_first_seen (
    repo       text        NOT NULL,
    ecosystem  text        NOT NULL,
    name       text        NOT NULL,
    version    text        NOT NULL,
    first_seen timestamptz NOT NULL,
    PRIMARY KEY (repo, ecosystem, name, version)
);
