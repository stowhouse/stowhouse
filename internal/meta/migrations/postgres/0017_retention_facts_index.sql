-- Retention's orphaned facts sweep (ADR 0040) asks whether any repository
-- still holds a version. Facts are keyed by coordinates, not repository,
-- so the primary key (repo, name, version) cannot answer that.
CREATE INDEX hosted_versions_name_version ON hosted_versions (name, version);
