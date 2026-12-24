-- Asset search: which repositories hold a file, by checksum, name and
-- group (issue #348, ADR 0075). Additive only: indexes on hosted_files,
-- artifacts and oci_manifests, kept by Postgres whichever release writes,
-- so a replica of the previous release runs beside this schema during a
-- rolling upgrade. A lookup by SHA-256 needs none: each table has an index
-- on digest already.
--
-- The name and group indexes are on expressions, those of assetBaseKey and
-- assetGroupKey in postgres_assets.go, byte for byte: a query that spells
-- one differently does not use the index (a test holds them together).
-- They use built-in functions only, so an operator can build the indexes
-- before the upgrade, without blocking writes; IF NOT EXISTS then keeps
-- those.
--
-- A name is split at its last "/" or ":": @acme/widget, com.acme:widget,
-- library/nginx and github.com/acme/widget have the base "widget" (or
-- "nginx") and the group before it; a name without one is all base. ASCII
-- case is ignored. Names have no bound here and a btree entry has one, so a
-- key is cut at 512 characters; a search takes at most 500 bytes, so no cut
-- key can equal what it looks for.

CREATE INDEX IF NOT EXISTS hosted_files_sha1 ON hosted_files (sha1);
CREATE INDEX IF NOT EXISTS artifacts_sha1 ON artifacts (sha1) WHERE sha1 IS NOT NULL;

CREATE INDEX IF NOT EXISTS hosted_files_name_base ON hosted_files (left(lower(substring(name COLLATE "C" from '[^/:]*$')), 512));
CREATE INDEX IF NOT EXISTS artifacts_name_base ON artifacts (left(lower(substring(name COLLATE "C" from '[^/:]*$')), 512));
CREATE INDEX IF NOT EXISTS oci_manifests_name_base ON oci_manifests (left(lower(substring(name COLLATE "C" from '[^/:]*$')), 512));

CREATE INDEX IF NOT EXISTS hosted_files_name_group ON hosted_files (left(lower(regexp_replace(name COLLATE "C", '[/:]?[^/:]*$', '')), 512));
CREATE INDEX IF NOT EXISTS artifacts_name_group ON artifacts (left(lower(regexp_replace(name COLLATE "C", '[/:]?[^/:]*$', '')), 512));
CREATE INDEX IF NOT EXISTS oci_manifests_name_group ON oci_manifests (left(lower(regexp_replace(name COLLATE "C", '[/:]?[^/:]*$', '')), 512));
