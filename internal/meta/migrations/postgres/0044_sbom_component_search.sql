-- Component search: which stored versions contain a component (issue #363,
-- ADR 0036 amendment "component search"). Additive only: two indexes on
-- sbom_components, kept by Postgres whichever release writes, so a replica
-- of the previous release runs beside this schema during a rolling
-- upgrade.
--
-- Each index is an expression with the SBOM and the component's position
-- after it, which is the order the search lists in, so a page is the head
-- of an index range. The expressions are those of componentNameKey and
-- componentPURLKey in postgres_components.go, byte for byte: a query that
-- spells one differently does not use the index (a test holds them
-- together). They use built-in functions only, so an operator can build
-- the indexes before the upgrade, without blocking writes; IF NOT
-- EXISTS then keeps those.
--
-- Names and purls run to 4 KiB, more than a btree entry holds, so a key is
-- cut at 512 characters: without that, storing an SBOM with a longer name
-- would fail. The search takes at most 500 bytes, so no cut key can equal
-- what it looks for.

-- The name, ignoring ASCII case.
CREATE INDEX IF NOT EXISTS sbom_components_name_key ON sbom_components (
    left(lower(name COLLATE "C"), 512),
    sbom_id DESC, ordinal
);

-- The purl's type, namespace and name, normalised. From the inside out:
-- drop the subpath and the qualifiers; ignore ASCII case; drop slashes
-- after the scheme; drop the version (from the first "@" that does not
-- start a path segment: an npm scope may stand unencoded); decode the
-- punctuation tools percent-encode; drop empty segments; and, for PyPI,
-- read "_" and "." as "-".
CREATE INDEX IF NOT EXISTS sbom_components_purl_key ON sbom_components (
    left(translate(rtrim(regexp_replace(
        replace(replace(replace(replace(replace(replace(replace(replace(replace(
        regexp_replace(regexp_replace(lower(split_part(split_part(purl COLLATE "C", '#', 1), '?', 1)), '^pkg:/+', 'pkg:'), '([^/])@.*$', '\1'),
        '%40', '@'), '%2f', '/'), '%3a', ':'), '%2b', '+'), '%2d', '-'), '%2e', '.'), '%5f', '_'), '%7e', '~'), '%21', '!'),
        '/{2,}', '/', 'g'), '/'),
        CASE WHEN lower(purl COLLATE "C") ~ '^pkg:/*pypi/' THEN '_.' ELSE '' END, '--'), 512),
    sbom_id DESC, ordinal
) WHERE purl <> '';
