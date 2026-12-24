-- How a stored SBOM is serialised (issue #162, ADR 0036 amendment).
-- Additive only: a replica of the previous release, which stores only
-- JSON documents, leaves the column out of its inserts and gets 'json'.
--
-- format stays the document's model ('spdx', 'cyclonedx'); encoding is
-- the serialisation of the bytes kept in the blob: JSON (SPDX 2 JSON,
-- SPDX 3 JSON-LD, CycloneDX JSON), SPDX tag-value, SPDX RDF/XML or
-- CycloneDX XML. The API's media_type is derived from the two.
ALTER TABLE sboms ADD COLUMN encoding text NOT NULL DEFAULT 'json'
    CHECK (encoding IN ('json', 'tag-value', 'rdf-xml', 'xml'));
