-- The principal an audit event was served to: a token name, or "anonymous".
-- Rows written before authentication existed (M1) get ''. A constant default
-- makes this a catalog-only change, so it does not rewrite a large table.
ALTER TABLE audit_log ADD COLUMN principal text NOT NULL DEFAULT '';
