package meta

import (
	"fmt"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta/blobguard"
)

// BlobRefColumn is a column whose rows keep a blob alive (ADR 0038): GC
// never deletes a digest a row of one names. Every registered column has
// an index leading with it and the gc_guard_check trigger, and every write
// of it goes through an insert helper that requires a blobguard.Token.
type BlobRefColumn struct {
	Table, Column string
	// Array is set for a bytea[] column (each element a digest).
	Array bool
	// Repo and Name are SQL expressions over the row that say whose content
	// the blob is, for a report of a damaged one (BlobReferrers). An empty
	// Repo is content kept outside a repository.
	Repo, Name string
}

// NotBlobRefColumn is a column that holds a digest but keeps no blob
// alive, with the reason.
type NotBlobRefColumn struct {
	Table, Column, Reason string
}

// BlobRefColumns is the one place a digest column is registered. A
// migration that adds a column of type bytea or bytea[], or one whose name
// contains digest, sha or chunk, must add it here or to
// NotBlobRefColumns: TestBlobRefColumnsCoverSchema and
// TestBlobRefMigrationsStatic fail until it does.
var BlobRefColumns = []BlobRefColumn{
	{Table: "documents", Column: "digest", Repo: "repo", Name: "key"},
	{Table: "artifacts", Column: "digest", Repo: "repo", Name: "name || '@' || version || ' ' || filename"},
	{Table: "hosted_files", Column: "digest", Repo: "repo", Name: "path"},
	{Table: "oci_manifests", Column: "digest", Repo: "repo", Name: "name"},
	{Table: "oci_blob_links", Column: "digest", Repo: "repo", Name: "name"},
	{Table: "oci_uploads", Column: "chunks", Array: true, Repo: "repo", Name: "name"},
	{Table: "attestations", Column: "bundle_digest", Name: "ecosystem || ':' || name || '@' || version"},
	{Table: "sboms", Column: "document_digest", Name: "ecosystem || ':' || name || '@' || version"},
	{Table: "bundle_imports", Column: "manifest_digest", Name: "bundle_id"},
	{Table: "bundle_imports", Column: "signature_digest", Name: "bundle_id"},
	{Table: "trash_blobs", Column: "digest", Repo: "repo", Name: "'trash entry ' || entry"},
}

// NotBlobRefColumns are the digest columns that keep no blob alive.
var NotBlobRefColumns = []NotBlobRefColumn{
	{Table: "build_dependencies", Column: "sha256", Reason: "the digest a job says something it used had, which need not be stored here; a build keeps no blob alive (ADR 0112, 0145)"},
	{Table: "runtime_webhooks", Column: "secret", Reason: "a webhook's signing secret, sealed (ADR 0146)"},
	{Table: "audit_chain", Column: "hash", Reason: "the hash of a link of the audit log's chain (ADR 0146), not of a blob"},
	{Table: "audit_chain_state", Column: "head_hash", Reason: "the hash of the audit chain's last link"},
	{Table: "audit_chain_checkpoints", Column: "hash", Reason: "the hash of the link a checkpoint was signed for"},
	{Table: "audit_chain_checkpoints", Column: "signature", Reason: "a checkpoint's Ed25519 signature"},
	{Table: "releases", Column: "manifest", Reason: "the text of a release's manifest; a release keeps no blob alive (ADR 0127)"},
	{Table: "releases", Column: "signatures", Reason: "the signatures of a release's manifest, as text"},
	{Table: "documents", Column: "etag", Reason: "an HTTP validator stored verbatim, not a digest"},
	{Table: "documents", Column: "last_modified", Reason: "an HTTP validator stored verbatim, not a digest"},
	{Table: "documents", Column: "content_type", Reason: "an HTTP header stored verbatim, not a digest"},
	{Table: "osv_feeds", Column: "etag", Reason: "an HTTP validator stored verbatim, not a digest"},
	{Table: "osv_feeds", Column: "last_modified", Reason: "an HTTP validator stored verbatim, not a digest"},
	{Table: "osv_vulnerability_feeds", Column: "etag", Reason: "an HTTP validator stored verbatim, not a digest"},
	{Table: "osv_vulnerability_feeds", Column: "last_modified", Reason: "an HTTP validator stored verbatim, not a digest"},
	{Table: "exploit_feeds", Column: "etag", Reason: "an HTTP validator stored verbatim, not a digest"},
	{Table: "exploit_feeds", Column: "last_modified", Reason: "an HTTP validator stored verbatim, not a digest"},
	{Table: "hosted_files", Column: "sha1", Reason: "another hash of the same file, whose blob is digest"},
	{Table: "artifacts", Column: "sha1", Reason: "another hash of the same file, whose blob is digest"},
	{Table: "hosted_files", Column: "sha512", Reason: "another hash of the same file, whose blob is digest"},
	{Table: "hosted_indexes", Column: "body", Reason: "a generated index held inline, not a digest (ADR 0054)"},
	{Table: "robot_tokens", Column: "sha256", Reason: "the hash of a token, not content"},
	{Table: "robot_tokens", Column: "previous_sha256", Reason: "the hash of a token's replaced secret, not content"},
	{Table: "agent_runs", Column: "sha256", Reason: "the hash of a token, not content"},
	{Table: "agent_runs", Column: "parent_key", Reason: "the hash of a token or a workload, not content"},
	{Table: "user_totp", Column: "secret", Reason: "an encrypted authenticator secret, not content"},
	{Table: "user_recovery_codes", Column: "hash", Reason: "the hash of a recovery code, not content"},
	{Table: "user_security_keys", Column: "id", Reason: "the ID of a security key, not content"},
	{Table: "user_security_keys", Column: "public_key", Reason: "the public key of a security key, not content"},
	{Table: "bootstrap_used", Column: "value_sha256", Reason: "the hash of a bootstrap value, not content"},
	{Table: "oci_manifests", Column: "subject", Reason: "referrers may name a missing subject; a subject manifest is kept by its own row"},
	{Table: "oci_tags", Column: "digest", Reason: "names a manifest of the same image, kept by its oci_manifests row; deleting it deletes the tag"},
	{Table: "oci_manifest_refs", Column: "parent", Reason: "the manifest is kept by its oci_manifests row"},
	{Table: "oci_manifest_refs", Column: "child", Reason: "children are linked or held under the same name, which manifest PUT enforces"},
	{Table: "attestations", Column: "artifact_digest", Reason: "the signed artifact's digest in its ecosystem's algorithm; its blob is kept by its own row"},
	{Table: "sboms", Column: "artifact_digest", Reason: "the artifact the SBOM describes, kept by its own row"},
	{Table: "inspections", Column: "artifact_digest", Reason: "the artifact that was inspected, kept by its own row"},
	{Table: "vex_documents", Column: "artifact_digest", Reason: "the artifact the VEX document is about, kept by its own row"},
	{Table: "vex_documents", Column: "document_digest", Reason: "names the document received, which is not kept (ADR 0101)"},
	{Table: "path_dates", Column: "digest", Reason: "names the content a date was sent with; its blob is kept by its artifacts row, and the date outlives it"},
	{Table: "gc_pins", Column: "digest", Reason: "GC's own bookkeeping: a pin is checked explicitly, not as a reference"},
	{Table: "gc_candidates", Column: "digest", Reason: "GC's own bookkeeping"},
	{Table: "gc_deleted", Column: "digest", Reason: "GC's own bookkeeping: digests already deleted"},
	{Table: "gc_takeovers", Column: "digest", Reason: "GC's own bookkeeping"},
	{Table: "blob_scrub", Column: "position", Reason: "where the scrub stands, not a use of the blob"},
	{Table: "blob_scrub_findings", Column: "digest", Reason: "a problem found with a blob, which its own references keep"},
	{Table: "project_repositories", Column: "shared_all", Reason: "whether a repository is shared with every project (ADR 0156); \"sha\" is in the name only"},
	{Table: "project_repositories", Column: "shared_with", Reason: "the keys of the projects a repository is shared with (ADR 0156), not digests"},
}

// refMatch is the predicate of column c naming the digest expression e.
func (c BlobRefColumn) refMatch(e string) string {
	if c.Array {
		return fmt.Sprintf("%s.%s @> ARRAY[%s]::bytea[]", c.Table, c.Column, e)
	}
	return fmt.Sprintf("%s.%s = %s", c.Table, c.Column, e)
}

// refExistsSQL is a boolean SQL expression, true when a registered column
// references the digest expression e.
func refExistsSQL(e string) string {
	parts := make([]string, len(BlobRefColumns))
	for i, c := range BlobRefColumns {
		parts[i] = fmt.Sprintf("EXISTS (SELECT 1 FROM %s WHERE %s)", c.Table, c.refMatch(e))
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

// referencedDigestsSQL selects the distinct digests every registered
// column references, after $1, ascending, at most $2.
func referencedDigestsSQL() string {
	parts := make([]string, len(BlobRefColumns))
	for i, c := range BlobRefColumns {
		if c.Array {
			parts[i] = fmt.Sprintf("SELECT unnest(%s) AS d FROM %s", c.Column, c.Table)
		} else {
			parts[i] = fmt.Sprintf("SELECT %s AS d FROM %s WHERE %s IS NOT NULL", c.Column, c.Table, c.Column)
		}
	}
	return "SELECT DISTINCT d FROM (" + strings.Join(parts, " UNION ALL ") + ") refs WHERE d > $1 ORDER BY d LIMIT $2"
}

// guardSpec is the Spec the store's guard runs with.
func (s *Postgres) guardSpec() blobguard.Spec {
	return blobguard.Spec{LockKey: s.gcDigestKey, RefExists: refExistsSQL("$1")}
}
