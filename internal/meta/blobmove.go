package meta

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/config"
)

// LockBlobMove lets one process at a time copy blobs between two stores
// (ADR 0121).
const LockBlobMove = "blob-move"

// BlobStoreSession is a database session of a stowhouse process, with how
// that process uses the blob stores.
type BlobStoreSession struct {
	// Application is the session's application_name.
	Application string
	// Store is the BlobStoreID of the store the process writes to, or empty
	// for a release that does not say.
	Store string
	// Both reports that the process also reads the other store of a move.
	Both bool
}

// BlobStoreSessions lists the stowhouse processes connected to the database.
type BlobStoreSessions interface {
	// BlobStoreSessions returns the distinct sessions of processes on this
	// store's schema, this one's included, and those that do not say which
	// schema they are on.
	BlobStoreSessions(ctx context.Context) ([]BlobStoreSession, error)
}

// BlobStoreID is a short name for a config.Blob.Location.
func BlobStoreID(location string) string {
	h := sha256.Sum256([]byte(location))
	return hex.EncodeToString(h[:4])
}

// blobStoreTag is the part of application_name that says which blob store
// the process writes to, for blobStoreTagRE. The schema is in it because
// installations may share a database.
func blobStoreTag(schema string, u config.BlobStoreUse) string {
	if u.Location == "" {
		return ""
	}
	mode := "s"
	if u.Both {
		mode = "d"
	}
	return "/b" + BlobStoreID(schema)[:4] + mode + BlobStoreID(u.Location)
}

var blobStoreTagRE = regexp.MustCompile(`/b([0-9a-f]{4})([sd])([0-9a-f]{8})` + sessionTag + `$`)

// blobStoreSession reads an application_name. ok is false for a process on
// another schema.
func blobStoreSession(app, schema string) (s BlobStoreSession, ok bool) {
	m := blobStoreTagRE.FindStringSubmatch(app)
	if m == nil {
		return BlobStoreSession{Application: app}, true
	}
	return BlobStoreSession{Application: app, Store: m[3], Both: m[2] == "d"}, m[1] == BlobStoreID(schema)[:4]
}

// BlobStoreSessions implements BlobStoreSessions.
func (s *Postgres) BlobStoreSessions(ctx context.Context) ([]BlobStoreSession, error) {
	// A name of the operator's own does not start with stowhouse, but ends
	// with the tag.
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT application_name FROM pg_stat_activity
		WHERE datname = current_database() AND (application_name LIKE 'stowhouse%' OR application_name LIKE '%`+gcGuardTag+`')
		ORDER BY application_name`)
	if err != nil {
		return nil, fmt.Errorf("meta: blob store sessions: %w", err)
	}
	apps, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("meta: blob store sessions: %w", err)
	}
	var out []BlobStoreSession
	for _, app := range apps {
		if x, ok := blobStoreSession(app, s.schema); ok {
			out = append(out, x)
		}
	}
	return out, nil
}
