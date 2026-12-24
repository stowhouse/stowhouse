package meta

import (
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

func TestBlobStoreTag(t *testing.T) {
	one := blobStoreTag("public", config.BlobStoreUse{Location: "fs /data"})
	both := blobStoreTag("public", config.BlobStoreUse{Location: "fs /data", Both: true})
	for _, name := range []string{"", "mine", strings.Repeat("x", 80)} {
		for tag, dual := range map[string]bool{one: false, both: true} {
			app := guardedApplicationName(name, tag)
			if len(app) > maxApplicationName || !strings.HasSuffix(app, tag+sessionTag) {
				t.Errorf("application_name %q (%d bytes)", app, len(app))
			}
			got, ok := blobStoreSession(app, "public")
			if want := (BlobStoreSession{Application: app, Store: BlobStoreID("fs /data"), Both: dual}); !ok || got != want {
				t.Errorf("session of %q = %+v, %t", app, got, ok)
			}
			if _, ok := blobStoreSession(app, "other"); ok {
				t.Errorf("%q counts for another schema", app)
			}
		}
	}
	// A release that does not say counts everywhere.
	if got, ok := blobStoreSession("stowhouse/v0.11.0"+sessionTag, "public"); !ok || got.Store != "" {
		t.Errorf("an older release's session = %+v, %t", got, ok)
	}
}

// TestPostgresBlobStoreSessions checks that a store sees the sessions of
// the others on its schema with what they write to, and none of another
// schema.
func TestPostgresBlobStoreSessions(t *testing.T) {
	dsn := testDSN(t)
	schema, elsewhere := newTestSchema(t, dsn), newTestSchema(t, dsn)
	open := func(schema, location string, both bool) *Postgres {
		s, err := OpenPostgres(t.Context(), dsn, config.PostgresMetadata{Schema: schema, BlobStore: config.BlobStoreUse{Location: location, Both: both}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		if err := s.Ping(t.Context()); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open(schema, "fs /old", false)
	open(schema, "s3 new", true)
	open(elsewhere, "fs /elsewhere", false)
	got, err := s.BlobStoreSessions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	has := func(location string, both bool) bool {
		return slices.ContainsFunc(got, func(x BlobStoreSession) bool { return x.Store == BlobStoreID(location) && x.Both == both })
	}
	if !has("fs /old", false) || !has("s3 new", true) || has("fs /elsewhere", false) {
		t.Errorf("sessions = %+v", got)
	}
}
