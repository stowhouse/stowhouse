package meta

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// FuzzRoundTrip stores client- and upstream-controlled strings (request
// paths, response headers, package names and versions) and checks that each
// either reads back byte for byte or, if Postgres text cannot hold it (NUL
// bytes, invalid UTF-8), is refused with ErrInvalid; that header values,
// stored as bytes, always round-trip; and that no input can make one
// record's key collide with another's. It needs Postgres and skips without
// STOWHOUSE_TEST_POSTGRES_DSN. Each write passes a live pin of its digest,
// as a write after a blob Put does, so the blob guard runs and admits it.
func FuzzRoundTrip(f *testing.F) {
	f.Add("npm", "/express", `W/"abc"`, "express", "4.21.2")
	f.Add("pypi", "/simple/requests/", "", "requests", "2.32.3")
	f.Add("r", "k\x00tail", "\xff\xfe", "@types/node", "22.0.0-rc.1+build")
	f.Add("r'; DROP TABLE documents; --", "%3F?#", "\"\n", "aé", "1")
	f.Add("r", "k", "\x00", "a\xffb", "1")
	s := newTestPostgres(f)

	f.Fuzz(func(t *testing.T, repo, key, etag, name, version string) {
		ctx := context.Background()
		if repo == "" || key == "" {
			return
		}
		doc := Document{Repo: repo, Key: key, ETag: etag, LastModified: version, ContentType: name,
			FetchedAt: t0, Digest: blob.Sum([]byte(key)), Size: int64(len(key))}
		doc.Pin = fuzzPin(t, s, doc.Digest)
		err := s.PutDocument(ctx, doc)
		doc.Pin = 0
		if !storable(repo) || !storable(key) {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("PutDocument of unstorable repo/key: err = %v, want ErrInvalid", err)
			}
			if _, err := s.GetDocument(ctx, repo, key); !errors.Is(err, ErrNotFound) {
				t.Fatalf("GetDocument of unstorable repo/key: err = %v, want ErrNotFound", err)
			}
			return
		}
		if err != nil {
			t.Fatalf("PutDocument: %v", err)
		}
		got, err := s.GetDocument(ctx, repo, key)
		doc.FetchedAt = us(doc.FetchedAt)
		if err != nil || !reflect.DeepEqual(got, doc) {
			t.Fatalf("document round trip: %+v, %v; want %+v", got, err, doc)
		}
		// A key differing only after a NUL byte is not storable, so it can
		// never alias the stored one (as it would if text were cut at NUL).
		if _, err := s.GetDocument(ctx, repo, key+"\x00x"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("key %q+NUL: err = %v, want ErrNotFound", key, err)
		}

		c := coord.Coordinates{Ecosystem: "npm", Name: name, Version: version}
		if c.Validate() != nil || version == "" {
			return
		}
		a := Artifact{ArtifactKey: ArtifactKey{Repo: repo, Coordinates: c, Filename: key},
			Digest: blob.Sum([]byte(name)), Size: 1, UpstreamURL: etag, CreatedAt: t0}
		a.Pin = fuzzPin(t, s, a.Digest)
		err = s.PutArtifact(ctx, a)
		a.Pin = 0
		if !storable(etag) {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("PutArtifact with unstorable URL: err = %v, want ErrInvalid", err)
			}
			return
		}
		if err != nil {
			t.Fatalf("PutArtifact: %v", err)
		}
		gotA, err := s.GetArtifact(ctx, a.ArtifactKey)
		a.CreatedAt = us(a.CreatedAt)
		if err != nil || !reflect.DeepEqual(gotA, a) {
			t.Fatalf("artifact round trip: %+v, %v; want %+v", gotA, err, a)
		}
		id, err := s.AppendAudit(ctx, AuditEvent{Time: t0, Repo: repo, Action: ActionServe, Coordinates: c, Reason: etag, ClientIP: key})
		if err != nil {
			t.Fatalf("AppendAudit: %v", err)
		}
		evs, err := s.ListAudit(ctx, AuditFilter{AfterID: id - 1, Limit: 1})
		if err != nil || len(evs) != 1 || evs[0].Coordinates != c || evs[0].Reason != etag || evs[0].ClientIP != key || evs[0].Repo != repo {
			t.Fatalf("audit round trip: %+v, %v", evs, err)
		}
	})
}

// fuzzPin pins d for a write of FuzzRoundTrip.
func fuzzPin(t *testing.T, s *Postgres, d blob.Digest) blob.PinID {
	t.Helper()
	pin, _, err := s.PinBlob(context.Background(), d, time.Hour)
	if err != nil {
		t.Fatalf("PinBlob %s: %v", d, err)
	}
	return pin
}
