package meta

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
)

func TestStorable(t *testing.T) {
	for _, tt := range []struct {
		s    string
		want bool
	}{
		{"", true},
		{"express", true},
		{"aé€😀", true},
		{"�", true},
		{"a\x00b", false},
		{"\x00", false},
		{"\xff", false},
		{"a\xc3", false},
	} {
		if got := storable(tt.s); got != tt.want {
			t.Errorf("storable(%q) = %v, want %v", tt.s, got, tt.want)
		}
	}
}

// TestRejectsWithoutDatabase checks that invalid writes and unstorable
// lookups are answered before the database is touched: a zero Postgres has
// no pool, so any query would panic. This keeps the validation covered when
// no Postgres is available.
func TestRejectsWithoutDatabase(t *testing.T) {
	ctx := context.Background()
	s := &Postgres{}
	d := blob.Sum([]byte("x"))
	c := mustCoord(t, "npm:a@1.0.0")
	invalidErrs := map[string]error{
		"document":        s.PutDocument(ctx, Document{Repo: "r", Key: "k"}),
		"document NUL":    s.PutDocument(ctx, Document{Repo: "r", Key: "\x00", FetchedAt: t0, Digest: d}),
		"artifact":        s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: "r", Coordinates: c, Filename: "f"}}),
		"artifact lookup": func() error { _, err := s.GetArtifact(ctx, ArtifactKey{Repo: "r", Coordinates: c}); return err }(),
		"digest":          func() error { _, err := s.DigestReferenced(ctx, blob.Digest{}); return err }(),
		"decision":        s.PutDecision(ctx, Decision{Coordinates: c}),
		"decision same microsecond": s.PutDecision(ctx, Decision{Coordinates: c, RuleSetHash: "r", Verdict: "allow",
			DecidedAt: t0, ExpiresAt: t0.Add(100)}),
		"replace": s.ReplaceMalicious(ctx, "npm", nil, FeedState{Ecosystem: "PyPI"}),
		"feed":    s.PutFeedState(ctx, FeedState{}),
		"audit":   func() error { _, err := s.AppendAudit(ctx, AuditEvent{}); return err }(),
		"lock":    func() error { _, _, err := s.TryLock(ctx, ""); return err }(),
	}
	for name, err := range invalidErrs {
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	if _, err := s.GetDocument(ctx, "r", "\xff"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetDocument: err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteDocument(ctx, "\x00", "k"); err != nil {
		t.Errorf("DeleteDocument: %v", err)
	}
	if _, err := s.GetDecision(ctx, c, "\x00", t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetDecision: err = %v, want ErrNotFound", err)
	}
	if got, err := s.MaliciousFor(ctx, "npm", "\xff"); err != nil || got == nil || len(got) != 0 {
		t.Errorf("MaliciousFor = %#v, %v; want empty non-nil slice", got, err)
	}
	if _, err := s.GetFeedState(ctx, "\xff"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetFeedState: err = %v, want ErrNotFound", err)
	}
	if got, err := s.ListAudit(ctx, AuditFilter{Repo: "\x00"}); err != nil || got == nil || len(got) != 0 {
		t.Errorf("ListAudit = %#v, %v; want empty non-nil slice", got, err)
	}
}

// TestOpenErrors covers the failures Open reports before or instead of a
// working connection. None of them may reveal the connection string.
func TestOpenErrors(t *testing.T) {
	const env = "STOWHOUSE_TEST_BROKEN_DSN"
	const secret = "s3cret-pw"
	pg := func() *config.PostgresMetadata {
		return &config.PostgresMetadata{DSNEnv: env, MaxConns: 2, Schema: "public"}
	}
	tests := []struct {
		name    string
		dsn     string
		cfg     config.Metadata
		wantIs  error
		wantMsg string
	}{
		{"unset variable", "", config.Metadata{Type: config.MetadataPostgres, Postgres: pg()}, nil, env},
		{"unparsable", "postgres://u:" + secret + "@h:notaport/db", config.Metadata{Type: config.MetadataPostgres, Postgres: pg()}, ErrInvalidDSN, env},
		{"unparsable keyword form", "host=h password=" + secret + " port=x", config.Metadata{Type: config.MetadataPostgres, Postgres: pg()}, ErrInvalidDSN, env},
		// Port 1 on loopback refuses at once, so this fails without network.
		{"unreachable", "postgres://u:" + secret + "@127.0.0.1:1/db?connect_timeout=5&sslmode=disable", config.Metadata{Type: config.MetadataPostgres, Postgres: pg()}, nil, env},
		{"missing block", "", config.Metadata{Type: config.MetadataPostgres}, nil, "postgres block"},
		{"unknown type", "", config.Metadata{Type: "sqlite"}, nil, "sqlite"},
		{"bad schema", "postgres://u@127.0.0.1:1/db", config.Metadata{Type: config.MetadataPostgres,
			Postgres: &config.PostgresMetadata{DSNEnv: env, Schema: "Bad-Schema"}}, nil, "schema"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(env, tt.dsn)
			s, err := Open(context.Background(), tt.cfg)
			if err == nil {
				_ = s.Close()
				t.Fatal("Open succeeded")
			}
			if tt.wantIs != nil && !errors.Is(err, tt.wantIs) {
				t.Errorf("err = %v, want %v", err, tt.wantIs)
			}
			if !strings.Contains(err.Error(), tt.wantMsg) {
				t.Errorf("err = %v, want it to mention %q", err, tt.wantMsg)
			}
			if strings.Contains(err.Error(), secret) || (tt.dsn != "" && strings.Contains(err.Error(), tt.dsn)) {
				t.Errorf("err reveals the connection string: %v", err)
			}
		})
	}
}
