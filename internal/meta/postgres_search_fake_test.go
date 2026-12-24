package meta

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// trgmFake is a fake Postgres that has pg_trgm in schema public and
// answers the trigram search with one package. search, when set, may
// answer the n-th search query instead.
func trgmFake(t *testing.T, search func(n int) (pgReply, bool)) *fakePG {
	t.Helper()
	f := newFakePG(t)
	var searches atomic.Int64
	f.answer = func(q string, _ int) (pgReply, bool) {
		switch {
		case strings.HasPrefix(q, "SELECT COALESCE((SELECT quote_ident"):
			return pgReply{cols: []string{"coalesce"}, oids: []uint32{oidText}, rows: [][]string{{"public"}}, tag: "SELECT 1"}, true
		case strings.HasPrefix(q, "SELECT set_config("):
			return pgReply{cols: []string{"a", "b"}, oids: []uint32{oidText, oidText}, rows: [][]string{{"0.3", "0.5"}}, tag: "SELECT 1"}, true
		case strings.HasPrefix(q, "WITH q AS"):
			if !strings.Contains(q, "OPERATOR(public.%)") {
				return pgReply{}, false
			}
			if search != nil {
				if r, ok := search(int(searches.Add(1))); ok {
					return r, true
				}
			}
			return pgReply{
				cols: []string{"repo", "name", "ecosystem", "version", "description", "keywords", "updated_at"},
				oids: []uint32{oidText, oidText, oidText, oidText, oidText, oidTextArray, oidTimestamptz},
				rows: [][]string{{"r", "widget", "npm", "1.0.0", "", "{}", "2026-01-02 03:04:05+00"}},
				tag:  "SELECT 1",
			}, true
		}
		return pgReply{}, false
	}
	return f
}

// TestSearchTrigramSurvivesFailover checks the search with pg_trgm, which
// runs in a transaction, has the resilience of the pool's other reads (ADR
// 0028): after every connection is cut, and when the connection fails
// under the query, the whole transaction is sent again, once.
func TestSearchTrigramSurvivesFailover(t *testing.T) {
	q := SearchQuery{Text: "widgit", Repos: []string{"r"}}
	ctx := context.Background()

	f := trgmFake(t, nil)
	s := f.store()
	retries := 0
	s.SetRetryHook(func() { retries++ })
	for i := range 3 {
		got, err := s.SearchPackages(ctx, q)
		if err != nil || !slices.Equal(searchNames(got), []string{"r:widget"}) {
			t.Fatalf("search %d = %v, %v", i, searchNames(got), err)
		}
		f.cut()
	}
	if retries != 2 {
		t.Errorf("retry hook called %d times, want 2 (the searches after a cut)", retries)
	}

	// The connection dies under the search query itself.
	f = trgmFake(t, func(n int) (pgReply, bool) { return pgReply{drop: true}, n == 1 })
	s = f.store()
	if got, err := s.SearchPackages(ctx, q); err != nil || !slices.Equal(searchNames(got), []string{"r:widget"}) {
		t.Fatalf("search whose connection dropped = %v, %v", searchNames(got), err)
	}
	if got := f.count("WITH q AS"); got != 2 {
		t.Errorf("search sent %d times, want 2", got)
	}
	if got, want := f.count("SELECT set_config("), 2; got != want {
		t.Errorf("thresholds set %d times, want %d: the retry must run the whole transaction", got, want)
	}

	// Never more than once.
	f = trgmFake(t, func(int) (pgReply, bool) { return pgReply{drop: true}, true })
	s = f.store()
	if _, err := s.SearchPackages(ctx, q); err == nil {
		t.Fatal("search whose connection always drops succeeded")
	}
	if got := f.count("WITH q AS"); got != 2 {
		t.Errorf("search sent %d times, want 2", got)
	}
}

// TestSearchTrigramDoesNotRetryQueryErrors checks an error of the query
// itself, and a cancelled request, are not sent again.
func TestSearchTrigramDoesNotRetryQueryErrors(t *testing.T) {
	q := SearchQuery{Text: "widgit", Repos: []string{"r"}}

	f := trgmFake(t, func(int) (pgReply, bool) { return pgReply{code: "22023"}, true })
	s := f.store()
	retries := 0
	s.SetRetryHook(func() { retries++ })
	var pgErr *pgconn.PgError
	if _, err := s.SearchPackages(context.Background(), q); !errors.As(err, &pgErr) || pgErr.Code != "22023" {
		t.Fatalf("search = %v, want the query's error", err)
	}
	if got := f.count("WITH q AS"); got != 1 || retries != 0 {
		t.Errorf("failed search sent %d times with %d retries, want 1 and 0", got, retries)
	}

	ctx, cancel := context.WithCancel(context.Background())
	f = trgmFake(t, func(int) (pgReply, bool) {
		cancel()
		return pgReply{drop: true}, true
	})
	s = f.store()
	s.SetRetryHook(func() { retries++ })
	if _, err := s.SearchPackages(ctx, q); err == nil {
		t.Fatal("cancelled search succeeded")
	}
	if got := f.count("WITH q AS"); got != 1 || retries != 0 {
		t.Errorf("cancelled search sent %d times with %d retries, want 1 and 0", got, retries)
	}
}
