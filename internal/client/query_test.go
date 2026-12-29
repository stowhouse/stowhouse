package client

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/query"
)

// TestVersionFiles checks what is asked for the files a version is deleted
// with: conditions the server's own parser takes, with the names in quotes
// and at most MaxQueryValues versions each. Of the answer, only the files
// of those versions that are not named yet are returned, each once.
func TestVersionFiles(t *testing.T) {
	const pkg = `od"d\name`
	var mu sync.Mutex
	asked := map[string]int{}
	var refuse atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q QueryRequest
		_ = json.NewDecoder(r.Body).Decode(&q)
		e, err := query.Parse(meta.QueryArtifacts, q.Where, time.Now())
		if err != nil || refuse.Load() || e.Kind != meta.QueryAnd || len(e.Args) != 3 || e.Args[0].Values[0].Text != "libs" ||
			e.Args[1].Values[0].Text != pkg || e.Args[2].Op != meta.QueryIn {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `{"error":%q,"code":"invalid"}`, fmt.Sprint(q.Where, ": ", err))
			return
		}
		mu.Lock()
		for _, v := range e.Args[2].Values {
			asked[v.Text]++
		}
		mu.Unlock()
		row := func(typ, version, path string) found {
			return found{Repository: "libs", Format: "npm", Type: typ, Package: pkg, Version: version, Path: path}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"rows": []found{
			row("hosted", "v0", "v0.tgz"), row("hosted", "v0", "v0.sig"), row("hosted", "other", "other.tgz"), row(proxyType, "v0", "cached.tgz"),
		}})
	}))
	defer srv.Close()
	c, _ := newClient(t, srv.URL)
	keys := make([][3]string, meta.MaxQueryValues+50)
	for i := range keys {
		keys[i] = [3]string{"libs", pkg, fmt.Sprintf("v%d", i)}
	}
	got, err := c.versionFiles(t.Context(), 2, keys, map[[2]string]bool{{"libs", "v0.tgz"}: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "v0.sig" {
		t.Errorf("files = %+v, want v0.sig alone", got)
	}
	if len(asked) != len(keys) {
		t.Errorf("%d versions asked for, want %d", len(asked), len(keys))
	}
	for v, n := range asked {
		if n != 1 {
			t.Errorf("version %s asked for %d times", v, n)
		}
	}
	// Nothing is deleted on a guess: a refusal is the command's.
	refuse.Store(true)
	if _, err := c.versionFiles(t.Context(), 2, keys[:1], map[[2]string]bool{}); err == nil || !strings.Contains(err.Error(), "every file of the versions") {
		t.Errorf("a refused question = %v", err)
	}
	if got, err := c.versionFiles(t.Context(), 2, nil, nil); err != nil || len(got) != 0 {
		t.Errorf("no version = %+v, %v", got, err)
	}
}
