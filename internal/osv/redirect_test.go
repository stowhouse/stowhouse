package osv

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// TestSyncRedirects checks the syncer follows a redirect within the
// configured OSV origin and refuses one that leaves it, without requesting
// the foreign target.
func TestSyncRedirects(t *testing.T) {
	var foreignHits atomic.Int64
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		foreignHits.Add(1)
		_, _ = w.Write([]byte("zip"))
	}))
	t.Cleanup(foreign.Close)

	tests := []struct {
		name    string
		target  func(origin string) string
		wantErr bool
	}{
		{name: "same origin", target: func(origin string) string { return origin + "/mirror/npm/all.zip" }},
		{name: "cross origin", target: func(string) string { return foreign.URL + "/npm/all.zip" }, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var origin string
			fs := &feedServer{archives: map[string][]byte{}, etags: map[string]string{}}
			fs.set("mirror/npm", buildZip(t, recorded(t, "npm")), `"v1"`)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/npm/all.zip" {
					http.Redirect(w, r, tc.target(origin), http.StatusFound)
					return
				}
				fs.ServeHTTP(w, r)
			}))
			t.Cleanup(srv.Close)
			origin = srv.URL
			s, _, _, _, _ := newTestSyncer(t, func(o *Options) { o.Config.URL = srv.URL })
			before := foreignHits.Load()
			_, err := s.SyncOnce(t.Context(), EcosystemNPM)
			if tc.wantErr {
				if !errors.Is(err, ErrRedirectRefused) {
					t.Fatalf("err = %v, want ErrRedirectRefused", err)
				}
				if foreignHits.Load() != before {
					t.Error("requested the foreign redirect target")
				}
			} else if err != nil {
				t.Fatalf("err = %v", err)
			}
		})
	}
}
