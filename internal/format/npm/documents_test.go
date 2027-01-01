package npm

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestDocumentsSameAnswers checks that a packument and a tarball are the
// same bytes read from upstream's document, from what is kept of it, and
// without keeping anything.
func TestDocumentsSameAnswers(t *testing.T) {
	const base = "https://npm.example"
	rules := []config.Rule{minAge(7 * 24 * time.Hour)}
	with := newEnv(t, envOptions{rules: rules, baseURL: base})
	without := newEnv(t, envOptions{rules: rules, baseURL: base, noDocuments: true})
	for _, tc := range []struct {
		path string
		hdr  http.Header
	}{
		{"/is-number", nil},
		{"/is-number", abbreviatedAccept},
		{"/is-number/-/is-number-7.0.0.tgz", nil},
	} {
		wantResp, want := without.get(t, tc.path, tc.hdr)
		if wantResp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d: %s", tc.path, wantResp.StatusCode, want)
		}
		for i := range 2 {
			resp, body := with.get(t, tc.path, tc.hdr)
			if resp.StatusCode != http.StatusOK || !bytes.Equal(body, want) ||
				resp.Header.Get("ETag") != wantResp.Header.Get("ETag") || resp.Header.Get("Content-Type") != wantResp.Header.Get("Content-Type") {
				t.Errorf("%s %v, request %d: status %d, headers %v, %d bytes, want %d", tc.path, tc.hdr, i, resp.StatusCode, resp.Header, len(body), len(want))
			}
		}
	}
	if with.handler.deps.Documents.Used() == 0 {
		t.Error("nothing was kept")
	}
}

// TestDocumentsJudgedEveryTime checks that what is kept of a document does
// not outlive a change of what policy says about it.
func TestDocumentsJudgedEveryTime(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{osvRule()}, synced: true, noCache: true})
	const tarball = "/is-number/-/is-number-7.0.0.tgz"
	for range 2 {
		if resp, body := e.get(t, "/is-number", nil); resp.StatusCode != http.StatusOK || decodePackument(t, body).Versions["7.0.0"] == nil {
			t.Fatalf("status %d, or no 7.0.0", resp.StatusCode)
		}
		if resp, body := e.get(t, tarball, nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("tarball: status %d: %s", resp.StatusCode, body)
		}
	}
	err := e.store.ReplaceMalicious(t.Context(), "npm", []meta.MaliciousRecord{{
		Ecosystem: "npm", Name: "is-number", ID: "MAL-1", Summary: "test", Versions: []string{"7.0.0"},
	}}, meta.FeedState{Ecosystem: "npm", ETag: `"feed-2"`, LastSuccess: time.Now(), LastAttempt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if resp, body := e.get(t, "/is-number", nil); resp.StatusCode != http.StatusOK || decodePackument(t, body).Versions["7.0.0"] != nil {
		t.Errorf("status %d, or the refused 7.0.0 is still listed", resp.StatusCode)
	}
	if resp, _ := e.get(t, tarball, nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("tarball of the refused version: status %d", resp.StatusCode)
	}
}

// TestDocumentsPerHost checks that a packument kept for one public host is
// not sent to a client of another: its tarball URLs name the host.
func TestDocumentsPerHost(t *testing.T) {
	e := newEnv(t, envOptions{})
	for _, host := range []string{"a.example", "b.example", "a.example"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.repoURL+"/is-number", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var body bytes.Buffer
		_, err = body.ReadFrom(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if tb := tarballOf(t, decodePackument(t, body.Bytes()).Versions["7.0.0"]); !strings.HasPrefix(tb, "http://"+host+"/") {
			t.Errorf("host %s got tarball %s", host, tb)
		}
	}
}

// TestDocumentsFollowUpstream checks that a new document of the upstream
// takes the place of what was kept of the old one.
func TestDocumentsFollowUpstream(t *testing.T) {
	e := newEnv(t, envOptions{upstreamTTL: time.Nanosecond})
	packument := func(version string) []byte {
		return []byte(`{"name":"p","dist-tags":{"latest":"` + version + `"},"versions":{"` + version +
			`":{"name":"p","version":"` + version + `","dist":{}}},"time":{"` + version + `":"2020-01-01T00:00:00Z"}}`)
	}
	for _, v := range []string{"1.0.0", "2.0.0"} {
		e.reg.set("/p", packument(v))
		for range 2 {
			resp, body := e.get(t, "/p", nil)
			if got := decodePackument(t, body); resp.StatusCode != http.StatusOK || len(got.Versions) != 1 || got.Versions[v] == nil {
				t.Errorf("upstream has %s: status %d: %s", v, resp.StatusCode, body)
			}
		}
	}
}

// TestDocumentsUnknownVersion checks that requests for versions a package
// does not have keep nothing.
func TestDocumentsUnknownVersion(t *testing.T) {
	e := newEnv(t, envOptions{})
	for _, v := range []string{"90.0.0", "91.0.0"} {
		if resp, _ := e.get(t, "/is-number/-/is-number-"+v+".tgz", nil); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d", v, resp.StatusCode)
		}
	}
	if n := e.handler.deps.Documents.Used(); n != 0 {
		t.Errorf("%d bytes kept", n)
	}
}

// lostClient is a client that is gone once the response's headers are sent.
type lostClient struct{ http.ResponseWriter }

func (lostClient) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// TestDocumentsLostClient checks that a packument kept in memory is cut off
// like one read from upstream's document when the client goes away, so that
// the access log marks the request as aborted.
func TestDocumentsLostClient(t *testing.T) {
	e := newEnv(t, envOptions{})
	serve := func(w http.ResponseWriter) (aborted bool) {
		defer func() {
			if p := recover(); p != nil {
				if p != http.ErrAbortHandler { //nolint:errorlint // Sentinel panic value.
					panic(p)
				}
				aborted = true
			}
		}()
		e.handler.servePackument(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/is-number", nil), "is-number")
		return false
	}
	if !serve(lostClient{httptest.NewRecorder()}) {
		t.Error("read from upstream's document: not aborted")
	}
	if serve(httptest.NewRecorder()) {
		t.Fatal("aborted with the client there")
	}
	kept := httptest.NewRecorder()
	if !serve(lostClient{kept}) {
		t.Error("kept in memory: not aborted")
	}
	if kept.Header().Get("Content-Length") == "" {
		t.Error("the last answer did not come from memory")
	}
}
