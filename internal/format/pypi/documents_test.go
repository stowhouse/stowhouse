package pypi

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// TestDocumentsSameAnswers checks that a page in each form, a file and its
// metadata are the same bytes read from upstream's document, from what is
// kept of it, and without keeping anything.
func TestDocumentsSameAnswers(t *testing.T) {
	rules := []config.Rule{minAge(24 * time.Hour)}
	with := newEnv(t, envOptions{rules: rules})
	without := newEnv(t, envOptions{rules: rules, noDocuments: true})
	for _, tc := range []struct {
		path string
		hdr  http.Header
	}{
		{"/simple/six/", acceptJSON},
		{"/simple/six/", nil},
		{"/simple/six/", http.Header{"Accept": {mediaHTMLv1}}},
		{sixWheel, nil},
		{sixWheel + metadataSuffix, nil},
	} {
		wantResp, want := without.get(t, tc.path, tc.hdr)
		if wantResp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d: %s", tc.path, wantResp.StatusCode, want)
		}
		want = bytes.ReplaceAll(want, []byte(without.repoURL), []byte(with.repoURL))
		for i := range 2 {
			resp, body := with.get(t, tc.path, tc.hdr)
			if resp.StatusCode != http.StatusOK || !bytes.Equal(body, want) || resp.Header.Get("Content-Type") != wantResp.Header.Get("Content-Type") {
				t.Errorf("%s %v, request %d: status %d, headers %v, %d bytes, want %d", tc.path, tc.hdr, i, resp.StatusCode, resp.Header, len(body), len(want))
			}
		}
	}
	if with.handler.deps.Documents.Used() == 0 {
		t.Error("nothing was kept")
	}
}

// TestDocumentsJudgedEveryTime checks that what is kept of a page does not
// outlive a change of what policy says about it.
func TestDocumentsJudgedEveryTime(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{osvRule()}, malicious: []meta.MaliciousRecord{malAll("other", "MAL-0")}})
	for range 2 {
		if resp, body := e.get(t, "/simple/six/", acceptJSON); resp.StatusCode != http.StatusOK || len(decodePage(t, body).Versions) != 2 {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		if resp, body := e.get(t, sixWheel, nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("file: status %d: %s", resp.StatusCode, body)
		}
	}
	err := e.store.ReplaceMalicious(t.Context(), "PyPI", []meta.MaliciousRecord{malVersions("six", "MAL-1", "1.17.0")},
		meta.FeedState{Ecosystem: "PyPI", ETag: `"feed-2"`, LastSuccess: time.Now(), LastAttempt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	// A new engine: the old one remembers its decisions for an hour.
	rule := osvRule()
	rule.OnError = config.FailClosed
	eng, err := policy.New(policy.Options{Repo: testRepo, Rules: []config.Rule{rule}, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	e.handler.deps.Policy = eng
	if resp, body := e.get(t, "/simple/six/", acceptJSON); resp.StatusCode != http.StatusOK || len(decodePage(t, body).Versions) != 1 {
		t.Errorf("status %d, or the refused version is still listed: %s", resp.StatusCode, body)
	}
	if resp, _ := e.get(t, sixWheel, nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("file of the refused version: status %d", resp.StatusCode)
	}
}

// TestDocumentsUnknownFile checks that requests for files a page does not
// list keep nothing.
func TestDocumentsUnknownFile(t *testing.T) {
	e := newEnv(t, envOptions{})
	for _, v := range []string{"90.0", "91.0"} {
		if resp, _ := e.get(t, "/files/six/"+v+"/six-"+v+".tar.gz", nil); resp.StatusCode != http.StatusNotFound {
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

// TestDocumentsLostClient checks that a page kept in memory is cut off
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
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/simple/six/", nil)
		r.Header = acceptJSON.Clone()
		e.handler.serveProject(w, r, "six")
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
