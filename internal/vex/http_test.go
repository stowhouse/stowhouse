package vex_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/vex"
)

const (
	tokenCI     = "stw_vex_test_ci"     //nolint:gosec // Test token.
	tokenReader = "stw_vex_test_reader" //nolint:gosec // Test token.
	tokenOther  = "stw_vex_test_other"  //nolint:gosec // Test token.
)

// TestUpload: a document is taken from who may publish the package, for a
// version the repository holds, and is audited and kept in their name.
func TestUpload(t *testing.T) {
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: py, format: pypi, type: hosted}
  - {name: npm, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org/"}}
auth:
  tokens:
    - {name: ci, sha256: ` + auth.Hash(tokenCI) + `, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: ` + auth.Hash(tokenReader) + `, repositories: ["*"], scopes: [read]}
    - {name: other, sha256: ` + auth.Hash(tokenOther) + `, repositories: ["*"], scopes: [read, write], paths: ["other"]}
`))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	out := &testutil.SyncBuffer{}
	rec, err := audit.New(audit.Options{Output: out})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	store := testutil.NewStore()
	p := meta.HostedPublish{Repo: "py", Name: "my-demo", Version: &meta.HostedVersion{Version: "1.0"}, Actor: "ci", Time: time.Now()}
	for _, f := range []string{"demo/1.0/demo.tar.gz", "demo/1.0/demo.whl"} {
		d := blob.Sum([]byte(f))
		p.Files = append(p.Files, meta.HostedFile{Path: f, Digest: d, Size: 1, SHA1: make([]byte, 20), Pin: testutil.PinBlob(t, store, d)})
	}
	if _, err := store.PutHosted(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(vex.UploadPattern, &vex.Upload{Store: store, Content: store, Auth: authn, Audit: rec,
		Repository: func(name string) (config.Repository, bool) { return cfg.Repository(name) }})
	put := func(path, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/api/v1/hosted/"+path, strings.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	doc := openVEXStatement(`"products":[{"@id":"pkg:pypi/my_demo@1.0"}],`, `"status":"not_affected","justification":"component_not_present"`)
	const wheel = "?file=demo%2F1.0%2Fdemo.whl"
	for name, tc := range map[string]struct {
		path, token, body string
		status            int
	}{
		"anonymous":           {"py/vex/my-demo/1.0" + wheel, "", doc, http.StatusUnauthorized},
		"read only":           {"py/vex/my-demo/1.0" + wheel, tokenReader, doc, http.StatusForbidden},
		"another path":        {"py/vex/my-demo/1.0" + wheel, tokenOther, doc, http.StatusForbidden},
		"a proxy":             {"npm/vex/lodash/1.0", tokenCI, doc, http.StatusNotFound},
		"no such version":     {"py/vex/my-demo/2.0", tokenCI, doc, http.StatusNotFound},
		"which file":          {"py/vex/my-demo/1.0", tokenCI, doc, http.StatusBadRequest},
		"about another":       {"py/vex/my-demo/1.0" + wheel, tokenCI, strings.Replace(doc, "my_demo", "x", 1), http.StatusBadRequest},
		"another format":      {"py/vex/my-demo/1.0" + wheel, tokenCI, "{}", http.StatusUnsupportedMediaType},
		"more than its bound": {"py/vex/my-demo/1.0" + wheel, tokenCI, strings.Repeat(" ", meta.MaxVEXDocumentBytes+1), http.StatusRequestEntityTooLarge},
	} {
		if w := put(tc.path, tc.token, tc.body); w.Code != tc.status {
			t.Errorf("%s = %d %s, want %d", name, w.Code, w.Body, tc.status)
		}
	}
	c := coord.Coordinates{Ecosystem: "pypi", Name: "my-demo", Version: "1.0"}
	if ds, err := store.ListVEX(t.Context(), meta.VEXFilter{Coordinates: c}); err != nil || len(ds) != 0 {
		t.Fatalf("refused documents are stored: %+v, %v", ds, err)
	}
	// The name in any spelling is the project's.
	w := put("py/vex/My.Demo/1.0"+wheel, tokenCI, doc)
	var sum vex.SummaryJSON
	if err := json.Unmarshal(w.Body.Bytes(), &sum); err != nil || w.Code != http.StatusCreated || sum.Package != "my-demo" || sum.File != "demo/1.0/demo.whl" ||
		sum.CreatedBy != "ci" || sum.Statements != 1 || sum.Format != "openvex" {
		t.Fatalf("stored = %d %s, %v", w.Code, w.Body, err)
	}
	if w := put("py/vex/my-demo/1.0"+wheel, tokenCI, doc); w.Code != http.StatusOK {
		t.Errorf("again = %d %s", w.Code, w.Body)
	}
	ds, err := store.ListVEX(t.Context(), meta.VEXFilter{Coordinates: c})
	if err != nil || len(ds) != 1 || ds[0].ArtifactDigest != blob.Sum([]byte("demo/1.0/demo.whl")) || ds[0].Source != meta.VEXSourceUpload || ds[0].DocumentDigest != blob.Sum([]byte(doc)) {
		t.Errorf("stored = %+v, %v", ds, err)
	}
	if s := out.String(); strings.Count(s, `"vex_upload"`) != 1 || strings.Contains(s, tokenCI) {
		t.Errorf("audited: %s", s)
	}
}

// TestAttacher: an attached document is stored as a referrer's in the
// pusher's name; a statement of another kind is nothing to it, and a broken
// document is logged.
func TestAttacher(t *testing.T) {
	store, log := testutil.NewStore(), &testutil.SyncBuffer{}
	a := vex.NewAttacher(store, slog.New(slog.NewTextHandler(log, nil)))
	c := coord.Coordinates{Ecosystem: "oci", Name: "acme/app", Version: "sha256:" + sha}
	d := target(t).Digest
	doc := openVEXStatement(`"products":[{"@id":"pkg:oci/app@sha256%3A`+sha+`?repository_url=ghcr.io/acme/app"}],`, `"status":"fixed"`)
	list := func() []meta.VEXDocument {
		t.Helper()
		ds, err := store.ListVEX(t.Context(), meta.VEXFilter{Coordinates: c})
		if err != nil {
			t.Fatal(err)
		}
		return ds
	}
	a.AttachStatement(t.Context(), c, d, &sigstore.Statement{PredicateType: "https://slsa.dev/provenance/v1", Predicate: []byte(doc)}, "ci")
	if ds := list(); len(ds) != 0 || log.String() != "" {
		t.Errorf("another predicate = %+v, %s", ds, log)
	}
	a.AttachStatement(t.Context(), c, d, &sigstore.Statement{PredicateType: "https://openvex.dev/ns/v0.2.0", Predicate: []byte(doc)}, "ci")
	if ds := list(); len(ds) != 1 || ds[0].Source != meta.VEXSourceReferrer || ds[0].CreatedBy != "ci" {
		t.Errorf("attached = %+v, %s", ds, log)
	}
	a.AttachDocument(t.Context(), c, d, []byte("{}"), "ci")
	if !strings.Contains(log.String(), "was refused") || len(list()) != 1 {
		t.Errorf("log = %s", log)
	}
}
