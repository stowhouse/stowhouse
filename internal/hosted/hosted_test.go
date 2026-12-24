package hosted

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// fakeBlobs is a blob store whose Put reads as told and then fails or
// succeeds as told.
type fakeBlobs struct {
	blob.Store
	readAll bool  // read the body to the end before answering
	err     error // returned after reading
}

func (b *fakeBlobs) Put(_ context.Context, r io.Reader, _ blob.Digest) (blob.Info, error) {
	if b.readAll {
		if _, err := io.Copy(io.Discard, r); err != nil {
			return blob.Info{}, err
		}
	} else {
		_, _ = r.Read(make([]byte, 1))
	}
	if b.err != nil {
		return blob.Info{}, b.err
	}
	return blob.Info{Digest: blob.Sum([]byte("x")), Size: 1}, nil
}

// failingHosted is testutil.Store whose PutHosted and GetHostedFile fail.
type failingHosted struct {
	*testutil.Store
	err error
}

func (s *failingHosted) PutHosted(context.Context, meta.HostedPublish) (meta.HostedPutResult, error) {
	return meta.HostedPutResult{}, s.err
}

func (s *failingHosted) GetHostedFile(context.Context, string, string) (meta.HostedFile, error) {
	return meta.HostedFile{}, s.err
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func repoConfig(deployment string, limit int64) config.Repository {
	return config.Repository{Name: "h", Format: config.FormatGeneric, Type: config.TypeHosted,
		Hosted: &config.Hosted{Deployment: deployment, MaxUploadBytes: limit}}
}

func newRepo(t *testing.T, repo config.Repository, store meta.Hosted, blobs blob.Store, out io.Writer, logs io.Writer) *Repo {
	t.Helper()
	rec, err := audit.New(audit.Options{Output: out})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	deps := format.Deps{Hosted: store, Blobs: blobs, Policy: &policy.Engine{}, Audit: rec}
	if logs != nil {
		deps.Logger = slog.New(slog.NewTextHandler(logs, nil))
	}
	h, err := New(repo, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestNew(t *testing.T) {
	deps := format.Deps{Hosted: testutil.NewStore(), Blobs: &fakeBlobs{}, Policy: &policy.Engine{}, Audit: &audit.Recorder{}}
	if _, err := New(repoConfig(config.DeployReadOnly, 1), format.Deps{}, nil); err == nil {
		t.Error("New accepted empty deps")
	}
	proxy := repoConfig("", 0)
	proxy.Type, proxy.Hosted = config.TypeProxy, nil
	if _, err := New(proxy, deps, nil); err == nil {
		t.Error("New accepted a proxy")
	}
	h, err := New(repoConfig(config.DeployDisableRedeploy, 0), deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if h.Name() != "h" || h.MaxUploadBytes() != config.DefaultMaxUploadBytes || h.Redeploy() {
		t.Errorf("Name %q, MaxUploadBytes %d, Redeploy %v", h.Name(), h.MaxUploadBytes(), h.Redeploy())
	}
	for _, d := range []format.Deps{
		{Blobs: deps.Blobs, Policy: deps.Policy, Audit: deps.Audit},
		{Hosted: deps.Hosted, Policy: deps.Policy, Audit: deps.Audit},
		{Hosted: deps.Hosted, Blobs: deps.Blobs, Audit: deps.Audit},
		{Hosted: deps.Hosted, Blobs: deps.Blobs, Policy: deps.Policy},
	} {
		if d.ValidateHosted() == nil {
			t.Errorf("ValidateHosted accepted %+v", d)
		}
	}
	rec := httptest.NewRecorder()
	h.WriteError(rec, http.StatusNotFound, "gone")
	if rec.Code != http.StatusNotFound || rec.Body.String() != "gone\n" {
		t.Errorf("WriteError = %d %q", rec.Code, rec.Body.String())
	}
}

func TestUploadStoreErrors(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		name  string
		blobs *fakeBlobs
		want  func(error) bool
	}{
		{"store failure", &fakeBlobs{readAll: true, err: errors.New("bucket gone")}, func(err error) bool {
			var he *Error
			return err != nil && !errors.As(err, &he) && strings.Contains(err.Error(), "bucket gone")
		}},
		{"store digest mismatch", &fakeBlobs{readAll: true, err: blob.ErrDigestMismatch}, func(err error) bool {
			var he *Error
			return errors.As(err, &he) && he.Status == http.StatusBadRequest
		}},
		{"store stops early", &fakeBlobs{}, func(err error) bool {
			return err != nil && strings.Contains(err.Error(), "before the end")
		}},
	} {
		h := newRepo(t, repoConfig(config.DeployDisableRedeploy, 100), testutil.NewStore(), tc.blobs, io.Discard, nil)
		_, err := h.Upload(ctx, strings.NewReader("some bytes"), Expect{})
		if !tc.want(err) {
			t.Errorf("%s: err = %v", tc.name, err)
		}
	}
}

func TestUploadDigests(t *testing.T) {
	bs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := newRepo(t, repoConfig(config.DeployDisableRedeploy, 5), testutil.NewStore(), bs, io.Discard, nil)
	s, err := h.Upload(t.Context(), strings.NewReader("hello"), Expect{SHA256: blob.Sum([]byte("hello"))})
	if err != nil || s.Size != 5 || s.Digest != blob.Sum([]byte("hello")) || len(s.SHA1) != 20 || len(s.SHA512) != 64 {
		t.Fatalf("Upload = %+v, %v", s, err)
	}
	f := s.File("p", "text/plain")
	if f.Path != "p" || f.ContentType != "text/plain" || f.Size != 5 {
		t.Errorf("File = %+v", f)
	}
	_, err = h.Upload(t.Context(), strings.NewReader("hello!"), Expect{})
	var he *Error
	if !errors.As(err, &he) || he.Status != http.StatusRequestEntityTooLarge || he.Result != ResultTooLarge {
		t.Errorf("over the limit: %v", err)
	}
	// A reader that fails again after its error keeps failing.
	hr := &hashingReader{r: strings.NewReader("abc"), limit: 1}
	if _, err := hr.Read(make([]byte, 8)); err == nil {
		t.Fatal("no error past the limit")
	}
	if _, err := hr.Read(make([]byte, 8)); err == nil {
		t.Error("no error on the read after the limit")
	}
}

// TestStoredCheck compares stored content with digests declared after it
// streamed.
func TestStoredCheck(t *testing.T) {
	s := Stored{Digest: blob.Sum([]byte("x")), SHA1: bytes.Repeat([]byte{1}, 20), SHA512: bytes.Repeat([]byte{2}, 64)}
	for _, tc := range []struct {
		want Expect
		bad  string
	}{
		{Expect{}, ""},
		{Expect{SHA256: s.Digest, SHA1: s.SHA1, SHA512: s.SHA512}, ""},
		{Expect{SHA256: blob.Sum([]byte("y"))}, "SHA-256"},
		{Expect{SHA1: make([]byte, 20)}, "SHA-1"},
		{Expect{SHA512: make([]byte, 64)}, "SHA-512"},
	} {
		err := s.Check(tc.want)
		var he *Error
		switch {
		case tc.bad == "" && err != nil:
			t.Errorf("Check(%+v) = %v", tc.want, err)
		case tc.bad != "" && (!errors.As(err, &he) || he.Status != http.StatusBadRequest || !strings.Contains(he.Msg, tc.bad)):
			t.Errorf("Check(%+v) = %v, want a 400 naming %s", tc.want, err, tc.bad)
		}
	}
}

// TestPublishSuperseded audits a file a redeploy superseded as deleted.
func TestPublishSuperseded(t *testing.T) {
	ctx := t.Context()
	out := &testutil.SyncBuffer{}
	store := testutil.NewStore()
	h := newRepo(t, repoConfig(config.DeployAllowRedeploy, 10), store, &fakeBlobs{}, out, nil)
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/repository/h/", nil)
	c := coord.Coordinates{Ecosystem: config.FormatPyPI, Name: "a", Version: "1"}
	file := func(path string) meta.HostedFile {
		d := blob.Sum([]byte(path))
		return meta.HostedFile{Path: path, Digest: d, Size: 1, SHA1: make([]byte, 20), Pin: testutil.PinBlob(t, store, d)}
	}
	publish := func(path string) (bool, error) {
		return h.Publish(ctx, req, c, meta.HostedPublish{Name: "a", Version: &meta.HostedVersion{Version: "1"}, AddToVersion: true,
			SameFile: func(_, _ meta.HostedFile) bool { return true }, Files: []meta.HostedFile{file(path)}})
	}
	if replaced, err := publish("a/1/a-1.tar.gz"); err != nil || replaced {
		t.Fatalf("first = %t, %v", replaced, err)
	}
	if replaced, err := publish("a/1/a-1.zip"); err != nil || !replaced {
		t.Fatalf("second = %t, %v", replaced, err)
	}
	if !strings.Contains(out.String(), `"action":"hosted_delete"`) || !strings.Contains(out.String(), "superseded a/1/a-1.tar.gz") {
		t.Errorf("the superseded file was not audited:\n%s", out.String())
	}
}

func TestPublishErrors(t *testing.T) {
	ctx := t.Context()
	req := httptest.NewRequestWithContext(ctx, http.MethodPut, "/repository/h/a", nil)
	c := coord.Coordinates{Ecosystem: config.FormatGeneric, Name: "a"}
	file := meta.HostedFile{Path: "a", Digest: blob.Sum([]byte("x")), Size: 1, SHA1: make([]byte, 20)}

	h := newRepo(t, repoConfig(config.DeployDisableRedeploy, 10), &failingHosted{Store: testutil.NewStore(), err: errors.New("db down")}, &fakeBlobs{}, io.Discard, nil)
	if _, err := h.Publish(ctx, req, c, meta.HostedPublish{Name: "a", Files: []meta.HostedFile{file}}); err == nil || !strings.Contains(err.Error(), "db down") {
		t.Errorf("store failure: %v", err)
	}
	if err := h.CheckAbsent(ctx, "a"); err == nil || !strings.Contains(err.Error(), "db down") {
		t.Errorf("CheckAbsent store failure: %v", err)
	}

	h = newRepo(t, repoConfig(config.DeployDisableRedeploy, 10), testutil.NewStore(), &fakeBlobs{}, io.Discard, nil)
	var he *Error
	if _, err := h.Publish(ctx, req, c, meta.HostedPublish{Name: "a"}); !errors.As(err, &he) || he.Status != http.StatusBadRequest {
		t.Errorf("invalid publish: %v", err)
	}
	// A version conflict names the version.
	v := &meta.HostedVersion{Version: "1.0.0"}
	if _, err := h.Publish(ctx, req, c, meta.HostedPublish{Name: "a", Version: v}); err != nil {
		t.Fatal(err)
	}
	_, err := h.Publish(ctx, req, c, meta.HostedPublish{Name: "a", Version: v})
	var exists *meta.ExistsError
	if !errors.As(err, &he) || he.Status != http.StatusConflict || !errors.As(err, &exists) || !strings.Contains(err.Error(), "a 1.0.0") {
		t.Errorf("version conflict: %v", err)
	}
	h = newRepo(t, repoConfig(config.DeployReadOnly, 10), testutil.NewStore(), &fakeBlobs{}, io.Discard, nil)
	if _, err := h.Publish(ctx, req, c, meta.HostedPublish{Name: "a", Files: []meta.HostedFile{file}}); !errors.As(err, &he) || he.Status != http.StatusMethodNotAllowed {
		t.Errorf("read-only publish: %v", err)
	}
}

func TestAuditAndFailures(t *testing.T) {
	var logs bytes.Buffer
	h := newRepo(t, repoConfig(config.DeployAllowRedeploy, 10), testutil.NewStore(), &fakeBlobs{}, errWriter{}, &logs)
	ctx, cancel := context.WithCancel(t.Context())
	req := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/repository/h/a", nil)
	c := coord.Coordinates{Ecosystem: config.FormatGeneric, Name: "a"}

	// An audit write failure is logged, never answered.
	h.Deleted(ctx, req, c, nil)
	if !strings.Contains(logs.String(), "hosted: audit") {
		t.Errorf("audit failure not logged: %s", logs.String())
	}

	// A refusal without valid coordinates is answered but not audited.
	logs.Reset()
	rec := httptest.NewRecorder()
	h.Fail(rec, req, coord.Coordinates{}, Invalid("bad"))
	if rec.Code != http.StatusBadRequest || strings.Contains(logs.String(), "hosted: audit") {
		t.Errorf("Fail without coordinates = %d, logs %s", rec.Code, logs.String())
	}

	// An internal error is logged while the client waits, not after it
	// left.
	logs.Reset()
	rec = httptest.NewRecorder()
	h.Fail(rec, req, c, errors.New("boom"))
	if rec.Code != http.StatusInternalServerError || !strings.Contains(logs.String(), "boom") {
		t.Errorf("Fail = %d, logs %s", rec.Code, logs.String())
	}
	cancel()
	logs.Reset()
	h.Fail(httptest.NewRecorder(), req, c, errors.New("boom"))
	if logs.Len() != 0 {
		t.Errorf("logged after the client left: %s", logs.String())
	}
}

// TestFlow drives the helpers in the order a handler does, with
// authentication, the audit log and metrics.
func TestFlow(t *testing.T) {
	ctx := t.Context()
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: h, format: generic, type: hosted, hosted: {max_upload_bytes: 10}}
auth:
  tokens:
    - {name: w, sha256: ` + auth.Hash("stw_w") + `, repositories: ["*"], scopes: [read, write]}
`))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	store := testutil.NewStore()
	bs := testutil.PinnedFS(t, store)
	var out testutil.SyncBuffer
	rec, err := audit.New(audit.Options{Output: &out})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	reg := metrics.NewRegistry()
	h, err := New(cfg.Repositories[0], format.Deps{
		Hosted: store, Blobs: bs, Policy: &policy.Engine{}, Audit: rec, Metrics: metrics.New(reg), Auth: authn,
	}, format.WriteJSONError)
	if err != nil {
		t.Fatal(err)
	}
	c := coord.Coordinates{Ecosystem: config.FormatGeneric, Name: "a"}

	// serve runs f behind the guard the server mounts hosted repositories
	// with, as token (anonymous when "").
	serve := func(method, token string, body string, f func(w http.ResponseWriter, r *http.Request)) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, method, "/repository/h/a", strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		authn.WritableMiddleware("h", http.HandlerFunc(f)).ServeHTTP(w, req)
		return w
	}
	publish := func(w http.ResponseWriter, r *http.Request) {
		for _, check := range []func() error{
			func() error { return h.Authorize(r, auth.ActionWrite, "a") },
			h.CheckWrite,
			func() error { return h.CheckSize(r) },
			func() error { return h.CheckAbsent(r.Context(), "a") },
		} {
			if err := check(); err != nil {
				h.FailUpload(w, r, c, err)
				return
			}
		}
		s, err := h.Upload(r.Context(), r.Body, Expect{})
		if err != nil {
			h.FailUpload(w, r, c, err)
			return
		}
		if _, err := h.Publish(r.Context(), r, c, meta.HostedPublish{Name: "a", Files: []meta.HostedFile{s.File("a", "")}}); err != nil {
			h.FailUpload(w, r, c, err)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}
	if w := serve(http.MethodPut, "stw_w", "hello", publish); w.Code != http.StatusCreated {
		t.Fatalf("publish = %d %s", w.Code, w.Body.String())
	}
	if w := serve(http.MethodPut, "stw_w", "hello", publish); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"error"`) {
		t.Errorf("republish = %d %s", w.Code, w.Body.String())
	}
	if w := serve(http.MethodPut, "stw_w", "far too long", publish); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("too large = %d", w.Code)
	}
	// Reading is allowed, deleting is not.
	read := func(w http.ResponseWriter, r *http.Request) {
		if !h.CanRead(r, "a") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if err := h.Authorize(r, auth.ActionDelete, "a"); err != nil {
			h.Fail(w, r, c, err)
		}
	}
	if w := serve(http.MethodDelete, "stw_w", "", read); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "may not delete") {
		t.Errorf("delete without the scope = %d %s", w.Code, w.Body.String())
	}

	var b bytes.Buffer
	reg.WriteTo(&b)
	for _, want := range []string{
		`stowhouse_hosted_uploads_total{repo="h",format="generic",result="created"} 1`,
		`stowhouse_hosted_uploads_total{repo="h",format="generic",result="conflict"} 1`,
		`stowhouse_hosted_uploads_total{repo="h",format="generic",result="too_large"} 1`,
		`stowhouse_hosted_upload_bytes_total{repo="h"} 5`,
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("metrics lack %s:\n%s", want, b.String())
		}
	}
	var actions []string
	for _, l := range out.Lines(t) {
		actions = append(actions, l["action"].(string))
	}
	if got := strings.Join(actions, ","); got != "hosted_publish,hosted_refuse,hosted_refuse,hosted_refuse" {
		t.Errorf("audit actions = %s", got)
	}

	// A read-only repository refuses with 405 and says what it allows.
	ro := newRepo(t, repoConfig(config.DeployReadOnly, 10), testutil.NewStore(), bs, io.Discard, nil)
	w := httptest.NewRecorder()
	ro.FailUpload(w, httptest.NewRequestWithContext(ctx, http.MethodPut, "/repository/h/a", nil), c, ro.CheckWrite())
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("read-only = %d, Allow %q", w.Code, w.Header().Get("Allow"))
	}

	// A write garbage collection refused is retryable: 503 with
	// Retry-After (ADR 0038).
	w = httptest.NewRecorder()
	h.FailUpload(w, httptest.NewRequestWithContext(ctx, http.MethodPut, "/repository/h/a", nil), c, fmt.Errorf("publish: %w", meta.ErrBlobUnpinned))
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
		t.Errorf("unpinned = %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
}
