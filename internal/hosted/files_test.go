package hosted

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// touches records Touch calls.
type touches struct{ got []string }

func (t *touches) Touch(repo string, c coord.Coordinates) { t.got = append(t.got, repo+" "+c.String()) }

func (t *touches) Download(repo string, c coord.Coordinates) { t.Touch(repo, c) }

// filesRepo is a hosted repository over a store holding one file,
// pkg/1.0/f, of version 1.0 of pkg.
func filesRepo(t *testing.T, deployment string, store meta.Hosted, blobs blob.Store, out io.Writer) (*Repo, *touches) {
	t.Helper()
	rec, err := audit.New(audit.Options{Output: out, Store: store.(*testutil.Store)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	tc := &touches{}
	repo := config.Repository{Name: "h", Format: config.FormatRPM, Type: config.TypeHosted, Hosted: &config.Hosted{Deployment: deployment}}
	h, err := New(repo, format.Deps{Hosted: store, Blobs: blobs, Policy: &policy.Engine{}, Audit: rec, Access: tc,
		Metrics: metrics.New(metrics.NewRegistry())}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h, tc
}

func storeFile(t *testing.T, store *testutil.Store, blobs blob.Store, content string) meta.HostedFile {
	t.Helper()
	info, err := blobs.Put(t.Context(), strings.NewReader(content), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	f := meta.HostedFile{Path: "pkg/1.0/f", Digest: info.Digest, Size: info.Size, SHA1: make([]byte, 20), Pin: info.Pin}
	if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "h", Name: "pkg", Actor: "t", Time: time.Unix(1000, 0),
		Version: &meta.HostedVersion{Version: "1.0"}, Files: []meta.HostedFile{f}}); err != nil {
		t.Fatal(err)
	}
	return f
}

func serve(t *testing.T, h *Repo, method, path string, hdr ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, "/repository/h/"+path, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	c := coord.Coordinates{Ecosystem: "rpm", Name: "pkg"}
	if method == http.MethodDelete {
		h.DeleteFile(w, r, path, c)
	} else {
		h.ServeFile(w, r, path, "application/x-test", c)
	}
	return w
}

func TestServeAndDeleteFile(t *testing.T) {
	store := testutil.NewStore()
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, store)
	out := &testutil.SyncBuffer{}
	h, tc := filesRepo(t, "", store, blobs, out)
	f := storeFile(t, store, blobs, "content")

	rec := serve(t, h, http.MethodGet, f.Path)
	if rec.Code != http.StatusOK || rec.Body.String() != "content" || rec.Header().Get("Content-Type") != "application/x-test" {
		t.Fatalf("GET = %d %q", rec.Code, rec.Body.String())
	}
	if rec := serve(t, h, http.MethodGet, f.Path, "If-None-Match", rec.Header().Get("ETag")); rec.Code != http.StatusNotModified {
		t.Errorf("revalidation = %d", rec.Code)
	}
	if rec := serve(t, h, http.MethodHead, f.Path); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD = %d with %d bytes", rec.Code, rec.Body.Len())
	}
	if len(tc.got) != 2 || tc.got[0] != "h rpm:pkg@1.0" {
		t.Errorf("touches = %q, want the GET and the revalidation", tc.got)
	}
	if rec := serve(t, h, http.MethodGet, "pkg/2.0/f"); rec.Code != http.StatusNotFound {
		t.Errorf("missing file = %d", rec.Code)
	}
	if !strings.Contains(out.String(), `"action":"serve"`) {
		t.Errorf("no serve audited:\n%s", out.String())
	}

	// The stored file dates the repository; the deletion moves the date
	// forward, to the store's clock, whatever becomes of its audit event.
	before, err := h.Revision(t.Context())
	if err != nil || before.Before(f.CreatedAt) {
		t.Errorf("Revision before any deletion = %v, %v; want no earlier than the file (%v)", before, err, f.CreatedAt)
	}
	deleting := time.Now().Truncate(time.Microsecond)
	if rec := serve(t, h, http.MethodDelete, f.Path); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE = %d %s", rec.Code, rec.Body.String())
	}
	if d, err := h.Revision(t.Context()); err != nil || d.Before(deleting) || d.Before(before) {
		t.Errorf("Revision after a deletion = %v, %v; want one from %v on (it was %v)", d, err, deleting, before)
	}
	if rec := serve(t, h, http.MethodDelete, f.Path); rec.Code != http.StatusNotFound {
		t.Errorf("DELETE again = %d", rec.Code)
	}

	frozen, _ := filesRepo(t, config.DeployReadOnly, store, blobs, out)
	if rec := serve(t, frozen, http.MethodDelete, f.Path); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE read-only = %d", rec.Code)
	}
}

// TestRevisionCountsPromotions checks that a promotion moving a version
// out of the repository, or copying one into it, dates its indexes at
// least as late as the promotion: the copies keep the source's publish
// times and a move removes the source's files, so without it a move of
// the newest package would date the next index back.
func TestRevisionCountsPromotions(t *testing.T) {
	store := testutil.NewStore()
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, store)
	h, _ := filesRepo(t, "", store, blobs, io.Discard)
	f := storeFile(t, store, blobs, "promoted")
	promote := func(from, to string, move bool) time.Time {
		t.Helper()
		v, err := store.GetHostedVersion(t.Context(), from, "pkg", "1.0")
		if err != nil {
			t.Fatal(err)
		}
		f.Repo = from
		began := time.Now().Truncate(time.Microsecond)
		// The promotion's own time is the promoting replica's, here long
		// past: the store's clock dates the change.
		if _, err := store.PromoteHosted(t.Context(), meta.HostedPromotion{From: from, To: to, Name: "pkg", Version: "1.0",
			Expect: []meta.HostedFile{f}, ExpectVersion: v, Move: move, Actor: "t", Time: time.Unix(2000, 0)}); err != nil {
			t.Fatal(err)
		}
		return began
	}
	began := promote("h", "prod", true)
	moved, err := h.Revision(t.Context())
	if err != nil || moved.Before(began) {
		t.Errorf("Revision after a move out = %v, %v; want one from %v on", moved, err, began)
	}
	began = promote("prod", "h", false)
	if d, err := h.Revision(t.Context()); err != nil || d.Before(began) || d.Before(moved) {
		t.Errorf("Revision after a promotion in = %v, %v; want one from %v on (it was %v)", d, err, began, moved)
	}
}

// TestRevisionWithoutAuditLog is the reason the marker exists: an import
// that replaces a package with one uploaded earlier, and a deletion, move
// the date forward though no audit event of either is ever stored (the
// log is best-effort: an event is lost when its queue is full or its
// write fails).
func TestRevisionWithoutAuditLog(t *testing.T) {
	store := testutil.NewStore()
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, store)
	h, _ := filesRepo(t, "", store, blobs, io.Discard)
	storeFile(t, store, blobs, "newer")
	before, err := h.Revision(t.Context())
	if err != nil || before.IsZero() {
		t.Fatalf("Revision = %v, %v", before, err)
	}
	// What a bundle import writes: the file keeps the time it was first
	// uploaded at, here a day before the file it replaces.
	info, err := blobs.Put(t.Context(), strings.NewReader("older"), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	old := meta.HostedFile{Path: "pkg/1.0/f", Digest: info.Digest, Size: info.Size, SHA1: make([]byte, 20), Pin: info.Pin,
		CreatedAt: time.Unix(1000, 0).Add(-24 * time.Hour), CreatedBy: "source"}
	importing := time.Now().Truncate(time.Microsecond)
	if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "h", Name: "pkg", Actor: "t", Time: old.CreatedAt,
		Version: &meta.HostedVersion{Version: "1.0"}, Files: []meta.HostedFile{old}, KeepFileTimes: true, Redeploy: true}); err != nil {
		t.Fatal(err)
	}
	imported, err := h.Revision(t.Context())
	if err != nil || imported.Before(importing) || imported.Before(before) {
		t.Errorf("Revision after an import of an older package = %v, %v; want one from %v on (it was %v)", imported, err, importing, before)
	}
	deleting := time.Now().Truncate(time.Microsecond)
	if _, err := store.DeleteHostedFile(t.Context(), "h", old.Path); err != nil {
		t.Fatal(err)
	}
	if d, err := h.Revision(t.Context()); err != nil || d.Before(deleting) || d.Before(imported) {
		t.Errorf("Revision after a deletion = %v, %v; want one from %v on (it was %v)", d, err, deleting, imported)
	}
	if evs, err := store.ListAudit(t.Context(), meta.AuditFilter{Repo: "h"}); err != nil || len(evs) != 0 {
		t.Errorf("audit events = %v, %v; the test means to store none", evs, err)
	}
}

// brokenFiles is a store whose file reads, deletions and revision
// marker fail.
type brokenFiles struct{ *testutil.Store }

var errDown = errors.New("database down")

func (brokenFiles) GetHostedFile(context.Context, string, string) (meta.HostedFile, error) {
	return meta.HostedFile{}, errDown
}

func (brokenFiles) DeleteHostedFile(context.Context, string, string) (meta.HostedFile, error) {
	return meta.HostedFile{}, errDown
}

func (brokenFiles) HostedRevision(context.Context, string) (time.Time, error) {
	return time.Time{}, errDown
}

func TestFilesStoreFailures(t *testing.T) {
	store := testutil.NewStore()
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, store)
	f := storeFile(t, store, blobs, "content")
	h, _ := filesRepo(t, "", store, blobs, io.Discard)
	h.store = brokenFiles{store}
	for _, m := range []string{http.MethodGet, http.MethodDelete} {
		if rec := serve(t, h, m, f.Path); rec.Code != http.StatusInternalServerError {
			t.Errorf("%s with the store down = %d", m, rec.Code)
		}
	}
	if _, err := h.Revision(t.Context()); !errors.Is(err, errDown) {
		t.Errorf("Revision with the store down: %v", err)
	}
	h.store = store
	gone, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.blobs = gone
	if rec := serve(t, h, http.MethodGet, f.Path); rec.Code != http.StatusInternalServerError {
		t.Errorf("GET with the blob gone = %d", rec.Code)
	}
}

func TestDropEmptyVersion(t *testing.T) {
	store := testutil.NewStore()
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, store)
	h, _ := filesRepo(t, "", store, blobs, io.Discard)
	storeFile(t, store, blobs, "content")
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/", nil)
	h.DropEmptyVersion(r, coord.Coordinates{Ecosystem: "rpm", Name: "pkg", Version: "1.0"})
	if _, err := store.GetHostedVersion(t.Context(), "h", "pkg", "1.0"); err != nil {
		t.Errorf("a version with a file was dropped: %v", err)
	}
	if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "h", Name: "pkg", Actor: "t", Time: time.Now(),
		Version: &meta.HostedVersion{Version: "2.0"}}); err != nil {
		t.Fatal(err)
	}
	h.DropEmptyVersion(r, coord.Coordinates{Ecosystem: "rpm", Name: "pkg", Version: "2.0"})
	if _, err := store.GetHostedVersion(t.Context(), "h", "pkg", "2.0"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the empty version 2.0: %v", err)
	}
	h.DropEmptyVersion(r, coord.Coordinates{Ecosystem: "rpm", Name: "pkg", Version: "3.0"})
}

func TestWriteGeneratedAndGzip(t *testing.T) {
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	WriteGenerated(w, r, "text/plain", []byte("index"))
	if w.Code != http.StatusOK || w.Body.String() != "index" || w.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("WriteGenerated = %d %q", w.Code, w.Body.String())
	}
	r.Header.Set("If-None-Match", `W/"x", `+w.Header().Get("ETag"))
	w2 := httptest.NewRecorder()
	WriteGenerated(w2, r, "text/plain", []byte("index"))
	if w2.Code != http.StatusNotModified {
		t.Errorf("revalidation = %d", w2.Code)
	}
	head := httptest.NewRecorder()
	WriteGenerated(head, httptest.NewRequestWithContext(t.Context(), http.MethodHead, "/", nil), "text/plain", []byte("index"))
	if head.Body.Len() != 0 || head.Header().Get("Content-Length") != "5" {
		t.Errorf("HEAD = %q, length %s", head.Body.String(), head.Header().Get("Content-Length"))
	}
	if ETagMatches("", `"a"`) || !ETagMatches("*", `"a"`) {
		t.Error("ETagMatches")
	}
	a, b := Gzip([]byte("Packages")), Gzip([]byte("Packages"))
	if !bytes.Equal(a, b) {
		t.Fatal("two compressions differ")
	}
	zr, err := gzip.NewReader(bytes.NewReader(a))
	if err != nil {
		t.Fatal(err)
	}
	if !zr.ModTime.IsZero() || zr.Name != "" {
		t.Errorf("gzip header has %v, %q", zr.ModTime, zr.Name)
	}
}
