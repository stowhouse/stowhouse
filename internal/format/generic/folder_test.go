package generic

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// seed stores each path in repoFiles with itself as content.
func (e *env) seed(paths ...string) {
	e.t.Helper()
	for _, p := range paths {
		want(e.t, "seed "+p, e.put(repoFiles, p, tokAdmin, p), http.StatusCreated)
	}
}

// set changes v for the test.
func set[T any](t *testing.T, v *T, to T) {
	t.Helper()
	old := *v
	*v = to
	t.Cleanup(func() { *v = old })
}

// member is one file of an archive.
type member struct {
	name, body string
	mode       int64
	mod        time.Time
}

// unpack reads an archive of the given kind to its end.
func unpack(t *testing.T, kind string, b []byte) []member {
	t.Helper()
	var out []member
	if kind == archiveZip {
		zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatalf("zip: %v", err)
		}
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(rc) // Checks the CRC.
			if err != nil {
				t.Fatalf("zip %s: %v", f.Name, err)
			}
			_ = rc.Close()
			out = append(out, member{f.Name, string(body), int64(f.Mode()), f.Modified.UTC()})
		}
		return out
	}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("tar: %v", err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("tar %s: %v", h.Name, err)
		}
		if h.Typeflag != tar.TypeReg {
			t.Errorf("%s has type %c", h.Name, h.Typeflag)
		}
		out = append(out, member{h.Name, string(body), h.Mode, h.ModTime.UTC()})
	}
}

func names(ms []member) string {
	var out []string
	for _, m := range ms {
		out = append(out, m.name)
	}
	return strings.Join(out, " ")
}

// served returns the paths of repoFiles's serve events.
func (e *env) served() []string {
	var out []string
	for _, l := range e.audit.Lines(e.t) {
		if l["repo"] == repoFiles && l["action"] == meta.ActionServe {
			out = append(out, fmt.Sprint(l["name"]))
		}
	}
	return out
}

func TestArchive(t *testing.T) {
	e := newEnv(t, false)
	long := "releases/v1/" + strings.Repeat("d", 200) + "/" + strings.Repeat("ü", 60) + ".bin"
	e.seed("releases/v1/b.txt", "releases/v1/a/x.txt", "releases/v2/z.txt", "releases/v10/no.txt", "top.txt", long)
	want(t, "empty file", e.put(repoFiles, "releases/v1/empty", tokWriter, ""), http.StatusCreated)
	for _, kind := range []string{archiveZip, archiveTar} {
		t.Run(kind, func(t *testing.T) {
			before := len(e.served())
			url := "releases/v1/?archive=" + kind
			rec := e.get(repoFiles, url, tokScoped)
			want(t, "GET", rec, http.StatusOK)
			got := unpack(t, kind, rec.Body.Bytes())
			// Path order, below one directory named after the folder.
			wantNames := "v1/a/x.txt v1/b.txt " + strings.TrimPrefix(long, "releases/") + " v1/empty"
			if names(got) != wantNames {
				t.Errorf("members %q, want %q", names(got), wantNames)
			}
			for _, m := range got {
				f, err := e.store.GetHostedFile(t.Context(), repoFiles, "releases/"+m.name)
				if err != nil {
					t.Fatal(err)
				}
				if m.name != "v1/empty" && m.body != f.Path || m.mode != 0o644 || !m.mod.Equal(f.CreatedAt.UTC().Truncate(time.Second)) {
					t.Errorf("member %+v of %+v", m, f)
				}
			}
			h := rec.Header()
			for k, v := range map[string]string{
				"Content-Type":            map[string]string{archiveZip: "application/zip", archiveTar: "application/x-tar"}[kind],
				"Content-Disposition":     "attachment; filename=v1." + kind,
				"Content-Security-Policy": "sandbox; default-src 'none'",
				"X-Content-Type-Options":  "nosniff",
				"Accept-Ranges":           "none",
				"ETag":                    "",
			} {
				if h.Get(k) != v {
					t.Errorf("%s = %q, want %q", k, h.Get(k), v)
				}
			}
			if n := h.Get("Content-Length"); kind == archiveTar && n != strconv.Itoa(rec.Body.Len()) {
				t.Errorf("Content-Length %q, body %d", n, rec.Body.Len())
			}
			// Every file is audited as its own GET is.
			if got := e.served()[before:]; len(got) != 4 || !slices.Contains(got, "releases/v1/a/x.txt") || !slices.Contains(got, "releases/v1/empty") {
				t.Errorf("serve events %q", got)
			}

			// The same archive again, whatever range or validator is sent.
			again := e.get(repoFiles, url, tokReader, "Range", "bytes=0-9", "If-None-Match", "*")
			want(t, "GET with Range", again, http.StatusOK)
			if !bytes.Equal(again.Body.Bytes(), rec.Body.Bytes()) {
				t.Error("two archives of one folder differ")
			}

			before = len(e.served())
			head := e.do(http.MethodHead, repoFiles, url, tokReader, nil)
			want(t, "HEAD", head, http.StatusOK)
			if head.Body.Len() != 0 || head.Header().Get("Content-Length") != h.Get("Content-Length") || head.Header().Get("Content-Type") != h.Get("Content-Type") {
				t.Errorf("HEAD: %d bytes, %v", head.Body.Len(), head.Header())
			}
			if n := len(e.served()); n != before {
				t.Errorf("HEAD audited %d serves", n-before)
			}

			root := e.get(repoFiles, "?archive="+kind, tokReader)
			want(t, "root", root, http.StatusOK)
			if got := unpack(t, kind, root.Body.Bytes()); len(got) != 7 || got[len(got)-1].name != "files/top.txt" {
				t.Errorf("root members %q", names(got))
			}
			want(t, "missing", e.get(repoFiles, "nothing/?archive="+kind, tokReader), http.StatusNotFound)
		})
	}
	if m := e.metrics(); !strings.Contains(m, `stowhouse_blob_bytes_served_total{repo="files"}`) {
		t.Errorf("no served bytes:\n%s", m)
	}
}

// TestArchiveAuthorization: a file the token may not read is never in an
// archive, and never missing from one without a word.
func TestArchiveAuthorization(t *testing.T) {
	e := newEnv(t, false)
	e.seed("other/secret.txt", "releases/v1/x.txt", "zzz.txt")
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		for _, tc := range []struct {
			path, token string
			code        int
		}{
			{"releases/", tokScoped, http.StatusOK},
			{"", tokScoped, http.StatusForbidden},
			{"other/", tokScoped, http.StatusNotFound},
			{"releases/", tokWriteOnly, http.StatusForbidden},
			{"releases/", "", http.StatusUnauthorized},
		} {
			for _, kind := range []string{archiveZip, archiveTar} {
				rec := e.do(method, repoFiles, tc.path+"?archive="+kind, tc.token, nil)
				want(t, method+" "+tc.path+" "+kind, rec, tc.code)
				if tc.code != http.StatusOK && (strings.Contains(rec.Body.String(), "secret") || strings.Contains(rec.Body.String(), "zzz") || rec.Header().Get("Content-Disposition") != "") {
					t.Errorf("%s: answer %v %q", tc.path, rec.Header(), rec.Body.String())
				}
			}
		}
	}
	if got := e.served(); len(got) != 2 || got[0] != "releases/v1/x.txt" {
		t.Errorf("served %q", got)
	}
}

func TestArchiveLimits(t *testing.T) {
	e := newEnv(t, false)
	set(t, &listPage, 2)
	e.seed("d/1", "d/2", "d/3", "e/x")
	refused := func(what, in string) {
		t.Helper()
		for _, m := range []string{http.MethodGet, http.MethodHead} {
			rec := e.do(m, repoFiles, "d/?archive=tar", tokReader, nil)
			want(t, what, rec, http.StatusBadRequest)
			if !strings.Contains(rec.Body.String(), in) || rec.Header().Get("Content-Length") != "" {
				t.Errorf("%s: %v %s", what, rec.Header(), rec.Body.String())
			}
		}
	}
	set(t, &maxArchiveFiles, 3)
	set(t, &maxArchiveBytes, 9)
	want(t, "at both limits", e.get(repoFiles, "d/?archive=tar", tokReader), http.StatusOK)
	maxArchiveFiles = 2
	refused("too many files", "more than 2 files")
	maxArchiveFiles, maxArchiveBytes = 3, 8
	refused("too many bytes", "more than 8 bytes")
	if got := e.served(); len(got) != 3 {
		t.Errorf("served %q", got)
	}
}

// TestArchiveNames: what would not extract as it is stored is refused.
func TestArchiveNames(t *testing.T) {
	e := newEnv(t, false)
	e.seed("both/a", "both/a-b", "both/a/b/c", "C:/x", "1:2/x")
	for path, code := range map[string]int{
		"both/": http.StatusBadRequest, "": http.StatusBadRequest, "both/a/": http.StatusOK,
		"C:/": http.StatusBadRequest, "1:2/": http.StatusOK,
	} {
		want(t, path, e.get(repoFiles, path+"?archive=zip", tokReader), code)
	}
	for _, p := range []string{"d/../../etc/passwd", "/etc/passwd", `d/a\b`, "d//x"} {
		if n, err := archiveNames("d", "d/", []meta.HostedFile{{Path: p}}); err == nil {
			t.Errorf("%q is archived as %q", p, n)
		}
	}
}

// TestArchiveAborts: an archive that cannot be finished never reads as a
// whole one.
func TestArchiveAborts(t *testing.T) {
	e := newEnv(t, false)
	e.seed("d/1", "d/2", "d/3")
	if err := e.blobs.Delete(t.Context(), blob.Sum([]byte("d/2"))); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(e.handlers[repoFiles])
	defer srv.Close()
	get := func(path string) (status int, body []byte, err error) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+format.MountPath(repoFiles)+path, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tokReader)
		resp, err := srv.Client().Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		body, err = io.ReadAll(resp.Body)
		return resp.StatusCode, body, err
	}
	for _, kind := range []string{archiveZip, archiveTar} {
		if _, b, err := get("d/?archive=" + kind); err == nil {
			t.Errorf("%s without the content of d/2 reads to its end, %d bytes", kind, len(b))
		}
	}
	for _, p := range e.served() {
		if p != "d/1" {
			t.Errorf("%s audited as served", p)
		}
	}
	// The first file's blob shows before there is an answer.
	if err := e.blobs.Delete(t.Context(), blob.Sum([]byte("d/1"))); err != nil {
		t.Fatal(err)
	}
	if code, b, err := get("d/?archive=tar"); err != nil || code != http.StatusInternalServerError {
		t.Errorf("no first blob: %d %q %v", code, b, err)
	}

	// A blob of another length than the file's fails as well.
	h, err := New(e.cfg.Repositories[0], e.deps)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
	for _, body := range []string{"four", "sixsix"} {
		f := meta.HostedFile{Path: "d/f", Digest: blob.Sum(nil), Size: 5}
		if err := h.archiveFile(r, newZipArchive(io.Discard), "d/f", f, io.NopCloser(strings.NewReader(body))); err == nil {
			t.Errorf("a blob of %d bytes passes for a file of 5", len(body))
		}
	}
}

func TestRecursiveListing(t *testing.T) {
	e := newEnv(t, false)
	all := []string{"a.txt", "other/secret.txt", "releases/notes.md", "releases/v1/x.tgz", "releases/v1/y.tgz", "releases/v2/z.tgz", "z.txt"}
	e.seed(all...)
	set(t, &listPage, 2)
	rec := e.get(repoFiles, "releases/?recursive=1", tokScoped)
	want(t, "listing", rec, http.StatusOK)
	paths, l := listed(t, rec)
	if strings.Join(paths, " ") != strings.Join(all[2:6], " ") || l.Path != "releases/" || l.Truncated || l.NextAfter != "" {
		t.Errorf("listing %+v", l)
	}
	if en := l.Entries[1]; en.Name != "v1/x.tgz" || en.Size == nil || en.SHA256 == "" || en.Dir {
		t.Errorf("entry %+v", en)
	}

	// Pages, each token's own.
	for token, wantPaths := range map[string][]string{tokReader: all, tokScoped: all[2:6]} {
		for limit := 1; limit <= 4; limit++ {
			var got []string
			after := ""
			for {
				rec := e.get(repoFiles, fmt.Sprintf("?recursive=1&limit=%d&after=%s", limit, after), token)
				want(t, "page", rec, http.StatusOK)
				paths, l := listed(t, rec)
				if len(paths) > limit || l.Truncated != (l.NextAfter != "") {
					t.Fatalf("limit %d: page %+v", limit, l)
				}
				got = append(got, paths...)
				if after = l.NextAfter; after == "" {
					break
				}
			}
			if !slices.Equal(got, wantPaths) {
				t.Errorf("limit %d: %q, want %q", limit, got, wantPaths)
			}
		}
	}

	want(t, "nothing readable", e.get(repoFiles, "other/?recursive=1", tokScoped), http.StatusNotFound)
	want(t, "missing", e.get(repoFiles, "nothing/?recursive=1", tokReader), http.StatusNotFound)
	want(t, "write-only", e.get(repoFiles, "?recursive=1", tokWriteOnly), http.StatusForbidden)
	want(t, "HEAD", e.do(http.MethodHead, repoFiles, "?recursive=1", tokReader, nil), http.StatusOK)

	// Past the scan limit with only unreadable files ahead: truncated, and
	// no path of theirs is told.
	set(t, &maxListScan, 2)
	rec = e.get(repoFiles, "?recursive=1", tokScoped)
	want(t, "scan limit", rec, http.StatusOK)
	if paths, l := listed(t, rec); len(paths) != 0 || !l.Truncated || l.NextAfter != "" || strings.Contains(rec.Body.String(), "secret") {
		t.Errorf("scan limit: %s", rec.Body.String())
	}
}

func TestRecursiveListingDefaultLimit(t *testing.T) {
	e := newEnv(t, false)
	for i := range maxRecursivePage + 1 {
		want(t, "seed", e.put(repoFiles, fmt.Sprintf("d/%05d", i), tokWriter, ""), http.StatusCreated)
	}
	paths, l := listed(t, e.get(repoFiles, "?recursive=1", tokReader))
	if len(paths) != maxRecursivePage || !l.Truncated || l.NextAfter != paths[len(paths)-1] {
		t.Errorf("%d entries, truncated %v, next %q", len(paths), l.Truncated, l.NextAfter)
	}
}

func TestFolderParameters(t *testing.T) {
	e := newEnv(t, false)
	e.seed("d/x", "d/y")
	for _, tc := range []struct {
		method, path string
		code         int
	}{
		{http.MethodGet, "d/?archive=rar", 400},
		{http.MethodGet, "d/?archive=", 400},
		{http.MethodGet, "d/?archive=ZIP", 400},
		{http.MethodGet, "d/?archive=zip&archive=tar", 400},
		{http.MethodGet, "d/?archive=zip&recursive=1", 400},
		{http.MethodGet, "d/?archive=zip&limit=1", 400},
		{http.MethodGet, "d/?recursive=true", 400},
		{http.MethodGet, "d/?recursive=0", 400},
		{http.MethodGet, "d/?recursive", 400},
		{http.MethodGet, "d/?recursive=1&limit=0", 400},
		{http.MethodGet, "d/?recursive=1&limit=1001", 400},
		{http.MethodGet, "d/?recursive=1&limit=x", 400},
		{http.MethodGet, "d/?recursive=1&after=a", 400},
		{http.MethodGet, "d/?recursive=1&after=d/%00", 400},
		{http.MethodGet, "d/?recursive=1;", 400},
		{http.MethodGet, "d/x?recursive=1", 400},
		{http.MethodGet, "d/x?archive=zip", 400},
		{http.MethodHead, "d/?recursive=yes", 400},
		{http.MethodPut, "d/z?recursive=1", 400},
		{http.MethodPut, "d/?recursive=1", 400},
		{http.MethodDelete, "d/", 400},
		{http.MethodDelete, "d/?recursive=0", 400},
		{http.MethodDelete, "d/?recursive=true", 400},
		{http.MethodDelete, "d/?recursive=1&limit=1", 400},
		{http.MethodDelete, "d/?archive=zip", 400},
		{http.MethodDelete, "d?recursive=1", 400},
		{http.MethodDelete, "d/x?recursive=1", 400},
		{http.MethodDelete, "d/?recursive=1&dry_run=1", 400},
		{http.MethodDelete, "d/?recursive=1&older_than=30d", 400},
		{http.MethodGet, "d/?archive=zip&x", 400},
		{http.MethodGet, "d/?recursive=1&Limit=1", 400},
		// Any other query means what it did.
		{http.MethodGet, "d/?x=1&limit=1&after=zz", 200},
		{http.MethodGet, "d/x?x=1;y", 200},
	} {
		want(t, tc.method+" "+tc.path, e.do(tc.method, repoFiles, tc.path, tokAdmin, nil), tc.code)
	}
	if paths, _ := listed(t, e.get(repoFiles, "?recursive=1", tokReader)); strings.Join(paths, " ") != "d/x d/y" {
		t.Errorf("files left: %q", paths)
	}
}

func TestDeleteFolder(t *testing.T) {
	e := newEnv(t, false)
	set(t, &listPage, 2)
	e.seed("other/o.txt", "releases/v1/a", "releases/v1/b/c", "releases/v1/d", "releases/v10/x", "releases/v1.txt")
	left := func() string {
		t.Helper()
		paths, _ := listed(t, e.get(repoFiles, "?recursive=1", tokReader))
		return strings.Join(paths, " ")
	}
	before := left()

	want(t, "write scope", e.do(http.MethodDelete, repoFiles, "releases/v1/?recursive=1", tokWriter, nil), http.StatusForbidden)
	want(t, "anonymous", e.do(http.MethodDelete, repoFiles, "releases/v1/?recursive=1", "", nil), http.StatusUnauthorized)
	want(t, "unseen folder", e.do(http.MethodDelete, repoFiles, "other/?recursive=1", tokScoped, nil), http.StatusNotFound)
	want(t, "missing folder", e.do(http.MethodDelete, repoFiles, "nothing/?recursive=1", tokDeleter, nil), http.StatusNotFound)
	for _, tok := range []string{tokAdmin, tokDeleter} {
		rec := e.do(http.MethodDelete, repoFiles, "?recursive=1", tok, nil)
		want(t, "root", rec, http.StatusBadRequest)
		if !strings.Contains(rec.Body.String(), "root") {
			t.Errorf("root: %s", rec.Body.String())
		}
	}
	set(t, &maxDeleteFiles, 2)
	rec := e.do(http.MethodDelete, repoFiles, "releases/v1/?recursive=1", tokDeleter, nil)
	want(t, "over the limit", rec, http.StatusBadRequest)
	if !strings.Contains(rec.Body.String(), "more than 2 files") {
		t.Errorf("limit: %s", rec.Body.String())
	}
	if got := left(); got != before {
		t.Fatalf("refused deletions left %q of %q", got, before)
	}

	maxDeleteFiles = 3
	want(t, "DELETE", e.do(http.MethodDelete, repoFiles, "releases/v1/?recursive=1", tokScoped, nil), http.StatusNoContent)
	if got := left(); got != "other/o.txt releases/v1.txt releases/v10/x" {
		t.Errorf("left %q", got)
	}
	var deleted []string
	for _, a := range e.auditActions(repoFiles) {
		if p, ok := strings.CutPrefix(a, meta.ActionHostedDelete+" "); ok {
			deleted = append(deleted, p)
		}
	}
	if strings.Join(deleted, " ") != "releases/v1/a releases/v1/b/c releases/v1/d" {
		t.Errorf("delete events %q", deleted)
	}
	want(t, "again", e.do(http.MethodDelete, repoFiles, "releases/v1/?recursive=1", tokScoped, nil), http.StatusNotFound)

	// A read-only repository deletes nothing.
	want(t, "read-only", e.do(http.MethodDelete, repoFrozen, "releases/v1/?recursive=1", tokDeleter, nil), http.StatusMethodNotAllowed)
}

// TestDeleteFolderMixed: a folder with a file the token may read but not
// delete, or neither beside ones it may, is not deleted in part.
func TestDeleteFolderMixed(t *testing.T) {
	e := newEnv(t, true) // Anonymous reads: every file is readable.
	e.seed("other/x", "releases/v1/a")
	want(t, "readable only", e.do(http.MethodDelete, repoFiles, "other/?recursive=1", tokScoped, nil), http.StatusForbidden)
	if n := len(e.auditActions(repoFiles)); n != 3 {
		t.Errorf("audit events %q", e.auditActions(repoFiles))
	}
	rec := e.do(http.MethodDelete, repoFiles, "other/?recursive=1", "", nil)
	want(t, "anonymous", rec, http.StatusUnauthorized)
	if one := e.do(http.MethodDelete, repoFiles, "other/x", "", nil); rec.Header().Get("WWW-Authenticate") == "" || rec.Header().Get("WWW-Authenticate") != one.Header().Get("WWW-Authenticate") {
		t.Errorf("challenge %q, of a file %q", rec.Header().Get("WWW-Authenticate"), one.Header().Get("WWW-Authenticate"))
	}
	want(t, "GET", e.get(repoFiles, "other/x", tokReader), http.StatusOK)
}

// deleteStore runs hook before each file's deletion.
type deleteStore struct {
	meta.Hosted
	hook func(path string) error
}

func (s *deleteStore) DeleteHostedFile(ctx context.Context, repo, path string) (meta.HostedFile, error) {
	if err := s.hook(path); err != nil {
		return meta.HostedFile{}, err
	}
	return s.Hosted.DeleteHostedFile(ctx, repo, path)
}

func TestDeleteFolderStops(t *testing.T) {
	e := newEnv(t, false)
	e.seed("d/1", "d/2", "d/3", "d/4")
	h := e.handlers[repoFiles]
	hooked := func(ctx context.Context, hook func(string) error) *httptest.ResponseRecorder {
		t.Helper()
		e.handlers[repoFiles] = e.authn.WritableMiddleware(repoFiles, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			g, err := New(e.cfg.Repositories[0], e.deps)
			if err != nil {
				t.Error(err)
				return
			}
			g.deps.Hosted = &deleteStore{Hosted: e.store, hook: hook}
			g.ServeHTTP(w, r)
		}))
		defer func() { e.handlers[repoFiles] = h }()
		req := httptest.NewRequestWithContext(ctx, http.MethodDelete, format.MountPath(repoFiles)+"d/?recursive=1", http.NoBody)
		req.Header.Set("Authorization", "Bearer "+tokDeleter)
		rec := httptest.NewRecorder()
		e.handlers[repoFiles].ServeHTTP(rec, req)
		return rec
	}
	left := func() string {
		t.Helper()
		paths, _ := listed(t, e.get(repoFiles, "?recursive=1", tokReader))
		return strings.Join(paths, " ")
	}

	rec := hooked(t.Context(), func(p string) error {
		if p == "d/2" {
			return errors.New("database down")
		}
		return nil
	})
	want(t, "a failing store", rec, http.StatusInternalServerError)
	if b := rec.Body.String(); !strings.Contains(b, "after deleting 1 of the 4 files of d/") || strings.Contains(b, "database") {
		t.Errorf("failure: %s", b)
	}
	if got := left(); got != "d/2 d/3 d/4" {
		t.Fatalf("left %q", got)
	}

	// The client goes away during a deletion: that file's is finished and
	// audited, and the next is not begun.
	ctx, cancel := context.WithCancel(t.Context())
	rec = hooked(ctx, func(string) error { cancel(); return nil })
	want(t, "a cancelled request", rec, http.StatusServiceUnavailable)
	if got := left(); got != "d/3 d/4" {
		t.Fatalf("left %q", got)
	}
	if got := e.auditActions(repoFiles); got[len(got)-1] != "hosted_delete d/2" {
		t.Errorf("audit events %q", got)
	}

	// Someone else deletes a file meanwhile: that is what was asked for.
	rec = hooked(t.Context(), func(p string) error {
		if p == "d/3" {
			_, err := e.store.DeleteHostedFile(t.Context(), repoFiles, p)
			return err
		}
		return nil
	})
	want(t, "a file that is gone", rec, http.StatusNoContent)
	want(t, "all deleted", e.get(repoFiles, "d/", tokReader), http.StatusNotFound)
}

func TestGroupFolders(t *testing.T) {
	e := newGroupEnv(t)
	for _, p := range []string{"/d/1", "/d/3", "/d/5", "/releases/a"} {
		e.put("a", p, "a")
	}
	for _, p := range []string{"/d/2", "/d/3", "/d/4", "/x/only-b"} {
		e.put("b", p, "from b")
	}
	for limit := 1; limit <= 9; limit++ {
		var got []string
		for after := ""; ; {
			rec := e.do(http.MethodGet, "all", fmt.Sprintf("/?recursive=1&limit=%d&after=%s", limit, after), tokGroupReader, "")
			want(t, "page", rec, http.StatusOK)
			page := groupListed(t, rec)
			_, l := listed(t, rec)
			if len(page) > limit || l.Truncated != (l.NextAfter != "") {
				t.Fatalf("limit %d: %+v", limit, l)
			}
			for _, en := range l.Entries {
				if en.Path == "d/3" && *en.Size != 1 {
					t.Error("d/3 is not the first member's")
				}
			}
			got = append(got, page...)
			if after = l.NextAfter; after == "" {
				break
			}
		}
		if s := strings.Join(got, " "); s != "d/1 d/2 d/3 d/4 d/5 releases/a x/only-b" {
			t.Errorf("limit %d: %q", limit, s)
		}
	}
	if got := groupListed(t, e.do(http.MethodGet, "all", "/?recursive=1", tokGroupScoped, "")); strings.Join(got, " ") != "releases/a" {
		t.Errorf("scoped: %q", got)
	}
	for _, tc := range []struct {
		method, repo, path, token string
		code                      int
	}{
		{http.MethodGet, "all", "/d/?archive=zip", tokGroupReader, 400},
		{http.MethodHead, "all", "/d/?archive=tar", tokGroupReader, 400},
		{http.MethodGet, "all", "/d/?recursive=2", tokGroupReader, 400},
		{http.MethodGet, "all", "/d/1?recursive=1", tokGroupReader, 400},
		{http.MethodGet, "all", "/none/?recursive=1", tokGroupReader, 404},
		{http.MethodDelete, "all", "/d/", tokPublisher, 400},
		{http.MethodDelete, "all", "/?recursive=1", tokPublisher, 400},
		{http.MethodDelete, "all", "/d/?recursive=1", tokGroupWriter, 403},
		{http.MethodDelete, "ro", "/x/?recursive=1", tokAdmin, 405},
		// Only the writable member's files go.
		{http.MethodDelete, "all", "/x/?recursive=1", tokPublisher, 404},
		{http.MethodDelete, "all", "/d/?recursive=1", tokPublisher, 204},
	} {
		want(t, tc.method+" "+tc.path, e.do(tc.method, tc.repo, tc.path, tc.token, ""), tc.code)
	}
	if got := groupListed(t, e.do(http.MethodGet, "all", "/d/?recursive=1", tokGroupReader, "")); strings.Join(got, " ") != "d/2 d/3 d/4" {
		t.Errorf("after the deletion: %q", got)
	}
}
