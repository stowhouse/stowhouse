package blob

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// putBlobs stores n distinct blobs and returns their digests in ascending
// order.
func putBlobs(t *testing.T, s Store, n int) []Digest {
	t.Helper()
	ds := make([]Digest, 0, n)
	for i := range n {
		info, err := s.Put(context.Background(), strings.NewReader(fmt.Sprintf("blob %d", i)), Digest{})
		if err != nil {
			t.Fatalf("Put %d: %v", i, err)
		}
		ds = append(ds, info.Digest)
	}
	slices.SortFunc(ds, func(a, b Digest) int { return bytes.Compare(a[:], b[:]) })
	return ds
}

// listAll pages through l with limit and returns every digest, checking
// each page is strictly ascending, continues the last and is no longer
// than limit.
func listAll(t *testing.T, l Lister, limit int) []Digest {
	t.Helper()
	var all []Digest
	var after Digest
	for pages := 0; ; pages++ {
		if pages > 1000 {
			t.Fatal("List never ended")
		}
		infos, err := l.List(context.Background(), after, limit)
		if err != nil {
			t.Fatalf("List(%s, %d): %v", after, limit, err)
		}
		if len(infos) > limit {
			t.Fatalf("List returned %d entries, limit %d", len(infos), limit)
		}
		if len(infos) == 0 {
			return all
		}
		for _, info := range infos {
			if bytes.Compare(info.Digest[:], after[:]) <= 0 {
				t.Fatalf("List returned %s after %s", info.Digest, after)
			}
			if info.ModTime.IsZero() {
				t.Errorf("List entry %s has no ModTime", info.Digest)
			}
			after = info.Digest
			all = append(all, info.Digest)
		}
	}
}

// listFactory builds a Lister holding exactly the blobs stored through the
// returned Store.
type listFactory func(t *testing.T) (Store, Lister)

func listBackends() map[string]listFactory {
	return map[string]listFactory{
		"fs": func(t *testing.T) (Store, Lister) { s := newTestFS(t); return s, s },
		"s3": func(t *testing.T) (Store, Lister) {
			s, _ := newTestS3(t, false, func(o *S3Options) { o.Prefix = "prod/" })
			return s, s
		},
		"azure": func(t *testing.T) (Store, Lister) {
			s, _ := newTestAzure(t, func(o *AzureOptions) { o.Prefix = "prod/" })
			return s, s
		},
		"gcs": func(t *testing.T) (Store, Lister) {
			s, _ := newTestGCS(t, func(o *GCSOptions) { o.Prefix = "prod/" })
			return s, s
		},
	}
}

func testListOrderAndPaging(t *testing.T, newLister listFactory) {
	st, l := newLister(t)
	if got := listAll(t, l, 5); len(got) != 0 {
		t.Fatalf("empty store listed %v", got)
	}
	want := putBlobs(t, st, 23)
	for _, limit := range []int{1, 2, 7, 23, MaxListLimit} {
		if got := listAll(t, l, limit); !slices.Equal(got, want) {
			t.Errorf("limit %d: listed %v, want %v", limit, got, want)
		}
	}
	infos, err := l.List(context.Background(), Digest{}, MaxListLimit)
	if err != nil {
		t.Fatal(err)
	}
	for _, info := range infos {
		st, err := st.Stat(context.Background(), info.Digest)
		if err != nil || st.Size != info.Size || st.Size == 0 {
			t.Errorf("listed %+v, Stat %+v, %v", info, st, err)
		}
	}
}

func testListAfterAndLimit(t *testing.T, newLister listFactory) {
	st, l := newLister(t)
	ds := putBlobs(t, st, 10)
	between := ds[4]
	between[len(between)-1]++ // Sorts after ds[4]; is not stored.
	if between == ds[5] {
		t.Fatal("test digest collides")
	}
	var maxDigest Digest
	for i := range maxDigest {
		maxDigest[i] = 0xff
	}
	tests := []struct {
		name  string
		after Digest
		limit int
		want  []Digest
	}{
		{"from the start", Digest{}, 3, ds[:3]},
		{"limit one", Digest{}, 1, ds[:1]},
		{"after a stored digest", ds[4], 3, ds[5:8]},
		{"after an absent digest", between, 2, ds[5:7]},
		{"limit past the end", ds[6], MaxListLimit, ds[7:]},
		{"after the last", ds[9], 5, nil},
		{"after everything", maxDigest, 5, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			infos, err := l.List(context.Background(), tt.after, tt.limit)
			if err != nil {
				t.Fatal(err)
			}
			got := make([]Digest, 0, len(infos))
			for _, info := range infos {
				got = append(got, info.Digest)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("List = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFSListOrderAndPaging(t *testing.T) {
	testListOrderAndPaging(t, listBackends()["fs"])
}

func TestS3ListOrderAndPaging(t *testing.T) {
	testListOrderAndPaging(t, listBackends()["s3"])
}

func TestFSListAfterAndLimit(t *testing.T) {
	testListAfterAndLimit(t, listBackends()["fs"])
}

func TestS3ListAfterAndLimit(t *testing.T) {
	testListAfterAndLimit(t, listBackends()["s3"])
}

func TestListInvalidLimit(t *testing.T) {
	for name, newLister := range listBackends() {
		t.Run(name, func(t *testing.T) {
			_, l := newLister(t)
			for _, limit := range []int{0, -1, MaxListLimit + 1} {
				if _, err := l.List(context.Background(), Digest{}, limit); !errors.Is(err, ErrInvalidLimit) {
					t.Errorf("List limit %d: error = %v, want ErrInvalidLimit", limit, err)
				}
			}
		})
	}
}

func TestFSListSkipsJunk(t *testing.T) {
	dir := t.TempDir()
	s, err := NewFS(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	want := putBlobs(t, s, 3)
	if err := s.WriteMarker(context.Background(), []byte("owner")); err != nil {
		t.Fatal(err)
	}
	h := want[0].Hex()
	other := Sum([]byte("not stored")).Hex()
	write := func(rel string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("junk"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	wrongShard := "ff"
	if other[:2] == wrongShard {
		wrongShard = "fe"
	}
	upper := Sum([]byte("not stored, upper")).Hex() // its own name: a case-insensitive filesystem
	write("sha256/" + upper[:2] + "/" + strings.ToUpper(upper))
	write("sha256/" + wrongShard + "/" + other)                              // wrong shard
	write("sha256/" + other[:2] + "/" + other[:63])                          // too short
	write("sha256/" + other[:2] + "/" + other + "0")                         // too long
	write("sha256/" + other[:2] + "/" + other + ".tmp")                      // suffix
	write("sha256/00/" + strings.Repeat("0", 64))                            // the zero digest
	write("sha256/" + other[:2] + "x/" + other)                              // long shard
	write("sha256/" + other)                                                 // no shard
	write("sha256/zz/" + strings.Replace(other, other[:2], "zz", 1))         // non-hex shard
	write("tmp/" + other)                                                    // temp file
	write("sha256/" + other[:2] + "/" + other[:2] + strings.Repeat("g", 62)) // non-hex
	if err := os.MkdirAll(filepath.Join(dir, "sha256", other[:2], other), 0o750); err != nil {
		t.Fatal(err) // a directory with a blob's name
	}
	link := filepath.Join(dir, "sha256", h[:2], strings.Replace(other, other[:2], h[:2], 1))
	if err := os.Symlink(filepath.Join(dir, "sha256", h[:2], h), link); err != nil {
		t.Fatal(err) // a symlink with a blob's name
	}
	if got := listAll(t, s, 2); !slices.Equal(got, want) {
		t.Errorf("listed %v, want %v", got, want)
	}
}

func TestFSListErrors(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permissions do not apply to root")
	}
	dir := t.TempDir()
	s, err := NewFS(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ds := putBlobs(t, s, 1)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.List(ctx, Digest{}, 10); !errors.Is(err, context.Canceled) {
		t.Errorf("List with a cancelled context = %v", err)
	}

	shard := filepath.Join(dir, "sha256", ds[0].Hex()[:2])
	chmod := func(p string, mode os.FileMode) {
		t.Helper()
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	chmod(shard, 0)
	t.Cleanup(func() { _ = os.Chmod(shard, 0o750) }) //nolint:gosec // A directory.
	if _, err := s.List(context.Background(), Digest{}, 10); err == nil {
		t.Error("List of an unreadable shard succeeded")
	}
	chmod(shard, 0o750)

	top := filepath.Join(dir, "sha256")
	chmod(top, 0)
	t.Cleanup(func() { _ = os.Chmod(top, 0o750) }) //nolint:gosec // A directory.
	if _, err := s.List(context.Background(), Digest{}, 10); err == nil {
		t.Error("List of an unreadable sha256 directory succeeded")
	}
}

// junkKeys are S3 keys under the blob prefix that are not blobs; prefix is
// the store's prefix and h a real blob's hex digest.
func junkKeys(prefix, h string) []string {
	return []string{
		prefix + "sha256/00/aaaa",                             // sorts first, too short
		prefix + "sha256/00/" + strings.Repeat("0", 64),       // the zero digest
		prefix + "sha256/" + h[:2] + "/" + strings.ToUpper(h), // uppercase
		prefix + "sha256/" + h[:2] + "/" + h + "/x",           // nested
		prefix + "sha256/" + h[:2] + "/" + h + "0",            // too long
		prefix + "sha256/" + h,                                // no shard
		prefix + "sha256/" + h[:2] + "x/" + h,                 // long shard
		prefix + "sha256/zz/" + strings.Repeat("a", 64),       // shard mismatch
		prefix + "sha256/" + h[:2] + "/" + h[:2] + strings.Repeat("g", 62),
	}
}

func TestS3ListSkipsJunk(t *testing.T) {
	s, f := newTestS3(t, true, func(o *S3Options) { o.Prefix = "prod/" })
	want := putBlobs(t, s, 4)
	if err := s.WriteMarker(context.Background(), []byte("owner")); err != nil {
		t.Fatal(err)
	}
	h := Sum([]byte("not stored")).Hex()
	for _, k := range junkKeys("prod/", h) {
		f.setObject(k, []byte("junk"))
	}
	// Blobs outside the prefix belong to someone else.
	f.setObject("sha256/"+h[:2]+"/"+h, []byte("other"))
	f.setObject("prod2/sha256/"+h[:2]+"/"+h, []byte("other"))
	for _, limit := range []int{1, 3, MaxListLimit} {
		if got := listAll(t, s, limit); !slices.Equal(got, want) {
			t.Errorf("limit %d: listed %v, want %v", limit, got, want)
		}
	}
}

func TestS3ListContinuation(t *testing.T) {
	s, f := newTestS3(t, true, nil)
	want := putBlobs(t, s, 3)
	// Enough junk sorting first that the first pages hold no blob at all.
	for i := range 7 {
		f.setObject(fmt.Sprintf("sha256/00/junk%d", i), []byte("junk"))
	}
	start := len(f.log())
	infos, err := s.List(context.Background(), Digest{}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(infos) != 2 || infos[0].Digest != want[0] || infos[1].Digest != want[1] {
		t.Fatalf("List = %+v, want %v", infos, want[:2])
	}
	reqs := f.log()[start:]
	if len(reqs) < 4 {
		t.Fatalf("requests %q: junk did not force continuation", reqs)
	}
	for i, r := range reqs {
		if !strings.HasPrefix(r, "GET ?") || !strings.Contains(r, "list-type=2") || !strings.Contains(r, "prefix=sha256%2F") {
			t.Errorf("request %q is not a ListObjectsV2 of the blob prefix", r)
		}
		if strings.Contains(r, "start-after") {
			t.Errorf("request %q sends start-after with the zero digest", r)
		}
		if got := strings.Contains(r, "continuation-token="); got != (i > 0) {
			t.Errorf("request %d %q: continuation token present = %v", i, r, got)
		}
	}
	if !strings.Contains(reqs[0], "max-keys=2") {
		t.Errorf("first request %q does not ask for limit keys", reqs[0])
	}

	start = len(f.log())
	infos, err = s.List(context.Background(), want[1], 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(infos) != 1 || infos[0].Digest != want[2] {
		t.Fatalf("List after %s = %+v", want[1], infos)
	}
	reqs = f.log()[start:]
	if len(reqs) != 1 || !strings.Contains(reqs[0], "start-after="+uriEncode(s.key(want[1]), true)) {
		t.Errorf("requests %q do not start after %s", reqs, s.key(want[1]))
	}
}

func TestS3ListErrors(t *testing.T) {
	isList := func(r *http.Request) bool { return r.URL.Query().Get("list-type") == "2" }
	tests := []struct {
		name   string
		answer func(w http.ResponseWriter, r *http.Request)
		check  func(t *testing.T, err error)
	}{
		{
			name: "access denied",
			answer: func(w http.ResponseWriter, _ *http.Request) {
				status(http.StatusForbidden, "AccessDenied")(w)
			},
			check: func(t *testing.T, err error) {
				var s3err *S3Error
				if !errors.As(err, &s3err) || s3err.Code != "AccessDenied" || s3err.Op != opListObjects {
					t.Errorf("error = %v, want an AccessDenied S3Error", err)
				}
			},
		},
		{
			name: "not XML",
			answer: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, "<html>proxy</html>")
			},
		},
		{
			name: "bad size",
			answer: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `<ListBucketResult><Contents><Key>k</Key><Size>big</Size></Contents></ListBucketResult>`)
			},
		},
		{
			name: "truncated without a token",
			answer: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>`)
			},
		},
		{
			name: "the same token again",
			answer: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>t</NextContinuationToken></ListBucketResult>`)
			},
		},
		{
			name: "body too large",
			answer: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, "<ListBucketResult>")
				_, _ = w.Write(bytes.Repeat([]byte(" "), maxS3ListXML))
				_, _ = io.WriteString(w, "</ListBucketResult>")
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, f := newTestS3(t, true, nil)
			f.intercept = func(w http.ResponseWriter, r *http.Request, _ string) bool {
				if !isList(r) {
					return false
				}
				tt.answer(w, r)
				return true
			}
			infos, err := s.List(context.Background(), Digest{}, 10)
			if err == nil {
				t.Fatalf("List = %+v, want an error", infos)
			}
			if !strings.HasPrefix(err.Error(), "blob: list: ") {
				t.Errorf("error %q lacks the operation", err)
			}
			if tt.check != nil {
				tt.check(t, err)
			}
		})
	}
}

func TestParseListObjects(t *testing.T) {
	h := Sum([]byte("x")).Hex()
	body := `<ListBucketResult><IsTruncated>false</IsTruncated>` +
		`<Contents><Key>p/sha256/` + h[:2] + `/` + h + `</Key><Size>3</Size><LastModified>2026-11-20T08:30:00.000Z</LastModified></Contents>` +
		`<Contents><Key>p/sha256/` + h[:2] + `/` + h + `</Key><Size>3</Size><LastModified>yesterday</LastModified></Contents>` +
		`<Contents><Key>p/sha256/` + h[:2] + `/` + h + `</Key><Size>-1</Size></Contents>` +
		`</ListBucketResult>`
	page, err := parseListObjects("p/", []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(page.entries) != 2 || page.truncated || page.token != "" {
		t.Fatalf("page = %+v", page)
	}
	if !page.entries[0].info.ModTime.Equal(fakeModTime) {
		t.Errorf("ModTime = %v, want %v", page.entries[0].info.ModTime, fakeModTime)
	}
	if !page.entries[1].info.ModTime.IsZero() {
		t.Errorf("unparseable LastModified gave %v", page.entries[1].info.ModTime)
	}
}

// recordingPinner pins every digest with the next id and records what was
// visible in the store when it was called.
type recordingPinner struct {
	mu      sync.Mutex
	force   bool
	err     error
	visible func(Digest) bool
	pinned  []Digest
	sawBlob []bool
}

func (p *recordingPinner) PinBlob(_ context.Context, d Digest) (PinID, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pinned = append(p.pinned, d)
	if p.visible != nil {
		p.sawBlob = append(p.sawBlob, p.visible(d))
	}
	if p.err != nil {
		return 0, false, p.err
	}
	return PinID(100 + len(p.pinned)), p.force, nil
}

func TestFSPutPins(t *testing.T) {
	dir := t.TempDir()
	s, err := NewFS(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if info, err := s.Put(context.Background(), strings.NewReader("unpinned"), Digest{}); err != nil || info.Pin != 0 {
		t.Fatalf("Put without a pinner = %+v, %v", info, err)
	}
	p := &recordingPinner{visible: func(d Digest) bool {
		_, err := os.Stat(filepath.Join(dir, filepath.FromSlash(blobPath(d))))
		return err == nil
	}}
	var setter PinnerSetter = s
	setter.SetPinner(p)
	for i, force := range []bool{false, true} {
		p.force = force
		info, err := s.Put(context.Background(), strings.NewReader("pinned"), Sum([]byte("pinned")))
		if err != nil {
			t.Fatal(err)
		}
		if info.Pin != PinID(101+i) {
			t.Errorf("Pin = %d, want %d", info.Pin, 101+i)
		}
		if got, err := s.Stat(context.Background(), info.Digest); err != nil || got.Size != 6 {
			t.Errorf("Stat after pinned Put = %+v, %v", got, err)
		}
	}
	if len(p.pinned) != 2 || p.pinned[0] != Sum([]byte("pinned")) {
		t.Errorf("pinned %v", p.pinned)
	}
	if p.sawBlob[0] {
		t.Error("the blob was visible before it was pinned")
	}
	assertNoTemp(t, dir)
}

func TestS3PutPins(t *testing.T) {
	s, f := newTestS3(t, true, nil)
	if info, err := s.Put(context.Background(), strings.NewReader("unpinned"), Digest{}); err != nil || info.Pin != 0 {
		t.Fatalf("Put without a pinner = %+v, %v", info, err)
	}
	d := Sum([]byte("pinned"))
	key := s.key(d)
	sentBefore := func(Digest) bool {
		for _, r := range f.log() {
			if strings.Contains(r, key) {
				return true
			}
		}
		return false
	}
	p := &recordingPinner{visible: sentBefore}
	var setter PinnerSetter = s
	setter.SetPinner(p)
	info, err := s.Put(context.Background(), strings.NewReader("pinned"), d)
	if err != nil {
		t.Fatal(err)
	}
	if info.Pin != 101 {
		t.Errorf("Pin = %d, want 101", info.Pin)
	}
	if got, ok := f.object(key); !ok || string(got) != "pinned" {
		t.Errorf("object = %q, %v", got, ok)
	}
	if p.sawBlob[0] {
		t.Error("a request for the key was sent before the pin")
	}
	// Already stored, not forced: the pin is still taken and returned.
	info, err = s.Put(context.Background(), strings.NewReader("pinned"), d)
	if err != nil || info.Pin != 102 {
		t.Errorf("second Put = %+v, %v", info, err)
	}
	if n := f.countRequests("PUT " + key); n != 1 {
		t.Errorf("PutObject sent %d times, want 1", n)
	}
}

func TestS3PutForceSkipsExists(t *testing.T) {
	s, f := newTestS3(t, true, nil)
	ctx := context.Background()
	info, err := s.Put(ctx, strings.NewReader("ghost"), Digest{})
	if err != nil {
		t.Fatal(err)
	}
	key := s.key(info.Digest)
	f.deleteObject(key)
	f.setHeadLies(true)

	// Without force, a lying HEAD makes Put skip the upload.
	if _, err := s.Put(ctx, strings.NewReader("ghost"), Digest{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.object(key); ok {
		t.Fatal("the fake's HEAD did not lie")
	}

	p := &recordingPinner{force: true}
	s.SetPinner(p)
	heads := f.countRequests("HEAD")
	got, err := s.Put(ctx, strings.NewReader("ghost"), Digest{})
	if err != nil {
		t.Fatal(err)
	}
	if b, ok := f.object(key); !ok || string(b) != "ghost" {
		t.Errorf("forced Put did not upload: %q, %v", b, ok)
	}
	if n := f.countRequests("HEAD"); n != heads {
		t.Errorf("forced Put sent %d HEADs", n-heads)
	}
	if got.Pin != 101 {
		t.Errorf("Pin = %d", got.Pin)
	}
}

func TestPutPinErrorStoresNothing(t *testing.T) {
	pinErr := errors.New("pin refused")
	t.Run("fs", func(t *testing.T) {
		dir := t.TempDir()
		s, err := NewFS(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		s.SetPinner(&recordingPinner{err: pinErr})
		if _, err := s.Put(context.Background(), strings.NewReader("refused"), Digest{}); !errors.Is(err, pinErr) {
			t.Fatalf("Put error = %v, want the pin error", err)
		}
		if ok, err := s.Exists(context.Background(), Sum([]byte("refused"))); ok || err != nil {
			t.Errorf("Exists after a refused pin = %v, %v", ok, err)
		}
		assertNoTemp(t, dir)
	})
	t.Run("s3", func(t *testing.T) {
		s, f := newTestS3(t, true, nil)
		s.SetPinner(PinnerFunc(func(context.Context, Digest) (PinID, bool, error) { return 0, false, pinErr }))
		if _, err := s.Put(context.Background(), strings.NewReader("refused"), Digest{}); !errors.Is(err, pinErr) {
			t.Fatalf("Put error = %v, want the pin error", err)
		}
		if reqs := f.log(); len(reqs) != 0 {
			t.Errorf("requests sent after a refused pin: %q", reqs)
		}
		entries, err := os.ReadDir(s.tempDir)
		if err != nil || len(entries) != 0 {
			t.Errorf("spool files left: %v, %v", entries, err)
		}
	})
}

// testMarker checks a MarkerStore round trip, and that List never sees the
// marker.
func testMarker(t *testing.T, st Store, m MarkerStore) {
	t.Helper()
	ctx := context.Background()
	if _, err := m.ReadMarker(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ReadMarker of a missing marker = %v, want ErrNotFound", err)
	}
	for _, v := range []string{"owner one", "owner two", ""} {
		if err := m.WriteMarker(ctx, []byte(v)); err != nil {
			t.Fatalf("WriteMarker %q: %v", v, err)
		}
		got, err := m.ReadMarker(ctx)
		if err != nil || string(got) != v {
			t.Fatalf("ReadMarker = %q, %v, want %q", got, err, v)
		}
	}
	infos, err := st.(Lister).List(ctx, Digest{}, MaxListLimit)
	if err != nil || len(infos) != 0 {
		t.Errorf("List with only a marker = %+v, %v", infos, err)
	}
}

func TestFSMarker(t *testing.T) {
	dir := t.TempDir()
	s, err := NewFS(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	testMarker(t, s, s)
	if err := s.WriteMarker(context.Background(), []byte("on disk")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "gc-owner")); err != nil || string(b) != "on disk" {
		t.Errorf("gc-owner = %q, %v", b, err)
	}
	assertNoTemp(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.ReadMarker(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadMarker with a cancelled context = %v", err)
	}
	if err := s.WriteMarker(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("WriteMarker with a cancelled context = %v", err)
	}
}

func TestFSMarkerErrors(t *testing.T) {
	dir := t.TempDir()
	s, err := NewFS(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	marker := filepath.Join(dir, "gc-owner")
	// A non-empty directory in the marker's place: not readable as a
	// marker, and a rename cannot replace it.
	if err := os.MkdirAll(filepath.Join(marker, "x"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadMarker(ctx); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("ReadMarker of a directory = %v", err)
	}
	if err := s.WriteMarker(ctx, []byte("x")); err == nil {
		t.Error("WriteMarker over a directory succeeded")
	}
	assertNoTemp(t, dir)
	if err := os.RemoveAll(marker); err != nil {
		t.Fatal(err)
	}

	if os.Geteuid() != 0 {
		if err := os.WriteFile(marker, []byte("x"), 0); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ReadMarker(ctx); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("ReadMarker of an unreadable file = %v", err)
		}
		if err := os.Remove(marker); err != nil {
			t.Fatal(err)
		}
		tmp := filepath.Join(dir, fsTempDir)
		if err := os.Chmod(tmp, 0o500); err != nil { //nolint:gosec // A directory.
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(tmp, 0o750) }) //nolint:gosec // A directory.
		if err := s.WriteMarker(ctx, []byte("x")); err == nil {
			t.Error("WriteMarker with an unwritable tmp/ succeeded")
		}
	}
}

func TestS3Marker(t *testing.T) {
	s, f := newTestS3(t, false, func(o *S3Options) { o.Prefix = "prod/" })
	testMarker(t, s, s)
	if b, ok := f.object("prod/stowhouse-gc-owner"); !ok || string(b) != "" {
		t.Errorf("marker object = %q, %v", b, ok)
	}

	// A transient failure is retried, a body cut short included.
	f.intercept = failFirst(2, method(http.MethodGet), func(w http.ResponseWriter) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "short")
	})
	if err := s.WriteMarker(context.Background(), []byte("retried")); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ReadMarker(context.Background()); err != nil || string(got) != "retried" {
		t.Errorf("ReadMarker after retries = %q, %v", got, err)
	}

	f.intercept = func(w http.ResponseWriter, _ *http.Request, _ string) bool {
		status(http.StatusForbidden, "AccessDenied")(w)
		return true
	}
	var s3err *S3Error
	if _, err := s.ReadMarker(context.Background()); !errors.As(err, &s3err) || s3err.Code != "AccessDenied" {
		t.Errorf("ReadMarker error = %v, want AccessDenied", err)
	}
	if err := s.WriteMarker(context.Background(), []byte("x")); !errors.As(err, &s3err) || s3err.Code != "AccessDenied" {
		t.Errorf("WriteMarker error = %v, want AccessDenied", err)
	}
}

func TestMarkerTooLarge(t *testing.T) {
	big := bytes.Repeat([]byte("m"), MaxMarkerSize+1)
	dir := t.TempDir()
	fsStore, err := NewFS(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer fsStore.Close()
	s3Store, f := newTestS3(t, true, nil)
	tests := []struct {
		name  string
		store MarkerStore
		plant func([]byte)
	}{
		{"fs", fsStore, func(b []byte) {
			if err := os.WriteFile(filepath.Join(dir, "gc-owner"), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"s3", s3Store, func(b []byte) { f.setObject("stowhouse-gc-owner", b) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if err := tt.store.WriteMarker(ctx, big); err == nil {
				t.Error("WriteMarker of an oversized marker succeeded")
			}
			if err := tt.store.WriteMarker(ctx, big[:MaxMarkerSize]); err != nil {
				t.Errorf("WriteMarker of MaxMarkerSize bytes: %v", err)
			}
			if got, err := tt.store.ReadMarker(ctx); err != nil || len(got) != MaxMarkerSize {
				t.Errorf("ReadMarker = %d bytes, %v", len(got), err)
			}
			tt.plant(big)
			if got, err := tt.store.ReadMarker(ctx); err == nil {
				t.Errorf("ReadMarker of an oversized marker returned %d bytes", len(got))
			}
		})
	}
}

// TestSweepDeleteRechecksEachRetry checks P-1 (ADR 0038): before every
// DELETE attempt, retries included, the S3 store checks the deadline
// leaves room for one more attempt, and stops without sending if not.
func TestSweepDeleteRechecksEachRetry(t *testing.T) {
	const pause = 600 * time.Millisecond
	tests := []struct {
		name string
		// slack is the time the deadline leaves beyond one attempt's bound.
		slack       time.Duration
		wantDeletes int
	}{
		{"no attempt fits", -time.Second, 0},
		{"one attempt fits", pause * 2 / 3, 1},
		{"two attempts fit", pause * 5 / 3, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, f := newTestS3(t, true, func(o *S3Options) {
				o.ResponseHeaderTimeout = 100 * time.Millisecond
				o.MaxRetries = 10
				o.sleep = func(ctx context.Context, _ time.Duration) error { return sleepContext(ctx, pause) }
			})
			if s.deleteBound != 100*time.Millisecond+deleteSlack {
				t.Fatalf("deleteBound = %v", s.deleteBound)
			}
			f.intercept = failFirst(100, method(http.MethodDelete), status(http.StatusServiceUnavailable, "ServiceUnavailable"))
			ctx, cancel := context.WithTimeout(context.Background(), s.deleteBound+tt.slack)
			defer cancel()
			err := s.Delete(ctx, Sum([]byte("x")))
			if !errors.Is(err, ErrDeleteDeadline) {
				t.Fatalf("Delete error = %v, want ErrDeleteDeadline", err)
			}
			if n := f.countRequests("DELETE"); n != tt.wantDeletes {
				t.Errorf("DELETE sent %d times, want %d", n, tt.wantDeletes)
			}
			var s3err *S3Error
			if errors.As(err, &s3err) {
				t.Errorf("error %v exposes the last attempt's S3Error", err)
			}
		})
	}
}

func TestS3DeleteDeadline(t *testing.T) {
	s, f := newTestS3(t, true, nil)
	if s.deleteBound != DefaultS3ResponseHeaderTimeout+deleteSlack {
		t.Errorf("default deleteBound = %v", s.deleteBound)
	}
	ds := putBlobs(t, s, 1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	for range 2 { // The second deletes a missing blob, which succeeds.
		if err := s.Delete(ctx, ds[0]); err != nil {
			t.Fatalf("Delete with a distant deadline: %v", err)
		}
	}
	if _, ok := f.object(s.key(ds[0])); ok {
		t.Error("blob not deleted")
	}
}

func TestFSDeleteDeadlinePassed(t *testing.T) {
	s := newTestFS(t)
	ds := putBlobs(t, s, 1)
	past, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if err := s.Delete(past, ds[0]); !errors.Is(err, ErrDeleteDeadline) {
		t.Fatalf("Delete after the deadline = %v, want ErrDeleteDeadline", err)
	}
	if ok, err := s.Exists(context.Background(), ds[0]); !ok || err != nil {
		t.Fatalf("blob gone after a refused Delete: %v, %v", ok, err)
	}
	soon, cancel2 := context.WithTimeout(context.Background(), time.Minute)
	defer cancel2()
	for range 2 { // The second deletes a missing blob, which succeeds.
		if err := s.Delete(soon, ds[0]); err != nil {
			t.Fatalf("Delete before the deadline: %v", err)
		}
	}
}

func TestStatModTime(t *testing.T) {
	when := time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC)
	t.Run("fs", func(t *testing.T) {
		dir := t.TempDir()
		s, err := NewFS(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		d := putBlobs(t, s, 1)[0]
		if err := os.Chtimes(filepath.Join(dir, filepath.FromSlash(blobPath(d))), when, when); err != nil {
			t.Fatal(err)
		}
		info, err := s.Stat(context.Background(), d)
		if err != nil || !info.ModTime.Equal(when) {
			t.Errorf("Stat = %+v, %v, want ModTime %v", info, err, when)
		}
		infos, err := s.List(context.Background(), Digest{}, 1)
		if err != nil || len(infos) != 1 || !infos[0].ModTime.Equal(when) {
			t.Errorf("List = %+v, %v", infos, err)
		}
	})
	t.Run("s3", func(t *testing.T) {
		s, f := newTestS3(t, true, nil)
		d := putBlobs(t, s, 1)[0]
		f.setModTime(s.key(d), when)
		info, err := s.Stat(context.Background(), d)
		if err != nil || !info.ModTime.Equal(when) {
			t.Errorf("Stat = %+v, %v, want ModTime %v", info, err, when)
		}
		infos, err := s.List(context.Background(), Digest{}, 1)
		if err != nil || len(infos) != 1 || !infos[0].ModTime.Equal(when) {
			t.Errorf("List = %+v, %v", infos, err)
		}
		for _, lm := range []string{"", "not a date"} {
			f.intercept = func(w http.ResponseWriter, r *http.Request, _ string) bool {
				if r.Method != http.MethodHead {
					return false
				}
				w.Header().Set("Content-Length", "3")
				if lm != "" {
					w.Header().Set("Last-Modified", lm)
				}
				return true
			}
			info, err := s.Stat(context.Background(), d)
			if err != nil || !info.ModTime.IsZero() {
				t.Errorf("Last-Modified %q: Stat = %+v, %v, want a zero ModTime", lm, info, err)
			}
		}
	})
}

func TestPinnerFunc(t *testing.T) {
	var got Digest
	var p Pinner = PinnerFunc(func(_ context.Context, d Digest) (PinID, bool, error) {
		got = d
		return 7, true, nil
	})
	pin, force, err := p.PinBlob(context.Background(), Sum([]byte("f")))
	if pin != 7 || !force || err != nil || got != Sum([]byte("f")) {
		t.Errorf("PinBlob = %d, %v, %v (digest %s)", pin, force, err, got)
	}
}
