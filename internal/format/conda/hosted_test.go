package conda

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const hostedRepos = `
  - {name: int, format: conda, type: hosted}
  - {name: redeploy, format: conda, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: frozen, format: conda, type: hosted, hosted: {deployment: read_only}}
  - {name: quota, format: conda, type: hosted, quota: {max_bytes: 10}}
  - {name: small, format: conda, type: hosted, hosted: {max_upload_bytes: 64}}
  - {name: bsd, format: conda, type: hosted, policy: [licences]}
  - {name: listed, format: conda, type: hosted, policy: [deny-old]}
  - {name: young, format: conda, type: hosted, policy: [min-age]}`

const oldPath = "noarch/old-tool-1.0-0.tar.bz2"

func TestHostedPublish(t *testing.T) {
	e := newEnv(t, hostedRepos)
	// conda asks for noarch of a channel that has nothing for it.
	e.wantFiles("int", "noarch", tokReader, "")
	e.wantFiles("int", "linux-ppc64le", tokReader, "")

	p := pkg("web-1.0-py310_0")
	p.Index = map[string]any{"build_number": 3, "depends": []string{"python >=3.10"}, "x_note": "kept", "url": "https://evil.example/x", "sha256": "no"}
	b := fakeupstream.CondaFile(t, p)
	rec := e.want(http.StatusCreated, `"sha256":"`+hexSum(b)+`"`, http.MethodPut, "int", "linux-64/web-1.0-py310_0.conda", tokWriter, b)
	if loc := rec.Header().Get("Location"); loc != "/repository/int/linux-64/web-1.0-py310_0.conda" {
		t.Errorf("Location = %q", loc)
	}
	e.push("int", pkg("web-1.0-py311_0"))
	e.push("int", pkg("acme-api-0.2.0-0"))
	e.push("int", pkgFor("web-1.0-py310_0", "win-64"))
	e.want(http.StatusCreated, "", http.MethodPut, "int", oldPath, tokWriter, fakeupstream.OldCondaPackage)

	e.wantFiles("int", "linux-64", tokReader, "acme-api-0.2.0-0.conda web-1.0-py310_0.conda web-1.0-py311_0.conda")
	e.wantFiles("int", "win-64", tokReader, "web-1.0-py310_0.conda")
	e.wantFiles("int", "noarch", tokReader, "old-tool-1.0-0.tar.bz2")
	got := e.repodata("int", "linux-64", tokReader).Conda["web-1.0-py310_0.conda"]
	if got["sha256"] != hexSum(b) || got["size"] != float64(len(b)) || got["build_number"] != 3.0 || got["x_note"] != "kept" || got["url"] != nil ||
		fmt.Sprint(got["depends"]) != "[python >=3.10]" {
		t.Errorf("record = %v", got)
	}
	if rec := e.want(http.StatusOK, "", http.MethodGet, "int", "linux-64/web-1.0-py310_0.conda", tokReader, nil); !bytes.Equal(rec.Body.Bytes(), b) {
		t.Error("the package served is not the one uploaded")
	}
	// A reader of acme-* sees and gets only those packages.
	e.wantFiles("int", "linux-64", tokScoped, "acme-api-0.2.0-0.conda")
	e.wantFiles("int", "linux-64", tokScoped, "acme-api-0.2.0-0.conda")
	e.want(http.StatusForbidden, "", http.MethodGet, "int", "linux-64/web-1.0-py310_0.conda", tokScoped, nil)
	e.want(http.StatusForbidden, "", http.MethodPut, "int", "linux-64/web-1.0-py310_0.conda", tokScoped, b)

	// The same bytes for the same packages, on every replica.
	one := e.want(http.StatusOK, "", http.MethodGet, "int", "linux-64/repodata.json.zst", tokReader, nil)
	h := e.raw["int"].(*HostedHandler)
	h.snap, h.views = nil, map[string]*hostedView{}
	if two := e.want(http.StatusOK, "", http.MethodGet, "int", "linux-64/repodata.json.zst", tokReader, nil); two.Header().Get("ETag") != one.Header().Get("ETag") {
		t.Error("two builds of one index have two ETags")
	}
}

func TestHostedRefusals(t *testing.T) {
	e := newEnv(t, hostedRepos)
	b := e.push("int", pkg("web-1.0-0"))
	const p = "linux-64/web-1.0-0.conda"
	e.want(http.StatusConflict, "", http.MethodPut, "int", p, tokWriter, b)
	e.want(http.StatusBadRequest, "is of web-1.0-0", http.MethodPut, "int", "linux-64/web-1.0-1.conda", tokWriter, renamed(t, "web-1.0-1", pkg("web-1.0-0")))
	e.want(http.StatusBadRequest, "for linux-64, and not for win-64", http.MethodPut, "int", "win-64/web-1.0-0.conda", tokWriter, b)
	e.want(http.StatusBadRequest, "no file info-api-1.0-0.tar.zst", http.MethodPut, "int", "linux-64/api-1.0-0.conda", tokWriter, b)
	e.want(http.StatusBadRequest, "zip file", http.MethodPut, "int", "linux-64/api-1.0-0.conda", tokWriter, []byte("hello"))
	e.want(http.StatusBadRequest, "bzip2", http.MethodPut, "int", "linux-64/api-1.0-0.tar.bz2", tokWriter, []byte("hello"))
	e.want(http.StatusBadRequest, "is of old-tool-1.0-0", http.MethodPut, "int", "noarch/old-tool-1.0-1.tar.bz2", tokWriter, fakeupstream.OldCondaPackage)
	for _, bad := range []string{"web-1.0-0.conda", "linux-64/web.conda", "linux-64/Web-1.0-0.conda", "linux-64/repodata.json", "a/linux-64/web-1.0-0.conda", "label/x/linux-64/web-1.0-0.conda"} {
		e.want(http.StatusBadRequest, "<subdir>/", http.MethodPut, "int", bad, tokWriter, b)
	}
	e.want(http.StatusForbidden, "", http.MethodPut, "int", "linux-64/api-1.0-0.conda", tokReader, b)
	e.want(http.StatusUnauthorized, "", http.MethodPut, "int", "linux-64/api-1.0-0.conda", "", b)
	e.want(http.StatusRequestEntityTooLarge, "", http.MethodPut, "small", p, tokWriter, b)
	e.want(http.StatusMethodNotAllowed, "read-only", http.MethodPut, "frozen", p, tokWriter, b)
	if rec := e.do(http.MethodPut, "quota", p, tokWriter, b); rec.Code < 400 {
		t.Errorf("over quota = %d", rec.Code)
	}
	gpl := pkg("gpl-1.0-0")
	gpl.Index = map[string]any{"license": "GPL-3.0-only"}
	e.want(http.StatusForbidden, "licences", http.MethodPut, "bsd", "linux-64/gpl-1.0-0.conda", tokWriter, fakeupstream.CondaFile(t, gpl))
	e.push("bsd", pkg("web-1.0-0"))
	e.wantFiles("bsd", "linux-64", tokReader, "web-1.0-0.conda")
	e.push("young", pkg("web-1.0-0"))
	e.wantFiles("young", "linux-64", tokReader, "")
	e.want(http.StatusForbidden, "min-age", http.MethodGet, "young", p, tokReader, nil)
	if e.audited(meta.ActionHostedRefuse, "conda:web@1.0-0.linux-64", "") == 0 {
		t.Error("refused uploads are not audited")
	}
	e.want(http.StatusMethodNotAllowed, "", http.MethodPost, "int", p, tokWriter, b)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", "linux-64/web-5.0-0.conda", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", "channeldata.json", tokReader, nil)
	e.wantFiles("int", "linux-64", tokReader, "web-1.0-0.conda")
}

// renamed is the package p in a file named stem.
func renamed(t *testing.T, stem string, p fakeupstream.CondaPackage) []byte {
	t.Helper()
	index := fmt.Sprintf(`{"name":%q,"version":%q,"build":%q,"build_number":0,"depends":[],"subdir":%q}`, p.Name, p.Version, p.Build, p.Subdir)
	return fakeupstream.CondaZip(t, stem, map[string][]byte{indexJSON: []byte(index)}, nil)
}

// TestHostedTwoFilesOfABuild: a build may be stored as .conda and as
// .tar.bz2, which must say the same of it.
func TestHostedTwoFilesOfABuild(t *testing.T) {
	e := newEnv(t, hostedRepos)
	same := fakeupstream.CondaZip(t, "old-tool-1.0-0", map[string][]byte{indexJSON: []byte(
		`{"license":"MIT","name":"old-tool","version":"1.0","build":"0","build_number":0,"depends":[],"noarch":"generic","subdir":"noarch","timestamp":1500000000000,"arch":null,"platform":null}`)}, nil)
	other := pkgFor("old-tool-1.0-0", "noarch")
	const p = "noarch/old-tool-1.0-0.conda"
	for _, repo := range []string{"int", "redeploy"} {
		e.want(http.StatusCreated, "", http.MethodPut, repo, oldPath, tokWriter, fakeupstream.OldCondaPackage)
	}
	e.want(http.StatusConflict, "another info/index.json", http.MethodPut, "int", p, tokWriter, fakeupstream.CondaFile(t, other))
	e.want(http.StatusCreated, "", http.MethodPut, "int", p, tokWriter, same)
	e.wantFiles("int", "noarch", tokReader, "old-tool-1.0-0.tar.bz2 old-tool-1.0-0.conda")
	// Deleting one keeps the other, and the last takes the version along.
	e.want(http.StatusForbidden, "", http.MethodDelete, "int", p, tokWriter, nil)
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", oldPath, tokDeleter, nil)
	e.wantFiles("int", "noarch", tokReader, "old-tool-1.0-0.conda")
	e.want(http.StatusNotFound, "", http.MethodDelete, "int", oldPath, tokDeleter, nil)
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", p, tokDeleter, nil)
	e.wantFiles("int", "noarch", tokReader, "")
	if v, err := e.store.ListHostedVersions(t.Context(), "int", "old-tool"); err != nil || len(v) != 0 {
		t.Errorf("versions left: %v, %v", v, err)
	}
	e.want(http.StatusNotFound, "", http.MethodDelete, "int", p, tokDeleter, nil)

	// A redeploy with another index.json replaces the build as a whole.
	e.want(http.StatusOK, "", http.MethodPut, "redeploy", p, tokWriter, fakeupstream.CondaFile(t, other))
	e.wantFiles("redeploy", "noarch", tokReader, "old-tool-1.0-0.conda")
	e.want(http.StatusOK, "", http.MethodPut, "redeploy", p, tokWriter, fakeupstream.CondaFile(t, other))
}

// putRace is a store whose next GetHostedVersion runs first after it has
// answered: another replica publishes between the check and the write.
type putRace struct {
	meta.Hosted
	first func()
}

func (s *putRace) GetHostedVersion(ctx context.Context, repo, name, version string) (meta.HostedVersion, error) {
	v, err := s.Hosted.GetHostedVersion(ctx, repo, name, version)
	if first := s.first; first != nil {
		s.first = nil
		first()
	}
	return v, err
}

// TestHostedTwoFilesAtOnce: two files of one build uploaded at the same
// time must say the same of it too.
func TestHostedTwoFilesAtOnce(t *testing.T) {
	e := newEnv(t, hostedRepos)
	other := fakeupstream.CondaFile(t, pkgFor("old-tool-1.0-0", "noarch"))
	const p = "noarch/old-tool-1.0-0.conda"
	for repo, want := range map[string]struct {
		code  int
		files string
	}{
		"int":      {http.StatusConflict, "old-tool-1.0-0.tar.bz2"},
		"redeploy": {http.StatusOK, "old-tool-1.0-0.conda"},
	} {
		h := e.raw[repo].(*HostedHandler)
		h.deps.Hosted = &putRace{Hosted: h.deps.Hosted, first: func() {
			e.want(http.StatusCreated, "", http.MethodPut, repo, oldPath, tokWriter, fakeupstream.OldCondaPackage)
		}}
		sub := ""
		if want.code == http.StatusConflict {
			sub = "another info/index.json"
		}
		e.want(want.code, sub, http.MethodPut, repo, p, tokWriter, other)
		e.wantFiles(repo, "noarch", tokReader, want.files)
	}
}

// TestHostedOneIndexJSON: a package has one info/index.json, wherever in it
// a second one is: a client extracts the last.
func TestHostedOneIndexJSON(t *testing.T) {
	e := newEnv(t, hostedRepos)
	index := func(licence string) []byte {
		return fmt.Appendf(nil, `{"name":"web","version":"1.0","build":"0","build_number":0,"depends":[],"subdir":"linux-64","license":%q}`, licence)
	}
	info := map[string][]byte{indexJSON: index("MIT")}
	const p = "linux-64/web-1.0-0.conda"
	e.want(http.StatusBadRequest, "pkg-web-1.0-0.tar.zst has an info/index.json too", http.MethodPut, "int", p, tokWriter,
		fakeupstream.CondaZip(t, "web-1.0-0", info, map[string][]byte{"lib/x": []byte("x"), "./" + indexJSON: index("GPL-3.0-only")}))

	var third bytes.Buffer
	zw := zip.NewWriter(&third)
	whole := fakeupstream.CondaZip(t, "web-1.0-0", info, nil)
	zr, err := zip.NewReader(bytes.NewReader(whole), int64(len(whole)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if err := zw.Copy(f); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := zw.Create("info-x-1-0.tar.zst"); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	e.want(http.StatusBadRequest, "a third archive", http.MethodPut, "int", p, tokWriter, third.Bytes())
	e.want(http.StatusCreated, "", http.MethodPut, "int", p, tokWriter, whole)
	old, err := base64.StdEncoding.DecodeString(twoIndexes)
	if err != nil {
		t.Fatal(err)
	}
	e.want(http.StatusBadRequest, "two files info/index.json", http.MethodPut, "redeploy", "linux-64/web-1.0-0.tar.bz2", tokWriter, old)
}

// twoIndexes is a .tar.bz2 package of web-1.0-0 with an info/index.json
// under the licence MIT, the file lib/x, and another info/index.json under
// GPL-3.0-only.
const twoIndexes = "QlpoOTFBWSZTWVCyMlcAAPZfsM2AUAf/kACmZAr/N9/qIAAEAAgIMAEWUDAAAAADQaANANAMiieo/UjQZAMgyaMg0AACqRBExqGjaRoGjIxAGm" +
	"m1NG8d4T+CH2oBKPLYBIIjEXQqWBjXFdNs2gWQgkyJRIqeTMa3I2LEkn0qZRJcmTeN2YsSa0mnoU2s9Da5u2K0GdxLE8sUoiNbZRERQH4RMweE" +
	"wSdyynVQCzhAVc+gRiTTUtNkVJEL4nURobo0vn8bmIobia87EmpWub25xry5NfYIxG1wx0rF5ocpwxmHCuailWyJKJt6h+sSbwqX4oTLGFtcFk" +
	"WMELStwiSkt/rzCyUKlsIP8XckU4UJBQsjJXA="

// TestHostedEmptySubdir: an index of nothing is made once, and the ones
// kept are bounded.
func TestHostedEmptySubdir(t *testing.T) {
	e := newEnv(t, hostedRepos)
	h := e.raw["int"].(*HostedHandler)
	view := func(subdir string) *served {
		t.Helper()
		s, err := h.view(t.Context(), audit.Request{}, subdir)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if first := view(noarch); view(noarch) != first {
		t.Error("the index of an empty subdir is made for each request")
	}
	for i := range 2 * maxEmpty {
		e.wantFiles("int", fmt.Sprintf("linux-m%d", i), tokReader, "")
	}
	if len(h.empty) > maxEmpty {
		t.Errorf("%d empty indexes kept", len(h.empty))
	}
	e.push("int", pkgFor("web-1.0-0", noarch))
	e.wantFiles("int", noarch, tokReader, "web-1.0-0.conda")
}

// TestGzipIsMadeOnce: readers of the gzip form share one compression, and
// get its length.
func TestGzipIsMadeOnce(t *testing.T) {
	e := newEnv(t, hostedRepos)
	e.push("int", pkg("web-1.0-0"))
	want := e.want(http.StatusOK, "", http.MethodGet, "int", "linux-64/repodata.json", tokReader, nil).Body.Bytes()
	s, err := e.raw["int"].(*HostedHandler).view(t.Context(), audit.Request{}, "linux-64")
	if err != nil {
		t.Fatal(err)
	}
	var made *gzipped
	for range 3 {
		rec := e.do(http.MethodGet, "int", "linux-64/repodata.json", tokReader, nil, "Accept-Encoding", "gzip")
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" || rec.Header().Get("Content-Length") != fmt.Sprint(rec.Body.Len()) {
			t.Fatalf("= %d %v", rec.Code, rec.Header())
		}
		zr, err := gzip.NewReader(rec.Body)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(zr); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("the gzip form differs: %v", err)
		}
		g, err := s.gzipped(t.Context())
		if err != nil || made != nil && g != made {
			t.Fatalf("made again: %v", err)
		}
		made = g
	}
}

// TestHostedReadsChangedPackagesOnly checks that a publish to a large
// repository costs its own package's versions, not every package's, and
// that readers and publishers may work at once.
func TestHostedReadsChangedPackagesOnly(t *testing.T) {
	e := newEnv(t, hostedRepos)
	for i := range 5 {
		e.push("int", pkg(fmt.Sprintf("c%d-1.0-0", i)))
	}
	_ = e.repodata("int", "linux-64", tokReader)
	h := e.raw["int"].(*HostedHandler)
	before := h.snap.packages
	e.push("int", pkg("c3-1.1-0"))
	_ = e.repodata("int", "linux-64", tokReader)
	for n, p := range h.snap.packages {
		if reused := &p.records[0] == &before[n].records[0]; reused != (n != "c3") {
			t.Errorf("package %s: reused %v", n, reused)
		}
	}
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			p := pkg(fmt.Sprintf("c0-2.%d-0", i))
			if rec := e.do(http.MethodPut, "int", "linux-64/"+p.Stem()+".conda", tokWriter, fakeupstream.CondaFile(t, p)); rec.Code != http.StatusCreated {
				t.Errorf("PUT = %d", rec.Code)
			}
			// What was published is in the next index asked for.
			if rec := e.do(http.MethodGet, "int", "linux-64/repodata.json", tokReader, nil); !strings.Contains(rec.Body.String(), `"`+p.Stem()+`.conda"`) {
				t.Errorf("%s is not listed after its upload", p.Stem())
			}
		})
	}
	wg.Wait()
	if got := len(e.repodata("int", "linux-64", tokReader).Conda); got != 10 {
		t.Errorf("%d packages, want 10", got)
	}
}

func TestReadStored(t *testing.T) {
	e := newEnv(t, hostedRepos)
	p := pkg("web-1.0-0")
	b := fakeupstream.CondaFile(t, p)
	blobs := e.raw["int"].(*HostedHandler).deps.Blobs
	put := func(b []byte) meta.HostedFile {
		info, err := blobs.Put(t.Context(), bytes.NewReader(b), [32]byte{})
		if err != nil {
			t.Fatal(err)
		}
		return meta.HostedFile{Digest: info.Digest, Size: info.Size}
	}
	f := put(b)
	s, err := ReadStored(t.Context(), blobs, f.Digest, f.Size, "linux-64/web-1.0-0.conda")
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "web" || s.Version != "1.0-0.linux-64" || !HostedFilePath(s.Name, s.Version, s.Path) || s.Description != "The web package" || len(s.Keywords) != 1 ||
		StoredLicences(s.Metadata)[0] != "BSD-3-Clause" {
		t.Errorf("stored = %+v", s)
	}
	if got, ct, ok := FileOf("web", s.Version, "web-1.0-0.conda"); !ok || got != s.Path || ct != s.ContentType {
		t.Errorf("FileOf = %q, %q, %v", got, ct, ok)
	}
	for _, p := range []string{"win-64/web-1.0-0.conda", "linux-64/web-1.0-1.conda", "web-1.0-0.conda"} {
		if _, err := ReadStored(t.Context(), blobs, f.Digest, f.Size, p); err == nil || !strings.Contains(err.Error(), ErrPackage.Error()) {
			t.Errorf("%s: %v", p, err)
		}
	}
	if _, err := ReadStored(t.Context(), blobs, [32]byte{1}, 10, "linux-64/web-1.0-0.conda"); err == nil || strings.Contains(err.Error(), ErrPackage.Error()) {
		t.Errorf("a missing blob: %v, want the store's error", err)
	}
}

// TestHostedDoesNotQueueBehindProxies: a hosted index is built while the
// process reads the two large public channels it may at a time, and a
// request that has to wait stops when its client goes.
func TestHostedDoesNotQueueBehindProxies(t *testing.T) {
	e := newEnv(t, hostedRepos)
	e.push("int", pkg("web-1.0-0"))
	for range cap(builds) {
		builds <- struct{}{}
	}
	defer func() {
		for range cap(builds) {
			<-builds
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	h := e.raw["int"].(*HostedHandler)
	if s, err := h.view(ctx, audit.Request{}, "linux-64"); err != nil || len(s.names) != 1 {
		t.Fatalf("view = %+v, %v", s, err)
	}
	h.lock <- struct{}{}
	defer func() { <-h.lock }()
	ctx, cancel = context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if _, err := h.view(ctx, audit.Request{}, "linux-64"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a request that was given up: %v", err)
	}
}
