package server

import (
	"crypto/sha1" //nolint:gosec // npm and the hosted store keep SHA-1 checksums; not used for security.
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/oci"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestDownloadsReachRetention downloads one unit of every hosted format
// and of an npm proxy through the server, flushes access tracking, and
// checks the listings retention plans from see the use (ADR 0040). The
// unit must be recorded under the key the store holds it by: a PyPI file
// of version 1.0.0 is stored under the canonical version "1".
func TestDownloadsReachRetention(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", writerAuth())
	h := config.DefaultHosted()
	reg := fakeupstream.NewOCI(t)
	revalidated := reg.AddImage(t, "library/revalidated", "1.0", "linux/amd64")
	headed2 := reg.AddImage(t, "library/headed", "2.0", "linux/amd64")
	hub := config.Repository{Name: "hub", Format: config.FormatOCI, Type: config.TypeProxy, Upstream: config.DefaultUpstream()}
	hub.Upstream.URL = reg.URL
	cfg.Repositories = append(cfg.Repositories, hub,
		config.Repository{Name: "npmh", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h},
		config.Repository{Name: "py", Format: config.FormatPyPI, Type: config.TypeHosted, Hosted: &h},
		filesRepo("files"), imagesRepo("images"))
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	ctx := t.Context()

	put := func(repo, name, version, path, content string) {
		t.Helper()
		info, err := r.srv.blobs.Put(ctx, strings.NewReader(content), blob.Sum([]byte(content)))
		if err != nil {
			t.Fatal(err)
		}
		s1 := sha1.Sum([]byte(content)) //nolint:gosec // See the import.
		p := meta.HostedPublish{Repo: repo, Name: name, Actor: "ci", Time: time.Now().Add(-48 * time.Hour), Claim: true,
			Files: []meta.HostedFile{{Path: path, Version: version, Digest: info.Digest, Size: int64(len(content)), SHA1: s1[:], Pin: info.Pin}}}
		if version != "" {
			p.Version = &meta.HostedVersion{Version: version, Metadata: []byte(`{}`)}
		}
		if _, err := store.PutHosted(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	put("npmh", "app", "1.0.0", "app/-/app-1.0.0.tgz", "npm tarball")
	// The PyPI upload handler stores version 1.0.0 as "1" (canonical) at
	// a path that keeps the file's own spelling.
	put("py", "lib", "1", "lib/1.0.0/lib-1.0.0.tar.gz", "sdist")
	put("files", "dist/a.zip", "", "dist/a.zip", "zip")
	used := seedImage(t, r, store, "images", "library/app", "1.0")
	headed := seedImage(t, r, store, "images", "library/head", "2.0")

	get := func(path string, hdr ...string) int {
		t.Helper()
		code, _ := r.send(t, http.MethodGet, path, "", hdr...)
		return code
	}
	for path, want := range map[string]int{
		"/repository/npmh/app/-/app-1.0.0.tgz":            http.StatusOK,
		"/repository/py/files/lib/1.0.0/lib-1.0.0.tar.gz": http.StatusOK,
		"/repository/npm/app-lib/-/app-lib-1.0.0.tgz":     http.StatusOK,
	} {
		if code := get(path); code != want {
			t.Fatalf("GET %s = %d, want %d", path, code, want)
		}
	}
	// A revalidation (304) of a generic file counts as a use; the HEAD
	// that reads its ETag does not.
	head, _ := r.do(t, http.MethodHead, "/repository/files/dist/a.zip")
	if code := get("/repository/files/dist/a.zip", "If-None-Match", head.Header.Get("ETag")); code != http.StatusNotModified {
		t.Fatalf("revalidation = %d, want 304", code)
	}
	if code := get("/v2/images/library/app/manifests/1.0", "Accept", oci.MediaTypeImageManifest); code != http.StatusOK {
		t.Fatalf("GET manifest = %d", code)
	}
	// A HEAD of a manifest by tag counts too (a client checking an image
	// it already holds).
	if code, _ := r.send(t, http.MethodHead, "/v2/images/library/head/manifests/2.0", "", "Accept", oci.MediaTypeImageManifest); code != http.StatusOK {
		t.Fatalf("HEAD manifest = %d", code)
	}
	// An OCI proxy: a conditional GET answered 304, and a HEAD, of a
	// manifest by tag both count as uses of the cached image.
	accept := []string{"Accept", oci.MediaTypeImageIndex + ", " + oci.MediaTypeImageManifest}
	if code := get("/v2/hub/library/revalidated/manifests/1.0", append(accept, "If-None-Match", `"`+revalidated.Index+`"`)...); code != http.StatusNotModified {
		t.Fatalf("proxy revalidation = %d, want 304", code)
	}
	if code, _ := r.send(t, http.MethodHead, "/v2/hub/library/headed/manifests/2.0", "", accept...); code != http.StatusOK {
		t.Fatalf("proxy HEAD = %d", code)
	}
	if err := r.srv.access.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	if vs, err := store.RetentionHostedVersions(ctx, "npmh", "app"); err != nil || len(vs) != 1 || vs[0].LastAccessed.IsZero() {
		t.Errorf("npm hosted: %+v, %v", vs, err)
	}
	if vs, err := store.RetentionHostedVersions(ctx, "py", "lib"); err != nil || len(vs) != 1 || vs[0].LastAccessed.IsZero() {
		t.Errorf("pypi hosted 1.0.0 (stored as 1): %+v, %v", vs, err)
	}
	if fs, err := store.RetentionHostedFiles(ctx, "files", "", 10); err != nil || len(fs) != 1 || fs[0].LastAccessed.IsZero() {
		t.Errorf("generic: %+v, %v", fs, err)
	}
	if cs, err := store.RetentionCachedVersions(ctx, "npm", "app-lib"); err != nil || len(cs) == 0 || cs[0].LastAccessed.IsZero() {
		t.Errorf("npm proxy: %+v, %v", cs, err)
	}
	for name, idx := range map[string]string{"library/revalidated": revalidated.Index, "library/headed": headed2.Index} {
		cs, err := store.RetentionCachedVersions(ctx, "hub", name)
		if err != nil {
			t.Fatal(err)
		}
		seen := false
		for _, c := range cs {
			seen = seen || (c.Version == idx && !c.LastAccessed.IsZero())
		}
		if !seen {
			t.Errorf("oci proxy %s: the manifest's use was not seen: %+v", name, cs)
		}
	}
	for name, d := range map[string]blob.Digest{"library/app": used, "library/head": headed} {
		img, err := store.RetentionOCIImage(ctx, "images", name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range img.Manifests {
			if m.Digest == d && m.LastAccessed.IsZero() {
				t.Errorf("oci %s: the manifest's use was not seen", name)
			}
		}
	}
}
