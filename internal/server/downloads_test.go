package server

import (
	"crypto/sha1" //nolint:gosec // The hosted store keeps SHA-1 checksums; not used for security.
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

// TestDownloadCounts makes the requests clients make of hosted
// repositories, proxies and a group, and checks which are counted as a
// download, of which version and in which repository (ADR 0081).
func TestDownloadCounts(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", writerAuth())
	h := config.DefaultHosted()
	hosted := func(name, format string) config.Repository {
		return config.Repository{Name: name, Format: format, Type: config.TypeHosted, Hosted: &h}
	}
	reg := fakeupstream.NewOCI(t)
	img := reg.AddImage(t, "library/app", "1.0", "linux/amd64")
	hub := config.Repository{Name: "hub", Format: config.FormatOCI, Type: config.TypeProxy, Upstream: config.DefaultUpstream()}
	hub.Upstream.URL = reg.URL
	cfg.Repositories = append(cfg.Repositories, hub, hosted("npmh", config.FormatNPM), hosted("py", config.FormatPyPI),
		hosted("mvn", config.FormatMaven), filesRepo("files"), imagesRepo("images"),
		config.Repository{Name: "npmall", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"npmh", "npm"}}})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	ctx := t.Context()

	put := func(repo, name, version string, paths ...string) {
		t.Helper()
		p := meta.HostedPublish{Repo: repo, Name: name, Actor: "ci", Time: time.Now().Add(-48 * time.Hour), Claim: true}
		if version != "" {
			p.Version = &meta.HostedVersion{Version: version, Metadata: []byte(`{}`)}
		}
		for _, path := range paths {
			content := "0123456789" + path
			info, err := r.srv.blobs.Put(ctx, strings.NewReader(content), blob.Sum([]byte(content)))
			if err != nil {
				t.Fatal(err)
			}
			sum := sha1.Sum([]byte(content)) //nolint:gosec // See the import.
			p.Files = append(p.Files, meta.HostedFile{Path: path, Version: version, Digest: info.Digest, Size: int64(len(content)), SHA1: sum[:], Pin: info.Pin})
		}
		if _, err := store.PutHosted(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	put("npmh", "app", "1.0.0", "app/-/app-1.0.0.tgz")
	put("py", "lib", "1", "lib/1.0.0/lib-1.0.0.tar.gz")
	put("mvn", "org.acme:lib", "1.0", "org/acme/lib/1.0/lib-1.0.pom", "org/acme/lib/1.0/lib-1.0.jar")
	put("files", "dist/a.zip", "", "dist/a.zip")
	image := seedImage(t, r, store, "images", "library/app", "1.0")

	count := func(repo, name, version string) int64 {
		t.Helper()
		if err := r.srv.access.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		ds, err := store.PackageDownloads(ctx, repo, name, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range ds {
			if d.Version == version {
				return d.Count
			}
		}
		return 0
	}
	accept := []string{"Accept", oci.MediaTypeImageIndex + ", " + oci.MediaTypeImageManifest}
	etag := func(path string, hdr ...string) string {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, r.url+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("ETag") == "" {
			t.Fatalf("HEAD %s = %d, ETag %q", path, resp.StatusCode, resp.Header.Get("ETag"))
		}
		return resp.Header.Get("ETag")
	}
	type unit struct{ repo, name, version string }
	npmh, npmp := unit{"npmh", "app", "1.0.0"}, unit{"npm", "app-lib", "1.0.0"}
	mvn, file := unit{"mvn", "org.acme:lib", "1.0"}, unit{"files", "dist/a.zip", ""}
	hosted1, proxied := unit{"images", "library/app", image.String()}, unit{"hub", "library/app", img.Index}
	const filePath = "/repository/files/dist/a.zip"
	for _, tt := range []struct {
		what, method, path string
		hdr                []string
		code               int
		unit               unit
		want               int64
	}{
		{"npm hosted", "GET", "/repository/npmh/app/-/app-1.0.0.tgz", nil, 200, npmh, 1},
		{"npm hosted HEAD", "HEAD", "/repository/npmh/app/-/app-1.0.0.tgz", nil, 200, npmh, 0},
		{"npm packument", "GET", "/repository/npmh/app", nil, 200, npmh, 0},
		{"npm through a group, hosted member", "GET", "/repository/npmall/app/-/app-1.0.0.tgz", nil, 200, npmh, 1},
		{"npm proxy, a miss", "GET", "/repository/npm/app-lib/-/app-lib-1.0.0.tgz", nil, 200, npmp, 1},
		{"npm proxy, a hit", "GET", "/repository/npm/app-lib/-/app-lib-1.0.0.tgz", nil, 200, npmp, 1},
		{"npm through a group, proxy member", "GET", "/repository/npmall/app-lib/-/app-lib-1.0.0.tgz", nil, 200, npmp, 1},
		{"npm refused by policy", "GET", "/repository/npm/fresh-lib/-/fresh-lib-1.0.0.tgz", nil, 403, unit{"npm", "fresh-lib", "1.0.0"}, 0},
		{"pypi", "GET", "/repository/py/files/lib/1.0.0/lib-1.0.0.tar.gz", nil, 200, unit{"py", "lib", "1"}, 1},
		{"maven pom", "GET", "/repository/mvn/org/acme/lib/1.0/lib-1.0.pom", nil, 200, mvn, 0},
		{"maven checksum", "GET", "/repository/mvn/org/acme/lib/1.0/lib-1.0.jar.sha1", nil, 200, mvn, 0},
		{"maven jar", "GET", "/repository/mvn/org/acme/lib/1.0/lib-1.0.jar", nil, 200, mvn, 1},
		{"generic", "GET", filePath, nil, 200, file, 1},
		{"generic missing", "GET", "/repository/files/dist/none.zip", nil, 404, unit{"files", "dist/none.zip", ""}, 0},
		{"generic 304", "GET", filePath, []string{"If-None-Match", etag(filePath)}, 304, file, 0},
		{"oci manifest by tag", "GET", "/v2/images/library/app/manifests/1.0", accept, 200, hosted1, 1},
		{"oci manifest by digest", "GET", "/v2/images/library/app/manifests/" + image.String(), accept, 200, hosted1, 1},
		{"oci manifest HEAD", "HEAD", "/v2/images/library/app/manifests/1.0", accept, 200, hosted1, 0},
		{"oci proxy HEAD", "HEAD", "/v2/hub/library/app/manifests/1.0", accept, 200, proxied, 0},
		{"oci proxy", "GET", "/v2/hub/library/app/manifests/1.0", accept, 200, proxied, 1},
		{"oci proxy 304", "GET", "/v2/hub/library/app/manifests/1.0", append(accept, "If-None-Match", `"`+img.Index+`"`), 304, proxied, 0},
	} {
		before := count(tt.unit.repo, tt.unit.name, tt.unit.version)
		if code, body := r.send(t, tt.method, tt.path, "", tt.hdr...); code != tt.code {
			t.Errorf("%s: %s %s = %d, want %d: %s", tt.what, tt.method, tt.path, code, tt.code, body)
			continue
		}
		if got := count(tt.unit.repo, tt.unit.name, tt.unit.version) - before; got != tt.want {
			t.Errorf("%s: %s %s counted %d downloads of %+v, want %d", tt.what, tt.method, tt.path, got, tt.unit, tt.want)
		}
	}
	// Nothing is counted for the group, nor for an image's blobs.
	for _, u := range []unit{{"npmall", "app", "1.0.0"}, {"npmall", "app-lib", "1.0.0"}, {"images", "library/app", ""}} {
		if n := count(u.repo, u.name, u.version); n != 0 {
			t.Errorf("%+v has %d downloads", u, n)
		}
	}
}
