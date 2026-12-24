package maven

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// scriptXML is XML a browser runs script from when it renders it.
const scriptXML = `<project><x:script xmlns:x="http://www.w3.org/1999/xhtml">alert(document.domain)</x:script></project>`

// TestServedSandboxed: everything a repository serves that upstream or an
// uploader wrote, or that is generated from it, carries the headers that
// keep a browser from running it on the UI's origin: from a hosted
// repository, a proxy and groups over each, for GET, HEAD and the 304 of a
// revalidation.
func TestServedSandboxed(t *testing.T) {
	const snapshotDir = "/org/example/lib/2.0-SNAPSHOT/"
	pom := "/" + fakeupstream.MavenFile(group, artifact, "1.0", ".pom")
	features := "/" + fakeupstream.MavenFile(group, artifact, "1.0", "-features.xml")
	shared := []string{pom, features, pom + ".sha1", pom + ".sha256", jarPath("1.0"), metaPath, metaPath + ".sha1"}
	snapshot := []string{snapshotDir + "lib-2.0-SNAPSHOT.pom", snapshotDir + metadataFile, snapshotDir + metadataFile + ".sha1"}

	stored := newHostedEnv(t)
	stored.deploy("releases", "1.0", map[string]string{"lib-1.0.pom": scriptXML, "lib-1.0-features.xml": scriptXML, "lib-1.0.jar": "jar"})
	stored.put("releases", snapshot[0], scriptXML, http.StatusCreated)

	proxied := newHostedEnv(t)
	proxied.h[testRepo] = proxied.proxy.handler
	proxied.proxy.add(t, "1.0", old)
	for _, p := range []string{pom, features} {
		proxied.proxy.up.SetFile(p[1:], []byte(scriptXML), old)
	}

	for _, tc := range []struct {
		name  string
		e     *hostedEnv
		repo  string
		paths []string
	}{
		{"hosted", stored, "releases", append(snapshot, shared...)},
		{"group of a hosted member", stored, "public", append(snapshot, shared...)},
		{"proxy", proxied, testRepo, shared},
		{"group of a proxy", proxied, "public", shared},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func(method, p string, rec *httptest.ResponseRecorder) {
				t.Helper()
				hdr := rec.Header()
				if hdr.Get("Content-Security-Policy") != "sandbox; default-src 'none'" || hdr.Get("X-Content-Type-Options") != "nosniff" {
					t.Errorf("%s %s = %d without the sandbox headers: %v", method, p, rec.Code, hdr)
				}
			}
			for _, p := range tc.paths {
				got := tc.e.do(http.MethodGet, tc.repo, p, tokReader, nil)
				if got.Code != http.StatusOK {
					t.Fatalf("GET %s = %d: %s", p, got.Code, got.Body.String())
				}
				check(http.MethodGet, p, got)
				if (p == pom || p == features) && (got.Body.String() != scriptXML || got.Header().Get("Content-Type") != "text/xml") {
					t.Errorf("GET %s = %q as %q", p, got.Body.String(), got.Header().Get("Content-Type"))
				}
				head := tc.e.do(http.MethodHead, tc.repo, p, tokReader, nil)
				if head.Code != http.StatusOK {
					t.Errorf("HEAD %s = %d", p, head.Code)
				}
				check(http.MethodHead, p, head)

				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, format.MountPath(tc.repo)+p[1:], nil)
				req.SetBasicAuth("token", tokReader)
				req.Header.Set("If-None-Match", got.Header().Get("ETag"))
				again := httptest.NewRecorder()
				tc.e.h[tc.repo].ServeHTTP(again, req)
				tc.e.proxy.inflight.Wait()
				// A proxied file and a file's checksum are answered whole.
				if again.Code != http.StatusNotModified && (p == metaPath || p == pom && tc.e == stored) {
					t.Errorf("revalidating %s = %d", p, again.Code)
				}
				check("revalidating", p, again)
			}
		})
	}
}
