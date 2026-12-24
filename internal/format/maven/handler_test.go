package maven

import (
	"crypto/md5"  //nolint:gosec // Checking Maven's .md5 files.
	"crypto/sha1" //nolint:gosec // Checking Maven's .sha1 files.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const (
	group    = "org.example"
	artifact = "lib"
	libCoord = "maven:org.example:lib"
)

var metaPath = "/" + fakeupstream.MavenDir(group, artifact) + "/maven-metadata.xml"

func jarPath(v string) string { return "/" + fakeupstream.MavenFile(group, artifact, v, ".jar") }

func hexSum(algo string, b []byte) string {
	h := map[string]func() []byte{
		"sha1":   func() []byte { s := sha1.Sum(b); return s[:] }, //nolint:gosec // See the import.
		"md5":    func() []byte { s := md5.Sum(b); return s[:] },  //nolint:gosec // See the import.
		"sha256": func() []byte { s := sha256.Sum256(b); return s[:] },
		"sha512": func() []byte { s := sha512.Sum512(b); return s[:] },
	}[algo]
	return hex.EncodeToString(h())
}

func TestMetadata(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge(7 * 24 * time.Hour)}})
	e.add(t, "1.0", old)
	e.add(t, "1.1", old.Add(time.Hour))
	e.add(t, "1.2", time.Now()) // under the minimum age

	resp, body := e.get(t, metaPath)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	m := versionsOf(t, body)
	if !slices.Equal(m.versions, []string{"1.0", "1.1"}) || m.latest != "1.1" || m.release != "1.1" ||
		m.groupID != group || m.artifactID != artifact {
		t.Errorf("rendered %+v", m)
	}
	if resp.Header.Get("Content-Type") != metadataContentType || resp.Header.Get("Cache-Control") != "no-cache" ||
		resp.Header.Get(format.PolicyHeader) != "" {
		t.Errorf("headers %v", resp.Header)
	}
	if !auditDenied(t, e, libCoord+"@1.2", "min-age") {
		t.Error("the refusal of 1.2 is not audited")
	}
	for _, algo := range checksums {
		r, sum := e.get(t, metaPath+"."+algo)
		if r.StatusCode != http.StatusOK || string(sum) != hexSum(algo, body) || r.Header.Get("Content-Type") != checksumContentType {
			t.Errorf("%s: %d %q, want %q", algo, r.StatusCode, sum, hexSum(algo, body))
		}
	}

	// Conditional and HEAD requests.
	tag := resp.Header.Get("ETag")
	r, b := e.do(t, http.MethodGet, metaPath, http.Header{"If-None-Match": {tag}})
	if r.StatusCode != http.StatusNotModified || len(b) != 0 {
		t.Errorf("If-None-Match: %d %q", r.StatusCode, b)
	}
	r, b = e.do(t, http.MethodHead, metaPath, nil)
	if r.StatusCode != http.StatusOK || len(b) != 0 || r.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
		t.Errorf("HEAD: %d %v", r.StatusCode, r.Header)
	}
	r, _ = e.get(t, metaPath+".sha1")
	if r.Header.Get("ETag") == tag {
		t.Error("the checksum shares the document's ETag")
	}
}

func TestMetadataDryRun(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge(7 * 24 * time.Hour)}, dryRun: true})
	e.add(t, "1.0", old)
	e.add(t, "1.1", time.Now())
	resp, body := e.get(t, metaPath)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if m := versionsOf(t, body); !slices.Equal(m.versions, []string{"1.0", "1.1"}) {
		t.Errorf("dry-run versions %v", m.versions)
	}
	if got := resp.Header.Get(format.PolicyHeader); got != "dry-run would-refuse 1" {
		t.Errorf("%s = %q", format.PolicyHeader, got)
	}
}

func TestMetadataAllRefused(t *testing.T) {
	mal := []string{"1.0", "1.1", "1.2", "1.3", "1.4"}
	e := newEnv(t, envOptions{rules: []config.Rule{osvRule()},
		malicious: []meta.MaliciousRecord{malVersions(group+":"+artifact, "MAL-2099-1", mal...)}})
	for _, v := range mal {
		e.add(t, v, old)
	}
	resp, body := e.get(t, metaPath)
	if resp.StatusCode != http.StatusForbidden ||
		!strings.Contains(string(body), "every version of org.example:lib is refused") ||
		!strings.Contains(string(body), "MAL-2099-1") || !strings.Contains(string(body), "and 2 more") {
		t.Errorf("status %d: %s", resp.StatusCode, body)
	}
	if r, _ := e.get(t, metaPath+".sha1"); r.StatusCode != http.StatusForbidden {
		t.Errorf("checksum of an all-refused document: %d", r.StatusCode)
	}
}

func TestMetadataLeavesOutUnservedVersions(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.up.SetMetadata(group, artifact, []byte(`<metadata><groupId>org.example</groupId><artifactId>lib</artifactId><versioning>
<latest>2.0-SNAPSHOT</latest><release>9.9</release>
<versions><version>1.0</version><version>1.0</version><version>bad version</version><version>2.0-SNAPSHOT</version><version>1.5</version></versions>
</versioning></metadata>`))
	resp, body := e.get(t, metaPath)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	m := versionsOf(t, body)
	if !slices.Equal(m.versions, []string{"1.0", "1.5"}) || m.latest != "1.5" || m.release != "1.5" {
		t.Errorf("rendered %+v", m)
	}
}

func TestMetadataUpstreamFailures(t *testing.T) {
	e := newEnv(t, envOptions{})
	if resp, _ := e.get(t, metaPath); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown artifact: %d", resp.StatusCode)
	}
	e.up.SetMetadata("org.mismatch", "lib", []byte(`<metadata><groupId>org.evil</groupId><artifactId>lib</artifactId></metadata>`))
	if resp, body := e.get(t, "/org/mismatch/lib/maven-metadata.xml"); resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "malformed") {
		t.Errorf("other groupId: %d %s", resp.StatusCode, body)
	}
	e.up.SetMetadata("org.other", "lib", []byte(`<metadata><artifactId>other</artifactId></metadata>`))
	if resp, _ := e.get(t, "/org/other/lib/maven-metadata.xml"); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("other artifactId: %d", resp.StatusCode)
	}
	e.up.SetMetadata("org.broken", "lib", []byte(`<metadata>`))
	if resp, _ := e.get(t, "/org/broken/lib/maven-metadata.xml"); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("broken: %d", resp.StatusCode)
	}

	down := newEnv(t, envOptions{upstreamURL: closedURL(t)})
	if resp, _ := down.get(t, metaPath); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("upstream down: %d", resp.StatusCode)
	}
	if resp, _ := down.get(t, jarPath("1.0")); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("upstream down, file: %d", resp.StatusCode)
	}
}

// closedURL returns an http URL on loopback where nothing listens.
func closedURL(t *testing.T) string {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return "http://" + addr
}

func TestPluginGroupMetadata(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge(time.Hour)}})
	e.up.SetMetadata("org.apache.maven", "plugins", []byte(`<metadata><plugins><plugin><name>Clean</name><prefix>clean</prefix><artifactId>maven-clean-plugin</artifactId></plugin></plugins></metadata>`))
	resp, body := e.get(t, "/org/apache/maven/plugins/maven-metadata.xml")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "<prefix>clean</prefix>") {
		t.Errorf("status %d: %s", resp.StatusCode, body)
	}
}

func TestFile(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge(7 * 24 * time.Hour), osvRule()},
		malicious: []meta.MaliciousRecord{malVersions(group+":"+artifact, "MAL-2099-7", "6.6.6")}})
	e.add(t, "1.0", old)
	e.add(t, "1.1", time.Now())
	e.add(t, "6.6.6", old)

	resp, jar := e.get(t, jarPath("1.0"))
	if resp.StatusCode != http.StatusOK || len(jar) == 0 || string(jar[:2]) != "PK" {
		t.Fatalf("jar: %d %q", resp.StatusCode, jar)
	}
	if resp.Header.Get("Content-Type") != "application/java-archive" || resp.Header.Get("Cache-Control") != immutableCaching ||
		resp.Header.Get("ETag") != `"sha256:`+hexSum("sha256", jar)+`"` {
		t.Errorf("headers %v", resp.Header)
	}
	if n := auditCount(t, e, "serve", libCoord+"@1.0"); n != 1 {
		t.Errorf("%d serve events, want 1", n)
	}
	before := len(e.upstreamRequests("lib-1.0.jar"))
	resp, again := e.get(t, jarPath("1.0"))
	if resp.StatusCode != http.StatusOK || string(again) != string(jar) || len(e.upstreamRequests("lib-1.0.jar")) != before {
		t.Errorf("second download: %d, upstream jar requests %d -> %d", resp.StatusCode, before, len(e.upstreamRequests("lib-1.0.jar")))
	}
	for _, algo := range checksums {
		r, sum := e.get(t, jarPath("1.0")+"."+algo)
		if r.StatusCode != http.StatusOK || string(sum) != hexSum(algo, jar) || r.Header.Get("Content-Type") != checksumContentType {
			t.Errorf("%s: %d %q", algo, r.StatusCode, sum)
		}
	}
	if n := auditCount(t, e, "serve", libCoord+"@1.0"); n != 2 {
		t.Errorf("%d serve events after checksums, want 2 (checksums are not audited)", n)
	}
	r, b := e.do(t, http.MethodHead, jarPath("1.0"), nil)
	if r.StatusCode != http.StatusOK || len(b) != 0 || r.Header.Get("Content-Length") != strconv.Itoa(len(jar)) {
		t.Errorf("HEAD: %d %v", r.StatusCode, r.Header)
	}
	r, pom := e.get(t, "/"+fakeupstream.MavenFile(group, artifact, "1.0", ".pom"))
	if r.StatusCode != http.StatusOK || !strings.Contains(string(pom), "<artifactId>lib</artifactId>") || r.Header.Get("Content-Type") != "text/xml" {
		t.Errorf("pom: %d %s", r.StatusCode, pom)
	}

	r, b = e.get(t, jarPath("1.1"))
	if r.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "org.example:lib:1.1 is refused by stowhouse policy rule min-age") {
		t.Errorf("young: %d %s", r.StatusCode, b)
	}
	r, b = e.get(t, jarPath("1.1")+".sha1")
	if r.StatusCode != http.StatusForbidden {
		t.Errorf("checksum of a refused version: %d %s", r.StatusCode, b)
	}
	r, b = e.get(t, jarPath("6.6.6"))
	if r.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "MAL-2099-7") {
		t.Errorf("malicious: %d %s", r.StatusCode, b)
	}
	if !auditDenied(t, e, libCoord+"@6.6.6", "MAL-2099-7") {
		t.Error("the malicious refusal is not audited")
	}
	if len(e.upstreamRequests("lib-6.6.6.jar")) != 0 {
		t.Error("a refused file was fetched from upstream")
	}
	if r, _ := e.get(t, jarPath("2.0")); r.StatusCode != http.StatusNotFound {
		t.Errorf("unknown version: %d", r.StatusCode)
	}
	if got := e.metric("stowhouse_blob_bytes_served_total"); got == "" {
		t.Error("no served bytes metric")
	}
}

func TestFileDryRun(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge(7 * 24 * time.Hour)}, dryRun: true})
	e.add(t, "1.1", time.Now())
	r, _ := e.get(t, jarPath("1.1"))
	if r.StatusCode != http.StatusOK || r.Header.Get(format.PolicyHeader) != "dry-run would-refuse min-age" {
		t.Errorf("dry-run: %d %q", r.StatusCode, r.Header.Get(format.PolicyHeader))
	}
}

func TestFileIntegrity(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.add(t, "1.0", old)
	e.up.Tamper(fakeupstream.MavenFile(group, artifact, "1.0", ".jar"), []byte("not the jar"))
	for range 2 {
		r, b := e.get(t, jarPath("1.0"))
		if r.StatusCode != http.StatusBadGateway || !strings.Contains(string(b), "does not match the checksum") {
			t.Errorf("tampered: %d %s", r.StatusCode, b)
		}
	}
	if len(e.upstreamRequests("lib-1.0.jar")) < 2 {
		t.Error("a tampered file was cached")
	}
	if !auditDenied(t, e, libCoord+"@1.0", IntegrityRule) {
		t.Error("the integrity refusal is not audited")
	}
	if got := e.metric("stowhouse_integrity_failures_total"); !strings.HasSuffix(got, " 2") {
		t.Errorf("integrity metric %q", got)
	}
	if !strings.Contains(e.logs.String(), "does not match its upstream checksum") {
		t.Error("the integrity failure is not logged")
	}
}

func TestFileChecksumMissingOrMalformed(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.add(t, "1.0", old)
	jar := fakeupstream.MavenFile(group, artifact, "1.0", ".jar")
	e.up.RemoveChecksums(jar)
	r, b := e.get(t, jarPath("1.0"))
	if r.StatusCode != http.StatusBadGateway || !strings.Contains(string(b), "no checksum upstream") {
		t.Errorf("no .sha1: %d %s", r.StatusCode, b)
	}
	if !auditDenied(t, e, libCoord+"@1.0", "publishes no checksum") {
		t.Error("the missing checksum is not audited")
	}
	// A file that does not exist is still a plain 404.
	if r, _ := e.get(t, "/"+fakeupstream.MavenFile(group, artifact, "1.0", "-sources.jar")); r.StatusCode != http.StatusNotFound {
		t.Errorf("missing file: %d", r.StatusCode)
	}

	// A signature without a .sha1 is served unverified.
	asc := fakeupstream.MavenFile(group, artifact, "1.0", ".jar.asc")
	e.up.SetFile(asc, []byte("-----BEGIN PGP SIGNATURE-----\n"), old)
	e.up.RemoveChecksums(asc)
	if r, b := e.get(t, "/"+asc); r.StatusCode != http.StatusOK || !strings.Contains(string(b), "PGP") || r.Header.Get("Content-Type") != "text/plain" {
		t.Errorf("signature: %d %s", r.StatusCode, b)
	}

	mod := fakeupstream.MavenFile(group, artifact, "1.0", ".module")
	e.up.SetFile(mod, []byte(`{}`), old)
	e.up.SetFile(mod+".sha1", []byte("not a checksum"), old)
	if r, b := e.get(t, "/"+mod); r.StatusCode != http.StatusBadGateway || !strings.Contains(string(b), "malformed") {
		t.Errorf("malformed .sha1: %d %s", r.StatusCode, b)
	}
	other := fakeupstream.MavenFile(group, artifact, "1.0", ".zip")
	e.up.SetFile(other, []byte("zip"), old)
	if r, _ := e.get(t, "/"+other); r.StatusCode != http.StatusOK || r.Header.Get("Content-Type") != "application/octet-stream" {
		t.Errorf("other extension: %d %v", r.StatusCode, r.Header)
	}
}

func TestPublishTimeFromPOM(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge(7 * 24 * time.Hour)}})
	e.add(t, "1.0", old)
	// No POM: the version is not served, and its jar never fetched.
	e.up.SetFile(fakeupstream.MavenFile(group, "nopom", "1.0", ".jar"), []byte("PK"), old)
	if r, b := e.get(t, "/"+fakeupstream.MavenFile(group, "nopom", "1.0", ".jar")); r.StatusCode != http.StatusNotFound ||
		!strings.Contains(string(b), "has no POM upstream") {
		t.Errorf("no POM: %d %s", r.StatusCode, b)
	}
	if len(e.upstreamRequests("nopom-1.0.jar")) != 0 {
		t.Error("the jar of a version without a POM was fetched")
	}
	// A POM without a Last-Modified: the publish time is unknown and the
	// fail-closed rule refuses.
	e.up.SetFile(fakeupstream.MavenFile(group, "nodate", "1.0", ".pom"), []byte("<project/>"), time.Time{})
	if r, b := e.get(t, "/"+fakeupstream.MavenFile(group, "nodate", "1.0", ".pom")); r.StatusCode != http.StatusForbidden ||
		!strings.Contains(string(b), "publish time unknown") {
		t.Errorf("no Last-Modified: %d %s", r.StatusCode, b)
	}

	// The POM is fetched once for its time and cached for good.
	for range 2 {
		if r, _ := e.get(t, metaPath); r.StatusCode != http.StatusOK {
			t.Fatalf("metadata: %d", r.StatusCode)
		}
	}
	if n := len(e.upstreamRequests("lib-1.0.pom")); n != 1 {
		t.Errorf("POM fetched %d times for its publish time, want 1", n)
	}

	down := newEnv(t, envOptions{upstreamURL: closedURL(t)})
	rt, _ := parsePath(jarPath("1.0"))
	if _, _, err := down.handler.publishTime(t.Context(), rt, "1.0"); err == nil {
		t.Error("publishTime with the upstream down succeeded")
	}
}

func TestUpstreamCredentials(t *testing.T) {
	up := fakeupstream.NewMaven(t)
	up.Add(t, fakeupstream.MavenArtifact{Group: group, Artifact: artifact, Version: "1.0", Published: old})
	target, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	guarded := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "reader" || p != "s3cret" {
			w.Header().Set("WWW-Authenticate", `Basic realm="nexus"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(guarded.Close)

	e := newEnv(t, envOptions{
		upstreamURL: guarded.URL,
		credentials: &config.UpstreamCredentials{UsernameEnv: "MVN_USER", PasswordEnv: "MVN_PASS"},
		env:         map[string]string{"MVN_USER": "reader", "MVN_PASS": "s3cret"},
	})
	if r, b := e.get(t, metaPath); r.StatusCode != http.StatusOK || !strings.Contains(string(b), "<version>1.0</version>") {
		t.Errorf("metadata through an authenticated upstream: %d %s", r.StatusCode, b)
	}
	if r, _ := e.get(t, jarPath("1.0")); r.StatusCode != http.StatusOK {
		t.Errorf("jar through an authenticated upstream: %d", r.StatusCode)
	}
}

func TestRouting(t *testing.T) {
	e := newEnv(t, envOptions{})
	r, _ := e.do(t, http.MethodPut, jarPath("1.0"), nil)
	if r.StatusCode != http.StatusMethodNotAllowed || r.Header.Get("Allow") != "GET, HEAD" {
		t.Errorf("PUT: %d %v", r.StatusCode, r.Header)
	}
	if r, _ := e.get(t, "/org/lib/1.0/other.jar"); r.StatusCode != http.StatusNotFound {
		t.Errorf("bad path: %d", r.StatusCode)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/other/x", nil))
	if rec.Code != 404 {
		t.Errorf("outside the mount: %d", rec.Code)
	}
}

func TestNew(t *testing.T) {
	e := newEnv(t, envOptions{})
	deps := e.handler.deps
	if _, err := New(config.Repository{Name: "x", Format: config.FormatNPM}, deps); err == nil {
		t.Error("New with another format succeeded")
	}
	deps.Upstream = nil
	if _, err := New(config.Repository{Name: "x", Format: config.FormatMaven}, deps); err == nil {
		t.Error("New without an upstream succeeded")
	}
	var f Format
	if f.Name() != config.FormatMaven {
		t.Errorf("Name = %q", f.Name())
	}
	h, err := f.NewHandler(config.Repository{Name: "x", Format: config.FormatMaven}, e.handler.deps)
	if err != nil || h == nil {
		t.Errorf("NewHandler: %v", err)
	}
	deps = e.handler.deps
	deps.Logger = nil
	if h, err := New(config.Repository{Name: "x", Format: config.FormatMaven}, deps); err != nil || h.log == nil {
		t.Errorf("New without a logger: %v", err)
	}
}
