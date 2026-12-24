package apt

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// flatSource are the files of the source package hello 1.0 of a flat
// repository.
var flatSource = map[string][]byte{
	"hello_1.0.dsc":    []byte("Format: 3.0 (native)\nSource: hello\nVersion: 1.0\n"),
	"hello_1.0.tar.xz": []byte("the source of hello 1.0"),
}

// flatPackages fills the flat directories dirs with hello 1.0 (amd64 and
// arm64), an epoch version and the source package hello 1.0.
func flatPackages(dirs ...string) func(*testing.T, *fakeupstream.Apt) {
	return func(t *testing.T, a *fakeupstream.Apt) {
		for _, d := range dirs {
			a.AddFlat(t, d, "hello", "1.0", "amd64", nil)
			a.AddFlat(t, d, "hello", "1.0", "arm64", nil)
			a.AddFlat(t, d, "libfoo", "1:2.3-1", "amd64", nil)
			a.AddFlatSource(d, "hello", "1.0", flatSource)
		}
	}
}

func TestParseFlatPath(t *testing.T) {
	root, stable, nested := flatSuite("."), flatSuite("stable"), flatSuite("stable/extra")
	if root.root != "" || stable.root != "stable/" || !root.flat || root.label() != "the flat directory ." {
		t.Fatalf("suites %+v %+v", root, stable)
	}
	all := []suite{root, stable, nested}
	for p, want := range map[string]route{
		"/InRelease":                      {kind: routeRelease, suite: root, file: "InRelease"},
		"/Release.gpg":                    {kind: routeRelease, suite: root, file: "Release.gpg"},
		"/Packages.gz":                    {kind: routeIndex, suite: root, file: "Packages.gz"},
		"/by-hash/SHA256/" + hashA:        {kind: routeIndex, suite: root, file: "by-hash/SHA256/" + hashA},
		"/hello_1.0_amd64.deb":            {kind: routeDeb, file: "hello_1.0_amd64.deb", arch: "amd64"},
		"/hello_1.0.dsc":                  {kind: routeIndex, suite: root, file: "hello_1.0.dsc"},
		"/stable/InRelease":               {kind: routeRelease, suite: stable, file: "InRelease"},
		"/stable/Sources.xz":              {kind: routeIndex, suite: stable, file: "Sources.xz"},
		"/stable/extra/Release":           {kind: routeRelease, suite: nested, file: "Release"},
		"/stable/extra/hello_1.0_all.deb": {kind: routeDeb, file: "stable/extra/hello_1.0_all.deb", arch: "all"},
		"/stable/other/InRelease":         {kind: routeIndex, suite: stable, file: "other/InRelease"},
		"/stablemate/InRelease":           {kind: routeIndex, suite: root, file: "stablemate/InRelease"},
	} {
		if got, ok := parseFlatPath(p, all); !ok || got != want {
			t.Errorf("parseFlatPath(%q) = %+v %v, want %+v", p, got, ok, want)
		}
	}
	// Without the root directory, paths outside every directory can only
	// be package files.
	for p, want := range map[string]route{
		"/stable/InRelease":    {kind: routeRelease, suite: stable, file: "InRelease"},
		"/InRelease":           {kind: routeSource, file: "InRelease"},
		"/other/hello_1.0.dsc": {kind: routeSource, file: "other/hello_1.0.dsc"},
		"/hello_1.0_amd64.deb": {kind: routeDeb, file: "hello_1.0_amd64.deb", arch: "amd64"},
	} {
		if got, ok := parseFlatPath(p, []suite{stable}); !ok || got != want {
			t.Errorf("parseFlatPath(%q) with stable only = %+v %v, want %+v", p, got, ok, want)
		}
	}
	for _, p := range []string{"", "/", "InRelease", "/../InRelease", "/stable//InRelease", "/./InRelease", "/.hidden", "/a b.deb", "/stable/"} {
		if got, ok := parseFlatPath(p, all); ok {
			t.Errorf("parseFlatPath(%q) = %+v, want no route", p, got)
		}
	}
}

// A flat repository whose directory is the upstream URL itself, as apt
// reaches it with "deb <url> ./": signed release files, the indexes its
// Release lists, and packages by their Filename relative to the URL.
func TestFlatRepository(t *testing.T) {
	e := newEnv(t, envOptions{flat: []string{"."}, populate: flatPackages(".")})
	for _, f := range []string{"InRelease", "Release", "Release.gpg"} {
		if got := e.mustGet(t, "/"+f); !bytes.Equal(got, e.up.File(f)) {
			t.Errorf("%s is not the upstream's bytes", f)
		}
	}
	for _, f := range []string{"Packages", "Packages.gz", "Sources.gz"} {
		resp, body := e.get(t, "/"+f)
		if resp.StatusCode != http.StatusOK || !bytes.Equal(body, e.up.File(f)) || resp.Header.Get("Cache-Control") != "no-cache" {
			t.Errorf("%s: status %d, headers %v", f, resp.StatusCode, resp.Header)
		}
	}
	gz := e.up.File("Packages.gz")
	resp, body := e.get(t, "/by-hash/SHA256/"+sha256Hex(gz))
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, gz) || resp.Header.Get("Cache-Control") != immutableCaching {
		t.Errorf("by-hash index: status %d, headers %v", resp.StatusCode, resp.Header)
	}
	// The index was fetched from the upstream by hash too.
	if got := e.upstreamRequests("/by-hash/SHA256/" + sha256Hex(gz)); len(got) == 0 {
		t.Errorf("Packages.gz was not fetched by hash: %v", e.up.Requests())
	}

	for _, arch := range []string{"amd64", "arm64"} {
		p := fakeupstream.FlatDebPath(".", "hello", "1.0", arch)
		resp, body := e.get(t, "/"+p)
		if resp.StatusCode != http.StatusOK || !bytes.Equal(body, e.up.File(p)) || resp.Header.Get("Content-Type") != "application/vnd.debian.binary-package" {
			t.Errorf("%s: status %d, headers %v", p, resp.StatusCode, resp.Header)
		}
	}
	if !auditHas(t, e, "serve", "apt:hello@1.0", "", "") {
		t.Errorf("no serve event for apt:hello@1.0: %v", e.audit.Lines(t))
	}
	e.mustGet(t, "/"+fakeupstream.FlatDebPath(".", "libfoo", "1:2.3-1", "amd64"))
	if !auditHas(t, e, "serve", "apt:libfoo@1:2.3-1", "", "") {
		t.Errorf("no serve event with the epoch: %v", e.audit.Lines(t))
	}
	// A resumed download.
	p := fakeupstream.FlatDebPath(".", "hello", "1.0", "amd64")
	resp, body = e.do(t, http.MethodGet, "/"+p, http.Header{"Range": {"bytes=3-"}})
	if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(body, e.up.File(p)[3:]) {
		t.Errorf("ranged flat .deb: status %d", resp.StatusCode)
	}
	// The source package's files lie beside the indexes.
	for name, want := range flatSource {
		resp, body := e.get(t, "/"+name)
		if resp.StatusCode != http.StatusOK || !bytes.Equal(body, want) {
			t.Errorf("%s: status %d: %.80s", name, resp.StatusCode, body)
		}
	}

	// Nothing a verified index does not list is served or fetched.
	for _, p := range []string{"evil_1.0_amd64.deb", "evil_1.0.dsc", "dists/bookworm/InRelease", "pool/main/h/hello/hello_1.0_amd64.deb", "sub/InRelease", "Contents-amd64.gz"} {
		if resp, _ := e.get(t, "/"+p); resp.StatusCode != http.StatusNotFound {
			t.Errorf("unlisted %s: status %d, want 404", p, resp.StatusCode)
		}
		if got := e.upstreamRequests("/" + p); len(got) != 0 {
			t.Errorf("unlisted %s was asked of the upstream: %v", p, got)
		}
	}
	if resp, _ := e.do(t, http.MethodPut, "/"+p, nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("PUT: status %d", resp.StatusCode)
	}
}

// A flat directory below the upstream URL ("deb <url> stable/"), and two
// directories of one repository.
func TestFlatDirectories(t *testing.T) {
	e := newEnv(t, envOptions{flat: []string{"stable"}, populate: flatPackages("stable")})
	e.mustGet(t, "/stable/InRelease")
	e.mustGet(t, "/stable/Packages.gz")
	p := fakeupstream.FlatDebPath("stable", "hello", "1.0", "amd64")
	if p != "stable/hello_1.0_amd64.deb" {
		t.Fatalf("path %q", p)
	}
	if got := e.mustGet(t, "/"+p); !bytes.Equal(got, e.up.File(p)) {
		t.Error("the .deb is not the upstream's bytes")
	}
	e.mustGet(t, "/stable/hello_1.0.dsc")
	gz := e.up.File("stable/Sources.gz")
	e.mustGet(t, "/stable/by-hash/SHA256/"+sha256Hex(gz))
	// The upstream URL itself is not a configured directory.
	for _, p := range []string{"InRelease", "Packages.gz", "hello_1.0_amd64.deb", "hello_1.0.dsc"} {
		if resp, _ := e.get(t, "/"+p); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s outside the directory: status %d, want 404", p, resp.StatusCode)
		}
	}

	e = newEnv(t, envOptions{flat: []string{".", "testing"}, populate: func(t *testing.T, a *fakeupstream.Apt) {
		a.AddFlat(t, ".", "hello", "1.0", "amd64", nil)
		a.AddFlat(t, "testing", "hello", "2.0", "amd64", nil)
	}})
	e.mustGet(t, "/InRelease")
	e.mustGet(t, "/testing/InRelease")
	e.mustGet(t, "/"+fakeupstream.FlatDebPath(".", "hello", "1.0", "amd64"))
	e.mustGet(t, "/"+fakeupstream.FlatDebPath("testing", "hello", "2.0", "amd64"))
	// A broken directory does not hide another's package, but is the
	// answer when none lists the file.
	e = newEnv(t, envOptions{flat: []string{".", "testing"}, populate: func(t *testing.T, a *fakeupstream.Apt) {
		a.AddFlat(t, ".", "hello", "1.0", "amd64", nil)
		a.AddFlat(t, "testing", "hello", "2.0", "amd64", nil)
	}})
	e.up.Tamper("InRelease", []byte("garbage"))
	e.mustGet(t, "/"+fakeupstream.FlatDebPath("testing", "hello", "2.0", "amd64"))
	if resp, _ := e.get(t, "/testing/nothere_1_amd64.deb"); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("unlisted with a broken directory: %d, want 502", resp.StatusCode)
	}
}

// A flat repository gets the checks a distribution gets: the signature,
// Valid-Until, the replay guard, the SHA256 of every file, and policy.
func TestFlatRepositoryRefusals(t *testing.T) {
	deb := fakeupstream.FlatDebPath(".", "hello", "1.0", "amd64")

	e := newEnv(t, envOptions{flat: []string{"."}, populate: flatPackages("."), otherKey: true})
	for _, p := range []string{"InRelease", "Release", "Packages.gz", deb, "hello_1.0.dsc"} {
		if resp, _ := e.get(t, "/"+p); resp.StatusCode != http.StatusBadGateway {
			t.Errorf("%s signed by an unknown key: status %d, want 502", p, resp.StatusCode)
		}
	}
	if got := e.upstreamRequests(deb); len(got) != 0 {
		t.Errorf("a .deb of an unverified release was fetched: %v", got)
	}

	e = newEnv(t, envOptions{flat: []string{"."}, populate: flatPackages("."), archive: fakeupstream.AptOptions{NoInRelease: true, NoReleaseGPG: true}})
	if resp, _ := e.get(t, "/Release"); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("unsigned Release: status %d, want 502", resp.StatusCode)
	}

	e = newEnv(t, envOptions{flat: []string{"."}, populate: flatPackages("."), archive: fakeupstream.AptOptions{ValidFor: -time.Hour}})
	if resp, body := e.get(t, "/InRelease"); resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "expired") {
		t.Errorf("expired InRelease: status %d: %s", resp.StatusCode, body)
	}

	e = newEnv(t, envOptions{flat: []string{"."}, populate: flatPackages(".")})
	e.up.Tamper(deb, []byte("not the listed bytes"))
	if resp, _ := e.get(t, "/"+deb); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("tampered .deb: status %d, want 502", resp.StatusCode)
	}
	if !auditHas(t, e, "decision", "apt:hello@1.0", "deny", IntegrityRule) {
		t.Errorf("mismatch not audited: %v", e.audit.Lines(t))
	}
	e.up.Tamper("by-hash/SHA256/"+sha256Hex(e.up.File("Packages")), []byte("Package: evil\n"))
	if resp, _ := e.get(t, "/Packages"); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("tampered Packages: status %d, want 502", resp.StatusCode)
	}

	rule := config.Rule{Name: "age", Type: config.RuleMinAge, MinAge: config.Duration(time.Hour)}
	e = newEnv(t, envOptions{flat: []string{"."}, populate: flatPackages("."), rules: []config.Rule{rule}})
	for _, p := range []string{deb, "hello_1.0.dsc"} {
		resp, body := e.get(t, "/"+p)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "hello 1.0 is refused by stowhouse policy rule age") {
			t.Errorf("%s of a young version: status %d: %s", p, resp.StatusCode, body)
		}
	}
	// The indexes are still served: policy runs on package files.
	e.mustGet(t, "/Packages.gz")
}

// The Release of a flat directory need not name a Suite or Codename, and
// an older one is refused as a replay, per directory.
func TestFlatReleaseVerification(t *testing.T) {
	e := newEnv(t, envOptions{flat: []string{".", "stable"}, populate: flatPackages(".", "stable")})
	h := e.handler
	now := time.Now().UTC()
	signed := func(at time.Time, extra string) signedDoc {
		rel := "Origin: Fake\n" + extra + "Date: " + at.Format(time.RFC1123) + "\nSHA256:\n"
		body := e.up.Key.Clearsign(t, []byte(rel))
		return signedDoc{body: body, doc: &upstream.Document{Digest: sha256.Sum256(body)}}
	}
	root, stable := flatSuite("."), flatSuite("stable")
	if _, err := h.verify(root, inReleaseFile, signed(now.Add(time.Hour), "")); err != nil {
		t.Fatalf("a Release without Suite or Codename: %v", err)
	}
	// Whatever Suite it names is not compared in a flat directory.
	if _, err := h.verify(root, inReleaseFile, signed(now.Add(2*time.Hour), "Suite: elsewhere\nCodename: other\n")); err != nil {
		t.Errorf("a Release naming another suite: %v", err)
	}
	if _, err := h.verify(root, inReleaseFile, signed(now.Add(-24*time.Hour), "")); err == nil || !strings.Contains(err.Error(), "older than") {
		t.Errorf("an older Release of the directory: %v", err)
	}
	// Another directory has a clock of its own, and a distribution still
	// must be named.
	if _, err := h.verify(stable, inReleaseFile, signed(now.Add(time.Minute), "")); err != nil {
		t.Errorf("a Release of another directory: %v", err)
	}
	if _, err := h.verify(distSuite("stable"), inReleaseFile, signed(now.Add(3*time.Hour), "")); err == nil {
		t.Error("a distribution's Release without Suite or Codename was accepted")
	}
}

func TestNewWithoutSuites(t *testing.T) {
	e := newEnv(t, envOptions{})
	repo := config.Repository{Name: testRepo, Format: config.FormatApt, Type: config.TypeProxy,
		Apt: &config.AptSettings{Keys: []string{string(e.up.Key.ArmoredPublicKey(t))}}}
	if _, err := New(repo, e.handler.deps); err == nil || !strings.Contains(err.Error(), "neither distributions nor flat directories") {
		t.Errorf("New without distributions or flat directories: %v", err)
	}
}
