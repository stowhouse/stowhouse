package npm

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

// sri returns the sha512 Subresource Integrity string of b.
func sri(b []byte) string {
	s := sha512.Sum512(b)
	return "sha512-" + base64.StdEncoding.EncodeToString(s[:])
}

// packumentJSON builds a minimal packument for name. Each version maps to
// its manifest's extra members (raw JSON, without braces), and every
// version is published at old unless times overrides it.
func packumentJSON(t *testing.T, name string, latest string, versions map[string]string, times map[string]time.Time) []byte {
	t.Helper()
	old := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	var b strings.Builder
	b.WriteString(`{"name":` + quote(name) + `,"dist-tags":{"latest":` + quote(latest) + `,"beta":` + quote(latest) + `},"versions":{`)
	keys := make([]string, 0, len(versions))
	for v := range versions {
		keys = append(keys, v)
	}
	slices.Sort(keys)
	for i, v := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(quote(v) + `:{"name":` + quote(name) + `,` + versions[v] + `}`)
	}
	b.WriteString(`},"time":{`)
	for i, v := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		ts := old
		if tt, ok := times[v]; ok {
			ts = tt
		}
		b.WriteString(quote(v) + `:` + quote(ts.Format(time.RFC3339Nano)))
	}
	b.WriteString(`}}`)
	return []byte(b.String())
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TestTarballWithoutIntegrityRefused checks a version with neither a
// usable dist.integrity nor dist.shasum is refused (502) without fetching
// its bytes.
func TestTarballWithoutIntegrityRefused(t *testing.T) {
	for _, tc := range []struct{ name, dist string }{
		{"none", `"dist":{}`},
		{"unparseable", `"dist":{"integrity":"sha512-!!!","shasum":"xyz"}`},
		{"unknown algorithm", `"dist":{"integrity":"md5-AAAA"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			e.reg.set("/noint", packumentJSON(t, "noint", "1.0.0",
				map[string]string{"1.0.0": `"version":"1.0.0",` + tc.dist}, nil))
			e.reg.set("/noint/-/noint-1.0.0.tgz", []byte("unverified bytes"))
			resp, body := e.get(t, "/noint/-/noint-1.0.0.tgz", nil)
			if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "no usable dist.integrity") {
				t.Fatalf("status %d body %s", resp.StatusCode, body)
			}
			if slices.Contains(e.reg.requested(), "/noint/-/noint-1.0.0.tgz") {
				t.Error("fetched the unverifiable tarball")
			}
		})
	}
}

// TestTarballHEADVerifiesStored checks a HEAD for a stored tarball whose
// bytes no longer match the packument's digest fails rather than claiming
// success.
func TestTarballHEADVerifiesStored(t *testing.T) {
	e := newEnv(t, envOptions{upstreamTTL: time.Nanosecond})
	good := []byte("tarball bytes v1")
	e.reg.set("/swap/-/swap-1.0.0.tgz", good)
	e.reg.set("/swap", packumentJSON(t, "swap", "1.0.0",
		map[string]string{"1.0.0": `"version":"1.0.0","dist":{"integrity":` + quote(sri(good)) + `}`}, nil))
	if resp, body := e.get(t, "/swap/-/swap-1.0.0.tgz", nil); resp.StatusCode != http.StatusOK || string(body) != string(good) {
		t.Fatalf("first GET %d %q", resp.StatusCode, body)
	}
	head := func() int {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodHead, e.srv.URL+"/repository/"+testRepo+"/swap/-/swap-1.0.0.tgz", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := head(); code != http.StatusOK {
		t.Fatalf("HEAD with matching digest = %d", code)
	}
	// Upstream's packument now publishes a different digest for 1.0.0.
	e.reg.set("/swap", packumentJSON(t, "swap", "1.0.0",
		map[string]string{"1.0.0": `"version":"1.0.0","dist":{"integrity":` + quote(sri([]byte("other bytes"))) + `}`}, nil))
	if code := head(); code != http.StatusBadGateway {
		t.Errorf("HEAD of stored bytes not matching the packument = %d, want 502", code)
	}
}

// TestPackumentNameMismatch checks the packument's top-level name must
// equal the requested name exactly, on both paths, and that mixed-case
// names are not folded.
func TestPackumentNameMismatch(t *testing.T) {
	tarball := []byte("bytes")
	manifest := map[string]string{"1.0.0": `"version":"1.0.0","dist":{"integrity":` + quote(sri(tarball)) + `}`}
	for _, tc := range []struct {
		name, request, docName string
		want                   int
	}{
		{"match", "victim", "victim", http.StatusOK},
		{"other package", "victim", "evil", http.StatusBadGateway},
		{"case differs", "victim", "Victim", http.StatusBadGateway},
		{"mixed case kept", "JSONStream", "JSONStream", http.StatusOK},
		{"missing", "victim", "", http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			doc := packumentJSON(t, tc.docName, "1.0.0", manifest, nil)
			if tc.docName == "" {
				doc = []byte(strings.Replace(string(doc), `"name":"",`, ``, 1))
			}
			e.reg.set("/"+tc.request, doc)
			e.reg.set("/"+tc.request+"/-/"+tc.request+"-1.0.0.tgz", tarball)
			if resp, body := e.get(t, "/"+tc.request, nil); resp.StatusCode != tc.want {
				t.Errorf("packument status %d, want %d: %s", resp.StatusCode, tc.want, body)
			}
			if resp, body := e.get(t, "/"+tc.request+"/-/"+tc.request+"-1.0.0.tgz", nil); resp.StatusCode != tc.want {
				t.Errorf("tarball status %d, want %d: %s", resp.StatusCode, tc.want, body)
			}
		})
	}
}

// TestPackumentMismatchedVersionNotLatest checks a manifest dropped because
// its "version" disagrees with its key is treated as refused: dist-tags
// pointing at it are repointed or removed, and pickLatest never chooses it.
func TestPackumentMismatchedVersionNotLatest(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	m := func(declared string) string {
		return `"version":` + quote(declared) + `,"dist":{"shasum":"` + strings.Repeat("a", 40) + `"}`
	}
	tests := []struct {
		name       string
		latest     string
		versions   map[string]string
		times      map[string]time.Time
		rules      []config.Rule
		wantLatest string
	}{
		{
			name:   "latest points at mismatched",
			latest: "2.0.0",
			versions: map[string]string{
				"1.0.0": m("1.0.0"),
				"2.0.0": m("9.9.9"),
			},
			wantLatest: "1.0.0",
		},
		{
			name:   "pickLatest skips mismatched",
			latest: "1.5.0",
			versions: map[string]string{
				"1.0.0": m("1.0.0"),
				"1.5.0": m("1.5.0"),
				"3.0.0": m("3.0.1"),
			},
			times:      map[string]time.Time{"1.5.0": now.Add(-time.Hour)},
			rules:      []config.Rule{minAge(24 * time.Hour)},
			wantLatest: "1.0.0",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envOptions{rules: tc.rules, now: now})
			e.reg.set("/mm", packumentJSON(t, "mm", tc.latest, tc.versions, tc.times))
			resp, body := e.get(t, "/mm", nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d: %s", resp.StatusCode, body)
			}
			p := decodePackument(t, body)
			if p.DistTags["latest"] != tc.wantLatest {
				t.Errorf("latest = %q, want %q", p.DistTags["latest"], tc.wantLatest)
			}
			if _, ok := p.DistTags["beta"]; ok {
				t.Errorf("beta tag kept pointing at %q", p.DistTags["beta"])
			}
			for v := range p.DistTags {
				if _, ok := p.Versions[p.DistTags[v]]; !ok {
					t.Errorf("dist-tag %s points at %q, which is not in versions", v, p.DistTags[v])
				}
			}
		})
	}
}

// TestPackumentCachingWithBaseURL checks that with server.base_url set the
// packument no longer depends on Host, so it varies on Accept alone.
func TestPackumentCachingWithBaseURL(t *testing.T) {
	e := newEnv(t, envOptions{baseURL: "https://stow.example"})
	resp, body := e.get(t, "/is-number", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Vary") != "Accept" || resp.Header.Get("Cache-Control") != "" {
		t.Errorf("Vary %q Cache-Control %q", resp.Header.Get("Vary"), resp.Header.Get("Cache-Control"))
	}
}

// TestTarballMismatchedManifestRefused checks a tarball request for a key
// whose manifest names another version (or a non-string) is refused, as
// the packument path drops that manifest.
func TestTarballMismatchedManifestRefused(t *testing.T) {
	tarball := []byte("bytes")
	integrity := `"dist":{"integrity":` + quote(sri(tarball)) + `}`
	for _, tc := range []struct {
		name, version string
		want          int
	}{
		{"matching", `"version":"1.0.0",`, http.StatusOK},
		{"missing", ``, http.StatusOK},
		{"other version", `"version":"9.9.9",`, http.StatusBadGateway},
		{"not a string", `"version":1,`, http.StatusBadGateway},
		{"case-folded decoy", `"version":"9.9.9","Version":"1.0.0",`, http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			e.reg.set("/mm", packumentJSON(t, "mm", "1.0.0", map[string]string{"1.0.0": tc.version + integrity}, nil))
			e.reg.set("/mm/-/mm-1.0.0.tgz", tarball)
			resp, body := e.get(t, "/mm/-/mm-1.0.0.tgz", nil)
			if resp.StatusCode != tc.want {
				t.Errorf("status %d, want %d: %s", resp.StatusCode, tc.want, body)
			}
			if tc.want != http.StatusOK && slices.Contains(e.reg.requested(), "/mm/-/mm-1.0.0.tgz") {
				t.Error("fetched the tarball of a mismatched manifest")
			}
		})
	}
}
