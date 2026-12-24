package npm

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var abbreviatedAccept = http.Header{"Accept": {"application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*"}}

func minAge(d time.Duration) config.Rule {
	return config.Rule{Name: "min-age", Type: config.RuleMinAge, MinAge: config.Duration(d)}
}

func osvRule() config.Rule {
	return config.Rule{Name: "osv", Type: config.RuleOSVMalicious}
}

func TestPackumentFull(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge(7 * 24 * time.Hour)}})
	resp, body := e.get(t, "/is-number", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != contentTypeJSON {
		t.Errorf("Content-Type %q", ct)
	}
	// No base_url: the links depend on Host, so shared caches must key on
	// it and revalidate.
	if resp.Header.Get("ETag") == "" || resp.Header.Get("Vary") != "Accept, Accept-Encoding, Host" ||
		resp.Header.Get("Cache-Control") != "no-cache" {
		t.Errorf("headers %v", resp.Header)
	}
	got := decodePackument(t, body)
	var want packumentDoc
	if err := json.Unmarshal(readFixture(t, "upstream/is-number.json"), &want); err != nil {
		t.Fatal(err)
	}
	if len(got.Versions) != len(want.Versions) || len(got.Time) != len(want.Time) {
		t.Fatalf("versions %d/%d time %d/%d", len(got.Versions), len(want.Versions), len(got.Time), len(want.Time))
	}
	if got.DistTags["latest"] != "7.0.0" {
		t.Errorf("dist-tags %v", got.DistTags)
	}
	for v, raw := range got.Versions {
		if tb := tarballOf(t, raw); tb != e.repoURL+"/is-number/-/is-number-"+v+".tgz" {
			t.Errorf("version %s tarball %q", v, tb)
		}
	}
	// Everything but the tarball URLs is unchanged: readme, users, etc.
	var g, w map[string]json.RawMessage
	_ = json.Unmarshal(body, &g)
	_ = json.Unmarshal(readFixture(t, "upstream/is-number.json"), &w)
	for k := range w {
		if k == "versions" {
			continue
		}
		if !jsonEqual(t, g[k], w[k]) {
			t.Errorf("member %q changed", k)
		}
	}
	// Plain allows are not audited (audit volume rule).
	if lines := e.audit.Lines(t); len(lines) != 0 {
		t.Errorf("audit lines for an all-allowed packument: %v", lines)
	}
}

func jsonEqual(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		return false
	}
	if err := json.Unmarshal(b, &y); err != nil {
		return false
	}
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	return bytes.Equal(xa, ya)
}

// TestAbbreviatedMatchesRegistry checks the derived abbreviated packument
// against the registry's own abbreviated form, recorded for each fixture
// package: same top-level members, same versions, and every version
// manifest equal apart from the rewritten tarball URL.
func TestAbbreviatedMatchesRegistry(t *testing.T) {
	e := newEnv(t, envOptions{})
	for _, tc := range []struct{ path, file string }{
		{"/is-number", "is-number"},
		{"/left-pad", "left-pad"},
		{"/@types%2fms", "@types__ms"},
		{"/@isaacs/string-locale-compare", "@isaacs__string-locale-compare"},
		{"/bufferutil", "bufferutil"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			resp, body := e.get(t, tc.path, abbreviatedAccept)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d: %s", resp.StatusCode, body)
			}
			if ct := resp.Header.Get("Content-Type"); ct != contentTypeAbbreviated {
				t.Errorf("Content-Type %q", ct)
			}
			var got, want map[string]json.RawMessage
			if err := json.Unmarshal(body, &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(readFixture(t, "upstream/"+tc.file+".corgi.json"), &want); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(sortedKeys(got), sortedKeys(want)) {
				t.Fatalf("top-level members %v, registry has %v", sortedKeys(got), sortedKeys(want))
			}
			for _, k := range []string{"name", "dist-tags", "modified"} {
				if !jsonEqual(t, got[k], want[k]) {
					t.Errorf("%s: %s, registry %s", k, got[k], want[k])
				}
			}
			var gv, wv map[string]map[string]json.RawMessage
			_ = json.Unmarshal(got["versions"], &gv)
			_ = json.Unmarshal(want["versions"], &wv)
			if len(gv) != len(wv) {
				t.Fatalf("%d versions, registry %d", len(gv), len(wv))
			}
			for v, wm := range wv {
				gm := gv[v]
				if !slices.Equal(sortedKeys(gm), sortedKeys(wm)) {
					t.Errorf("%s fields %v, registry %v", v, sortedKeys(gm), sortedKeys(wm))
					continue
				}
				for k := range wm {
					if k == "dist" {
						var gd, wd map[string]json.RawMessage
						_ = json.Unmarshal(gm[k], &gd)
						_ = json.Unmarshal(wm[k], &wd)
						delete(gd, "tarball")
						delete(wd, "tarball")
						g, _ := json.Marshal(gd)
						w, _ := json.Marshal(wd)
						if !jsonEqual(t, g, w) {
							t.Errorf("%s dist differs", v)
						}
						continue
					}
					if !jsonEqual(t, gm[k], wm[k]) {
						t.Errorf("%s %s: %s, registry %s", v, k, gm[k], wm[k])
					}
				}
			}
		})
	}
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

func TestPackumentScopedForms(t *testing.T) {
	e := newEnv(t, envOptions{})
	for _, p := range []string{"/@types%2fms", "/@types%2Fms", "/@types/ms"} {
		resp, body := e.get(t, p, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d: %s", p, resp.StatusCode, body)
		}
		doc := decodePackument(t, body)
		if doc.Name != "@types/ms" {
			t.Errorf("%s: name %q", p, doc.Name)
		}
		if tb := tarballOf(t, doc.Versions["2.1.0"]); tb != e.repoURL+"/@types/ms/-/ms-2.1.0.tgz" {
			t.Errorf("%s: tarball %q", p, tb)
		}
	}
	// One upstream fetch for all three spellings: they share a cache key.
	n := 0
	for _, r := range e.reg.requested() {
		if r == "/@types%2fms" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("upstream requests %v", e.reg.requested())
	}
}

func TestPackumentMinAgeRefusal(t *testing.T) {
	pub := fixturePublishTime(t, "is-number.json", "7.0.0")
	e := newEnv(t, envOptions{
		rules: []config.Rule{minAge(7 * 24 * time.Hour)},
		now:   pub.Add(24 * time.Hour),
	})
	for _, accept := range []http.Header{nil, abbreviatedAccept} {
		resp, body := e.get(t, "/is-number", accept)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		doc := decodePackument(t, body)
		if _, ok := doc.Versions["7.0.0"]; ok {
			t.Error("refused 7.0.0 still in versions")
		}
		if _, ok := doc.Time["7.0.0"]; ok {
			t.Error("refused 7.0.0 still in time")
		}
		if _, ok := doc.Versions["6.0.0"]; !ok {
			t.Error("6.0.0 missing")
		}
		if doc.DistTags["latest"] != "6.0.0" {
			t.Errorf("latest %q, want 6.0.0", doc.DistTags["latest"])
		}
	}
	// One decision line per packument request for the refused version.
	lines := e.audit.Lines(t)
	if len(lines) != 2 {
		t.Fatalf("audit lines %v", lines)
	}
	for _, l := range lines {
		if l["coords"] != "npm:is-number@7.0.0" || l["decision"] != "deny" || l["rule"] != "min-age" ||
			!strings.Contains(l["reason"].(string), "under the minimum age") {
			t.Errorf("audit line %v", l)
		}
	}
}

func TestPackumentAllRefused(t *testing.T) {
	e := newEnv(t, envOptions{
		rules: []config.Rule{osvRule()},
		malicious: []meta.MaliciousRecord{{
			Ecosystem: "npm", Name: "left-pad", ID: "MAL-2099-1", Summary: "test advisory",
			Ranges: []meta.Range{{Type: "SEMVER", Events: []meta.Event{{Introduced: "0"}}}},
		}},
	})
	resp, body := e.get(t, "/left-pad", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	var msg struct{ Error string }
	if err := json.Unmarshal(body, &msg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg.Error, "every version of left-pad is refused") || !strings.Contains(msg.Error, "MAL-2099-1") ||
		!strings.Contains(msg.Error, "and 12 more") {
		t.Errorf("error %q", msg.Error)
	}
	if n := len(e.audit.Lines(t)); n != 15 {
		t.Errorf("%d audit lines, want one per refused version (15)", n)
	}
}

func TestPackumentDryRunAudited(t *testing.T) {
	r := osvRule()
	r.DryRun = true
	e := newEnv(t, envOptions{
		rules: []config.Rule{r},
		malicious: []meta.MaliciousRecord{{
			Ecosystem: "npm", Name: "is-number", ID: "MAL-2099-2", Versions: []string{"7.0.0"},
		}},
	})
	for range 2 { // fresh, then from the decision cache
		resp, body := e.get(t, "/is-number", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d", resp.StatusCode)
		}
		if _, ok := decodePackument(t, body).Versions["7.0.0"]; !ok {
			t.Fatal("dry-run refusal removed 7.0.0")
		}
	}
	lines := e.audit.Lines(t)
	if len(lines) != 2 {
		t.Fatalf("audit lines %v", lines)
	}
	for _, l := range lines {
		if l["coords"] != "npm:is-number@7.0.0" || l["decision"] != "allow" {
			t.Errorf("audit line %v", l)
		}
	}
}

func TestPackumentETag(t *testing.T) {
	e := newEnv(t, envOptions{})
	resp, _ := e.get(t, "/is-number", nil)
	etag := resp.Header.Get("ETag")
	resp, body := e.get(t, "/is-number", http.Header{"If-None-Match": {etag}})
	if resp.StatusCode != http.StatusNotModified || len(body) != 0 {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	resp, _ = e.get(t, "/is-number", abbreviatedAccept)
	if resp.Header.Get("ETag") == etag {
		t.Error("abbreviated and full packuments share an ETag")
	}
}

func TestPackumentErrors(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.reg.set("/broken", []byte(`{"name":"broken","versions":{"1.0.0":{}`))
	e.reg.set("/gone", []byte(`{"_id":"gone","name":"gone","time":{"created":"2020-01-01T00:00:00.000Z","modified":"2020-02-01T00:00:00.000Z","unpublished":{"time":"2020-02-01T00:00:00.000Z","versions":["1.0.0"]}}}`))
	e.reg.set("/dup", []byte(`{"name":"dup","versions":{"1.0.0":{},"1.0.0":{}}}`))
	for _, tc := range []struct {
		path   string
		status int
		inBody string
	}{
		{"/no-such-package", http.StatusNotFound, "not found"},
		{"/broken", http.StatusBadGateway, "malformed"},
		{"/dup", http.StatusBadGateway, "malformed"},
		{"/gone", http.StatusNotFound, "unpublished"},
		{"/%2e%2e", http.StatusNotFound, "not found"},
		{"/-/v1/no-such", http.StatusNotFound, "not found"},
		{"/is-number/7.0.0", http.StatusNotFound, "not found"},
	} {
		resp, body := e.get(t, tc.path, nil)
		if resp.StatusCode != tc.status || !strings.Contains(string(body), tc.inBody) {
			t.Errorf("%s: status %d body %s", tc.path, resp.StatusCode, body)
		}
		if resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: error headers %v", tc.path, resp.Header)
		}
	}
	resp, body := e.get(t, "/-/ping", nil)
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "{}" {
		t.Errorf("ping: %d %s", resp.StatusCode, body)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPut, e.srv.URL+"/repository/"+testRepo+"/is-number", nil)
	r, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Body.Close()
	if r.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("PUT: %d", r.StatusCode)
	}
}

func TestUpstreamUnavailable(t *testing.T) {
	e := newEnv(t, envOptions{upstreamTTL: time.Nanosecond})
	e.reg.setStatus(http.StatusBadGateway)
	resp, body := e.get(t, "/is-number", nil)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "unavailable") {
		t.Fatalf("nothing cached: status %d %s", resp.StatusCode, body)
	}
	e.reg.setStatus(0)
	if resp, _ := e.get(t, "/is-number", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	// Upstream down again: the cached document is served stale.
	e.reg.setStatus(http.StatusServiceUnavailable)
	if resp, _ := e.get(t, "/is-number", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("stale: status %d", resp.StatusCode)
	}
}

func TestPublicURL(t *testing.T) {
	t.Run("base_url", func(t *testing.T) {
		e := newEnv(t, envOptions{baseURL: "https://npm.example.com/stow/"})
		_, body := e.get(t, "/is-number", http.Header{"X-Forwarded-Host": {"evil.example"}})
		tb := tarballOf(t, decodePackument(t, body).Versions["7.0.0"])
		if tb != "https://npm.example.com/stow/repository/npm-proxy/is-number/-/is-number-7.0.0.tgz" {
			t.Errorf("tarball %q", tb)
		}
	})
	t.Run("untrusted forwarded headers ignored", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		_, body := e.get(t, "/is-number", http.Header{"X-Forwarded-Host": {"evil.example"}, "X-Forwarded-Proto": {"https"}})
		if tb := tarballOf(t, decodePackument(t, body).Versions["7.0.0"]); !strings.HasPrefix(tb, e.srv.URL+"/") {
			t.Errorf("tarball %q", tb)
		}
	})
	t.Run("trusted proxy", func(t *testing.T) {
		e := newEnv(t, envOptions{trusted: []string{"127.0.0.0/8", "::1/128"}})
		_, body := e.get(t, "/is-number", http.Header{"X-Forwarded-Host": {"npm.example.com"}, "X-Forwarded-Proto": {"https"}})
		tb := tarballOf(t, decodePackument(t, body).Versions["7.0.0"])
		if tb != "https://npm.example.com/repository/npm-proxy/is-number/-/is-number-7.0.0.tgz" {
			t.Errorf("tarball %q", tb)
		}
	})
}

func TestTarball(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge(24 * time.Hour)}})
	want := readFixture(t, "tarballs/is-number-7.0.0.tgz")
	for i := range 2 { // miss, then hit
		resp, body := e.get(t, "/is-number/-/is-number-7.0.0.tgz", nil)
		if resp.StatusCode != http.StatusOK || !bytes.Equal(body, want) {
			t.Fatalf("request %d: status %d, %d bytes", i, resp.StatusCode, len(body))
		}
		if resp.Header.Get("Content-Type") != "application/octet-stream" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("Content-Type %q, X-Content-Type-Options %q", resp.Header.Get("Content-Type"), resp.Header.Get("X-Content-Type-Options"))
		}
	}
	resp, body := e.get(t, "/@types/ms/-/ms-2.1.0.tgz", nil)
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, readFixture(t, "tarballs/ms-2.1.0.tgz")) {
		t.Fatalf("scoped: status %d", resp.StatusCode)
	}
	resp, _ = e.get(t, "/@types%2fms/-/ms-2.1.0.tgz", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("scoped %%2f: status %d", resp.StatusCode)
	}
	lines := e.audit.Lines(t)
	if len(lines) != 4 {
		t.Fatalf("audit lines %v", lines)
	}
	if l := lines[0]; l["action"] != "serve" || l["coords"] != "npm:is-number@7.0.0" || l["cache"] != "miss" ||
		l["decision"] != "allow" || l["size"] != float64(len(want)) {
		t.Errorf("first serve %v", l)
	}
	if l := lines[1]; l["cache"] != "hit" {
		t.Errorf("second serve %v", l)
	}
	// The packument's tarball URL is on registry.npmjs.org, a different
	// origin from the test upstream, so the conventional path was used.
	if !slices.Contains(e.reg.requested(), "/is-number/-/is-number-7.0.0.tgz") {
		t.Errorf("upstream requests %v", e.reg.requested())
	}
}

// TestTarballETag checks that a tarball request whose If-None-Match holds
// the tarball's digest ETag gets a 304 with no body.
func TestTarballETag(t *testing.T) {
	e := newEnv(t, envOptions{})
	const path = "/is-number/-/is-number-7.0.0.tgz"
	resp, _ := e.get(t, path, nil)
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("no ETag")
	}
	resp, body := e.get(t, path, http.Header{"If-None-Match": {etag}})
	if resp.StatusCode != http.StatusNotModified || len(body) != 0 {
		t.Fatalf("status %d, %d bytes", resp.StatusCode, len(body))
	}
	if resp.Header.Get("ETag") != etag {
		t.Errorf("304 ETag %q, want %q", resp.Header.Get("ETag"), etag)
	}
	resp, body = e.get(t, path, http.Header{"If-None-Match": {`"sha256:other"`}})
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, readFixture(t, "tarballs/is-number-7.0.0.tgz")) {
		t.Fatalf("non-matching ETag: status %d, %d bytes", resp.StatusCode, len(body))
	}
}

// TestTarballUpstreamURL checks which dist.tarball URLs are followed: the
// upstream's own origin always, another https host only when it is in
// upstream.artifact_hosts, and nothing else (the conventional path is used
// instead).
func TestTarballUpstreamURL(t *testing.T) {
	const conventional = "/is-number/-/is-number-7.0.0.tgz"
	for _, tc := range []struct {
		name  string
		hosts []string
		dist  string
		want  string // "" means the dist URL itself
	}{
		{"empty", nil, "", conventional},
		{"same origin", nil, "{upstream}/is-number/-/is-number-7.0.0.tgz", ""},
		{"other host without artifact_hosts", nil, "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz", conventional},
		{"artifact host", []string{"registry.npmjs.org"}, "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz", ""},
		{"artifact host over http", []string{"registry.npmjs.org"}, "http://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz", conventional},
		{"unlisted host", []string{"registry.npmjs.org"}, "https://169.254.169.254/latest/meta-data", conventional},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envOptions{artifactHosts: tc.hosts})
			dist := strings.ReplaceAll(tc.dist, "{upstream}", e.reg.srv.URL)
			want := tc.want
			if want == "" {
				want = dist
			}
			if got := e.handler.tarballUpstreamURL(dist, "is-number", "is-number-7.0.0.tgz"); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

func TestTarballRefused(t *testing.T) {
	pub := fixturePublishTime(t, "is-number.json", "7.0.0")
	e := newEnv(t, envOptions{rules: []config.Rule{minAge(7 * 24 * time.Hour)}, now: pub.Add(time.Hour)})
	resp, body := e.get(t, "/is-number/-/is-number-7.0.0.tgz", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var msg struct{ Error string }
	_ = json.Unmarshal(body, &msg)
	if !strings.Contains(msg.Error, "is-number@7.0.0 is refused by stowhouse policy rule min-age") ||
		!strings.Contains(msg.Error, "under the minimum age") {
		t.Errorf("error %q", msg.Error)
	}
	for _, r := range e.reg.requested() {
		if strings.HasSuffix(r, ".tgz") {
			t.Errorf("refused tarball fetched upstream: %v", r)
		}
	}
	lines := e.audit.Lines(t)
	if len(lines) != 1 || lines[0]["action"] != "decision" || lines[0]["decision"] != "deny" {
		t.Errorf("audit lines %v", lines)
	}
}

func TestTarballErrors(t *testing.T) {
	e := newEnv(t, envOptions{})
	for _, tc := range []struct {
		path   string
		status int
	}{
		{"/is-number/-/is-number-99.0.0.tgz", http.StatusNotFound},
		{"/is-number/-/other-7.0.0.tgz", http.StatusNotFound},
		{"/is-number/-/is-number-7.0.0.tar", http.StatusNotFound},
		{"/no-such-package/-/no-such-package-1.0.0.tgz", http.StatusNotFound},
	} {
		if resp, body := e.get(t, tc.path, nil); resp.StatusCode != tc.status {
			t.Errorf("%s: status %d %s", tc.path, resp.StatusCode, body)
		}
	}
	// Tampered bytes upstream fail the packument's sha512 integrity.
	e.reg.set("/is-number/-/is-number-6.0.0.tgz", []byte("not the published tarball"))
	resp, body := e.get(t, "/is-number/-/is-number-6.0.0.tgz", nil)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "integrity") {
		t.Errorf("tampered: status %d %s", resp.StatusCode, body)
	}
}

func TestHandlerRequiresDeps(t *testing.T) {
	if _, err := New(config.Repository{Name: "x", Format: config.FormatNPM}, format.Deps{}); err == nil {
		t.Error("New accepted empty deps")
	}
	if (Format{}).Name() != config.FormatNPM {
		t.Error("Name")
	}
}
