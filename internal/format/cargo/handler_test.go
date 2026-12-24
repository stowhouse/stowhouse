package cargo

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// testNow is the policy clock of min-age tests: 13 days after the recorded
// itoa 1.0.19 (2026-11-09), long after every other recorded version.
var testNow = time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)

func readFixture(t testing.TB, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "upstream", filepath.FromSlash(rel))) //nolint:gosec // Test fixture.
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestConfig(t *testing.T) {
	t.Run("anonymous", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		resp, body := e.get(t, "/config.json")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		var cfg map[string]any
		if err := json.Unmarshal(body, &cfg); err != nil {
			t.Fatal(err)
		}
		want := map[string]any{"dl": e.repoURL + "/api/v1/crates/{crate}/{version}/download", "auth-required": false}
		if len(cfg) != len(want) || cfg["dl"] != want["dl"] || cfg["auth-required"] != false {
			t.Errorf("config.json = %s, want %v", body, want)
		}
		if resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("ETag") == "" ||
			resp.Header.Get("Cache-Control") != "no-cache" || !strings.Contains(resp.Header.Get("Vary"), "Host") {
			t.Errorf("headers: %v", resp.Header)
		}
		again, body := e.do(t, http.MethodGet, "/config.json", http.Header{"If-None-Match": {resp.Header.Get("ETag")}})
		if again.StatusCode != http.StatusNotModified || len(body) != 0 {
			t.Errorf("revalidation: status %d body %q, want 304", again.StatusCode, body)
		}
	})

	t.Run("token required", func(t *testing.T) {
		token, err := auth.NewToken()
		if err != nil {
			t.Fatal(err)
		}
		e := newEnv(t, envOptions{auth: authenticator(t, token, false), baseURL: "https://stowhouse.example.com"})
		if resp, _ := e.get(t, "/config.json"); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("config.json without a token: %d, want 401 (cargo then retries with its token)", resp.StatusCode)
		}
		// cargo sends the token as is.
		resp, body := e.do(t, http.MethodGet, "/config.json", http.Header{"Authorization": {token}})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		want := `{"dl":"https://stowhouse.example.com/repository/crates/api/v1/crates/{crate}/{version}/download","auth-required":true}` + "\n"
		if string(body) != want {
			t.Errorf("config.json = %s, want %s", body, want)
		}
		if resp.Header.Get("Vary") != "Accept" || resp.Header.Get("Cache-Control") == "public" {
			t.Errorf("headers with base_url: %v", resp.Header)
		}
	})
}

func TestIndex(t *testing.T) {
	t.Run("passes allowed lines through unchanged", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		for _, p := range []string{"it/oa/itoa", "cf/g-/cfg-if", "in/fl/inflector", "3/a/anu", "cf/g_/cfg_aliases"} {
			resp, body := e.get(t, "/"+p)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: status %d: %s", p, resp.StatusCode, body)
			}
			if want := readFixture(t, "index/"+p); !bytes.Equal(body, want) {
				t.Errorf("%s: body differs from upstream\n%.300s", p, body)
			}
			if resp.Header.Get("Content-Type") != indexContentType || resp.Header.Get("ETag") == "" ||
				resp.Header.Get("Last-Modified") != "" {
				t.Errorf("%s: headers %v", p, resp.Header)
			}
		}
	})

	t.Run("min-age drops a young version", func(t *testing.T) {
		e := newEnv(t, envOptions{rules: []config.Rule{minAge(14 * 24 * time.Hour)}, now: testNow})
		resp, body := e.get(t, "/it/oa/itoa")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		got := versions(t, body)
		if slices.Contains(got, "1.0.19") || len(got) != 37 || !slices.Contains(got, "1.0.18") {
			t.Errorf("versions = %v, want every version but 1.0.19", got)
		}
		if resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
			t.Errorf("Content-Length %s for %d bytes", resp.Header.Get("Content-Length"), len(body))
		}
		if !auditDenied(t, e, "cargo:itoa@1.0.19", "minimum age") {
			t.Errorf("audit lacks the refusal: %s", e.audit.String())
		}
		// The remaining lines are the upstream's, byte for byte.
		want := readFixture(t, "index/it/oa/itoa")
		for l := range strings.SplitSeq(strings.TrimSpace(string(body)), "\n") {
			if !bytes.Contains(want, []byte(l+"\n")) {
				t.Errorf("line not in the upstream file: %.200s", l)
			}
		}
	})

	t.Run("osv refusal and dry-run", func(t *testing.T) {
		mal := []meta.MaliciousRecord{malVersions("Inflector", "MAL-2099-1", "0.11.4")}
		e := newEnv(t, envOptions{rules: []config.Rule{osvRule()}, malicious: mal})
		_, body := e.get(t, "/in/fl/inflector")
		if got := versions(t, body); slices.Contains(got, "0.11.4") || len(got) != 26 {
			t.Errorf("versions = %v, want every version but 0.11.4", got)
		}
		if !auditDenied(t, e, "cargo:Inflector@0.11.4", "MAL-2099-1") {
			t.Errorf("audit lacks the refusal: %s", e.audit.String())
		}

		dry := newEnv(t, envOptions{rules: []config.Rule{osvRule()}, malicious: mal, dryRun: true})
		resp, body := dry.get(t, "/in/fl/inflector")
		if len(versions(t, body)) != 27 {
			t.Errorf("dry-run dropped a version: %s", body)
		}
		if h := resp.Header.Get("Stowhouse-Policy"); h != "dry-run would-refuse 1" {
			t.Errorf("Stowhouse-Policy = %q", h)
		}
		if etagEnforcing := e.handlerETag(t, "/in/fl/inflector"); etagEnforcing == resp.Header.Get("ETag") {
			t.Error("dry-run and enforcing responses share an ETag")
		}
	})

	t.Run("every version refused", func(t *testing.T) {
		e := newEnv(t, envOptions{rules: []config.Rule{osvRule()}, malicious: []meta.MaliciousRecord{malAll("cfg-if", "MAL-2099-2")}})
		resp, body := e.get(t, "/cf/g-/cfg-if")
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status %d, want 403: %s", resp.StatusCode, body)
		}
		for _, want := range []string{"every version of cfg-if is refused", "cfg-if@0.1.0 refused by osv: malicious package: MAL-2099-2", "and 14 more"} {
			if !strings.Contains(string(body), want) {
				t.Errorf("body lacks %q: %s", want, body)
			}
		}
	})

	t.Run("missing pubtime follows on_error", func(t *testing.T) {
		raw := `{"name":"nopub","vers":"1.0.0","deps":[],"cksum":"` + strings.Repeat("ab", 32) + `","features":{},"yanked":false}` + "\n" +
			`{"name":"nopub","vers":"1.0.1","deps":[],"cksum":"` + strings.Repeat("ab", 32) + `","features":{},"yanked":false,"pubtime":"2020-01-01T00:00:00Z"}` + "\n"
		closed := newEnv(t, envOptions{rules: []config.Rule{minAge(time.Hour)}, now: testNow})
		closed.up.SetIndex("nopub", []byte(raw))
		if _, body := closed.get(t, "/no/pu/nopub"); !slices.Equal(versions(t, body), []string{"1.0.1"}) {
			t.Errorf("fail-closed: %s", body)
		}
		rule := minAge(time.Hour)
		rule.OnError = config.FailOpen
		open := newEnv(t, envOptions{rules: []config.Rule{rule}, now: testNow})
		open.up.SetIndex("nopub", []byte(raw))
		if _, body := open.get(t, "/no/pu/nopub"); len(versions(t, body)) != 2 {
			t.Errorf("fail-open: %s", body)
		}
	})

	t.Run("unusable lines are dropped", func(t *testing.T) {
		sum := strings.Repeat("cd", 32)
		raw := strings.Join([]string{
			`{"name":"mixed","vers":"1.0.0","cksum":"` + sum + `","pubtime":"2020-01-01T00:00:00Z"}`,
			`not json`,
			``,
			`{"name":"mixed","vers":"1.0.1"}`, // no cksum
			`{"name":"mixed","vers":"v1.0.2","cksum":"` + sum + `"}`,               // not cargo's version syntax
			`{"name":"mixed","vers":"1.0.3","cksum":"` + sum + `","vers":"1.0.4"}`, // repeated key: cargo skips it
			`{"name":"mixed","vers":"1.0.5","VERS":"9.9.9","cksum":"` + sum + `"}`, // cargo reads vers, ignores VERS
			`{"name":"mixed","vers":"1.0.6","cksum":"` + sum + `"} trailing`,
			`{"name":"mixed","vers":"1.0.7","cksum":"` + sum + `","pubtime":null}`,
		}, "\n") + "\n"
		e := newEnv(t, envOptions{})
		e.up.SetIndex("mixed", []byte(raw))
		resp, body := e.get(t, "/mi/xe/mixed")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		if got := versions(t, body); !slices.Equal(got, []string{"1.0.0", "1.0.5", "1.0.7"}) {
			t.Errorf("versions = %v", got)
		}
	})

	t.Run("upstream answers for another crate", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.up.SetIndex("evil", readFixture(t, "index/it/oa/itoa"))
		if resp, body := e.get(t, "/ev/il/evil"); resp.StatusCode != http.StatusBadGateway {
			t.Errorf("status %d, want 502: %s", resp.StatusCode, body)
		}
	})

	t.Run("version listed twice", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		line := `{"name":"twice","vers":"1.0.0","cksum":"` + strings.Repeat("ab", 32) + `"}` + "\n"
		e.up.SetIndex("twice", []byte(line+strings.Replace(line, "ab", "cd", 1)))
		if resp, body := e.get(t, "/tw/ic/twice"); resp.StatusCode != http.StatusBadGateway {
			t.Errorf("status %d, want 502: %s", resp.StatusCode, body)
		}
	})

	t.Run("line too long", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		long := `{"name":"long","vers":"1.0.0","cksum":"` + strings.Repeat("ab", 32) + `","x":"` + strings.Repeat("x", maxLineBytes) + `"}` + "\n"
		e.up.SetIndex("long", []byte(long))
		if resp, body := e.get(t, "/lo/ng/long"); resp.StatusCode != http.StatusBadGateway {
			t.Errorf("status %d, want 502: %.200s", resp.StatusCode, body)
		}
	})

	t.Run("not found", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		for _, p := range []string{"/no/ne/nonexistent", "/in/fl/Inflector", "/3/i/itoa", "/it/oa/itoa/", "/IT/OA/itoa"} {
			if resp, _ := e.get(t, p); resp.StatusCode != http.StatusNotFound {
				t.Errorf("%s: status %d, want 404", p, resp.StatusCode)
			}
		}
	})

	t.Run("not modified until the verdicts change", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		resp, _ := e.get(t, "/it/oa/itoa")
		tag := resp.Header.Get("ETag")
		again, body := e.do(t, http.MethodGet, "/it/oa/itoa", http.Header{"If-None-Match": {tag}})
		if again.StatusCode != http.StatusNotModified || len(body) != 0 || again.Header.Get("ETag") != tag {
			t.Errorf("status %d body %q etag %q, want 304 with the tag", again.StatusCode, body, again.Header.Get("ETag"))
		}
		young := newEnv(t, envOptions{rules: []config.Rule{minAge(14 * 24 * time.Hour)}, now: testNow})
		if other := young.handlerETag(t, "/it/oa/itoa"); other == tag {
			t.Error("a response without 1.0.19 has the same ETag as one with it")
		}
	})

	t.Run("head", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		resp, body := e.do(t, http.MethodHead, "/cf/g-/cfg-if", nil)
		if resp.StatusCode != http.StatusOK || len(body) != 0 || resp.Header.Get("Content-Length") != strconv.Itoa(len(readFixture(t, "index/cf/g-/cfg-if"))) {
			t.Errorf("HEAD: status %d, %d bytes, headers %v", resp.StatusCode, len(body), resp.Header)
		}
	})
}

// handlerETag returns the ETag of a GET of p.
func (e *env) handlerETag(t *testing.T, p string) string {
	t.Helper()
	resp, _ := e.get(t, p)
	return resp.Header.Get("ETag")
}

func TestDownload(t *testing.T) {
	t.Run("verified and cached", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		for _, tc := range []struct{ path, file, coords string }{
			{"/api/v1/crates/cfg-if/1.0.0/download", "crates/cfg-if-1.0.0.crate", "cargo:cfg-if@1.0.0"},
			// The name as published, with capitals, as cargo substitutes it
			// into the dl template from the index line.
			{"/api/v1/crates/Inflector/0.11.4/download", "crates/Inflector-0.11.4.crate", "cargo:Inflector@0.11.4"},
		} {
			resp, body := e.get(t, tc.path)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: status %d: %s", tc.path, resp.StatusCode, body)
			}
			if !bytes.Equal(body, readFixture(t, tc.file)) {
				t.Errorf("%s: body differs from the recorded crate", tc.path)
			}
			sum := sha256.Sum256(body)
			if resp.Header.Get("ETag") != `"sha256:`+hex.EncodeToString(sum[:])+`"` ||
				resp.Header.Get("Cache-Control") != immutableCaching || resp.Header.Get("Content-Type") != "application/gzip" {
				t.Errorf("%s: headers %v", tc.path, resp.Header)
			}
			if !auditHasServe(t, e, tc.coords, "") {
				t.Errorf("%s: no serve event: %s", tc.path, e.audit.String())
			}
		}
		// The upstream template has no markers, so the crates.io
		// download path was appended.
		if got := e.upstreamRequests("/crates/"); !slices.Equal(got, []string{"/crates/cfg-if/1.0.0/download", "/crates/Inflector/0.11.4/download"}) {
			t.Errorf("upstream downloads = %v", got)
		}
		e.get(t, "/api/v1/crates/cfg-if/1.0.0/download")
		if n := len(e.upstreamRequests("/crates/")); n != 2 {
			t.Errorf("%d upstream downloads after a cached one, want 2", n)
		}
		// A lowercase spelling finds the same crate.
		if resp, _ := e.get(t, "/api/v1/crates/inflector/0.11.4/download"); resp.StatusCode != http.StatusOK {
			t.Errorf("lowercase name: status %d", resp.StatusCode)
		}
	})

	t.Run("refused", func(t *testing.T) {
		e := newEnv(t, envOptions{rules: []config.Rule{minAge(14 * 24 * time.Hour)}, now: testNow})
		resp, body := e.get(t, "/api/v1/crates/itoa/1.0.19/download")
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "itoa@1.0.19 is refused by stowhouse policy rule min-age") {
			t.Errorf("status %d body %s, want 403 with the reason", resp.StatusCode, body)
		}
		if !auditDenied(t, e, "cargo:itoa@1.0.19", "min-age") {
			t.Errorf("audit lacks the refusal: %s", e.audit.String())
		}
		if n := len(e.upstreamRequests("/crates/")); n != 0 {
			t.Errorf("%d upstream downloads for a refused version", n)
		}
		if resp, _ := e.get(t, "/api/v1/crates/itoa/1.0.18/download"); resp.StatusCode != http.StatusOK {
			t.Errorf("allowed version: status %d", resp.StatusCode)
		}
	})

	t.Run("dry-run", func(t *testing.T) {
		e := newEnv(t, envOptions{rules: []config.Rule{minAge(14 * 24 * time.Hour)}, now: testNow, dryRun: true})
		resp, _ := e.get(t, "/api/v1/crates/itoa/1.0.19/download")
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Stowhouse-Policy") != "dry-run would-refuse min-age" {
			t.Errorf("status %d, Stowhouse-Policy %q", resp.StatusCode, resp.Header.Get("Stowhouse-Policy"))
		}
	})

	t.Run("not in the index", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		for _, p := range []string{"/api/v1/crates/cfg-if/9.9.9/download", "/api/v1/crates/nonexistent/1.0.0/download"} {
			if resp, _ := e.get(t, p); resp.StatusCode != http.StatusNotFound {
				t.Errorf("%s: status %d, want 404", p, resp.StatusCode)
			}
		}
		if n := len(e.upstreamRequests("/crates/")); n != 0 {
			t.Errorf("%d upstream downloads for versions not in the index", n)
		}
	})

	t.Run("checksum mismatch", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.up.Tamper("cfg-if", "1.0.0", []byte("not the crate"))
		for range 2 {
			resp, body := e.get(t, "/api/v1/crates/cfg-if/1.0.0/download")
			if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "does not match the checksum") {
				t.Errorf("status %d body %s, want 502", resp.StatusCode, body)
			}
		}
		// Never cached: the second request fetched again.
		if n := len(e.upstreamRequests("/crates/cfg-if/")); n != 2 {
			t.Errorf("%d upstream downloads, want 2", n)
		}
		if !auditDenied(t, e, "cargo:cfg-if@1.0.0", IntegrityRule) {
			t.Errorf("audit lacks the integrity refusal: %s", e.audit.String())
		}
		if got := e.metric("stowhouse_integrity_failures_total"); !strings.HasSuffix(got, " 2") {
			t.Errorf("integrity metric = %q", got)
		}
	})

	t.Run("download host not allowed", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.up.SetDL("https://evil.example/{crate}/{version}")
		resp, body := e.get(t, "/api/v1/crates/cfg-if/1.0.0/download")
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "artifact_hosts") {
			t.Errorf("status %d body %s, want 502", resp.StatusCode, body)
		}
	})

	t.Run("synthetic crate with markers", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.up.Add(t, "Mark_Er", "0.1.0", nil, time.Now().Add(-48*time.Hour))
		e.up.SetDL(e.up.URL + "/crates/{crate}/{version}/download?p={prefix}&l={lowerprefix}&s={sha256-checksum}")
		resp, body := e.get(t, "/api/v1/crates/Mark_Er/0.1.0/download")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		if got := e.upstreamRequests("/crates/Mark_Er/"); len(got) != 1 {
			t.Errorf("upstream downloads = %v", got)
		}
	})
}

func TestExpandDL(t *testing.T) {
	e := &entry{name: "Mark_Er", vers: "1.0.0+build.1"}
	copy(e.cksum[:], bytes.Repeat([]byte{0xab}, 32))
	tests := []struct{ tmpl, want string }{
		{"https://static.crates.io/crates", "https://static.crates.io/crates/Mark_Er/1.0.0+build.1/download"},
		{"https://dl.example/{crate}/{version}", "https://dl.example/Mark_Er/1.0.0+build.1"},
		{"https://dl.example/{prefix}/{lowerprefix}/{crate}-{version}.crate", "https://dl.example/Ma/rk/ma/rk/Mark_Er-1.0.0+build.1.crate"},
		{"https://dl.example/{sha256-checksum}", "https://dl.example/" + strings.Repeat("ab", 32)},
	}
	for _, tt := range tests {
		if got := expandDL(tt.tmpl, e); got != tt.want {
			t.Errorf("expandDL(%q) = %q, want %q", tt.tmpl, got, tt.want)
		}
	}
	short := &entry{name: "ab", vers: "1.0.0"}
	if got := expandDL("https://x/{prefix}/{crate}", short); got != "https://x/2/ab" {
		t.Errorf("two-letter prefix: %s", got)
	}
}

func TestRouting(t *testing.T) {
	e := newEnv(t, envOptions{})
	resp, _ := e.do(t, http.MethodPut, "/api/v1/crates/new", nil)
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET, HEAD" {
		t.Errorf("PUT: status %d Allow %q", resp.StatusCode, resp.Header.Get("Allow"))
	}
	for _, p := range []string{"/", "/api/v1/crates?q=x", "/api/v1/crates/cfg-if/1.0.0", "/me", "/config.json/x"} {
		if resp, _ := e.get(t, p); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", p, resp.StatusCode)
		}
	}
	if _, err := New(config.Repository{Name: "x", Format: config.FormatNPM}, e.handler.deps); err == nil {
		t.Error("New accepted an npm repository")
	}
}
