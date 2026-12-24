package goproxy

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// testNow is the policy clock of min-age tests: two weeks after the
// recorded toml v1.6.0 (2025-12-18), long after every other version.
var testNow = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

var tomlVersions = []string{
	"v1.3.0", "v0.3.0", "v1.6.0", "v1.0.0", "v1.3.1", "v1.5.0", "v0.4.0", "v0.4.1",
	"v1.3.2", "v1.2.1", "v0.3.1", "v0.1.0", "v1.4.0", "v1.2.0", "v1.1.0", "v0.2.0",
}

func lines(b []byte) []string {
	return strings.Fields(string(b))
}

func TestList(t *testing.T) {
	t.Run("everything allowed", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		resp, body := e.get(t, "/"+tomlEsc+"/@v/list")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		if got := lines(body); !slices.Equal(got, tomlVersions) {
			t.Errorf("list = %v, want %v", got, tomlVersions)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
			t.Errorf("Content-Type = %q", ct)
		}
		if resp.Header.Get("ETag") == "" || resp.Header.Get("Cache-Control") != "no-cache" {
			t.Errorf("caching headers: %v", resp.Header)
		}
	})

	t.Run("min-age drops young version", func(t *testing.T) {
		e := newEnv(t, envOptions{rules: []config.Rule{minAge(30 * 24 * time.Hour)}, now: testNow})
		e.seenSince(t, testNow.AddDate(-1, 0, 0), toml, tomlVersions...)
		resp, body := e.get(t, "/"+tomlEsc+"/@v/list")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		got := lines(body)
		if slices.Contains(got, "v1.6.0") || len(got) != len(tomlVersions)-1 {
			t.Errorf("list = %v, want every version but v1.6.0", got)
		}
		if !auditHas(t, e, "decision", "go:"+toml+"@v1.6.0", "deny", "minimum age") {
			t.Errorf("audit lacks the refusal: %s", e.audit.String())
		}
		// Each version's .info was fetched once, for its publish time.
		if n := len(e.upstreamRequests(".info")); n != len(tomlVersions) {
			t.Errorf("%d .info requests, want %d", n, len(tomlVersions))
		}
		// A second list is answered from the decision cache: no more .info.
		e.get(t, "/"+tomlEsc+"/@v/list")
		if n := len(e.upstreamRequests(".info")); n != len(tomlVersions) {
			t.Errorf("%d .info requests after a second list, want %d", n, len(tomlVersions))
		}
	})

	t.Run("osv refusal and dry-run", func(t *testing.T) {
		mal := []meta.MaliciousRecord{malVersions(toml, "MAL-2099-1", "v1.5.0")}
		e := newEnv(t, envOptions{rules: []config.Rule{osvRule()}, malicious: mal})
		_, body := e.get(t, "/"+tomlEsc+"/@v/list")
		if slices.Contains(lines(body), "v1.5.0") {
			t.Errorf("refused v1.5.0 listed: %s", body)
		}
		if n := len(e.upstreamRequests(".info")); n != 0 {
			t.Errorf("%d .info requests for a rule set that needs no publish time", n)
		}

		dry := newEnv(t, envOptions{rules: []config.Rule{osvRule()}, malicious: mal, dryRun: true})
		resp, body := dry.get(t, "/"+tomlEsc+"/@v/list")
		if !slices.Contains(lines(body), "v1.5.0") {
			t.Errorf("dry-run dropped v1.5.0: %s", body)
		}
		if h := resp.Header.Get("Stowhouse-Policy"); h != "dry-run would-refuse 1" {
			t.Errorf("Stowhouse-Policy = %q", h)
		}
	})

	t.Run("info failure applies on_error", func(t *testing.T) {
		e := newEnv(t, envOptions{rules: []config.Rule{minAge(time.Hour)}, now: testNow})
		e.seenSince(t, testNow.AddDate(-1, 0, 0), toml, tomlVersions...)
		e.up.Tamper(toml, "v1.4.0", ".info", []byte(`{"Version":"v1.3.0","Time":"2020-01-01T00:00:00Z"}`))
		_, body := e.get(t, "/"+tomlEsc+"/@v/list")
		if slices.Contains(lines(body), "v1.4.0") {
			t.Errorf("version with a mismatching .info listed under fail-closed: %s", body)
		}
		if len(lines(body)) != len(tomlVersions)-1 {
			t.Errorf("list = %s", body)
		}
	})

	t.Run("module without tags", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		resp, body := e.get(t, "/golang.org/x/xerrors/@v/list")
		if resp.StatusCode != http.StatusOK || len(body) != 0 {
			t.Errorf("status %d body %q, want 200 and empty", resp.StatusCode, body)
		}
	})

	t.Run("unknown module", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		resp, _ := e.get(t, "/example.com/nothing/@v/list")
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("status %d, want 404", resp.StatusCode)
		}
	})

	t.Run("not modified", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		resp, _ := e.get(t, "/"+tomlEsc+"/@v/list")
		again, body := e.do(t, http.MethodGet, "/"+tomlEsc+"/@v/list", http.Header{"If-None-Match": {resp.Header.Get("ETag")}})
		if again.StatusCode != http.StatusNotModified || len(body) != 0 {
			t.Errorf("status %d body %q, want 304", again.StatusCode, body)
		}
	})
}

func TestInfo(t *testing.T) {
	t.Run("canonical", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		resp, body := e.get(t, "/"+tomlEsc+"/@v/v1.6.0.info")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		m := decodeInfo(t, body)
		if m["Version"] != "v1.6.0" || m["Time"] != "2025-12-18T12:15:22Z" {
			t.Errorf("info = %v", m)
		}
		if _, ok := m["Origin"]; ok {
			t.Errorf("Origin passed through: %s", body)
		}
		// Immutable: a second request does not go upstream.
		e.get(t, "/"+tomlEsc+"/@v/v1.6.0.info")
		if n := len(e.upstreamRequests("v1.6.0.info")); n != 1 {
			t.Errorf("%d upstream requests, want 1", n)
		}
	})

	t.Run("query resolves to pseudo-version", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		resp, body := e.get(t, "/"+tomlEsc+"/@v/master.info")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		if m := decodeInfo(t, body); m["Version"] != "v1.6.1-0.20260818200445-d733fc535e4a" {
			t.Errorf("info = %v", m)
		}
	})

	t.Run("refused", func(t *testing.T) {
		e := newEnv(t, envOptions{rules: []config.Rule{minAge(30 * 24 * time.Hour)}, now: testNow})
		resp, body := e.get(t, "/"+tomlEsc+"/@v/v1.6.0.info")
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		want := toml + "@v1.6.0 is refused by stowhouse policy rule min-age"
		if !strings.Contains(string(body), want) {
			t.Errorf("body %q lacks %q", body, want)
		}
	})

	t.Run("version mismatch", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.up.Tamper(toml, "v1.4.0", ".info", []byte(`{"Version":"v1.3.0","Time":"2020-01-01T00:00:00Z"}`))
		resp, body := e.get(t, "/"+tomlEsc+"/@v/v1.4.0.info")
		if resp.StatusCode != http.StatusBadGateway {
			t.Errorf("status %d: %s, want 502", resp.StatusCode, body)
		}
	})

	t.Run("unknown version", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		resp, _ := e.get(t, "/"+tomlEsc+"/@v/v9.9.9.info")
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("status %d, want 404", resp.StatusCode)
		}
	})
}

func TestLatest(t *testing.T) {
	t.Run("allowed", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		_, body := e.get(t, "/"+tomlEsc+"/@latest")
		if m := decodeInfo(t, body); m["Version"] != "v1.6.0" {
			t.Errorf("latest = %v", m)
		}
	})

	t.Run("refused falls back to highest allowed release", func(t *testing.T) {
		e := newEnv(t, envOptions{rules: []config.Rule{minAge(30 * 24 * time.Hour)}, now: testNow})
		e.seenSince(t, testNow.AddDate(-1, 0, 0), toml, tomlVersions...)
		resp, body := e.get(t, "/"+tomlEsc+"/@latest")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		if m := decodeInfo(t, body); m["Version"] != "v1.5.0" || m["Time"] != "2025-03-18T01:49:32Z" {
			t.Errorf("latest = %v, want v1.5.0", m)
		}
	})

	t.Run("nothing allowed", func(t *testing.T) {
		e := newEnv(t, envOptions{rules: []config.Rule{osvRule()}, malicious: []meta.MaliciousRecord{malAll(toml, "MAL-2099-2")}})
		resp, body := e.get(t, "/"+tomlEsc+"/@latest")
		if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "MAL-2099-2") {
			t.Errorf("status %d body %q, want 404 with the reason", resp.StatusCode, body)
		}
	})

	t.Run("pseudo-version", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		_, body := e.get(t, "/golang.org/x/xerrors/@latest")
		if m := decodeInfo(t, body); m["Version"] != pseudo {
			t.Errorf("latest = %v", m)
		}
	})
}

func TestHighest(t *testing.T) {
	tests := []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{"v1.0.0", "v1.10.0", "v1.9.0"}, "v1.10.0"},
		{[]string{"v2.0.0-rc.1", "v1.2.0"}, "v1.2.0"},
		{[]string{"v1.0.0-beta", "v1.0.0-alpha"}, "v1.0.0-beta"},
		{[]string{"v0.0.0-20240101000000-abcdefabcdef", "v0.1.0-pre"}, "v0.1.0-pre"},
	}
	for _, tt := range tests {
		if got := highest(tt.in); got != tt.want {
			t.Errorf("highest(%v) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestArtifact(t *testing.T) {
	t.Run("zip and mod verified and cached", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		for _, ext := range []string{".zip", ".mod"} {
			p := "/" + tomlEsc + "/@v/v0.3.1" + ext
			resp, body := e.get(t, p)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: status %d: %s", ext, resp.StatusCode, body)
			}
			if want := readFixture(t, "upstream"+p); !bytes.Equal(body, want) {
				t.Errorf("%s: served %d bytes, not the recorded %d", ext, len(body), len(want))
			}
			if cc := resp.Header.Get("Cache-Control"); cc != immutableCaching {
				t.Errorf("%s: Cache-Control = %q", ext, cc)
			}
			resp, _ = e.get(t, p)
			if resp.StatusCode != http.StatusOK {
				t.Errorf("%s: second request status %d", ext, resp.StatusCode)
			}
			if n := len(e.upstreamRequests("v0.3.1" + ext)); n != 1 {
				t.Errorf("%s: %d upstream requests, want 1 (then the cache)", ext, n)
			}
			if !auditHas(t, e, "serve", "go:"+toml+"@v0.3.1", "allow", "") {
				t.Errorf("%s: no serve event: %s", ext, e.audit.String())
			}
		}
	})

	t.Run("pseudo-version", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		resp, body := e.get(t, "/golang.org/x/xerrors/@v/"+pseudo+".zip")
		if resp.StatusCode != http.StatusOK || len(body) == 0 {
			t.Errorf("status %d: %s", resp.StatusCode, body)
		}
	})

	t.Run("HEAD", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		resp, body := e.do(t, http.MethodHead, "/"+tomlEsc+"/@v/v0.2.0.zip", nil)
		if resp.StatusCode != http.StatusOK || len(body) != 0 || resp.Header.Get("Content-Length") == "" {
			t.Errorf("HEAD: status %d, %d bytes, headers %v", resp.StatusCode, len(body), resp.Header)
		}
	})

	t.Run("refused", func(t *testing.T) {
		mal := []meta.MaliciousRecord{malVersions(toml, "MAL-2099-3", "v0.3.1")}
		e := newEnv(t, envOptions{rules: []config.Rule{osvRule()}, malicious: mal})
		resp, body := e.get(t, "/"+tomlEsc+"/@v/v0.3.1.zip")
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "MAL-2099-3") {
			t.Errorf("status %d body %q, want 403 with the advisory", resp.StatusCode, body)
		}
		if n := len(e.upstreamRequests(".zip")); n != 0 {
			t.Errorf("refused zip fetched upstream %d times", n)
		}
		if !auditHas(t, e, "decision", "go:"+toml+"@v0.3.1", "deny", "MAL-2099-3") {
			t.Errorf("audit lacks the refusal: %s", e.audit.String())
		}
	})

	t.Run("unknown version under fail-closed min-age", func(t *testing.T) {
		e := newEnv(t, envOptions{rules: []config.Rule{minAge(time.Hour)}})
		resp, body := e.get(t, "/"+tomlEsc+"/@v/v9.9.9.zip")
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("status %d: %s, want 404", resp.StatusCode, body)
		}
	})

	for _, ext := range []string{".zip", ".mod"} {
		t.Run("tampered "+ext, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			bad := []byte("module github.com/BurntSushi/toml\n\nrequire example.com/evil v1.0.0\n")
			if ext == ".zip" {
				bad = readFixture(t, "upstream/"+tomlEsc+"/@v/v0.1.0.zip")
			}
			e.up.Tamper(toml, "v0.2.0", ext, bad)
			for range 2 {
				resp, body := e.get(t, "/"+tomlEsc+"/@v/v0.2.0"+ext)
				if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "checksum database") {
					t.Fatalf("status %d body %q, want 502", resp.StatusCode, body)
				}
			}
			// Never cached: both requests went upstream.
			if n := len(e.upstreamRequests("v0.2.0" + ext)); n != 2 {
				t.Errorf("%d upstream requests, want 2", n)
			}
			if _, err := e.store.GetArtifact(context.Background(), meta.ArtifactKey{
				Repo: testRepo, Coordinates: coords(toml, "v0.2.0"), Filename: "v0.2.0" + ext,
			}); err == nil {
				t.Error("tampered artifact was indexed")
			}
			if !auditHas(t, e, "decision", "go:"+toml+"@v0.2.0", "deny", IntegrityRule) {
				t.Errorf("audit lacks the integrity refusal: %s", e.audit.String())
			}
			if got := e.metric(t, "stowhouse_integrity_failures_total"); !strings.HasSuffix(got, " 2") {
				t.Errorf("integrity metric = %q, want 2", got)
			}
		})
	}

	t.Run("not in checksum database", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		// v0.4.1 has no recorded zip, so the database has no record of it;
		// make the proxy serve one anyway.
		e.up.Tamper(toml, "v0.4.1", ".zip", readFixture(t, "upstream/"+tomlEsc+"/@v/v0.3.1.zip"))
		resp, body := e.get(t, "/"+tomlEsc+"/@v/v0.4.1.zip")
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "not in the checksum database") {
			t.Errorf("status %d body %q", resp.StatusCode, body)
		}
	})
}

func TestPrivatePatterns(t *testing.T) {
	e := newEnv(t, envOptions{private: []string{"github.com/burntsushi/*", "github.com/BurntSushi"}})
	for _, p := range []string{
		"/" + tomlEsc + "/@v/list",
		"/" + tomlEsc + "/@latest",
		"/" + tomlEsc + "/@v/v0.3.1.zip",
		"/sumdb/" + e.up.SumDBName + "/lookup/" + tomlEsc + "@v0.3.1",
	} {
		resp, body := e.get(t, p)
		if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "private_patterns") {
			t.Errorf("%s: status %d body %q, want 404 naming private_patterns", p, resp.StatusCode, body)
		}
	}
	if reqs := e.up.Requests(); len(reqs) != 0 {
		t.Errorf("private module requested upstream: %v", reqs)
	}
	if resp, _ := e.get(t, "/golang.org/x/xerrors/@v/list"); resp.StatusCode != http.StatusOK {
		t.Errorf("non-private module: status %d", resp.StatusCode)
	}
}

func TestSumDBPassthrough(t *testing.T) {
	e := newEnv(t, envOptions{})
	base := "/sumdb/" + e.up.SumDBName
	if resp, _ := e.get(t, base+"/supported"); resp.StatusCode != http.StatusOK {
		t.Errorf("supported: status %d", resp.StatusCode)
	}
	if resp, _ := e.get(t, "/sumdb/sum.golang.org/supported"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("other database: status %d, want 404", resp.StatusCode)
	}
	resp, body := e.get(t, base+"/lookup/"+tomlEsc+"@v0.3.1")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), toml+" v0.3.1 h1:") {
		t.Fatalf("lookup: status %d body %q", resp.StatusCode, body)
	}
	if resp, body := e.get(t, base+"/latest"); resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-cache" {
		t.Errorf("latest: status %d %v %q", resp.StatusCode, resp.Header, body)
	}
	if resp, _ := e.get(t, base+"/tile/8/0/000.p/1"); resp.StatusCode != http.StatusOK {
		t.Errorf("tile: status %d", resp.StatusCode)
	}
	for _, p := range []string{"/tile/8/0/x", "/lookup/" + tomlEsc + "@latest", "/lookup/" + tomlEsc, "/other", "/lookup/GitHub.com/x@v1.0.0"} {
		if resp, _ := e.get(t, base+p); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", p, resp.StatusCode)
		}
	}
}

func TestRouting(t *testing.T) {
	e := newEnv(t, envOptions{})
	for _, p := range []string{
		"/github.com/BurntSushi/toml/@v/list", // not case-encoded
		"/" + tomlEsc + "/@v/v0.3.zip",        // not canonical
		"/" + tomlEsc + "/@v/v2.0.0.zip",      // wrong major version for the path
		"/" + tomlEsc + "/@v/master.zip",      // query only for .info
		"/" + tomlEsc + "/@v/",
		"/" + tomlEsc,
		"/",
		"/github.com/%2541/@v/list",
		"/github.com/a\\b/@v/list",
	} {
		if resp, _ := e.get(t, p); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", p, resp.StatusCode)
		}
	}
	resp, _ := e.do(t, http.MethodPost, "/"+tomlEsc+"/@v/list", nil)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST: status %d, want 405", resp.StatusCode)
	}
	if len(e.up.Requests()) != 0 {
		t.Errorf("bad paths reached upstream: %v", e.up.Requests())
	}
}
