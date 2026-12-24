package format

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

func TestPublicBase(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, tc := range []struct {
		name    string
		base    string
		remote  string
		host    string
		tls     bool
		headers map[string]string
		want    string
	}{
		{name: "base_url wins", base: "https://stow.example/x/", remote: "10.0.0.1:1", host: "h", headers: map[string]string{"X-Forwarded-Host": "evil"}, want: "https://stow.example/x"},
		{name: "plain request", remote: "192.0.2.1:5", host: "stow:8080", want: "http://stow:8080"},
		{name: "tls request", remote: "192.0.2.1:5", host: "stow", tls: true, want: "https://stow"},
		{name: "untrusted forwarding ignored", remote: "192.0.2.1:5", host: "stow", headers: map[string]string{"X-Forwarded-Host": "evil", "X-Forwarded-Proto": "https"}, want: "http://stow"},
		{name: "trusted forwarding used", remote: "10.1.2.3:5", host: "stow", headers: map[string]string{"X-Forwarded-Host": "npm.example, inner", "X-Forwarded-Proto": "HTTPS"}, want: "https://npm.example"},
		{name: "trusted but unsafe host ignored", remote: "10.1.2.3:5", host: "stow", headers: map[string]string{"X-Forwarded-Host": "evil.example/path", "X-Forwarded-Proto": "gopher"}, want: "http://stow"},
		{name: "bad Host header", remote: "192.0.2.1:5", host: "a b", want: "http://localhost"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			r.RemoteAddr, r.Host = tc.remote, tc.host
			if tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			for k, v := range tc.headers {
				r.Header.Set(k, v)
			}
			if got := PublicBase(r, tc.base, trusted); got != tc.want {
				t.Errorf("PublicBase = %q, want %q", got, tc.want)
			}
		})
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.Host = "s"
	if got := RepoURL(r, "", nil, "npm"); got != "http://s/repository/npm" {
		t.Errorf("RepoURL = %q", got)
	}
	if MountPath("npm") != "/repository/npm/" {
		t.Error("MountPath")
	}
}

func TestUpstreamStatus(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{fmt.Errorf("x: %w", upstream.ErrNotFound), http.StatusNotFound},
		{fmt.Errorf("%w: %w", upstream.ErrUnavailable, upstream.ErrBreakerOpen), http.StatusServiceUnavailable},
		{&upstream.StatusError{URL: "u", Code: 500}, http.StatusServiceUnavailable},
		{&upstream.StatusError{URL: "u", Code: 403}, http.StatusBadGateway},
		{upstream.ErrTooLarge, http.StatusBadGateway},
		{upstream.ErrIntegrity, http.StatusBadGateway},
		{context.Canceled, http.StatusInternalServerError},
		{fmt.Errorf("index artifact: %w", meta.ErrBlobUnpinned), http.StatusServiceUnavailable},
	} {
		if got, msg := UpstreamStatus(tc.err); got != tc.want || msg == "" {
			t.Errorf("UpstreamStatus(%v) = %d %q, want %d", tc.err, got, msg, tc.want)
		}
	}
}

// TestSetRetryAfter checks a write garbage collection refused gets a
// Retry-After, and nothing else does.
func TestSetRetryAfter(t *testing.T) {
	w := httptest.NewRecorder()
	SetRetryAfter(w, fmt.Errorf("x: %w", meta.ErrBlobUnpinned))
	if got := w.Header().Get("Retry-After"); got != RetryAfterUnpinned {
		t.Errorf("Retry-After = %q", got)
	}
	w = httptest.NewRecorder()
	SetRetryAfter(w, upstream.ErrUnavailable)
	if got := w.Header().Get("Retry-After"); got != "" {
		t.Errorf("Retry-After for another error = %q", got)
	}
}

func TestWriteErrors(t *testing.T) {
	w := httptest.NewRecorder()
	w.Header().Set("ETag", `"x"`)
	WriteJSONError(w, http.StatusForbidden, `refused "x"`)
	var body struct{ Error string }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Error != `refused "x"` {
		t.Errorf("body %q: %v", w.Body.String(), err)
	}
	if w.Code != http.StatusForbidden || w.Header().Get("ETag") != "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("response %d %v", w.Code, w.Header())
	}
	w = httptest.NewRecorder()
	WriteTextError(w, http.StatusNotFound, "nope")
	if w.Body.String() != "nope\n" || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("text error %q %v", w.Body.String(), w.Header())
	}
}

// TestDryRunWouldRefuse checks a dry-run finding survives the decision
// cache: the cached result reports it as the fresh one did.
func TestDryRunWouldRefuse(t *testing.T) {
	now := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	published := now.Add(-time.Hour)
	mk := func(dry bool) *policy.Engine {
		e, err := policy.New(policy.Options{
			Repo: "r",
			Rules: []config.Rule{{Name: "age", Type: config.RuleMinAge, MinAge: config.Duration(24 * time.Hour),
				OnError: config.FailClosed, DryRun: dry}},
			DecisionCacheTTL: time.Hour,
			Store:            testutil.NewMemStore(),
			Now:              func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	facts := policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, Published: published}, nil
	})
	c := coord.Coordinates{Ecosystem: "npm", Name: "x", Version: "1.0.0"}
	for _, tc := range []struct {
		dry  bool
		want bool
	}{{true, true}, {false, false}} {
		e := mk(tc.dry)
		for i, wantCached := range []bool{false, true} {
			res, err := e.Evaluate(t.Context(), c, facts)
			if err != nil {
				t.Fatal(err)
			}
			if res.FromCache != wantCached {
				t.Fatalf("dry=%v call %d: FromCache %v", tc.dry, i, res.FromCache)
			}
			if got := DryRunWouldRefuse(res); got != tc.want {
				t.Errorf("dry=%v call %d (%q): DryRunWouldRefuse = %v", tc.dry, i, res.Reason, got)
			}
		}
	}
	allowed := policy.Result{Verdict: policy.Allow, Reason: "allowed; dry-run rule age would deny: in the text only", FromCache: true}
	if DryRunWouldRefuse(allowed) {
		t.Error("cached allow without findings reported as a dry-run finding from its reason text")
	}
	refused := policy.Result{Verdict: policy.Deny, Rule: "osv", DryRunFindings: []string{"age"}}
	if DryRunWouldRefuse(refused) {
		t.Error("refused result reported as a dry-run finding")
	}
}

func TestDepsValidate(t *testing.T) {
	full := Deps{Upstream: &upstream.Client{}, Hosted: testutil.NewStore(), Blobs: (*blob.FS)(nil),
		Policy: &policy.Engine{}, Audit: &audit.Recorder{}}
	if err := full.Validate(); err != nil {
		t.Errorf("Validate: %v", err)
	}
	if err := full.ValidateHosted(); err != nil {
		t.Errorf("ValidateHosted: %v", err)
	}
	for _, tc := range []struct {
		clear         func(*Deps)
		proxy, hosted bool // whether each still validates
	}{
		{func(d *Deps) { d.Upstream = nil }, false, true},
		{func(d *Deps) { d.Hosted = nil }, true, false},
		{func(d *Deps) { d.Blobs = nil }, false, false},
		{func(d *Deps) { d.Policy = nil }, false, false},
		{func(d *Deps) { d.Audit = nil }, false, false},
	} {
		d := full
		tc.clear(&d)
		if got := d.Validate() == nil; got != tc.proxy {
			t.Errorf("Validate of %+v: ok = %v, want %v", d, got, tc.proxy)
		}
		if got := d.ValidateHosted() == nil; got != tc.hosted {
			t.Errorf("ValidateHosted of %+v: ok = %v, want %v", d, got, tc.hosted)
		}
	}
}

func TestDepsValidateGroup(t *testing.T) {
	if err := (Deps{}).ValidateGroup(); err == nil {
		t.Error("group Deps without Members validated")
	}
	if err := (Deps{Members: noMembers{}}).ValidateGroup(); err != nil {
		t.Errorf("ValidateGroup: %v", err)
	}
}

type noMembers struct{}

func (noMembers) Member(string) (Member, bool) { return Member{}, false }

func TestSetMetadataCaching(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, tc := range []struct {
		name         string
		base         string
		proxies      []netip.Prefix
		vary, cached string
	}{
		{"base_url set", "https://stow.example", proxies, "Accept", ""},
		{"no base_url", "", nil, "Accept, Accept-Encoding, Host", "no-cache"},
		{"no base_url, trusted proxies", "", proxies, "Accept, Accept-Encoding, Host, X-Forwarded-Host, X-Forwarded-Proto", "no-cache"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			SetMetadataCaching(h, tc.base, tc.proxies)
			if h.Get("Vary") != tc.vary || h.Get("Cache-Control") != tc.cached {
				t.Errorf("Vary %q Cache-Control %q, want %q %q", h.Get("Vary"), h.Get("Cache-Control"), tc.vary, tc.cached)
			}
		})
	}
}
