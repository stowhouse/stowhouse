package replication

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const tokConfig = "stw_config"

// configSource is an installation that serves its runtime configuration.
type configSource struct {
	src   *Source
	store *testutil.Store
	srv   *httptest.Server
	// answer edits the answer to a request before it is sent, when set.
	answer func(q url.Values, a *relayed)
}

func newConfigSource(t *testing.T, keys ...ed25519.PrivateKey) *configSource {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
repositories: [{name: npm, format: npm, type: hosted}]
storage: {blob: {type: fs, fs: {path: /data/blobs}}}
auth:
  tokens:
    - {name: config, sha256: ` + auth.Hash(tokConfig) + `, repositories: ["*"], scopes: [replicate]}
    - {name: one, sha256: ` + auth.Hash(tokReplicate) + `, repositories: [npm], scopes: [replicate]}
    - {name: reader, sha256: ` + auth.Hash(tokRead) + `, repositories: ["*"], scopes: [read]}
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	s := &configSource{store: testutil.NewStore()}
	s.src = &Source{Store: s.store, Auth: a, Logger: testLogger(), Config: s.store,
		Repository: func(string) (config.Repository, bool) { return config.Repository{}, false }}
	if len(keys) > 0 {
		s.src.Signer = mustSigner(t, keys...)
	}
	mux := http.NewServeMux()
	s.src.Mount(func(p string, h http.Handler) { mux.Handle(p, h) })
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		a := relayed{status: rec.Code, header: rec.Header(), body: rec.Body.Bytes()}
		if s.answer != nil {
			a.header.Del("Content-Length")
			s.answer(r.URL.Query(), &a)
		}
		for k, v := range a.header {
			w.Header()[k] = v
		}
		w.WriteHeader(a.status)
		_, _ = w.Write(a.body)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *configSource) repo(t *testing.T, name string, replicated bool) meta.RuntimeRepository {
	t.Helper()
	r, err := s.store.CreateRuntimeRepository(t.Context(), meta.RuntimeRepositoryWrite{Name: name, Actor: "alice@example.com", Time: time.Now(), Replicated: replicated,
		Spec: []byte(fmt.Sprintf(`{"name": %q, "format": "npm", "type": "proxy", "upstream": {"url": "https://registry.example.com"}}`, name))})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (s *configSource) rule(t *testing.T, name string) {
	t.Helper()
	if _, err := s.store.CreateRuntimeRule(t.Context(), meta.RuntimeRuleWrite{Name: name, Actor: "alice@example.com", Time: time.Now(),
		Spec: []byte(fmt.Sprintf(`{"name": %q, "type": "min-age", "min_age": "3d"}`, name))}); err != nil {
		t.Fatal(err)
	}
}

func (s *configSource) get(t *testing.T, token, query string) relayed {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.srv.URL+configPath+query, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return relayed{status: resp.StatusCode, header: resp.Header, body: body}
}

// TestServeConfig checks who gets the configuration, that nobody's name is
// in it, and that what the source itself takes from elsewhere is not.
func TestServeConfig(t *testing.T) {
	s := newConfigSource(t)
	s.rule(t, "age")
	s.repo(t, "lib", false)
	s.repo(t, "theirs", true)
	s.repo(t, "once-theirs", true)
	s.src.Takes = &config.RuntimeReplication{Repositories: []string{"theirs"}}
	for _, tt := range []struct {
		token, query string
		status       int
	}{{"", "", 401}, {"stw_wrong", "", 401}, {tokRead, "", 403}, {tokReplicate, "", 403}, {tokConfig, "?nonce=a%0Ab", 400}, {tokConfig, "", 200}} {
		a := s.get(t, tt.token, tt.query)
		if a.status != tt.status {
			t.Errorf("token %q, query %q: %d, want %d", tt.token, tt.query, a.status, tt.status)
		}
		if tt.status != 200 && strings.Contains(string(a.body), "lib") {
			t.Errorf("token %q: a refusal names a repository: %s", tt.token, a.body)
		}
	}
	a := s.get(t, tokConfig, "")
	if a.header.Get(HeaderRecords) != "3" || a.header.Get(HeaderGeneration) == "" || a.header.Get(HeaderInstallID) == "" || a.header.Get(HeaderSignature) != "" {
		t.Errorf("headers: %v", a.header)
	}
	if strings.Contains(string(a.body), "alice") || strings.Contains(string(a.body), `"theirs"`) {
		t.Errorf("body: %s", a.body)
	}
	if got := names(lines(t, a.body)); !slices.Equal(got, []string{"put runtime_rule age", "put runtime_repository lib", "put runtime_repository once-theirs"}) {
		t.Errorf("records: %q", got)
	}
}

// recorder is a ConfigApplier that keeps what it was given.
type recorder struct {
	got     []admin.ReplicatedConfig
	refused []meta.ConfigRefusal
	audited []string
	err     error
}

func (r *recorder) ApplyReplicated(_ context.Context, _ string, src admin.ReplicatedConfig) (admin.ReplicatedReport, error) {
	r.got = append(r.got, src)
	return admin.ReplicatedReport{Changes: []admin.ReplicatedChange{{Kind: meta.ChangeKindRule, Name: "age", Action: meta.ChangeCreate}}, Refused: slices.Clone(r.refused)}, r.err
}

func (r *recorder) AuditReplicationRefusal(_ context.Context, _ string, f meta.ConfigRefusal) {
	r.audited = append(r.audited, f.Name+" "+f.Reason)
}

type configTarget struct {
	*ConfigPuller
	store *testutil.Store
	rec   *recorder
	reg   *metrics.Registry
	now   time.Time
}

func newConfigTarget(t *testing.T, s *configSource, keys ...ed25519.PrivateKey) *configTarget {
	t.Helper()
	tg := &configTarget{store: testutil.NewStore(), rec: &recorder{}, reg: metrics.NewRegistry(), now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	rc := &config.RuntimeReplication{SourceURL: s.srv.URL, TokenEnv: "T", Repositories: []string{"*"}, Interval: config.Duration(time.Minute)}
	for _, k := range keys {
		rc.TrustedKeys = append(rc.TrustedKeys, keyFile(t, k))
	}
	var err error
	tg.ConfigPuller, err = NewConfigPuller(ConfigPullerOptions{Config: rc, Store: tg.store, Applier: tg.rec, Client: s.srv.Client(),
		Metrics: NewConfigMetrics(tg.reg), Logger: testLogger(), Now: func() time.Time { return tg.now }, Getenv: func(string) string { return tokConfig }})
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func (tg *configTarget) state(t *testing.T) meta.ConfigReplicationState {
	t.Helper()
	st, err := tg.store.GetConfigReplicationState(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func (tg *configTarget) metric(t *testing.T, line string) {
	t.Helper()
	var b bytes.Buffer
	tg.reg.WriteTo(&b)
	if !strings.Contains(b.String(), line+"\n") {
		t.Errorf("no metric %q", line)
	}
}

// TestConfigPuller goes through rounds that succeed: what the applier gets,
// the state, and that a refusal is audited once and keeps its time.
func TestConfigPuller(t *testing.T) {
	k := testKey(1)
	s := newConfigSource(t, k)
	s.rule(t, "age")
	s.repo(t, "lib", false)
	tg := newConfigTarget(t, s, k)
	tg.rec.refused = []meta.ConfigRefusal{{Kind: meta.ChangeKindRepository, Name: "lib", Reason: admin.RefusedHosted, Message: "m", Since: tg.now}}
	first := tg.now
	for range 2 {
		if err := tg.Round(t.Context()); err != nil {
			t.Fatal(err)
		}
		st := tg.state(t)
		if !st.LastSuccess.Equal(tg.now) || st.LastError != "" || st.SourceURL != s.srv.URL || st.SourceInstallID == "" || len(st.Refusals) != 1 || !st.Refusals[0].Since.Equal(first) {
			t.Fatalf("state %+v", st)
		}
		tg.now = tg.now.Add(time.Hour)
		tg.rec.refused[0].Since = tg.now
	}
	src := tg.rec.got[0]
	if len(src.Rules) != 1 || src.Rules[0].Name != "age" || len(src.Repositories) != 1 || src.Repositories[0].Name != "lib" {
		t.Errorf("applied %+v", src)
	}
	tg.metric(t, `stowhouse_replication_config_refused{reason="hosted"} 1`)
	tg.metric(t, `stowhouse_replication_config_refused{reason="file"} 0`)
	tg.metric(t, `stowhouse_replication_config_changes_total{kind="rule",action="create"} 2`)

	tg.rec.refused[0].Reason = admin.RefusedLocal
	if err := tg.Round(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st := tg.state(t); st.Refusals[0].Since.Equal(first) {
		t.Error("another reason kept the time of the first")
	}
	if want := []string{"lib hosted", "lib local"}; !slices.Equal(tg.rec.audited, want) {
		t.Errorf("audited %q, want %q", tg.rec.audited, want)
	}
}

// TestConfigPullerRefuses checks that a snapshot which is not whole, not
// the source's or not the newest one is not applied at all.
func TestConfigPullerRefuses(t *testing.T) {
	k := testKey(1)
	header := func(name, value string) func(url.Values, *relayed) {
		return func(_ url.Values, a *relayed) { a.header.Set(name, value) }
	}
	body := func(f func(string) string) func(url.Values, *relayed) {
		return func(_ url.Values, a *relayed) { a.body = []byte(f(string(a.body))) }
	}
	lineEnd := func(b string) int { return strings.Index(b, "\n") + 1 }
	for _, tt := range []struct {
		name   string
		signed bool
		answer func(url.Values, *relayed)
		reason string
	}{
		{"older source", false, func(_ url.Values, a *relayed) { a.status = http.StatusNotFound }, ReasonFetch},
		{"error", false, func(_ url.Values, a *relayed) { a.status = http.StatusInternalServerError }, ReasonFetch},
		{"no install id", false, header(HeaderInstallID, ""), ReasonFetch},
		{"no generation", false, header(HeaderGeneration, ""), ReasonFetch},
		{"no count", false, header(HeaderRecords, ""), ReasonFetch},
		{"cut at a line", false, body(func(b string) string { return b[:lineEnd(b)] }), ReasonDecode},
		{"cut inside a line", false, body(func(b string) string { return b[:len(b)-5] }), ReasonDecode},
		{"empty", false, body(func(string) string { return "" }), ReasonDecode},
		{"a line twice", false, func(_ url.Values, a *relayed) {
			a.body = append(a.body, a.body[:lineEnd(string(a.body))]...)
			a.header.Set(HeaderRecords, "3")
		}, ReasonDecode},
		{"unknown kind", false, body(func(b string) string { return strings.Replace(b, "runtime_rule", "runtime_user", 1) }), ReasonDecode},
		{"unknown version", false, body(func(b string) string { return strings.Replace(b, `"v":1`, `"v":9`, 1) }), ReasonDecode},
		{"a page unsigned", true, func(_ url.Values, a *relayed) { a.header.Del(HeaderSignature) }, ReasonSignature},
		{"body changed", true, body(func(b string) string { return strings.Replace(b, "3d", "1d", 1) }), ReasonSignature},
		{"signed by another key", true, func(q url.Values, a *relayed) {
			st := ConfigStatement{V: StatementVersion, InstallID: "x", Nonce: q.Get(ParamNonce), BodySHA256: strings.Repeat("ab", 32)}
			v, err := mustSigner(t, testKey(2)).sign(configContext, st)
			if err != nil {
				t.Error(err)
			}
			a.header.Set(HeaderSignature, v)
		}, ReasonSignature},
		{"a feed page's signature", true, func(q url.Values, a *relayed) {
			v, err := mustSigner(t, k).Sign(Statement{V: StatementVersion, InstallID: "x", Nonce: q.Get(ParamNonce), BodySHA256: strings.Repeat("ab", 32)})
			if err != nil {
				t.Error(err)
			}
			a.header.Set(HeaderSignature, v)
		}, ReasonSignature},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newConfigSource(t, k)
			s.rule(t, "age")
			s.repo(t, "lib", false)
			var keys []ed25519.PrivateKey
			if tt.signed {
				keys = append(keys, k)
			}
			tg := newConfigTarget(t, s, keys...)
			s.answer = tt.answer
			if err := tg.Round(t.Context()); err == nil {
				t.Fatal("no error")
			}
			if len(tg.rec.got) != 0 {
				t.Errorf("applied %+v", tg.rec.got)
			}
			if st := tg.state(t); st.LastError == "" || !st.LastSuccess.IsZero() {
				t.Errorf("state %+v", st)
			}
			tg.metric(t, `stowhouse_replication_config_errors_total{reason="`+tt.reason+`"} 1`)
			s.answer = nil
			if err := tg.Round(t.Context()); err != nil {
				t.Errorf("the round after: %v", err)
			}
		})
	}
}

// TestConfigPullerRollback: an earlier answer, sent again or from a source
// restored from a backup, and another installation's are refused until an
// operator says otherwise. With trusted keys a replay is refused by itself,
// and what an unsigned header says does not matter.
func TestConfigPullerRollback(t *testing.T) {
	for _, signed := range []bool{false, true} {
		t.Run(strconv.FormatBool(signed), func(t *testing.T) {
			var keys []ed25519.PrivateKey
			if signed {
				keys = append(keys, testKey(1))
			}
			s := newConfigSource(t, keys...)
			s.repo(t, "lib", false)
			tg := newConfigTarget(t, s, keys...)
			var old relayed
			s.answer = func(_ url.Values, a *relayed) { old = *a }
			if err := tg.Round(t.Context()); err != nil {
				t.Fatal(err)
			}
			s.answer = nil
			s.repo(t, "lib2", false)
			if err := tg.Round(t.Context()); err != nil {
				t.Fatal(err)
			}
			gen := tg.state(t).Generation

			s.answer = func(_ url.Values, a *relayed) { *a = old }
			want := ErrConfigRolledBack
			if signed {
				want = ErrSignature
			}
			if err := tg.Round(t.Context()); !errors.Is(err, want) {
				t.Errorf("an earlier answer: %v", err)
			}
			s.answer = func(_ url.Values, a *relayed) {
				a.header.Set(HeaderInstallID, "other")
				a.header.Set(HeaderGeneration, "0")
			}
			err := tg.Round(t.Context())
			if signed && err != nil {
				t.Errorf("unsigned headers were read: %v", err)
			}
			if !signed && !errors.Is(err, ErrSourceChanged) {
				t.Errorf("another installation: %v", err)
			}
			if st := tg.state(t); st.Generation != gen || st.LastSuccess.IsZero() {
				t.Errorf("state %+v", st)
			}
			if want := 2 + len(keys); len(tg.rec.got) != want {
				t.Errorf("applied %d times, want %d", len(tg.rec.got), want)
			}
		})
	}
}

// TestConfigPullerApplyFails: the generation is kept, since part of the
// snapshot may be written, and the earlier refusals are.
func TestConfigPullerApplyFails(t *testing.T) {
	s := newConfigSource(t)
	s.repo(t, "lib", false)
	tg := newConfigTarget(t, s)
	tg.rec.refused = []meta.ConfigRefusal{{Kind: meta.ChangeKindRepository, Name: "lib", Reason: admin.RefusedHosted, Message: "m", Since: tg.now}}
	if err := tg.Round(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.repo(t, "lib2", false)
	before := tg.state(t)
	tg.rec.err, tg.rec.refused = errStore, nil
	if err := tg.Round(t.Context()); !errors.Is(err, errStore) {
		t.Fatal(err)
	}
	if st := tg.state(t); st.Generation <= before.Generation || st.LastError == "" || !st.LastSuccess.Equal(before.LastSuccess) || len(st.Refusals) != 1 {
		t.Errorf("state %+v", st)
	}
	tg.metric(t, `stowhouse_replication_config_errors_total{reason="apply"} 1`)
}

// TestConfigBodyBound: neither side holds more than maxConfigBody.
func TestConfigBodyBound(t *testing.T) {
	s := newConfigSource(t)
	s.repo(t, "lib", false)
	tg := newConfigTarget(t, s)
	size := len(s.get(t, tokConfig, "").body)
	defer func(n int) { maxConfigBody = n }(maxConfigBody)
	maxConfigBody = size
	if err := tg.Round(t.Context()); err != nil {
		t.Errorf("of the bound's size: %v", err)
	}
	s.answer = func(_ url.Values, a *relayed) { a.body = append(a.body, '\n') }
	if err := tg.Round(t.Context()); err == nil {
		t.Error("larger than the bound: no error")
	}
	s.answer = nil
	maxConfigBody = size - 1
	if a := s.get(t, tokConfig, ""); a.status != http.StatusInternalServerError {
		t.Errorf("the source answers %d", a.status)
	}
}
