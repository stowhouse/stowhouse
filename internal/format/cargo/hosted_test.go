package cargo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// Tokens of the hosted test configuration.
const (
	tokWriter  = "stw_cargo_writer"  // read, write on every repository
	tokReader  = "stw_cargo_reader"  // read
	tokDeleter = "stw_cargo_deleter" // read, delete
	tokScoped  = "stw_cargo_scoped"  // read, write on acme-*
)

// hostedEnv is a set of cargo hosted repositories behind the server's
// authentication middleware: crates (disable_redeploy, the default),
// redeploy (allow_redeploy), frozen (read_only), quota (max_bytes 10),
// young (min-age 7d), trial (min-age 7d in dry-run), small
// (max_upload_bytes 64), open (anonymous_read) and mit (a licence rule allowing MIT only).
type hostedEnv struct {
	t     *testing.T
	store *testutil.Store
	audit *testutil.SyncBuffer
	h     map[string]http.Handler
	deps  map[string]format.Deps
	repos map[string]config.Repository
}

func newHostedEnv(t *testing.T) *hostedEnv {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {base_url: "https://stow.example"}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: crates, format: cargo, type: hosted}
  - {name: redeploy, format: cargo, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: frozen, format: cargo, type: hosted, hosted: {deployment: read_only}}
  - {name: quota, format: cargo, type: hosted, quota: {max_bytes: 10}}
  - {name: young, format: cargo, type: hosted, policy: [min-age]}
  - {name: trial, format: cargo, type: hosted, policy: [min-age], dry_run: true}
  - {name: small, format: cargo, type: hosted, hosted: {max_upload_bytes: 64}}
  - {name: open, format: cargo, type: hosted, anonymous_read: true}
  - {name: mit, format: cargo, type: hosted, policy: [licences]}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 7d}
    - {name: licences, type: licence, licence: {allow: [MIT], on_unknown: deny}}
auth:
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %s, repositories: ["*"], scopes: [read, delete]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["acme-*"]}
`, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokScoped))))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	e := &hostedEnv{t: t, store: testutil.NewStore(), audit: &testutil.SyncBuffer{},
		h: map[string]http.Handler{}, deps: map[string]format.Deps{}, repos: map[string]config.Repository{}}
	fs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(fs, e.store)
	rec, err := audit.New(audit.Options{Output: e.audit, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	m := metrics.New(metrics.NewRegistry())
	for _, repo := range cfg.Repositories {
		eng, err := policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: e.store, DryRun: cfg.DryRunFor(repo)})
		if err != nil {
			t.Fatal(err)
		}
		e.repos[repo.Name] = repo
		e.deps[repo.Name] = format.Deps{Hosted: e.store, Blobs: fs, Policy: eng, Audit: rec,
			Metrics: m, Auth: authn, Usage: e.store, Search: e.store, BaseURL: cfg.Server.BaseURL}
		h, err := Format{}.NewHostedHandler(repo, e.deps[repo.Name])
		if err != nil {
			t.Fatal(err)
		}
		e.h[repo.Name] = authn.WritableMiddleware(repo.Name, h)
	}
	return e
}

// do sends method for p below repo with token as cargo sends it (the bare
// token in Authorization).
func (e *hostedEnv) do(method, repo, p, token string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, format.MountPath(repo)+strings.TrimPrefix(p, "/"), bytes.NewReader(body))
	if body == nil {
		req.ContentLength = 0
	}
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	rec := httptest.NewRecorder()
	e.h[repo].ServeHTTP(rec, req)
	return rec
}

// crateOf is the .crate file of name at vers with licence ("": none).
func crateOf(t *testing.T, name, vers, licence string) []byte {
	t.Helper()
	manifest := "[package]\nname = \"" + name + "\"\nversion = \"" + vers + "\"\n"
	if licence != "" {
		manifest += "license = \"" + licence + "\"\n"
	}
	return crate(t, [2]string{name + "-" + vers + "/Cargo.toml", manifest}, [2]string{name + "-" + vers + "/src/lib.rs", "// " + vers + "\n"})
}

// publishBody frames metadata and a .crate file as cargo publish does.
func publishBody(metadata string, crateFile []byte) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(metadata))) //nolint:gosec // Test data.
	b.WriteString(metadata)
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(crateFile))) //nolint:gosec // Test data.
	b.Write(crateFile)
	return b.Bytes()
}

func metadataOf(name, vers string) string {
	return fmt.Sprintf(`{"name":%q,"vers":%q,"deps":[],"features":{},"authors":[],"description":"a test crate","license":"MIT","links":null}`, name, vers)
}

// publish publishes name at vers as the writer, which must succeed.
func (e *hostedEnv) publish(repo, name, vers string) {
	e.t.Helper()
	rec := e.do(http.MethodPut, repo, "api/v1/crates/new", tokWriter, publishBody(metadataOf(name, vers), crateOf(e.t, name, vers, "MIT")))
	if rec.Code != http.StatusOK {
		e.t.Fatalf("publish %s %s@%s = %d, want 200: %s", repo, name, vers, rec.Code, rec.Body.String())
	}
}

func (e *hostedEnv) get(repo, p string, want int) string {
	e.t.Helper()
	rec := e.do(http.MethodGet, repo, p, tokReader, nil)
	if rec.Code != want {
		e.t.Fatalf("GET %s %s = %d, want %d: %s", repo, p, rec.Code, want, rec.Body.String())
	}
	return rec.Body.String()
}

// lines decodes an index file.
func lines(t *testing.T, body string) []indexLine {
	t.Helper()
	var out []indexLine
	for _, l := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
		var x indexLine
		if err := json.Unmarshal([]byte(l), &x); err != nil {
			t.Fatalf("index line %q: %v", l, err)
		}
		out = append(out, x)
	}
	return out
}

// apiError is the detail of a web API error body.
func apiError(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var e struct {
		Errors []struct {
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || len(e.Errors) != 1 {
		t.Fatalf("not a web API error body (%d): %q", rec.Code, rec.Body.String())
	}
	return e.Errors[0].Detail
}

func TestHostedConfig(t *testing.T) {
	e := newHostedEnv(t)
	var cfg hostedConfig
	if err := json.Unmarshal([]byte(e.get("crates", "config.json", http.StatusOK)), &cfg); err != nil {
		t.Fatal(err)
	}
	want := hostedConfig{DL: "https://stow.example/repository/crates/api/v1/crates/{crate}/{version}/download",
		API: "https://stow.example/repository/crates", AuthRequired: true}
	if cfg != want {
		t.Errorf("config.json = %+v, want %+v", cfg, want)
	}
	// A token scoped to some crates still reads it: it names none.
	if rec := e.do(http.MethodGet, "crates", "config.json", tokScoped, nil); rec.Code != http.StatusOK {
		t.Errorf("config.json with a path-scoped token = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "crates", "config.json", "", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("config.json without credentials = %d", rec.Code)
	}
}

func TestHostedPublishAndRead(t *testing.T) {
	e := newHostedEnv(t)
	file := crateOf(t, "Acme_Lib", "1.0.0", "MIT OR Apache-2.0")
	// The metadata of a publish as cargo sends it, with a renamed
	// dependency, one from another registry, and both feature syntaxes.
	md := `{"name":"Acme_Lib","vers":"1.0.0","deps":[
  {"name":"serde","version_req":"^1.0","features":["derive"],"optional":true,"default_features":false,"target":null,"kind":"normal","registry":"https://github.com/rust-lang/crates.io-index","explicit_name_in_toml":"serde1"},
  {"name":"acme-core","version_req":">=0.2","features":[],"optional":false,"default_features":true,"target":"cfg(unix)","kind":"dev","registry":null,"explicit_name_in_toml":null}],
 "features":{"default":["std"],"std":[],"json":["dep:serde1","serde1?/derive"]},
 "authors":["a"],"description":"The Acme library","documentation":null,"homepage":null,"readme":"# hi","readme_file":"README.md",
 "keywords":[],"categories":[],"license":"MIT OR Apache-2.0","license_file":null,"repository":null,"badges":{},"links":"acme","rust_version":"1.70"}`
	rec := e.do(http.MethodPut, "crates", "api/v1/crates/new", tokWriter, publishBody(md, file))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"warnings"`) {
		t.Fatalf("publish = %d: %s", rec.Code, rec.Body.String())
	}
	e.publish("crates", "Acme_Lib", "1.1.0-rc.1")

	// cargo asks for the lowercase index path.
	got := lines(t, e.get("crates", "ac/me/acme_lib", http.StatusOK))
	if len(got) != 2 || got[0].Vers != "1.0.0" || got[1].Vers != "1.1.0-rc.1" {
		t.Fatalf("index = %+v", got)
	}
	l := got[0]
	sum := sha256.Sum256(file)
	serde, core := "serde", "cfg(unix)"
	links, crates := "acme", "https://github.com/rust-lang/crates.io-index"
	want := indexLine{Name: "Acme_Lib", Vers: "1.0.0", Cksum: hex.EncodeToString(sum[:]), V: 2, Links: &links, RustVersion: "1.70",
		Features:  map[string][]string{"default": {"std"}, "std": {}},
		Features2: map[string][]string{"json": {"dep:serde1", "serde1?/derive"}},
		Deps: []indexDep{
			{Name: "serde1", Req: "^1.0", Features: []string{"derive"}, Optional: true, Kind: "normal", Registry: &crates, Package: &serde},
			{Name: "acme-core", Req: ">=0.2", Features: []string{}, DefaultFeatures: true, Target: &core, Kind: "dev"},
		}, Pubtime: l.Pubtime}
	if a, b := mustJSON(t, l), mustJSON(t, want); a != b || l.Pubtime == "" {
		t.Errorf("index line\n got %s\nwant %s", a, b)
	}

	// The download is the uploaded file, under the name cargo read.
	dl := e.do(http.MethodGet, "crates", "api/v1/crates/Acme_Lib/1.0.0/download", tokReader, nil)
	if dl.Code != http.StatusOK || !bytes.Equal(dl.Body.Bytes(), file) || dl.Header().Get("Content-Type") != crateContentType {
		t.Errorf("download = %d, %d bytes, %q", dl.Code, dl.Body.Len(), dl.Header().Get("Content-Type"))
	}
	if rec := e.do(http.MethodHead, "crates", "api/v1/crates/Acme_Lib/1.0.0/download", tokReader, nil); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD download = %d", rec.Code)
	}
	for p, want := range map[string]int{
		"api/v1/crates/Acme_Lib/9.9.9/download": http.StatusNotFound,
		"api/v1/crates/acme-lib/1.0.0/download": http.StatusNotFound, // another spelling
		"api/v1/crates/nothing/1.0.0/download":  http.StatusNotFound,
		"ac/me/acme-lib":                        http.StatusNotFound, // another spelling
		"no/th/nothing":                         http.StatusNotFound,
		"ac/me/Acme_Lib":                        http.StatusNotFound, // not the lowercase path
		"api/v1/crates/Acme_Lib/owners":         http.StatusNotFound,
		"api/v1/crates/%41cme_Lib/1.0.0":        http.StatusNotFound,
	} {
		if rec := e.do(http.MethodGet, "crates", p, tokReader, nil); rec.Code != want {
			t.Errorf("GET %s = %d, want %d", p, rec.Code, want)
		}
	}
	if d := apiError(t, e.do(http.MethodGet, "crates", "api/v1/crates/Acme_Lib/owners", tokReader, nil)); !strings.Contains(d, "no owners") {
		t.Errorf("owners answered %q", d)
	}
	if !strings.Contains(e.audit.String(), `"action":"hosted_publish"`) {
		t.Errorf("no publish audit event in %s", e.audit.String())
	}
	if _, err := e.store.GetHostedClaim(t.Context(), "crates", "Acme_Lib"); err != nil {
		t.Errorf("claim: %v", err)
	}
	v, err := e.store.GetHostedVersion(t.Context(), "crates", "Acme_Lib", "1.0.0")
	if err != nil || fmt.Sprint(StoredLicences(v.Metadata)) != "[MIT OR Apache-2.0]" {
		t.Errorf("stored licences = %v, %v", StoredLicences(v.Metadata), err)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestHostedPublishRefusals(t *testing.T) {
	e := newHostedEnv(t)
	good := publishBody(metadataOf("acme-lib", "1.0.0"), crateOf(t, "acme-lib", "1.0.0", "MIT"))
	e.publish("crates", "Taken_Name", "1.0.0+a")
	cases := []struct {
		name   string
		repo   string
		token  string
		body   []byte
		want   int
		detail string
	}{
		{"read-only token", "crates", tokReader, good, http.StatusForbidden, ""},
		{"token scoped elsewhere", "crates", tokScoped,
			publishBody(metadataOf("other", "1.0.0"), crateOf(t, "other", "1.0.0", "MIT")), http.StatusForbidden, ""},
		{"read_only repository", "frozen", tokWriter, good, http.StatusMethodNotAllowed, "read"},
		{"over the quota", "quota", tokWriter, good, http.StatusForbidden, "quota"},
		{"over max_upload_bytes", "small", tokWriter, good, http.StatusRequestEntityTooLarge, "max_upload_bytes"},
		{"empty body", "crates", tokWriter, []byte{}, http.StatusBadRequest, "32-bit length"},
		{"metadata cut short", "crates", tokWriter, good[:20], http.StatusBadRequest, "32-bit length"},
		{"crate cut short", "crates", tokWriter, good[:len(good)-5], http.StatusBadRequest, "32-bit length"},
		{"metadata not JSON", "crates", tokWriter, publishBody("{", nil), http.StatusBadRequest, "not valid JSON"},
		{"metadata length over the bound", "crates", tokWriter, []byte{0xff, 0xff, 0xff, 0x7f}, http.StatusRequestEntityTooLarge, "metadata"},
		{"bad name", "crates", tokWriter, publishBody(metadataOf("9lives", "1.0.0"), nil), http.StatusBadRequest, "not a crate name"},
		{"bad version", "crates", tokWriter, publishBody(metadataOf("acme-lib", "1.0"), nil), http.StatusBadRequest, "not a SemVer version"},
		{"bad dependency", "crates", tokWriter, publishBody(
			`{"name":"acme-lib","vers":"1.0.0","deps":[{"name":"x","version_req":"1","kind":"weird"}],"features":{}}`, nil), http.StatusBadRequest, `dependency "x"`},
		{"not a crate file", "crates", tokWriter, publishBody(metadataOf("acme-lib", "1.0.0"), []byte("not gzip")), http.StatusBadRequest, "not the .crate file"},
		{"another crate's file", "crates", tokWriter,
			publishBody(metadataOf("acme-lib", "1.0.0"), crateOf(t, "acme-lib", "2.0.0", "MIT")), http.StatusBadRequest, "not the .crate file"},
		{"another spelling of a stored crate", "crates", tokWriter,
			publishBody(metadataOf("taken-name", "2.0.0"), crateOf(t, "taken-name", "2.0.0", "MIT")), http.StatusConflict, "exists as Taken_Name"},
		{"build metadata only", "crates", tokWriter,
			publishBody(metadataOf("Taken_Name", "1.0.0+b"), crateOf(t, "Taken_Name", "1.0.0+b", "MIT")), http.StatusConflict, "build metadata"},
		{"the version exists", "crates", tokWriter,
			publishBody(metadataOf("Taken_Name", "1.0.0+a"), crateOf(t, "Taken_Name", "1.0.0+a", "MIT")), http.StatusConflict, "exists"},
		{"licence refused", "mit", tokWriter,
			publishBody(metadataOf("acme-lib", "1.0.0"), crateOf(t, "acme-lib", "1.0.0", "GPL-3.0-only")), http.StatusForbidden, "licences"},
		{"no licence where one is required", "mit", tokWriter,
			publishBody(metadataOf("acme-lib", "1.0.0"), crateOf(t, "acme-lib", "1.0.0", "")), http.StatusForbidden, "licences"},
	}
	for _, tc := range cases {
		rec := e.do(http.MethodPut, tc.repo, "api/v1/crates/new", tc.token, tc.body)
		if rec.Code != tc.want {
			t.Errorf("%s: publish = %d %q, want %d", tc.name, rec.Code, rec.Body.String(), tc.want)
			continue
		}
		if tc.detail != "" {
			if d := apiError(t, rec); !strings.Contains(d, tc.detail) {
				t.Errorf("%s: detail = %q, want it to contain %q", tc.name, d, tc.detail)
			}
		}
	}
	if rec := e.do(http.MethodPut, "crates", "api/v1/crates/new", "", good); rec.Code != http.StatusUnauthorized {
		t.Errorf("publish without credentials = %d", rec.Code)
	}
	if rec := e.do(http.MethodPost, "crates", "api/v1/crates/new", tokWriter, good); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "PUT" {
		t.Errorf("POST = %d, Allow %q", rec.Code, rec.Header().Get("Allow"))
	}
	for _, repo := range []string{"crates", "mit"} {
		if rec := e.do(http.MethodGet, repo, "ac/me/acme-lib", tokReader, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s: index after refused publishes = %d: %s", repo, rec.Code, rec.Body.String())
		}
	}
	// A scoped token publishes inside its paths, and an allowed licence passes.
	if rec := e.do(http.MethodPut, "crates", "api/v1/crates/new", tokScoped, good); rec.Code != http.StatusOK {
		t.Errorf("scoped publish = %d: %s", rec.Code, rec.Body.String())
	}
	e.publish("mit", "acme-lib", "1.0.0")
}

func TestHostedYank(t *testing.T) {
	e := newHostedEnv(t)
	e.publish("crates", "acme-lib", "1.0.0")
	e.publish("crates", "acme-lib", "1.1.0")
	yanked := func() []bool {
		var out []bool
		for _, l := range lines(t, e.get("crates", "ac/me/acme-lib", http.StatusOK)) {
			out = append(out, l.Yanked)
		}
		return out
	}
	if rec := e.do(http.MethodDelete, "crates", "api/v1/crates/acme-lib/1.0.0/yank", tokWriter, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("yank = %d: %s", rec.Code, rec.Body.String())
	}
	if got := yanked(); fmt.Sprint(got) != "[true false]" {
		t.Errorf("yanked = %v", got)
	}
	// A yanked version still downloads: lock files name it.
	e.get("crates", "api/v1/crates/acme-lib/1.0.0/download", http.StatusOK)
	if rec := e.do(http.MethodPut, "crates", "api/v1/crates/acme-lib/1.0.0/unyank", tokWriter, nil); rec.Code != http.StatusOK {
		t.Fatalf("unyank = %d: %s", rec.Code, rec.Body.String())
	}
	if got := yanked(); fmt.Sprint(got) != "[false false]" {
		t.Errorf("yanked after unyank = %v", got)
	}
	if n := strings.Count(e.audit.String(), `"action":"hosted_deprecate"`); n != 2 {
		t.Errorf("%d yank audit events, want 2: %s", n, e.audit.String())
	}
	for _, tc := range []struct {
		method, repo, p, token string
		want                   int
	}{
		{http.MethodDelete, "crates", "api/v1/crates/acme-lib/9.9.9/yank", tokWriter, http.StatusNotFound},
		{http.MethodDelete, "crates", "api/v1/crates/nothing/1.0.0/yank", tokWriter, http.StatusNotFound},
		{http.MethodDelete, "crates", "api/v1/crates/acme-lib/1.0.0/yank", tokReader, http.StatusForbidden},
		{http.MethodDelete, "crates", "api/v1/crates/acme-lib/1.0.0/yank", "", http.StatusUnauthorized},
		{http.MethodPut, "crates", "api/v1/crates/acme-lib/1.0.0/yank", tokWriter, http.StatusMethodNotAllowed},
		{http.MethodDelete, "crates", "api/v1/crates/acme-lib/1.0.0/unyank", tokWriter, http.StatusMethodNotAllowed},
		{http.MethodDelete, "frozen", "api/v1/crates/acme-lib/1.0.0/yank", tokWriter, http.StatusNotFound},
	} {
		if rec := e.do(tc.method, tc.repo, tc.p, tc.token, nil); rec.Code != tc.want {
			t.Errorf("%s %s %s = %d, want %d: %s", tc.method, tc.repo, tc.p, rec.Code, tc.want, rec.Body.String())
		}
	}
}

func TestHostedRedeployAndDelete(t *testing.T) {
	e := newHostedEnv(t)
	e.publish("redeploy", "acme-lib", "1.0.0")
	other := crateOf(t, "acme-lib", "1.0.0", "Apache-2.0")
	if rec := e.do(http.MethodPut, "redeploy", "api/v1/crates/new", tokWriter, publishBody(metadataOf("acme-lib", "1.0.0"), other)); rec.Code != http.StatusOK {
		t.Fatalf("redeploy = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := e.do(http.MethodGet, "redeploy", "api/v1/crates/acme-lib/1.0.0/download", tokReader, nil); !bytes.Equal(rec.Body.Bytes(), other) {
		t.Error("the redeployed crate is not served")
	}
	sum := sha256.Sum256(other)
	if l := lines(t, e.get("redeploy", "ac/me/acme-lib", http.StatusOK)); len(l) != 1 || l[0].Cksum != hex.EncodeToString(sum[:]) {
		t.Errorf("index after the redeploy = %+v", l)
	}

	e.publish("crates", "acme-lib", "1.0.0")
	e.publish("crates", "acme-lib", "1.1.0")
	p := "api/v1/crates/acme-lib/1.0.0"
	if rec := e.do(http.MethodDelete, "crates", p, tokWriter, nil); rec.Code != http.StatusForbidden {
		t.Errorf("DELETE as the writer = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "crates", p, tokReader, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET of a version = %d", rec.Code)
	}
	if rec := e.do(http.MethodDelete, "crates", p, tokDeleter, nil); rec.Code != http.StatusOK {
		t.Fatalf("DELETE = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := e.do(http.MethodDelete, "crates", p, tokDeleter, nil); rec.Code != http.StatusNotFound {
		t.Errorf("second DELETE = %d", rec.Code)
	}
	e.get("crates", p+"/download", http.StatusNotFound)
	if l := lines(t, e.get("crates", "ac/me/acme-lib", http.StatusOK)); len(l) != 1 || l[0].Vers != "1.1.0" {
		t.Errorf("index after the delete = %+v", l)
	}
	// With its last version gone the crate is not found, and its name
	// may be published again.
	if rec := e.do(http.MethodDelete, "crates", "api/v1/crates/acme-lib/1.1.0", tokDeleter, nil); rec.Code != http.StatusOK {
		t.Fatalf("DELETE of the last version = %d", rec.Code)
	}
	e.get("crates", "ac/me/acme-lib", http.StatusNotFound)
	e.publish("crates", "acme-lib", "1.0.0")
}

func TestHostedPolicy(t *testing.T) {
	e := newHostedEnv(t)
	// A publish is not refused for its age; reads are.
	e.publish("young", "acme-lib", "1.0.0")
	body := e.get("young", "ac/me/acme-lib", http.StatusForbidden)
	if !strings.Contains(body, "every version of acme-lib is refused by stowhouse policy (1 versions); 1.0.0: min-age") {
		t.Errorf("index refusal = %q", body)
	}
	body = e.get("young", "api/v1/crates/acme-lib/1.0.0/download", http.StatusForbidden)
	if !strings.Contains(body, "acme-lib@1.0.0 is refused by stowhouse policy rule min-age") {
		t.Errorf("download refusal = %q", body)
	}
	if !strings.Contains(e.audit.String(), `"rule":"min-age"`) {
		t.Errorf("no refusal audit event in %s", e.audit.String())
	}
	e.publish("trial", "acme-lib", "1.0.0")
	rec := e.do(http.MethodGet, "trial", "ac/me/acme-lib", tokReader, nil)
	if rec.Code != http.StatusOK || len(lines(t, rec.Body.String())) != 1 || rec.Header().Get(format.PolicyHeader) == "" {
		t.Errorf("dry-run index = %d, %s %q", rec.Code, format.PolicyHeader, rec.Header().Get(format.PolicyHeader))
	}
	if rec := e.do(http.MethodGet, "trial", "api/v1/crates/acme-lib/1.0.0/download", tokReader, nil); rec.Code != http.StatusOK || rec.Header().Get(format.PolicyHeader) == "" {
		t.Errorf("dry-run download = %d", rec.Code)
	}
}

func TestHostedReadsNeedTheReadScopeOnThePath(t *testing.T) {
	e := newHostedEnv(t)
	e.publish("crates", "other", "1.0.0")
	for _, p := range []string{"ot/he/other", "api/v1/crates/other/1.0.0/download", "no/th/nothing"} {
		if rec := e.do(http.MethodGet, "crates", p, tokScoped, nil); rec.Code != http.StatusForbidden {
			t.Errorf("GET %s with a token scoped elsewhere = %d", p, rec.Code)
		}
	}
	// The index is revalidated, and unchanged content is not sent again.
	rec := e.do(http.MethodGet, "crates", "ot/he/other", tokReader, nil)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/crates/ot/he/other", nil)
	req.Header.Set("Authorization", tokReader)
	req.Header.Set("If-None-Match", rec.Header().Get("ETag"))
	cond := httptest.NewRecorder()
	e.h["crates"].ServeHTTP(cond, req)
	if cond.Code != http.StatusNotModified || rec.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("conditional index = %d, Cache-Control %q", cond.Code, rec.Header().Get("Cache-Control"))
	}
}

func TestPublishLineRefusesWhatAnIndexCannotHold(t *testing.T) {
	long := strings.Repeat("x", maxFieldLen+1)
	for name, p := range map[string]publishRequest{
		"control character in a requirement": {Name: "a", Vers: "1.0.0", Deps: []publishDep{{Name: "b", VersionReq: "1\n2"}}},
		"empty requirement":                  {Name: "a", Vers: "1.0.0", Deps: []publishDep{{Name: "b"}}},
		"long feature value":                 {Name: "a", Vers: "1.0.0", Features: map[string][]string{"f": {long}}},
		"empty feature name":                 {Name: "a", Vers: "1.0.0", Features: map[string][]string{"": {}}},
		"long links":                         {Name: "a", Vers: "1.0.0", Links: &long},
		"bad dependency name":                {Name: "a", Vers: "1.0.0", Deps: []publishDep{{Name: "b/c", VersionReq: "1"}}},
	} {
		if _, err := p.line(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	under := "_serde"
	p := publishRequest{Name: "a", Vers: "1.0.0", Deps: []publishDep{{Name: "serde", VersionReq: "1", ExplicitNameInToml: &under}}}
	if l, err := p.line(); err != nil || l.Deps[0].Name != "_serde" || *l.Deps[0].Package != "serde" || l.V != 1 {
		t.Errorf("renamed dependency: %+v, %v", l, err)
	}
}

func TestNewHostedRefusesAnotherFormat(t *testing.T) {
	if _, err := NewHosted(config.Repository{Name: "x", Format: config.FormatGo, Type: config.TypeHosted}, format.Deps{}); err == nil {
		t.Error("NewHosted accepted a go repository")
	}
}
