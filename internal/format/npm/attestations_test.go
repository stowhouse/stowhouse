package npm

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

var (
	sigOnce sync.Once
	sigFake *fakesigstore.Sigstore
	sigRoot *sigstore.TrustedRoot
	sigErr  error

	releaseID  = fakesigstore.GitHubWorkflow("acme/app", ".github/workflows/release.yml", "refs/heads/main")
	attackerID = fakesigstore.GitHubWorkflow("evil/app", ".github/workflows/release.yml", "refs/heads/main")
)

// testSigstore is one fake sigstore and its trusted root per test binary.
func testSigstore(t testing.TB) (*fakesigstore.Sigstore, *sigstore.TrustedRoot) {
	t.Helper()
	sigOnce.Do(func() {
		if sigFake, sigErr = fakesigstore.New(); sigErr != nil {
			return
		}
		var b []byte
		if b, sigErr = sigFake.TrustedRootJSON(); sigErr != nil {
			return
		}
		sigRoot, sigErr = sigstore.ParseTrustedRoot(b)
	})
	if sigErr != nil {
		t.Fatal(sigErr)
	}
	return sigFake, sigRoot
}

// testRecorder is a Recorder on store and blobs trusting the fake
// sigstore.
func testRecorder(t testing.TB, store provenance.RecordStore, blobs blob.Store) *provenance.Recorder {
	t.Helper()
	_, root := testSigstore(t)
	return &provenance.Recorder{Store: store, Blobs: blobs, Roots: root}
}

// provBundle is a SLSA v1 provenance bundle signed by id over the SHA-512
// of tarball, as npm publish --provenance writes it.
func provBundle(t testing.TB, id fakesigstore.Identity, tarball []byte) []byte {
	t.Helper()
	fs, _ := testSigstore(t)
	sum := sha512.Sum512(tarball)
	st := fakesigstore.Statement(provenance.PredicateSLSAProvenanceV1, map[string]any{
		"buildDefinition": map[string]any{"externalParameters": map[string]any{"workflow": map[string]any{
			"repository": "https://github.com/acme/app", "path": ".github/workflows/release.yml",
		}}},
	}, fakesigstore.Subject{Name: "pkg:npm/lib@1.0.0", Digest: map[string]string{"sha512": hex.EncodeToString(sum[:])}})
	b, err := fs.Attest(id, st, fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sha512Digest(b []byte) string {
	s := sha512.Sum512(b)
	return "sha512:" + hex.EncodeToString(s[:])
}

// attestationsDoc is an npm attestations document of bundles.
func attestationsDoc(t testing.TB, bundles ...[]byte) []byte {
	t.Helper()
	var as []map[string]any
	for _, b := range bundles {
		as = append(as, map[string]any{"predicateType": provenance.PredicateSLSAProvenanceV1, "bundle": json.RawMessage(b)})
	}
	doc, err := json.Marshal(map[string]any{"attestations": as})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestParseAttestations(t *testing.T) {
	as, err := parseAttestations(strings.NewReader(`{"x":1,"attestations":[{"predicateType":"p","bundle":{"a":1},"other":[]}]}`))
	if err != nil || len(as) != 1 || as[0].predicateType != "p" || string(as[0].bundle) != `{"a":1}` {
		t.Fatalf("parseAttestations = %+v, %v", as, err)
	}
	if as, err := parseAttestations(strings.NewReader(`{"attestations":[]}`)); err != nil || len(as) != 0 {
		t.Errorf("empty list = %+v, %v", as, err)
	}
	var many bytes.Buffer
	many.WriteString(`{"attestations":[`)
	for i := range meta.MaxAttestationsPerArtifact + 1 {
		if i > 0 {
			many.WriteByte(',')
		}
		many.WriteString(`{"predicateType":"p","bundle":{}}`)
	}
	many.WriteString(`]}`)
	big := `{"attestations":[{"predicateType":"p","bundle":{"x":"` + strings.Repeat("a", sigstore.MaxBundleBytes) + `"}}]}`
	for name, in := range map[string]string{
		"not an object":       `[]`,
		"no attestations":     `{"x":1}`,
		"not an array":        `{"attestations":{}}`,
		"entry not an object": `{"attestations":[1]}`,
		"no predicate type":   `{"attestations":[{"bundle":{}}]}`,
		"predicate not str":   `{"attestations":[{"predicateType":1,"bundle":{}}]}`,
		"no bundle":           `{"attestations":[{"predicateType":"p"}]}`,
		"bundle not object":   `{"attestations":[{"predicateType":"p","bundle":"x"}]}`,
		"duplicate member":    `{"attestations":[],"attestations":[]}`,
		"trailing data":       `{"attestations":[]} 1`,
		"truncated":           `{"attestations":[{"predicateType":"p"`,
		"too many":            many.String(),
		"bundle too large":    big,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseAttestations(strings.NewReader(in)); !errors.Is(err, errMalformed) {
				t.Errorf("parseAttestations: %v, want errMalformed", err)
			}
		})
	}
	if _, err := parseAttestations(iotestErrReader{}); err == nil || errors.Is(err, errMalformed) {
		t.Errorf("read error: %v, want it passed through", err)
	}
}

type iotestErrReader struct{}

func (iotestErrReader) Read([]byte) (int, error) { return 0, errors.New("disk on fire") }

func TestWriteAttestations(t *testing.T) {
	in := []attestation{{predicateType: "a", bundle: []byte(`{"x":1}`)}, {predicateType: "b", bundle: []byte(`{}`)}}
	var b bytes.Buffer
	if err := writeAttestations(&b, in); err != nil {
		t.Fatal(err)
	}
	out, err := parseAttestations(&b)
	if err != nil || len(out) != 2 || out[1].predicateType != "b" || string(out[0].bundle) != `{"x":1}` {
		t.Errorf("round trip = %+v, %v", out, err)
	}
	if err := writeAttestations(io.Discard, []attestation{{predicateType: "a", bundle: []byte(`{not json`)}}); err == nil {
		t.Error("writeAttestations accepted a bundle that is not JSON")
	}
}

// FuzzParseAttestations checks that the attestations document parser
// never panics, refuses with errMalformed, and that what it accepts
// survives writeAttestations and a second parse unchanged.
func FuzzParseAttestations(f *testing.F) {
	for _, s := range []string{
		`{"attestations":[{"predicateType":"https://slsa.dev/provenance/v1","bundle":{"mediaType":"x"}}]}`,
		`{"attestations":[]}`,
		`{"attestations":[{"predicateType":"p","bundle":{},"bundle":{}}]}`,
		`{"attestations":[{"predicateType":"p","bundle":{"a":[1,2,{"b":null}]}}],"z":true}`,
		`{"attestations":null}`,
		`[]`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		as, err := parseAttestations(bytes.NewReader(in))
		if err != nil {
			if !errors.Is(err, errMalformed) {
				t.Fatalf("parseAttestations(%q): %v is not errMalformed", in, err)
			}
			return
		}
		var b bytes.Buffer
		if err := writeAttestations(&b, as); err != nil {
			t.Fatalf("writeAttestations: %v", err)
		}
		again, err := parseAttestations(&b)
		if err != nil || len(again) != len(as) {
			t.Fatalf("re-parse of %q: %d entries, %v; want %d", b.Bytes(), len(again), err, len(as))
		}
		for i := range as {
			if again[i].predicateType != as[i].predicateType || !bytes.Equal(again[i].bundle, as[i].bundle) {
				t.Fatalf("entry %d changed: %+v -> %+v", i, as[i], again[i])
			}
		}
	})
}

func TestParseAttestationsPath(t *testing.T) {
	for in, want := range map[string]route{
		"/-/npm/v1/attestations/lib@1.0.0":            {kind: routeAttestations, name: "lib", version: "1.0.0"},
		"/-/npm/v1/attestations/@acme/lib@1.0.0-rc.1": {kind: routeAttestations, name: "@acme/lib", version: "1.0.0-rc.1"},
		"/-/npm/v1/attestations/@acme%2flib@2.0.0":    {kind: routeAttestations, name: "@acme/lib", version: "2.0.0"},
		"/-/npm/v1/attestations/lib%401.0.0":          {kind: routeAttestations, name: "lib", version: "1.0.0"},
	} {
		if got, err := parsePath(in); err != nil || got != want {
			t.Errorf("parsePath(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{
		"/-/npm/v1/attestations/",
		"/-/npm/v1/attestations/lib",
		"/-/npm/v1/attestations/@1.0.0",
		"/-/npm/v1/attestations/lib@",
		"/-/npm/v1/attestations/@acme/lib@1/2",
		"/-/npm/v1/attestations/a/b@1.0.0",
		"/-/npm/v1/attestations/lib@1.0.0%",
		"/-/npm/v2/attestations/lib@1.0.0",
	} {
		if got, err := parsePath(in); err == nil {
			t.Errorf("parsePath(%q) = %+v, want an error", in, got)
		}
	}
	if got := attestationsPath("@acme/lib", "1.0.0+b"); got != "/-/npm/v1/attestations/@acme%2flib@1.0.0+b" {
		t.Errorf("attestationsPath = %q", got)
	}
}

// provEnv is an npm proxy whose policy evidence includes its upstream's
// attestations, verified against the fake sigstore.
type provEnv struct {
	reg     *fixtureRegistry
	store   *testutil.Store
	blobs   blob.Store
	srv     *httptest.Server
	handler *Handler
	source  provenance.Source
	repoURL string
	touches touchLog
}

// touchLog is a format.Toucher that records "repo coords".
type touchLog struct {
	mu  sync.Mutex
	got []string
}

func (l *touchLog) Touch(repo string, c coord.Coordinates) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.got = append(l.got, repo+" "+c.String())
}

func (l *touchLog) Download(repo string, c coord.Coordinates) { l.Touch(repo, c) }

func (l *touchLog) list() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.got)
}

// libTarballs are the tarballs of the proxied package "lib".
var libTarballs = map[string][]byte{"1.0.0": []byte("lib 1.0.0 tarball"), "2.0.0": []byte("lib 2.0.0 tarball")}

// libPackument is "lib"'s packument: dist.attestations on the versions in
// attested, its url absolute at attURL (or upstream's own path when "").
func libPackument(t testing.TB, upstreamURL string, attested map[string]any) []byte {
	t.Helper()
	versions, times := map[string]any{}, map[string]string{}
	for v, tgz := range libTarballs {
		sum := sha512.Sum512(tgz)
		dist := map[string]any{
			"tarball":   upstreamURL + "/lib/-/lib-" + v + ".tgz",
			"integrity": "sha512-" + base64.StdEncoding.EncodeToString(sum[:]),
		}
		if a, ok := attested[v]; ok {
			dist["attestations"] = a
		}
		versions[v] = map[string]any{"name": "lib", "version": v, "dist": dist}
		times[v] = time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339)
	}
	b, err := json.Marshal(map[string]any{"name": "lib", "dist-tags": map[string]string{"latest": "2.0.0"}, "versions": versions, "time": times})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// listed is dist.attestations naming upstream's attestations of lib@v.
func listed(upstreamURL, v string) map[string]any {
	return map[string]any{
		"url":        upstreamURL + "/-/npm/v1/attestations/lib@" + v,
		"provenance": map[string]string{"predicateType": provenance.PredicateSLSAProvenanceV1},
	}
}

func newProvEnv(t *testing.T, rules ...config.Rule) *provEnv {
	t.Helper()
	ctx := t.Context()
	e := &provEnv{reg: newFixtureRegistry(t), store: testutil.NewStore()}
	e.blobs = testutil.PinnedFS(t, e.store)
	for v, tgz := range libTarballs {
		e.reg.set("/lib/-/lib-"+v+".tgz", tgz)
	}
	up, err := upstream.New(upstream.Options{
		Repo: testRepo,
		Config: config.Upstream{
			URL: e.reg.srv.URL, Timeout: config.Duration(10 * time.Second), MetadataTTL: config.Duration(time.Hour),
			MaxStale: config.Duration(24 * time.Hour), NegativeTTL: config.Duration(time.Minute),
			Breaker: config.Breaker{FailureThreshold: 100, OpenFor: config.Duration(time.Second)},
		},
		Blobs: e.blobs, Meta: e.store,
	})
	if err != nil {
		t.Fatal(err)
	}
	repo := config.Repository{Name: testRepo, Format: config.FormatNPM, Type: config.TypeProxy, Upstream: config.Upstream{URL: e.reg.srv.URL}}
	rec := testRecorder(t, e.store, e.blobs)
	var f format.Format = Format{}
	e.source, err = f.(format.AttestationFormat).AttestationSource(repo, format.Deps{Upstream: up, Blobs: e.blobs, Provenance: rec})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := policy.New(policy.Options{Repo: testRepo, Rules: rules, Store: e.store, Facts: provenance.NewFacts(e.store, e.blobs, rec.Roots, e.source)})
	if err != nil {
		t.Fatal(err)
	}
	ar, err := audit.New(audit.Options{Output: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ar.Close(context.Background()) })
	e.handler, err = New(repo, format.Deps{Upstream: up, Blobs: e.blobs, Policy: eng, Audit: ar, Provenance: rec, Access: &e.touches})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(format.MountPath(testRepo), e.handler)
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	e.repoURL = e.srv.URL + "/repository/" + testRepo
	_ = ctx
	return e
}

func (e *provEnv) get(t *testing.T, path string, hdr ...string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.repoURL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, b
}

// releaseProvenance is a provenance rule trusting the release workflow.
func releaseProvenance(t testing.TB) config.Rule {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(`version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: x, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}}
policy:
  rules:
    - name: release-provenance
      type: provenance
      on_error: fail-closed
      provenance: {identities: [{issuer: %q, subject: %q}]}
`, releaseID.Issuer, releaseID.Subject)))
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Policy.Rules[0]
}

// TestProxyAttestations serves upstream's attestations of a version whose
// manifest lists them, and 404 for one whose manifest does not, without
// asking upstream.
func TestProxyAttestations(t *testing.T) {
	e := newProvEnv(t)
	bundle := provBundle(t, releaseID, libTarballs["1.0.0"])
	e.reg.set("/lib", libPackument(t, e.reg.srv.URL, map[string]any{"1.0.0": listed(e.reg.srv.URL, "1.0.0")}))
	e.reg.set("/-/npm/v1/attestations/lib@1.0.0", attestationsDoc(t, bundle))

	code, body := e.get(t, "/-/npm/v1/attestations/lib@1.0.0")
	if code != http.StatusOK {
		t.Fatalf("attestations of 1.0.0 = %d: %s", code, body)
	}
	as, err := parseAttestations(bytes.NewReader(body))
	if err != nil || len(as) != 1 || !jsonEqual(t, as[0].bundle, bundle) {
		t.Fatalf("served %s, %v", body, err)
	}
	for path, want := range map[string]int{
		"/-/npm/v1/attestations/lib@2.0.0":   http.StatusNotFound, // listed nowhere
		"/-/npm/v1/attestations/lib@3.0.0":   http.StatusNotFound, // no such version
		"/-/npm/v1/attestations/lib@1.0.0 x": http.StatusNotFound, // invalid coordinates
		"/-/npm/v1/attestations/nope@1.0.0":  http.StatusNotFound, // no such package
	} {
		if code, body := e.get(t, path); code != want {
			t.Errorf("GET %s = %d, want %d: %s", path, code, want, body)
		}
	}
	for _, p := range e.reg.requested() {
		if strings.Contains(p, "lib@2.0.0") || strings.Contains(p, "lib@3.0.0") {
			t.Errorf("asked upstream for %s, which the packument lists no attestations for", p)
		}
	}
}

// TestProxyAttestationsUpstreamURL fetches the document at the url the
// manifest names when it is on the upstream's origin, and at the
// conventional path otherwise; a listed version upstream has no document
// for is 404, a malformed document 502, an upstream failure its status.
func TestProxyAttestationsUpstreamURL(t *testing.T) {
	e := newProvEnv(t)
	doc := attestationsDoc(t, provBundle(t, releaseID, libTarballs["1.0.0"]))
	e.reg.set("/lib", libPackument(t, e.reg.srv.URL, map[string]any{
		"1.0.0": map[string]any{"url": e.reg.srv.URL + "/elsewhere/lib-1.0.0.json"},
		"2.0.0": map[string]any{"url": "https://attacker.example/-/npm/v1/attestations/lib@2.0.0"},
	}))
	e.reg.set("/elsewhere/lib-1.0.0.json", doc)
	e.reg.set("/-/npm/v1/attestations/lib@2.0.0", []byte(`{"attestations":7}`))
	if code, body := e.get(t, "/-/npm/v1/attestations/lib@1.0.0"); code != http.StatusOK {
		t.Errorf("same-origin url = %d: %s", code, body)
	}
	if code, body := e.get(t, "/-/npm/v1/attestations/lib@2.0.0"); code != http.StatusBadGateway {
		t.Errorf("foreign url, conventional path malformed = %d: %s", code, body)
	}
	if !slices.Contains(e.reg.requested(), "/-/npm/v1/attestations/lib@2.0.0") {
		t.Errorf("conventional path not asked: %v", e.reg.requested())
	}

	e2 := newProvEnv(t)
	e2.reg.set("/lib", libPackument(t, e2.reg.srv.URL, map[string]any{"1.0.0": listed(e2.reg.srv.URL, "1.0.0"), "2.0.0": listed(e2.reg.srv.URL, "2.0.0")}))
	if code, body := e2.get(t, "/-/npm/v1/attestations/lib@1.0.0"); code != http.StatusNotFound {
		t.Errorf("listed but missing upstream = %d: %s", code, body)
	}
	e2.reg.set("/lib", []byte(`{"name":"other","versions":{}}`))
	e3 := newProvEnv(t)
	e3.reg.set("/lib", []byte(`{"name":"other","versions":{}}`))
	if code, body := e3.get(t, "/-/npm/v1/attestations/lib@1.0.0"); code != http.StatusBadGateway {
		t.Errorf("packument naming another package = %d: %s", code, body)
	}
	e4 := newProvEnv(t)
	e4.reg.setStatus(http.StatusInternalServerError)
	if code, body := e4.get(t, "/-/npm/v1/attestations/lib@1.0.0"); code < 500 {
		t.Errorf("upstream down = %d: %s", code, body)
	}
}

// TestProxyPackumentAttestationsURL points dist.attestations.url at the
// repository in both packument forms, keeps the other members, and drops
// a dist.attestations that is not an object.
func TestProxyPackumentAttestationsURL(t *testing.T) {
	e := newProvEnv(t)
	e.reg.set("/lib", libPackument(t, e.reg.srv.URL, map[string]any{"1.0.0": listed(e.reg.srv.URL, "1.0.0"), "2.0.0": "bogus"}))
	for _, accept := range []string{contentTypeJSON, contentTypeAbbreviated} {
		code, body := e.get(t, "/lib", "Accept", accept)
		if code != http.StatusOK {
			t.Fatalf("packument (%s) = %d: %s", accept, code, body)
		}
		var doc struct {
			Versions map[string]struct {
				Dist map[string]json.RawMessage `json:"dist"`
			} `json:"versions"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		var att struct {
			URL        string            `json:"url"`
			Provenance map[string]string `json:"provenance"`
		}
		if err := json.Unmarshal(doc.Versions["1.0.0"].Dist["attestations"], &att); err != nil {
			t.Fatalf("%s: dist.attestations of 1.0.0: %v", accept, err)
		}
		if att.URL != e.repoURL+"/-/npm/v1/attestations/lib@1.0.0" || att.Provenance["predicateType"] != provenance.PredicateSLSAProvenanceV1 {
			t.Errorf("%s: dist.attestations = %+v", accept, att)
		}
		if _, ok := doc.Versions["2.0.0"].Dist["attestations"]; ok {
			t.Errorf("%s: a non-object dist.attestations was kept", accept)
		}
	}
}

// TestProxyProvenanceRule: with a provenance rule, a version whose
// manifest lists no attestations is left out of the packument (hint
// none), one whose upstream bundle the release workflow signed downloads,
// and that bundle is recorded as a verified upstream attestation; a
// bundle by another signer is refused at download.
func TestProxyProvenanceRule(t *testing.T) {
	ctx := t.Context()
	e := newProvEnv(t, releaseProvenance(t))
	good := provBundle(t, releaseID, libTarballs["1.0.0"])
	e.reg.set("/lib", libPackument(t, e.reg.srv.URL, map[string]any{"1.0.0": listed(e.reg.srv.URL, "1.0.0")}))
	e.reg.set("/-/npm/v1/attestations/lib@1.0.0", attestationsDoc(t, good))

	code, body := e.get(t, "/lib")
	if code != http.StatusOK {
		t.Fatalf("packument = %d: %s", code, body)
	}
	doc := decodePackument(t, body)
	if _, ok := doc.Versions["2.0.0"]; ok {
		t.Error("2.0.0, which lists no attestations, is in the packument")
	}
	if _, ok := doc.Versions["1.0.0"]; !ok {
		t.Error("1.0.0, which lists attestations, is not in the packument")
	}
	for range 2 {
		if code, body := e.get(t, "/lib/-/lib-1.0.0.tgz"); code != http.StatusOK || string(body) != string(libTarballs["1.0.0"]) {
			t.Fatalf("tarball of an attested version = %d: %s", code, body)
		}
	}
	c := coord.Coordinates{Ecosystem: config.FormatNPM, Name: "lib", Version: "1.0.0"}
	rows, err := e.store.ListAttestations(ctx, c)
	if err != nil || len(rows) != 1 {
		t.Fatalf("recorded attestations = %+v, %v", rows, err)
	}
	if a := rows[0]; !a.Verified || a.Source != provenance.SourceUpstream || a.ArtifactDigest != sha512Digest(libTarballs["1.0.0"]) ||
		!strings.Contains(string(a.Result), releaseID.Subject) {
		t.Errorf("recorded = %+v", a)
	}

	e2 := newProvEnv(t, releaseProvenance(t))
	e2.reg.set("/lib", libPackument(t, e2.reg.srv.URL, map[string]any{"1.0.0": listed(e2.reg.srv.URL, "1.0.0")}))
	e2.reg.set("/-/npm/v1/attestations/lib@1.0.0", attestationsDoc(t, provBundle(t, attackerID, libTarballs["1.0.0"])))
	if code, body := e2.get(t, "/lib/-/lib-1.0.0.tgz"); code != http.StatusForbidden || !strings.Contains(string(body), "release-provenance") {
		t.Errorf("tarball signed by another workflow = %d: %s", code, body)
	}
	if rows, err := e2.store.ListAttestations(ctx, c); err != nil || len(rows) != 1 || !rows[0].Verified {
		t.Errorf("a genuine bundle by another signer is recorded too (the rules judge signers): %+v, %v", rows, err)
	}
}

// failingAttestations is a RecordStore whose listing fails.
type failingAttestations struct{ provenance.RecordStore }

func (failingAttestations) ListAttestations(context.Context, coord.Coordinates) ([]meta.Attestation, error) {
	return nil, errors.New("store down")
}

// failingSave is a RecordStore whose writes fail.
type failingSave struct{ provenance.RecordStore }

func (failingSave) PutAttestation(context.Context, meta.Attestation) (meta.Attestation, error) {
	return meta.Attestation{}, errors.New("store down")
}

// TestAttestationSourceFetch covers the source's edges: other ecosystems
// and version-less coordinates have none, an upstream failure is an
// error, a bundle that is not a genuine signature over the bytes is
// returned unrecorded, and a store that cannot list or write records
// nothing but still returns the bundles.
func TestAttestationSourceFetch(t *testing.T) {
	ctx := t.Context()
	e := newProvEnv(t)
	tgz := libTarballs["1.0.0"]
	c := coord.Coordinates{Ecosystem: config.FormatNPM, Name: "lib", Version: "1.0.0"}
	e.reg.set("/lib", libPackument(t, e.reg.srv.URL, map[string]any{"1.0.0": listed(e.reg.srv.URL, "1.0.0")}))
	e.reg.set("/-/npm/v1/attestations/lib@1.0.0", attestationsDoc(t, provBundle(t, releaseID, []byte("other bytes"))))
	for _, cc := range []coord.Coordinates{{Ecosystem: config.FormatPyPI, Name: "lib", Version: "1.0.0"}, {Ecosystem: config.FormatNPM, Name: "lib"}} {
		if got, err := e.source.Fetch(ctx, cc, sha512Digest(tgz)); err != nil || got != nil {
			t.Errorf("Fetch(%s) = %v, %v", cc, got, err)
		}
	}
	got, err := e.source.Fetch(ctx, c, sha512Digest(tgz))
	if err != nil || len(got) != 1 || got[0].Source != provenance.SourceUpstream {
		t.Fatalf("Fetch = %+v, %v", got, err)
	}
	if rows, _ := e.store.ListAttestations(ctx, c); len(rows) != 0 {
		t.Errorf("a bundle over other bytes was recorded: %+v", rows)
	}
	e.reg.set("/-/npm/v1/attestations/lib@1.0.0", attestationsDoc(t, provBundle(t, releaseID, tgz)))
	_ = e.reg // the document is cached; use fresh sources for the store failures.
	for name, store := range map[string]provenance.RecordStore{"list": failingAttestations{e.store}, "save": failingSave{e.store}} {
		t.Run(name, func(t *testing.T) {
			e := newProvEnv(t)
			e.reg.set("/lib", libPackument(t, e.reg.srv.URL, map[string]any{"1.0.0": listed(e.reg.srv.URL, "1.0.0")}))
			e.reg.set("/-/npm/v1/attestations/lib@1.0.0", attestationsDoc(t, provBundle(t, releaseID, tgz)))
			src := e.source.(*attestationSource)
			src.rec = &provenance.Recorder{Store: store, Blobs: e.blobs, Roots: src.rec.Roots}
			got, err := src.Fetch(ctx, c, sha512Digest(tgz))
			if err != nil || len(got) != 1 {
				t.Errorf("Fetch = %+v, %v", got, err)
			}
		})
	}
	noRec := newProvEnv(t)
	noRec.reg.set("/lib", libPackument(t, noRec.reg.srv.URL, map[string]any{"1.0.0": listed(noRec.reg.srv.URL, "1.0.0")}))
	noRec.reg.set("/-/npm/v1/attestations/lib@1.0.0", attestationsDoc(t, provBundle(t, releaseID, tgz)))
	noRec.source.(*attestationSource).rec = nil
	if got, err := noRec.source.Fetch(ctx, c, sha512Digest(tgz)); err != nil || len(got) != 1 {
		t.Errorf("Fetch without a recorder = %+v, %v", got, err)
	}
	if rows, _ := noRec.store.ListAttestations(ctx, c); len(rows) != 0 {
		t.Errorf("recorded without a recorder: %+v", rows)
	}
	down := newProvEnv(t)
	down.reg.setStatus(http.StatusInternalServerError)
	if _, err := down.source.Fetch(ctx, c, sha512Digest(tgz)); err == nil {
		t.Error("Fetch with upstream down succeeded")
	}
	if _, err := (Format{}).AttestationSource(config.Repository{Name: "x"}, format.Deps{}); err == nil {
		t.Error("AttestationSource without an upstream succeeded")
	}
}

// With max_stale, a source that answers from documents kept past their
// TTL because upstream is down still returns their bundles, and says so
// (provenance.ErrEvidenceStale), so that a refusal built on them is not
// remembered for refusal_ttl.
func TestAttestationSourceStale(t *testing.T) {
	ctx := t.Context()
	e := newProvEnv(t)
	tgz := libTarballs["1.0.0"]
	c := coord.Coordinates{Ecosystem: config.FormatNPM, Name: "lib", Version: "1.0.0"}
	unlisted := coord.Coordinates{Ecosystem: config.FormatNPM, Name: "lib", Version: "2.0.0"}
	e.reg.set("/lib", libPackument(t, e.reg.srv.URL, map[string]any{"1.0.0": listed(e.reg.srv.URL, "1.0.0")}))
	e.reg.set("/-/npm/v1/attestations/lib@1.0.0", attestationsDoc(t, provBundle(t, releaseID, []byte("other bytes"))))
	if got, err := e.source.Fetch(ctx, c, sha512Digest(tgz)); err != nil || len(got) != 1 {
		t.Fatalf("fresh Fetch = %+v, %v", got, err)
	}
	if got, err := e.source.Fetch(ctx, unlisted, sha512Digest(libTarballs["2.0.0"])); err != nil || len(got) != 0 {
		t.Fatalf("fresh Fetch of a version listing none = %+v, %v", got, err)
	}
	// The same cache two hours later, upstream down: both documents are
	// past metadata_ttl and within max_stale.
	later := time.Now().Add(2 * time.Hour)
	up, err := upstream.New(upstream.Options{
		Repo: testRepo,
		Config: config.Upstream{
			URL: e.reg.srv.URL, Timeout: config.Duration(10 * time.Second), MetadataTTL: config.Duration(time.Hour),
			MaxStale: config.Duration(24 * time.Hour), NegativeTTL: config.Duration(time.Minute),
			Breaker: config.Breaker{FailureThreshold: 100, OpenFor: config.Duration(time.Second)},
		},
		Blobs: e.blobs, Meta: e.store, Now: func() time.Time { return later },
	})
	if err != nil {
		t.Fatal(err)
	}
	e.reg.setStatus(http.StatusInternalServerError)
	src := &attestationSource{up: up, log: slog.New(slog.DiscardHandler)}
	got, err := src.Fetch(ctx, c, sha512Digest(tgz))
	if !errors.Is(err, provenance.ErrEvidenceStale) || len(got) != 1 {
		t.Errorf("stale Fetch = %d bundles, %v; want 1 and ErrEvidenceStale", len(got), err)
	}
	got, err = src.Fetch(ctx, unlisted, sha512Digest(libTarballs["2.0.0"]))
	if !errors.Is(err, provenance.ErrEvidenceStale) || len(got) != 0 {
		t.Errorf("stale Fetch of a version listing none = %d bundles, %v; want ErrEvidenceStale", len(got), err)
	}
}

// provenancePublishDoc is npm publish --provenance's body for name@1.0.0:
// publishDoc plus the bundle attachment, whose data is the bundle JSON
// itself, not base64.
func provenancePublishDoc(name, tgz string, bundle []byte) map[string]any {
	const ver = "1.0.0"
	doc := publishDoc(name, ver, tgz)
	doc["_attachments"].(map[string]any)[name+"-"+ver+".sigstore"] = map[string]any{
		"content_type": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"data":         string(bundle),
		"length":       len(bundle),
	}
	return doc
}

// PutAttestation runs its hook, fails on demand ("PutAttestation" in
// s.fail) and, as a database would, with a cancelled context.
func (s *hostedStore) PutAttestation(ctx context.Context, a meta.Attestation) (meta.Attestation, error) {
	if f := s.hook["PutAttestation"]; f != nil {
		f()
	}
	if err := s.err("PutAttestation"); err != nil {
		return meta.Attestation{}, err
	}
	if err := ctx.Err(); err != nil {
		return meta.Attestation{}, err
	}
	return s.Store.PutAttestation(ctx, a)
}

// PutHosted fails, as a database would, with a cancelled context.
func (s *hostedStore) PutHosted(ctx context.Context, p meta.HostedPublish) (meta.HostedPutResult, error) {
	if err := ctx.Err(); err != nil {
		return meta.HostedPutResult{}, err
	}
	return s.Store.PutHosted(ctx, p)
}

// TestHostedPublishProvenance stores the bundle npm publish --provenance
// sends as a verified attestation of the tarball, writes dist.attestations
// into the packument and serves the bundle at the attestations endpoint.
func TestHostedPublishProvenance(t *testing.T) {
	e := newHostedEnv(t, false)
	const tgz = "provenance tarball"
	bundle := provBundle(t, releaseID, []byte(tgz))
	doc := provenancePublishDoc("@acme/lib", tgz, bundle)
	// A client-sent dist.attestations is not taken.
	doc["versions"].(map[string]any)["1.0.0"].(map[string]any)["dist"].(map[string]any)["attestations"] = map[string]any{"url": "https://evil.example/x"}
	wantCode(t, "publish with provenance", e.putJSON(repoHosted, "/@acme%2flib", tokWriter, doc), http.StatusCreated)

	rows, err := e.store.ListAttestations(t.Context(), coords("@acme/lib", "1.0.0"))
	if err != nil || len(rows) != 1 || !rows[0].Verified || rows[0].Source != provenance.SourcePublish || rows[0].ArtifactDigest != sha512Digest([]byte(tgz)) {
		t.Fatalf("stored attestations = %+v, %v", rows, err)
	}
	dist, _ := manifestOf(t, e.packument("@acme/lib", tokWriter), "1.0.0")["dist"].(map[string]any)
	att, _ := dist["attestations"].(map[string]any)
	if u, _ := att["url"].(string); !strings.HasSuffix(u, "/repository/hosted/-/npm/v1/attestations/@acme%2flib@1.0.0") {
		t.Errorf("dist.attestations = %v", dist["attestations"])
	}
	rec := e.get(repoHosted, "/-/npm/v1/attestations/@acme/lib@1.0.0", tokReader)
	wantCode(t, "GET attestations", rec, http.StatusOK)
	as, err := parseAttestations(rec.Body)
	if err != nil || len(as) != 1 || as[0].predicateType != provenance.PredicateSLSAProvenanceV1 || !jsonEqual(t, as[0].bundle, bundle) {
		t.Errorf("attestations = %+v, %v", as, err)
	}
	if rec := e.do(http.MethodHead, repoHosted, "/-/npm/v1/attestations/@acme%2flib@1.0.0", tokReader, nil); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD attestations = %d, %d bytes", rec.Code, rec.Body.Len())
	}

	// Without a bundle the client's dist.attestations is dropped too.
	doc = publishDoc("plain", "1.0.0", "plain tarball")
	doc["versions"].(map[string]any)["1.0.0"].(map[string]any)["dist"].(map[string]any)["attestations"] = map[string]any{"url": "https://evil.example/x"}
	wantCode(t, "publish without provenance", e.putJSON(repoHosted, "/plain", tokWriter, doc), http.StatusCreated)
	dist, _ = manifestOf(t, e.packument("plain", tokWriter), "1.0.0")["dist"].(map[string]any)
	if _, ok := dist["attestations"]; ok {
		t.Errorf("client dist.attestations kept: %v", dist)
	}
	wantCode(t, "attestations of an unattested version", e.get(repoHosted, "/-/npm/v1/attestations/plain@1.0.0", tokReader), http.StatusNotFound)
}

// TestHostedPublishAttestedSBOM: npm signs the tarball's SHA-512, and an
// SBOM its bundle attests is indexed for the version under the SHA-256 the
// store and every SBOM read know the tarball by (#362).
func TestHostedPublishAttestedSBOM(t *testing.T) {
	e := newHostedEnv(t, false)
	e.recorder.SBOMs = sbom.NewAttacher(sbom.NewIngester(e.store, e.recorder.Blobs, nil), nil)
	const tgz = "attested tarball"
	fs, _ := testSigstore(t)
	sum := sha512.Sum512([]byte(tgz))
	bundle, err := fs.Attest(releaseID, fakesigstore.Statement(sbom.PredicateCycloneDX,
		json.RawMessage(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"lodash","version":"4.17.21"}]}`),
		fakesigstore.Subject{Name: "pkg:npm/lib@1.0.0", Digest: map[string]string{"sha512": hex.EncodeToString(sum[:])}}), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	wantCode(t, "publish", e.putJSON(repoHosted, "/lib", tokWriter, provenancePublishDoc("lib", tgz, bundle)), http.StatusCreated)
	rows, err := e.store.ListSBOMs(t.Context(), meta.SBOMFilter{Coordinates: coords("lib", "1.0.0")})
	if err != nil || len(rows) != 1 || rows[0].ArtifactDigest != blob.Sum([]byte(tgz)) || rows[0].Source != meta.SBOMSourceAttestation ||
		rows[0].Components != 1 || rows[0].CreatedBy != "writer" {
		t.Errorf("SBOMs = %+v, %v", rows, err)
	}
}

// TestHostedPublishProvenanceRefused refuses a publish whose bundle is
// not the version's, does not parse, is no genuine signature over the
// tarball, or cannot be stored, and stores nothing of it.
func TestHostedPublishProvenanceRefused(t *testing.T) {
	const tgz = "refused tarball"
	old := maxBundleBytes
	maxBundleBytes = 64 << 10
	t.Cleanup(func() { maxBundleBytes = old })
	good := provBundle(t, releaseID, []byte(tgz))
	key, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha512.Sum512([]byte(tgz))
	keyed, err := key.Attest(fakesigstore.Statement(provenance.PredicateSLSAProvenanceV1, nil,
		fakesigstore.Subject{Name: "x", Digest: map[string]string{"sha512": hex.EncodeToString(sum[:])}}), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		doc  func() map[string]any
		fail map[string]error
		code int
		msg  string
	}{
		"wrong attachment name": {doc: func() map[string]any {
			d := publishDoc("lib", "1.0.0", tgz)
			d["_attachments"].(map[string]any)["lib-9.9.9.sigstore"] = map[string]any{"data": string(good)}
			return d
		}, code: http.StatusBadRequest, msg: "not the provenance bundle"},
		"two bundles": {doc: func() map[string]any {
			d := provenancePublishDoc("lib", tgz, good)
			d["_attachments"].(map[string]any)["lib-1.0.0-again.sigstore"] = map[string]any{"data": string(good)}
			return d
		}, code: http.StatusBadRequest, msg: "at most one provenance bundle"},
		"malformed": {doc: func() map[string]any { return provenancePublishDoc("lib", tgz, []byte(`{"mediaType":"x"}`)) }, code: http.StatusBadRequest, msg: "malformed"},
		"other bytes": {doc: func() map[string]any {
			return provenancePublishDoc("lib", tgz, provBundle(t, releaseID, []byte("other")))
		}, code: http.StatusUnprocessableEntity, msg: "not a sigstore signature"},
		"key-signed": {doc: func() map[string]any { return provenancePublishDoc("lib", tgz, keyed) }, code: http.StatusUnprocessableEntity, msg: "not a sigstore signature"},
		"too large": {doc: func() map[string]any {
			return provenancePublishDoc("lib", tgz, []byte(`{"x":"`+strings.Repeat("a", maxBundleBytes)+`"}`))
		}, code: http.StatusBadRequest, msg: "larger than"},
		"version full": {doc: func() map[string]any { return provenancePublishDoc("lib", tgz, good) },
			fail: map[string]error{"PutAttestation": fmt.Errorf("%w: too many", meta.ErrInvalid)}, code: http.StatusUnprocessableEntity, msg: "too many"},
		"gc deleting the bundle": {doc: func() map[string]any { return provenancePublishDoc("lib", tgz, good) },
			fail: map[string]error{"PutAttestation": meta.ErrBlobUnpinned}, code: http.StatusServiceUnavailable, msg: "garbage collected"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newHostedEnv(t, false)
			maps := tc.fail
			for k, v := range maps {
				e.store.fail[k] = v
			}
			rec := e.putJSON(repoHosted, "/lib", tokWriter, tc.doc())
			wantError(t, name, rec, tc.code, tc.msg)
			if tc.code == http.StatusServiceUnavailable && rec.Header().Get("Retry-After") == "" {
				t.Error("503 without Retry-After")
			}
			delete(e.store.fail, "PutAttestation")
			if rows, err := e.store.ListAttestations(t.Context(), coords("lib", "1.0.0")); err != nil || len(rows) != 0 {
				t.Errorf("attestations after the refusal = %+v, %v", rows, err)
			}
			if _, err := e.store.GetHostedVersion(t.Context(), repoHosted, "lib", "1.0.0"); !errors.Is(err, meta.ErrNotFound) {
				t.Errorf("version after the refusal: %v", err)
			}
		})
	}
}

// TestHostedPublishProvenanceWithoutRecorder refuses a bundle when the
// server stores no attestations, rather than dropping it.
func TestHostedPublishProvenanceWithoutRecorder(t *testing.T) {
	e := newHostedEnv(t, false)
	d := e.deps()
	h, err := NewHosted(e.cfgRepo("x"), d)
	if err != nil {
		t.Fatal(err)
	}
	const tgz = "no recorder"
	b, err := json.Marshal(provenancePublishDoc("lib", tgz, provBundle(t, releaseID, []byte(tgz))))
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/repository/x/lib", bytes.NewReader(b)))
	wantError(t, "publish to a server without a recorder", rec, http.StatusUnprocessableEntity, "does not store provenance")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/x/-/npm/v1/attestations/lib@1.0.0", nil))
	wantCode(t, "attestations without a recorder", rec, http.StatusNotFound)
}

// TestHostedProvenanceRule: a repository enforcing a provenance rule
// takes a publish whose own bundle the release workflow signed, refuses
// one without a bundle or with another signer's, and keeps that other
// signer's genuine bundle as an attestation of the bytes.
func TestHostedProvenanceRule(t *testing.T) {
	e := newHostedEnv(t, false)
	const tgz = "rule tarball"
	wantError(t, "publish without provenance", e.putJSON("prov", "/lib", tokWriter, publishDoc("lib", "1.0.0", tgz)),
		http.StatusForbidden, "release-provenance")
	wantError(t, "publish signed by another workflow", e.putJSON("prov", "/lib", tokWriter,
		provenancePublishDoc("lib", tgz, provBundle(t, attackerID, []byte(tgz)))), http.StatusForbidden, "release-provenance")
	if rows, err := e.store.ListAttestations(t.Context(), coords("lib", "1.0.0")); err != nil || len(rows) != 0 {
		t.Errorf("a refused publish stored its bundle: %+v, %v", rows, err)
	}
	wantCode(t, "publish signed by the release workflow", e.putJSON("prov", "/lib", tokWriter,
		provenancePublishDoc("lib", tgz, provBundle(t, releaseID, []byte(tgz)))), http.StatusCreated)
	rec := e.get("prov", "/lib/-/lib-1.0.0.tgz", tokReader)
	wantCode(t, "download of the provenance-verified tarball", rec, http.StatusOK)
	if rec.Body.String() != tgz {
		t.Errorf("tarball = %q", rec.Body.String())
	}
}

// TestHostedAttestationsEndpoint: 404 for a version without stored DSSE
// attestations (a message signature is not served: npm reads every entry
// as a DSSE envelope), an unknown version or invalid coordinates; the
// read is authorized; a store failure is a 500.
func TestHostedAttestationsEndpoint(t *testing.T) {
	e := newHostedEnv(t, false)
	const tgz = "endpoint tarball"
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, "lib", "1.0.0", tgz), http.StatusCreated)
	fs, _ := testSigstore(t)
	sig, err := fs.SignBlob(releaseID, []byte(tgz), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	e.storeBundle(t, coords("lib", "1.0.0"), sha512Digest([]byte(tgz)), sig, "")
	for path, code := range map[string]int{
		"/-/npm/v1/attestations/lib@1.0.0":     http.StatusNotFound,
		"/-/npm/v1/attestations/lib@2.0.0":     http.StatusNotFound,
		"/-/npm/v1/attestations/lib@1.0.0%20x": http.StatusNotFound,
		"/-/npm/v1/attestations/other@1.0.0":   http.StatusNotFound,
		"/-/npm/v1/attestations/lib@1.0.0?x=1": http.StatusNotFound,
	} {
		wantCode(t, "GET "+path, e.get(repoHosted, path, tokReader), code)
	}
	wantCode(t, "anonymous read", e.get(repoHosted, "/-/npm/v1/attestations/lib@1.0.0", ""), http.StatusUnauthorized)
	e.store.fail["GetHostedFile"] = errors.New("store down")
	wantCode(t, "store failure", e.get(repoHosted, "/-/npm/v1/attestations/lib@1.0.0", tokReader), http.StatusInternalServerError)
	delete(e.store.fail, "GetHostedFile")
	e.storeBundle(t, coords("lib", "1.0.0"), sha512Digest([]byte(tgz)), []byte(`{"not":"a bundle"`), provenance.PredicateSLSAProvenanceV1)
	wantCode(t, "stored bundle that is not JSON", e.get(repoHosted, "/-/npm/v1/attestations/lib@1.0.0", tokReader), http.StatusInternalServerError)
	e.recorder.Blobs = brokenGet{e.recorder.Blobs}
	e.storeBundle(t, coords("lib", "1.0.0"), sha512Digest([]byte(tgz)), provBundle(t, releaseID, []byte(tgz)), provenance.PredicateSLSAProvenanceV1)
	wantCode(t, "blob failure", e.get(repoHosted, "/-/npm/v1/attestations/lib@1.0.0", tokReader), http.StatusInternalServerError)
}

// brokenGet is a blob store whose reads fail.
type brokenGet struct{ blob.Store }

func (brokenGet) Get(context.Context, blob.Digest) (io.ReadCloser, blob.Info, error) {
	return nil, blob.Info{}, errors.New("disk on fire")
}

// storeBundle stores bundle as an attestation of c's artifact digest,
// bypassing every check.
func (e *hostedEnv) storeBundle(t *testing.T, c coord.Coordinates, digest string, bundle []byte, predicate string) {
	t.Helper()
	blobs, err := blob.NewFS(t.Context(), e.blobDir)
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, e.store)
	d := blob.Sum(bundle)
	info, err := blobs.Put(t.Context(), bytes.NewReader(bundle), d)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.store.PutAttestation(t.Context(), meta.Attestation{
		Coordinates: c, ArtifactDigest: digest, PredicateType: predicate, BundleDigest: d, BundleSize: int64(len(bundle)),
		Source: "test", Result: json.RawMessage(`{}`), CreatedAt: time.Now(), Pin: info.Pin,
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestGroupAttestations: a group's packument points dist.attestations at
// the group, and the group answers the attestations endpoint from the
// member that has the version.
func TestGroupAttestations(t *testing.T) {
	e := newGroupEnv(t)
	const tgz = "group tarball"
	b, err := json.Marshal(provenancePublishDoc("@acme/lib", tgz, provBundle(t, releaseID, []byte(tgz))))
	if err != nil {
		t.Fatal(err)
	}
	wantCode(t, "publish through the group", e.do(http.MethodPut, "all", "/@acme%2flib", tokPublisher, bytes.NewReader(b), "Content-Type", "application/json"), http.StatusCreated)
	dist, _ := manifestOf(t, e.packument("all", "@acme/lib"), "1.0.0")["dist"].(map[string]any)
	att, _ := dist["attestations"].(map[string]any)
	u, _ := att["url"].(string)
	if !strings.HasSuffix(u, "/repository/all/-/npm/v1/attestations/@acme%2flib@1.0.0") {
		t.Errorf("group dist.attestations = %v", dist["attestations"])
	}
	rec := e.do(http.MethodGet, "all", "/-/npm/v1/attestations/@acme%2flib@1.0.0", tokGroupReader, nil)
	wantCode(t, "attestations through the group", rec, http.StatusOK)
	if as, err := parseAttestations(rec.Body); err != nil || len(as) != 1 {
		t.Errorf("group attestations = %+v, %v", as, err)
	}
	wantCode(t, "unauthorized group read", e.do(http.MethodGet, "all", "/-/npm/v1/attestations/@acme%2flib@1.0.0", "", nil), http.StatusUnauthorized)
}

func TestMoveAttestations(t *testing.T) {
	const from, to = "http://s/repository/m/", "http://s/repository/g/"
	got, ok := moveAttestations(json.RawMessage(`{"url":"`+from+`-/npm/v1/attestations/x@1","provenance":{"predicateType":"p"}}`), from, to)
	if !ok || !jsonEqual(t, got, []byte(`{"url":"`+to+`-/npm/v1/attestations/x@1","provenance":{"predicateType":"p"}}`)) {
		t.Errorf("moveAttestations = %s, %t", got, ok)
	}
	for _, raw := range []string{`"x"`, `null`, `{"url":5}`, `{"url":"https://elsewhere/x"}`, `{}`} {
		if _, ok := moveAttestations(json.RawMessage(raw), from, to); ok {
			t.Errorf("moveAttestations(%s) kept it", raw)
		}
	}
	m, err := moveTarball(json.RawMessage(`{"dist":{"tarball":"`+from+`x/-/x-1.tgz","attestations":{"url":"https://elsewhere/x"}}}`), from, to)
	if err != nil || strings.Contains(string(m), "attestations") {
		t.Errorf("moveTarball with a foreign attestations url = %s, %v", m, err)
	}
}

func TestDistAttestationsURL(t *testing.T) {
	for raw, want := range map[string]struct {
		url    string
		listed bool
	}{
		``:                      {"", false},
		`"x"`:                   {"", false},
		`{"url":"https://r/a"}`: {"https://r/a", true},
		`{"url":5}`:             {"", true},
		`{"provenance":{}}`:     {"", true},
		`{"url":"a","url":"b"}`: {"b", true},
		`{broken`:               {"", false},
	} {
		u, ok := dist{Attestations: json.RawMessage(raw)}.attestationsURL()
		if u != want.url || ok != want.listed {
			t.Errorf("attestationsURL(%s) = %q, %t; want %+v", raw, u, ok, want)
		}
	}
	if integrityDigest(nil) != "" || integrityDigest(&upstream.Integrity{Algorithm: "sha1", Sum: []byte{1}}) != "" {
		t.Error("integrityDigest without a SHA-512 is not empty")
	}
	if got := integrityDigest(&upstream.Integrity{Algorithm: "sha512", Sum: []byte{0xab}}); got != "sha512:ab" {
		t.Errorf("integrityDigest = %q", got)
	}
}

// TestAttestationsTouch: serving a version's attestations records a use of
// the version for retention (ADR 0040), as a tarball download does; a
// HEAD or a 404 does not.
func TestAttestationsTouch(t *testing.T) {
	e := newProvEnv(t)
	e.reg.set("/lib", libPackument(t, e.reg.srv.URL, map[string]any{"1.0.0": listed(e.reg.srv.URL, "1.0.0")}))
	e.reg.set("/-/npm/v1/attestations/lib@1.0.0", attestationsDoc(t, provBundle(t, releaseID, libTarballs["1.0.0"])))
	e.get(t, "/-/npm/v1/attestations/lib@1.0.0")
	e.get(t, "/-/npm/v1/attestations/lib@2.0.0")
	if got := e.touches.list(); len(got) != 1 || got[0] != testRepo+" npm:lib@1.0.0" {
		t.Errorf("proxy touches = %v", got)
	}

	he := newHostedEnv(t, false)
	var touches touchLog
	d := he.deps()
	d.Provenance, d.Access = he.recorder, &touches
	h, err := NewHosted(he.cfgRepo("x"), d)
	if err != nil {
		t.Fatal(err)
	}
	const tgz = "touched tarball"
	b, err := json.Marshal(provenancePublishDoc("lib", tgz, provBundle(t, releaseID, []byte(tgz))))
	if err != nil {
		t.Fatal(err)
	}
	for _, req := range []*http.Request{
		httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/repository/x/lib", bytes.NewReader(b)),
		httptest.NewRequestWithContext(t.Context(), http.MethodHead, "/repository/x/-/npm/v1/attestations/lib@1.0.0", nil),
		httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/x/-/npm/v1/attestations/lib@1.0.0", nil),
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code >= 300 {
			t.Fatalf("%s %s = %d: %s", req.Method, req.URL, rec.Code, rec.Body)
		}
	}
	if got := touches.list(); len(got) != 1 || got[0] != "x npm:lib@1.0.0" {
		t.Errorf("hosted touches = %v", got)
	}
}

// TestHostedRefusedPublishesFillNoCap: refused publishes store nothing,
// and bundles over other bytes under the same coordinates (up to the cap)
// do not use up the slots of the bytes being published, so a legitimate
// provenance publish still succeeds.
func TestHostedRefusedPublishesFillNoCap(t *testing.T) {
	e := newHostedEnv(t, false)
	const tgz = "legit tarball"
	for range 3 {
		wantError(t, "refused publish", e.putJSON("prov", "/lib", tokWriter,
			provenancePublishDoc("lib", tgz, provBundle(t, attackerID, []byte(tgz)))), http.StatusForbidden, "release-provenance")
	}
	if rows, err := e.store.ListAttestations(t.Context(), coords("lib", "1.0.0")); err != nil || len(rows) != 0 {
		t.Fatalf("refused publishes stored %d attestations, %v", len(rows), err)
	}
	for i := range meta.MaxAttestationsPerArtifact {
		e.storeBundle(t, coords("lib", "1.0.0"), sha512Digest([]byte("other bytes")), []byte(fmt.Sprintf(`{"filler":%d}`, i)), "")
	}
	wantCode(t, "legitimate publish beside a full foreign artifact", e.putJSON("prov", "/lib", tokWriter,
		provenancePublishDoc("lib", tgz, provBundle(t, releaseID, []byte(tgz)))), http.StatusCreated)
	rows, err := e.store.ListAttestations(t.Context(), coords("lib", "1.0.0"))
	n := 0
	for _, a := range rows {
		if a.ArtifactDigest == sha512Digest([]byte(tgz)) {
			n++
		}
	}
	if err != nil || n != 1 {
		t.Errorf("attestations of the published tarball = %d, %v", n, err)
	}
}

// TestProxyRecordsBoundedUpstreamBundles: an upstream document with many
// genuine bundles records at most maxRecordedUpstream of them, leaving the
// artifact's other slots free, and every bundle still reaches the rules.
func TestProxyRecordsBoundedUpstreamBundles(t *testing.T) {
	ctx := t.Context()
	e := newProvEnv(t, releaseProvenance(t))
	tgz := libTarballs["1.0.0"]
	var bundles [][]byte
	for range maxRecordedUpstream + 4 {
		bundles = append(bundles, provBundle(t, attackerID, tgz))
	}
	bundles = append(bundles, provBundle(t, releaseID, tgz))
	e.reg.set("/lib", libPackument(t, e.reg.srv.URL, map[string]any{"1.0.0": listed(e.reg.srv.URL, "1.0.0")}))
	e.reg.set("/-/npm/v1/attestations/lib@1.0.0", attestationsDoc(t, bundles...))
	if code, body := e.get(t, "/lib/-/lib-1.0.0.tgz"); code != http.StatusOK {
		t.Fatalf("download with the release bundle last = %d: %s", code, body)
	}
	rows, err := e.store.ListAttestations(ctx, coord.Coordinates{Ecosystem: config.FormatNPM, Name: "lib", Version: "1.0.0"})
	if err != nil || len(rows) != maxRecordedUpstream {
		t.Errorf("recorded %d upstream bundles, %v; want %d", len(rows), err, maxRecordedUpstream)
	}
}

// TestProxyHintWithoutDigest: a version whose packument gives no SHA-512
// is refused under a provenance rule, whether or not it lists
// attestations and whatever the rule's on_error: an upstream that drops
// both cannot turn fail-open into an allow.
func TestProxyHintWithoutDigest(t *testing.T) {
	open := releaseProvenance(t)
	open.OnError = config.FailOpen
	for name, tc := range map[string]struct {
		rule   config.Rule
		listed bool
		reason string
	}{
		"listed, fail-closed":     {rule: releaseProvenance(t), listed: true, reason: "lists attestations but no digest"},
		"listed, fail-open":       {rule: open, listed: true, reason: "lists attestations but no digest"},
		"not listed, fail-open":   {rule: open, reason: "lists no attestation and no digest"},
		"not listed, fail-closed": {rule: releaseProvenance(t), reason: "lists no attestation and no digest"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newProvEnv(t, tc.rule)
			attested := map[string]any{}
			if tc.listed {
				attested["1.0.0"] = listed(e.reg.srv.URL, "1.0.0")
			}
			var m map[string]any
			if err := json.Unmarshal(libPackument(t, e.reg.srv.URL, attested), &m); err != nil {
				t.Fatal(err)
			}
			dist := m["versions"].(map[string]any)["1.0.0"].(map[string]any)["dist"].(map[string]any)
			delete(dist, "integrity")
			dist["shasum"] = "0123456789abcdef0123456789abcdef01234567"
			doc, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			e.reg.set("/lib", doc)
			e.reg.set("/-/npm/v1/attestations/lib@1.0.0", attestationsDoc(t, provBundle(t, releaseID, libTarballs["1.0.0"])))
			if code, body := e.get(t, "/lib/-/lib-1.0.0.tgz"); code != http.StatusForbidden || !strings.Contains(string(body), tc.reason) {
				t.Errorf("download without a SHA-512 = %d: %s", code, body)
			}
		})
	}
}

// TestAttestationsEndpointPolicy: a version the repository's policy
// refuses gets 403 at the attestations endpoint, as at its tarball, with
// no upstream fetch of its bundles and no use recorded.
func TestAttestationsEndpointPolicy(t *testing.T) {
	e := newProvEnv(t, releaseProvenance(t))
	e.reg.set("/lib", libPackument(t, e.reg.srv.URL, map[string]any{
		"1.0.0": listed(e.reg.srv.URL, "1.0.0"),
		"2.0.0": map[string]any{"url": e.reg.srv.URL + "/never/fetched.json"},
	}))
	e.reg.set("/-/npm/v1/attestations/lib@1.0.0", attestationsDoc(t, provBundle(t, attackerID, libTarballs["1.0.0"])))
	if code, body := e.get(t, "/-/npm/v1/attestations/lib@1.0.0"); code != http.StatusForbidden || !strings.Contains(string(body), "release-provenance") {
		t.Errorf("attestations of a refused version = %d: %s", code, body)
	}
	if len(e.touches.list()) != 0 {
		t.Errorf("a refused version was touched: %v", e.touches.list())
	}

	h := newHostedEnv(t, false)
	wantCode(t, "publish evil@1.0.1", h.publish(repoHosted, tokWriter, "evil", "1.0.1", "bad"), http.StatusCreated)
	h.storeBundle(t, coords("evil", "1.0.1"), sha512Digest([]byte("bad")), provBundle(t, releaseID, []byte("bad")), provenance.PredicateSLSAProvenanceV1)
	wantError(t, "attestations of a malicious version", h.get(repoHosted, "/-/npm/v1/attestations/evil@1.0.1", tokReader), http.StatusForbidden, "mal")
}

// TestGroupAttestationsClaimed: a hosted member that holds the version
// answers the group even without bundles (an empty list), so neither a
// later hosted member's nor a proxy's bundles are served for its bytes; a
// package no hosted member holds is answered by the proxy.
func TestGroupAttestationsClaimed(t *testing.T) {
	e := newGroupEnv(t)
	const tgz = "claimed tarball"
	wantCode(t, "publish to internal without a bundle", e.publish("internal", tokPublisher, "lib", "1.0.0", tgz), http.StatusCreated)
	// Other bytes under the same coordinates: attestations belong to the
	// bytes, so a bundle over internal's own tarball would rightly count.
	const other = "internal2 tarball"
	b, err := json.Marshal(provenancePublishDoc("lib", other, provBundle(t, releaseID, []byte(other))))
	if err != nil {
		t.Fatal(err)
	}
	wantCode(t, "publish to internal2 with a bundle", e.do(http.MethodPut, "internal2", "/lib", tokGroupAdmin, bytes.NewReader(b), "Content-Type", "application/json"), http.StatusCreated)
	e.proxy.reg.set("/lib", libPackument(t, e.proxy.reg.srv.URL, map[string]any{"1.0.0": listed(e.proxy.reg.srv.URL, "1.0.0")}))
	e.proxy.reg.set("/-/npm/v1/attestations/lib@1.0.0", attestationsDoc(t, provBundle(t, releaseID, libTarballs["1.0.0"])))
	rec := e.do(http.MethodGet, "all", "/-/npm/v1/attestations/lib@1.0.0", tokGroupReader, nil)
	wantCode(t, "group attestations of a version internal holds", rec, http.StatusOK)
	if as, err := parseAttestations(rec.Body); err != nil || len(as) != 0 {
		t.Errorf("group served %d attestations, %v; want internal's empty list", len(as), err)
	}
	rec = e.do(http.MethodGet, "ro", "/-/npm/v1/attestations/lib@1.0.0", tokGroupReader, nil)
	wantCode(t, "proxy-only group", rec, http.StatusOK)
	if as, err := parseAttestations(rec.Body); err != nil || len(as) != 1 {
		t.Errorf("proxy-only group served %d attestations, %v", len(as), err)
	}
	wantCode(t, "internal read directly", e.do(http.MethodGet, "internal", "/-/npm/v1/attestations/lib@1.0.0", tokPublisher, nil), http.StatusNotFound)
}

// TestHostedPublishClientGone: a client that goes away while its bundle is
// stored leaves a consistent state. The bundle is stored whatever the
// request's context, so the version, published or not, never lacks it,
// and the client's retry publishes.
func TestHostedPublishClientGone(t *testing.T) {
	e := newHostedEnv(t, false)
	const tgz = "gone tarball"
	doc := func() map[string]any { return provenancePublishDoc("lib", tgz, provBundle(t, releaseID, []byte(tgz))) }
	b, err := json.Marshal(doc())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.store.hook = map[string]func(){"PutAttestation": cancel}
	req := httptest.NewRequestWithContext(ctx, http.MethodPut, strings.TrimSuffix(format.MountPath("prov"), "/")+"/lib", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+tokWriter)
	req.Header.Set("Content-Type", "application/json")
	e.handlers["prov"].ServeHTTP(httptest.NewRecorder(), req)
	e.store.hook = nil

	rows, err := e.store.ListAttestations(t.Context(), coords("lib", "1.0.0"))
	if err != nil || len(rows) != 1 || rows[0].ArtifactDigest != sha512Digest([]byte(tgz)) {
		t.Fatalf("bundle after the client went away = %+v, %v", rows, err)
	}
	switch _, err := e.store.GetHostedVersion(t.Context(), "prov", "lib", "1.0.0"); {
	case err == nil:
		wantCode(t, "download of the version published as the client went", e.get("prov", "/lib/-/lib-1.0.0.tgz", tokReader), http.StatusOK)
	case !errors.Is(err, meta.ErrNotFound):
		t.Fatal(err)
	}
	wantCode(t, "retry", e.putJSON("prov", "/lib", tokWriter, doc()), http.StatusCreated)
	wantCode(t, "download after the retry", e.get("prov", "/lib/-/lib-1.0.0.tgz", tokReader), http.StatusOK)
}

// TestHostedRedeployBundleRace: with redeploy allowed, a publish whose
// bundle cannot be stored leaves the version another publish stored, and
// one racing another publish of the same version takes nothing of the
// other's: the version stored last is served with its own bundle.
func TestHostedRedeployBundleRace(t *testing.T) {
	e := newHostedEnv(t, false)
	const a, bTgz = "A tarball", "B tarball"
	wantCode(t, "publish B", e.publish(repoRedeploy, tokWriter, "lib", "1.0.0", bTgz), http.StatusCreated)
	e.store.fail["PutAttestation"] = fmt.Errorf("%w: full", meta.ErrInvalid)
	wantCode(t, "redeploy A whose bundle is refused", e.putJSON(repoRedeploy, "/lib", tokWriter,
		provenancePublishDoc("lib", a, provBundle(t, releaseID, []byte(a)))), http.StatusUnprocessableEntity)
	delete(e.store.fail, "PutAttestation")
	if body := e.get(repoRedeploy, "/lib/-/lib-1.0.0.tgz", tokReader).Body.String(); body != bTgz {
		t.Fatalf("after A's failed redeploy the tarball is %q, want B's", body)
	}

	// B republishes while A's bundle is being stored.
	e.store.hook = map[string]func(){"PutAttestation": func() {
		delete(e.store.hook, "PutAttestation")
		wantCode(t, "B republishes meanwhile", e.publish(repoRedeploy, tokWriter, "lib", "1.0.0", bTgz), http.StatusOK)
	}}
	wantCode(t, "redeploy A", e.putJSON(repoRedeploy, "/lib", tokWriter,
		provenancePublishDoc("lib", a, provBundle(t, releaseID, []byte(a)))), http.StatusOK)
	if body := e.get(repoRedeploy, "/lib/-/lib-1.0.0.tgz", tokReader).Body.String(); body != a {
		t.Fatalf("after the race the tarball is %q, want A's", body)
	}
	rec := e.get(repoRedeploy, "/-/npm/v1/attestations/lib@1.0.0", tokReader)
	wantCode(t, "attestations after the race", rec, http.StatusOK)
	if as, err := parseAttestations(rec.Body); err != nil || len(as) != 1 {
		t.Errorf("attestations after the race = %d, %v", len(as), err)
	}
}

// TestAttestationsFailures covers the failures between the steps: the
// store failing on the version, and upstream failing on the document
// after the packument was read.
func TestAttestationsFailures(t *testing.T) {
	e := newHostedEnv(t, false)
	const tgz = "failing tarball"
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, "lib", "1.0.0", tgz), http.StatusCreated)
	e.store.fail["GetHostedVersion"] = errors.New("store down")
	wantCode(t, "version lookup fails", e.get(repoHosted, "/-/npm/v1/attestations/lib@1.0.0", tokReader), http.StatusInternalServerError)
	delete(e.store.fail, "GetHostedVersion")

	p := newProvEnv(t)
	p.reg.set("/lib", libPackument(t, p.reg.srv.URL, map[string]any{"1.0.0": listed(p.reg.srv.URL, "1.0.0")}))
	if code, _ := p.get(t, "/lib"); code != http.StatusOK {
		t.Fatalf("packument = %d", code)
	}
	p.reg.setStatus(http.StatusInternalServerError)
	if code, body := p.get(t, "/-/npm/v1/attestations/lib@1.0.0"); code < 500 {
		t.Errorf("document fetch failing = %d: %s", code, body)
	}
	if _, err := p.source.Fetch(t.Context(), coord.Coordinates{Ecosystem: config.FormatNPM, Name: "lib", Version: "1.0.0"}, sha512Digest(libTarballs["1.0.0"])); err == nil {
		t.Error("Fetch with the document failing succeeded")
	}
	if code, body := p.get(t, "/-/npm/v1/attestations/lib@9.9.9"); code != http.StatusNotFound {
		t.Errorf("unknown version = %d: %s", code, body)
	}
}
