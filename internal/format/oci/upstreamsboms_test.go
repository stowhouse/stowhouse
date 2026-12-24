package oci

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// held is a format.Background that runs what it is given when told to.
type held struct {
	full bool
	fns  []func(context.Context)
}

func (b *held) Go(fn func(context.Context)) bool {
	if b.full {
		return false
	}
	b.fns = append(b.fns, fn)
	return true
}

// run runs what waits and returns how much that was.
func (b *held) run(ctx context.Context) int {
	fns := b.fns
	b.fns = nil
	for _, fn := range fns {
		fn(ctx)
	}
	return len(fns)
}

// brokenSBOMs fails to store while err is set.
type brokenSBOMs struct {
	meta.SBOMs
	err error
}

func (b *brokenSBOMs) PutSBOM(ctx context.Context, s meta.SBOM, cs []meta.SBOMComponent) (meta.SBOM, bool, error) {
	if b.err != nil {
		return meta.SBOM{}, false, b.err
	}
	return b.SBOMs.PutSBOM(ctx, s, cs)
}

// lookUps makes proxy repo look for the SBOMs of what it serves.
func (e *proxyEnv) lookUps(repo string) (*held, *brokenSBOMs) {
	h := e.proxies[repo]
	bg, st := &held{}, &brokenSBOMs{SBOMs: e.store}
	h.deps.Background, h.deps.UpstreamSBOMs = bg, sbom.NewAttacher(sbom.NewIngester(st, e.blobs, e.clock.Now), nil)
	h.lookups, h.now = &sbomLookups{seen: map[string]sbomLookup{}}, e.clock.Now
	return bg, st
}

// spdxFor is BuildKit's layer with an SPDX document about manifest d.
func spdxFor(t testing.TB, d string) fakeupstream.OCIStatement {
	return fakeupstream.OCIStatement{PredicateType: sbom.PredicateSPDX,
		Statement: fakesigstore.Statement(sbom.PredicateSPDX, predicate(t, "syft-spdx.json"), manifestSubject(mustDigest(t, d)))}
}

// sbomRows are the SBOMs of manifest d of acme/app.
func (e *proxyEnv) sbomRows(d string) []meta.SBOM {
	e.t.Helper()
	dg := mustDigest(e.t, d)
	rows, err := e.store.ListSBOMs(e.t.Context(), meta.SBOMFilter{Coordinates: coords("acme/app", dg), ArtifactDigest: dg})
	if err != nil {
		e.t.Fatal(err)
	}
	return rows
}

// wantLookup fails unless one look-up ended with result.
func (e *proxyEnv) wantLookup(result string) {
	e.t.Helper()
	line := fmt.Sprintf(`stowhouse_upstream_sbom_lookups_total{repo="hub",result=%q} 1`, result)
	if !strings.Contains(e.metrics(), line+"\n") {
		e.t.Errorf("no %s in\n%s", line, grepLines(e.metrics(), "sbom_lookups"))
	}
}

func grepLines(s, sub string) string {
	var out []string
	for l := range strings.Lines(s) {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "")
}

// A pull through the index queues one look-up, which costs a GET of the
// attestation manifest and one of the SBOM, and no other pull repeats it.
func TestProxyUpstreamSBOM(t *testing.T) {
	e := newProxyEnv(t)
	img := e.reg.AddImage(t, "acme/app", "base", "linux/amd64", "linux/arm64")
	amd, arm := img.Manifests[0], img.Manifests[1]
	slsa := fakeupstream.OCIStatement{PredicateType: fakesigstore.SLSAProvenanceV1, Statement: fakesigstore.Statement(fakesigstore.SLSAProvenanceV1, nil, manifestSubject(mustDigest(t, amd)))}
	doc := spdxFor(t, amd)
	_, att := e.reg.Attest(t, "acme/app", "1.0", img, amd, slsa, doc)

	// Without the setting nothing is looked for.
	want(t, "index", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	want(t, "platform", e.get(repoHub, "acme/app/manifests/"+amd), http.StatusOK)
	bg, _ := e.lookUps(repoHub)
	if n := e.upstreamRequests("GET /v2/acme/app/manifests/" + att); n != 0 {
		t.Fatalf("%d requests for the attestation of a repository that does not look", n)
	}

	want(t, "index", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	if len(bg.fns) != 0 {
		t.Error("an index was looked at")
	}
	want(t, "platform", e.get(repoHub, "acme/app/manifests/"+amd), http.StatusOK)
	want(t, "platform again", e.get(repoHub, "acme/app/manifests/"+amd), http.StatusOK)
	before := len(e.reg.Requests())
	if n := bg.run(t.Context()); n != 1 {
		t.Fatalf("%d look-ups for two pulls, want 1", n)
	}
	rows := e.sbomRows(amd)
	if len(rows) != 1 || rows[0].Source != meta.SBOMSourceUpstream || rows[0].CreatedBy != "upstream" || rows[0].Trusted() || rows[0].Components == 0 {
		t.Fatalf("SBOMs = %+v", rows)
	}
	var got []string
	for _, r := range e.reg.Requests()[before:] {
		if !strings.HasPrefix(r, "GET /cdn/") && !strings.HasPrefix(r, "GET /token") {
			got = append(got, r)
		}
	}
	if len(got) != 2 || !strings.HasSuffix(got[0], "/manifests/"+att) || !strings.HasSuffix(got[1], "/blobs/"+blob.Sum(doc.Statement).String()) {
		t.Errorf("requests = %q", got)
	}
	e.wantLookup(lookupIndexed)
	// The attestation manifest was not seen as an image.
	if _, err := e.proxies[repoHub].up.Indexed(t.Context(), manifestKey("acme/app", mustDigest(t, att))); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the attestation manifest is in the artifact index: %v", err)
	}

	// The other platform has none, which costs nothing to find out.
	want(t, "other platform", e.get(repoHub, "acme/app/manifests/"+arm), http.StatusOK)
	before = len(e.reg.Requests())
	bg.run(t.Context())
	e.wantLookup(lookupNone)
	// A day later, or in another process, the stored SBOM settles it.
	e.clock.Advance(lookupTTL + time.Second)
	want(t, "platform a day later", e.get(repoHub, "acme/app/manifests/"+amd), http.StatusOK)
	bg.run(t.Context())
	e.wantLookup(lookupPresent)
	if n := len(e.reg.Requests()) - before; n != 0 {
		t.Errorf("%d requests, want none:\n%q", n, e.reg.Requests()[before:])
	}
}

// What is not an SBOM of the image is not indexed; the upstream's answer is
// taken once.
func TestProxyUpstreamSBOMRefused(t *testing.T) {
	statement := func(pt, d, doc string) fakeupstream.OCIStatement {
		return fakeupstream.OCIStatement{PredicateType: pt, Statement: fakesigstore.Statement(sbom.PredicateSPDX, []byte(doc), manifestSubject(mustDigest(t, d)))}
	}
	for name, tt := range map[string]func(e *proxyEnv, img fakeupstream.OCIImage){
		"about another manifest": func(e *proxyEnv, img fakeupstream.OCIImage) {
			e.reg.Attest(t, "acme/app", "1.0", img, img.Manifests[0], spdxFor(t, img.Manifests[1]))
		},
		"listed for another manifest": func(e *proxyEnv, img fakeupstream.OCIImage) {
			e.reg.Attest(t, "acme/app", "1.0", img, img.Manifests[1], spdxFor(t, img.Manifests[0]))
		},
		"no SBOM": func(e *proxyEnv, img fakeupstream.OCIImage) {
			e.reg.Attest(t, "acme/app", "1.0", img, img.Manifests[0], statement(sbom.PredicateSPDX, img.Manifests[0], `{"spdxVersion":3}`))
		},
		"not a statement": func(e *proxyEnv, img fakeupstream.OCIImage) {
			e.reg.Attest(t, "acme/app", "1.0", img, img.Manifests[0], fakeupstream.OCIStatement{PredicateType: sbom.PredicateSPDX, Statement: []byte("{")})
		},
		"another manifest than named": func(e *proxyEnv, img fakeupstream.OCIImage) {
			_, att := e.reg.Attest(t, "acme/app", "1.0", img, img.Manifests[0], spdxFor(t, img.Manifests[0]))
			e.reg.Tamper(att, []byte(`{"schemaVersion":2}`))
		},
		"another blob than named": func(e *proxyEnv, img fakeupstream.OCIImage) {
			s := spdxFor(t, img.Manifests[0])
			e.reg.Attest(t, "acme/app", "1.0", img, img.Manifests[0], s)
			e.reg.Tamper(blob.Sum(s.Statement).String(), []byte("other"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newProxyEnv(t)
			bg, _ := e.lookUps(repoHub)
			img := e.reg.AddImage(t, "acme/app", "base", "linux/amd64", "linux/arm64")
			tt(e, img)
			want(t, "index", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
			for range 2 {
				want(t, "platform", e.get(repoHub, "acme/app/manifests/"+img.Manifests[0]), http.StatusOK)
				e.clock.Advance(time.Hour)
			}
			if n := bg.run(t.Context()); n != 1 {
				t.Errorf("%d look-ups", n)
			}
			want(t, "platform", e.get(repoHub, "acme/app/manifests/"+img.Manifests[0]), http.StatusOK)
			if len(bg.fns) != 0 {
				t.Error("looked at again")
			}
			if rows := e.sbomRows(img.Manifests[0]); len(rows) != 0 {
				t.Errorf("SBOMs = %+v", rows)
			}
			e.wantLookup(lookupNone)
		})
	}
}

// sbomStatements reads no layer that says it is something else, none that is
// no statement, and no more than a version may have.
func TestSBOMStatements(t *testing.T) {
	layer := func(mediaType, annotations string) string {
		return fmt.Sprintf(`{"mediaType":%q,"digest":"sha256:%s","size":2%s}`, mediaType, strings.Repeat("a", 64), annotations)
	}
	body := func(layers ...string) []byte {
		return fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"config":%s,"layers":[%s]}`, MediaTypeImageManifest, layer("x/y", ""), strings.Join(layers, ","))
	}
	spdx := layer(mediaTypeInToto, `,"annotations":{"in-toto.io/predicate-type":"https://spdx.dev/Document"}`)
	for name, tt := range map[string]struct {
		body []byte
		want int
	}{
		"spdx":             {body(spdx), 1},
		"unnamed":          {body(layer(mediaTypeInToto, "")), 1},
		"provenance":       {body(layer(mediaTypeInToto, `,"annotations":{"in-toto.io/predicate-type":"https://slsa.dev/provenance/v1"}`)), 0},
		"a filesystem":     {body(layer("application/vnd.oci.image.layer.v1.tar", "")), 0},
		"many":             {body(spdx, spdx, spdx, spdx, spdx, spdx), meta.MaxUpstreamSBOMsPerVersion},
		"past the first 8": {body(append(slicesRepeat(layer("x/y", ""), maxEvidenceLayers), spdx)...), 0},
		"not a manifest":   {[]byte("{"), 0},
	} {
		if got := len(sbomStatements(tt.body)); got != tt.want {
			t.Errorf("%s: %d layers, want %d", name, got, tt.want)
		}
	}
}

func slicesRepeat(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}

// An outage of the upstream is met by a few look-ups, further and further
// apart, none of which counts against it, and never by a failed pull.
func TestProxyUpstreamSBOMOutage(t *testing.T) {
	e := newProxyEnv(t)
	bg, _ := e.lookUps(repoHub)
	img := e.reg.AddImage(t, "acme/app", "base", "linux/amd64", "linux/arm64")
	amd := img.Manifests[0]
	e.reg.Attest(t, "acme/app", "1.0", img, amd, spdxFor(t, amd))
	e.reg.Attest(t, "acme/app", "arm", img, img.Manifests[1], spdxFor(t, img.Manifests[1]))
	want(t, "index", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	for _, m := range img.Manifests {
		want(t, "platform", e.get(repoHub, "acme/app/manifests/"+m), http.StatusOK)
	}
	h := e.proxies[repoHub]
	e.reg.Down(http.StatusTooManyRequests, "3600")
	before := len(e.reg.Requests())
	bg.run(t.Context())
	if n := len(e.reg.Requests()) - before; n != 1 {
		t.Errorf("%d requests, want 1: the failure pauses the rest", n)
	}
	if s := h.up.BreakerState(); s != upstream.BreakerClosed {
		t.Errorf("a look-up left the breaker %s", s)
	}
	want(t, "cached platform", e.get(repoHub, "acme/app/manifests/"+amd), http.StatusOK)
	if len(bg.fns) != 0 {
		t.Error("looked at again at once")
	}
	total := 1
	for range 24 * 60 {
		e.clock.Advance(time.Minute)
		want(t, "cached platform", e.get(repoHub, "acme/app/manifests/"+amd), http.StatusOK)
		total += bg.run(t.Context())
	}
	if total != maxLookupAttempts {
		t.Errorf("%d attempts in a day, want %d", total, maxLookupAttempts)
	}
	e.reg.Down(0, "")
	e.clock.Advance(lookupTTL)
	want(t, "cached platform", e.get(repoHub, "acme/app/manifests/"+amd), http.StatusOK)
	bg.run(t.Context())
	if len(e.sbomRows(amd)) != 1 {
		t.Error("not indexed once the upstream was back")
	}
}

// With the breaker open nothing is asked, and the look-up is not the probe.
func TestProxyUpstreamSBOMBreakerOpen(t *testing.T) {
	e := newProxyEnv(t)
	bg, _ := e.lookUps(repoHub)
	img := e.reg.AddImage(t, "acme/app", "base", "linux/amd64")
	amd := img.Manifests[0]
	e.reg.Attest(t, "acme/app", "1.0", img, amd, spdxFor(t, amd))
	want(t, "index", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	want(t, "platform", e.get(repoHub, "acme/app/manifests/"+amd), http.StatusOK)
	e.reg.Down(http.StatusServiceUnavailable, "60")
	_ = e.get(repoHub, "acme/gone/manifests/1.0")
	h := e.proxies[repoHub]
	if h.up.BreakerState() != upstream.BreakerOpen {
		t.Fatal("the breaker is not open")
	}
	e.reg.Down(0, "")
	e.clock.Advance(time.Hour) // The next request would be the probe.
	before := len(e.reg.Requests())
	bg.run(t.Context())
	if n := len(e.reg.Requests()) - before; n != 0 || h.up.BreakerState() != upstream.BreakerOpen {
		t.Errorf("%d requests, breaker %s", n, h.up.BreakerState())
	}
	want(t, "a pull closes it", e.get(repoHub, "acme/app/manifests/base"), http.StatusOK)
	e.clock.Advance(lookupHold)
	want(t, "platform", e.get(repoHub, "acme/app/manifests/"+amd), http.StatusOK)
	bg.run(t.Context())
	if len(e.sbomRows(amd)) != 1 {
		t.Error("not indexed")
	}
}

// A full queue, a store that fails and a server that closes leave the look-up
// to a later pull; the manifest is served all the same.
func TestProxyUpstreamSBOMLater(t *testing.T) {
	e := newProxyEnv(t)
	bg, st := e.lookUps(repoHub)
	img := e.reg.AddImage(t, "acme/app", "base", "linux/amd64")
	amd := img.Manifests[0]
	e.reg.Attest(t, "acme/app", "1.0", img, amd, spdxFor(t, amd))
	want(t, "platform before any index", e.get(repoHub, "acme/app/manifests/"+amd), http.StatusOK)
	bg.run(t.Context())
	e.wantLookup(lookupNone)
	e.clock.Advance(lookupHold)
	want(t, "index", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)

	pull := func() { want(t, "platform", e.get(repoHub, "acme/app/manifests/"+amd), http.StatusOK) }
	bg.full = true
	pull()
	e.wantLookup(lookupDropped)
	bg.full = false
	pull()
	closed, cancel := context.WithCancel(t.Context())
	cancel()
	if n := bg.run(closed); n != 1 {
		t.Fatalf("%d look-ups after a dropped one", n)
	}
	st.err = errors.New("no database")
	pull()
	if n := bg.run(t.Context()); n != 1 {
		t.Fatalf("%d look-ups after a closed server", n)
	}
	e.wantLookup(lookupFailed)
	st.err = nil
	pull()
	if len(bg.fns) != 0 {
		t.Error("tried again at once")
	}
	e.clock.Advance(lookupRetry)
	pull()
	bg.run(t.Context())
	if len(e.sbomRows(amd)) != 1 {
		t.Error("not indexed at the retry")
	}
}

// An SBOM that somebody here answers for is not joined by the upstream's.
func TestProxyUpstreamSBOMPrecedence(t *testing.T) {
	e := newProxyEnv(t)
	bg, st := e.lookUps(repoHub)
	img := e.reg.AddImage(t, "acme/app", "base", "linux/amd64")
	amd := mustDigest(t, img.Manifests[0])
	e.reg.Attest(t, "acme/app", "1.0", img, amd.String(), spdxFor(t, amd.String()))
	if _, _, err := sbom.NewIngester(st, e.blobs, e.clock.Now).Ingest(t.Context(), sbom.Subject{Coordinates: coords("acme/app", amd), ArtifactDigest: amd,
		Source: meta.SBOMSourceUpload, Actor: "ci"}, meta.SBOMFormatCycloneDX, strings.NewReader(sbomFixture(t, "syft-cyclonedx.json"))); err != nil {
		t.Fatal(err)
	}
	want(t, "index", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	want(t, "platform", e.get(repoHub, "acme/app/manifests/"+amd.String()), http.StatusOK)
	before := len(e.reg.Requests())
	bg.run(t.Context())
	if rows := e.sbomRows(amd.String()); len(rows) != 1 || rows[0].CreatedBy != "ci" || len(e.reg.Requests()) != before {
		t.Errorf("SBOMs = %+v, requests %q", rows, e.reg.Requests()[before:])
	}
	e.wantLookup(lookupPresent)
}

// An upstream cannot let a manifest come of age by listing it as an
// attestation: reading it for an SBOM is not seeing it (TestProxyDecoyIndex).
func TestProxyUpstreamSBOMDecoy(t *testing.T) {
	e := newProxyEnv(t)
	bg, _ := e.lookUps(repoAge)
	img := e.reg.AddImage(t, "acme/app", "base", "linux/amd64")
	amd := img.Manifests[0]
	_, evil := e.reg.Attest(t, "acme/app", "1.0", img, amd, spdxFor(t, amd))
	wantError(t, "young index", e.get(repoAge, "acme/app/manifests/1.0"), http.StatusForbidden, CodeDenied)
	if len(bg.fns) != 0 {
		t.Error("a refused manifest was looked at")
	}
	e.clock.Advance(8 * 24 * time.Hour)
	want(t, "index", e.get(repoAge, "acme/app/manifests/1.0"), http.StatusOK)
	want(t, "platform", e.get(repoAge, "acme/app/manifests/"+amd), http.StatusOK)
	bg.run(t.Context())
	if len(e.sbomRows(amd)) != 1 {
		t.Fatal("not indexed")
	}
	e.clock.Advance(8 * 24 * time.Hour)
	e.reg.PutManifest("acme/app", "latest", MediaTypeImageManifest, e.reg.Manifest(t, "acme/app", evil))
	wantError(t, "a tag moved to the attestation", e.get(repoAge, "acme/app/manifests/latest"), http.StatusForbidden, CodeDenied)
}

// The images remembered are bounded, and one being looked at is not forgotten.
func TestSBOMLookupsBounded(t *testing.T) {
	now := time.Now()
	l := &sbomLookups{seen: map[string]sbomLookup{}}
	for i := range maxLookups {
		if !l.start(fmt.Sprint(i), now) {
			t.Fatal("refused before it was full")
		}
	}
	if l.start("one more", now) || len(l.seen) != maxLookups {
		t.Error("room was made for one more while all are running")
	}
	l.end("7", now, nil)
	if !l.start("one more", now) || len(l.seen) != maxLookups {
		t.Error("no room was made")
	}
	if l.start("8", now) {
		t.Error("started twice")
	}
}

// Only a proxy that is told to looks, and an offline one has nothing to ask.
func TestProxyUpstreamSBOMSetting(t *testing.T) {
	e := newProxyEnv(t)
	deps := e.proxies[repoHub].deps
	deps.Background, deps.UpstreamSBOMs = &held{}, sbom.NewAttacher(sbom.NewIngester(e.store, e.blobs, nil), nil)
	for name, tt := range map[string]struct {
		oci     *config.OCISettings
		offline bool
		want    bool
	}{
		"default": {}, "off": {oci: &config.OCISettings{}},
		"on":      {oci: &config.OCISettings{IndexUpstreamSBOMs: true}, want: true},
		"offline": {oci: &config.OCISettings{IndexUpstreamSBOMs: true}, offline: true},
	} {
		h, err := NewProxy(config.Repository{Name: repoHub, Format: config.FormatOCI, Type: config.TypeProxy, OCI: tt.oci,
			Upstream: config.Upstream{URL: e.reg.URL, Offline: tt.offline}}, deps)
		if err != nil {
			t.Fatal(err)
		}
		if got := h.lookups != nil; got != tt.want {
			t.Errorf("%s: looks = %v", name, got)
		}
	}
}
