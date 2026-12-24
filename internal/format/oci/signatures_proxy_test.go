package oci

import (
	"encoding/json/v2"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// signedProxy mounts repoHub with rules judged on the evidence its
// upstream holds, wired as the server wires a proxy, and returns its
// touch log.
func (e *proxyEnv) signedProxy(rules ...config.Rule) *touches {
	e.t.Helper()
	_, tr, _ := testSigstore(e.t)
	cfg, err := config.Parse(strings.NewReader("version: 1\nfile_definitions_enabled: true\nauth: {anonymous_read: true}\nstorage:\n  blob: {type: fs, fs: {path: /data/blobs}}\nrepositories:\n  - {name: " +
		repoHub + ", format: oci, type: proxy, upstream: {url: \"" + e.reg.URL + "\"}}\n"))
	if err != nil {
		e.t.Fatal(err)
	}
	repo := cfg.Repositories[0]
	up, err := upstream.New(upstream.Options{Repo: repoHub, Config: repo.Upstream, Blobs: e.blobs, Meta: e.store, Now: e.clock.Now})
	if err != nil {
		e.t.Fatal(err)
	}
	rec := &provenance.Recorder{Store: e.store, Blobs: e.blobs, Roots: tr, Now: e.clock.Now}
	src, err := Format{}.AttestationSource(repo, format.Deps{Upstream: up, Provenance: rec})
	if err != nil {
		e.t.Fatal(err)
	}
	eng, err := policy.New(policy.Options{Repo: repoHub, Rules: rules, Store: e.store, Now: e.clock.Now,
		Facts: provenance.NewFacts(e.store, e.blobs, tr, src)})
	if err != nil {
		e.t.Fatal(err)
	}
	log := &touches{}
	base := e.proxies[repoHub]
	h, err := Format{}.NewHandler(repo, format.Deps{Upstream: up, Blobs: e.blobs, Policy: eng, Audit: base.deps.Audit,
		Metrics: base.deps.Metrics, Auth: base.deps.Auth, Access: log, Provenance: rec})
	if err != nil {
		e.t.Fatal(err)
	}
	e.proxies[repoHub] = h.(*ProxyHandler)
	e.handlers[repoHub] = TranslateErrors(base.deps.Auth.Middleware(repoHub, h))
	return log
}

// putEvidence stores an evidence manifest about subject in the fake
// registry under tag (by digest only if "") and returns its digest.
func (e *proxyEnv) putEvidence(name, tag, artifactType string, subject blob.Digest, layers ...evLayer) blob.Digest {
	body := evidenceBody(func(s string) blob.Digest { return mustDigest(e.t, e.reg.PutBlob([]byte(s))) }, artifactType, subject, layers...)
	return mustDigest(e.t, e.reg.PutManifest(name, tag, MediaTypeImageManifest, []byte(body)))
}

func mustDigest(t testing.TB, s string) blob.Digest {
	t.Helper()
	d, err := blob.ParseDigest(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// sigReferrers is the upstream's referrers index listing ds as signatures.
func sigReferrers(ds ...blob.Digest) []byte {
	var ms []map[string]any
	for _, d := range ds {
		ms = append(ms, map[string]any{"mediaType": MediaTypeImageManifest, "digest": d.String(), "size": 1,
			"artifactType": "application/vnd.dev.sigstore.bundle.v0.3+json"})
	}
	b, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": MediaTypeImageIndex, "manifests": ms})
	return b
}

// A signature rule on a proxy judges the upstream's evidence: referrers
// through the API, a legacy .sig tag, an index's signature for its
// children; a refused pull is not a use.
func TestProxySignatureRule(t *testing.T) {
	e := newProxyEnv(t)
	touched := e.signedProxy(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	_, _, k := testSigstore(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64", "linux/arm64")
	idx, amd := mustDigest(t, img.Index), mustDigest(t, img.Manifests[0])

	rec := e.get(repoHub, "acme/app/manifests/1.0")
	wantError(t, "unsigned", rec, http.StatusForbidden, CodeDenied)
	if !strings.Contains(rec.Body.String(), "no signature covers") || touched.has(repoHub+" "+coords("acme/app", idx).String()) {
		t.Errorf("refusal = %s, touched %v", rec.Body.String(), touched.seen)
	}
	wantError(t, "referrers of a refused subject", e.get(repoHub, "acme/app/referrers/"+idx.String()), http.StatusForbidden, CodeDenied)

	// The index signed through the referrers API.
	sig := e.putEvidence("acme/app", "", "application/vnd.dev.sigstore.bundle.v0.3+json", idx, bundleLayer(keyBundle(t, idx, cosignSignPredicate)))
	e.reg.SetReferrers("acme/app", idx.String(), sigReferrers(sig))
	e.clock.Advance(48 * time.Hour) // past the cached 404 of the referrers
	want(t, "signed index", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	want(t, "child of the signed index", e.get(repoHub, "acme/app/manifests/"+amd.String()), http.StatusOK)
	want(t, "referrers", e.get(repoHub, "acme/app/referrers/"+idx.String()), http.StatusOK)
	want(t, "the signature, judged by its subject", e.get(repoHub, "acme/app/manifests/"+sig.String()), http.StatusOK)
	// oras discover lists the referrers of the signature too; the
	// signature is judged by its subject, not as an unsigned image.
	e.reg.SetReferrers("acme/app", sig.String(), sigReferrers())
	want(t, "referrers of the signature", e.get(repoHub, "acme/app/referrers/"+sig.String()), http.StatusOK)

	// A legacy signature under the cosign tag, without a referrers API.
	other := e.reg.AddImage(t, "acme/other", "1.0", "linux/amd64")
	od := mustDigest(t, other.Index)
	wantError(t, "unsigned other", e.get(repoHub, "acme/other/manifests/1.0"), http.StatusForbidden, CodeDenied)
	e.clock.Advance(48 * time.Hour)
	e.putEvidence("acme/other", cosignTag(od, ".sig"), "", blob.Digest{},
		cosignLayer(k.CosignSign(fakesigstore.SimpleSigning("r/acme/other", od.String()))))
	want(t, "legacy-signed", e.get(repoHub, "acme/other/manifests/"+od.String()), http.StatusOK)
	want(t, "legacy signature by tag", e.get(repoHub, "acme/other/manifests/"+cosignTag(od, ".sig")), http.StatusOK)
	if !touched.has(repoHub + " " + coords("acme/other", od).String()) {
		t.Errorf("served pull not touched: %v", touched.seen)
	}

	// Referrers of a subject the upstream lacks.
	wantError(t, "referrers of a missing subject", e.get(repoHub, "acme/app/referrers/"+blob.Sum([]byte("none")).String()), http.StatusNotFound, CodeManifestUnknown)
}

// The proxy records genuine keyless signatures its upstream holds, once,
// so a rule still sees them if the upstream forgets them.
func TestProxyRecordsUpstreamSignatures(t *testing.T) {
	e := newProxyEnv(t)
	e.signedProxy(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	fs, _, _ := testSigstore(t)
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	d := mustDigest(t, img.Index)
	keyless, err := fs.Attest(releaseID, fakesigstore.Statement(cosignSignPredicate, nil, manifestSubject(d)), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	sig := e.putEvidence("acme/app", "", "application/vnd.dev.sigstore.bundle.v0.3+json", d, bundleLayer(string(keyless)), bundleLayer("not a bundle"))
	e.reg.SetReferrers("acme/app", d.String(), sigReferrers(sig))
	for range 2 {
		// The rule trusts releaseID as a keyless identity.
		want(t, "keyless-signed", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
		e.clock.Advance(48 * time.Hour)
	}
	rows, err := e.store.ListAttestations(t.Context(), coords("acme/app", d))
	if err != nil || len(rows) != 1 || rows[0].Source != provenance.SourceUpstream {
		t.Fatalf("recorded %+v, %v", rows, err)
	}
}

// Through a proxy too, an upstream image whose layers are labelled as
// signatures but are not does not inherit its subject's verdict; and an
// upstream whose referrers listing is not an index cannot say what
// evidence exists, which a fail-closed rule refuses.
func TestProxyDisguisedEvidence(t *testing.T) {
	e := newProxyEnv(t)
	e.signedProxy(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	idx := mustDigest(t, img.Index)
	sig := e.putEvidence("acme/app", "", "application/vnd.dev.sigstore.bundle.v0.3+json", idx, bundleLayer(keyBundle(t, idx, cosignSignPredicate)))
	disguised := e.putEvidence("acme/app", "", "", idx, evLayer{mediaType: sigstore.DSSEEnvelopeMediaType, data: "#!/bin/sh\nrm -rf /\n"})
	e.reg.SetReferrers("acme/app", idx.String(), sigReferrers(sig, disguised))
	want(t, "signed image", e.get(repoHub, "acme/app/manifests/1.0"), http.StatusOK)
	want(t, "its signature", e.get(repoHub, "acme/app/manifests/"+sig.String()), http.StatusOK)
	wantError(t, "disguised image", e.get(repoHub, "acme/app/manifests/"+disguised.String()), http.StatusForbidden, CodeDenied)

	other := e.reg.AddImage(t, "acme/other", "1.0", "linux/amd64")
	e.reg.SetReferrers("acme/other", other.Index, []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"x","digest":"sha256:`+strings.Repeat("0", 64)+`","size":1},"layers":[]}`))
	rec := e.get(repoHub, "acme/other/manifests/1.0")
	wantError(t, "referrers not an index", rec, http.StatusForbidden, CodeDenied)
	if !strings.Contains(rec.Body.String(), "could not decide, denied (fail-closed)") || !strings.Contains(rec.Body.String(), "are not an index") {
		t.Errorf("refusal = %s", rec.Body.String())
	}
}
