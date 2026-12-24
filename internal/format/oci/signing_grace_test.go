package oci

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// signAt is sign on a clock the test moves, shared by the handler and
// the rules, with a decision cache: what a waived refusal must stay out
// of.
func (e *env) signAt(rules ...config.Rule) *fakeClock {
	e.t.Helper()
	repo := repoImages
	clk := &fakeClock{t: time.Now()}
	_, tr, _ := testSigstore(e.t)
	r, _ := e.cfg.Repository(repo)
	rec := &provenance.Recorder{Store: e.store, Blobs: e.blobs, Roots: tr}
	src, err := Format{}.HostedAttestationSource(r, format.Deps{OCI: e.store, Blobs: e.blobs, Provenance: rec})
	if err != nil {
		e.t.Fatal(err)
	}
	eng, err := policy.New(policy.Options{Repo: repo, Rules: rules, Store: e.store, DecisionCacheTTL: time.Hour, Now: clk.Now,
		Facts: provenance.NewFacts(e.store, e.blobs, tr, src)})
	if err != nil {
		e.t.Fatal(err)
	}
	deps := e.deps
	deps.Policy, deps.Provenance = eng, rec
	h, err := Format{}.NewHostedHandler(r, deps)
	if err != nil {
		e.t.Fatal(err)
	}
	h.(*Handler).now = clk.Now
	e.handlers[repo] = TranslateErrors(deps.Auth.WritableMiddleware(repo, h))
	return clk
}

// cosign sign and oras copy -r read a manifest back before they push its
// signature. With signing_grace the principal that pushed a manifest may:
// it reads the manifest (by digest and by tag) and lists its referrers
// while the grace lasts. Every other principal is refused as before, the
// anonymous one and one that pushes the same bytes again included, and so
// is the pusher once the grace is over. A signature pushed in the window
// opens the image to everyone.
func TestHostedSigningGrace(t *testing.T) {
	e := newEnv(t, true)
	clk := e.signAt(keyRule(t, provenance.RuleSignature, "fail-closed", "  signing_grace: 10m\n"))
	const name = "acme/app"
	img, body := e.pushImageHTTP(repoImages, name, "1.0", tokWriter, "layer")
	byDigest, byTag, refs := name+"/manifests/"+img.String(), name+"/manifests/1.0", name+"/referrers/"+img.String()

	refused := func(what, token string) {
		t.Helper()
		for _, path := range []string{byDigest, byTag, refs} {
			rec := e.get(repoImages, path, token)
			wantError(t, what+": "+path, rec, http.StatusForbidden, CodeDenied)
			if !strings.Contains(rec.Body.String(), "no signature covers") {
				t.Errorf("%s: refusal = %s", what, rec.Body.String())
			}
		}
	}
	served := func(what, token string) {
		t.Helper()
		for _, path := range []string{byDigest, byTag, refs} {
			want(t, what+": "+path, e.get(repoImages, path, token), http.StatusOK)
		}
		want(t, what+": HEAD", e.do(http.MethodHead, repoImages, byDigest, token), http.StatusOK)
	}
	served("the pusher in the window", tokWriter)
	// The pusher's reads left nothing in the decision cache for others.
	refused("a reader in the window", tokReader)
	refused("another writer in the window", tokAdmin)
	refused("anonymous in the window", "")
	// The same bytes pushed again by another principal store nothing: the
	// manifest stays the first pusher's, and its window is not renewed.
	clk.Advance(9 * time.Minute)
	want(t, "push again", e.pushManifest(repoImages, name, img.String(), tokAdmin, MediaTypeImageManifest, body), http.StatusCreated)
	refused("the second pusher", tokAdmin)
	want(t, "the first pusher again", e.pushManifest(repoImages, name, img.String(), tokWriter, MediaTypeImageManifest, body), http.StatusCreated)
	served("the pusher late in the window", tokWriter)
	if !strings.Contains(e.audit.String(), "signing grace: the principal that pushed it may read it until") {
		t.Errorf("the audit log does not say the pull was served under the grace:\n%s", e.audit.String())
	}
	clk.Advance(time.Minute)
	refused("the pusher after the window", tokWriter)
	refused("a reader after the window", tokReader)

	// Signed inside its window, an image is served to everyone.
	signed, _ := e.pushImageHTTP(repoImages, name, "2.0", tokWriter, "signed layer")
	want(t, "the pusher reads before signing", e.get(repoImages, name+"/manifests/"+signed.String(), tokWriter), http.StatusOK)
	e.pushEvidence(name, "", "application/vnd.dev.sigstore.bundle.v0.3+json", signed, bundleLayer(keyBundle(t, signed, cosignSignPredicate)))
	want(t, "a reader once signed", e.get(repoImages, name+"/manifests/"+signed.String(), tokReader), http.StatusOK)
	clk.Advance(time.Hour)
	want(t, "a reader after the window", e.get(repoImages, name+"/manifests/"+signed.String(), tokReader), http.StatusOK)
}

// Without signing_grace the pusher is refused like anyone, as before.
func TestHostedNoSigningGrace(t *testing.T) {
	e := newEnv(t, false)
	e.signAt(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	img, _ := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokWriter, "layer")
	wantError(t, "the pusher", e.get(repoImages, "acme/app/manifests/"+img.String(), tokWriter), http.StatusForbidden, CodeDenied)
}

// The grace waives missing evidence under the rule that sets it and
// nothing else: a second rule without it still refuses, evidence that
// cannot be read still refuses, and evidence of the image is read on the
// image's terms (a signature by a key the rule does not trust, pushed by
// someone else, is served to the image's pusher while the image is).
func TestHostedSigningGraceLimits(t *testing.T) {
	const name = "acme/app"
	grace := "  signing_grace: 10m\n"
	t.Run("another rule", func(t *testing.T) {
		e := newEnv(t, false)
		e.signAt(keyRule(t, provenance.RuleSignature, "fail-closed", grace), keyRule(t, provenance.RuleProvenance, "fail-closed", ""))
		img, _ := e.pushImageHTTP(repoImages, name, "1.0", tokWriter, "layer")
		rec := e.get(repoImages, name+"/manifests/"+img.String(), tokWriter)
		wantError(t, "the pusher", rec, http.StatusForbidden, CodeDenied)
		if !strings.Contains(rec.Body.String(), "policy rule provenance") {
			t.Errorf("refusal = %s", rec.Body.String())
		}
	})
	t.Run("sign then attest", func(t *testing.T) {
		// Both rules give the grace: after cosign sign the provenance rule
		// reads a signature it does not count, and cosign attest must
		// still read the manifest.
		e := newEnv(t, false)
		e.signAt(keyRule(t, provenance.RuleSignature, "fail-closed", grace), keyRule(t, provenance.RuleProvenance, "fail-closed", grace))
		img, _ := e.pushImageHTTP(repoImages, name, "1.0", tokWriter, "layer")
		ref := name + "/manifests/" + img.String()
		want(t, "before signing", e.get(repoImages, ref, tokWriter), http.StatusOK)
		e.pushEvidence(name, "", "application/vnd.dev.sigstore.bundle.v0.3+json", img, bundleLayer(keyBundle(t, img, cosignSignPredicate)))
		want(t, "signed, not attested: the pusher", e.get(repoImages, ref, tokWriter), http.StatusOK)
		wantError(t, "signed, not attested: a reader", e.get(repoImages, ref, tokReader), http.StatusForbidden, CodeDenied)
		e.pushEvidence(name, "", "application/vnd.dev.sigstore.bundle.v0.3+json", img, bundleLayer(keyBundle(t, img, provenance.PredicateSLSAProvenanceV1)))
		want(t, "signed and attested: a reader", e.get(repoImages, ref, tokReader), http.StatusOK)
	})
	t.Run("unreadable evidence", func(t *testing.T) {
		e := newEnv(t, false)
		e.signAt(keyRule(t, provenance.RuleSignature, "fail-open", grace))
		img, _ := e.pushImageHTTP(repoImages, name, "1.0", tokWriter, "layer")
		b := keyBundle(t, img, cosignSignPredicate)
		e.pushEvidence(name, "", "application/vnd.dev.sigstore.bundle.v0.3+json", img, bundleLayer(b))
		if err := e.blobs.Delete(t.Context(), blob.Sum([]byte(b))); err != nil {
			t.Fatal(err)
		}
		rec := e.get(repoImages, name+"/manifests/"+img.String(), tokWriter)
		wantError(t, "the pusher", rec, http.StatusForbidden, CodeDenied)
		if !strings.Contains(rec.Body.String(), "could not be read") {
			t.Errorf("refusal = %s", rec.Body.String())
		}
	})
	t.Run("evidence follows its image", func(t *testing.T) {
		e := newEnv(t, false)
		e.signAt(keyRule(t, provenance.RuleSignature, "fail-closed", grace))
		img, _ := e.pushImageHTTP(repoImages, name, "1.0", tokWriter, "layer")
		otherKey, err := fakesigstore.NewKey()
		if err != nil {
			t.Fatal(err)
		}
		foreign, err := otherKey.Attest(fakesigstore.Statement(cosignSignPredicate, nil, manifestSubject(img)), fakesigstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		// pushEvidence pushes as admin.
		sig := e.pushEvidence(name, "", "application/vnd.dev.sigstore.bundle.v0.3+json", img, bundleLayer(string(foreign)))
		want(t, "the image's pusher reads its signature", e.get(repoImages, name+"/manifests/"+sig.String(), tokWriter), http.StatusOK)
		wantError(t, "the signature's pusher", e.get(repoImages, name+"/manifests/"+sig.String(), tokAdmin), http.StatusForbidden, CodeDenied)
		wantError(t, "a reader", e.get(repoImages, name+"/manifests/"+sig.String(), tokReader), http.StatusForbidden, CodeDenied)
	})
}
