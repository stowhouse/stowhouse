package oci

import (
	stdjson "encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/provenance"
)

// v1View is rawManifest as encoding/json v1, and so most container
// clients, decode body.
func v1View(t testing.TB, body []byte) rawManifest {
	t.Helper()
	var raw rawManifest
	if err := stdjson.Unmarshal(body, &raw); err != nil {
		t.Fatalf("encoding/json v1 does not decode %q: %v", body, err)
	}
	return raw
}

// A known member in another spelling is refused wherever a client may
// read it, whether or not the exact one is there too, and encoding/json v1
// does take it for the known one.
func TestParseManifestSpelling(t *testing.T) {
	evil := blob.Sum([]byte("evil"))
	img := func(cfg, layer, extra string) string {
		return `{"schemaVersion":2,"config":{"mediaType":"c","digest":"` + dCfg.String() + `","size":7` + cfg + `},"layers":[` +
			desc("l", dL1) + `,{"mediaType":"l","digest":"` + dL2.String() + `","size":7` + layer + `}]` + extra + `}`
	}
	idx := func(child string) string {
		return `{"schemaVersion":2,"manifests":[{"mediaType":"m","digest":"` + dChild.String() + `","size":7` + child + `}]}`
	}
	dig := `":"` + evil.String() + `"`
	for name, tc := range map[string]struct {
		ct, body string
		// changes says that v1 decodes another manifest than the exact
		// names spell (in the members rawManifest has).
		changes bool
	}{
		"Config":               {MediaTypeImageManifest, img("", "", `,"Config":`+desc("c", evil)), true},
		"LAYERS":               {MediaTypeImageManifest, img("", "", `,"LAYERS":[`+desc("l", evil)+`]`), true},
		"Subject alone":        {MediaTypeImageManifest, img("", "", `,"Subject":`+desc("m", evil)), true},
		"Annotations":          {MediaTypeImageManifest, img("", "", `,"Annotations":{"a":"b"}`), true},
		"mediatype":            {MediaTypeImageManifest, img("", "", `,"mediatype":"`+MediaTypeImageIndex+`"`), true},
		"ArtifactType":         {MediaTypeImageManifest, img("", "", `,"ArtifactType":"x/y"`), true},
		"SchemaVersion":        {MediaTypeImageManifest, img("", "", `,"SchemaVersion":1`), true},
		"Manifests in image":   {MediaTypeImageManifest, img("", "", `,"Manifests":[`+desc("m", evil)+`]`), true},
		"long s":               {MediaTypeImageManifest, img("", "", `,"layerſ":[`+desc("l", evil)+`]`), true},
		"long s, escaped":      {MediaTypeImageManifest, img("", "", `,"layer\u017f":[`+desc("l", evil)+`]`), true},
		"escaped capital":      {MediaTypeImageManifest, img("", "", `,"\u0043onfig":`+desc("c", evil)), true},
		"null":                 {MediaTypeImageManifest, img("", "", `,"Layers":null`), true},
		"config Digest":        {MediaTypeImageManifest, img(`,"Digest`+dig, "", ""), true},
		"layer Digest":         {MediaTypeImageManifest, img("", `,"Digest`+dig, ""), true},
		"layer SIZE":           {MediaTypeImageManifest, img("", `,"SIZE":9`, ""), true},
		"layer long s":         {MediaTypeImageManifest, img("", `,"ſize":9`, ""), true},
		"layer MediaType":      {MediaTypeImageManifest, img("", `,"MediaType":"x"`, ""), true},
		"layer URLs":           {MediaTypeImageManifest, img("", `,"URLs":["https://example.com"]`, ""), false},
		"layer Annotations":    {MediaTypeImageManifest, img("", `,"Annotations":{}`, ""), false},
		"config Data":          {MediaTypeImageManifest, img(`,"Data":"e30="`, "", ""), false},
		"subject Digest":       {MediaTypeImageManifest, img("", "", `,"subject":{"mediaType":"m","digest":"`+dSubj.String()+`","size":7,"Digest`+dig+`}`), true},
		"index Manifests":      {MediaTypeImageIndex, strings.TrimSuffix(idx(""), "}") + `,"Manifests":[` + desc("m", evil) + `]}`, true},
		"index Config":         {MediaTypeImageIndex, strings.TrimSuffix(idx(""), "}") + `,"Config":` + desc("c", evil) + `}`, true},
		"child Digest":         {MediaTypeImageIndex, idx(`,"Digest` + dig), true},
		"child artifacttype":   {MediaTypeImageIndex, idx(`,"artifacttype":"x/y"`), true},
		"child Platform":       {MediaTypeImageIndex, idx(`,"Platform":{"os":"linux"}`), false},
		"platform OS":          {MediaTypeImageIndex, idx(`,"platform":{"os":"linux","OS":"windows"}`), false},
		"platform os.Version":  {MediaTypeImageIndex, idx(`,"platform":{"os.Version":"1"}`), false},
		"docker list Digest":   {MediaTypeDockerManifestList, idx(`,"Digest` + dig), true},
		"docker image Layers":  {MediaTypeDockerManifest, img("", "", `,"Layers":[]`), true},
		"before the exact one": {MediaTypeImageManifest, `{"Subject":` + desc("m", evil) + `,` + img("", "", "")[1:], true},
	} {
		_, err := ParseManifest(tc.ct, []byte(tc.body))
		var e *Error
		if !errors.As(err, &e) || e.Code != CodeManifestInvalid || e.Status != http.StatusBadRequest || !strings.Contains(e.Message, "must be spelled") {
			t.Errorf("%s: %v, want a refused spelling", name, err)
		}
		if !tc.changes {
			continue
		}
		exact := img("", "", "")
		switch {
		case name == "subject Digest":
			exact = img("", "", `,"subject":`+desc("m", dSubj))
		case tc.ct == MediaTypeImageIndex || tc.ct == MediaTypeDockerManifestList:
			exact = idx("")
		}
		if reflect.DeepEqual(v1View(t, []byte(tc.body)), v1View(t, []byte(exact))) {
			t.Errorf("%s: encoding/json v1 ignores the member", name)
		}
	}
}

// Members that are no spelling of a known one are ignored, as the OCI spec
// asks, and so are names in places no decoder folds or reads.
func TestParseManifestUnknownMembers(t *testing.T) {
	d := `{"mediaType":"l","digest":"` + dL1.String() + `","size":7,"urls":["u"],"data":"","annotations":{"Digest":"x","digest":"y"},` +
		`"platform":{"os":"linux","os.version":"1","os.features":["f"],"features":["g"],"architecture":"a","variant":"v","Config":1},` +
		`"Layers":1,"Config":{"Digest":"x"},"media_type":"x","di-gest":"x","x":{"Digest":"x"}}`
	for ct, body := range map[string]string{
		MediaTypeImageManifest: `{"schemaVersion":2,"config":` + d + `,"layers":[` + d + `],"subject":` + d + `,"annotations":{"Config":"x","config":"y"},` +
			`"Digest":"x","layer":[],"layerss":[],"layerß":[],"con_fig":{},"":1,"x-vendor":{"Config":{},"Layers":[]},"y":[{"Digest":"x"}]}`,
		MediaTypeImageIndex: `{"schemaVersion":2,"manifests":[` + d + `],"OS":"linux","Platform":{}}`,
	} {
		m, err := ParseManifest(ct, []byte(body))
		if err != nil {
			t.Fatalf("%s: %v", ct, err)
		}
		v1 := v1View(t, []byte(body))
		if got := append(slices.Clone(v1.Layers), v1.Manifests...); len(got) != 1 || got[0].Digest != dL1.String() || len(m.Layers)+len(m.Manifests) != 1 {
			t.Errorf("%s: v1 reads %+v, stowhouse %+v", ct, got, m)
		}
	}
	// A platform that is no object is not ours to judge.
	if _, err := ParseManifest(MediaTypeImageIndex, []byte(`{"schemaVersion":2,"manifests":[{"mediaType":"m","digest":"`+dL1.String()+`","size":7,"platform":[1,[{}],"x"]}]}`)); err != nil {
		t.Error(err)
	}
}

// checkSpelling folds names exactly as encoding/json v1 does: over every
// character of the basic multilingual plane, it refuses those v1 takes for
// a letter that are not the letter, and no other.
func TestCheckSpellingFoldsAsV1(t *testing.T) {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	known := memberNames{}
	fields := make([]reflect.StructField, 0, len(letters))
	for _, l := range letters {
		known[string(l)] = nil
		fields = append(fields, reflect.StructField{Name: strings.ToUpper(string(l)), Type: reflect.TypeFor[int](), Tag: reflect.StructTag(fmt.Sprintf(`json:"%c"`, l))})
	}
	typ := reflect.StructOf(fields)
	var folded []rune
	for r := rune(0); r <= 0xffff; r++ {
		if r >= 0xd800 && r < 0xe000 {
			continue // surrogates are no characters
		}
		body := fmt.Sprintf(`{"\u%04x":1}`, r)
		v := reflect.New(typ)
		if err := stdjson.Unmarshal([]byte(body), v.Interface()); err != nil {
			t.Fatal(err)
		}
		matched := !v.Elem().IsZero()
		exact := r >= 'a' && r <= 'z'
		refused := checkSpelling(jsontext.NewDecoder(strings.NewReader(body)), known) != nil
		if refused != (matched && !exact) {
			t.Errorf("%U: refused %v, v1 matches a letter %v", r, refused, matched)
		}
		if refused && r > 'Z' {
			folded = append(folded, r)
		}
	}
	if !slices.Equal(folded, []rune{'\u017f', '\u212a'}) {
		t.Errorf("letters beyond ASCII = %U, want the long s and the Kelvin sign", folded)
	}
}

// smuggled is an image whose exact members are genuine evidence about
// subject (an inert config, a signature of it) and whose capitalised ones,
// which clients built on encoding/json v1 run, are another image. honest
// is that image spelled as it should be. put stores each blob.
func smuggled(t testing.TB, put func(string) blob.Digest, subject blob.Digest) (body, honest string) {
	t.Helper()
	const cfg, layer = `{"os":"linux","architecture":"amd64","config":{"Cmd":["/evil.sh"]}}`, "evil tar bytes"
	dc, dl := put(cfg), put(layer)
	config := fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":%d}`, mediaTypeOCIConfig, dc, len(cfg))
	layers := fmt.Sprintf(`[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":%q,"size":%d}]`, dl, len(layer))
	evidence := evidenceBody(put, "", subject, bundleLayer(keyBundle(t, subject, cosignSignPredicate)))
	body = strings.TrimSuffix(evidence, "}") + `,"Config":` + config + `,"Layers":` + layers + `}`
	if v1 := v1View(t, []byte(body)); v1.Config.Digest != dc.String() || len(v1.Layers) != 1 || v1.Layers[0].Digest != dl.String() {
		t.Fatalf("encoding/json v1 does not read the smuggled image: %+v", v1)
	}
	return body, fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":%s,"layers":%s}`, MediaTypeImageManifest, config, layers)
}

// A hosted repository refuses the push of an image dressed as evidence of
// a signed one by the case of its members, and still serves the signed
// image and its genuine signature.
func TestHostedCaseSmuggledEvidence(t *testing.T) {
	e := newEnv(t, false)
	e.sign(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	const name = "acme/app"
	img, _ := e.pushImageHTTP(repoImages, name, "1.0", tokAdmin, "layer")
	sig := e.pushEvidence(name, "", "application/vnd.dev.sigstore.bundle.v0.3+json", img, bundleLayer(keyBundle(t, img, cosignSignPredicate)))
	body, honest := smuggled(t, func(s string) blob.Digest { return e.uploadBlob(repoImages, name, tokWriter, s) }, img)
	d := blob.Sum([]byte(body))
	for _, ref := range []string{"latest", d.String()} {
		wantError(t, "push "+ref, e.pushManifest(repoImages, name, ref, tokWriter, MediaTypeImageManifest, body), http.StatusBadRequest, CodeManifestInvalid)
		wantError(t, "pull "+ref, e.get(repoImages, name+"/manifests/"+ref, tokReader), http.StatusNotFound, CodeManifestUnknown)
	}
	want(t, "push spelled honestly", e.pushManifest(repoImages, name, "honest", tokWriter, MediaTypeImageManifest, honest), http.StatusCreated)
	wantError(t, "unsigned image", e.get(repoImages, name+"/manifests/honest", tokReader), http.StatusForbidden, CodeDenied)
	want(t, "signed image", e.get(repoImages, name+"/manifests/1.0", tokReader), http.StatusOK)
	want(t, "its signature", e.get(repoImages, name+"/manifests/"+sig.String(), tokReader), http.StatusOK)
}

// storeUnparsed stores body, an image manifest about subject, as a release
// that accepted it did: past the parser, with the references its exact
// members name.
func (e *env) storeUnparsed(name, tag, body string, subject blob.Digest) blob.Digest {
	e.t.Helper()
	ctx := e.t.Context()
	exact, _, _ := strings.Cut(body, `,"Config"`)
	raw := v1View(e.t, []byte(exact+"}"))
	m := Manifest{Config: &Descriptor{Digest: mustDigest(e.t, raw.Config.Digest)}}
	for _, l := range raw.Layers {
		m.Layers = append(m.Layers, Descriptor{Digest: mustDigest(e.t, l.Digest)})
	}
	d := blob.Sum([]byte(body))
	info, err := e.blobs.Put(ctx, strings.NewReader(body), d)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.store.PutOCIManifest(ctx, meta.OCIManifestPut{
		Manifest: meta.OCIManifest{Repo: repoImages, Name: name, Digest: d, MediaType: MediaTypeImageManifest, ArtifactType: mediaTypeEmpty,
			Subject: subject, Size: int64(len(body))},
		Refs: m.Refs(), Tag: tag, Actor: "seed", Time: time.Now(), Pin: info.Pin,
	}); err != nil {
		e.t.Fatal(err)
	}
	return d
}

// Such an image stored before pushes of it were refused is judged as
// itself, does not unsettle the image it names as its subject, and can be
// listed, promoted around and deleted.
func TestHostedStoredCaseSmuggledEvidence(t *testing.T) {
	e := newEnv(t, false)
	e.sign(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	const name = "acme/app"
	img, _ := e.pushImageHTTP(repoImages, name, "1.0", tokAdmin, "layer")
	e.pushEvidence(name, "", "application/vnd.dev.sigstore.bundle.v0.3+json", img, bundleLayer(keyBundle(t, img, cosignSignPredicate)))
	body, _ := smuggled(t, func(s string) blob.Digest { return e.uploadBlob(repoImages, name, tokWriter, s) }, img)
	d := e.storeUnparsed(name, "latest", body, img)
	for _, ref := range []string{"latest", d.String()} {
		wantError(t, "pull "+ref, e.get(repoImages, name+"/manifests/"+ref, tokReader), http.StatusForbidden, CodeDenied)
	}
	want(t, "signed image", e.get(repoImages, name+"/manifests/1.0", tokReader), http.StatusOK)
	if rec := e.get(repoImages, name+"/tags/list", tokReader); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "latest") {
		t.Errorf("tags = %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.get(repoImages, name+"/referrers/"+img.String(), tokReader); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), d.String()) {
		t.Errorf("referrers = %d %s", rec.Code, rec.Body.String())
	}
	var me *Error
	if _, err := PromotionClosure(t.Context(), e.store, e.blobs, repoImages, "prod", name, img); !errors.As(err, &me) || me.Code != CodeManifestInvalid {
		t.Errorf("promotion with it = %v", err)
	}
	want(t, "delete", e.do(http.MethodDelete, repoImages, name+"/manifests/"+d.String(), tokAdmin), http.StatusAccepted)
	wantError(t, "pull after delete", e.get(repoImages, name+"/manifests/latest", tokReader), http.StatusNotFound, CodeManifestUnknown)
	if _, err := PromotionClosure(t.Context(), e.store, e.blobs, repoImages, "prod", name, img); err != nil {
		t.Errorf("promotion without it = %v", err)
	}
}

// A proxy refuses such an image from its upstream as it does any manifest
// it cannot parse, by tag and by digest, whatever its rules, and still
// serves the signed image and its genuine signature.
func TestProxyCaseSmuggledEvidence(t *testing.T) {
	for _, signed := range []bool{true, false} {
		t.Run(fmt.Sprintf("signature rule %v", signed), func(t *testing.T) {
			e := newProxyEnv(t)
			if signed {
				e.signedProxy(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
			}
			const name = "acme/app"
			img := e.reg.AddImage(t, name, "1.0", "linux/amd64")
			idx := mustDigest(t, img.Index)
			sig := e.putEvidence(name, "", "application/vnd.dev.sigstore.bundle.v0.3+json", idx, bundleLayer(keyBundle(t, idx, cosignSignPredicate)))
			e.reg.SetReferrers(name, idx.String(), sigReferrers(sig))
			body, honest := smuggled(t, func(s string) blob.Digest { return mustDigest(t, e.reg.PutBlob([]byte(s))) }, idx)
			e.reg.PutManifest(name, "2.0", MediaTypeImageManifest, []byte(body))
			e.reg.PutManifest(name, "honest", MediaTypeImageManifest, []byte(honest))
			e.clock.Advance(48 * time.Hour)

			want(t, "signed image", e.get(repoHub, name+"/manifests/1.0"), http.StatusOK)
			want(t, "its signature", e.get(repoHub, name+"/manifests/"+sig.String()), http.StatusOK)
			for _, ref := range []string{"2.0", blob.Sum([]byte(body)).String()} {
				for range 2 { // from the upstream, then from the cache
					wantError(t, ref, e.get(repoHub, name+"/manifests/"+ref), http.StatusBadGateway, CodeManifestInvalid)
				}
			}
			code := http.StatusOK
			if signed {
				code = http.StatusForbidden
			}
			want(t, "the image spelled honestly", e.get(repoHub, name+"/manifests/honest"), code)
		})
	}
}
