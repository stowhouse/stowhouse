package oci

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

func TestPushManifest(t *testing.T) {
	e := newEnv(t, false)
	d, body := e.pushImageHTTP(repoImages, "library/app", "1.0", tokWriter, "layer one")
	rec := e.get(repoImages, "library/app/manifests/1.0", tokReader)
	if rec.Code != http.StatusOK || rec.Body.String() != body || rec.Header().Get("Docker-Content-Digest") != d.String() {
		t.Fatalf("pull of the pushed image = %d %v %q", rec.Code, rec.Header(), rec.Body.String())
	}
	// By digest, and again (no change).
	for range 2 {
		rec = e.pushManifest(repoImages, "library/app", d.String(), tokWriter, MediaTypeImageManifest, body)
		want(t, "PUT by digest", rec, http.StatusCreated)
		if rec.Header().Get("Location") != "/v2/images/library/app/manifests/"+d.String() || rec.Header().Get("Docker-Content-Digest") != d.String() ||
			rec.Header().Get(subjectHeader) != "" {
			t.Errorf("PUT headers = %v", rec.Header())
		}
	}
	// latest moves freely.
	d2, _ := e.pushImageHTTP(repoImages, "library/app", "latest", tokWriter, "layer two")
	d3, _ := e.pushImageHTTP(repoImages, "library/app", "latest", tokWriter, "layer three")
	if got, _ := e.store.GetOCITag(t.Context(), repoImages, "library/app", "latest"); got != d3 || d2 == d3 {
		t.Errorf("latest = %s, want %s", got, d3)
	}

	// Refusals.
	cfg := blob.Sum([]byte(`{"os":"linux"}`))
	unknown := blob.Sum([]byte("never pushed"))
	big := `{"schemaVersion":2,"mediaType":"` + MediaTypeImageManifest + `","pad":"` + strings.Repeat("x", MaxManifestBytes) + `"}`
	for _, tc := range []struct {
		what, ref, ct, body string
		code                int
		errCode             string
	}{
		{"wrong digest", d2.String(), MediaTypeImageManifest, body, 400, CodeDigestInvalid},
		{"malformed digest", "sha256:zz", MediaTypeImageManifest, body, 400, CodeDigestInvalid},
		{"other algorithm", "sha512:" + strings.Repeat("a", 128), MediaTypeImageManifest, body, 400, CodeUnsupported},
		{"invalid tag", "-1", MediaTypeImageManifest, body, 400, CodeManifestInvalid},
		{"not JSON", "x", MediaTypeImageManifest, "nope", 400, CodeManifestInvalid},
		{"media type mismatch", "x", MediaTypeImageIndex, body, 400, CodeManifestInvalid},
		{"unknown layer", "x", MediaTypeImageManifest, imageManifest(cfg, unknown), 400, CodeManifestBlobUnknown},
		{"too large", "x", MediaTypeImageManifest, big, 413, CodeSizeInvalid},
	} {
		wantError(t, tc.what, e.pushManifest(repoImages, "library/app", tc.ref, tokWriter, tc.ct, tc.body), tc.code, tc.errCode)
	}
	wantError(t, "too large, streamed", e.send(http.MethodPut, repoImages, "library/app/manifests/x", tokWriter, big, -1, "Content-Type", MediaTypeImageManifest),
		http.StatusRequestEntityTooLarge, CodeSizeInvalid)
	// A blob of another image does not satisfy a reference.
	other := e.uploadBlob(repoImages, "other", tokWriter, "other layer")
	wantError(t, "layer of another image", e.pushManifest(repoImages, "library/app", "x", tokWriter, MediaTypeImageManifest, imageManifest(cfg, other)),
		http.StatusBadRequest, CodeManifestBlobUnknown)
	// Writes need write on the image.
	wantError(t, "reader", e.pushManifest(repoImages, "library/app", "x", tokReader, MediaTypeImageManifest, body), http.StatusForbidden, CodeDenied)
	wantError(t, "acme token elsewhere", e.pushManifest(repoImages, "library/app", "x", tokAcme, MediaTypeImageManifest, body), http.StatusForbidden, CodeDenied)
	wantError(t, "read-only", e.pushManifest(repoRO, "library/app", "x", tokWriter, MediaTypeImageManifest, body), http.StatusMethodNotAllowed, CodeUnsupported)

	var published, moved int
	for _, l := range e.audit.Lines(t) {
		switch l["action"] {
		case meta.ActionHostedPublish:
			if r, _ := l["reason"].(string); !strings.HasPrefix(r, "published blob ") {
				published++
			}
		case meta.ActionHostedOverwrite:
			moved++
			if l["previous"] != d2.String() || l["tag"] != "latest" {
				t.Errorf("overwrite audit = %v", l)
			}
		}
	}
	if published != 4 || moved != 1 {
		t.Errorf("audit: %d publishes (want 4), %d moves (want 1)", published, moved)
	}
	if m := e.metrics(); !strings.Contains(m, `stowhouse_hosted_uploads_total{repo="images",format="oci",result="replaced"} 1`) {
		t.Errorf("metrics lack the moved tag:\n%s", m)
	}
}

func TestPushIndexAndSubject(t *testing.T) {
	e := newEnv(t, false)
	child, _ := e.pushImageHTTP(repoImages, "app", "", tokWriter, "amd64 layer")
	idx := `{"schemaVersion":2,"mediaType":"` + MediaTypeImageIndex + `","manifests":[{"mediaType":"` + MediaTypeImageManifest +
		`","digest":"` + child.String() + `","size":1}],"annotations":{"org.opencontainers.image.ref.name":"multi"}}`
	want(t, "PUT index", e.pushManifest(repoImages, "app", "multi", tokWriter, MediaTypeImageIndex, idx), http.StatusCreated)
	unknownChild := strings.Replace(idx, child.String(), blob.Sum([]byte("x")).String(), 1)
	wantError(t, "index of an unknown child", e.pushManifest(repoImages, "app", "multi2", tokWriter, MediaTypeImageIndex, unknownChild),
		http.StatusBadRequest, CodeManifestBlobUnknown)

	// A referrer of a subject that is not pushed yet is accepted.
	empty := e.uploadBlob(repoImages, "app", tokWriter, "{}")
	subject := blob.Sum([]byte("not here"))
	sig := `{"schemaVersion":2,"mediaType":"` + MediaTypeImageManifest + `","artifactType":"application/vnd.example.sig",` +
		`"config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":"` + empty.String() + `","size":2},"layers":[],` +
		`"subject":{"mediaType":"` + MediaTypeImageManifest + `","digest":"` + subject.String() + `","size":1}}`
	rec := e.pushManifest(repoImages, "app", blob.Sum([]byte(sig)).String(), tokWriter, MediaTypeImageManifest, sig)
	want(t, "PUT referrer", rec, http.StatusCreated)
	if rec.Header().Get(subjectHeader) != subject.String() {
		t.Errorf("OCI-Subject = %q", rec.Header().Get(subjectHeader))
	}
	m, err := e.store.GetOCIManifest(t.Context(), repoImages, "app", blob.Sum([]byte(sig)))
	if err != nil || m.Subject != subject || m.ArtifactType != "application/vnd.example.sig" || m.Annotations != "" {
		t.Errorf("stored referrer = %+v, %v", m, err)
	}
	m, err = e.store.GetOCIManifest(t.Context(), repoImages, "app", blob.Sum([]byte(idx)))
	if err != nil || m.Annotations != `{"org.opencontainers.image.ref.name":"multi"}` {
		t.Errorf("stored index = %+v, %v", m, err)
	}
}

func TestImmutableTags(t *testing.T) {
	e := newEnv(t, false)
	d1, body1 := e.pushImageHTTP(repoFrozen, "app", "v1", tokAdmin, "one")
	cfg := blob.Sum([]byte(`{"os":"linux"}`))
	l2 := e.uploadBlob(repoFrozen, "app", tokAdmin, "two")
	body2 := imageManifest(cfg, l2)
	rec := e.pushManifest(repoFrozen, "app", "v1", tokAdmin, MediaTypeImageManifest, body2)
	wantError(t, "moving v1", rec, http.StatusConflict, CodeDenied)
	if !strings.Contains(rec.Body.String(), "immutable") {
		t.Errorf("refusal = %s", rec.Body.String())
	}
	want(t, "same manifest under v1", e.pushManifest(repoFrozen, "app", "v1", tokAdmin, MediaTypeImageManifest, body1), http.StatusCreated)
	want(t, "latest", e.pushManifest(repoFrozen, "app", "latest", tokAdmin, MediaTypeImageManifest, body1), http.StatusCreated)
	want(t, "moving latest", e.pushManifest(repoFrozen, "app", "latest", tokAdmin, MediaTypeImageManifest, body2), http.StatusCreated)
	wantError(t, "untag v1", e.do(http.MethodDelete, repoFrozen, "app/manifests/v1", tokAdmin), http.StatusConflict, CodeDenied)
	wantError(t, "delete under v1", e.do(http.MethodDelete, repoFrozen, "app/manifests/"+d1.String(), tokAdmin), http.StatusConflict, CodeDenied)
	if got, _ := e.store.GetOCITag(t.Context(), repoFrozen, "app", "v1"); got != d1 {
		t.Errorf("v1 = %s, want %s", got, d1)
	}
}

func TestDelete(t *testing.T) {
	e := newEnv(t, false)
	d, _ := e.pushImageHTTP(repoImages, "app", "1.0", tokAdmin, "layer")
	want(t, "second tag", e.pushManifest(repoImages, "app", "stable", tokAdmin, MediaTypeImageManifest, imageManifest(blob.Sum([]byte(`{"os":"linux"}`)), blob.Sum([]byte("layer")))), http.StatusCreated)
	layer := blob.Sum([]byte("layer"))

	// Deletes need the delete scope.
	wantError(t, "writer deletes", e.do(http.MethodDelete, repoImages, "app/manifests/1.0", tokWriter), http.StatusForbidden, CodeDenied)
	wantError(t, "read-only", e.do(http.MethodDelete, repoRO, "app/manifests/1.0", tokAdmin), http.StatusMethodNotAllowed, CodeUnsupported)
	wantError(t, "read-only blob", e.do(http.MethodDelete, repoRO, "app/blobs/"+layer.String(), tokAdmin), http.StatusMethodNotAllowed, CodeUnsupported)
	wantError(t, "writer deletes a blob", e.do(http.MethodDelete, repoImages, "app/blobs/"+layer.String(), tokWriter), http.StatusForbidden, CodeDenied)

	// A tag delete untags; the manifest stays.
	want(t, "untag", e.do(http.MethodDelete, repoImages, "app/manifests/1.0", tokAdmin), http.StatusAccepted)
	wantError(t, "untag again", e.do(http.MethodDelete, repoImages, "app/manifests/1.0", tokAdmin), http.StatusNotFound, CodeManifestUnknown)
	want(t, "pull by digest after untag", e.get(repoImages, "app/manifests/"+d.String(), tokReader), http.StatusOK)

	// A referenced blob cannot be unlinked; once its manifest is gone it
	// can.
	wantError(t, "referenced blob", e.do(http.MethodDelete, repoImages, "app/blobs/"+layer.String(), tokAdmin), http.StatusConflict, CodeDenied)
	want(t, "delete manifest", e.do(http.MethodDelete, repoImages, "app/manifests/"+d.String(), tokAdmin), http.StatusAccepted)
	wantError(t, "pull after delete", e.get(repoImages, "app/manifests/stable", tokReader), http.StatusNotFound, CodeManifestUnknown)
	wantError(t, "delete again", e.do(http.MethodDelete, repoImages, "app/manifests/"+d.String(), tokAdmin), http.StatusNotFound, CodeManifestUnknown)
	want(t, "delete blob", e.do(http.MethodDelete, repoImages, "app/blobs/"+layer.String(), tokAdmin), http.StatusAccepted)
	wantError(t, "pull deleted blob", e.get(repoImages, "app/blobs/"+layer.String(), tokReader), http.StatusNotFound, CodeBlobUnknown)
	wantError(t, "delete blob again", e.do(http.MethodDelete, repoImages, "app/blobs/"+layer.String(), tokAdmin), http.StatusNotFound, CodeBlobUnknown)
	wantError(t, "bad blob digest", e.do(http.MethodDelete, repoImages, "app/blobs/sha256:x", tokAdmin), http.StatusBadRequest, CodeDigestInvalid)
	wantError(t, "bad reference", e.do(http.MethodDelete, repoImages, "app/manifests/sha256:x", tokAdmin), http.StatusBadRequest, CodeDigestInvalid)

	// An index's child cannot be deleted before the index.
	child, _ := e.pushImageHTTP(repoImages, "multi", "", tokAdmin, "child layer")
	idx := `{"schemaVersion":2,"mediaType":"` + MediaTypeImageIndex + `","manifests":[{"mediaType":"` + MediaTypeImageManifest +
		`","digest":"` + child.String() + `","size":1}]}`
	want(t, "index", e.pushManifest(repoImages, "multi", "1", tokAdmin, MediaTypeImageIndex, idx), http.StatusCreated)
	rec := e.do(http.MethodDelete, repoImages, "multi/manifests/"+child.String(), tokAdmin)
	wantError(t, "child of an index", rec, http.StatusConflict, CodeDenied)
	if !strings.Contains(rec.Body.String(), blob.Sum([]byte(idx)).String()) {
		t.Errorf("refusal does not name the index: %s", rec.Body.String())
	}

	var deletes []string
	for _, l := range e.audit.Lines(t) {
		if l["action"] == meta.ActionHostedDelete {
			deletes = append(deletes, l["reason"].(string))
		}
	}
	wantDeletes := []string{"untagged app:1.0", "deleted app@" + d.String(), "deleted blob app@" + layer.String()}
	if !slices.Equal(deletes, wantDeletes) {
		t.Errorf("audit deletes = %q, want %q", deletes, wantDeletes)
	}
}

func TestWriteStoreFailures(t *testing.T) {
	e := newEnv(t, false)
	d, body := e.pushImageHTTP(repoImages, "app", "1.0", tokAdmin, "layer")
	layer := blob.Sum([]byte("layer"))
	for _, tc := range []struct {
		fail, method, path, body string
	}{
		{"PutOCIManifest", http.MethodPut, "app/manifests/2.0", body},
		{"DeleteOCITag", http.MethodDelete, "app/manifests/1.0", ""},
		{"DeleteOCIManifest", http.MethodDelete, "app/manifests/" + d.String(), ""},
		{"DeleteOCIBlobLink", http.MethodDelete, "app/blobs/" + layer.String(), ""},
		{"ListOCIReferrers", http.MethodGet, "app/referrers/" + d.String(), ""},
	} {
		e.failing(errors.New("db down"), tc.fail)
		rec := e.push(tc.method, repoImages, tc.path, tokAdmin, tc.body, "Content-Type", MediaTypeImageManifest)
		wantError(t, tc.method+" "+tc.path, rec, http.StatusInternalServerError, CodeUnknown)
		e.store.err = nil
	}
	// A manifest deleted while it was pushed again asks for a retry.
	e.failing(meta.ErrConflict, "PutOCIManifest")
	wantError(t, "concurrent delete", e.pushManifest(repoImages, "app", "2.0", tokAdmin, MediaTypeImageManifest, body), http.StatusConflict, CodeDenied)
	e.failing(meta.ErrInvalid, "PutOCIManifest")
	wantError(t, "invalid row", e.pushManifest(repoImages, "app", "2.0", tokAdmin, MediaTypeImageManifest, body), http.StatusBadRequest, CodeManifestInvalid)
	e.store.err = nil
	// A blob store that cannot store the manifest.
	e.blobs.Store = failingPut{e.blobs.Store}
	wantError(t, "manifest not stored", e.pushManifest(repoImages, "app", "2.0", tokAdmin, MediaTypeImageManifest, body), http.StatusInternalServerError, CodeUnknown)
}

func TestReferrers(t *testing.T) {
	e := newEnv(t, false)
	subject, _ := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
	empty := e.uploadBlob(repoImages, "acme/app", tokAdmin, "{}")
	referrer := func(artifactType, annotation string) blob.Digest {
		body := `{"schemaVersion":2,"mediaType":"` + MediaTypeImageManifest + `","artifactType":"` + artifactType + `",` +
			`"config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":"` + empty.String() + `","size":2},"layers":[],` +
			`"subject":{"mediaType":"` + MediaTypeImageManifest + `","digest":"` + subject.String() + `","size":1},` +
			`"annotations":{"note":"` + annotation + `"}}`
		d := blob.Sum([]byte(body))
		want(t, "push referrer", e.pushManifest(repoImages, "acme/app", d.String(), tokAdmin, MediaTypeImageManifest, body), http.StatusCreated)
		return d
	}
	sig := referrer("application/vnd.example.sig", "signed")
	sbom := referrer("application/vnd.example.sbom", "listed")

	list := func(query string, token string) (referrerIndex, *httpRecorder) {
		t.Helper()
		rec := e.get(repoImages, "acme/app/referrers/"+subject.String()+query, token)
		want(t, "referrers"+query, rec, http.StatusOK)
		if ct := rec.Header().Get("Content-Type"); ct != MediaTypeImageIndex {
			t.Errorf("Content-Type = %q", ct)
		}
		var idx referrerIndex
		if err := json.Unmarshal(rec.Body.Bytes(), &idx); err != nil {
			t.Fatal(err)
		}
		return idx, &httpRecorder{rec.Header().Get(filtersHeader)}
	}
	idx, h := list("", tokScoped)
	if idx.SchemaVersion != 2 || idx.MediaType != MediaTypeImageIndex || len(idx.Manifests) != 2 || h.filters != "" {
		t.Fatalf("referrers = %+v %+v", idx, h)
	}
	byDigest := map[string]referrerDescriptor{}
	for _, m := range idx.Manifests {
		byDigest[m.Digest] = m
	}
	if m := byDigest[sig.String()]; m.ArtifactType != "application/vnd.example.sig" || m.Annotations["note"] != "signed" || m.MediaType != MediaTypeImageManifest || m.Size == 0 {
		t.Errorf("signature descriptor = %+v", m)
	}
	idx, h = list("?artifactType=application/vnd.example.sbom", tokScoped)
	if len(idx.Manifests) != 1 || idx.Manifests[0].Digest != sbom.String() || h.filters != "artifactType" {
		t.Errorf("filtered = %+v %+v", idx, h)
	}
	// A digest without referrers lists none.
	rec := e.get(repoImages, "acme/app/referrers/"+blob.Sum([]byte("none")).String(), tokReader)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"manifests":[]`) {
		t.Errorf("no referrers = %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.do(http.MethodHead, repoImages, "acme/app/referrers/"+subject.String(), tokReader); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD referrers = %d %q", rec.Code, rec.Body.String())
	}
	wantError(t, "out of scope", e.get(repoImages, "other/referrers/"+subject.String(), tokScoped), http.StatusForbidden, CodeDenied)

	// Annotations stored unreadable are left out, and logged.
	bad := meta.OCIManifest{Repo: repoImages, Name: "acme/app", Digest: blob.Sum([]byte("bad")), MediaType: MediaTypeImageManifest,
		Subject: subject, Annotations: "not json"}
	if _, err := e.store.PutOCIManifest(t.Context(), meta.OCIManifestPut{Manifest: bad, Actor: "seed", Time: time.Now(),
		Pin: testutil.PinBlob(t, e.store, bad.Digest)}); err != nil {
		t.Fatal(err)
	}
	idx, _ = list("", tokReader)
	if len(idx.Manifests) != 3 {
		t.Errorf("referrers with a bad row = %+v", idx)
	}
}

type httpRecorder struct{ filters string }

// TestPushTagParameters covers the tag query parameter of a push by digest
// and the OCI-Tag header answering it (ADR 0021's amendment).
func TestPushTagParameters(t *testing.T) {
	e := newEnv(t, false)
	cfg := e.uploadBlob(repoImages, "app", tokWriter, `{"os":"linux"}`)
	l1 := e.uploadBlob(repoImages, "app", tokWriter, "one")
	l2 := e.uploadBlob(repoImages, "app", tokWriter, "two")
	body1, body2 := imageManifest(cfg, l1), imageManifest(cfg, l2)
	d1, d2 := blob.Sum([]byte(body1)), blob.Sum([]byte(body2))
	tagged := func(name string, wantD blob.Digest, tags ...string) {
		t.Helper()
		for _, tag := range tags {
			if got, err := e.store.GetOCITag(t.Context(), repoImages, name, tag); wantD.IsZero() != (err != nil) || got != wantD {
				t.Errorf("%s:%s = %s, %v, want %s", name, tag, got, err, wantD)
			}
		}
	}

	// Several tags, one of them twice: each is set and echoed once, in
	// the order given.
	rec := e.pushManifest(repoImages, "app", d1.String()+"?tag=1.0&tag=latest&tag=1.0&other=x", tokWriter, MediaTypeImageManifest, body1)
	want(t, "push by digest with tags", rec, http.StatusCreated)
	if got := rec.Header().Values(tagHeader); !slices.Equal(got, []string{"1.0", "latest"}) {
		t.Errorf("OCI-Tag = %q", got)
	}
	if rec.Header().Get("Docker-Content-Digest") != d1.String() || !strings.HasSuffix(rec.Header().Get("Location"), "/app/manifests/"+d1.String()) {
		t.Errorf("headers = %v", rec.Header())
	}
	tagged("app", d1, "1.0", "latest")
	want(t, "pull by a tag set so", e.get(repoImages, "app/manifests/latest", tokReader), http.StatusOK)

	// Without the parameter, and on a push by tag, no header is sent and
	// only the tag of the path is set.
	rec = e.pushManifest(repoImages, "app", d1.String(), tokWriter, MediaTypeImageManifest, body1)
	want(t, "push by digest", rec, http.StatusCreated)
	if got := rec.Header().Values(tagHeader); len(got) != 0 {
		t.Errorf("OCI-Tag without the parameter = %q", got)
	}
	rec = e.pushManifest(repoImages, "app", "bytag?tag=ignored", tokWriter, MediaTypeImageManifest, body1)
	want(t, "push by tag with the parameter", rec, http.StatusCreated)
	if got := rec.Header().Values(tagHeader); len(got) != 0 {
		t.Errorf("OCI-Tag on a push by tag = %q", got)
	}
	tagged("app", d1, "bytag")
	tagged("app", blob.Digest{}, "ignored")

	// A second manifest moves a tag and adds one; the move is audited
	// with where each tag was.
	rec = e.pushManifest(repoImages, "app", d2.String()+"?tag=latest&tag=2.0", tokWriter, MediaTypeImageManifest, body2)
	want(t, "moving latest", rec, http.StatusCreated)
	if got := rec.Header().Values(tagHeader); !slices.Equal(got, []string{"latest", "2.0"}) {
		t.Errorf("OCI-Tag = %q", got)
	}
	tagged("app", d2, "latest", "2.0")
	tagged("app", d1, "1.0")

	// A bad tag or too many refuse the push before anything is stored.
	e.uploadBlob(repoImages, "other", tokWriter, `{"os":"linux"}`)
	e.uploadBlob(repoImages, "other", tokWriter, "one")
	for name, q := range map[string]string{
		"empty tag":            "?tag=",
		"bad tag":              "?tag=ok&tag=-bad",
		"long tag":             "?tag=" + strings.Repeat("a", 129),
		"digest tag":           "?tag=" + d1.String(),
		"encoded tag":          "?tag=a%2Fb",
		"bad escape":           "?tag=ok&tag=bad%ZZ",
		"bad escape elsewhere": "?tag=ok&x=%ZZ",
		"semicolon":            "?tag=ok;tag=other",
	} {
		wantError(t, name, e.pushManifest(repoImages, "other", d1.String()+q, tokWriter, MediaTypeImageManifest, body1), http.StatusBadRequest, CodeManifestInvalid)
	}
	many := func(n int) string {
		var q strings.Builder
		for i := range n {
			q.WriteString("&tag=t" + itoa(i))
		}
		return "?" + q.String()[1:]
	}
	wantError(t, "too many tags", e.pushManifest(repoImages, "other", d1.String()+many(MaxPushTags+1), tokWriter, MediaTypeImageManifest, body1),
		http.StatusBadRequest, CodeManifestInvalid)
	if _, err := e.store.GetOCIManifest(t.Context(), repoImages, "other", d1); err == nil {
		t.Error("a refused push stored its manifest")
	}
	if _, err := e.store.GetOCITag(t.Context(), repoImages, "other", "ok"); err == nil {
		t.Error("a refused push set a tag")
	}
	// Repeats do not count towards the bound.
	rec = e.pushManifest(repoImages, "other", d1.String()+many(MaxPushTags)+"&"+many(MaxPushTags)[1:], tokWriter, MediaTypeImageManifest, body1)
	want(t, "the most tags, each twice", rec, http.StatusCreated)
	if got := rec.Header().Values(tagHeader); len(got) != MaxPushTags {
		t.Errorf("%d OCI-Tag headers, want %d", len(got), MaxPushTags)
	}

	// The parameter needs what the push needs.
	wantError(t, "reader", e.pushManifest(repoImages, "app", d1.String()+"?tag=r", tokReader, MediaTypeImageManifest, body1), http.StatusForbidden, CodeDenied)
	tagged("app", blob.Digest{}, "r")

	var moves int
	for _, l := range e.audit.Lines(t) {
		if l["action"] != meta.ActionHostedOverwrite {
			continue
		}
		moves++
		prev, _ := l["previous_tags"].([]any)
		if len(prev) != 1 || prev[0] != "latest="+d1.String() || fmt.Sprint(l["tags"]) != "[latest 2.0]" {
			t.Errorf("overwrite audit = %v", l)
		}
	}
	if moves != 1 {
		t.Errorf("%d overwrites audited, want 1", moves)
	}
}

// TestPushTagParametersImmutable checks that one immutable tag pointing
// elsewhere refuses the whole push: no manifest, and no other tag set or
// moved.
func TestPushTagParametersImmutable(t *testing.T) {
	e := newEnv(t, false)
	d1, body1 := e.pushImageHTTP(repoFrozen, "app", "", tokAdmin, "one")
	want(t, "first tags", e.pushManifest(repoFrozen, "app", d1.String()+"?tag=v1&tag=latest", tokAdmin, MediaTypeImageManifest, body1), http.StatusCreated)
	l2 := e.uploadBlob(repoFrozen, "app", tokAdmin, "two")
	body2 := imageManifest(blob.Sum([]byte(`{"os":"linux"}`)), l2)
	d2 := blob.Sum([]byte(body2))

	rec := e.pushManifest(repoFrozen, "app", d2.String()+"?tag=latest&tag=edge&tag=v1", tokAdmin, MediaTypeImageManifest, body2)
	wantError(t, "moving v1 among others", rec, http.StatusConflict, CodeDenied)
	if !strings.Contains(rec.Body.String(), "app:v1 is immutable") || len(rec.Header().Values(tagHeader)) != 0 {
		t.Errorf("refusal = %s, OCI-Tag %q", rec.Body.String(), rec.Header().Values(tagHeader))
	}
	if _, err := e.store.GetOCIManifest(t.Context(), repoFrozen, "app", d2); err == nil {
		t.Error("the refused push stored its manifest")
	}
	if _, err := e.store.GetOCITag(t.Context(), repoFrozen, "app", "edge"); err == nil {
		t.Error("the refused push set edge")
	}
	if got, _ := e.store.GetOCITag(t.Context(), repoFrozen, "app", "latest"); got != d1 {
		t.Errorf("latest = %s, want %s", got, d1)
	}

	// The same immutable tag on the manifest it points at is no move, and
	// a new immutable tag is set.
	rec = e.pushManifest(repoFrozen, "app", d1.String()+"?tag=v1&tag=v2", tokAdmin, MediaTypeImageManifest, body1)
	want(t, "v1 again and v2", rec, http.StatusCreated)
	rec = e.pushManifest(repoFrozen, "app", d2.String()+"?tag=latest&tag=v3", tokAdmin, MediaTypeImageManifest, body2)
	want(t, "moving latest, setting v3", rec, http.StatusCreated)
	if got, _ := e.store.GetOCITag(t.Context(), repoFrozen, "app", "latest"); got != d2 {
		t.Errorf("latest = %s, want %s", got, d2)
	}
}
