package oci

import (
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

var old = time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)

func TestPullManifestAndBlobs(t *testing.T) {
	e := newEnv(t, false)
	d, body := e.pushImage(repoImages, "library/app", "1.0", old)
	layer := blob.Sum([]byte("layer of library/app"))

	for _, ref := range []string{"1.0", d.String()} {
		rec := e.get(repoImages, "library/app/manifests/"+ref, tokReader)
		want(t, "GET manifest "+ref, rec, http.StatusOK)
		h := rec.Header()
		if rec.Body.String() != body || h.Get("Content-Type") != MediaTypeImageManifest ||
			h.Get("Docker-Content-Digest") != d.String() || h.Get("Content-Length") != strconv.Itoa(len(body)) ||
			h.Get("ETag") != `"`+d.String()+`"` || h.Get(APIVersionHeader) != APIVersion || h.Get(format.PolicyHeader) != "" {
			t.Errorf("GET manifest %s: headers %v body %q", ref, h, rec.Body.String())
		}
	}
	rec := e.do(http.MethodHead, repoImages, "library/app/manifests/1.0", tokReader)
	want(t, "HEAD manifest", rec, http.StatusOK)
	if rec.Body.Len() != 0 || rec.Header().Get("Docker-Content-Digest") != d.String() || rec.Header().Get("Content-Length") != strconv.Itoa(len(body)) {
		t.Errorf("HEAD manifest: %v %q", rec.Header(), rec.Body.String())
	}
	rec = e.get(repoImages, "library/app/manifests/1.0", tokReader, "If-None-Match", `"`+d.String()+`"`)
	want(t, "conditional GET", rec, http.StatusNotModified)

	rec = e.get(repoImages, "library/app/blobs/"+layer.String(), tokReader)
	want(t, "GET blob", rec, http.StatusOK)
	if rec.Body.String() != "layer of library/app" || rec.Header().Get("Docker-Content-Digest") != layer.String() ||
		rec.Header().Get("Content-Type") != "application/octet-stream" {
		t.Errorf("GET blob: %v %q", rec.Header(), rec.Body.String())
	}
	rec = e.do(http.MethodHead, repoImages, "library/app/blobs/"+layer.String(), tokReader)
	want(t, "HEAD blob", rec, http.StatusOK)
	if rec.Body.Len() != 0 || rec.Header().Get("Content-Length") != strconv.Itoa(len("layer of library/app")) {
		t.Errorf("HEAD blob: %v", rec.Header())
	}
	rec = e.get(repoImages, "library/app/blobs/"+layer.String(), tokReader, "If-None-Match", `W/"`+layer.String()+`", "x"`)
	want(t, "conditional blob GET", rec, http.StatusNotModified)

	var serves []string
	for _, l := range e.audit.Lines(t) {
		if l["action"] == meta.ActionServe {
			serves = append(serves, l["name"].(string)+" "+l["digest"].(string))
		}
	}
	wantServes := []string{"library/app " + d.String(), "library/app " + d.String(), "library/app " + layer.String()}
	if !slices.Equal(serves, wantServes) {
		t.Errorf("audit serves = %q, want %q", serves, wantServes)
	}
	if m := e.metrics(); !strings.Contains(m, `stowhouse_blob_bytes_served_total{repo="images"}`) {
		t.Errorf("metrics lack the served bytes: %s", m)
	}
}

func TestIndexAndSubject(t *testing.T) {
	e := newEnv(t, true)
	child, _ := e.pushImage(repoImages, "app", "", old)
	idx := `{"schemaVersion":2,"mediaType":"` + MediaTypeImageIndex + `","manifests":[{"mediaType":"` + MediaTypeImageManifest +
		`","digest":"` + child.String() + `","size":1,"platform":{"architecture":"amd64","os":"linux"}}]}`
	d := e.putManifest(repoImages, "app", "latest", "", idx, old)
	rec := e.get(repoImages, "app/manifests/latest", "")
	want(t, "GET index", rec, http.StatusOK)
	if rec.Header().Get("Content-Type") != MediaTypeImageIndex || rec.Header().Get("Docker-Content-Digest") != d.String() {
		t.Errorf("index headers %v", rec.Header())
	}
	want(t, "GET child by digest", e.get(repoImages, "app/manifests/"+child.String(), ""), http.StatusOK)
}

func TestNotFoundAndInvalid(t *testing.T) {
	e := newEnv(t, true)
	d, _ := e.pushImage(repoImages, "library/app", "1.0", old)
	layer := blob.Sum([]byte("layer of library/app"))
	e.pushImage(repoImages, "other", "1.0", old)
	sha512 := "sha512:" + strings.Repeat("ab", 64)
	for _, tc := range []struct {
		what, repo, path string
		code             int
		errCode          string
	}{
		{"unknown tag", repoImages, "library/app/manifests/2.0", 404, CodeManifestUnknown},
		{"unknown digest", repoImages, "library/app/manifests/" + layer.String(), 404, CodeManifestUnknown},
		{"invalid tag", repoImages, "library/app/manifests/-bad", 404, CodeManifestUnknown},
		{"invalid digest", repoImages, "library/app/manifests/sha256:xyz", 400, CodeDigestInvalid},
		{"manifest of another algorithm", repoImages, "library/app/manifests/" + sha512, 404, CodeManifestUnknown},
		{"manifest of another image", repoImages, "other/manifests/" + d.String(), 404, CodeManifestUnknown},
		{"manifest in another repository", repoAged, "library/app/manifests/1.0", 404, CodeManifestUnknown},
		{"blob unknown", repoImages, "library/app/blobs/" + d.String(), 404, CodeBlobUnknown},
		{"blob of another image", repoImages, "other/blobs/" + layer.String(), 404, CodeBlobUnknown},
		{"blob in another repository", repoDry, "library/app/blobs/" + layer.String(), 404, CodeBlobUnknown},
		{"blob bad digest", repoImages, "library/app/blobs/sha256:ABC", 400, CodeDigestInvalid},
		{"blob other algorithm", repoImages, "library/app/blobs/" + sha512, 400, CodeUnsupported},
		{"invalid name", repoImages, "Library/app/manifests/1.0", 400, CodeNameInvalid},
		{"no route", repoImages, "library/app/nothing", 404, CodeNameUnknown},
		{"referrers bad digest", repoImages, "library/app/referrers/sha256:xyz", 400, CodeDigestInvalid},
		{"unknown name tags", repoImages, "nobody/tags/list", 404, CodeNameUnknown},
	} {
		wantError(t, tc.what, e.get(tc.repo, tc.path, ""), tc.code, tc.errCode)
	}
	// A path outside the mount (the router never sends one) is 404.
	rec := httptest.NewRecorder()
	e.handlers[repoImages].ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/images/x", nil))
	wantError(t, "outside the mount", rec, 404, CodeNameUnknown)
}

func TestMethods(t *testing.T) {
	e := newEnv(t, true)
	e.pushImage(repoImages, "app", "1.0", old)
	for _, tc := range []struct{ method, path, allow string }{
		{http.MethodPost, "app/manifests/1.0", "GET, HEAD, PUT, DELETE"},
		{http.MethodPatch, "app/blobs/" + blob.Sum([]byte("x")).String(), "GET, HEAD, DELETE"},
		{http.MethodPut, "app/tags/list", "GET, HEAD"},
		{http.MethodDelete, "app/referrers/" + blob.Sum([]byte("x")).String(), "GET, HEAD"},
		{http.MethodGet, "app/blobs/uploads/", "POST"},
		{http.MethodPost, "app/blobs/uploads/" + strings.Repeat("a", 32), "GET, HEAD, PATCH, PUT, DELETE"},
	} {
		rec := e.do(tc.method, repoImages, tc.path, tokWriter)
		wantError(t, tc.method+" "+tc.path, rec, http.StatusMethodNotAllowed, CodeUnsupported)
		if rec.Header().Get("Allow") != tc.allow {
			t.Errorf("%s %s: Allow = %q, want %q", tc.method, tc.path, rec.Header().Get("Allow"), tc.allow)
		}
	}
	// The hosted guard answers first: anonymous clients never write, and
	// its plain-text refusal is translated.
	rec := e.do(http.MethodPost, repoImages, "app/blobs/uploads/", "")
	wantError(t, "anonymous POST", rec, http.StatusUnauthorized, CodeUnauthorized)
	if rec.Header().Get("WWW-Authenticate") != `Basic realm="stowhouse"` {
		t.Errorf("WWW-Authenticate = %q", rec.Header().Get("WWW-Authenticate"))
	}
	wantError(t, "reader POST", e.do(http.MethodPost, repoImages, "app/blobs/uploads/", tokReader), http.StatusForbidden, CodeDenied)
}

func TestAuthorization(t *testing.T) {
	e := newEnv(t, false)
	e.pushImage(repoImages, "acme/app", "1.0", old)
	e.pushImage(repoImages, "other/app", "1.0", old)
	rec := e.get(repoImages, "acme/app/manifests/1.0", "")
	wantError(t, "anonymous", rec, http.StatusUnauthorized, CodeUnauthorized)
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Error("401 without a challenge")
	}
	wantError(t, "bad token", e.get(repoImages, "acme/app/manifests/1.0", "stw_nope"), http.StatusUnauthorized, CodeUnauthorized)
	want(t, "reader", e.get(repoImages, "other/app/manifests/1.0", tokReader), http.StatusOK)
	want(t, "scoped in scope", e.get(repoImages, "acme/app/manifests/1.0", tokScoped), http.StatusOK)
	for _, path := range []string{"other/app/manifests/1.0", "other/app/blobs/" + blob.Sum([]byte("layer of other/app")).String(), "other/app/tags/list"} {
		wantError(t, "scoped out of scope "+path, e.get(repoImages, path, tokScoped), http.StatusForbidden, CodeDenied)
	}
	refused := 0
	for _, l := range e.audit.Lines(t) {
		if l["action"] == meta.ActionHostedRefuse && l["name"] == "other/app" {
			refused++
		}
	}
	if refused != 3 {
		t.Errorf("%d refusals audited, want 3", refused)
	}
}

func TestPolicy(t *testing.T) {
	e := newEnv(t, true)
	fresh, _ := e.pushImage(repoAged, "app", "new", time.Now())
	e.pushImage(repoAged, "app2", "old", old)
	rec := e.get(repoAged, "app/manifests/new", "")
	wantError(t, "fresh manifest", rec, http.StatusForbidden, CodeDenied)
	if !strings.Contains(rec.Body.String(), "app@"+fresh.String()+" is refused by stowhouse policy rule min-age") {
		t.Errorf("refusal body %s", rec.Body.String())
	}
	want(t, "old manifest", e.get(repoAged, "app2/manifests/old", ""), http.StatusOK)
	decided := false
	for _, l := range e.audit.Lines(t) {
		if l["action"] == meta.ActionDecision && l["version"] == fresh.String() && l["decision"] == string(policy.Deny) {
			decided = true
		}
	}
	if !decided {
		t.Errorf("no audited refusal of %s: %v", fresh, e.audit.Lines(t))
	}

	e.pushImage(repoDry, "app", "new", time.Now())
	rec = e.get(repoDry, "app/manifests/new", "")
	want(t, "dry-run manifest", rec, http.StatusOK)
	if got := rec.Header().Get(format.PolicyHeader); got != "dry-run would-refuse min-age" {
		t.Errorf("%s = %q", format.PolicyHeader, got)
	}
}

func TestTagsList(t *testing.T) {
	e := newEnv(t, true)
	for _, tag := range []string{"b", "a", "1.0", "C"} {
		e.pushImage(repoImages, "app", tag, old)
	}
	list := func(query string) (tagList, *httptest.ResponseRecorder) {
		t.Helper()
		rec := e.get(repoImages, "app/tags/list"+query, "")
		var l tagList
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &l); err != nil {
				t.Fatal(err)
			}
		}
		return l, rec
	}
	l, rec := list("")
	want(t, "tags", rec, http.StatusOK)
	if l.Name != "images/app" || !slices.Equal(l.Tags, []string{"1.0", "C", "a", "b"}) || rec.Header().Get("Link") != "" {
		t.Errorf("tags = %+v, Link %q", l, rec.Header().Get("Link"))
	}
	l, rec = list("?n=2")
	if !slices.Equal(l.Tags, []string{"1.0", "C"}) || rec.Header().Get("Link") != `</v2/images/app/tags/list?last=C&n=2>; rel="next"` {
		t.Errorf("first page = %+v, Link %q", l, rec.Header().Get("Link"))
	}
	l, rec = list("?n=2&last=C")
	if !slices.Equal(l.Tags, []string{"a", "b"}) || rec.Header().Get("Link") != "" {
		t.Errorf("last page = %+v, Link %q", l, rec.Header().Get("Link"))
	}
	if l, _ = list("?last=b"); len(l.Tags) != 0 || l.Tags == nil {
		t.Errorf("past the end = %#v", l.Tags)
	}
	if l, rec = list("?n=0"); len(l.Tags) != 0 || l.Tags == nil || rec.Header().Get("Link") != "" {
		t.Errorf("n=0 = %#v, Link %q", l.Tags, rec.Header().Get("Link"))
	}
	for _, q := range []string{"?n=-1", "?n=x"} {
		_, rec = list(q)
		wantError(t, "tags"+q, rec, http.StatusBadRequest, CodeUnsupported)
	}

	// The listing stops at maxTags and links to the rest.
	defer func(n int) { maxTags = n }(maxTags)
	maxTags = 3
	l, rec = list("")
	if !slices.Equal(l.Tags, []string{"1.0", "C", "a"}) || rec.Header().Get("Link") != `</v2/images/app/tags/list?last=a&n=3>; rel="next"` {
		t.Errorf("capped = %+v, Link %q", l, rec.Header().Get("Link"))
	}
	if l, _ = list("?n=100"); len(l.Tags) != 3 {
		t.Errorf("n over the cap = %+v", l)
	}

	// An image with blobs but no tags lists none.
	e.putBlob(repoImages, "untagged", "x")
	rec = e.get(repoImages, "untagged/tags/list", "")
	want(t, "untagged", rec, http.StatusOK)
	if !strings.Contains(rec.Body.String(), `"tags":[]`) {
		t.Errorf("untagged = %s", rec.Body.String())
	}
}

func TestStoreAndBlobFailures(t *testing.T) {
	e := newEnv(t, true)
	d, _ := e.pushImage(repoImages, "app", "1.0", old)
	layer := blob.Sum([]byte("layer of app"))
	e.store.err = errors.New("database down")
	for _, tc := range []struct{ method, path string }{
		{"GetOCITag", "app/manifests/1.0"},
		{"GetOCIManifest", "app/manifests/" + d.String()},
		{"GetOCIBlobLink", "app/blobs/" + layer.String()},
		{"ListOCITags", "app/tags/list"},
		{"HasOCIName", "nobody/tags/list"},
	} {
		e.store.failing = map[string]bool{tc.method: true}
		wantError(t, tc.method, e.get(repoImages, tc.path, ""), http.StatusInternalServerError, CodeUnknown)
	}
	e.store.err = nil

	// Metadata without its blob: the content is gone.
	ghost := e.putBlob(repoImages, "app", "ghost")
	if err := e.blobs.Delete(t.Context(), ghost); err != nil {
		t.Fatal(err)
	}
	wantError(t, "blob missing from the store", e.get(repoImages, "app/blobs/"+ghost.String(), ""), http.StatusInternalServerError, CodeUnknown)
	if err := e.blobs.Delete(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	wantError(t, "GET manifest missing from the store", e.get(repoImages, "app/manifests/1.0", ""), http.StatusInternalServerError, CodeUnknown)
	wantError(t, "HEAD manifest missing from the store", e.do(http.MethodHead, repoImages, "app/manifests/1.0", ""), http.StatusInternalServerError, CodeUnknown)

	// A stream that fails midway aborts the response.
	e.blobs.broken = true
	defer func() {
		if err, _ := recover().(error); !errors.Is(err, http.ErrAbortHandler) {
			t.Errorf("broken stream: recovered %v, want http.ErrAbortHandler", err)
		}
	}()
	e.get(repoImages, "app/blobs/"+layer.String(), "")
	t.Error("a broken stream did not abort")
}

func TestNew(t *testing.T) {
	h := config.DefaultHosted()
	repo := config.Repository{Name: "images", Format: config.FormatOCI, Type: config.TypeHosted, Hosted: &h}
	store := testutil.NewStore()
	eng, err := policy.New(policy.Options{Repo: "images", Store: store})
	if err != nil {
		t.Fatal(err)
	}
	fs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	deps := format.Deps{Hosted: store, OCI: store, Blobs: fs, Policy: eng}
	if _, err := New(repo, deps); err == nil || !strings.Contains(err.Error(), "Audit") {
		t.Errorf("New without audit = %v", err)
	}
	wrong := repo
	wrong.Format = config.FormatGeneric
	if _, err := New(wrong, deps); err == nil {
		t.Error("New accepted a generic repository")
	}
	deps.OCI = nil
	if _, err := New(repo, deps); err == nil || !strings.Contains(err.Error(), "Deps.OCI") {
		t.Errorf("New without OCI = %v", err)
	}
	if _, err := (Format{}).NewHandler(repo, deps); err == nil {
		t.Error("NewHandler built a proxy")
	}
	if (Format{}).Name() != config.FormatOCI || MountPath("images") != "/v2/images/" {
		t.Error("Name or MountPath")
	}
}
