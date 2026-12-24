package helm

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const hostedRepos = `
  - {name: charts, format: helm, type: hosted}
  - {name: redeploy, format: helm, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: frozen, format: helm, type: hosted, hosted: {deployment: read_only}}
  - {name: quota, format: helm, type: hosted, quota: {max_bytes: 10}}
  - {name: small, format: helm, type: hosted, hosted: {max_upload_bytes: 64}}
  - {name: mit, format: helm, type: hosted, policy: [licences]}
  - {name: young, format: helm, type: hosted, policy: [min-age]}`

func TestHostedPublish(t *testing.T) {
	e := newEnv(t, hostedRepos)
	e.wantIndex("charts", tokReader, "")
	b := fakeupstream.HelmChart(t, "web", "1.0.0", "keywords: [http]\n")
	// The file name alone says where the chart goes.
	rec := e.want(http.StatusCreated, `"sha256":"`+hexSum(b)+`"`, http.MethodPut, "charts", "web-1.0.0.tgz", tokWriter, b)
	if loc := rec.Header().Get("Location"); loc != "/repository/charts/charts/web/web-1.0.0.tgz" {
		t.Errorf("Location = %q", loc)
	}
	e.push("charts", "web", "1.1.0-rc.1", "")
	e.push("charts", "acme-api", "0.2.0", "")
	e.wantIndex("charts", tokReader, "acme-api@0.2.0 web@1.1.0-rc.1 web@1.0.0")
	x := e.index("charts", tokReader)
	if got := x.Entries["web"][1]; got.Digest != hexSum(b) || got.Description != "The web chart" || got.Created == "" {
		t.Errorf("entry = %+v", got)
	}
	if x.ServerInfo.ContextPath != "/base/repository/charts" {
		t.Errorf("contextPath = %q", x.ServerInfo.ContextPath)
	}
	if got := e.want(http.StatusOK, "", http.MethodGet, "charts", "charts/web/web-1.0.0.tgz", tokReader, nil); !bytes.Equal(got.Body.Bytes(), b) {
		t.Error("the chart served is not the one uploaded")
	}
	// A reader of acme-* sees and gets only those charts.
	e.wantIndex("charts", tokScoped, "acme-api@0.2.0")
	e.want(http.StatusForbidden, "", http.MethodGet, "charts", "charts/web/web-1.0.0.tgz", tokScoped, nil)
	e.want(http.StatusForbidden, "", http.MethodPut, "charts", "web-3.0.0.tgz", tokScoped, b)

	// The same index bytes for the same charts.
	one := e.want(http.StatusOK, "", http.MethodGet, "charts", indexFile, tokReader, nil).Body.String()
	e.raw["charts"].(*HostedHandler).snap = nil
	if two := e.want(http.StatusOK, "", http.MethodGet, "charts", indexFile, tokReader, nil).Body.String(); one != two {
		t.Errorf("two builds of one index differ:\n%s\n%s", one, two)
	}
}

func TestHostedRefusals(t *testing.T) {
	e := newEnv(t, hostedRepos)
	b := e.push("charts", "web", "1.0.0", "")
	const p = "charts/web/web-1.0.0.tgz"
	e.want(http.StatusConflict, "", http.MethodPut, "charts", p, tokWriter, b)
	for _, same := range []string{"v1.0.0", "1.0.0+b2"} {
		e.want(http.StatusConflict, "exists as 1.0.0", http.MethodPut, "charts", "web-"+same+".tgz", tokWriter, fakeupstream.HelmChart(t, "web", same, ""))
	}
	e.want(http.StatusBadRequest, "Chart.yaml is web 1.0.0", http.MethodPut, "charts", "web-2.0.0.tgz", tokWriter, b)
	e.want(http.StatusBadRequest, "Chart.yaml is web 1.0.0", http.MethodPut, "charts", "api-1.0.0.tgz", tokWriter, b)
	e.want(http.StatusBadRequest, "not a chart archive", http.MethodPut, "charts", "web-2.0.0.tgz", tokWriter, []byte("hello"))
	e.want(http.StatusBadRequest, "<chart>-<version>.tgz", http.MethodPut, "charts", "web.tgz", tokWriter, b)
	e.want(http.StatusForbidden, "", http.MethodPut, "charts", "web-2.0.0.tgz", tokReader, b)
	e.want(http.StatusUnauthorized, "", http.MethodPut, "charts", "web-2.0.0.tgz", "", b)
	e.want(http.StatusRequestEntityTooLarge, "", http.MethodPut, "small", p, tokWriter, b)
	e.want(http.StatusMethodNotAllowed, "read-only", http.MethodPut, "frozen", p, tokWriter, b)
	if rec := e.do(http.MethodPut, "quota", p, tokWriter, b); rec.Code < 400 {
		t.Errorf("over quota = %d", rec.Code)
	}
	e.want(http.StatusForbidden, "licences", http.MethodPut, "mit", p, tokWriter, b)
	e.push("mit", "web", "1.0.0", "annotations:\n  artifacthub.io/license: MIT\n")
	e.wantIndex("mit", tokReader, "web@1.0.0")
	e.push("young", "web", "1.0.0", "")
	e.wantIndex("young", tokReader, "")
	e.want(http.StatusForbidden, "min-age", http.MethodGet, "young", p, tokReader, nil)
	if e.audited(meta.ActionHostedRefuse, "helm:web@1.0.0", "") == 0 {
		t.Error("refused uploads are not audited")
	}
	e.want(http.StatusMethodNotAllowed, "", http.MethodPost, "charts", p, tokWriter, b)
	e.want(http.StatusNotFound, "", http.MethodGet, "charts", "charts/web/web-5.0.0.tgz", tokReader, nil)
	e.wantIndex("charts", tokReader, "web@1.0.0")

	// A chart whose name could be split in two places goes to its path.
	odd := fakeupstream.HelmChart(t, "a-1.0.0", "2.0.0", "")
	e.want(http.StatusBadRequest, "PUT it to charts/a-1.0.0/a-1.0.0-2.0.0.tgz", http.MethodPut, "charts", "a-1.0.0-2.0.0.tgz", tokWriter, odd)
	e.want(http.StatusCreated, "", http.MethodPut, "charts", "charts/a-1.0.0/a-1.0.0-2.0.0.tgz", tokWriter, odd)
}

func TestHostedProvenance(t *testing.T) {
	e := newEnv(t, hostedRepos)
	const p = "charts/web/web-1.0.0.tgz"
	b := fakeupstream.HelmChart(t, "web", "1.0.0", "")
	prov := []byte("files:\n  web-1.0.0.tgz: sha256:" + hexSum(b) + "\n")
	e.want(http.StatusConflict, "before its provenance", http.MethodPut, "charts", p+".prov", tokWriter, prov)
	for _, repo := range []string{"charts", "redeploy"} {
		e.push(repo, "web", "1.0.0", "")
		e.want(http.StatusBadRequest, "does not state the SHA-256", http.MethodPut, repo, p+".prov", tokWriter, []byte("sha256:"+strings.Repeat("0", 64)))
		e.want(http.StatusCreated, "", http.MethodPut, repo, p+".prov", tokWriter, prov)
		e.want(http.StatusOK, "sha256:", http.MethodGet, repo, p+".prov", tokReader, nil)
	}
	e.want(http.StatusConflict, "", http.MethodPut, "charts", p+".prov", tokWriter, prov)
	e.want(http.StatusRequestEntityTooLarge, "", http.MethodPut, "redeploy", p+".prov", tokWriter, make([]byte, maxProvBytes+1))
	// The chart's metadata survives the provenance file.
	e.wantIndex("charts", tokReader, "web@1.0.0")

	// A replaced chart loses the provenance file of the one before.
	e.want(http.StatusOK, "", http.MethodPut, "redeploy", p, tokWriter, fakeupstream.HelmChart(t, "web", "1.0.0", "home: https://x.example\n"))
	e.want(http.StatusNotFound, "", http.MethodGet, "redeploy", p+".prov", tokReader, nil)

	e.want(http.StatusForbidden, "", http.MethodDelete, "charts", p, tokWriter, nil)
	e.want(http.StatusNoContent, "", http.MethodDelete, "charts", p+".prov", tokDeleter, nil)
	e.wantIndex("charts", tokReader, "web@1.0.0")
	e.want(http.StatusCreated, "", http.MethodPut, "charts", p+".prov", tokWriter, prov)
	e.want(http.StatusNoContent, "", http.MethodDelete, "charts", p, tokDeleter, nil)
	e.wantIndex("charts", tokReader, "")
	e.want(http.StatusNotFound, "", http.MethodGet, "charts", p+".prov", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodDelete, "charts", p, tokDeleter, nil)
}

// form is a multipart body of name, file name, content triples.
func form(t *testing.T, parts ...string) (body []byte, contentType string) {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	for i := 0; i+2 < len(parts); i += 3 {
		w, err := mw.CreateFormFile(parts[i], parts[i+1])
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(parts[i+2]))
	}
	_ = mw.Close()
	return b.Bytes(), mw.FormDataContentType()
}

// TestChartMuseumPush sends what helm cm-push does.
func TestChartMuseumPush(t *testing.T) {
	e := newEnv(t, hostedRepos)
	b := fakeupstream.HelmChart(t, "acme-web", "1.0.0", "")
	push := func(token string, parts ...string) *httptest.ResponseRecorder {
		body, ct := form(t, parts...)
		return e.do(http.MethodPost, "charts", pushPath+"?force", token, body, "Content-Type", ct)
	}
	want := func(rec *httptest.ResponseRecorder, status int, sub string) {
		t.Helper()
		if rec.Code != status || !strings.Contains(rec.Body.String(), sub) || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("got %d %q %s, want %d with %q as JSON", rec.Code, rec.Header().Get("Content-Type"), rec.Body, status, sub)
		}
	}
	prov := "acme-web-1.0.0.tgz: sha256:" + hexSum(b)
	if rec := push(tokReader, "chart", "acme-web-1.0.0.tgz", string(b)); rec.Code != http.StatusForbidden {
		t.Fatalf("a reader's push = %d", rec.Code)
	}
	if rec := push(tokScoped, "chart", "web-1.0.0.tgz", string(b)); rec.Code != http.StatusForbidden {
		t.Fatalf("a push outside the token's paths = %d", rec.Code)
	}
	want(push(tokWriter, "file", "x", "y"), http.StatusBadRequest, "no field")
	want(push(tokWriter, "chart", "acme-web.tgz", string(b)), http.StatusBadRequest, "SemVer")
	want(push(tokWriter, "chart", "acme-web-1.0.0.tgz", string(b), "prov", "x", "nothing"), http.StatusBadRequest, "SHA-256")
	want(push(tokScoped, "chart", "acme-web-1.0.0.tgz", string(b), "prov", "acme-web-1.0.0.tgz.prov", prov), http.StatusCreated, `"saved":true`)
	want(push(tokWriter, "chart", "acme-web-1.0.0.tgz", string(b)), http.StatusConflict, "error") // ?force or not
	want(e.do(http.MethodPost, "charts", pushPath, tokWriter, b, "Content-Type", "application/gzip"), http.StatusBadRequest, "multipart")
	want(e.do(http.MethodGet, "charts", pushPath, tokWriter, nil), http.StatusMethodNotAllowed, "index.yaml")
	e.wantIndex("charts", tokReader, "acme-web@1.0.0")
	e.want(http.StatusOK, prov, http.MethodGet, "charts", "charts/acme-web/acme-web-1.0.0.tgz.prov", tokReader, nil)
}

// TestHostedIndexReadsChangedChartsOnly checks that a publish to a large
// repository costs its own chart's versions, not every chart's, and that
// readers and publishers may work at once.
func TestHostedIndexReadsChangedChartsOnly(t *testing.T) {
	e := newEnv(t, hostedRepos)
	for i := range 5 {
		e.push("charts", fmt.Sprintf("c%d", i), "1.0.0", "")
	}
	_ = e.index("charts", tokReader)
	h := e.raw["charts"].(*HostedHandler)
	before := h.snap.charts
	e.push("charts", "c3", "1.1.0", "")
	e.wantIndex("charts", tokReader, "c0@1.0.0 c1@1.0.0 c2@1.0.0 c3@1.1.0 c3@1.0.0 c4@1.0.0")
	for n, c := range h.snap.charts {
		if reused := c.chart == before[n].chart; reused != (n != "c3") {
			t.Errorf("chart %s: reused %v", n, reused)
		}
	}
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			b := fakeupstream.HelmChart(t, "c0", fmt.Sprintf("2.%d.0", i), "")
			if rec := e.do(http.MethodPut, "charts", fmt.Sprintf("c0-2.%d.0.tgz", i), tokWriter, b); rec.Code != http.StatusCreated {
				t.Errorf("PUT = %d", rec.Code)
			}
		})
		wg.Go(func() { e.do(http.MethodGet, "charts", indexFile, tokReader, nil) })
	}
	wg.Wait()
	if got := len(e.index("charts", tokReader).Entries["c0"]); got != 5 {
		t.Errorf("c0 has %d versions, want 5", got)
	}
}

func TestHostedMountOnly(t *testing.T) {
	e := newEnv(t, hostedRepos)
	e.want(http.StatusNotFound, "", http.MethodGet, "charts", "charts%2fweb/web-1.0.0.tgz", tokReader, nil)
	if format.MountPath("charts") != "/repository/charts/" {
		t.Fatal("the mount moved")
	}
}
