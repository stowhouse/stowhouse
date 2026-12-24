package pypi

import (
	"bytes"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func TestProjectJSON(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge(24 * time.Hour)}})
	resp, body := e.get(t, "/simple/six/", acceptJSON)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Content-Type"); got != mediaJSON {
		t.Errorf("Content-Type %q", got)
	}
	if got := resp.Header.Get("Vary"); got != "Accept, Accept-Encoding, Host" || resp.Header.Get("Cache-Control") != "no-cache" {
		t.Errorf("Vary %q, Cache-Control %q", got, resp.Header.Get("Cache-Control"))
	}
	p := decodePage(t, body)
	if p.Meta.APIVersion != "1.4" || p.Meta.LastSerial == nil || p.Name != "six" {
		t.Errorf("meta %+v name %q", p.Meta, p.Name)
	}
	if !slices.Equal(p.Versions, []string{"1.16.0", "1.17.0"}) {
		t.Errorf("versions %v", p.Versions)
	}
	if len(p.Files) != 4 {
		t.Fatalf("files %v", p.filenames())
	}
	f := p.Files[0]
	if f["filename"] != "six-1.16.0-py2.py3-none-any.whl" ||
		f["url"] != e.repoURL+"/files/six/1.16.0/six-1.16.0-py2.py3-none-any.whl" ||
		f["requires-python"] != ">=2.7, !=3.0.*, !=3.1.*, !=3.2.*" ||
		f["yanked"] != false || f["size"] != float64(11053) ||
		f["upload-time"] != "2021-05-05T14:18:17.237677Z" {
		t.Errorf("file %v", f)
	}
	hashes, _ := f["hashes"].(map[string]any)
	if hashes["sha256"] != "8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254" {
		t.Errorf("hashes %v", hashes)
	}
	cm, _ := f["core-metadata"].(map[string]any)
	if cm["sha256"] != "5507062050801267d9725efb139ae23c2378bf64c8b1cfeab5a7278f12872682" {
		t.Errorf("core-metadata %v", f["core-metadata"])
	}
	// Upstream says six has no attestations: the explicit null is kept,
	// so a client (or a downstream stowhouse) knows it too.
	if prov, ok := f["provenance"]; !ok || prov != nil {
		t.Errorf("provenance = %v, %v; want null", prov, ok)
	}
	if sd := p.Files[1]; sd["core-metadata"] != false || sd["data-dist-info-metadata"] != false {
		t.Errorf("sdist metadata %v", sd)
	}
	for _, f := range p.Files {
		if u, _ := f["url"].(string); !strings.HasPrefix(u, e.repoURL+"/files/six/") {
			t.Errorf("url %q not rewritten", u)
		}
	}
	if lines := e.audit.Lines(t); len(lines) != 0 {
		t.Errorf("allowed versions audited: %v", lines)
	}
}

func TestProjectHTML(t *testing.T) {
	e := newEnv(t, envOptions{})
	for _, tc := range []struct {
		accept, contentType string
	}{
		{"", "text/html; charset=utf-8"},
		{"text/html", "text/html; charset=utf-8"},
		{mediaHTMLv1, mediaHTMLv1},
		{"application/vnd.pypi.simple.v1+json;q=0.1, application/vnd.pypi.simple.v1+html", mediaHTMLv1},
	} {
		var hdr http.Header
		if tc.accept != "" {
			hdr = http.Header{"Accept": {tc.accept}}
		}
		resp, body := e.get(t, "/simple/certifi/", hdr)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != tc.contentType {
			t.Fatalf("Accept %q: status %d, Content-Type %q", tc.accept, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		page := string(body)
		for _, want := range []string{
			`<meta name="pypi:repository-version" content="1.4">`,
			`<title>Links for certifi</title>`,
			`<a href="` + e.repoURL + `/files/certifi/2022.5.18/certifi-2022.5.18-py3-none-any.whl#sha256=`,
			` data-requires-python="&gt;=3.5" data-yanked="Incorrectly claims to support Python 3.5."` +
				` data-core-metadata="sha256=902c2059df152b0697004899032406f8b27d307e4b438d6e33847603cbea2cd2"` +
				` data-dist-info-metadata="sha256=902c2059df152b0697004899032406f8b27d307e4b438d6e33847603cbea2cd2"` +
				`>certifi-2022.5.18-py3-none-any.whl</a><br />`,
			`<a href="` + e.repoURL + `/files/certifi/2022.6.15/certifi-2022.6.15.tar.gz#sha256=`,
		} {
			if !strings.Contains(page, want) {
				t.Errorf("Accept %q: page lacks %q\n%s", tc.accept, want, page)
			}
		}
		if strings.Contains(page, "files.pythonhosted.org") || strings.Count(page, "<a href=") != 6 {
			t.Errorf("Accept %q: links\n%s", tc.accept, page)
		}
	}
	resp, body := e.get(t, "/simple/six/", http.Header{"Accept": {"application/json"}})
	if resp.StatusCode != http.StatusNotAcceptable || resp.Header.Get("Vary") != "Accept" {
		t.Errorf("unacceptable: status %d %s", resp.StatusCode, body)
	}
}

// TestProjectHTMLEscaping feeds hostile values through every HTML output
// and checks none of them escape their attribute or element.
func TestProjectHTMLEscaping(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.idx.set("/simple/evil/", []byte(`{"meta":{"api-version":"1.1"},"name":"evil",`+
		`"project-status":{"status":"x\"><b>","reason":"<i>"},"files":[`+
		`{"filename":"evil-1.0.tar.gz","url":"https://files.pythonhosted.org/x\"><script>/evil-1.0.tar.gz",`+
		`"hashes":{"sha256":"ab\"cd","md5":"00"},"requires-python":"<script>&\"'","yanked":"</a><script>"}]}`))
	resp, body := e.get(t, "/simple/evil/", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	page := string(body)
	if strings.Contains(page, "<script>") || strings.Contains(page, "<b>") || strings.Contains(page, "<i>") ||
		strings.Contains(page, `"ab`) || strings.Contains(page, ".tar.gz#") {
		t.Errorf("unescaped upstream value:\n%s", page)
	}
	if !strings.Contains(page, `data-requires-python="&lt;script&gt;&amp;&#34;&#39;"`) {
		t.Errorf("requires-python not escaped as expected:\n%s", page)
	}
}

func TestProjectRedirects(t *testing.T) {
	e := newEnv(t, envOptions{})
	for path, want := range map[string]string{
		"/simple/Typing_Extensions/": "/simple/typing-extensions/",
		"/simple/typing.extensions":  "/simple/typing-extensions/",
		"/simple/six":                "/simple/six/",
	} {
		resp, _ := e.get(t, path, nil)
		if resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != e.repoURL+want {
			t.Errorf("%s: status %d Location %q", path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	resp, body := e.get(t, "/simple/typing-extensions/", acceptJSON)
	p := decodePage(t, body)
	if resp.StatusCode != http.StatusOK || len(p.Files) != 4 || !slices.Equal(p.Versions, []string{"4.12.2", "4.13.0"}) {
		t.Errorf("status %d files %v versions %v", resp.StatusCode, p.filenames(), p.Versions)
	}
	for _, path := range []string{"/simple/", "/simple/-bad/", "/other", "/simple/a/b/", "/files/six/1.0/x.exe"} {
		if resp, _ := e.get(t, path, nil); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d", path, resp.StatusCode)
		}
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, e.repoURL+"/simple/six/", nil)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Body.Close()
	if r.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST: status %d", r.StatusCode)
	}
}

func TestProjectMinAgeRefusal(t *testing.T) {
	pub := fixtureUploadTime(t, "six-1.17.0-py2.py3-none-any.whl")
	e := newEnv(t, envOptions{rules: []config.Rule{minAge(7 * 24 * time.Hour)}, now: pub.Add(time.Hour)})
	resp, body := e.get(t, "/simple/six/", acceptJSON)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	p := decodePage(t, body)
	if !slices.Equal(p.Versions, []string{"1.16.0"}) ||
		!slices.Equal(p.filenames(), []string{"six-1.16.0-py2.py3-none-any.whl", "six-1.16.0.tar.gz"}) {
		t.Errorf("versions %v files %v", p.Versions, p.filenames())
	}
	lines := e.audit.Lines(t)
	if len(lines) != 1 || lines[0]["coords"] != "pypi:six@1.17.0" || lines[0]["decision"] != "deny" ||
		lines[0]["rule"] != "min-age" {
		t.Errorf("audit lines %v", lines)
	}
}

func TestProjectAllRefused(t *testing.T) {
	e := newEnv(t, envOptions{
		rules:     []config.Rule{osvRule()},
		malicious: []meta.MaliciousRecord{malAll("iniconfig", "MAL-2099-1")},
	})
	resp, body := e.get(t, "/simple/iniconfig/", acceptJSON)
	if resp.StatusCode != http.StatusForbidden ||
		!strings.Contains(string(body), "every version of iniconfig is refused by stowhouse policy; iniconfig==1.1.1 refused by osv:") ||
		!strings.Contains(string(body), "MAL-2099-1") {
		t.Errorf("status %d %s", resp.StatusCode, body)
	}
	if n := len(e.audit.Lines(t)); n != 3 {
		t.Errorf("%d audit lines, want 3", n)
	}
}

func TestProjectDryRunAudited(t *testing.T) {
	pub := fixtureUploadTime(t, "six-1.17.0-py2.py3-none-any.whl")
	rule := minAge(7 * 24 * time.Hour)
	rule.DryRun = true
	e := newEnv(t, envOptions{rules: []config.Rule{rule}, now: pub.Add(time.Hour)})
	_, body := e.get(t, "/simple/six/", acceptJSON)
	if p := decodePage(t, body); len(p.Files) != 4 {
		t.Errorf("dry-run removed files: %v", p.filenames())
	}
	lines := e.audit.Lines(t)
	if len(lines) != 1 || lines[0]["coords"] != "pypi:six@1.17.0" || lines[0]["decision"] != "allow" {
		t.Errorf("audit lines %v", lines)
	}
}

func TestProjectETag(t *testing.T) {
	e := newEnv(t, envOptions{})
	resp, _ := e.get(t, "/simple/six/", acceptJSON)
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("no ETag")
	}
	if resp, _ := e.get(t, "/simple/six/", http.Header{"Accept": {mediaJSON}, "If-None-Match": {etag}}); resp.StatusCode != http.StatusNotModified {
		t.Errorf("If-None-Match: status %d", resp.StatusCode)
	}
	if resp, _ := e.get(t, "/simple/six/", http.Header{"If-None-Match": {etag}}); resp.StatusCode != http.StatusOK {
		t.Errorf("HTML with the JSON ETag: status %d", resp.StatusCode)
	}
}

func TestProjectUpstreamErrors(t *testing.T) {
	e := newEnv(t, envOptions{})
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"html page", "<html></html>", http.StatusBadGateway},
		{"api-version 2", `{"meta":{"api-version":"2.0"},"files":[]}`, http.StatusBadGateway},
		{"no files", `{"meta":{"api-version":"1.0"}}`, http.StatusBadGateway},
		{"duplicate file", `{"meta":{"api-version":"1.0"},"files":[{"filename":"d-1.0.tar.gz","url":"u","hashes":{}},{"filename":"d-1.0.tar.gz","url":"v","hashes":{}}]}`, http.StatusBadGateway},
		{"empty", `{"meta":{"api-version":"1.0"},"name":"empty","files":[]}`, http.StatusOK},
	} {
		project := strings.ReplaceAll(tc.name, " ", "-")
		e.idx.set("/simple/"+project+"/", []byte(tc.body))
		if resp, body := e.get(t, "/simple/"+project+"/", acceptJSON); resp.StatusCode != tc.status {
			t.Errorf("%s: status %d %s", tc.name, resp.StatusCode, body)
		}
	}
	if resp, _ := e.get(t, "/simple/no-such-project/", nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("missing project: status %d", resp.StatusCode)
	}
	e.idx.setStatus(http.StatusInternalServerError)
	if resp, _ := e.get(t, "/simple/iniconfig/", nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("upstream down: status %d", resp.StatusCode)
	}
}

func TestFile(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge(24 * time.Hour)}})
	const file = "six-1.17.0-py2.py3-none-any.whl"
	want := readFixture(t, "files/"+file)
	for i := range 2 { // miss, then hit
		resp, body := e.get(t, "/files/six/1.17.0/"+file, nil)
		if resp.StatusCode != http.StatusOK || !bytes.Equal(body, want) {
			t.Fatalf("request %d: status %d, %d bytes: %s", i, resp.StatusCode, len(body), body)
		}
		if resp.Header.Get("Content-Type") != "application/octet-stream" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("Content-Type %q, X-Content-Type-Options %q", resp.Header.Get("Content-Type"), resp.Header.Get("X-Content-Type-Options"))
		}
	}
	resp, body := e.get(t, "/files/six/1.17.0/"+file+".metadata", nil)
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, readFixture(t, "files/"+file+".metadata")) {
		t.Fatalf("metadata: status %d %s", resp.StatusCode, body)
	}
	if got := e.idx.fileRequests(); !slices.Equal(got, []string{
		"files.pythonhosted.org /packages/b7/ce/149a00dd41f10bc29e5921b496af8b574d8413afcd5e30dfa0ed46c2cc5e/" + file,
		"files.pythonhosted.org /packages/b7/ce/149a00dd41f10bc29e5921b496af8b574d8413afcd5e30dfa0ed46c2cc5e/" + file + ".metadata",
	}) {
		t.Errorf("upstream file requests %v", got)
	}
	lines := e.audit.Lines(t)
	if len(lines) != 3 {
		t.Fatalf("audit lines %v", lines)
	}
	if l := lines[0]; l["action"] != "serve" || l["coords"] != "pypi:six@1.17.0" || l["cache"] != "miss" ||
		l["decision"] != "allow" || l["size"] != float64(len(want)) {
		t.Errorf("first serve %v", l)
	}
	if l := lines[1]; l["cache"] != "hit" {
		t.Errorf("second serve %v", l)
	}
}

// TestFileETag checks that a file request whose If-None-Match holds the
// file's digest ETag gets a 304 with no body.
func TestFileETag(t *testing.T) {
	e := newEnv(t, envOptions{})
	const file = "six-1.17.0-py2.py3-none-any.whl"
	const path = "/files/six/1.17.0/" + file
	resp, _ := e.get(t, path, nil)
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("no ETag")
	}
	resp, body := e.get(t, path, http.Header{"If-None-Match": {etag}})
	if resp.StatusCode != http.StatusNotModified || len(body) != 0 {
		t.Fatalf("status %d, %d bytes", resp.StatusCode, len(body))
	}
	if resp.Header.Get("ETag") != etag {
		t.Errorf("304 ETag %q, want %q", resp.Header.Get("ETag"), etag)
	}
	resp, body = e.get(t, path, http.Header{"If-None-Match": {`"sha256:other"`}})
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, readFixture(t, "files/"+file)) {
		t.Fatalf("non-matching ETag: status %d, %d bytes", resp.StatusCode, len(body))
	}
}

func TestFileRefused(t *testing.T) {
	pub := fixtureUploadTime(t, "six-1.17.0-py2.py3-none-any.whl")
	e := newEnv(t, envOptions{rules: []config.Rule{minAge(7 * 24 * time.Hour)}, now: pub.Add(time.Hour)})
	for _, file := range []string{"six-1.17.0-py2.py3-none-any.whl", "six-1.17.0-py2.py3-none-any.whl.metadata"} {
		resp, body := e.get(t, "/files/six/1.17.0/"+file, nil)
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" ||
			!strings.Contains(string(body), "six==1.17.0 ("+file+") is refused by stowhouse policy rule min-age: ") ||
			!strings.Contains(string(body), "under the minimum age") {
			t.Errorf("%s: status %d %s", file, resp.StatusCode, body)
		}
	}
	if got := e.idx.fileRequests(); len(got) != 0 {
		t.Errorf("refused files fetched upstream: %v", got)
	}
	lines := e.audit.Lines(t)
	if len(lines) != 2 || lines[0]["action"] != "decision" || lines[0]["decision"] != "deny" {
		t.Errorf("audit lines %v", lines)
	}
	// 1.16.0 is old enough.
	if resp, _ := e.get(t, "/files/six/1.16.0/six-1.16.0-py2.py3-none-any.whl", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("allowed file: status %d", resp.StatusCode)
	}
}

func TestFileErrors(t *testing.T) {
	e := newEnv(t, envOptions{})
	for _, tc := range []struct {
		path   string
		status int
	}{
		{"/files/six/9.0.0/six-9.0.0-py2.py3-none-any.whl", http.StatusNotFound},   // not listed
		{"/files/six/1.16.0/six-1.17.0-py2.py3-none-any.whl", http.StatusNotFound}, // version mismatch
		{"/files/Six/1.17.0/six-1.17.0-py2.py3-none-any.whl", http.StatusNotFound}, // not normalised
		{"/files/six/1.17.0/six-1.17.0.tar.gz.metadata", http.StatusNotFound},      // no core metadata
		{"/files/six/1.17.0/six-1.17.0.tar.gz", http.StatusNotFound},               // listed, upstream 404
		{"/files/no-such/1.0/no_such-1.0.tar.gz", http.StatusNotFound},
	} {
		if resp, body := e.get(t, tc.path, nil); resp.StatusCode != tc.status {
			t.Errorf("%s: status %d %s", tc.path, resp.StatusCode, body)
		}
	}
	// Tampered bytes fail the page's sha256.
	e.idx.set("/packages/9b/dd/b3c12c6d707058fa947864b67f0c4e0c39ef8610988d7baea9578f3c48f3/iniconfig-1.1.1-py2.py3-none-any.whl",
		[]byte("not the published wheel"))
	resp, body := e.get(t, "/files/iniconfig/1.1.1/iniconfig-1.1.1-py2.py3-none-any.whl", nil)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "integrity") {
		t.Errorf("tampered: status %d %s", resp.StatusCode, body)
	}
}

// TestFileHostNotAllowed checks file URLs are fetched only from the
// upstream host or artifact_hosts, and that relative URLs resolve against
// the page.
func TestFileHostNotAllowed(t *testing.T) {
	page := func(url string) []byte {
		return []byte(`{"meta":{"api-version":"1.1"},"name":"iniconfig","files":[{"filename":"iniconfig-2.0.0-py3-none-any.whl",` +
			`"url":"` + url + `","hashes":{"sha256":"b6a85871a79d2e3b22d2d1b94ac2824226a63c6b741c88f7ae975f18b6778374"},` +
			`"upload-time":"2023-01-07T11:08:09.864484Z"}]}`)
	}
	const file = "/files/iniconfig/2.0.0/iniconfig-2.0.0-py3-none-any.whl"
	for _, tc := range []struct {
		name   string
		hosts  []string
		url    string
		status int
	}{
		{"metadata endpoint", nil, "https://169.254.169.254/iniconfig-2.0.0-py3-none-any.whl", http.StatusBadGateway},
		{"plain http artifact host", nil, "http://files.pythonhosted.org/iniconfig-2.0.0-py3-none-any.whl", http.StatusBadGateway},
		{"artifact_hosts emptied", []string{}, "https://files.pythonhosted.org/p/iniconfig-2.0.0-py3-none-any.whl", http.StatusBadGateway},
		{"relative to the page", []string{}, "../../packages/iniconfig-2.0.0-py3-none-any.whl#sha256=x", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envOptions{artifactHosts: tc.hosts})
			e.idx.set("/simple/iniconfig/", page(tc.url))
			resp, body := e.get(t, file, nil)
			if resp.StatusCode != tc.status {
				t.Fatalf("status %d %s", resp.StatusCode, body)
			}
			got := e.idx.fileRequests()
			if tc.status != http.StatusOK && len(got) != 0 {
				t.Errorf("requested %v", got)
			}
			if tc.status == http.StatusOK && (len(got) != 1 || !strings.HasSuffix(got[0], " /packages/iniconfig-2.0.0-py3-none-any.whl")) {
				t.Errorf("requested %v", got)
			}
		})
	}
}

func TestHandlerRequiresDeps(t *testing.T) {
	if _, err := New(config.Repository{Name: "x", Format: config.FormatPyPI}, format.Deps{}); err == nil {
		t.Error("New accepted empty deps")
	}
	if (Format{}).Name() != config.FormatPyPI {
		t.Error("Name")
	}
}

// TestPerFileMinAge covers a file added to a release after the release was
// first published: the version is old enough (its earliest file is), the
// newer file is not, so that file alone is dropped and refused.
func TestPerFileMinAge(t *testing.T) {
	const wheel, sdist = "six-1.17.0-py2.py3-none-any.whl", "six-1.17.0.tar.gz"
	week := 7 * 24 * time.Hour
	// One second before the sdist (uploaded two seconds after the wheel)
	// reaches the minimum age.
	now := fixtureUploadTime(t, sdist).Add(week - time.Second)

	t.Run("enforced", func(t *testing.T) {
		e := newEnv(t, envOptions{rules: []config.Rule{minAge(week)}, now: now})
		_, body := e.get(t, "/simple/six/", acceptJSON)
		p := decodePage(t, body)
		if got := p.filenames(); slices.Contains(got, sdist) || !slices.Contains(got, wheel) {
			t.Errorf("files %v: want %s dropped and %s kept", got, sdist, wheel)
		}
		if !slices.Equal(p.Versions, []string{"1.16.0", "1.17.0"}) {
			t.Errorf("versions %v", p.Versions)
		}
		_, html := e.get(t, "/simple/six/", nil)
		if strings.Contains(string(html), sdist) {
			t.Errorf("HTML page lists the refused file")
		}
		lines := e.audit.Lines(t)
		if len(lines) != 2 { // once per page request
			t.Fatalf("audit lines %v", lines)
		}
		if l := lines[0]; l["decision"] != "deny" || l["rule"] != "min-age" || l["coords"] != "pypi:six@1.17.0" ||
			!strings.Contains(l["reason"].(string), "file "+sdist+" uploaded 2024-12-04T17:35:28Z") { //nolint:forcetypeassert // Test.
			t.Errorf("audit line %v", l)
		}

		resp, body := e.get(t, "/files/six/1.17.0/"+sdist, nil)
		if resp.StatusCode != http.StatusForbidden ||
			!strings.Contains(string(body), "six==1.17.0 ("+sdist+") is refused by stowhouse policy rule min-age: file "+sdist+" uploaded") {
			t.Errorf("sdist download: status %d %s", resp.StatusCode, body)
		}
		if resp, _ := e.get(t, "/files/six/1.17.0/"+wheel, nil); resp.StatusCode != http.StatusOK {
			t.Errorf("wheel download: status %d", resp.StatusCode)
		}
		if got := e.idx.fileRequests(); len(got) != 1 || !strings.HasSuffix(got[0], wheel) {
			t.Errorf("upstream file requests %v", got)
		}
		lines = e.audit.Lines(t)
		if len(lines) != 4 || lines[2]["action"] != "decision" || lines[2]["decision"] != "deny" || lines[3]["action"] != "serve" {
			t.Errorf("audit lines after downloads %v", lines)
		}
		// Left out of two pages, then asked for.
		checkAsked(t, e, meta.AskedListing, meta.AskedListing, meta.AskedVersion)
	})

	t.Run("dry run", func(t *testing.T) {
		rule := minAge(week)
		rule.DryRun = true
		e := newEnv(t, envOptions{rules: []config.Rule{rule}, now: now})
		_, body := e.get(t, "/simple/six/", acceptJSON)
		if got := decodePage(t, body).filenames(); !slices.Contains(got, sdist) {
			t.Errorf("dry-run dropped the file: %v", got)
		}
		lines := e.audit.Lines(t)
		if len(lines) != 1 || lines[0]["decision"] != "allow" || lines[0]["dry_run"] != true ||
			!strings.Contains(lines[0]["reason"].(string), "file "+sdist) { //nolint:forcetypeassert // Test.
			t.Errorf("audit lines %v", lines)
		}
	})

	t.Run("version young too", func(t *testing.T) {
		// When the version itself is under the minimum age it is refused as
		// a whole; files are not judged (or audited) one by one.
		e := newEnv(t, envOptions{rules: []config.Rule{minAge(week)}, now: now.Add(-time.Hour)})
		_, body := e.get(t, "/simple/six/", acceptJSON)
		if p := decodePage(t, body); !slices.Equal(p.Versions, []string{"1.16.0"}) {
			t.Errorf("versions %v", p.Versions)
		}
		if lines := e.audit.Lines(t); len(lines) != 1 || strings.Contains(lines[0]["reason"].(string), "file ") { //nolint:forcetypeassert // Test.
			t.Errorf("audit lines %v", lines)
		}
	})
}

// TestPerFileMinAgeNoUploadTime checks on_error for a file without an
// upload-time in a release whose other file has one.
func TestPerFileMinAgeNoUploadTime(t *testing.T) {
	const page = `{"meta":{"api-version":"1.1"},"name":"d","files":[
		{"filename":"d-1.0.tar.gz","url":"https://files.pythonhosted.org/d-1.0.tar.gz","hashes":{},"upload-time":"2020-01-01T00:00:00Z"},
		{"filename":"d-1.0-py3-none-any.whl","url":"https://files.pythonhosted.org/d-1.0-py3-none-any.whl","hashes":{}}]}`
	for _, tc := range []struct {
		onError string
		want    []string
	}{
		{config.FailOpen, []string{"d-1.0.tar.gz", "d-1.0-py3-none-any.whl"}},
		{config.FailClosed, []string{"d-1.0.tar.gz"}},
	} {
		t.Run(tc.onError, func(t *testing.T) {
			rule := minAge(24 * time.Hour)
			rule.OnError = tc.onError
			e := newEnv(t, envOptions{rules: []config.Rule{rule}})
			e.idx.set("/simple/d/", []byte(page))
			resp, body := e.get(t, "/simple/d/", acceptJSON)
			if got := decodePage(t, body).filenames(); resp.StatusCode != http.StatusOK || !slices.Equal(got, tc.want) {
				t.Errorf("status %d, files %v, want %v", resp.StatusCode, got, tc.want)
			}
		})
	}
}

// checkAsked checks what the refusals recorded in e, oldest first, say was
// asked for.
func checkAsked(t *testing.T, e *env, want ...string) {
	t.Helper()
	var asked []string
	for deadline := time.Now().Add(10 * time.Second); len(asked) < len(want) && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		es, err := e.events.ListAudit(t.Context(), meta.AuditFilter{Decision: "deny"})
		if err != nil {
			t.Fatal(err)
		}
		asked = nil
		for _, ev := range es {
			asked = append(asked, ev.Asked)
		}
	}
	if !slices.Equal(asked, want) {
		t.Errorf("the refusals are recorded as asked for in %q, want %q", asked, want)
	}
}
