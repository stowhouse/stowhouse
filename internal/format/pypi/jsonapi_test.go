package pypi

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// jsonDoc decodes a JSON API document for assertions.
type jsonDoc struct {
	Info            map[string]any              `json:"info"`
	URLs            []map[string]any            `json:"urls"`
	Releases        map[string][]map[string]any `json:"releases"`
	Vulnerabilities []map[string]any            `json:"vulnerabilities"`
	LastSerial      *int64                      `json:"last_serial"`
	// members are the top-level member names.
	members []string
}

func decodeJSONDoc(t *testing.T, b []byte) jsonDoc {
	t.Helper()
	var d jsonDoc
	var m map[string]json.RawMessage
	if err := errors.Join(json.Unmarshal(b, &d), json.Unmarshal(b, &m)); err != nil {
		t.Fatalf("decode: %v\n%.500s", err, b)
	}
	for name := range m {
		d.members = append(d.members, name)
	}
	slices.Sort(d.members)
	return d
}

// files are the file names of every release.
func (d jsonDoc) files() []string {
	out := []string{}
	for _, fs := range d.Releases {
		for _, f := range fs {
			out = append(out, f["filename"].(string)) //nolint:forcetypeassert // Test: a panic is a failure.
		}
	}
	slices.Sort(out)
	return out
}

func (e *env) jsonDoc(t *testing.T, p string) jsonDoc {
	t.Helper()
	resp, body := e.get(t, p, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("GET %s = %d %v %s", p, resp.StatusCode, resp.Header, body)
	}
	return decodeJSONDoc(t, body)
}

// withJSONAPI has e's upstream serve the recorded JSON API documents.
func withJSONAPI(t *testing.T, e *env) *env {
	t.Helper()
	for _, v := range []string{"six/1.17.0", "six/1.16.0", "iniconfig/2.1.0"} {
		e.idx.set("/pypi/"+v+"/json", readFixture(t, "json/"+strings.Replace(v, "/", "-", 1)+".json"))
	}
	return e
}

// TestJSONAPIMatchesPyPI compares a version's document with PyPI's own,
// recorded on the same day as the page: everything PyPI says is there, but
// the digests the simple API does not carry.
func TestJSONAPIMatchesPyPI(t *testing.T) {
	e := withJSONAPI(t, newEnv(t, envOptions{}))
	resp, body := e.get(t, "/pypi/six/1.17.0/json", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	var got, want map[string]any
	if err := errors.Join(json.Unmarshal(body, &got), json.Unmarshal(readFixture(t, "json/six-1.17.0.json"), &want)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got["info"], want["info"]) {
		t.Errorf("info\n%v\nwant\n%v", got["info"], want["info"])
	}
	for _, m := range []string{"ownership", "vulnerabilities"} {
		if !reflect.DeepEqual(got[m], want[m]) {
			t.Errorf("%s = %v, want %v", m, got[m], want[m])
		}
	}
	gf, wf := got["urls"].([]any), want["urls"].([]any) //nolint:forcetypeassert // Test: a panic is a failure.
	if len(gf) != len(wf) || len(gf) != 2 {
		t.Fatalf("%d files, want %d", len(gf), len(wf))
	}
	for i := range wf {
		g, w := gf[i].(map[string]any), wf[i].(map[string]any) //nolint:forcetypeassert // As above.
		name := w["filename"].(string)                         //nolint:forcetypeassert // As above.
		if u := e.repoURL + "/files/six/1.17.0/" + name; g["url"] != u {
			t.Errorf("url %v, want %s", g["url"], u)
		}
		if d := g["digests"].(map[string]any); len(d) != 1 || d["sha256"] != w["digests"].(map[string]any)["sha256"] || g["md5_digest"] != nil { //nolint:forcetypeassert // As above.
			t.Errorf("digests %v %v", g["digests"], g["md5_digest"])
		}
		for _, differs := range []string{"url", "digests", "md5_digest"} {
			delete(g, differs)
			delete(w, differs)
		}
		if !reflect.DeepEqual(g, w) {
			t.Errorf("file\n%v\nwant\n%v", g, w)
		}
	}
}

// TestJSONAPISameAsSimple: for each rule, the project's document has the
// versions and files of the simple page and describes the newest of them,
// never asking the upstream about one refused.
func TestJSONAPISameAsSimple(t *testing.T) {
	latest := fixtureUploadTime(t, "six-1.17.0-py2.py3-none-any.whl")
	sdistTime := fixtureUploadTime(t, "six-1.17.0.tar.gz")
	for _, tc := range []struct {
		name string
		opts envOptions
		want string
	}{
		{"no rules", envOptions{}, "1.17.0"},
		{"newest malicious", envOptions{rules: []config.Rule{osvRule()}, malicious: []meta.MaliciousRecord{malVersions("six", "MAL-1", "1.17.0")}}, "1.16.0"},
		{"newest too young", envOptions{rules: []config.Rule{minAge(24 * time.Hour)}, now: latest.Add(time.Hour)}, "1.16.0"},
		{"one file too young", envOptions{rules: []config.Rule{minAge(time.Hour)}, now: sdistTime.Add(time.Hour - time.Second)}, "1.17.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := withJSONAPI(t, newEnv(t, tc.opts))
			_, page := e.get(t, "/simple/six/", acceptJSON)
			p := decodePage(t, page)
			d := e.jsonDoc(t, "/pypi/six/json")
			names := p.filenames()
			slices.Sort(names)
			if got := d.files(); !slices.Equal(got, names) || len(got) == 0 {
				t.Errorf("files %q, the simple page has %q", got, names)
			}
			var versions []string
			for v := range d.Releases {
				versions = append(versions, v)
			}
			slices.Sort(versions)
			slices.Sort(p.Versions)
			if !slices.Equal(versions, p.Versions) {
				t.Errorf("releases %q, versions %q", versions, p.Versions)
			}
			if d.Info["version"] != tc.want || !reflect.DeepEqual(d.URLs, d.Releases[tc.want]) {
				t.Errorf("describes %v with %d files, want %s", d.Info["version"], len(d.URLs), tc.want)
			}
			if !reflect.DeepEqual(d.LastSerial, p.Meta.LastSerial) {
				t.Errorf("serial %v, page %v", d.LastSerial, p.Meta.LastSerial)
			}
			if tc.want != "1.17.0" && slices.ContainsFunc(e.idx.requested(), func(r string) bool { return strings.Contains(r, "1.17.0") }) {
				t.Errorf("upstream asked about a refused version: %v", e.idx.requested())
			}
		})
	}
}

// TestJSONAPIRefused: a refused version's own document is a 403 with the
// reason, audited, however it is spelled, and so is a project's when every
// version is refused; the upstream patterns come first.
func TestJSONAPIRefused(t *testing.T) {
	e := withJSONAPI(t, refusedSixEnv(t))
	for _, p := range []string{"/pypi/six/1.17.0/json", "/pypi/Six/1.17/json"} {
		resp, body := e.get(t, p, nil)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "six==1.17.0 is refused by stowhouse policy rule osv:") {
			t.Errorf("%s = %d %s", p, resp.StatusCode, body)
		}
	}
	if !auditHas(t, e, "pypi:six@1.17.0", "MAL-2099-6") {
		t.Error("the refusal is not audited")
	}
	if d := e.jsonDoc(t, "/pypi/six/1.16.0/json"); d.Info["version"] != "1.16.0" || d.Releases != nil {
		t.Errorf("allowed version: %v, releases %v", d.Info["version"], d.Releases)
	}
	// The project's document leaves the version out; its own is asked for.
	e.jsonDoc(t, "/pypi/six/json")
	checkAsked(t, e, meta.AskedVersion, meta.AskedVersion, meta.AskedListing)

	all := newEnv(t, envOptions{rules: []config.Rule{osvRule()}, malicious: []meta.MaliciousRecord{malAll("six", "MAL-2")}})
	resp, body := all.get(t, "/pypi/six/json", nil)
	_, page := all.get(t, "/simple/six/", acceptJSON)
	if resp.StatusCode != http.StatusForbidden || string(body) != string(page) {
		t.Errorf("all refused = %d %s, simple says %s", resp.StatusCode, body, page)
	}
	if !auditHas(t, all, "pypi:six@1.16.0", "MAL-2") {
		t.Error("the refusals of a project are not audited")
	}

	excluded := newEnv(t, envOptions{exclude: []string{"six"}})
	if resp, body := excluded.get(t, "/pypi/six/json", nil); resp.StatusCode != http.StatusForbidden || len(excluded.idx.requested()) != 0 {
		t.Errorf("excluded = %d %s, upstream asked %v", resp.StatusCode, body, excluded.idx.requested())
	}
}

const vulnerable = `{"info":{"name":"six","version":"1.16.0","keywords":["not","a string"],"internal_url":"https://up.example"},
"secret":"https://up.example","urls":[{"filename":"six-1.17.0.tar.gz"}],
"vulnerabilities":[{"id":"PYSEC-1","aliases":["CVE-1"],"details":"d","fixed_in":["1.17.0","1.18.0"],"link":"l","source":"osv","summary":null,"withdrawn":null}]}`

// TestJSONAPIVulnerabilities: the upstream's advisories about the version
// described are passed on, without a fixed version policy refuses, and the
// refusal of that one is not audited for a request that did not ask for it.
// Members stowhouse does not know and those of another type are dropped.
func TestJSONAPIVulnerabilities(t *testing.T) {
	for _, p := range []string{"/pypi/six/1.16.0/json", "/pypi/six/json"} {
		e := refusedSixEnv(t)
		e.idx.set("/pypi/six/1.16.0/json", []byte(vulnerable))
		_, body := e.get(t, p, nil)
		d := decodeJSONDoc(t, body)
		if len(d.Vulnerabilities) != 1 || d.Vulnerabilities[0]["id"] != "PYSEC-1" || !reflect.DeepEqual(d.Vulnerabilities[0]["fixed_in"], []any{"1.18.0"}) {
			t.Errorf("%s: vulnerabilities %v", p, d.Vulnerabilities)
		}
		if bytes.Contains(body, []byte("up.example")) || bytes.Contains(body, []byte("1.17.0")) || d.Info["keywords"] != nil {
			t.Errorf("%s: passed on\n%s", p, body)
		}
		if got := auditHas(t, e, "pypi:six@1.17.0", "MAL-2099-6"); got != (p == "/pypi/six/json") {
			t.Errorf("%s: refusal of 1.17.0 audited: %v", p, got)
		}
	}
	e := newEnv(t, envOptions{})
	e.idx.set("/pypi/six/1.16.0/json", []byte(vulnerable))
	if d := e.jsonDoc(t, "/pypi/six/1.16.0/json"); !reflect.DeepEqual(d.Vulnerabilities[0]["fixed_in"], []any{"1.17.0", "1.18.0"}) {
		t.Errorf("without a rule: %v", d.Vulnerabilities)
	}
	// Advisories that cannot be read are not taken for none.
	e.idx.set("/pypi/six/1.17.0/json", []byte(`{"info":{"name":"six","version":"1.17.0"},"vulnerabilities":{"id":"x"}}`))
	if resp, body := e.get(t, "/pypi/six/json", nil); resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "vulnerabilities") {
		t.Errorf("malformed vulnerabilities = %d %s", resp.StatusCode, body)
	}
}

// TestJSONAPIWithoutUpstreamAPI: an upstream that has no JSON API, in the
// ways indexes say so, is answered from the page and the file's core
// metadata, without "vulnerabilities"; one that fails is an error.
func TestJSONAPIWithoutUpstreamAPI(t *testing.T) {
	const page = "/pypi/iniconfig/2.1.0/json"
	for name, body := range map[string]string{
		"404":             "",
		"a page":          "<!DOCTYPE html><title>index</title>",
		"other JSON":      `{"errors":[]}`,
		"another version": `{"info":{"name":"iniconfig","version":"2.0.0"},"vulnerabilities":[]}`,
		"another project": `{"info":{"name":"six","version":"2.1.0"}}`,
	} {
		e := newEnv(t, envOptions{})
		if body != "" {
			e.idx.set(page, []byte(body))
		}
		d := e.jsonDoc(t, page)
		if d.Info["summary"] != "brain-dead simple config-ini parsing" || d.Info["version"] != "2.1.0" || d.Info["requires_python"] != ">=3.8" || len(d.URLs) != 2 {
			t.Errorf("%s: info %v, %d files", name, d.Info, len(d.URLs))
		}
		if urls, _ := d.Info["project_urls"].(map[string]any); urls["Homepage"] != "https://github.com/pytest-dev/iniconfig" {
			t.Errorf("%s: project_urls %v", name, d.Info["project_urls"])
		}
		if slices.Contains(d.members, "vulnerabilities") {
			t.Errorf("%s: says what nobody was asked: %v", name, d.Vulnerabilities)
		}
	}

	e := withJSONAPI(t, newEnv(t, envOptions{}))
	if resp, _ := e.get(t, "/simple/six/", acceptJSON); resp.StatusCode != http.StatusOK {
		t.Fatal(resp.StatusCode)
	}
	e.idx.setStatus(http.StatusInternalServerError)
	if resp, body := e.get(t, "/pypi/six/json", nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("failing upstream = %d %s", resp.StatusCode, body)
	}
}

// TestJSONAPICoreMetadataPolicy: core metadata whose download a rule
// refuses that a listing only hints at is not fetched, and what the page
// says is still served, as the simple API does.
func TestJSONAPICoreMetadataPolicy(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{licenceRule(config.LicenceParams{Allow: []string{"MIT"}, OnUnknown: config.OnUnknownDeny})}})
	d := e.jsonDoc(t, "/pypi/six/1.17.0/json")
	if d.Info["summary"] != nil || d.Info["name"] != "six" || len(d.URLs) != 2 {
		t.Errorf("info %v, %d files", d.Info, len(d.URLs))
	}
	if slices.ContainsFunc(e.idx.requested(), func(r string) bool { return strings.HasSuffix(r, metadataSuffix) }) {
		t.Errorf("fetched %v", e.idx.requested())
	}
}

// TestJSONAPIProtocol: ETag, HEAD, names in any spelling, and what is not
// there.
func TestJSONAPIProtocol(t *testing.T) {
	e := withJSONAPI(t, newEnv(t, envOptions{}))
	resp, body := e.get(t, "/pypi/SIX/json", nil)
	etag := resp.Header.Get("ETag")
	if resp.StatusCode != http.StatusOK || etag == "" || resp.Header.Get("Content-Length") == "" {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	if resp, again := e.get(t, "/pypi/six/json", nil); resp.Header.Get("ETag") != etag || !bytes.Equal(body, again) {
		t.Error("a second request differs")
	}
	if resp, body := e.get(t, "/pypi/six/json", http.Header{"If-None-Match": {etag}}); resp.StatusCode != http.StatusNotModified || len(body) != 0 {
		t.Errorf("If-None-Match = %d", resp.StatusCode)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodHead, "/repository/"+testRepo+"/pypi/six/json", nil)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") == "" {
		t.Errorf("HEAD = %d, %d bytes, %v", rec.Code, rec.Body.Len(), rec.Header())
	}
	// An equal version is found under PyPI's rules, and is PyPI's spelling.
	if d := e.jsonDoc(t, "/pypi/six/1.17/json"); d.Info["version"] != "1.17.0" {
		t.Errorf("1.17 is %v", d.Info["version"])
	}
	for _, p := range []string{"/pypi/nothing/json", "/pypi/six/9.9/json", "/pypi/six/", "/pypi/six/1.17.0", "/pypi/-six/json", "/pypi/six/a%2Fb/json", "/pypi/six/json/x"} {
		if resp, _ := e.get(t, p, nil); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s = %d", p, resp.StatusCode)
		}
	}
}

func TestNewest(t *testing.T) {
	files := func(yanked ...string) map[string][]fileEntry {
		m := map[string][]fileEntry{}
		for _, v := range yanked {
			m[v] = []fileEntry{{yanked: true}}
		}
		return m
	}
	for _, tc := range []struct {
		keys   []string
		yanked []string
		want   string
	}{
		{[]string{"1.9", "1.10", "junk"}, nil, "1.10"},
		{[]string{"2.0rc1", "1.0", "2.0.dev1"}, nil, "1.0"},
		{[]string{"2.0rc1", "2.0b1"}, nil, "2.0rc1"},
		{[]string{"1.0", "2.0"}, []string{"2.0"}, "1.0"},
		{[]string{"2.0", "3.0rc1"}, []string{"2.0"}, "3.0rc1"},
		{[]string{"1.0", "2.0"}, []string{"1.0", "2.0"}, "2.0"},
		{[]string{"1.0", "1.0.post1"}, nil, "1.0.post1"},
	} {
		fs := files(tc.yanked...)
		for _, k := range tc.keys {
			if fs[k] == nil {
				fs[k] = []fileEntry{{}, {yanked: true}}
			}
		}
		if got := newest(sortedVersions(tc.keys), fs); got != tc.want {
			t.Errorf("newest of %v (yanked %v) = %s, want %s", tc.keys, tc.yanked, got, tc.want)
		}
	}
}

func TestFileKind(t *testing.T) {
	for name, want := range map[string][2]string{
		"six-1.17.0-py2.py3-none-any.whl":            {"bdist_wheel", "py2.py3"},
		"p-1.0-1-cp312-cp312-manylinux_2_17_x86.whl": {"bdist_wheel", "cp312"},
		"p-1.0.tar.gz":           {"sdist", "source"},
		"p-1.0-py2.7.egg":        {"bdist_egg", "2.7"},
		"p-1.0-py2.7-linux.egg":  {"bdist_egg", "2.7"},
		"p-1.0.egg":              {"bdist_egg", ""},
		"some-long-name-1.0.zip": {"sdist", "source"},
	} {
		if kind, py := fileKind(name); kind != want[0] || py != want[1] {
			t.Errorf("%s = %s %s, want %v", name, kind, py, want)
		}
	}
}

// TestHostedJSONAPI renders a hosted release's document from what it was
// uploaded with.
func TestHostedJSONAPI(t *testing.T) {
	e := newHostedEnv(t)
	field := func(name, value string) formPart { return formPart{name: name, value: value} }
	expect(t, "upload 1.0", e.upload(repoPkgs, tokWriter, wheel("Acme.Tool", "1.0").form(
		field("summary", "A tool"), field("description", "# Tool"), field("requires_python", ">=3.9"), field("license_expression", "MIT"),
		field("requires_dist", "six>=1"), field("requires_dist", "idna; extra == \"net\""), field("provides_extra", "net"),
		field("project_urls", "Homepage, https://acme.example/tool"), field("classifiers", "Topic :: Utilities"))), http.StatusOK)
	expect(t, "upload 1.0 sdist", e.upload(repoPkgs, tokWriter, sdist("Acme.Tool", "1.0").form()), http.StatusOK)
	expect(t, "upload 1.1rc1", e.upload(repoPkgs, tokWriter, wheel("Acme.Tool", "1.1rc1").form(field("summary", "next"))), http.StatusOK)

	rec := e.get(repoPkgs, "/pypi/acme-tool/json", tokReader)
	expect(t, "document", rec, http.StatusOK)
	d := decodeJSONDoc(t, rec.Body.Bytes())
	for k, want := range map[string]any{
		"name": "Acme.Tool", "version": "1.0", "summary": "A tool", "description": "# Tool", "requires_python": ">=3.9",
		"license_expression": "MIT", "requires_dist": []any{"six>=1", `idna; extra == "net"`}, "provides_extra": []any{"net"},
		"project_urls": map[string]any{"Homepage": "https://acme.example/tool"}, "classifiers": []any{"Topic :: Utilities"},
		"yanked": false, "package_url": nil,
	} {
		if !reflect.DeepEqual(d.Info[k], want) {
			t.Errorf("info.%s = %#v, want %#v", k, d.Info[k], want)
		}
	}
	if got := d.files(); !slices.Equal(got, []string{"acme_tool-1.0-py3-none-any.whl", "acme_tool-1.0.tar.gz", "acme_tool-1.1rc1-py3-none-any.whl"}) || len(d.URLs) != 2 {
		t.Errorf("files %v, urls %v", got, d.URLs)
	}
	if u := d.URLs[0]["url"]; u != "http://example.com/repository/pkgs/files/acme-tool/1.0/acme_tool-1.0-py3-none-any.whl" {
		t.Errorf("url %v", u)
	}
	if slices.Contains(d.members, "vulnerabilities") || slices.Contains(d.members, "last_serial") {
		t.Errorf("members %v", d.members)
	}
	if rec = e.get(repoPkgs, "/pypi/acme-tool/1.1rc1/json", tokReader); !strings.Contains(rec.Body.String(), `"summary":"next"`) {
		t.Errorf("1.1rc1 = %d %s", rec.Code, rec.Body.String())
	}

	// Access, policy and what is not there, as for the simple page.
	expect(t, "upload other", e.upload(repoPkgs, tokWriter, wheel("other", "1.0").form()), http.StatusOK)
	expect(t, "upload evil", e.upload(repoGuarded, tokWriter, wheel("evil", "1.0").form()), http.StatusOK)
	for _, tc := range []struct {
		repo, path, token string
		status            int
	}{
		{repoPkgs, "/pypi/acme-tool/json", "", http.StatusUnauthorized},
		{repoPkgs, "/pypi/other/json", tokScoped, http.StatusForbidden},
		{repoPkgs, "/pypi/acme-tool/json", tokScoped, http.StatusOK},
		{repoPkgs, "/pypi/none/json", tokReader, http.StatusNotFound},
		{repoPkgs, "/pypi/acme-tool/7/json", tokReader, http.StatusNotFound},
		{repoGuarded, "/pypi/evil/json", tokReader, http.StatusForbidden},
		{repoGuarded, "/pypi/evil/1.0/json", tokReader, http.StatusForbidden},
	} {
		expect(t, tc.repo+tc.path, e.get(tc.repo, tc.path, tc.token), tc.status)
	}
	expect(t, "POST", e.do(http.MethodPost, repoPkgs, "/pypi/other/json", tokWriter, nil), http.StatusMethodNotAllowed)
	e.store.err, e.store.failFor = errors.New("down"), "GetHostedVersion"
	expect(t, "store down", e.get(repoPkgs, "/pypi/other/json", tokReader), http.StatusInternalServerError)
}

// TestGroupJSONAPI: the document has the merged page's versions and files,
// at the group's URLs, and the member a version comes from describes it.
func TestGroupJSONAPI(t *testing.T) {
	e := newGroupEnv(t)
	withJSONAPI(t, e.proxy)
	get := func(repo, path string) *httptest.ResponseRecorder {
		return e.do(http.MethodGet, repo, path, tokGroupReader, nil)
	}
	summary := func(repo string, d dist, s string) {
		body, ct := encodeForm(t, d.form(formPart{name: "summary", value: s}))
		expect(t, "upload to "+repo, e.do(http.MethodPost, repo, "/legacy/", tokAdmin, body, "Content-Type", ct), http.StatusOK)
	}
	summary("internal", wheel("acme-tool", "1.0"), "first")
	summary("internal2", sdist("acme-tool", "1.0"), "second")
	summary("internal2", sdist("acme-tool", "2.0"), "newer")

	rec := get("all", "/pypi/acme-tool/json")
	expect(t, "project", rec, http.StatusOK)
	d := decodeJSONDoc(t, rec.Body.Bytes())
	names := e.page("all", "acme-tool").filenames()
	slices.Sort(names)
	if !slices.Equal(d.files(), names) || len(names) != 3 || d.Info["version"] != "2.0" || d.Info["summary"] != "newer" {
		t.Errorf("files %v (page %v), info %v", d.files(), names, d.Info)
	}
	rec = get("all", "/pypi/acme-tool/1.0/json")
	d = decodeJSONDoc(t, rec.Body.Bytes())
	if d.Info["summary"] != "first" || len(d.URLs) != 2 {
		t.Errorf("1.0: %v, %d files", d.Info["summary"], len(d.URLs))
	}
	for _, f := range d.URLs {
		if u, _ := f["url"].(string); !strings.HasPrefix(u, "http://example.com/repository/all/files/acme-tool/1.0/") {
			t.Errorf("url %s", u)
		}
	}
	if etag := rec.Header().Get("ETag"); e.do(http.MethodGet, "all", "/pypi/acme-tool/1.0/json", tokGroupReader, nil, "If-None-Match", etag).Code != http.StatusNotModified {
		t.Error("no 304")
	}

	// A public project, and one whose name an internal project takes.
	rec = get("all", "/pypi/six/json")
	expect(t, "public project", rec, http.StatusOK)
	if d = decodeJSONDoc(t, rec.Body.Bytes()); d.Info["version"] != "1.17.0" || !slices.Contains(d.members, "vulnerabilities") {
		t.Errorf("six: %v %v", d.Info["version"], d.members)
	}
	asked := len(e.proxy.idx.requested())
	summary("internal", wheel("six", "0.1"), "ours")
	d = decodeJSONDoc(t, get("all", "/pypi/six/json").Body.Bytes())
	if len(d.Releases) != 1 || d.Info["summary"] != "ours" || len(e.proxy.idx.requested()) != asked {
		t.Errorf("internal six: %v %v, upstream asked %v", d.Info["summary"], d.files(), e.proxy.idx.requested()[asked:])
	}
	if rec = get("all", "/pypi/six/1.17.0/json"); rec.Code != http.StatusNotFound {
		t.Errorf("public version of an internal name = %d", rec.Code)
	}

	// A version an earlier member refuses is not taken from a later one,
	// and asking for it gets that member's refusal.
	summary("internal", wheel("evil", "0.5"), "fine")
	summary("internal", wheel("evil", "1.0"), "bad")
	summary("internal2", sdist("evil", "1.0"), "bad")
	if d = decodeJSONDoc(t, get("all", "/pypi/evil/json").Body.Bytes()); d.Info["version"] != "0.5" || len(d.Releases) != 1 {
		t.Errorf("evil: %v %v", d.Info["version"], d.files())
	}
	if rec = get("all", "/pypi/evil/1.0/json"); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "MAL-0001") {
		t.Errorf("evil 1.0 = %d %s", rec.Code, rec.Body.String())
	}
	if rec = e.do(http.MethodGet, "all", "/pypi/six/json", tokGroupScoped, nil); rec.Code != http.StatusForbidden {
		t.Errorf("outside the token's paths = %d", rec.Code)
	}
	if rec = get("all", "/pypi/none/json"); rec.Code != http.StatusNotFound {
		t.Errorf("missing project = %d", rec.Code)
	}
}
