package pypi

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

func projectNames(t *testing.T, body []byte) []string {
	t.Helper()
	var doc struct {
		Meta     map[string]any `json:"meta"`
		Projects []struct {
			Name string `json:"name"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("%v: %.200s", err, body)
	}
	if doc.Meta["api-version"] != apiVersion {
		t.Errorf("meta %v", doc.Meta)
	}
	out := []string{}
	for _, p := range doc.Projects {
		out = append(out, p.Name)
	}
	return out
}

const upstreamList = `{"meta":{"_last-serial":7,"api-version":"1.4"},"projects":[{"_last-serial":3,"name":"Acme_Tool"},
{"name":"Django"},{"name":"left-out"},{"name":"../evil"},{"name":"<b>"},{"name":"sixx"},{"name":"zope.interface"}]}`

// TestProxyProjectListOff: without pypi.project_list the list is a 404 that
// names the setting, and the upstream is not asked.
func TestProxyProjectListOff(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.idx.set("/simple/", []byte(upstreamList))
	resp, body := e.get(t, "/simple/", acceptJSON)
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "pypi.project_list") {
		t.Errorf("list = %d %s", resp.StatusCode, body)
	}
	if got := e.idx.requested(); len(got) != 0 {
		t.Errorf("upstream asked %v", got)
	}
}

// TestProxyProjectList: the upstream's names, normalized, without what the
// upstream patterns and a dependency-confusion rule refuse and what is no
// project name; fetched once.
func TestProxyProjectList(t *testing.T) {
	e := newEnv(t, envOptions{projectList: true, exclude: []string{"left-*"}, rules: []config.Rule{{
		Name: "confusion", Type: config.RuleDependencyConfusion,
		Params: &config.DependencyConfusion{InternalNames: []string{"acme-*", "sixy"}},
	}}})
	e.idx.set("/simple/", []byte(upstreamList))
	resp, body := e.get(t, "/simple/", acceptJSON)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != mediaJSON {
		t.Fatalf("list = %d %v %s", resp.StatusCode, resp.Header, body)
	}
	want := []string{"django", "zope-interface"}
	if got := projectNames(t, body); !slices.Equal(got, want) {
		t.Errorf("projects %q, want %q", got, want)
	}
	resp, body = e.get(t, "/simple/", http.Header{"Accept": {mediaHTML}})
	if resp.StatusCode != http.StatusOK || strings.Count(string(body), "<a ") != len(want) ||
		!strings.Contains(string(body), `<a href="`+e.repoURL+`/simple/django/">django</a>`) || !strings.HasSuffix(string(body), "</html>\n") {
		t.Errorf("HTML list = %d %s", resp.StatusCode, body)
	}
	if got := e.idx.requested(); len(got) != 1 {
		t.Errorf("upstream asked %v", got)
	}
	if resp, _ = e.get(t, "/simple/", http.Header{"Accept": {"image/png"}}); resp.StatusCode != http.StatusNotAcceptable {
		t.Errorf("unacceptable = %d", resp.StatusCode)
	}
}

// TestProxyProjectListLong passes a list of several batches on whole.
func TestProxyProjectListLong(t *testing.T) {
	e := newEnv(t, envOptions{projectList: true})
	var b strings.Builder
	b.WriteString(`{"projects":[`)
	const n = 2*projectListBatch + 17
	for i := range n {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"name":"project-%d-%s"}`, i, strings.Repeat("x", 40))
	}
	b.WriteString(`],"meta":{"api-version":"1.0"}}`)
	e.idx.set("/simple/", []byte(b.String()))
	resp, body := e.get(t, "/simple/", acceptJSON)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list = %d", resp.StatusCode)
	}
	if got := projectNames(t, body); len(got) != n || !strings.HasPrefix(got[n-1], fmt.Sprintf("project-%d-", n-1)) {
		t.Errorf("%d projects, want %d", len(got), n)
	}
}

// TestProxyProjectListUpstream: an upstream without a list, one that answers
// something else, one that breaks off late and one that is down.
func TestProxyProjectListUpstream(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		want       string
	}{
		{"none", "", http.StatusNotFound, "has no list of projects"},
		{"html", "<!DOCTYPE html><a href=six>six</a>", http.StatusBadGateway, "not a valid PEP 691"},
		{"version 2", `{"meta":{"api-version":"2.0"},"projects":[]}`, http.StatusBadGateway, "not a valid PEP 691"},
		{"no projects", `{"meta":{"api-version":"1.0"}}`, http.StatusBadGateway, "not a valid PEP 691"},
	} {
		e := newEnv(t, envOptions{projectList: true})
		if tc.body != "" {
			e.idx.set("/simple/", []byte(tc.body))
		}
		resp, body := e.get(t, "/simple/", acceptJSON)
		if resp.StatusCode != tc.status || !strings.Contains(string(body), tc.want) {
			t.Errorf("%s = %d %s", tc.name, resp.StatusCode, body)
		}
	}
	e := newEnv(t, envOptions{projectList: true})
	e.idx.setStatus(http.StatusBadGateway)
	if resp, body := e.get(t, "/simple/", acceptJSON); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("down = %d %s", resp.StatusCode, body)
	}

	// Broken after more than the buffer: the response is cut short, so
	// no client takes it for the whole list.
	e = newEnv(t, envOptions{projectList: true})
	long := `{"meta":{"api-version":"1.0"},"projects":[` + strings.Repeat(`{"name":"`+strings.Repeat("a", 200)+`"},`, 2*projectListBatch) + `7]}`
	e.idx.set("/simple/", []byte(long))
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.repoURL+"/simple/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = acceptJSON
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sink strings.Builder
	if _, err := io.Copy(&sink, resp.Body); err == nil {
		t.Errorf("a list that breaks off ended well after %d bytes", sink.Len())
	}
}

// TestGroupLeavesProxyListOut: a group lists what its hosted members have,
// not its proxies' lists, which it would have to hold whole to merge.
func TestGroupLeavesProxyListOut(t *testing.T) {
	e := newGroupEnv(t)
	e.proxy.handler.projectList = true
	e.proxy.idx.set("/simple/", []byte(upstreamList))
	expect(t, "upload", e.upload("internal", tokAdmin, wheel("acme-x", "1.0")), http.StatusOK)
	rec := e.do(http.MethodGet, "all", "/simple/", tokGroupReader, nil, "Accept", mediaJSON)
	expect(t, "group list", rec, http.StatusOK)
	if got := projectNames(t, rec.Body.Bytes()); !slices.Equal(got, []string{"acme-x"}) {
		t.Errorf("group lists %q", got)
	}
	if got := e.proxy.idx.requested(); len(got) != 0 {
		t.Errorf("upstream asked %v", got)
	}
}
