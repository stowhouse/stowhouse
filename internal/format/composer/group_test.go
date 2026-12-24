package composer

import (
	"bytes"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestGroup: a package comes from one member, hosted ones first, and a name
// that is or was hosted, or is exclusive, never from a proxy.
func TestGroup(t *testing.T) {
	e := newEnv(t)
	one := e.up.Add(t, "acme/web", "1.0.0", nil)
	e.up2.Add(t, "acme/web", "2.0.0", nil)
	db := e.up2.Add(t, "acme/db", "1.0.0", map[string]any{"replace": map[string]any{"corp/web": "*", "acme/x": "*"}})
	e.up2.Add(t, "acme/db", "dev-main", nil)
	if got := e.versions("all", "acme/web", false); got != "1.0.0" {
		t.Errorf("versions %q, want those of the first proxy", got)
	}
	if !bytes.Equal(e.install("all", "acme/web", "1.0.0"), one) || !bytes.Equal(e.install("all", "acme/db", "1.0.0"), db) {
		t.Error("another zip")
	}
	if got := e.versions("all", "acme/db", true); got != "dev-main" {
		t.Errorf("branches %q", got)
	}
	e.install("all", "acme/db", "dev-main")
	vs, _ := e.listed("all", "acme/db", false)
	if got := string(vs[0]["replace"]); got != `{"acme/x":"*"}` {
		t.Errorf("replace %s: a proxy's package stands in for an exclusive name", got)
	}
	// Why a package has nothing left comes through.
	e.up.Add(t, "acme/old", "0.1.0", nil)
	if vs, warning := e.listed("all", "acme/old", false); len(vs) != 0 || !strings.Contains(warning, "too old") {
		t.Errorf("%s, warning %q", vs, warning)
	}

	mine := fakeupstream.ComposerZip(t, "", map[string]any{"name": "acme/db"})
	e.want(201, "", "PUT", "all", "dists/acme/db/3.0.0.zip", tokWriter, mine)
	if got := e.versions("all", "acme/db", false); got != "3.0.0" {
		t.Errorf("a hosted name's versions: %q", got)
	}
	// It has no branches, and those of the proxy are not its.
	if got := e.versions("all", "acme/db", true); got != "" {
		t.Errorf("a hosted name's branches: %q", got)
	}
	if !bytes.Equal(e.install("all", "acme/db", "3.0.0"), mine) {
		t.Error("another zip of a hosted name")
	}
	stale := distPath("acme/db", "1.0.0", fakeupstream.ComposerCommit("acme/db", "1.0.0"))
	e.want(200, "", "GET", "two", stale, tokReader, nil)
	e.want(404, "", "GET", "all", stale, tokReader, nil)
	// Claimed: also when nothing of it is left.
	e.want(204, "", "DELETE", "int", "dists/acme/db/3.0.0.zip", tokDeleter, nil)
	e.want(404, "", "GET", "all", "p2/acme/db.json", tokReader, nil)
	// Exclusive.
	e.up.Add(t, "corp/web", "1.0.0", nil)
	e.want(200, "", "GET", "one", "p2/corp/web.json", tokReader, nil)
	for _, p := range []string{"p2/corp/web.json", "p2/Corp/Web.json", "dists/corp/web/1.0.0.zip"} {
		e.want(404, "", "GET", "all", p, tokReader, nil)
	}
	e.want(403, "", "GET", "all", "p2/acme/web.json", tokScoped, nil)
	e.want(404, "not found", "GET", "all", "nothing", tokReader, nil)
	e.want(403, "", "PUT", "all", "dists/acme/db/4.0.0.zip", tokReader, mine)

	var d root
	e.get("all", rootPath, &d)
	if d.MetadataURL != base+"all/p2/%package%.json" || d.Advisories == nil || !d.Advisories.Metadata || d.Advisories.APIURL != base+"all/"+advisoriesPath || d.Available != nil {
		t.Errorf("packages.json = %+v", d)
	}
}

// TestAdvisories: an audit is answered by the upstreams, which are not told
// of internal names, and the client is told how many were left out.
func TestAdvisories(t *testing.T) {
	e := newEnv(t)
	e.push("int", "acme/secret", "1.0.0", nil)
	e.up.Advise("acme/web", "A-1", "<2.0")
	e.up2.Advise("acme/web", "A-1", "<2.0")
	e.up2.Advise("acme/web", "A-2", "<3.0")
	e.up2.Advise("evil/web", "A-3", "*")
	ask := func(repo string, names ...string) (map[string][]string, string) {
		t.Helper()
		form := url.Values{}
		for _, n := range names {
			form.Add("packages[]", n)
		}
		rec := e.want(200, "", "POST", repo, advisoriesPath, tokReader, []byte(form.Encode()))
		var d struct {
			Advisories map[string][]struct {
				ID string `json:"advisoryId"`
			} `json:"advisories"`
			Warning string `json:"warning"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		out := map[string][]string{}
		for n, as := range d.Advisories {
			for _, a := range as {
				out[n] = append(out[n], a.ID)
			}
		}
		return out, d.Warning
	}
	got, warning := ask("one", "acme/web", "Acme/Secret", "acme/none")
	if len(got) != 1 || strings.Join(got["acme/web"], " ") != "A-1" || !strings.Contains(warning, "1 package was not audited") {
		t.Errorf("one: %v, warning %q", got, warning)
	}
	got, warning = ask("all", "acme/web", "acme/secret", "corp/x", "evil/web")
	// Only the second proxy excludes evil/web, so the first one was asked.
	if len(got) != 1 || strings.Join(got["acme/web"], " ") != "A-1 A-2" || !strings.Contains(warning, "2 packages were not audited") {
		t.Errorf("all: %v, warning %q", got, warning)
	}
	if got, warning := ask("all", "acme/none"); len(got) != 0 || warning != "" {
		t.Errorf("%v, warning %q", got, warning)
	}
	for _, names := range slices.Concat(e.up.Asked(), e.up2.Asked()) {
		for _, n := range names {
			if n == "acme/secret" || n == "corp/x" {
				t.Errorf("the upstream was told of %s", n)
			}
		}
	}
	for _, names := range e.up2.Asked() {
		if slices.Contains(names, "evil/web") {
			t.Error("the upstream was told of a name its patterns exclude")
		}
	}
	e.want(400, "name the packages", "POST", "one", advisoriesPath, tokReader, []byte("x=y"))
	e.want(405, "", "POST", "int", advisoriesPath, tokWriter, []byte("packages[]=acme/web"))
	e.want(405, "", "DELETE", "one", advisoriesPath, tokReader, nil)
	// None offered.
	drop := func(m map[string]any) { delete(m, "security-advisories") }
	e.up.EditRoot(drop)
	e.want(404, "no security advisories", "POST", "one", advisoriesPath, tokReader, []byte("packages[]=acme/web"))
	if got, _ := ask("all", "acme/web"); strings.Join(got["acme/web"], " ") != "A-1 A-2" {
		t.Errorf("with one of two: %v", got)
	}
	e.up2.EditRoot(drop)
	e.want(404, "no member", "POST", "all", advisoriesPath, tokReader, []byte("packages[]=acme/web"))
	var d root
	if e.get("all", rootPath, &d); d.Advisories != nil {
		t.Errorf("packages.json offers advisories: %+v", d.Advisories)
	}
	// On a host that is not allowed.
	e.up.EditRoot(func(m map[string]any) {
		m["security-advisories"].(map[string]any)["api-url"] = "https://elsewhere.example/a"
	})
	e.want(502, "elsewhere.example", "POST", "one", advisoriesPath, tokReader, []byte("packages[]=acme/web"))
}

// TestGroupOneProxy: once a proxy has a name, no other one answers for it:
// not for a version or for branches it lacks, and not when it does not
// answer, as nobody can tell then whether it has the name.
func TestGroupOneProxy(t *testing.T) {
	setup := func(t *testing.T) *env {
		e := newEnv(t)
		e.up.Add(t, "acme/web", "1.0.0", nil)
		e.up2.Add(t, "acme/web", "1.0.0", nil)
		e.up2.Add(t, "acme/web", "2.0.0", nil)
		e.up2.Add(t, "acme/web", "dev-main", nil)
		e.up2.Add(t, "acme/db", "1.0.0", nil)
		return e
	}
	second := func(vers string) string {
		return distPath("acme/web", vers, fakeupstream.ComposerCommit("acme/web", vers))
	}
	untouched := func(t *testing.T, e *env) {
		t.Helper()
		for _, p := range e.up2.Requests() {
			if strings.Contains(p, "acme/web") {
				t.Errorf("the second proxy's upstream was asked for %s", p)
			}
		}
	}
	t.Run("lacks it", func(t *testing.T) {
		e := setup(t)
		for _, vers := range []string{"2.0.0", "dev-main"} {
			e.want(404, "", "GET", "all", second(vers), tokReader, nil)
		}
		if got := e.versions("all", "acme/web", true); got != "" {
			t.Errorf("branches %q, want none: the first proxy has the name", got)
		}
		untouched(t, e)
		e = setup(t)
		e.up.NoDev()
		e.want(404, "", "GET", "all", "p2/acme/web~dev.json", tokReader, nil)
		untouched(t, e)
		e.install("all", "acme/db", "1.0.0")
	})
	t.Run("does not answer", func(t *testing.T) {
		e := setup(t)
		e.up.SetDown(true)
		for _, p := range []string{"p2/acme/web.json", "p2/acme/web~dev.json", "p2/acme/db.json", second("1.0.0")} {
			if rec := e.do("GET", "all", p, tokReader, nil); rec.Code < 500 {
				t.Errorf("%s = %d, want the first proxy's failure", p, rec.Code)
			}
		}
		untouched(t, e)
	})
}
