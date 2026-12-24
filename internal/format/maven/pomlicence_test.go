package maven

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const pomHead = `<?xml version="1.0" encoding="UTF-8"?><project xmlns="http://maven.apache.org/POM/4.0.0">`

func TestParsePOM(t *testing.T) {
	mit := []pomLicence{{"MIT", ""}}
	for _, tt := range []struct {
		name, in string
		want     []pomLicence
		parent   *pomKey
		bad      string
	}{
		{"licence and parent", pomHead + `<parent><groupId> g </groupId><artifactId>p</artifactId><version>1</version><relativePath/></parent>
			<licenses><license><name>
				The MIT License </name><url>https://x/y</url><distribution>repo</distribution></license></licenses></project>`,
			[]pomLicence{{"The MIT License", "https://x/y"}}, &pomKey{"g", "p", "1"}, ""},
		{"no namespace", `<project><licenses><license><name>MIT</name></license></licenses></project>`, mit, nil, ""},
		{"several", `<project><licenses><license><name>MIT</name></license><license><url>u</url></license></licenses></project>`, []pomLicence{{"MIT", ""}, {"", "u"}}, nil, ""},
		{"empty licenses", `<project><licenses/></project>`, nil, nil, ""},
		{"byte order mark", "\ufeff" + `<project><licenses><license><name>MIT</name></license></licenses></project>`, mit, nil, ""},
		{"latin-1", "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><project><licenses><license><name>Licen\xe7a</name></license></licenses></project>", []pomLicence{{"Licença", ""}}, nil, ""},
		{"HTML entity", `<project><developers>J&ouml;rg</developers><licenses><license><name>&copy; X</name></license></licenses></project>`, []pomLicence{{"© X", ""}}, nil, ""},
		{"comment splits the text", `<project><licenses><license><name>M<!-- GPL -->IT</name></license></licenses></project>`, mit, nil, ""},
		// What is not the project's own licence is not read as one.
		{"elsewhere in the POM", `<project><build><licenses><license><name>GPL</name></license></licenses></build><licenses><license><name>MIT</name></license></licenses></project>`, mit, nil, ""},
		{"another namespace", `<project xmlns:x="urn:x"><x:licenses><license><name>GPL</name></license></x:licenses><licenses><x:license/><license><name>MIT</name></license></licenses></project>`, mit, nil, ""},

		{"empty", "", nil, nil, "no <project>"},
		{"another document", "<html></html>", nil, nil, "the root element is <html>"},
		{"two roots", "<project/><project/>", nil, nil, "root element"},
		{"text after", "<project/>x", nil, nil, "text outside"},
		{"cut short", pomHead + "<licenses>", nil, nil, "EOF"},
		{"licenses twice", `<project><licenses/><licenses/></project>`, nil, nil, "<licenses> is given twice"},
		{"name twice", `<project><licenses><license><name>MIT</name><name>GPL</name></license></licenses></project>`, nil, nil, "<name> is given twice"},
		{"markup in a name", `<project><licenses><license><name><b>MIT</b></name></license></licenses></project>`, nil, nil, "want text, got <b>"},
		{"entity bomb", `<!DOCTYPE p [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;">]><project><licenses><license><name>&b;</name></license></licenses></project>`, nil, nil, "DOCTYPE"},
		{"external entity", `<!DOCTYPE p [<!ENTITY x SYSTEM "file:///etc/passwd">]><project/>`, nil, nil, "DOCTYPE"},
		{"undeclared entity", `<project><licenses><license><name>&secret;</name></license></licenses></project>`, nil, nil, "invalid character entity"},
		{"nested too deep", "<project>" + strings.Repeat("<a>", maxPOMDepth) + strings.Repeat("</a>", maxPOMDepth) + "</project>", nil, nil, "nested deeper"},
		{"too large", "<project><!--" + strings.Repeat("x", maxLicencePOMBytes) + "--></project>", nil, nil, "larger than"},
		{"long name", "<project><licenses><license><name>" + strings.Repeat("x", maxPOMText+1) + "</name></license></licenses></project>", nil, nil, "text of more than"},
		{"many licences", "<project><licenses>" + strings.Repeat("<license/>", maxPOMLicences+1) + "</licenses></project>", nil, nil, "more than 16 licences"},
		{"encoding", `<?xml version="1.0" encoding="UTF-7"?><project/>`, nil, nil, "not supported"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, err := parsePOM(strings.NewReader(tt.in))
			if tt.bad != "" {
				if !errors.Is(err, errMalformed) || !strings.Contains(err.Error(), tt.bad) {
					t.Fatalf("= %+v, %v; want an error with %q", p, err, tt.bad)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(p.licences, tt.want) || (p.parent == nil) != (tt.parent == nil) || p.parent != nil && *p.parent != *tt.parent {
				t.Errorf("= %+v, parent %v", p.licences, p.parent)
			}
		})
	}
	if _, err := parsePOM(iotest.ErrReader(errors.New("disk"))); err == nil || errors.Is(err, errMalformed) {
		t.Errorf("a failed read = %v", err)
	}
}

// poms is a pomSource over POM bodies by "g:a:v".
func poms(m map[string]string, asked *[]string) pomSource {
	return func(_ context.Context, k pomKey, _ bool) (foundPOM, error) {
		*asked = append(*asked, k.String())
		body, ok := m[k.String()]
		if !ok {
			return foundPOM{missing: "is not here", moving: true}, nil
		}
		if body == "fail" {
			return foundPOM{}, errors.New("down")
		}
		p, err := parsePOM(strings.NewReader(body))
		if err != nil {
			return foundPOM{parsedPOM: parsedPOM{bad: err.Error()}}, nil //nolint:nilerr // Said in bad.
		}
		return foundPOM{parsedPOM: parsedPOM{p: p}}, nil
	}
}

func pomXML(parent string, licences ...string) string {
	var b strings.Builder
	b.WriteString("<project>")
	if parent != "" {
		f := strings.SplitN(parent, ":", 3)
		fmt.Fprintf(&b, "<parent><groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version></parent>", f[0], f[1], f[2])
	}
	b.WriteString("<licenses>")
	for _, l := range licences {
		fmt.Fprintf(&b, "<license><name>%s</name></license>", l)
	}
	b.WriteString("</licenses></project>")
	return b.String()
}

func TestDeclaredLicence(t *testing.T) {
	long := map[string]string{"g:a:1": pomXML("g:p0:1")}
	for i := range maxPOMParents + 1 {
		long[fmt.Sprintf("g:p%d:1", i)] = pomXML(fmt.Sprintf("g:p%d:1", i+1))
	}
	long[fmt.Sprintf("g:p%d:1", maxPOMParents+1)] = pomXML("", "MIT")
	short := map[string]string{"g:a:1": pomXML("g:p0:1"), fmt.Sprintf("g:p%d:1", maxPOMParents-1): pomXML("", "MIT")}
	for i := range maxPOMParents - 1 {
		short[fmt.Sprintf("g:p%d:1", i)] = pomXML(fmt.Sprintf("g:p%d:1", i+1))
	}
	for _, tt := range []struct {
		name  string
		poms  map[string]string
		want  policy.LicenceDeclaration
		asked int
	}{
		{"own", map[string]string{"g:a:1": pomXML("g:p:1", "The MIT License")}, policy.LicenceDeclaration{Licences: []string{"MIT"}, From: "in its POM"}, 1},
		{"a choice", map[string]string{"g:a:1": pomXML("", "GPL-2.0-only", "Odd", "MIT")}, policy.LicenceDeclaration{Licences: []string{"GPL-2.0-only", "MIT"},
			Unreadable: []string{`"Odd" is not a known licence name or SPDX expression`}, Choice: true, From: "in its POM"}, 1},
		{"inherited", map[string]string{"g:a:1": pomXML("g:p:1"), "g:p:1": pomXML("g:q:1"), "g:q:1": pomXML("", "MIT")},
			policy.LicenceDeclaration{Licences: []string{"MIT"}, From: "inherited from its parent g:q:1"}, 3},
		{"an unknown licence is not replaced by the parent's", map[string]string{"g:a:1": pomXML("g:p:1", "Odd"), "g:p:1": pomXML("", "MIT")},
			policy.LicenceDeclaration{Unreadable: []string{`"Odd" is not a known licence name or SPDX expression`}, From: "in its POM"}, 1},
		{"property in a name", map[string]string{"g:a:1": pomXML("", "${lic}")}, policy.LicenceDeclaration{Unreadable: []string{`"${lic} " uses a property, which is not resolved`}, From: "in its POM"}, 1},
		{"none", map[string]string{"g:a:1": pomXML("")}, policy.LicenceDeclaration{Unknown: "its POM declares none and has no parent"}, 1},
		{"none in the chain", map[string]string{"g:a:1": pomXML("g:p:1"), "g:p:1": pomXML("")}, policy.LicenceDeclaration{Unknown: "neither its POM nor a parent declares one"}, 2},
		{"no POM", nil, policy.LicenceDeclaration{Unknown: "its POM is not here", Pending: true, Temporary: true}, 1},
		{"no parent", map[string]string{"g:a:1": pomXML("g:p:1")}, policy.LicenceDeclaration{Unknown: "its POM declares none, and its parent g:p:1 is not here", Temporary: true}, 2},
		{"range", map[string]string{"g:a:1": pomXML("g:p:[1,2)")}, policy.LicenceDeclaration{Unknown: `its POM declares none, and the parent "g:p:[1,2)" is not a plain groupId, artifactId and version`}, 1},
		{"property in the parent", map[string]string{"g:a:1": pomXML("g:p:${revision}")}, policy.LicenceDeclaration{Unknown: `its POM declares none, and the parent "g:p:${revision}" is not a plain groupId, artifactId and version`}, 1},
		{"LATEST", map[string]string{"g:a:1": pomXML("g:p:LATEST")}, policy.LicenceDeclaration{Unknown: `its POM declares none, and the parent "g:p:LATEST" is not a plain groupId, artifactId and version`}, 1},
		{"path in the parent", map[string]string{"g:a:1": pomXML("../..:p:1")}, policy.LicenceDeclaration{Unknown: `its POM declares none, and the parent "../..:p:1" is not a plain groupId, artifactId and version`}, 1},
		{"own parent", map[string]string{"g:a:1": pomXML("g:a:1")}, policy.LicenceDeclaration{Unknown: "its POM declares none, and its parents form a cycle at g:a:1"}, 1},
		{"cycle", map[string]string{"g:a:1": pomXML("g:p:1"), "g:p:1": pomXML("g:q:1"), "g:q:1": pomXML("g:p:1")}, policy.LicenceDeclaration{Unknown: "its POM declares none, and its parents form a cycle at g:p:1"}, 3},
		{"too many parents", long, policy.LicenceDeclaration{Unknown: "neither its POM nor any of 10 parents declares one; no more are read"}, maxPOMParents + 1},
		{"as many parents as are read", short, policy.LicenceDeclaration{Licences: []string{"MIT"}, From: "inherited from its parent g:p9:1"}, maxPOMParents + 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var asked []string
			got, err := declaredLicence(t.Context(), pomKey{"g", "a", "1"}, poms(tt.poms, &asked))
			if err != nil || fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", tt.want) {
				t.Errorf("= %+v, %v\nwant %+v", got, err, tt.want)
			}
			if len(asked) != tt.asked {
				t.Errorf("read %v, want %d POMs", asked, tt.asked)
			}
		})
	}
	var asked []string
	for _, m := range []map[string]string{{"g:a:1": "<html/>"}, {"g:a:1": pomXML("g:p:1"), "g:p:1": "<html/>"}} {
		// Declared, but not readable: no other source may stand in.
		got, err := declaredLicence(t.Context(), pomKey{"g", "a", "1"}, poms(m, &asked))
		if err != nil || len(got.Unreadable) != 1 || !strings.Contains(got.Unreadable[0], "cannot be read") {
			t.Errorf("a malformed POM = %+v, %v", got, err)
		}
	}
	if _, err := declaredLicence(t.Context(), pomKey{"g", "a", "1"}, poms(map[string]string{"g:a:1": pomXML("g:p:1"), "g:p:1": "fail"}, &asked)); err == nil {
		t.Error("a parent that cannot be fetched is no error")
	}
}

// FuzzParsePOM checks that parsePOM neither panics nor exceeds its bounds,
// and that a parent it finds plain spells a path the handlers serve.
func FuzzParsePOM(f *testing.F) {
	for _, s := range []string{
		pomXML("g:p:1", "MIT", "Apache-2.0"), pomHead + "</project>", "<project><parent/></project>", "\ufeff<project/>",
		"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><project><licenses><license><name>\xe9</name></license></licenses></project>",
		`<!DOCTYPE a [<!ENTITY b "c">]><project/>`, "<project><licenses><license><name>&copy;<![CDATA[<x>]]></name></license></licenses></project>",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		p, err := parsePOM(strings.NewReader(string(in)))
		if err != nil {
			if !errors.Is(err, errMalformed) {
				t.Fatalf("error %v does not wrap errMalformed", err)
			}
			return
		}
		if len(p.licences) > maxPOMLicences {
			t.Fatalf("%d licences", len(p.licences))
		}
		var d policy.LicenceDeclaration
		for _, l := range p.licences {
			if len(l.name) > maxPOMText || len(l.url) > maxPOMText {
				t.Fatalf("text of %d and %d bytes", len(l.name), len(l.url))
			}
			addPOMLicence(&d, l)
		}
		if len(d.Licences)+len(d.Unreadable) != len(p.licences) {
			t.Fatalf("%d licences became %+v", len(p.licences), d)
		}
		if p.parent != nil && plainParent(*p.parent) {
			k := *p.parent
			rt := route{group: k.group, artifact: k.artifact, version: k.version}
			if _, err := parseRoute("/" + rt.filePath(k.artifact+"-"+k.version+".pom")); err != nil && !isSnapshot(k.version) {
				t.Fatalf("plain parent %v has no path: %v", k, err)
			}
		}
	})
}

func licenceRule(onError string, sources ...string) config.Rule {
	return config.Rule{Name: "licences", Type: config.RuleLicence, OnError: onError,
		Params: &config.LicenceParams{Allow: []string{"MIT", "Apache-2.0"}, OnUnknown: config.OnUnknownDeny, Sources: sources}}
}

// TestProxyPOMLicence: a proxied version's files are judged by the licence
// of its verified POM or its parents', the POM itself always served.
func TestProxyPOMLicence(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{licenceRule(config.FailClosed, config.LicenceSourcePOM)}})
	add := func(name string, parent *fakeupstream.MavenDep, licences ...string) {
		a := fakeupstream.MavenArtifact{Group: group, Artifact: name, Version: "1.0", Published: old, Parent: parent}
		for _, l := range licences {
			a.Licences = append(a.Licences, [2]string{l, ""})
		}
		e.up.Add(t, a)
	}
	parent := &fakeupstream.MavenDep{Group: group, Artifact: "parent", Version: "1.0"}
	add("parent", nil, "The MIT License")
	add("mit", nil, "MIT")
	add("gpl", nil, "GNU General Public License v3.0")
	add("dual", nil, "GPL-3.0-only", "Apache License, Version 2.0")
	add("child", parent)
	add("orphan", &fakeupstream.MavenDep{Group: group, Artifact: "gone", Version: "1.0"})
	add("bare", nil)
	path := func(name, suffix string) string {
		return "/" + fakeupstream.MavenFile(group, name, "1.0", suffix)
	}
	for _, tt := range []struct {
		name string
		want int
		body string
	}{
		{"mit", 200, ""}, {"dual", 200, ""}, {"child", 200, ""},
		{"gpl", 403, `licence "GPL-3.0-only" in its POM refused`},
		{"orphan", 403, "its parent org.example:gone:1.0 is not in this repository's upstream"},
		{"bare", 403, "its POM declares none and has no parent"},
	} {
		// The jar first, so that nothing but the rule fetches the POM.
		if resp, body := e.get(t, path(tt.name, ".jar")); resp.StatusCode != tt.want || !strings.Contains(string(body), tt.body) {
			t.Errorf("%s.jar = %d %s; want %d with %q", tt.name, resp.StatusCode, body, tt.want, tt.body)
		}
		for _, s := range []string{".pom", ".pom.sha1"} {
			if resp, body := e.get(t, path(tt.name, s)); resp.StatusCode != http.StatusOK {
				t.Errorf("%s%s = %d %s", tt.name, s, resp.StatusCode, body)
			}
		}
	}
	if !auditDenied(t, e, "maven:org.example:gpl@1.0", "GPL-3.0-only") {
		t.Error("the refusal is not audited")
	}
	// The verdict is cached, and so are the POMs: asking again asks
	// upstream nothing.
	before := len(e.upstreamRequests(""))
	e.get(t, path("child", ".jar"))
	e.get(t, path("gpl", ".jar"))
	if got := e.upstreamRequests(""); len(got) != before {
		t.Errorf("more upstream requests: %v", got[before:])
	}
}

// TestProxyPOMLicenceRequests: a client that has fetched the POMs, as every
// build does before a jar, leaves the rule nothing to fetch.
func TestProxyPOMLicenceRequests(t *testing.T) {
	requests := func(rules ...config.Rule) []string {
		e := newEnv(t, envOptions{rules: rules})
		e.up.Add(t, fakeupstream.MavenArtifact{Group: group, Artifact: "parent", Version: "1.0", Packaging: "pom", Published: old, Licences: [][2]string{{"MIT", ""}}})
		e.up.Add(t, fakeupstream.MavenArtifact{Group: group, Artifact: "child", Version: "1.0", Published: old, Parent: &fakeupstream.MavenDep{Group: group, Artifact: "parent", Version: "1.0"}})
		for _, p := range []string{fakeupstream.MavenFile(group, "child", "1.0", ".pom"), fakeupstream.MavenFile(group, "parent", "1.0", ".pom"), fakeupstream.MavenFile(group, "child", "1.0", ".jar")} {
			if resp, body := e.get(t, "/"+p); resp.StatusCode != http.StatusOK {
				t.Fatalf("%s = %d %s", p, resp.StatusCode, body)
			}
		}
		return e.upstreamRequests("")
	}
	if with, without := requests(licenceRule(config.FailClosed, config.LicenceSourcePOM)), requests(); !slices.Equal(with, without) {
		t.Errorf("with the rule %v\nwithout %v", with, without)
	}
}

// TestProxyPOMLicenceOutage: a parent that cannot be fetched is upstream's
// failure, answered as one and not as a refusal; on_error: fail-open serves.
func TestProxyPOMLicenceOutage(t *testing.T) {
	jar := "/" + fakeupstream.MavenFile(group, "child", "1.0", ".jar")
	parentPOM := fakeupstream.MavenFile(group, "parent", "1.0", ".pom")
	for _, tt := range []struct {
		onError string
		want    int
	}{{config.FailClosed, http.StatusServiceUnavailable}, {config.FailOpen, http.StatusOK}} {
		e := newEnv(t, envOptions{rules: []config.Rule{licenceRule(tt.onError, config.LicenceSourcePOM)}})
		e.up.Add(t, fakeupstream.MavenArtifact{Group: group, Artifact: "parent", Version: "1.0", Packaging: "pom", Published: old, Licences: [][2]string{{"GPL-3.0-only", ""}}})
		e.up.Add(t, fakeupstream.MavenArtifact{Group: group, Artifact: "child", Version: "1.0", Published: old, Parent: &fakeupstream.MavenDep{Group: group, Artifact: "parent", Version: "1.0"}})
		e.up.Fail(parentPOM, http.StatusInternalServerError)
		if resp, body := e.get(t, jar); resp.StatusCode != tt.want {
			t.Errorf("%s: %d %s, want %d", tt.onError, resp.StatusCode, body, tt.want)
		}
	}
	// A parent whose bytes do not match its checksum is no declaration.
	e := newEnv(t, envOptions{rules: []config.Rule{licenceRule(config.FailClosed, config.LicenceSourcePOM)}})
	e.up.Add(t, fakeupstream.MavenArtifact{Group: group, Artifact: "child", Version: "1.0", Published: old})
	e.up.Tamper(fakeupstream.MavenFile(group, "child", "1.0", ".pom"), []byte(pomXML("", "MIT")))
	if resp, body := e.get(t, jar); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("a tampered POM: %d %s", resp.StatusCode, body)
	}
}

// TestProxyPOMLicenceSnapshot: a build is judged by its own POM, and a
// SNAPSHOT parent by its newest build's.
func TestProxyPOMLicenceSnapshot(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{licenceRule(config.FailClosed, config.LicenceSourcePOM)}, versionPolicy: config.MavenMixed})
	snap := func(name string, build int, parent *fakeupstream.MavenDep, licences ...[2]string) string {
		return e.up.AddSnapshot(t, fakeupstream.MavenArtifact{Group: group, Artifact: name, Version: "1-SNAPSHOT", Published: old.AddDate(0, 0, build), Parent: parent, Licences: licences}, build)
	}
	snap("parent", 1, nil, [2]string{"GPL-3.0-only", ""})
	snap("parent", 2, nil, [2]string{"MIT", ""})
	first := snap("lib", 1, nil, [2]string{"GPL-3.0-only", ""})
	second := snap("lib", 2, &fakeupstream.MavenDep{Group: group, Artifact: "parent", Version: "1-SNAPSHOT"})
	dir := "/" + fakeupstream.MavenDir(group, "lib") + "/1-SNAPSHOT/lib-"
	for p, want := range map[string]int{first + ".jar": 403, first + ".pom": 200, second + ".jar": 200, "1-SNAPSHOT.jar": 200} {
		if resp, body := e.get(t, dir+p); resp.StatusCode != want {
			t.Errorf("%s = %d %s, want %d", p, resp.StatusCode, body, want)
		}
	}
}

// TestProxyPOMLicencePatterns: a parent the repository's patterns keep out
// is not fetched for its licence either.
func TestProxyPOMLicencePatterns(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{licenceRule(config.FailClosed, config.LicenceSourcePOM)}})
	repo := config.Repository{Name: testRepo, Format: config.FormatMaven, Maven: &config.MavenSettings{VersionPolicy: config.MavenRelease}, Upstream: config.Upstream{Exclude: []string{"org.example:parent"}}}
	h, err := New(repo, e.handler.deps)
	if err != nil {
		t.Fatal(err)
	}
	got, err := h.findParent(t.Context(), pomKey{group, "parent", "1.0"})
	if err != nil || !strings.Contains(got.missing, "upstream.exclude") || len(e.upstreamRequests("")) != 0 {
		t.Errorf("= %+v, %v after %v", got, err, e.upstreamRequests(""))
	}
	if got, err = h.findParent(t.Context(), pomKey{group, "other", "1-SNAPSHOT"}); err != nil || !strings.Contains(got.missing, "not a version this repository serves") {
		t.Errorf("SNAPSHOT parent of a release repository = %+v, %v", got, err)
	}
}
