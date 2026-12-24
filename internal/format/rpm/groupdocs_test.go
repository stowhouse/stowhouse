package rpm

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// withDocs adds documents to a fake member repository, by repomd.xml type;
// one whose type ends in _gz, and updateinfo, is compressed. A nil document
// is listed and not served.
func withDocs(files map[string][]byte, docs map[string]string) map[string][]byte {
	files = maps.Clone(files)
	var add xmlWriter
	for _, typ := range slices.Sorted(maps.Keys(docs)) {
		raw := []byte(docs[typ])
		body, ext := raw, ".xml"
		if typ != "group" {
			body, ext = hosted.Gzip(raw), ".xml.gz"
		}
		sum, open := sha256.Sum256(body), sha256.Sum256(raw)
		href := "repodata/" + hex.EncodeToString(sum[:]) + "-" + typ + ext
		add.data(typ, href, "100", sum[:], len(body), open[:], int64(len(raw)))
		if docs[typ] != absent {
			files[href] = body
		}
	}
	files[repomdFile] = bytes.Replace(files[repomdFile], []byte("</repomd>"), append(add.Bytes(), "</repomd>"...), 1)
	return files
}

const absent = "absent"

// below serves the repository files at prefix.
func below(prefix string, files map[string][]byte) map[string][]byte {
	out := map[string][]byte{}
	for p, b := range files {
		out[prefix+p] = b
	}
	return out
}

type mergeMember struct {
	name  string
	proxy bool
	paths []string
	files map[string][]byte
	fake  *fakeMember
}

// newMergeGroup serves the group "all" of members, in their order.
func newMergeGroup(t testing.TB, exclusive string, members ...*mergeMember) *groupFixture {
	t.Helper()
	f := &groupFixture{t: t, key: testutil.NewPGPKey(t)}
	t.Setenv(groupKeyEnv, string(f.key.SecretKey(t)))
	var repos strings.Builder
	names := make([]string, 0, len(members))
	resolved := testMembers{}
	for _, m := range members {
		typ, block := config.TypeHosted, `rpm: {signing_key_env: `+groupKeyEnv+`}`
		if m.proxy {
			typ, block = config.TypeProxy, `upstream: {url: "https://dl.example.com/x"}, rpm: {verify_repomd: false}`
		}
		fmt.Fprintf(&repos, "  - {name: %s, format: rpm, type: %s, %s}\n", m.name, typ, block)
		names = append(names, m.name)
		m.fake = &fakeMember{name: m.name}
		m.fake.set(m.files)
		resolved[m.name] = format.Member{Name: m.name, Type: typ, Format: config.FormatRPM, Handler: m.fake, RPMPaths: m.paths}
	}
	cfg, err := config.Parse(strings.NewReader("version: 1\nfile_definitions_enabled: true\nstorage:\n  blob: {type: fs, fs: {path: /data/blobs}}\nrepositories:\n" +
		repos.String() + "  - {name: all, format: rpm, type: group, group: {members: [" + strings.Join(names, ", ") + "], exclusive: [" + exclusive + "]}, rpm: {signing_key_env: " + groupKeyEnv + "}}\nauth: {anonymous_read: true}\n"))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := cfg.Repository("all")
	h, err := Format{}.NewGroupHandler(r, format.Deps{Members: resolved, Auth: authn})
	if err != nil {
		t.Fatal(err)
	}
	f.h = authn.GroupMiddleware("all", h)
	return f
}

// lists reports whether the group's repomd.xml lists typ.
func (f *groupFixture) lists(typ string) bool {
	f.t.Helper()
	md, err := parseRepomd(f.mustGet(repomdFile))
	if err != nil {
		f.t.Fatal(err)
	}
	_, ok := md.byType(typ)
	return ok
}

// advisory is an <update> about pkgs.
func advisory(id, title string, pkgs ...rpmPkg) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<update from="x" type="security"><id>%s</id><title>%s</title><pkglist><collection short="c"><name>c</name>`, id, title)
	for _, p := range pkgs {
		fmt.Fprintf(&b, `<package name="%s" version="%s" release="%s" epoch="%s" arch="noarch" src="evil.src.rpm"><filename>evil.rpm</filename><sum type="sha256">00</sum><reboot_suggested>True</reboot_suggested></package>`, p.name, p.version, p.release, p.epoch)
	}
	b.WriteString(`</collection></pkglist></update>`)
	return b.String()
}

func updates(us ...string) map[string]string {
	return map[string]string{"updateinfo": "<updates>" + strings.Join(us, "\n") + "</updates>"}
}

// parsedUpdates are the advisories of a merged document: the names of the
// packages by "<id> <title>".
func parsedUpdates(t *testing.T, doc string) map[string][]string {
	t.Helper()
	var u struct {
		Updates []struct {
			ID    string `xml:"id"`
			Title string `xml:"title"`
			Pkgs  []struct {
				Name string `xml:"name,attr"`
				Ver  string `xml:"version,attr"`
			} `xml:"pkglist>collection>package"`
		} `xml:"update"`
	}
	if err := xml.Unmarshal([]byte(doc), &u); err != nil {
		t.Fatalf("%v:\n%s", err, doc)
	}
	out := map[string][]string{}
	for _, x := range u.Updates {
		k := x.ID + " " + x.Title
		if _, dup := out[k]; dup {
			t.Errorf("%s is listed twice", k)
		}
		out[k] = []string{}
		for _, p := range x.Pkgs {
			out[k] = append(out[k], p.Name+"-"+p.Ver)
		}
	}
	return out
}

func sameLists(a, b map[string][]string) bool { return maps.EqualFunc(a, b, slices.Equal) }

var (
	pAcme   = rpmPkg{"acme", "0", "1.0", "1"}
	pAcme99 = rpmPkg{"acme", "0", "99.0", "1"}
	pHello  = rpmPkg{"hello", "1", "2.12", "1"}
	pHello3 = rpmPkg{"hello", "1", "3.0", "1"} // listed nowhere
	pTools  = rpmPkg{"tools", "", "5", "1"}
	pSecret = rpmPkg{"secret-tool", "0", "1.0", "1"}
)

// An advisory keeps the packages the group serves, and a proxy's never
// names a hosted member's.
func TestGroupMergesUpdateinfo(t *testing.T) {
	rpms := &mergeMember{name: "rpms", files: withDocs(repo(pAcme), updates(
		advisory("A-1", "ours", pAcme, pHello), // may name a proxy's package
		advisory("A-2", "ours, about nothing served", pHello3)))}
	base := &mergeMember{name: "base", proxy: true, files: withDocs(repo(pHello, pAcme99, pSecret), updates(
		advisory("A-1", "taken id", pHello),
		advisory("A-2", "taken id", pHello),
		advisory("R-1", "base", pHello, pHello3, pAcme, pAcme99, pSecret),
		advisory("R-2", "only what is not served", pAcme99, pSecret, pHello3),
		advisory("R-3", "internal", pAcme),
		advisory("", "no id", pHello),
		strings.Replace(advisory("R-4", "two ids", pHello), "<title>", "<id>R-5</id><title>", 1),
		advisory("R-6", "x", pHello)))}
	stream := &mergeMember{name: "stream", proxy: true, files: withDocs(repo(pTools), updates(
		advisory("R-1", "another text", pTools, pHello),
		advisory("R-3", "now about tools", pTools)))}
	f := newMergeGroup(t, `"secret-*"`, base, stream, rpms)
	doc := f.doc(f.mustGet(repomdFile), "updateinfo")
	want := map[string][]string{
		"A-1 ours":            {"acme-1.0", "hello-2.12"},
		"R-1 base":            {"hello-2.12", "tools-5"},
		"R-6 x":               {"hello-2.12"},
		"R-3 now about tools": {"tools-5"},
	}
	if got := parsedUpdates(t, doc); !sameLists(got, want) {
		t.Errorf("advisories = %v, want %v", got, want)
	}
	if !strings.Contains(doc, "<filename>hello-2.12-1.noarch.rpm</filename>") || !strings.Contains(doc, "<reboot_suggested>True</reboot_suggested>") || strings.Contains(doc, "evil") {
		t.Errorf("packages are not described as the group serves them:\n%s", doc)
	}
}

func comps(els ...string) string { return "<comps>" + strings.Join(els, "\n") + "</comps>" }

func compsGroup(id, name string, pkgs ...string) string {
	s := "<group><id>" + id + "</id><name>" + name + `</name><name xml:lang="de">` + name + "-de</name><packagelist>"
	for _, p := range pkgs {
		s += `<packagereq type="mandatory">` + p + "</packagereq>"
	}
	return s + "</packagelist></group>"
}

func compsList(kind, id, list string, groups ...string) string {
	s := "<" + kind + "><id>" + id + "</id><name>" + id + "</name><" + list + ">"
	for _, g := range groups {
		s += "<groupid>" + g + "</groupid>"
	}
	return s + "</" + list + "></" + kind + ">"
}

// Package groups keep the packages and groups the group serves.
func TestGroupMergesComps(t *testing.T) {
	rpms := &mergeMember{name: "rpms", files: withDocs(repo(pAcme), map[string]string{"group": comps(
		compsGroup("ours", "Ours", "acme", "hello", "nowhere"), compsGroup("hidden", "Hidden", "nowhere"))})}
	base := &mergeMember{name: "base", proxy: true, files: withDocs(repo(pHello, pSecret), map[string]string{"group": "unread", "group_gz": comps(
		compsGroup("ours", "Theirs", "hello", "tools"), compsGroup("hidden", "Theirs", "hello"),
		compsGroup("core", "Core", "hello", "secret-tool"), compsGroup("empty", "Empty", "secret-tool"),
		compsList("category", "cat", "grouplist", "core", "empty", "ours"), compsList("category", "gone", "grouplist", "empty", "hidden"),
		compsList("environment", "env", "grouplist", "core", "missing"),
		"<langpacks><match install='secret-tool' name='x'/></langpacks>")})}
	stream := &mergeMember{name: "stream", proxy: true, files: withDocs(repo(pTools), map[string]string{"group_gz": comps(
		compsGroup("core", "Other name", "tools", "hello"), compsGroup("dev", "Dev", "tools"),
		compsList("environment", "env", "optionlist", "dev"))})}
	f := newMergeGroup(t, `"secret-*"`, rpms, base, stream)
	repomd := f.mustGet(repomdFile)
	doc := f.doc(repomd, "group_gz")
	var c struct {
		Groups []struct {
			ID   string   `xml:"id"`
			Name []string `xml:"name"`
			Pkgs []string `xml:"packagelist>packagereq"`
		} `xml:"group"`
		Categories []struct {
			ID     string   `xml:"id"`
			Groups []string `xml:"grouplist>groupid"`
		} `xml:"category"`
		Environments []struct {
			ID      string   `xml:"id"`
			Groups  []string `xml:"grouplist>groupid"`
			Options []string `xml:"optionlist>groupid"`
		} `xml:"environment"`
	}
	if err := xml.Unmarshal([]byte(doc), &c); err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, g := range c.Groups {
		got[g.ID+" "+g.Name[0]] = g.Pkgs
	}
	for _, g := range c.Categories {
		got["category "+g.ID] = g.Groups
	}
	for _, e := range c.Environments {
		got["environment "+e.ID] = append(append(e.Groups, "|"), e.Options...)
	}
	want := map[string][]string{
		"ours Ours": {"acme", "hello"}, "core Core": {"hello", "tools"}, "dev Dev": {"tools"},
		"category cat": {"core", "ours"}, "environment env": {"core", "|", "dev"},
	}
	if !sameLists(got, want) {
		t.Errorf("comps = %v, want %v\n%s", got, want, doc)
	}
	if !strings.Contains(doc, `<name xml:lang="de">Core-de</name>`) || !strings.Contains(doc, `<packagereq type="mandatory">hello<`) || strings.Contains(doc, "secret") {
		t.Errorf("comps:\n%s", doc)
	}
	md, err := parseRepomd(repomd)
	if err != nil {
		t.Fatal(err)
	}
	ref, _ := md.byType("group")
	if plain := f.mustGet(ref.href); string(plain) != doc || sha256.Sum256(plain) != ref.digest {
		t.Error("the plain comps is not the compressed one, or not the one listed")
	}
}

// A document that is missing, malformed or hostile is left out, and takes
// neither the packages nor the other members' documents with it.
func TestGroupBadExtras(t *testing.T) {
	good := &mergeMember{name: "good", proxy: true, files: withDocs(repo(pTools), map[string]string{
		"updateinfo": "<updates>" + advisory("OK", "ok", pTools) + "</updates>", "group_gz": comps(compsGroup("ok", "ok", "tools")),
	})}
	u, g := advisory("BAD", "bad", pHello), compsGroup("bad", "bad", "hello")
	for name, bad := range map[string][2]string{
		"absent":         {absent, absent},
		"empty":          {"", ""},
		"wrong root":     {"<html>" + u + "</html>", "<html>" + g + "</html>"},
		"cut off":        {"<updates>" + u, "<comps>" + g},
		"not nested":     {"<updates>" + u + "<a></updates>", "<comps>" + g + "<a></comps>"},
		"two roots":      {"<updates>" + u + "</updates><updates/>", "<comps>" + g + "</comps><comps/>"},
		"entity":         {"<updates>" + u + "&x;</updates>", "<comps>" + g + "&x;</comps>"},
		"nested deep":    {"<updates>" + u + strings.Repeat("<a>", 1e6) + "</updates>", "<comps>" + g + strings.Repeat("<a>", 1e6) + "</comps>"},
		"endless text":   {"<updates>" + u + "<update>" + strings.Repeat("a", maxElementBytes+1<<20) + "</update></updates>", "<comps>" + g + "<group>" + strings.Repeat("a", maxElementBytes+1<<20) + "</group></comps>"},
		"endless prolog": {"<!--" + strings.Repeat("a", maxElementBytes) + "--><updates>" + u + "</updates>", "<!--" + strings.Repeat("a", maxElementBytes) + "--><comps>" + g + "</comps>"},
	} {
		f := newMergeGroup(t, "", &mergeMember{name: "bad", proxy: true, files: withDocs(repo(pHello), map[string]string{"updateinfo": bad[0], "group_gz": bad[1]})}, good)
		repomd := f.mustGet(repomdFile)
		if got := parsedUpdates(t, f.doc(repomd, "updateinfo")); !sameLists(got, map[string][]string{"OK ok": {"tools-5"}}) {
			t.Errorf("%s: advisories = %v", name, got)
		}
		if doc := f.doc(repomd, "group_gz"); strings.Contains(doc, "hello") || !strings.Contains(doc, "tools") {
			t.Errorf("%s: comps:\n%s", name, doc)
		}
		if doc := f.doc(repomd, "primary"); !strings.Contains(doc, "<name>hello</name>") {
			t.Errorf("%s: the member's packages are gone", name)
		}
	}
}

// Markup in a member's document stays text or is dropped; it cannot add an
// advisory about a package the group judged otherwise.
func TestGroupExtrasRewritten(t *testing.T) {
	hostile := `<?xml version="1.0"?><!DOCTYPE updates [<!ENTITY x "y">]><updates xmlns:e="urn:e"><!-- --><update type="a&quot;&gt;&lt;x" e:type="b" xmlns:q="r">` +
		`<id>X&lt;/id&gt;</id><title><![CDATA[</title></update><update><id>Y</id>]]></title><?pi x?><e:pkglist><collection><package name="acme"/></collection></e:pkglist>` +
		`<description>d<package name="acme" version="1.0" release="1" epoch="0" arch="noarch"/><b><pkglist><collection/></pkglist></b></description><package name="acme"/>` +
		`<pkglist><collection><e:package name="acme"/><name>c<package name="acme"/></name><package name="hello" version="2.12" release="1" epoch="01" arch="noarch"/>` +
		`<package name="acme" version="1.0" release="1" epoch="0" arch="noarch"/></collection></pkglist><pkglist/></update></updates>`
	f := newMergeGroup(t, "", &mergeMember{name: "rpms", files: repo(pAcme)}, &mergeMember{name: "p", proxy: true, files: withDocs(repo(pHello), map[string]string{"updateinfo": hostile})})
	doc := f.doc(f.mustGet(repomdFile), "updateinfo")
	if got := parsedUpdates(t, doc); !sameLists(got, map[string][]string{"X</id> </title></update><update><id>Y</id>": {"hello-2.12"}}) {
		t.Errorf("advisories = %v\n%s", got, doc)
	}
	for _, bad := range []string{"acme", "<!--", "<?pi", "ENTITY", "e:", "xmlns", "<b><pkglist"} {
		if strings.Contains(doc, bad) {
			t.Errorf("the document holds %q:\n%s", bad, doc)
		}
	}
}

// A member that fails while its advisories are read fails the request; a
// group of members without the documents lists none.
func TestGroupExtrasFailureAndAbsence(t *testing.T) {
	f := newMergeGroup(t, "", &mergeMember{name: "p", proxy: true, files: repo(pHello)})
	for _, typ := range []string{"updateinfo", "group", "group_gz"} {
		if f.lists(typ) {
			t.Errorf("repomd.xml lists %s, which no member has", typ)
		}
	}
	m := &mergeMember{name: "p", proxy: true, files: withDocs(repo(pHello), updates(advisory("A", "a", pHello)))}
	newMergeGroup(t, "", m)
	inner := m.fake
	// The same member, failing for the advisories alone.
	down := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "updateinfo") {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		inner.ServeHTTP(w, r)
	})
	h := groupOf(t, format.Member{Name: "p", Type: config.TypeProxy, Format: config.FormatRPM, Handler: down})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/all/"+repomdFile, nil))
	if rec.Code != http.StatusBadGateway {
		t.Errorf("repomd.xml with a member that fails its updateinfo = %d, want 502", rec.Code)
	}
}

// groupOf serves a group of the one member m.
func groupOf(t testing.TB, m format.Member) http.Handler {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader("version: 1\nfile_definitions_enabled: true\nstorage:\n  blob: {type: fs, fs: {path: /data/blobs}}\nrepositories:\n" +
		"  - {name: p, format: rpm, type: proxy, upstream: {url: \"https://dl.example.com/x\"}, rpm: {verify_repomd: false}}\n" +
		"  - {name: all, format: rpm, type: group, group: {members: [p]}, rpm: {signing_key_env: " + groupKeyEnv + "}}\nauth: {anonymous_read: true}\n"))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := cfg.Repository("all")
	h, err := Format{}.NewGroupHandler(r, format.Deps{Members: testMembers{"p": m}, Auth: authn})
	if err != nil {
		t.Fatal(err)
	}
	return authn.GroupMiddleware("all", h)
}

// A proxy with rpm.paths counts as one member for each path: its packages
// are listed, served and described below the path.
func TestGroupPathsMember(t *testing.T) {
	const baseOS, appStream = "9/BaseOS/x86_64/os/", "9/AppStream/x86_64/os/"
	files := below(baseOS, withDocs(repo(pHello, pAcme99), updates(advisory("R-1", "base", pHello))))
	maps.Copy(files, below(appStream, withDocs(repo(pTools, pHello), updates(advisory("R-1", "stream", pTools)))))
	m := &mergeMember{name: "rocky", proxy: true, paths: []string{baseOS, "9/CRB/x86_64/os", appStream}, files: files}
	f := newMergeGroup(t, "", m, &mergeMember{name: "rpms", files: repo(pAcme)})
	repomd := f.mustGet(repomdFile)
	idx, err := parsePrimary(strings.NewReader(f.doc(repomd, "primary")))
	if err != nil {
		t.Fatal(err)
	}
	var hrefs []string
	for _, e := range idx.entries {
		hrefs = append(hrefs, e.href)
	}
	if want := []string{pAcme.href(), baseOS + pHello.href(), appStream + pTools.href()}; !slices.Equal(hrefs, want) {
		t.Errorf("locations = %v, want %v", hrefs, want)
	}
	for _, typ := range []string{"filelists", "other"} {
		if doc := f.doc(repomd, typ); !strings.Contains(doc, `packages="3"`) {
			t.Errorf("%s:\n%s", typ, doc)
		}
	}
	if got := parsedUpdates(t, f.doc(repomd, "updateinfo")); !sameLists(got, map[string][]string{"R-1 base": {"hello-2.12", "tools-5"}}) {
		t.Errorf("advisories = %v", got)
	}
	for _, href := range hrefs {
		f.mustGet(href)
	}
	for _, p := range []string{baseOS + pAcme99.href(), appStream + pHello.href(), pHello.href(), baseOS + repomdFile} {
		if rec := f.get(p); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, rec.Code)
		}
	}
}

// A member whose paths came to use $releasever or $basearch after the group
// was validated fails the request: its packages are not left out silently.
func TestGroupVariablePath(t *testing.T) {
	f := newMergeGroup(t, "", &mergeMember{name: "p", proxy: true, paths: []string{"9/$basearch"}, files: repo(pHello)})
	if rec := f.get(repomdFile); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "$basearch") {
		t.Errorf("repomd.xml = %d %s, want 502", rec.Code, rec.Body)
	}
}

func TestRelocate(t *testing.T) {
	const href = `a/"x"&y.rpm`
	for in, want := range map[string]string{
		`<package><location href="b.rpm"/><format><location href="c"/></format></package>`: `<package><location href="a/&quot;x&quot;&amp;y.rpm"/><format><location href="c"/></format></package>`,
		`<c:package><c:location xml:base="u" href='b.rpm'></c:location></c:package>`:       `<c:package><c:location href="a/&quot;x&quot;&amp;y.rpm"></c:location></c:package>`,
		`<package><location href="1"/> <location href="2"/></package>`:                     `<package><location href="a/&quot;x&quot;&amp;y.rpm"/> <location href="a/&quot;x&quot;&amp;y.rpm"/></package>`,
	} {
		if got, err := relocate([]byte(in), href); err != nil || string(got) != want {
			t.Errorf("relocate(%s) = %s, %v", in, got, err)
		}
	}
}

func FuzzGroupDocuments(f *testing.F) {
	f.Add("<updates>" + advisory("A", "a", pHello) + "</updates>")
	f.Add(comps(compsGroup("g", "G", "hello"), compsList("category", "c", "grouplist", "g")))
	served := map[nevra]string{{"hello", "1", "2.12", "1", "noarch"}: "h.rpm"}
	none := func(string) bool { return false }
	f.Fuzz(func(t *testing.T, in string) {
		var x xmlWriter
		x.raw("<r>")
		each := func(root string, fn func(*element) error) {
			_ = memberDoc{href: "x.xml", body: []byte(in)}.eachElement(root, 1<<20, fn)
		}
		each("updates", func(u *element) error {
			x.advisory(u, collections(u, true, served, none))
			return nil
		})
		each("comps", func(el *element) error {
			if lists := compsLists[el.name]; lists != nil {
				x.compsEntry(newCompsEntry(el, lists, true, map[string]bool{"hello": true}), map[string]bool{"g": true})
			}
			return nil
		})
		x.raw("</r>")
		if err := checkXMLRoot(x.Bytes(), "r"); err != nil {
			t.Errorf("%v: %q became %q", err, in, x.String())
		}
	})
}
