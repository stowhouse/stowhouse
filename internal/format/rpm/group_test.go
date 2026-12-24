package rpm

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// fakeMember serves fixed files below its mount, as an rpm member does.
type fakeMember struct {
	mu    sync.Mutex
	name  string
	files map[string][]byte
	fail  int
}

func (f *fakeMember) set(files map[string][]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files = files
}

func (f *fakeMember) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != 0 {
		http.Error(w, "member failure", f.fail)
		return
	}
	b, ok := f.files[strings.TrimPrefix(r.URL.Path, format.MountPath(f.name))]
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	hosted.WriteGenerated(w, r, "application/octet-stream", b)
}

type testMembers map[string]format.Member

func (m testMembers) Member(name string) (format.Member, bool) {
	r, ok := m[name]
	return r, ok
}

// rpmPkg is one package of a fake member repository.
type rpmPkg struct{ name, epoch, version, release string }

func (p rpmPkg) sum() string {
	s := sha256.Sum256([]byte(p.name + p.epoch + p.version + p.release))
	return hex.EncodeToString(s[:])
}

func (p rpmPkg) href() string {
	return fmt.Sprintf("Packages/%s/%s-%s-%s.noarch.rpm", p.name[:1], p.name, p.version, p.release)
}

// repo builds a fake member repository: repomd.xml and gzip primary,
// filelists and other documents listing pkgs, and the package files.
func repo(pkgs ...rpmPkg) map[string][]byte {
	files := map[string][]byte{}
	var md xmlWriter
	md.raw(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<repomd xmlns="` + nsRepo + `" xmlns:rpm="` + nsRPM + `">` + "\n<revision>100</revision>\n")
	n := fmt.Sprint(len(pkgs))
	for _, t := range mergedTypes {
		var doc strings.Builder
		doc.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n<" + t.root + ` xmlns="` + t.ns + `" xmlns:rpm="` + nsRPM + `" packages="` + n + `">` + "\n")
		for _, p := range pkgs {
			switch t.typ {
			case "primary":
				fmt.Fprintf(&doc, `<package type="rpm"><name>%s</name><arch>noarch</arch><version epoch="%s" ver="%s" rel="%s"/>`+
					`<checksum type="sha256" pkgid="YES">%s</checksum><summary>s</summary><size package="5" installed="1" archive="1"/>`+
					`<location href="%s"/><format><rpm:license>MIT</rpm:license></format></package>`+"\n", p.name, p.epoch, p.version, p.release, p.sum(), p.href())
			default:
				fmt.Fprintf(&doc, `<package pkgid="%s" name="%s" arch="noarch"><version epoch="%s" ver="%s" rel="%s"/></package>`+"\n", p.sum(), p.name, p.epoch, p.version, p.release)
			}
		}
		doc.WriteString("</" + t.root + ">\n")
		var gz bytes.Buffer
		zw := gzip.NewWriter(&gz)
		_, _ = zw.Write([]byte(doc.String()))
		_ = zw.Close()
		sum := sha256.Sum256(gz.Bytes())
		open := sha256.Sum256([]byte(doc.String()))
		href := "repodata/" + hex.EncodeToString(sum[:]) + "-" + t.typ + ".xml.gz"
		files[href] = gz.Bytes()
		md.data(t.typ, href, "100", sum[:], gz.Len(), open[:], int64(doc.Len()))
	}
	md.raw("</repomd>\n")
	files[repomdFile] = md.Bytes()
	for _, p := range pkgs {
		files[p.href()] = []byte("rpm " + p.href())
	}
	return files
}

type groupFixture struct {
	t      testing.TB
	key    *testutil.PGPKey
	hosted *fakeMember
	proxy  *fakeMember
	h      http.Handler
	// mount builds h again, from the group as edit returns it.
	mount func(edit func(config.Repository) config.Repository)
}

const groupKeyEnv = "STOWHOUSE_TEST_RPM_GROUP_KEY"

func newGroupFixture(t *testing.T, exclusive string) *groupFixture {
	t.Helper()
	f := &groupFixture{t: t, key: testutil.NewPGPKey(t)}
	t.Setenv(groupKeyEnv, string(f.key.SecretKey(t)))
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: rpms, format: rpm, type: hosted, rpm: {signing_key_env: ` + groupKeyEnv + `}}
  - {name: fedora, format: rpm, type: proxy, upstream: {url: "https://dl.example.com/fedora"}, rpm: {verify_repomd: false}}
  - {name: all, format: rpm, type: group, group: {members: [rpms, fedora], exclusive: [` + exclusive + `]}, rpm: {signing_key_env: ` + groupKeyEnv + `}}
auth: {anonymous_read: true}
`))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	f.hosted, f.proxy = &fakeMember{name: "rpms"}, &fakeMember{name: "fedora"}
	f.hosted.set(repo(rpmPkg{"acme", "0", "1.0", "1"}))
	f.proxy.set(repo(rpmPkg{"hello", "0", "2.12", "1"}, rpmPkg{"acme", "0", "99.0", "1"}, rpmPkg{"secret-tool", "0", "1.0", "1"}))
	members := testMembers{
		"rpms":   {Name: "rpms", Type: config.TypeHosted, Format: config.FormatRPM, Handler: f.hosted},
		"fedora": {Name: "fedora", Type: config.TypeProxy, Format: config.FormatRPM, Handler: f.proxy},
	}
	f.mount = func(edit func(config.Repository) config.Repository) {
		t.Helper()
		r, _ := cfg.Repository("all")
		h, err := Format{}.NewGroupHandler(edit(r), format.Deps{Members: members, Auth: authn})
		if err != nil {
			t.Fatal(err)
		}
		f.h = authn.GroupMiddleware(r.Name, h)
	}
	f.mount(func(r config.Repository) config.Repository { return r })
	return f
}

func (f *groupFixture) get(path string) *httptest.ResponseRecorder {
	f.t.Helper()
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, httptest.NewRequestWithContext(f.t.Context(), http.MethodGet, "/repository/all/"+path, nil))
	return rec
}

func (f *groupFixture) mustGet(path string) []byte {
	f.t.Helper()
	rec := f.get(path)
	if rec.Code != http.StatusOK {
		f.t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body.String())
	}
	return rec.Body.Bytes()
}

// doc returns the decompressed metadata document of typ the group's
// repomd.xml lists, after checking its checksums and sizes.
func (f *groupFixture) doc(repomdBody []byte, typ string) string {
	f.t.Helper()
	md, err := parseRepomd(repomdBody)
	if err != nil {
		f.t.Fatal(err)
	}
	ref, ok := md.byType(typ)
	if !ok {
		f.t.Fatalf("repomd.xml lists no %s:\n%s", typ, repomdBody)
	}
	gz := f.mustGet(ref.href)
	if sum := sha256.Sum256(gz); sum != ref.digest || int64(len(gz)) != ref.size {
		f.t.Errorf("%s does not match the checksum or size repomd.xml lists", ref.href)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		f.t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		f.t.Fatal(err)
	}
	if sum := sha256.Sum256(b); sum != ref.openDigest || int64(len(b)) != ref.openSize {
		f.t.Errorf("%s does not match the open checksum or size repomd.xml lists", ref.href)
	}
	if err := xml.Unmarshal(b, new(struct{})); err != nil {
		f.t.Errorf("%s is not well-formed XML: %v", ref.href, err)
	}
	return string(b)
}

// Hosted and proxy members merge into one signed repomd.xml and one
// primary, filelists and other; a public package under an internal or
// exclusive name is neither listed nor served.
func TestGroupMergesAndSigns(t *testing.T) {
	f := newGroupFixture(t, `"secret-*"`)
	kr, err := pgp.ParseKeyring(f.key.PublicKey(t))
	if err != nil {
		t.Fatal(err)
	}
	repomd := f.mustGet("repodata/repomd.xml")
	if _, err := kr.VerifyDetached(repomd, f.mustGet("repodata/repomd.xml.asc"), time.Now()); err != nil {
		t.Fatalf("repomd.xml.asc does not verify with the group's key: %v", err)
	}
	if !strings.Contains(string(repomd), "<revision>100</revision>") {
		t.Errorf("repomd.xml:\n%s", repomd)
	}
	primary := f.doc(repomd, "primary")
	for _, want := range []string{`packages="2"`, "<name>acme</name>", "<name>hello</name>", `ver="1.0"`} {
		if !strings.Contains(primary, want) {
			t.Errorf("primary lacks %q:\n%s", want, primary)
		}
	}
	for _, bad := range []string{`ver="99.0"`, "secret-tool"} {
		if strings.Contains(primary, bad) {
			t.Errorf("primary lists %q:\n%s", bad, primary)
		}
	}
	// A filelists or other entry is kept exactly when its primary entry is.
	for _, typ := range []string{"filelists", "other"} {
		d := f.doc(repomd, typ)
		if !strings.Contains(d, `packages="2"`) || !strings.Contains(d, `name="hello"`) || !strings.Contains(d, `ver="1.0"`) ||
			strings.Contains(d, `ver="99.0"`) || strings.Contains(d, "secret-tool") {
			t.Errorf("%s:\n%s", typ, d)
		}
	}

	if got := f.mustGet(rpmPkg{"acme", "0", "1.0", "1"}.href()); string(got) != "rpm Packages/a/acme-1.0-1.noarch.rpm" {
		t.Errorf("acme = %q", got)
	}
	if got := f.mustGet(rpmPkg{"hello", "0", "2.12", "1"}.href()); !strings.HasPrefix(string(got), "rpm ") {
		t.Errorf("hello = %q", got)
	}
	for _, p := range []string{rpmPkg{"acme", "0", "99.0", "1"}.href(), rpmPkg{"secret-tool", "0", "1.0", "1"}.href(), "Packages/x/unlisted-1.0-1.noarch.rpm", "repodata/missing.xml.gz"} {
		if rec := f.get(p); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, rec.Code)
		}
	}
	if rec := f.get("repodata/repomd.xml.key"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Errorf("GET repomd.xml.key = %d", rec.Code)
	}
}

// Of two entries for one package the first member's, hosted first, stays.
func TestGroupFirstMemberWins(t *testing.T) {
	f := newGroupFixture(t, ``)
	f.hosted.set(repo(rpmPkg{"hello", "0", "2.12", "1"}))
	repomd := f.mustGet("repodata/repomd.xml")
	primary := f.doc(repomd, "primary")
	if n := strings.Count(primary, "<name>hello</name>"); n != 1 {
		t.Errorf("primary lists hello %d times:\n%s", n, primary)
	}
	f.hosted.mu.Lock()
	hostedFile := f.hosted.files[rpmPkg{"hello", "0", "2.12", "1"}.href()]
	f.hosted.files[rpmPkg{"hello", "0", "2.12", "1"}.href()] = append([]byte("hosted "), hostedFile...)
	f.hosted.mu.Unlock()
	if got := f.mustGet(rpmPkg{"hello", "0", "2.12", "1"}.href()); !strings.HasPrefix(string(got), "hosted ") {
		t.Errorf("hello = %q, want the hosted member's", got)
	}
}

// A publish to a member shows in the next repomd.xml, the metadata it
// replaced stays served to a client that read the older repomd.xml, and a
// failing member fails the request.
func TestGroupRevalidatesAndFails(t *testing.T) {
	f := newGroupFixture(t, ``)
	oldMD := f.mustGet("repodata/repomd.xml")
	md, err := parseRepomd(oldMD)
	if err != nil {
		t.Fatal(err)
	}
	oldPrimary, _ := md.byType("primary")
	f.hosted.set(repo(rpmPkg{"acme", "0", "1.0", "1"}, rpmPkg{"newpkg", "0", "1.0", "1"}))
	if got := f.doc(f.mustGet("repodata/repomd.xml"), "primary"); !strings.Contains(got, "<name>newpkg</name>") {
		t.Errorf("the new package is not listed:\n%s", got)
	}
	f.mustGet(oldPrimary.href)
	f.proxy.mu.Lock()
	f.proxy.fail = http.StatusBadGateway
	f.proxy.mu.Unlock()
	if rec := f.get("repodata/repomd.xml"); rec.Code != http.StatusBadGateway {
		t.Errorf("repomd.xml with a failing proxy = %d, want 502", rec.Code)
	}
	f.proxy.mu.Lock()
	f.proxy.fail = 0
	f.proxy.files = nil
	f.proxy.mu.Unlock()
	if got := f.doc(f.mustGet("repodata/repomd.xml"), "primary"); strings.Contains(got, "hello") || !strings.Contains(got, "acme") {
		t.Errorf("primary without the proxy:\n%s", got)
	}
	f.hosted.set(nil)
	if rec := f.get("repodata/repomd.xml"); rec.Code != http.StatusNotFound {
		t.Errorf("repomd.xml with no repodata anywhere = %d, want 404", rec.Code)
	}
}

func TestSplitPackages(t *testing.T) {
	doc := `<?xml version="1.0"?><metadata xmlns="x" packages="2">` + "\n" + `<package type="rpm"><name>a</name></package>` + "\n" + `<package pkgid="p"><name>b</name><x/></package></metadata>`
	var raws []string
	var ids []string
	n, err := splitPackages(strings.NewReader(doc), "metadata", func(raw []byte, start xml.StartElement) error {
		raws = append(raws, string(raw))
		ids = append(ids, pkgID(start))
		return nil
	})
	if err != nil || n != 2 || raws[0] != `<package type="rpm"><name>a</name></package>` || raws[1] != `<package pkgid="p"><name>b</name><x/></package>` || ids[1] != "p" {
		t.Errorf("splitPackages = %d, %q, %q, %v", n, raws, ids, err)
	}
	for name, bad := range map[string]string{
		"wrong root":  `<other><package/></other>`,
		"foreign":     `<metadata><x/></metadata>`,
		"incomplete":  `<metadata><package></package>`,
		"not xml":     `<metadata><package>`,
		"two roots":   `<metadata></metadata><metadata></metadata>`,
		"empty input": ``,
	} {
		if _, err := splitPackages(strings.NewReader(bad), "metadata", func([]byte, xml.StartElement) error { return nil }); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
