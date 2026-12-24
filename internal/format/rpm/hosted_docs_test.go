package rpm

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	sampleUpdateinfo = `<?xml version="1.0" encoding="UTF-8"?>
<updates>
  <update from="security@example.com" status="stable" type="security" version="1">
    <id>EX-2026:0001</id>
    <title>hello security update</title>
    <severity>Important</severity>
    <issued date="2026-12-01 00:00:00"/>
    <description>Fixes a greeting overflow.</description>
    <pkglist>
      <collection short="ex">
        <name>example</name>
        <package name="hello" version="2.10" release="3.el9" epoch="2" arch="x86_64">
          <filename>hello-2.10-3.el9.x86_64.rpm</filename>
        </package>
      </collection>
    </pkglist>
  </update>
</updates>
`
	sampleComps = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE comps PUBLIC "-//Red Hat, Inc.//DTD Comps info//EN" "comps.dtd">
<comps>
  <group>
    <id>greeters</id>
    <name>Greeters</name>
    <description>Programs that say hello</description>
    <default>true</default>
    <uservisible>true</uservisible>
    <packagelist>
      <packagereq type="mandatory">hello</packagereq>
    </packagelist>
  </group>
</comps>
`
)

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// dataOf returns the entry of type typ, which must be listed once.
func dataOf(t *testing.T, m *repomd, typ string) dataRef {
	t.Helper()
	var out []dataRef
	for _, d := range m.data {
		if d.typ == typ {
			out = append(out, d)
		}
	}
	if len(out) != 1 {
		t.Fatalf("repomd.xml lists %d %s entries, want 1", len(out), typ)
	}
	return out[0]
}

func TestHostedUpdateinfoAndComps(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "PUT rpm", e.put("rpms", helloFile, helloRPM(t)), http.StatusCreated)
	m, _ := e.metadata("rpms")
	if len(m.data) != 3 {
		t.Fatalf("without uploads repomd.xml lists %d files, want 3", len(m.data))
	}
	rec := e.do(http.MethodPut, "rpms", UpdateinfoFile, tokWrite, []byte(sampleUpdateinfo))
	wantCode(t, "PUT updateinfo", rec, http.StatusCreated)
	if loc := rec.Header().Get("Location"); loc != "/repository/rpms/"+UpdateinfoFile {
		t.Errorf("Location = %s", loc)
	}
	wantCode(t, "PUT comps", e.do(http.MethodPut, "rpms", CompsFile, tokWrite, []byte(sampleComps)), http.StatusCreated)

	// e.metadata verifies the signature and every listed file's digest
	// and size.
	m, primary := e.metadata("rpms")
	if len(m.data) != 6 || !strings.Contains(primary, "<name>hello</name>") {
		t.Fatalf("repomd.xml lists %d files, want 6", len(m.data))
	}
	for _, d := range m.data {
		if strings.HasSuffix(d.typ, "_db") || strings.HasSuffix(d.typ, "_zck") {
			t.Errorf("repomd.xml lists %s: sqlite and zchunk metadata are not generated", d.typ)
		}
	}
	u := dataOf(t, m, "updateinfo")
	if !strings.HasSuffix(u.href, "-updateinfo.xml.gz") || u.openDigest != blob.Sum([]byte(sampleUpdateinfo)) || u.openSize != int64(len(sampleUpdateinfo)) {
		t.Errorf("updateinfo entry = %+v", u)
	}
	if got := gunzip(t, e.get("rpms", u.href)); string(got) != sampleUpdateinfo {
		t.Errorf("updateinfo served:\n%s", got)
	}
	g, gz := dataOf(t, m, "group"), dataOf(t, m, "group_gz")
	if !strings.HasSuffix(g.href, "-comps.xml") || !g.openDigest.IsZero() || !strings.HasSuffix(gz.href, "-comps.xml.gz") || gz.openDigest != g.digest {
		t.Errorf("group = %+v, group_gz = %+v", g, gz)
	}
	plain := e.do(http.MethodGet, "rpms", g.href, tokRead, nil)
	if plain.Body.String() != sampleComps || plain.Header().Get("Content-Type") != "application/xml" {
		t.Errorf("group served as %s:\n%s", plain.Header().Get("Content-Type"), plain.Body)
	}
	for _, p := range []string{g.href, CompsFile, UpdateinfoFile, u.href, repomdFile} {
		hdr := e.do(http.MethodGet, "rpms", p, tokRead, nil).Header()
		if hdr.Get("Content-Security-Policy") != "sandbox; default-src 'none'" || hdr.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s is served without the sandbox headers: %v", p, hdr)
		}
		not := e.do(http.MethodGet, "rpms", p, tokRead, nil, "If-None-Match", hdr.Get("ETag"))
		if hdr := not.Header(); not.Code != http.StatusNotModified || hdr.Get("Content-Security-Policy") != "sandbox; default-src 'none'" || hdr.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("revalidating %s = %d without the sandbox headers: %v", p, not.Code, hdr)
		}
	}
	if got := gunzip(t, e.get("rpms", gz.href)); string(got) != sampleComps {
		t.Errorf("group_gz served:\n%s", got)
	}
	f, err := e.store.GetHostedFile(t.Context(), "rpms", UpdateinfoFile)
	if err != nil {
		t.Fatal(err)
	}
	if m.newest < f.CreatedAt.Unix() {
		t.Errorf("revision %d is older than the upload at %d", m.newest, f.CreatedAt.Unix())
	}
	if got := e.get("rpms", UpdateinfoFile); string(got) != sampleUpdateinfo {
		t.Errorf("GET of the upload:\n%s", got)
	}
	if log := e.audit.String(); !strings.Contains(log, `"coords":"rpm:repodata/updateinfo.xml@current"`) {
		t.Errorf("the upload is not audited:\n%s", log)
	}

	// A second replica serves the same bytes.
	first := e.get("rpms", repomdFile)
	e.mount("rpms", nil, e.blobs)
	if !bytes.Equal(e.get("rpms", repomdFile), first) {
		t.Error("two replicas generate different repomd.xml")
	}

	// An upload replaces the one before whatever the deployment policy,
	// and the previous file stays served to a client holding the older
	// repomd.xml.
	next := strings.Replace(sampleUpdateinfo, "EX-2026:0001", "EX-2026:0002", 1)
	wantCode(t, "PUT updateinfo again", e.do(http.MethodPut, "rpms", UpdateinfoFile, tokWrite, []byte(next)), http.StatusOK)
	m2, _ := e.metadata("rpms")
	u2 := dataOf(t, m2, "updateinfo")
	if u2.href == u.href || string(gunzip(t, e.get("rpms", u2.href))) != next {
		t.Errorf("the replaced updateinfo is not served: %s", u2.href)
	}
	if m2.newest < m.newest {
		t.Errorf("the revision went back: %d after %d", m2.newest, m.newest)
	}
	e.get("rpms", u.href)

	// Deleting needs the delete scope, and takes the entry out.
	wantCode(t, "DELETE comps as writer", e.do(http.MethodDelete, "rpms", CompsFile, tokWrite, nil), http.StatusForbidden)
	wantCode(t, "DELETE comps", e.do(http.MethodDelete, "rpms", CompsFile, tokDelete, nil), http.StatusNoContent)
	wantCode(t, "DELETE comps again", e.do(http.MethodDelete, "rpms", CompsFile, tokDelete, nil), http.StatusNotFound)
	wantCode(t, "GET deleted comps", e.do(http.MethodGet, "rpms", CompsFile, tokRead, nil), http.StatusNotFound)
	m3, _ := e.metadata("rpms")
	if len(m3.data) != 4 || m3.newest < m2.newest {
		t.Errorf("after the deletion repomd.xml lists %d files at revision %d (was %d)", len(m3.data), m3.newest, m2.newest)
	}
	if _, err := e.store.GetHostedVersion(t.Context(), "rpms", CompsFile, uploadedDocVersion); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("version of the deleted comps: %v", err)
	}
}

func TestHostedMetadataUploadRefusals(t *testing.T) {
	e := newHostedEnv(t)
	old := maxUploadedDocBytes
	t.Cleanup(func() { maxUploadedDocBytes = old })
	for _, c := range []struct {
		what, repo, path, token, body string
		code                          int
	}{
		{"anonymous", "rpms", UpdateinfoFile, "", sampleUpdateinfo, http.StatusUnauthorized},
		{"reader", "rpms", UpdateinfoFile, tokRead, sampleUpdateinfo, http.StatusForbidden},
		{"read-only repository", "frozen", UpdateinfoFile, tokWrite, sampleUpdateinfo, http.StatusMethodNotAllowed},
		{"over max_upload_bytes", "small", UpdateinfoFile, tokWrite, sampleUpdateinfo, http.StatusRequestEntityTooLarge},
		{"over the quota", "quota", CompsFile, tokWrite, sampleComps, http.StatusForbidden},
		{"not XML", "rpms", UpdateinfoFile, tokWrite, "advisories", http.StatusBadRequest},
		{"truncated", "rpms", UpdateinfoFile, tokWrite, "<updates><update>", http.StatusBadRequest},
		{"comps as updateinfo", "rpms", UpdateinfoFile, tokWrite, sampleComps, http.StatusBadRequest},
		{"updateinfo as comps", "rpms", CompsFile, tokWrite, sampleUpdateinfo, http.StatusBadRequest},
		{"two roots", "rpms", CompsFile, tokWrite, "<comps/><comps/>", http.StatusBadRequest},
		{"gzip", "rpms", UpdateinfoFile, tokWrite, "\x1f\x8b\x08\x00", http.StatusBadRequest},
		{"another name", "rpms", "repodata/other.yaml", tokWrite, "x", http.StatusBadRequest},
		{"another directory", "rpms", "other/updateinfo.xml", tokWrite, sampleUpdateinfo, http.StatusBadRequest},
	} {
		wantCode(t, c.what, e.do(http.MethodPut, c.repo, c.path, c.token, []byte(c.body)), c.code)
	}
	maxUploadedDocBytes = 16
	wantCode(t, "over the document limit", e.do(http.MethodPut, "rpms", CompsFile, tokWrite, []byte(sampleComps)), http.StatusRequestEntityTooLarge)
	maxUploadedDocBytes = old
	for _, repo := range []string{"rpms", "frozen", "small", "quota"} {
		if m, _ := e.metadata(repo); len(m.data) != 3 {
			t.Errorf("%s: a refused upload is listed: %d entries", repo, len(m.data))
		}
	}
	// Without redeploy a package is still not replaced, while a document is.
	wantCode(t, "PUT comps", e.do(http.MethodPut, "rpms", CompsFile, tokWrite, []byte(sampleComps)), http.StatusCreated)
	wantCode(t, "PUT comps again", e.do(http.MethodPut, "rpms", CompsFile, tokWrite, []byte(sampleComps)), http.StatusOK)
}

// A token scoped to package names cannot replace the repository's
// advisories or groups.
func TestHostedMetadataUploadScopedToken(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "PUT rpm", e.do(http.MethodPut, "rpms", helloFile, tokScoped, helloRPM(t)), http.StatusCreated)
	wantCode(t, "PUT updateinfo", e.do(http.MethodPut, "rpms", UpdateinfoFile, tokScoped, []byte(sampleUpdateinfo)), http.StatusForbidden)
	wantCode(t, "PUT comps", e.do(http.MethodPut, "rpms", CompsFile, tokScoped, []byte(sampleComps)), http.StatusForbidden)
}

func TestCheckXMLRoot(t *testing.T) {
	for doc, ok := range map[string]bool{
		sampleUpdateinfo: true, "<updates/>": true, "<!-- c --><updates></updates>\n": true,
		"": false, "<updates>": false, "<comps/>": false, "<updates/><updates/>": false,
		"<updates>&undefined;</updates>": false, "<updates><a></b></updates>": false,
		"<updates/>junk": false, "junk<updates/>": false, "<updates/>\n<!-- c -->\n": true,
		`<updates a="1" a="2"/>`: false, `<updates><update id="1" id="2"/></updates>`: false,
		`<updates a="1" b="1"/>`: true, "\xef\xbb\xbf<updates/>": true, "\xef\xbb\xbf" + sampleUpdateinfo: true,
		"<updates/>\xef\xbb\xbf":       false,
		"<updates/><!DOCTYPE updates>": false, "<updates><!DOCTYPE updates></updates>": false,
		"<!DOCTYPE updates><updates/>": true, "<updates/><?pi ok?>": true,
		// Characters XML does not allow, where encoding/xml does not look.
		"<!-- \xff --><updates/>": false, "<!-- \x01 --><updates/>": false, "<?pi \xff?><updates/>": false,
		"<!DOCTYPE updates \x01><updates/>": false, "<updates>\ufffe</updates>": false, "<!-- \ufffd \U0001F600 --><updates/>": true,
		// Declarations before the document element: one DOCTYPE at most.
		`<!ENTITY foo "bar"><updates/>`: false, "<!DOCTYPE updates><!DOCTYPE updates><updates/>": false,
		"<!DOCTYPE><updates/>": false, "<!DOCTYPEupdates><updates/>": false, "<!ELEMENT updates ANY><updates/>": false,
		`<!DOCTYPE updates [<!ENTITY foo "bar">]><updates/>`:                                     false,
		`<!DOCTYPE updates PUBLIC "-//Red Hat, Inc.//DTD Comps info//EN" "comps.dtd"><updates/>`: true,
		// Only XML white space stands outside the document element.
		"\u00a0<updates/>": false, "<updates/>\u00a0": false, "\u2028<updates/>": false, " \t\r\n<updates/>\r\n\t ": true,
		"&#32;<updates/>": false, "<updates/><![CDATA[ ]]>": false, "<updates>\u00a0<![CDATA[ ]]>&#32;</updates>": true,
		// The XML declaration starts the document or is not there.
		`<?xml version="1.0"?><updates/>`: true, ` <?xml version="1.0"?><updates/>`: false, `<updates/><?xml version="1.0"?>`: false,
	} {
		if err := checkXMLRoot([]byte(doc), "updates"); (err == nil) != ok {
			t.Errorf("checkXMLRoot(%q) = %v, want ok %v", doc, err, ok)
		}
	}
}

// A body without a declared length that passes the document limit is
// refused before the blob store keeps any of it.
func TestHostedMetadataUploadChunkedOverLimit(t *testing.T) {
	e := newHostedEnv(t)
	old := maxUploadedDocBytes
	t.Cleanup(func() { maxUploadedDocBytes = old })
	maxUploadedDocBytes = 16
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, format.MountPath("rpms")+CompsFile, io.NopCloser(strings.NewReader(sampleComps)))
	req.ContentLength = -1
	req.Header.Set("Authorization", "Bearer "+tokWrite)
	rec := httptest.NewRecorder()
	e.handlers["rpms"].ServeHTTP(rec, req)
	wantCode(t, "chunked PUT over the limit", rec, http.StatusRequestEntityTooLarge)
	for _, kept := range []string{sampleComps, sampleComps[:17]} {
		if rc, _, err := e.blobs.Get(t.Context(), blob.Sum([]byte(kept))); err == nil {
			_ = rc.Close()
			t.Errorf("the blob store kept %d bytes of the refused upload", len(kept))
		}
	}
	maxUploadedDocBytes = int64(len(sampleComps))
	wantCode(t, "PUT at the limit", e.do(http.MethodPut, "rpms", CompsFile, tokWrite, []byte(sampleComps)), http.StatusCreated)
}

// A bundle import or replication may replace a document with one
// uploaded earlier (it keeps file times); the revision still moves
// forward, dated by the repository's revision marker: no audit event of
// the import is stored here.
func TestHostedMetadataRevisionAfterOlderImport(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "PUT updateinfo", e.do(http.MethodPut, "rpms", UpdateinfoFile, tokWrite, []byte(sampleUpdateinfo)), http.StatusCreated)
	before, _ := e.metadata("rpms")
	f, err := e.store.GetHostedFile(t.Context(), "rpms", UpdateinfoFile)
	if err != nil {
		t.Fatal(err)
	}
	// What an import with --on-conflict=replace writes: the same path,
	// other bytes, an older time of its own.
	older := []byte("<updates></updates>\n")
	info, err := e.blobs.Put(t.Context(), bytes.NewReader(older), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	f.Digest, f.Size, f.Pin, f.CreatedAt = info.Digest, info.Size, info.Pin, f.CreatedAt.Add(-48*time.Hour)
	nextSecond()
	_, err = e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "rpms", Name: UpdateinfoFile,
		Version: &meta.HostedVersion{Version: uploadedDocVersion}, Files: []meta.HostedFile{f},
		KeepFileTimes: true, Redeploy: true, Actor: "import", Time: f.CreatedAt})
	if err != nil {
		t.Fatal(err)
	}
	after, _ := e.metadata("rpms")
	if u := dataOf(t, after, "updateinfo"); u.openDigest != info.Digest {
		t.Errorf("the imported updateinfo is not served: %+v", u)
	}
	if after.newest <= before.newest {
		t.Errorf("the revision did not move forward after an import of an older document: %d after %d", after.newest, before.newest)
	}
}

// A document nested deeper than any advisory or group file is refused:
// encoding/xml keeps every open element, so depth is memory.
func TestCheckXMLRootDepth(t *testing.T) {
	nested := func(n int) []byte {
		return []byte("<updates>" + strings.Repeat("<a>", n-1) + strings.Repeat("</a>", n-1) + "</updates>")
	}
	if err := checkXMLRoot(nested(maxUploadedDocDepth), "updates"); err != nil {
		t.Errorf("%d levels: %v", maxUploadedDocDepth, err)
	}
	err := checkXMLRoot(nested(maxUploadedDocDepth+1), "updates")
	if err == nil || !strings.Contains(err.Error(), "nested") {
		t.Errorf("%d levels: %v, want a nesting error", maxUploadedDocDepth+1, err)
	}
	// Unclosed elements are refused at the limit, not at the end.
	if err := checkXMLRoot([]byte("<updates>"+strings.Repeat("<a>", 1<<20)), "updates"); err == nil || !strings.Contains(err.Error(), "nested") {
		t.Errorf("a million open elements: %v, want a nesting error", err)
	}
	e := newHostedEnv(t)
	wantCode(t, "PUT nested", e.do(http.MethodPut, "rpms", UpdateinfoFile, tokWrite, nested(maxUploadedDocDepth+1)), http.StatusBadRequest)
}

// A refused document leaves nothing in the blob store: it is checked
// before it is stored.
func TestHostedMetadataUploadInvalidStoresNothing(t *testing.T) {
	e := newHostedEnv(t)
	for _, body := range []string{"advisories", "<updates><update>", sampleComps} {
		wantCode(t, "PUT invalid", e.do(http.MethodPut, "rpms", UpdateinfoFile, tokWrite, []byte(body)), http.StatusBadRequest)
		if rc, _, err := e.blobs.Get(t.Context(), blob.Sum([]byte(body))); err == nil {
			_ = rc.Close()
			t.Errorf("the blob store kept the refused %q", body[:10])
		}
	}
	// Over max_upload_bytes is still 413, valid or not, and stores nothing.
	for _, body := range []string{sampleUpdateinfo, strings.Repeat("x", len(sampleUpdateinfo))} {
		wantCode(t, "PUT over max_upload_bytes", e.do(http.MethodPut, "small", UpdateinfoFile, tokWrite, []byte(body)), http.StatusRequestEntityTooLarge)
		if rc, _, err := e.blobs.Get(t.Context(), blob.Sum([]byte(body))); err == nil {
			_ = rc.Close()
			t.Error("the blob store kept an upload over max_upload_bytes")
		}
	}
}

// A PUT that commits after a later-dated one (two requests racing, or
// replicas whose clocks differ) replaces the document without taking the
// revision back: the store keeps the path's newer time.
func TestHostedMetadataRevisionAfterEarlierPut(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "PUT updateinfo", e.do(http.MethodPut, "rpms", UpdateinfoFile, tokWrite, []byte(sampleUpdateinfo)), http.StatusCreated)
	f, err := e.store.GetHostedFile(t.Context(), "rpms", UpdateinfoFile)
	if err != nil {
		t.Fatal(err)
	}
	// The later-dated writer committed first.
	later := f.CreatedAt.Add(48 * time.Hour)
	f.CreatedAt = later
	if _, err := e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "rpms", Name: UpdateinfoFile,
		Version: &meta.HostedVersion{Version: uploadedDocVersion}, Files: []meta.HostedFile{f},
		KeepFileTimes: true, Redeploy: true, Actor: "writer", Time: later}); err != nil {
		t.Fatal(err)
	}
	before, _ := e.metadata("rpms")
	if before.newest != later.Unix() {
		t.Fatalf("revision %d, want %d", before.newest, later.Unix())
	}
	other := []byte("<updates></updates>\n")
	wantCode(t, "PUT updateinfo again", e.do(http.MethodPut, "rpms", UpdateinfoFile, tokWrite, other), http.StatusOK)
	after, _ := e.metadata("rpms")
	if u := dataOf(t, after, "updateinfo"); u.openDigest != blob.Sum(other) {
		t.Errorf("the replacing updateinfo is not served: %+v", u)
	}
	if after.newest < before.newest {
		t.Errorf("the revision went back after an earlier-dated PUT: %d after %d", after.newest, before.newest)
	}
}

// countingReader counts the bytes read from it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// A body without a declared length is read no further than the smaller
// of the document limit and hosted.max_upload_bytes: it is held in
// memory, so the configured limit bounds that too.
func TestHostedMetadataUploadChunkedOverMaxUpload(t *testing.T) {
	e := newHostedEnv(t)
	limit := e.raw["small"].hosted.MaxUploadBytes()
	body := &countingReader{r: strings.NewReader("<updates>" + strings.Repeat("<!-- padding -->", 1<<16) + "</updates>")}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, format.MountPath("small")+UpdateinfoFile, io.NopCloser(body))
	req.ContentLength = -1
	req.Header.Set("Authorization", "Bearer "+tokWrite)
	rec := httptest.NewRecorder()
	e.handlers["small"].ServeHTTP(rec, req)
	wantCode(t, "chunked PUT over max_upload_bytes", rec, http.StatusRequestEntityTooLarge)
	if !strings.Contains(rec.Body.String(), "hosted.max_upload_bytes") {
		t.Errorf("the refusal does not name the limit: %s", rec.Body)
	}
	if body.n > limit+1 {
		t.Errorf("read %d bytes of a body over the limit of %d", body.n, limit)
	}
}

// What a bundle import, a replication and a promotion ask before they
// write a document they did not receive as an upload: the size an upload
// may have (by the recorded size, and by the bytes when the record
// understates them) and the XML its path names.
func TestCheckStoredDocument(t *testing.T) {
	e := newHostedEnv(t)
	old := maxUploadedDocBytes
	t.Cleanup(func() { maxUploadedDocBytes = old })
	stored := func(path, content string) meta.HostedFile {
		t.Helper()
		info, err := e.blobs.Put(t.Context(), strings.NewReader(content), blob.Digest{})
		if err != nil {
			t.Fatal(err)
		}
		return meta.HostedFile{Path: path, Digest: info.Digest, Size: info.Size}
	}
	check := func(f meta.HostedFile) error { return CheckStoredDocument(t.Context(), e.blobs, f) }
	if err := check(stored(UpdateinfoFile, sampleUpdateinfo)); err != nil {
		t.Errorf("updateinfo: %v", err)
	}
	if err := check(stored(CompsFile, sampleComps)); err != nil {
		t.Errorf("comps: %v", err)
	}
	for what, f := range map[string]meta.HostedFile{
		"comps as updateinfo": stored(UpdateinfoFile, sampleComps),
		"not XML":             stored(CompsFile, "\x1f\x8b\x08\x00"),
		"too deep":            stored(UpdateinfoFile, "<updates>"+strings.Repeat("<a>", maxUploadedDocDepth)+strings.Repeat("</a>", maxUploadedDocDepth)+"</updates>"),
		"another path":        stored("repodata/other.yaml", sampleUpdateinfo),
		"a package's path":    stored("Packages/h/hello-1.0-1.noarch.rpm", sampleUpdateinfo),
	} {
		if err := check(f); !errors.Is(err, ErrDocument) {
			t.Errorf("%s: %v, want a refusal", what, err)
		}
	}
	// A blob that cannot be read is a failure, not a refusal.
	gone := meta.HostedFile{Path: UpdateinfoFile, Digest: blob.Sum([]byte("never stored")), Size: 12}
	if err := check(gone); err == nil || errors.Is(err, ErrDocument) {
		t.Errorf("a missing blob: %v, want an error that is no refusal", err)
	}

	f := stored(CompsFile, sampleComps)
	maxUploadedDocBytes = f.Size
	if err := check(f); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	maxUploadedDocBytes = f.Size - 1
	if err := check(f); !errors.Is(err, ErrDocument) || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("over the limit: %v, want a refusal", err)
	}
	// The recorded size is refused before the blob is read at all.
	big := gone
	big.Size = maxUploadedDocBytes + 1
	if err := check(big); !errors.Is(err, ErrDocument) {
		t.Errorf("a recorded size over the limit: %v, want a refusal without reading the blob", err)
	}
	// A record that understates its blob does not get it read whole.
	f.Size = 1
	if err := check(f); !errors.Is(err, ErrDocument) || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("a blob larger than its record: %v, want a refusal", err)
	}
}

// A stored document over the size a build reads (one written before
// imports checked documents) is left out of the metadata and the
// packages and the other document stay served, as with a stored file
// that is not an rpm: no metadata request answers 500.
func TestHostedMetadataLeavesOutOversizedDocument(t *testing.T) {
	e := newHostedEnv(t)
	old := maxUploadedDocBytes
	t.Cleanup(func() { maxUploadedDocBytes = old })
	wantCode(t, "PUT a", e.put("rpms", "a-1.0-1.noarch.rpm", simple(t, "a", -1)), http.StatusCreated)
	wantCode(t, "PUT updateinfo", e.do(http.MethodPut, "rpms", UpdateinfoFile, tokWrite, []byte(sampleUpdateinfo)), http.StatusCreated)
	wantCode(t, "PUT comps", e.do(http.MethodPut, "rpms", CompsFile, tokWrite, []byte(sampleComps)), http.StatusCreated)
	if m, _ := e.metadata("rpms"); len(m.data) != 6 {
		t.Fatalf("repomd.xml lists %d files, want primary, filelists, other, updateinfo, group and group_gz", len(m.data))
	}
	// updateinfo is the longer of the two samples.
	if len(sampleUpdateinfo) <= len(sampleComps) {
		t.Fatal("the test needs sampleUpdateinfo to be longer than sampleComps")
	}
	maxUploadedDocBytes = int64(len(sampleComps))
	e.mount("rpms", nil, e.blobs) // a replica with no snapshot of its own
	rec := e.do(http.MethodGet, "rpms", repomdFile, tokRead, nil)
	wantCode(t, "repomd.xml with an oversized stored document", rec, http.StatusOK)
	m, primary := e.metadata("rpms")
	if !strings.Contains(primary, "<name>a</name>") {
		t.Errorf("the package is not listed:\n%s", primary)
	}
	if len(m.data) != 5 {
		t.Errorf("repomd.xml lists %d files, want the oversized updateinfo left out and the rest kept", len(m.data))
	}
	for _, d := range m.data {
		if d.typ == "updateinfo" {
			t.Error("repomd.xml lists the oversized updateinfo")
		}
	}
	dataOf(t, m, "group_gz")
}
