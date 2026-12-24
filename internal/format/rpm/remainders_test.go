package rpm

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// twoRepos starts a server holding the env's fake repository below
// /9/x86_64 and a second one, with a package of its own, below
// /9/aarch64, and returns the options of an env proxying both.
func twoRepos(t *testing.T, o envOptions) (envOptions, *fakeupstream.RPM) {
	t.Helper()
	arm := fakeupstream.NewRPM(t, fakeupstream.RPMOptions{})
	arm.Add(fakeupstream.RPMPackage{Name: "hello", Version: "2.12", Release: "1.fc40", Arch: "aarch64"})
	arm.Publish(t)
	mux := http.NewServeMux()
	var x86 http.Handler
	mux.Handle("/9/x86_64/", http.StripPrefix("/9/x86_64", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { x86.ServeHTTP(w, r) })))
	mux.Handle("/9/aarch64/", http.StripPrefix("/9/aarch64", arm))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	o.upstreamURL = srv.URL
	o.moreKeys = []*testutil.PGPKey{arm.Key}
	populate := o.populate
	if populate == nil {
		populate = defaultPackages
	}
	o.populate = func(f *fakeupstream.RPM) {
		x86 = f
		populate(f)
	}
	return o, arm
}

func TestPaths(t *testing.T) {
	o, arm := twoRepos(t, envOptions{paths: []string{"$releasever/$basearch"}, rules: []config.Rule{minAge()}, revalidate: true})
	e := newEnv(t, o)
	helloArm := fakeupstream.RPMPath("hello", "2.12", "1.fc40", "aarch64")

	x86 := string(e.mustGet(t, "/9/x86_64/"+repomdFile))
	if !strings.Contains(x86, "-primary.xml.gz") {
		t.Fatalf("no filtered primary in the x86_64 repomd.xml:\n%s", x86)
	}
	if !bytes.Equal(e.mustGet(t, "/9/x86_64/"+hello), e.up.File(hello)) {
		t.Error("the x86_64 hello is not upstream's bytes")
	}
	if !bytes.Equal(e.mustGet(t, "/9/aarch64/"+helloArm), arm.File(helloArm)) {
		t.Error("the aarch64 hello is not upstream's bytes")
	}
	if !auditHas(t, e, "serve", "rpm:hello@2.12-1.fc40.aarch64", "") {
		t.Error("no serve audit event for the aarch64 hello")
	}
	// Each repository lists its own packages only, and policy applies in
	// each.
	e.expect(t, "/9/aarch64/"+hello, http.StatusNotFound, "not listed in the verified primary")
	e.expect(t, "/9/x86_64/"+helloArm, http.StatusNotFound, "not listed in the verified primary")
	e.expect(t, "/9/x86_64/"+evil, http.StatusForbidden, "refused by stowhouse policy rule age")
	// Metadata files are cached under their own repository's path.
	filelists := arm.DataHref("filelists")
	if !bytes.Equal(e.mustGet(t, "/9/aarch64/"+filelists), arm.File(filelists)) {
		t.Error("the aarch64 filelists is not upstream's bytes")
	}
	e.expect(t, "/9/x86_64/"+filelists, http.StatusNotFound, "not listed")

	// Nothing is served outside the configured paths, and a path
	// upstream does not have is upstream's 404.
	e.expect(t, "/"+repomdFile, http.StatusNotFound, "rpm.paths")
	e.expect(t, "/9/"+repomdFile, http.StatusNotFound, "rpm.paths")
	e.expect(t, "/9/s390x/"+repomdFile, http.StatusNotFound, "")
	e.expect(t, "/9/x86_64/mirrorlist", http.StatusOK, e.repoURL+"/9/x86_64/\n")

	// The replay guard is one per repository: rolling one back does not
	// refuse the other, and the other's newer timestamps do not refuse
	// this one.
	oldBody, oldSig := arm.File(repomdFile), arm.File(signatureFile)
	arm.Publish(t)
	arm.Publish(t)
	e.mustGet(t, "/9/aarch64/"+repomdFile)
	e.mustGet(t, "/9/x86_64/"+repomdFile)
	arm.Tamper(repomdFile, oldBody)
	arm.Tamper(signatureFile, oldSig)
	e.expect(t, "/9/aarch64/"+repomdFile, http.StatusBadGateway, "replayed or rolled-back")
	e.mustGet(t, "/9/x86_64/"+repomdFile)
}

func TestRoute(t *testing.T) {
	h := &Handler{}
	for _, p := range []string{"$releasever/BaseOS/$basearch/os", "9/BaseOS/x86_64/os/debug", "el$releasever-$basearch"} {
		rp, err := config.ParseRPMPath(p)
		if err != nil {
			t.Fatal(err)
		}
		h.paths = append(h.paths, rp)
	}
	for p, want := range map[string][2]string{
		"9/BaseOS/x86_64/os/repodata/repomd.xml":       {"9/BaseOS/x86_64/os", "repodata/repomd.xml"},
		"9.4/BaseOS/aarch64/os/Packages/b/bash.rpm":    {"9.4/BaseOS/aarch64/os", "Packages/b/bash.rpm"},
		"9/BaseOS/x86_64/os/debug/repodata/repomd.xml": {"9/BaseOS/x86_64/os/debug", "repodata/repomd.xml"},
		"el9-x86_64/repodata/repomd.xml":               {"el9-x86_64", "repodata/repomd.xml"},
	} {
		st, rest, ok := h.route(p)
		if !ok || st == nil || st.prefix != want[0] || rest != want[1] {
			t.Errorf("route(%q) = %v %q %v, want site %q and %q", p, st, rest, ok, want[0], want[1])
		}
	}
	for _, p := range []string{
		"repodata/repomd.xml", "9/BaseOS/x86_64/os", "9/AppStream/x86_64/os/repodata/repomd.xml",
		"9/BaseOS/x86-64/os/repodata/repomd.xml", "9/BaseOS/repodata/os/repomd.xml", "el9/repodata/repomd.xml",
	} {
		if st, _, ok := h.route(p); ok {
			t.Errorf("route(%q) matched site %q", p, st.prefix)
		}
	}
	if st, rest, ok := (&Handler{}).route("a/b"); !ok || st.prefix != "" || rest != "a/b" {
		t.Errorf("without paths route = %v %q %v", st, rest, ok)
	}
}

func TestSiteTable(t *testing.T) {
	h := &Handler{}
	first := h.site("0")
	for i := 1; i < maxSites; i++ {
		h.site(strconv.Itoa(i))
	}
	if h.site("0") != first {
		t.Error("a site is not kept between requests")
	}
	// A site that never verified gives way; its own request then fails
	// rather than keep state nothing will clean up.
	if h.site("new") == nil {
		t.Fatal("no room made for a new site among unverified ones")
	}
	var evicted *site
	for i := range maxSites {
		if s := h.sites.m[strconv.Itoa(i)]; s == nil {
			evicted = &site{Handler: h, evicted: true}
		}
	}
	if evicted == nil || len(h.sites.m) != maxSites {
		t.Fatalf("%d sites, want %d with one evicted", len(h.sites.m), maxSites)
	}
	if err := evicted.confirm(); !errors.Is(err, errSiteEvicted) {
		t.Errorf("confirm of an evicted site: %v", err)
	}
	// Verified sites are never evicted: their replay guards must last.
	for _, s := range h.sites.m {
		if err := s.confirm(); err != nil {
			t.Fatal(err)
		}
	}
	if s := h.site("one-more"); s != nil {
		t.Error("a verified site was evicted")
	}
	rec := httptest.NewRecorder()
	h.mount = "/repository/r/"
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/r/"+repomdFile, nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "split rpm.paths") {
		t.Errorf("request past the site limit = %d %q", rec.Code, rec.Body)
	}
}

func deltaFor(name, version, release string) fakeupstream.RPMDelta {
	return fakeupstream.RPMDelta{Name: name, Version: version, Release: release, Arch: "x86_64", OldVersion: "0.9", OldRelease: "1"}
}

func TestDeltaRPMs(t *testing.T) {
	helloDelta, evilDelta, ghost := deltaFor("hello", "2.12", "1.fc40"), deltaFor("evil", "1.0", "1"), deltaFor("ghost", "1.0", "1")
	sslDelta := deltaFor("openssl", "3.2.2", "3.fc40")
	sslDelta.Epoch = "1"
	e := newEnv(t, envOptions{rules: []config.Rule{minAge()}, populate: func(f *fakeupstream.RPM) {
		defaultPackages(f)
		for _, d := range []fakeupstream.RPMDelta{helloDelta, evilDelta, ghost, sslDelta} {
			f.AddDelta(d)
		}
	}})
	// prestodelta passes through, verified, as the other metadata does.
	presto := e.up.DataHref("prestodelta")
	if !bytes.Equal(e.mustGet(t, "/"+presto), e.up.File(presto)) {
		t.Error("prestodelta is not upstream's bytes")
	}
	if !bytes.Equal(e.mustGet(t, "/"+helloDelta.Path()), e.up.File(helloDelta.Path())) {
		t.Error("the delta is not upstream's bytes")
	}
	if !auditHas(t, e, "serve", "rpm:hello@2.12-1.fc40.x86_64", "") {
		t.Error("a served delta is not audited as a serve of the version it rebuilds")
	}
	e.mustGet(t, "/"+sslDelta.Path())
	if !auditHas(t, e, "serve", "rpm:openssl@1:3.2.2-3.fc40.x86_64", "") {
		t.Error("a delta of a version with an epoch is not audited under it")
	}
	// A delta rebuilds its version on the client: policy refuses it as it
	// refuses the .rpm.
	e.expect(t, "/"+evilDelta.Path(), http.StatusForbidden, "evil 1.0-1.x86_64 is refused by stowhouse policy rule age")
	e.expect(t, "/"+ghost.Path(), http.StatusNotFound, "which the verified primary metadata does not list")
	e.expect(t, "/drpms/unlisted.drpm", http.StatusNotFound, "not listed in verified prestodelta")
	e.up.Tamper(sslDelta.Path(), []byte("tampered"))
	e.mustGet(t, "/"+sslDelta.Path()) // cached, verified bytes

	e = newEnv(t, envOptions{populate: func(f *fakeupstream.RPM) {
		defaultPackages(f)
		f.AddDelta(helloDelta)
	}})
	e.up.Tamper(helloDelta.Path(), []byte("tampered"))
	e.expect(t, "/"+helloDelta.Path(), http.StatusBadGateway, "does not match the SHA-256 in the verified prestodelta metadata")
	if !auditHas(t, e, "decision", "rpm:hello@2.12-1.fc40.x86_64", IntegrityRule) {
		t.Error("the tampered delta is not audited under rpm-checksum")
	}
	// A repository without prestodelta serves no deltas.
	e = newEnv(t, envOptions{})
	e.expect(t, "/"+helloDelta.Path(), http.StatusNotFound, "not listed in verified prestodelta")
}

func TestParsePrestodelta(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	doc := `<?xml version="1.0"?><prestodelta>
<newpackage name="a" epoch="0" version="2" release="1" arch="x86_64">
  <delta oldepoch="0" oldversion="1" oldrelease="1"><filename>drpms/a-1-1_2-1.x86_64.drpm</filename><sequence>s</sequence><size>10</size><checksum type="sha256">` + sum + `</checksum></delta>
  <delta oldepoch="0" oldversion="0" oldrelease="1"><filename>../escape.drpm</filename><size>10</size><checksum type="sha256">` + sum + `</checksum></delta>
  <delta oldepoch="0" oldversion="0" oldrelease="2"><filename>drpms/nosum.drpm</filename><size>10</size></delta>
  <delta oldepoch="0" oldversion="0" oldrelease="3"><filename>drpms/nosize.drpm</filename><checksum type="sha256">` + sum + `</checksum></delta>
  <delta oldepoch="0" oldversion="0" oldrelease="4"><filename>drpms/sha1.drpm</filename><size>10</size><checksum type="sha">` + strings.Repeat("cd", 20) + `</checksum></delta>
  <delta oldepoch="0" oldversion="0" oldrelease="5"><filename>drpms/twice.drpm</filename><size>10</size><checksum type="sha256">` + sum + `</checksum></delta>
  <delta oldepoch="0" oldversion="0" oldrelease="6"><filename>drpms/twice.drpm</filename><size>11</size><checksum type="sha256">` + sum + `</checksum></delta>
  <delta oldepoch="0" oldversion="0" oldrelease="7"><filename>drpms/twice.drpm</filename><size>10</size><checksum type="sha256">` + sum + `</checksum></delta>
</newpackage>
<newpackage name="b" epoch="02" version="2" release="1" arch="noarch">
  <delta oldepoch="0" oldversion="1" oldrelease="1"><filename>drpms/b.drpm</filename><size>3</size><checksum type="sha256">` + sum + `</checksum></delta>
</newpackage>
</prestodelta>`
	idx, err := parsePrestodelta(strings.NewReader(doc), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.byHref) != 2 {
		t.Errorf("deltas = %v, want the two that can be verified", idx.byHref)
	}
	if d := idx.byHref["drpms/b.drpm"]; d.coords() != (coord.Coordinates{Ecosystem: "rpm", Name: "b", Version: "2:2-1.noarch"}) || d.size != 3 {
		t.Errorf("delta b = %+v (%s)", d, d.coords())
	}
	idx, err = parsePrestodelta(strings.NewReader(doc), true)
	if err != nil || idx.byHref["drpms/sha1.drpm"].sha1 != strings.Repeat("cd", 20) {
		t.Errorf("with SHA-1 allowed: %v %v", idx, err)
	}
	for _, bad := range []string{"", "<prestodelta>", "<other/>", "<prestodelta/><prestodelta/>", "<prestodelta><x></prestodelta>"} {
		if _, err := parsePrestodelta(strings.NewReader(bad), false); !errors.Is(err, errMalformed) {
			t.Errorf("parsePrestodelta(%q): %v, want errMalformed", bad, err)
		}
	}
}

func TestSHA1Repository(t *testing.T) {
	populate := func(f *fakeupstream.RPM) {
		defaultPackages(f)
		f.AddDelta(deltaFor("hello", "2.12", "1.fc40"))
	}
	delta := deltaFor("hello", "2.12", "1.fc40").Path()
	// Without the opt-in nothing of a SHA-1-only repository is served.
	e := newEnv(t, envOptions{repo: fakeupstream.RPMOptions{SHA1: true}, populate: populate})
	e.expect(t, "/"+repomdFile, http.StatusBadGateway, "rpm.allow_sha1")
	e.expect(t, "/"+hello, http.StatusBadGateway, "rpm.allow_sha1")
	e.expect(t, "/"+e.up.DataHref("filelists"), http.StatusNotFound, "rpm.allow_sha1")
	e = newEnv(t, envOptions{repo: fakeupstream.RPMOptions{SHA1: true}, populate: populate, passthrough: true})
	e.mustGet(t, "/"+repomdFile)
	e.expect(t, "/"+e.up.DataHref("primary"), http.StatusNotFound, "rpm.allow_sha1")
	e.expect(t, "/"+hello, http.StatusBadGateway, "rpm.allow_sha1")
	e.expect(t, "/"+delta, http.StatusNotFound, "not listed in verified prestodelta")

	e = newEnv(t, envOptions{repo: fakeupstream.RPMOptions{SHA1: true}, populate: populate, allowSHA1: true, rules: []config.Rule{minAge()}})
	primary, m := e.servedPrimary(t)
	if strings.Contains(primary, "evil") || !strings.Contains(primary, "<name>hello</name>") || !strings.Contains(primary, `<checksum type="sha"`) {
		t.Errorf("filtered primary of a SHA-1 repository:\n%s", primary)
	}
	if ref, _ := m.primary(); ref.digest.IsZero() {
		t.Error("stowhouse's own primary is not listed with a SHA-256")
	}
	filelists := e.up.DataHref("filelists")
	for range 2 { // from upstream, then from the cache
		if !bytes.Equal(e.mustGet(t, "/"+hello), e.up.File(hello)) {
			t.Error("hello is not upstream's bytes")
		}
		if !bytes.Equal(e.mustGet(t, "/"+filelists), e.up.File(filelists)) {
			t.Error("filelists is not upstream's bytes")
		}
		if !bytes.Equal(e.mustGet(t, "/"+delta), e.up.File(delta)) {
			t.Error("the delta is not upstream's bytes")
		}
	}
	tag := e.mustHeader(t, "/"+filelists, "ETag")
	if resp, _ := e.do(t, http.MethodGet, "/"+filelists, http.Header{"If-None-Match": {tag}}); !strings.HasPrefix(tag, `"sha1-`) || resp.StatusCode != http.StatusNotModified {
		t.Errorf("conditional SHA-1 filelists (%s) = %d, want 304", tag, resp.StatusCode)
	}
	e.expect(t, "/"+evil, http.StatusForbidden, "refused by stowhouse policy rule age")
	e.up.Tamper(openssl, []byte("not the package primary lists"))
	e.expect(t, "/"+openssl, http.StatusBadGateway, "does not match the SHA-1 in the verified primary metadata")
	if !auditHas(t, e, "decision", "rpm:openssl@1:3.2.2-3.fc40.x86_64", IntegrityRule) {
		t.Error("the tampered rpm is not audited under rpm-checksum")
	}
	other := e.up.DataHref("other")
	e.up.Tamper(other, []byte("tampered"))
	e.expect(t, "/"+other, http.StatusBadGateway, "does not match")
	if e.metric("stowhouse_integrity_failures_total") == "" {
		t.Error("SHA-1 mismatches are not counted as integrity failures")
	}

	e = newEnv(t, envOptions{repo: fakeupstream.RPMOptions{SHA1: true}, allowSHA1: true})
	e.up.Tamper(e.up.DataHref("primary"), []byte("tampered"))
	e.expect(t, "/"+repomdFile, http.StatusBadGateway, "does not match")
}

func TestRangeRequests(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge()}})
	want := e.up.File(hello)
	etag := `"` + blob.Sum(want).Hex() + `"`
	get := func(p string, hdr http.Header) (response, []byte) { return e.do(t, http.MethodGet, p, hdr) }

	resp, body := get("/"+hello, http.Header{"Range": {"bytes=5-9"}})
	if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(body, want[5:10]) ||
		resp.Header.Get("Content-Range") != fmt.Sprintf("bytes 5-9/%d", len(want)) || resp.Header.Get("Content-Length") != "5" || resp.Header.Get("ETag") != etag {
		t.Errorf("bytes=5-9 = %d %q %v", resp.StatusCode, body, resp.Header)
	}
	sizes := 0
	for _, l := range e.audit.Lines(t) {
		if l["action"] == "serve" && l["coords"] == "rpm:hello@2.12-1.fc40.x86_64" && l["size"] == float64(5) {
			sizes++
		}
	}
	if sizes != 1 {
		t.Errorf("%d serve events of 5 bytes for the range, want 1", sizes)
	}
	// A resumed download: from an offset to the end, under If-Range.
	resp, body = get("/"+hello, http.Header{"Range": {"bytes=7-"}, "If-Range": {etag}})
	if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(body, want[7:]) {
		t.Errorf("bytes=7- = %d %q", resp.StatusCode, body)
	}
	// Another representation's validator, or a date, gets the whole file.
	for _, ifRange := range []string{`"other"`, "W/" + etag, "Mon, 02 Jan 2006 15:04:05 GMT"} {
		resp, body = get("/"+hello, http.Header{"Range": {"bytes=7-"}, "If-Range": {ifRange}})
		if resp.StatusCode != http.StatusOK || !bytes.Equal(body, want) {
			t.Errorf("If-Range %s = %d, want the whole file", ifRange, resp.StatusCode)
		}
	}
	// Ranges stowhouse does not honour get the whole file too.
	for _, r := range []string{"bytes=-5", "bytes=0-1,3-4", "lines=1-2", "bytes=9-5"} {
		if resp, body = get("/"+hello, http.Header{"Range": {r}}); resp.StatusCode != http.StatusOK || !bytes.Equal(body, want) {
			t.Errorf("Range %s = %d, want the whole file", r, resp.StatusCode)
		}
	}
	resp, _ = get("/"+hello, http.Header{"Range": {fmt.Sprintf("bytes=%d-", len(want))}})
	if resp.StatusCode != http.StatusRequestedRangeNotSatisfiable || resp.Header.Get("Content-Range") != fmt.Sprintf("bytes */%d", len(want)) {
		t.Errorf("a range past the end = %d %v", resp.StatusCode, resp.Header)
	}
	if resp, _ = get("/"+hello, http.Header{"If-Match": {`"other"`}, "Range": {"bytes=0-1"}}); resp.StatusCode != http.StatusPreconditionFailed {
		t.Errorf("If-Match of other content = %d, want 412", resp.StatusCode)
	}
	if resp, body = e.do(t, http.MethodHead, "/"+hello, http.Header{"Range": {"bytes=0-1"}}); resp.StatusCode != http.StatusOK || len(body) != 0 ||
		resp.Header.Get("Accept-Ranges") != "bytes" || resp.Header.Get("Content-Length") != strconv.Itoa(len(want)) {
		t.Errorf("HEAD with a range = %d %v", resp.StatusCode, resp.Header)
	}
	// A refused version is refused whatever part is asked for.
	if resp, _ = get("/"+evil, http.Header{"Range": {"bytes=0-1"}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("range of a refused version = %d", resp.StatusCode)
	}
	// Metadata files and the filtered primary take ranges as well.
	filelists := e.up.DataHref("filelists")
	resp, body = get("/"+filelists, http.Header{"Range": {"bytes=2-5"}})
	if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(body, e.up.File(filelists)[2:6]) {
		t.Errorf("range of filelists = %d %q", resp.StatusCode, body)
	}
	_, m := e.servedPrimary(t)
	ref, _ := m.primary()
	whole := e.mustGet(t, "/"+ref.href)
	if resp, body = get("/"+ref.href, http.Header{"Range": {"bytes=1-3"}}); resp.StatusCode != http.StatusPartialContent || !bytes.Equal(body, whole[1:4]) {
		t.Errorf("range of the filtered primary = %d", resp.StatusCode)
	}
	// A tampered cached file never completes a range: the whole content
	// is still checked.
	e = newEnv(t, envOptions{})
	e.up.Tamper(hello, []byte("not the package primary lists"))
	if resp, _ = e.do(t, http.MethodGet, "/"+hello, http.Header{"Range": {"bytes=0-3"}}); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("range of a tampered rpm = %d, want 502", resp.StatusCode)
	}
}

func TestMirrorlistAndMetalink(t *testing.T) {
	for _, passthrough := range []bool{false, true} {
		e := newEnv(t, envOptions{passthrough: passthrough, rules: []config.Rule{minAge()}})
		resp, body := e.get(t, "/mirrorlist")
		if resp.StatusCode != http.StatusOK || string(body) != e.repoURL+"/\n" || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
			t.Errorf("mirrorlist = %d %q", resp.StatusCode, body)
		}
		resp, body = e.get(t, "/metalink")
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/metalink+xml" {
			t.Fatalf("metalink = %d %v: %s", resp.StatusCode, resp.Header, body)
		}
		var ml struct {
			Files []struct {
				Name   string `xml:"name,attr"`
				Size   int    `xml:"size"`
				Stamp  int64  `xml:"timestamp"`
				Hashes []struct {
					Type string `xml:"type,attr"`
					Hex  string `xml:",chardata"`
				} `xml:"verification>hash"`
				URLs []struct {
					Protocol string `xml:"protocol,attr"`
					URL      string `xml:",chardata"`
				} `xml:"resources>url"`
			} `xml:"files>file"`
		}
		if err := xml.Unmarshal(body, &ml); err != nil || len(ml.Files) != 1 {
			t.Fatalf("metalink does not parse (%v):\n%s", err, body)
		}
		f := ml.Files[0]
		repomd := e.mustGet(t, "/"+repomdFile)
		if f.Name != "repomd.xml" || f.Size != len(repomd) || f.Stamp == 0 || len(f.Hashes) != 2 || len(f.URLs) != 1 {
			t.Fatalf("metalink file = %+v", f)
		}
		if f.Hashes[0].Type != "sha256" || f.Hashes[0].Hex != fmt.Sprintf("%x", sha256.Sum256(repomd)) ||
			f.Hashes[1].Type != "sha512" || f.Hashes[1].Hex != fmt.Sprintf("%x", sha512.Sum512(repomd)) {
			t.Errorf("metalink hashes %+v are not those of the served repomd.xml", f.Hashes)
		}
		if f.URLs[0].URL != e.repoURL+"/"+repomdFile || f.URLs[0].Protocol != "http" {
			t.Errorf("metalink url = %+v", f.URLs[0])
		}
	}
	// Neither names a mirror for a repository that does not verify.
	e := newEnv(t, envOptions{otherKey: true})
	e.expect(t, "/mirrorlist", http.StatusBadGateway, "failed verification")
	e.expect(t, "/metalink", http.StatusBadGateway, "failed verification")
	// server.base_url wins over the request's Host.
	e = newEnv(t, envOptions{})
	e.handler.deps.BaseURL = "https://stowhouse.example.com/"
	e.expect(t, "/mirrorlist", http.StatusOK, "https://stowhouse.example.com/repository/"+testRepo+"/\n")
	e.expect(t, "/metalink", http.StatusOK, `<url protocol="https" type="https" preference="100">https://stowhouse.example.com/repository/`+testRepo+"/repodata/repomd.xml</url>")
}

const evilCoords = "rpm:evil@1.0-1.x86_64"

// decisions counts the audited refusals of evilCoords.
func decisions(t *testing.T, e *env) int {
	t.Helper()
	e.inflight.Wait()
	n := 0
	for _, l := range e.audit.Lines(t) {
		if l["action"] == "decision" && l["coords"] == evilCoords {
			n++
		}
	}
	return n
}

func TestRefusalAuditedOncePerDay(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge()}})
	now := time.Now()
	e.handler.now = func() time.Time { return now }
	e.mustGet(t, "/"+repomdFile)
	if n := decisions(t, e); n != 1 {
		t.Fatalf("%d refusal events after the first evaluation, want 1", n)
	}
	// Every filterTTL the versions are judged again; the standing refusal
	// is not audited again.
	for range 5 {
		now = now.Add(filterTTL + time.Second)
		e.mustGet(t, "/"+repomdFile)
	}
	if n := decisions(t, e); n != 1 {
		t.Errorf("%d refusal events after 6 evaluations within a day, want 1", n)
	}
	if n := len(e.handler.site("").filters.m); n < 6 {
		t.Fatalf("%d evaluations ran, want 6: the test did not re-evaluate", n)
	}
	// A refused download is a request for the version: always audited.
	e.expect(t, "/"+evil, http.StatusForbidden, "refused")
	e.expect(t, "/"+evil, http.StatusForbidden, "refused")
	if n := decisions(t, e); n != 3 {
		t.Errorf("%d refusal events after two refused downloads, want 3", n)
	}
	// After AuditMemoryTTL the refusal, still standing, is audited again.
	now = now.Add(format.AuditMemoryTTL)
	e.mustGet(t, "/"+repomdFile)
	if n := decisions(t, e); n != 4 {
		t.Errorf("%d refusal events a day later, want 4", n)
	}
}

// TestRangesCountOnce fetches a package in parts: the answer with its last
// byte is the one download (ADR 0081).
func TestRangesCountOnce(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := "/" + hello
	for _, tt := range []struct {
		rng                string
		downloads, touches int64
	}{{"", 1, 0}, {"bytes=0-3", 0, 1}, {"bytes=4-", 1, 0}, {"bytes=99999999-", 0, 0}} {
		e.uses.downloads.Store(0)
		e.uses.touches.Store(0)
		hdr := http.Header{}
		if tt.rng != "" {
			hdr.Set("Range", tt.rng)
		}
		e.do(t, http.MethodGet, p, hdr)
		if d, n := e.uses.downloads.Load(), e.uses.touches.Load(); d != tt.downloads || n != tt.touches {
			t.Errorf("range %q: %d downloads and %d other uses, want %d and %d", tt.rng, d, n, tt.downloads, tt.touches)
		}
	}
}
