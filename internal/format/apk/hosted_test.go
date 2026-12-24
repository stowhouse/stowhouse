package apk

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const hostedRepos = `
  - {name: int, format: apk, type: hosted, apk: {signing_key_env: APK_KEY}}
  - {name: loose, format: apk, type: hosted, hosted: {deployment: allow_redeploy}, apk: {signing_key_env: APK_KEY}}
  - {name: mit, format: apk, type: hosted, policy: [licences], apk: {signing_key_env: APK_KEY}}
  - {name: listed, format: apk, type: hosted, policy: [deny-old], apk: {signing_key_env: APK_KEY}}`

func TestHosted(t *testing.T) {
	e := newEnv(t, hostedRepos)
	e.wantList("int", "x86_64", tokReader, "")
	p := pkg("web-1.0-r0")
	p.Depends, p.Provides = "so:libc.so.6 busybox>=1", "cmd:web=1.0-r0"
	p.Info = "maintainer = A. Person <a@example.org>\ncommit = 1234\nprovider_priority = 5\ninstall_if = web=1.0-r0 docs\n"
	web := fakeupstream.APKFile(t, p)
	rec := e.want(http.StatusCreated, "", http.MethodPut, "int", "x86_64/web-1.0-r0.apk", tokWriter, web)
	if got := rec.Header().Get("Location"); got != "/repository/int/x86_64/web-1.0-r0.apk" {
		t.Errorf("Location = %q", got)
	}
	var answer map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil || answer["name"] != "web" || answer["version"] != "1.0-r0" || answer["arch"] != "x86_64" {
		t.Errorf("answer = %s", rec.Body)
	}
	x := e.index("int", "x86_64", tokReader)
	want := strings.TrimSuffix(p.Record(t, web), "D:so:libc.so.6 busybox>=1\np:cmd:web=1.0-r0\n")
	want = strings.Replace(want, "t:16", "m:A. Person <a@example.org>\nt:16", 1) + "c:1234\nk:5\nD:so:libc.so.6 busybox>=1\np:cmd:web=1.0-r0\ni:web=1.0-r0 docs\n"
	if len(x.records) != 1 || x.records[0].raw != want {
		t.Fatalf("record:\n%s\nwant:\n%s", x.records[0].raw, want)
	}
	got := e.get("int", "x86_64/web-1.0-r0.apk")
	if !bytes.Equal(got.Body.Bytes(), web) || got.Header().Get("Content-Type") != ContentType {
		t.Errorf("not the uploaded file: %v", got.Header())
	}
	if e.audited(meta.ActionServe, "apk:web@1.0-r0.x86_64", "") != 1 {
		t.Error("the download is not audited")
	}

	// The same bytes for the same content, on every replica.
	one := e.get("int", "x86_64/APKINDEX.tar.gz")
	h := e.raw["int"].(*HostedHandler)
	h.snap, h.views = nil, map[string]*hostedView{}
	two := e.get("int", "x86_64/APKINDEX.tar.gz")
	if !bytes.Equal(one.Body.Bytes(), two.Body.Bytes()) {
		t.Error("two builds of one index differ")
	}
	if rec := e.do(http.MethodGet, "int", "x86_64/APKINDEX.tar.gz", tokReader, nil, "If-None-Match", one.Header().Get("ETag")); rec.Code != http.StatusNotModified {
		t.Errorf("If-None-Match = %d", rec.Code)
	}

	e.want(http.StatusConflict, "", http.MethodPut, "int", "x86_64/web-1.0-r0.apk", tokWriter, web)
	e.want(http.StatusForbidden, "", http.MethodPut, "int", "x86_64/web-1.0-r0.apk", tokReader, web)
	e.want(http.StatusForbidden, "", http.MethodDelete, "int", "x86_64/web-1.0-r0.apk", tokWriter, nil)
	e.want(http.StatusUnauthorized, "", http.MethodGet, "int", "x86_64/APKINDEX.tar.gz", "", nil)
	e.want(http.StatusBadRequest, "no directories above", http.MethodPut, "int", "v3.22/x86_64/web-1.0-r0.apk", tokWriter, web)
	e.want(http.StatusBadRequest, "<arch>/<name>-<version>.apk", http.MethodPut, "int", "web-1.0-r0.apk", tokWriter, web)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", "v3.22/x86_64/APKINDEX.tar.gz", tokReader, nil)
	e.want(http.StatusNotFound, "apk 3 reads", http.MethodGet, "int", "x86_64/Packages.adb", tokReader, nil)
	e.want(http.StatusMethodNotAllowed, "", http.MethodPost, "int", "x86_64/web-1.0-r0.apk", tokWriter, web)
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", "x86_64/web-1.0-r0.apk", tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodDelete, "int", "x86_64/web-1.0-r0.apk", tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", "x86_64/web-1.0-r0.apk", tokReader, nil)
	e.wantList("int", "x86_64", tokReader, "")
}

// TestHostedNoarch: a package at noarch/ is in every index, under that
// index's architecture, and one for the architecture itself comes first.
func TestHostedNoarch(t *testing.T) {
	e := newEnv(t, hostedRepos)
	docs := pkg("docs-1.0-r0")
	docs.Arch = noarch
	file := e.push("int", noarch, docs)
	arm := pkg("web-1.0-r0")
	arm.Arch = "aarch64"
	e.push("int", "aarch64", arm)
	// One for every architecture may also be kept in one's directory.
	here := docs
	here.Info = "commit = 1234\n"
	own := e.push("int", "aarch64", here)
	e.wantList("int", "x86_64", tokReader, "docs-1.0-r0")
	e.wantList("int", "aarch64", tokReader, "docs-1.0-r0 web-1.0-r0")
	if x := e.index("int", "x86_64", tokReader); x.records[0].noarch {
		t.Error("the index sends clients to noarch/, where they do not look for its other packages")
	}
	for arch, want := range map[string][]byte{"x86_64": file, noarch: file, "aarch64": own} {
		if !bytes.Equal(e.get("int", arch+"/docs-1.0-r0.apk").Body.Bytes(), want) {
			t.Errorf("%s: another file", arch)
		}
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "int", "x86_64/web-1.0-r0.apk", tokReader, nil)
	if e.audited(meta.ActionServe, "apk:docs@1.0-r0.noarch", "") != 2 {
		t.Error("a download from another architecture's index is not audited as the package's")
	}
}

func TestHostedRefusesUploads(t *testing.T) {
	e := newEnv(t, hostedRepos)
	p := pkg("web-1.0-r0")
	good := fakeupstream.APKFile(t, p)
	data := fakeupstream.APKSegment(t, false, fakeupstream.APKEntry{Name: "etc/x", Body: []byte("x")})
	control := func(entries ...fakeupstream.APKEntry) []byte {
		return append(fakeupstream.APKSegment(t, true, entries...), data...)
	}
	info := func(s string) fakeupstream.APKEntry { return fakeupstream.APKEntry{Name: ".PKGINFO", Body: []byte(s)} }
	const head = "pkgname = web\npkgver = 1.0-r0\narch = x86_64\n"
	hash := "datahash = " + strings.Repeat("0", 64) + "\n"
	with := func(change func(p *fakeupstream.APKPackage)) []byte {
		q := p
		change(&q)
		return fakeupstream.APKFile(t, q)
	}
	for name, tc := range map[string]struct {
		body []byte
		want string
	}{
		"nothing":                  {nil, "not a usable apk package"},
		"HTML":                     {[]byte("<html>"), "not a usable apk package"},
		"apk v3":                   {[]byte("ADBd0000"), "apk v3"},
		"another package":          {with(func(p *fakeupstream.APKPackage) { p.Name = "api" }), "is of api-1.0-r0"},
		"another architecture":     {with(func(p *fakeupstream.APKPackage) { p.Arch = "aarch64" }), "for aarch64"},
		"a control character":      {with(func(p *fakeupstream.APKPackage) { p.Info = "maintainer = a\rP:api\n" }), "control characters"},
		"a second name":            {with(func(p *fakeupstream.APKPackage) { p.Info = "pkgname = api\n" }), "two lines"},
		"a size that is no number": {with(func(p *fakeupstream.APKPackage) { p.Info = "provider_priority = x\n" }), "no number"},
		"cut short":                {good[:len(good)-5], "SHA-256"},
		"no datahash":              {control(info(head)), "no datahash"},
		"another datahash":         {control(info(head + hash)), "SHA-256"},
		"no .PKGINFO":              {control(fakeupstream.APKEntry{Name: ".post-install"}), "no .PKGINFO"},
		"two .PKGINFO":             {control(info(head+hash), info(head+hash)), "two files .PKGINFO"},
		"a file beside it":         {control(info(head+hash), fakeupstream.APKEntry{Name: "etc/passwd"}), `"etc/passwd" in its control segment`},
		"a hidden directory":       {control(info(head+hash), fakeupstream.APKEntry{Name: ".x/passwd"}), "in its control segment"},
		"no data segment":          {fakeupstream.APKSegment(t, true, info(head+hash)), "no data segment"},
		"a segment of nothing":     {control(), "no .PKGINFO"},
		"a huge control segment":   {control(fakeupstream.APKEntry{Name: ".x", Body: make([]byte, maxControlText)}, info(head+hash)), "larger than"},
		"a huge .PKGINFO":          {control(info(head + hash + strings.Repeat("#", maxPkginfo))), "at most"},
	} {
		rec := e.do(http.MethodPut, "int", "x86_64/web-1.0-r0.apk", tokWriter, tc.body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("%s = %d %.300q, want 400 with %q", name, rec.Code, rec.Body, tc.want)
		}
	}
	// What apk 3 does not accept as a version, though the path has one.
	old := fakeupstream.APKPackage{Name: "web", Version: "1..2", Arch: "x86_64"}
	e.want(http.StatusBadRequest, "does not accept", http.MethodPut, "int", "x86_64/web-1..2.apk", tokWriter, fakeupstream.APKFile(t, old))
	e.wantList("int", "x86_64", tokReader, "")
	e.want(http.StatusCreated, "", http.MethodPut, "int", "x86_64/web-1.0-r0.apk", tokWriter, good)
}

func TestHostedPolicy(t *testing.T) {
	e := newEnv(t, hostedRepos)
	gpl := pkg("gpl-1.0-r0")
	gpl.License = "GPL-2.0-only"
	e.want(http.StatusForbidden, "licences", http.MethodPut, "mit", "x86_64/gpl-1.0-r0.apk", tokWriter, fakeupstream.APKFile(t, gpl))
	e.push("mit", "x86_64", pkg("web-1.0-r0"))
	e.wantList("mit", "x86_64", tokReader, "web-1.0-r0")
	e.want(http.StatusForbidden, "deny-old", http.MethodPut, "listed", "x86_64/web-1.0-r0.apk", tokWriter, fakeupstream.APKFile(t, pkg("web-1.0-r0")))
	e.push("listed", "x86_64", pkg("web-2.0-r0"))
}

func TestHostedRedeploy(t *testing.T) {
	e := newEnv(t, hostedRepos)
	e.push("loose", "x86_64", pkg("web-1.0-r0"))
	first := e.index("loose", "x86_64", tokReader).records[0].sum
	other := pkg("web-1.0-r0")
	other.Info = "commit = 1234\n"
	e.want(http.StatusOK, "", http.MethodPut, "loose", "x86_64/web-1.0-r0.apk", tokWriter, fakeupstream.APKFile(t, other))
	if x := e.index("loose", "x86_64", tokReader); len(x.records) != 1 || x.records[0].sum == first {
		t.Error("the index still has the package that was replaced")
	}
}

func TestHostedScopedReader(t *testing.T) {
	e := newEnv(t, hostedRepos)
	e.push("int", "x86_64", pkg("web-1.0-r0"))
	e.push("int", "x86_64", pkg("acme-x-1.0-r0"))
	e.wantList("int", "x86_64", tokScoped, "acme-x-1.0-r0")
	e.wantList("int", "x86_64", tokReader, "acme-x-1.0-r0 web-1.0-r0")
	e.want(http.StatusForbidden, "", http.MethodGet, "int", "x86_64/web-1.0-r0.apk", tokScoped, nil)
	e.want(http.StatusForbidden, "", http.MethodPut, "int", "x86_64/api-1.0-r0.apk", tokScoped, fakeupstream.APKFile(t, pkg("api-1.0-r0")))
}

// TestHostedReusesWork: a publish is in the next index, for which only what
// is new is read.
func TestHostedReusesWork(t *testing.T) {
	e := newEnv(t, hostedRepos)
	h := e.raw["int"].(*HostedHandler)
	now := time.Now().Truncate(viewTTL) // The start of a period, which listingTTL does not end.
	h.now = func() time.Time { return now }
	h.judge.now = h.now
	e.push("int", "x86_64", pkg("web-1.0-r0"))
	e.wantList("int", "x86_64", tokReader, "web-1.0-r0")
	info := h.snap.packages["web"].entries[0].info
	e.push("int", "x86_64", pkg("api-1.0-r0"))
	e.wantList("int", "x86_64", tokReader, "api-1.0-r0 web-1.0-r0")
	if h.snap.packages["web"].entries[0].info != info {
		t.Error("a package that did not change was read again")
	}
	served := h.views["x86_64"].served
	now = now.Add(listingTTL)
	e.wantList("int", "x86_64", tokReader, "api-1.0-r0 web-1.0-r0")
	if h.views["x86_64"].served != served {
		t.Error("an index that did not change was signed again")
	}
	for i := range maxArchs + 1 {
		e.get("int", "x"+strings.Repeat("y", i%8)+string(rune('a'+i%26))+"/APKINDEX.tar.gz")
	}
	if n := len(h.views); n > maxArchs {
		t.Errorf("%d architectures' indexes are kept", n)
	}
}

func TestReadStored(t *testing.T) {
	e := newEnv(t, hostedRepos)
	e.push("int", "x86_64", pkg("web-1.0-r0"))
	f, err := e.store.GetHostedFile(t.Context(), "int", "x86_64/web-1.0-r0.apk")
	if err != nil {
		t.Fatal(err)
	}
	v, err := e.store.GetHostedVersion(t.Context(), "int", "web", "1.0-r0.x86_64")
	if err != nil {
		t.Fatal(err)
	}
	h := e.raw["int"].(*HostedHandler)
	s, err := ReadStored(t.Context(), h.deps.Blobs, f.Digest, f.Path)
	if err != nil || s.Name != "web" || s.Version != "1.0-r0.x86_64" || s.Path != f.Path || s.Description != "The web package" || !bytes.Equal(s.Metadata, v.Metadata) {
		t.Errorf("ReadStored = %+v, %v; the upload stored %s", s, err, v.Metadata)
	}
	if got := StoredLicences(v.Metadata); !slices.Equal(got, []string{"MIT"}) {
		t.Errorf("licences = %q", got)
	}
	for _, p := range []string{"x86_64/api-1.0-r0.apk", "aarch64/web-1.0-r0.apk", "web-1.0-r0.apk", "v3/x86_64/web-1.0-r0.apk"} {
		if _, err := ReadStored(t.Context(), h.deps.Blobs, f.Digest, p); err == nil {
			t.Errorf("%s: no error", p)
		}
	}
}
