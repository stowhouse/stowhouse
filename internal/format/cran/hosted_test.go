package cran

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

func TestHosted(t *testing.T) {
	e := newEnv(t)
	a10 := fakeupstream.CRANSource(t, "corpkit", "1.0", nil)
	a12 := fakeupstream.CRANSource(t, "corpkit", "1.2-1", map[string]string{"Imports": "methods,\n    stats (>= 4.0)", "License": "GPL (>= 2)"})
	old := fakeupstream.CRANSource(t, "corpkit", "0.9", nil)
	wb := fakeupstream.CRANWindowsBinary(t, "corpkit", "1.0", nil)
	mb := fakeupstream.CRANMacBinary(t, "corpkit", "1.0", nil)

	e.want(http.StatusNotFound, "", http.MethodGet, "int", src+"/corpkit_1.0.tar.gz", tokReader, nil)
	if got := e.available("int", src); got != "" {
		t.Fatalf("empty index: %q", got)
	}
	rec := e.want(http.StatusCreated, fakeupstream.CRANMD5(a10), http.MethodPut, "int", src+"/corpkit_1.0.tar.gz", tokWriter, a10)
	if loc := rec.Header().Get("Location"); loc != "/repository/int/src/contrib/corpkit_1.0.tar.gz" {
		t.Fatalf("Location %q", loc)
	}
	e.put("int", src+"/corpkit_1.2-1.tar.gz", a12)
	e.want(http.StatusForbidden, "too old", http.MethodPut, "int", src+"/corpkit_0.9.tar.gz", tokWriter, old)
	e.put("int", src+"/other_2.0.tar.gz", fakeupstream.CRANSource(t, "other", "2.0", nil))
	e.put("int", win+"/corpkit_1.0.zip", wb)
	e.put("int", mac+"/corpkit_1.0.tgz", mb)

	// The index has the highest version of each package.
	if got := e.available("int", src); got != "corpkit 1.2-1, other 2.0" {
		t.Fatalf("index: %q", got)
	}
	plain := string(e.get("int", src+"/PACKAGES"))
	want := "Package: corpkit\nVersion: 1.2-1\nDepends: R (>= 3.5.0)\nImports: methods, stats (>= 4.0)\nLicense: GPL (>= 2)\nMD5sum: " + fakeupstream.CRANMD5(a12) + "\nNeedsCompilation: no\n\n"
	if !strings.HasPrefix(plain, want) {
		t.Fatalf("index:\n%s\nwant first\n%s", plain, want)
	}
	if got := e.install("int", src, "corpkit"); !bytes.Equal(got, a12) {
		t.Fatal("source differs")
	}
	if got := e.available("int", win); got != "corpkit 1.0" {
		t.Fatalf("windows index: %q", got)
	}
	if !strings.Contains(string(e.get("int", win+"/PACKAGES")), "Built: R 4.4.1") {
		t.Fatal("a binary's entry has no Built")
	}
	if got := e.install("int", win, "corpkit"); !bytes.Equal(got, wb) {
		t.Fatal("windows binary differs")
	}
	if got := e.install("int", mac, "corpkit"); !bytes.Equal(got, mb) {
		t.Fatal("macOS binary differs")
	}
	// Every stored version is served at its path and below Archive.
	if got := e.get("int", src+"/corpkit_1.0.tar.gz"); !bytes.Equal(got, a10) {
		t.Fatal("older source differs")
	}
	if got := e.get("int", src+"/Archive/corpkit/corpkit_1.0.tar.gz"); !bytes.Equal(got, a10) {
		t.Fatal("archived source differs")
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "int", src+"/Archive/corpkit/corpkit_3.0.tar.gz", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", "bin/windows/contrib/4.3/corpkit_1.0.zip", tokReader, nil)
	if e.audited(meta.ActionHostedPublish, "cran:corpkit@1.0", "") != 3 {
		t.Fatal("the uploads of 1.0 are not audited once each")
	}
	if e.audited(meta.ActionServe, "cran:corpkit@1.0", "") < 3 {
		t.Fatal("downloads are not audited")
	}

	// A stored version cannot be replaced.
	e.want(http.StatusConflict, "", http.MethodPut, "int", src+"/corpkit_1.0.tar.gz", tokWriter, a10)
	// Unless the repository allows it.
	e.put("free", src+"/corpkit_1.0.tar.gz", a10)
	again := fakeupstream.CRANSource(t, "corpkit", "1.0", map[string]string{"Title": "Again"})
	e.want(http.StatusOK, "", http.MethodPut, "free", src+"/corpkit_1.0.tar.gz", tokWriter, again)
	if got := e.install("free", src, "corpkit"); !bytes.Equal(got, again) {
		t.Fatal("the replaced file is not served")
	}

	// Access.
	e.want(http.StatusUnauthorized, "", http.MethodPut, "int", src+"/x_1.0.tar.gz", "", a10)
	e.want(http.StatusForbidden, "", http.MethodPut, "int", src+"/x_1.0.tar.gz", tokReader, a10)
	e.want(http.StatusForbidden, "", http.MethodPut, "int", src+"/x_1.0.tar.gz", tokScoped, fakeupstream.CRANSource(t, "x", "1.0", nil))
	e.want(http.StatusCreated, "", http.MethodPut, "int", src+"/corpnew_1.0.tar.gz", tokScoped, fakeupstream.CRANSource(t, "corpnew", "1.0", nil))
	// A token that may read some packages is listed those only.
	if got := e.availableAs("int", src, tokScoped); got != "corpkit 1.2-1, corpnew 1.0" {
		t.Fatalf("index of a scoped token: %q", got)
	}
	e.want(http.StatusForbidden, "", http.MethodDelete, "int", src+"/corpkit_1.0.tar.gz", tokWriter, nil)

	// Deleting the highest version lists the one before it.
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", src+"/corpkit_1.2-1.tar.gz", tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodDelete, "int", src+"/corpkit_1.2-1.tar.gz", tokDeleter, nil)
	e.ahead.Store(int64(time.Minute)) // Past the listing's lifetime.
	if got := e.available("int", src); got != "corpkit 1.0, corpnew 1.0, other 2.0" {
		t.Fatalf("index after the delete: %q", got)
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "int", src+"/corpkit_1.2-1.tar.gz", tokReader, nil)
	// The binaries of 1.0 are versions of their own.
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", win+"/corpkit_1.0.zip", tokDeleter, nil)
	e.get("int", src+"/corpkit_1.0.tar.gz")
	e.get("int", mac+"/corpkit_1.0.tgz")
}

func TestHostedRefusesWhatIsNoPackage(t *testing.T) {
	e := newEnv(t)
	good := fakeupstream.CRANSource(t, "corpkit", "1.0", nil)
	tar := func(files map[string]string) []byte { return fakeupstream.CRANTar(t, files, "corpkit/DESCRIPTION") }
	desc := fakeupstream.CRANDescription
	for name, c := range map[string]struct {
		path string
		body []byte
		want string
	}{
		"another name":          {src + "/other_1.0.tar.gz", good, "has no other/DESCRIPTION"},
		"another version":       {src + "/corpkit_1.1.tar.gz", good, "not corpkit 1.1"},
		"not gzip":              {src + "/corpkit_1.0.tar.gz", []byte("plain text"), "not a gzip-compressed tar"},
		"truncated":             {src + "/corpkit_1.0.tar.gz", good[:len(good)/2], "unexpected EOF"},
		"no DESCRIPTION":        {src + "/corpkit_1.0.tar.gz", tar(map[string]string{"corpkit/R/a.R": "1"}), "has no corpkit/DESCRIPTION"},
		"DESCRIPTION elsewhere": {src + "/corpkit_1.0.tar.gz", tar(map[string]string{"x/DESCRIPTION": desc("corpkit", "1.0", nil, false)}), "has no corpkit/DESCRIPTION"},
		"malformed":             {src + "/corpkit_1.0.tar.gz", tar(map[string]string{"corpkit/DESCRIPTION": "<html>\n"}), "DESCRIPTION cannot be read"},
		"two entries":           {src + "/corpkit_1.0.tar.gz", tar(map[string]string{"corpkit/DESCRIPTION": desc("corpkit", "1.0", nil, false) + "\n" + desc("corpkit", "1.0", nil, false)}), "not one entry"},
		"binary as source":      {src + "/corpkit_1.0.tar.gz", fakeupstream.CRANMacBinary(t, "corpkit", "1.0", nil), "binary package"},
		"source as binary":      {mac + "/corpkit_1.0.tgz", good, "source package"},
		"tar as zip":            {win + "/corpkit_1.0.zip", good, "not a zip"},
		"zip of another":        {win + "/corpkit_1.0.zip", fakeupstream.CRANWindowsBinary(t, "other", "1.0", nil), "has no corpkit/DESCRIPTION"},
		"wrong ending":          {src + "/corpkit_1.0.zip", good, "upload a source package as"},
		"index":                 {src + "/PACKAGES", []byte("Package: evil\nVersion: 1.0\n"), "upload a source package as"},
		"archive":               {src + "/Archive/corpkit/corpkit_1.0.tar.gz", good, "upload a source package as"},
		"traversal":             {src + "/../../x/corpkit_1.0.tar.gz", good, "upload a source package as"},
	} {
		if rec := e.do(http.MethodPut, "int", c.path, tokWriter, c.body); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), c.want) {
			t.Errorf("%s: %d %q, want 400 containing %q", name, rec.Code, rec.Body, c.want)
		}
	}
	if got := e.available("int", src); got != "" {
		t.Fatalf("something was stored: %q", got)
	}

	t.Run("bounds", func(t *testing.T) {
		restore := func(scan, desc int64) func() {
			s, d := maxScanBytes, maxDescriptionBytes
			maxScanBytes, maxDescriptionBytes = scan, desc
			return func() { maxScanBytes, maxDescriptionBytes = s, d }
		}
		// DESCRIPTION after more than is read.
		late := fakeupstream.CRANTar(t, map[string]string{"corpkit/A": strings.Repeat("x", 4096), "corpkit/DESCRIPTION": desc("corpkit", "1.0", nil, false)}, "corpkit/A")
		undo := restore(1024, maxDescriptionBytes)
		e.want(http.StatusBadRequest, "within the first", http.MethodPut, "int", src+"/corpkit_1.0.tar.gz", tokWriter, late)
		undo()
		undo = restore(maxScanBytes, 64)
		e.want(http.StatusBadRequest, "larger than 64 bytes", http.MethodPut, "int", src+"/corpkit_1.0.tar.gz", tokWriter, good)
		e.want(http.StatusBadRequest, "larger than 64 bytes", http.MethodPut, "int", win+"/corpkit_1.0.zip", tokWriter, fakeupstream.CRANWindowsBinary(t, "corpkit", "1.0", nil))
		undo()
		e.put("int", src+"/corpkit_1.0.tar.gz", late)
	})
}
