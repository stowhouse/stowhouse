package cran

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

func TestProxy(t *testing.T) {
	e := newEnv(t)
	a := e.up.Add(t, src, "alpha", "1.2.0", nil, "Extra: <script>")
	e.up.Add(t, src, "old", "0.9", nil)
	e.up.Add(t, src, "gpl", "2.0-1", map[string]string{"License": "GPL (>= 2)"})
	e.up.SetEntry(src, "moved", "Package: moved\nVersion: 1.0\nPath: 4.5.0/Recommended\n")
	wb := e.up.Add(t, win, "alpha", "1.2.0", nil)
	mb := e.up.Add(t, mac, "alpha", "1.2.0", nil)
	archived := e.up.Archive(t, "alpha", "1.1.0")
	e.up.Archive(t, "alpha", "0.5")

	// The index has what policy allows, and only the fields R reads.
	if got := e.available("one", src); got != "alpha 1.2.0, gpl 2.0-1" {
		t.Fatalf("index: %q", got)
	}
	plain := string(e.get("one", src+"/PACKAGES"))
	if strings.Contains(plain, "Extra") || strings.Contains(plain, "Path") || !strings.Contains(plain, "Imports: methods, stats,\n        utils\n") {
		t.Fatalf("index:\n%s", plain)
	}
	if e.audited(meta.ActionDecision, "cran:old@0.9", "no-old") != 1 {
		t.Fatal("the version left out of the index is not audited")
	}
	e.want(http.StatusNotFound, "PACKAGES.gz", http.MethodGet, "one", src+"/PACKAGES.rds", tokReader, nil)
	// An unchanged index is not sent again.
	etag := e.want(http.StatusOK, "", http.MethodGet, "one", src+"/PACKAGES.gz", tokReader, nil).Header().Get("ETag")
	if rec := e.doHeader("one", src+"/PACKAGES.gz", http.Header{"If-None-Match": {etag}}); rec.Code != http.StatusNotModified {
		t.Fatalf("If-None-Match: %d", rec.Code)
	}
	if plainTag := e.want(http.StatusOK, "", http.MethodGet, "one", src+"/PACKAGES", tokReader, nil).Header().Get("ETag"); plainTag == etag {
		t.Fatal("PACKAGES and PACKAGES.gz have one ETag")
	}

	// Files are what the upstream has, checked against the index.
	if got := e.install("one", src, "alpha"); !bytes.Equal(got, a) {
		t.Fatal("source package differs")
	}
	if got := e.install("one", win, "alpha"); !bytes.Equal(got, wb) {
		t.Fatal("windows binary differs")
	}
	if got := e.install("one", mac, "alpha"); !bytes.Equal(got, mb) {
		t.Fatal("macOS binary differs")
	}
	if e.audited(meta.ActionServe, "cran:alpha@1.2.0", "") != 3 {
		t.Fatal("downloads are not audited")
	}
	// A second download is from the cache.
	e.up.SetFile(src+"/alpha_1.2.0.tar.gz", []byte("changed upstream"))
	if got := e.install("one", src, "alpha"); !bytes.Equal(got, a) {
		t.Fatal("cached source package differs")
	}
	// Policy decides a download whatever the index is asked.
	e.want(http.StatusForbidden, "too old", http.MethodGet, "one", src+"/old_0.9.tar.gz", tokReader, nil)
	e.want(http.StatusForbidden, "too old", http.MethodGet, "one", src+"/Archive/alpha/alpha_0.5.tar.gz", tokReader, nil)
	// A version the index does not list is not in its directory.
	e.want(http.StatusNotFound, "Archive", http.MethodGet, "one", src+"/alpha_1.1.0.tar.gz", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "one", src+"/moved_1.0.tar.gz", tokReader, nil)
	if got := e.get("one", src+"/Archive/alpha/alpha_1.1.0.tar.gz"); !bytes.Equal(got, archived) {
		t.Fatal("archived package differs")
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "one", src+"/Archive/alpha/alpha_1.0.5.tar.gz", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "one", "bin/windows/contrib/3.6/PACKAGES", tokReader, nil)

	// The licence of the index decides.
	if got := e.available("lic", src); got != "alpha 1.2.0, old 0.9" {
		t.Fatalf("licence index: %q", got)
	}
	e.want(http.StatusForbidden, "GPL-2.0-or-later", http.MethodGet, "lic", src+"/gpl_2.0-1.tar.gz", tokReader, nil)
	e.want(http.StatusForbidden, "", http.MethodGet, "lic", src+"/Archive/alpha/alpha_1.1.0.tar.gz", tokReader, nil) // No licence known.

	// Access.
	e.want(http.StatusUnauthorized, "", http.MethodGet, "one", src+"/PACKAGES", "", nil)
	e.want(http.StatusUnauthorized, "", http.MethodGet, "one", src+"/alpha_1.2.0.tar.gz", "wrong", nil)
	e.want(http.StatusMethodNotAllowed, "", http.MethodPut, "one", src+"/alpha_1.2.0.tar.gz", tokWriter, a)
	e.want(http.StatusNotFound, "not a path", http.MethodGet, "one", "web/packages/alpha/index.html", tokReader, nil)

	// The upstream down: what was read is served, what was not is not.
	e.up.SetDown(true)
	if got := e.install("one", src, "alpha"); !bytes.Equal(got, a) {
		t.Fatal("cached package not served with the upstream down")
	}
	e.want(http.StatusServiceUnavailable, "", http.MethodGet, "one", src+"/gpl_2.0-1.tar.gz", tokReader, nil)
}

func TestProxyMinAgeCountsFromFirstSight(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, src, "alpha", "1.0", nil)
	if got := e.available("aged", src); got != "" {
		t.Fatalf("a version first seen now is listed: %q", got)
	}
	e.want(http.StatusForbidden, "", http.MethodGet, "aged", src+"/alpha_1.0.tar.gz", tokReader, nil)
	e.ahead.Store(int64(100 * time.Hour))
	if got := e.available("aged", src); got != "alpha 1.0" {
		t.Fatalf("after the age: %q", got)
	}
}

func TestProxyRefusesWhatTheIndexDoesNotState(t *testing.T) {
	e := newEnv(t)
	good := e.up.Add(t, src, "alpha", "1.0", nil)
	e.up.Add(t, win, "alpha", "1.0", nil)
	tampered := append([]byte(nil), good...)
	tampered[len(tampered)-5] ^= 1
	e.up.SetFile(src+"/alpha_1.0.tar.gz", tampered)
	e.want(http.StatusBadGateway, "MD5sum", http.MethodGet, "one", src+"/alpha_1.0.tar.gz", tokReader, nil)
	if e.audited(meta.ActionDecision, "cran:alpha@1.0", "cran:integrity") != 1 {
		t.Fatal("the tampered package is not audited")
	}
	// It was not cached: the right file is served once the upstream has it.
	e.up.SetFile(src+"/alpha_1.0.tar.gz", good)
	if got := e.install("one", src, "alpha"); !bytes.Equal(got, good) {
		t.Fatal("package differs")
	}
	// A binary built again under its version is fetched again.
	e.install("one", win, "alpha")
	rebuilt := e.up.Add(t, win, "alpha", "1.0", map[string]string{"Title": "Built Again"})
	if got := e.install("one", win, "alpha"); !bytes.Equal(got, rebuilt) {
		t.Fatal("the rebuilt binary is not served")
	}
	// A truncated file.
	e.up.Add(t, src, "beta", "1.0", nil)
	e.up.SetFile(src+"/beta_1.0.tar.gz", good[:10])
	e.want(http.StatusBadGateway, "MD5sum", http.MethodGet, "one", src+"/beta_1.0.tar.gz", tokReader, nil)
}

func TestProxyUnusableIndex(t *testing.T) {
	gz := func(b []byte) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write(b)
		_ = zw.Close()
		return buf.Bytes()
	}
	for name, body := range map[string][]byte{
		"not gzip":     []byte("<html>sign in</html>"),
		"truncated":    gz([]byte(strings.Repeat("Package: a\nVersion: 1.0\n\n", 1000)))[:40],
		"not an index": gz([]byte("<html>\n<body>mirror moved</body>\n")),
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.up.Add(t, src, "alpha", "1.0", nil)
			e.up.SetFile(src+"/PACKAGES.gz", body)
			e.want(http.StatusBadGateway, "cannot be used", http.MethodGet, "one", src+"/PACKAGES", tokReader, nil)
			e.want(http.StatusBadGateway, "cannot be used", http.MethodGet, "one", src+"/alpha_1.0.tar.gz", tokReader, nil)
		})
	}
	t.Run("without PACKAGES.gz", func(t *testing.T) {
		e := newEnv(t)
		e.up.Add(t, src, "alpha", "1.0", nil)
		e.up.SetNoGzip(true)
		if got := e.available("one", src); got != "alpha 1.0" {
			t.Fatalf("index: %q", got)
		}
		e.install("one", src, "alpha")
	})
	t.Run("entries that cannot be served are left out", func(t *testing.T) {
		e := newEnv(t)
		e.up.Add(t, src, "alpha", "1.0", nil)
		e.up.SetEntry(src, "evil", "Package: ../../evil\nVersion: 1.0\n")
		e.up.SetEntry(src, "bad", "Package: bad\nVersion: 1.0\nMD5sum: nothex\n")
		if got := e.available("one", src); got != "alpha 1.0" {
			t.Fatalf("index: %q", got)
		}
	})
}

func TestGunzipBound(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zero := make([]byte, 1<<20)
	for range maxPlainBytes>>20 + 1 {
		_, _ = zw.Write(zero)
	}
	_ = zw.Close()
	if buf.Len() > 4<<20 {
		t.Fatalf("the bomb is %d bytes", buf.Len())
	}
	if _, err := gunzip(buf.Bytes()); err == nil || !strings.Contains(err.Error(), "unpacks to more") {
		t.Fatalf("a gzip bomb is unpacked: %v", err)
	}
}

func TestProxyUpstreamPatterns(t *testing.T) {
	e := newEnv(t)
	e.up2.Add(t, src, "evilpkg", "1.0", nil)
	e.up2.Add(t, src, "fine", "1.0", nil)
	if got := e.available("two", src); got != "fine 1.0" {
		t.Fatalf("index: %q", got)
	}
	e.want(http.StatusForbidden, "", http.MethodGet, "two", src+"/evilpkg_1.0.tar.gz", tokReader, nil)
	if n := e.up2.Hits(src + "/evilpkg_1.0.tar.gz"); n != 0 {
		t.Fatalf("the upstream was asked for an excluded package %d times", n)
	}
}
