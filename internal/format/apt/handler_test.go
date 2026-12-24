package apt

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestReleaseFiles(t *testing.T) {
	e := newEnv(t, envOptions{})
	for _, name := range []string{"InRelease", "Release", "Release.gpg"} {
		resp, body := e.get(t, "/dists/bookworm/"+name)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d: %s", name, resp.StatusCode, body)
		}
		if want := e.up.File("dists/bookworm/" + name); !bytes.Equal(body, want) {
			t.Errorf("%s is not upstream's bytes", name)
		}
		if resp.Header.Get("ETag") != `"`+sha256Hex(body)+`"` || resp.Header.Get("Cache-Control") != "no-cache" || resp.Header.Get("Last-Modified") == "" {
			t.Errorf("%s headers: %v", name, resp.Header)
		}
		again, body := e.do(t, http.MethodGet, "/dists/bookworm/"+name, http.Header{"If-None-Match": {resp.Header.Get("ETag")}})
		if again.StatusCode != http.StatusNotModified || len(body) != 0 {
			t.Errorf("%s revalidation: %d", name, again.StatusCode)
		}
	}
	if resp, _ := e.get(t, "/dists/bookworm/Release.gpg"); resp.Header.Get("Content-Type") != "application/pgp-signature" {
		t.Errorf("Release.gpg content type %q", resp.Header.Get("Content-Type"))
	}
	if resp, body := e.do(t, http.MethodHead, "/dists/bookworm/InRelease", nil); resp.StatusCode != http.StatusOK || len(body) != 0 {
		t.Errorf("HEAD InRelease: %d, %d bytes", resp.StatusCode, len(body))
	}
	// Verified once, then from the release cache.
	if n := len(e.handler.releases.m); n == 0 {
		t.Error("no release cached")
	}
}

func TestReleaseRefused(t *testing.T) {
	t.Run("tampered InRelease", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		in := e.up.File("dists/bookworm/InRelease")
		e.up.Tamper("dists/bookworm/InRelease", bytes.Replace(in, []byte("Suite: bookworm"), []byte("Suite: bookwurm"), 1))
		resp, body := e.get(t, "/dists/bookworm/InRelease")
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "signature verification") {
			t.Errorf("status %d: %s", resp.StatusCode, body)
		}
		if !strings.HasSuffix(e.metric("stowhouse_integrity_failures_total"), " 1") {
			t.Errorf("integrity metric %q", e.metric("stowhouse_integrity_failures_total"))
		}
		// Indexes depend on the release, so they are refused too.
		if resp, _ := e.get(t, "/dists/bookworm/main/binary-amd64/Packages.gz"); resp.StatusCode != http.StatusBadGateway {
			t.Errorf("index of an unverified release: %d", resp.StatusCode)
		}
	})
	t.Run("injected text", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.up.Tamper("dists/bookworm/InRelease", append([]byte("Injected: yes\n"), e.up.File("dists/bookworm/InRelease")...))
		if resp, body := e.get(t, "/dists/bookworm/InRelease"); resp.StatusCode != http.StatusBadGateway {
			t.Errorf("status %d: %s", resp.StatusCode, body)
		}
	})
	t.Run("unknown key", func(t *testing.T) {
		e := newEnv(t, envOptions{otherKey: true})
		for _, name := range []string{"InRelease", "Release", "Release.gpg"} {
			resp, body := e.get(t, "/dists/bookworm/"+name)
			if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "no key in the keyring") {
				t.Errorf("%s: status %d: %s", name, resp.StatusCode, body)
			}
		}
	})
	t.Run("unsigned", func(t *testing.T) {
		e := newEnv(t, envOptions{archive: fakeupstream.AptOptions{NoInRelease: true, NoReleaseGPG: true}})
		if resp, _ := e.get(t, "/dists/bookworm/InRelease"); resp.StatusCode != http.StatusNotFound {
			t.Errorf("InRelease: %d, want 404", resp.StatusCode)
		}
		for _, p := range []string{"/dists/bookworm/Release", "/dists/bookworm/main/binary-amd64/Packages.gz"} {
			resp, body := e.get(t, p)
			if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "not signed") {
				t.Errorf("%s: status %d: %s", p, resp.StatusCode, body)
			}
		}
	})
	t.Run("expired", func(t *testing.T) {
		e := newEnv(t, envOptions{archive: fakeupstream.AptOptions{ValidFor: -time.Hour}})
		resp, body := e.get(t, "/dists/bookworm/InRelease")
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "Valid-Until") {
			t.Errorf("status %d: %s", resp.StatusCode, body)
		}
		e = newEnv(t, envOptions{archive: fakeupstream.AptOptions{ValidFor: -time.Hour}, noCheckValidUntil: true})
		e.mustGet(t, "/dists/bookworm/InRelease")
		e = newEnv(t, envOptions{archive: fakeupstream.AptOptions{ValidFor: time.Hour}})
		e.mustGet(t, "/dists/bookworm/InRelease")
	})
	t.Run("malformed release", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.up.Tamper("dists/bookworm/InRelease", e.up.Key.Clearsign(t, []byte("Suite: bookworm\nno SHA256 list here\n")))
		if resp, body := e.get(t, "/dists/bookworm/InRelease"); resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "malformed") {
			t.Errorf("status %d: %s", resp.StatusCode, body)
		}
	})
	t.Run("upstream down", func(t *testing.T) {
		e := newEnv(t, envOptions{upstreamURL: "http://127.0.0.1:1"})
		for _, p := range []string{"/dists/bookworm/InRelease", "/dists/bookworm/Release", "/dists/bookworm/main/binary-amd64/Packages.gz",
			"/" + fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")} {
			if resp, body := e.get(t, p); resp.StatusCode != http.StatusServiceUnavailable {
				t.Errorf("%s: status %d: %s", p, resp.StatusCode, body)
			}
		}
	})
	t.Run("no release at all", func(t *testing.T) {
		e := newEnv(t, envOptions{dists: []string{"bookworm", "trixie"}})
		if resp, _ := e.get(t, "/dists/trixie/main/binary-amd64/Packages.gz"); resp.StatusCode != http.StatusNotFound {
			t.Errorf("index of a distribution upstream lacks: %d", resp.StatusCode)
		}
		if resp, _ := e.get(t, "/dists/trixie/Release.gpg"); resp.StatusCode != http.StatusNotFound {
			t.Errorf("Release.gpg of a distribution upstream lacks: %d", resp.StatusCode)
		}
	})
}

func TestDetachedRelease(t *testing.T) {
	e := newEnv(t, envOptions{archive: fakeupstream.AptOptions{NoInRelease: true}})
	e.mustGet(t, "/dists/bookworm/Release")
	e.mustGet(t, "/dists/bookworm/Release.gpg")
	body := e.mustGet(t, "/dists/bookworm/main/binary-amd64/Packages.gz")
	if !bytes.Equal(body, e.up.File("dists/bookworm/main/binary-amd64/Packages.gz")) {
		t.Error("Packages.gz differs from upstream")
	}
	e = newEnv(t, envOptions{archive: fakeupstream.AptOptions{NoInRelease: true}})
	e.up.Tamper("dists/bookworm/Release.gpg", e.up.Key.DetachSign(t, []byte("something else"), true))
	if resp, _ := e.get(t, "/dists/bookworm/Release"); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("Release with a signature over other bytes: %d", resp.StatusCode)
	}
}

func TestIndexFiles(t *testing.T) {
	e := newEnv(t, envOptions{})
	const p = "dists/bookworm/main/binary-amd64/Packages.gz"
	want := e.up.File(p)
	resp, body := e.get(t, "/"+p)
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, want) {
		t.Fatalf("status %d, %d bytes", resp.StatusCode, len(body))
	}
	if resp.Header.Get("Content-Type") != "application/gzip" || resp.Header.Get("Cache-Control") != "no-cache" ||
		resp.Header.Get("ETag") != `"`+sha256Hex(want)+`"` {
		t.Errorf("headers %v", resp.Header)
	}
	// Fetched by hash, as the release announces Acquire-By-Hash.
	if got := e.upstreamRequests("/main/binary-amd64/by-hash/SHA256/" + sha256Hex(want)); len(got) != 1 {
		t.Errorf("upstream by-hash requests %v", e.up.Requests())
	}
	// Revalidation needs no upstream request.
	n := len(e.up.Requests())
	if again, _ := e.do(t, http.MethodGet, "/"+p, http.Header{"If-None-Match": {resp.Header.Get("ETag")}}); again.StatusCode != http.StatusNotModified {
		t.Errorf("revalidation: %d", again.StatusCode)
	}
	if len(e.up.Requests()) != n {
		t.Errorf("revalidation went upstream: %v", e.up.Requests()[n:])
	}

	// By hash, from the client.
	resp, body = e.get(t, "/dists/bookworm/main/binary-amd64/by-hash/SHA256/"+sha256Hex(want))
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, want) || resp.Header.Get("Cache-Control") != immutableCaching {
		t.Errorf("by-hash: status %d, headers %v", resp.StatusCode, resp.Header)
	}
	if resp, body := e.do(t, http.MethodHead, "/"+p, nil); resp.StatusCode != http.StatusOK || len(body) != 0 || resp.Header.Get("Content-Length") == "" {
		t.Errorf("HEAD: %d %v", resp.StatusCode, resp.Header)
	}
	if !strings.Contains(e.metric("stowhouse_blob_bytes_served_total"), testRepo) {
		t.Errorf("bytes served metric missing")
	}

	for _, p := range []string{
		"/dists/bookworm/main/binary-amd64/Packages.bz2",
		"/dists/bookworm/main/binary-amd64/by-hash/SHA256/" + strings.Repeat("0", 64),
		"/dists/bookworm/main/binary-amd64/by-hash/MD5Sum/x",
		"/dists/bookworm/main/binary-amd64/by-hash/SHA256",
		"/dists/bookworm/main/binary-amd64/by-hash",
		"/dists/bookworm/main/binary-amd64/by-hash/SHA512/" + strings.Repeat("0", 128),
	} {
		if resp, _ := e.get(t, p); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", p, resp.StatusCode)
		}
	}
	// Listed but absent upstream (the uncompressed Packages, as in Debian).
	if resp, _ := e.get(t, "/dists/bookworm/main/binary-amd64/Packages"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("listed but absent: %d, want 404", resp.StatusCode)
	}
}

func TestIndexIntegrity(t *testing.T) {
	e := newEnv(t, envOptions{archive: fakeupstream.AptOptions{NoByHash: true}})
	const p = "dists/bookworm/main/binary-amd64/Packages.gz"
	e.up.Tamper(p, []byte("not the listed bytes"))
	resp, body := e.get(t, "/"+p)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "does not match") {
		t.Errorf("status %d: %s", resp.StatusCode, body)
	}
	if got := e.upstreamRequests("by-hash"); len(got) != 0 {
		t.Errorf("by-hash requested without Acquire-By-Hash: %v", got)
	}
	if !strings.HasSuffix(e.metric("stowhouse_integrity_failures_total"), " 1") {
		t.Errorf("integrity metric %q", e.metric("stowhouse_integrity_failures_total"))
	}
}

func TestIndexByHashFallback(t *testing.T) {
	e := newEnv(t, envOptions{})
	const p = "dists/bookworm/contrib/binary-amd64/Packages.gz"
	sum := sha256Hex(e.up.File(p))
	// The archive lost its by-hash copy: stowhouse falls back to the path.
	e.up.Remove("dists/bookworm/contrib/binary-amd64/by-hash/SHA256/" + sum)
	body := e.mustGet(t, "/"+p)
	if sha256Hex(body) != sum {
		t.Error("fallback served other bytes")
	}
}

func TestIndexSHA512ByHash(t *testing.T) {
	e := newEnv(t, envOptions{archive: fakeupstream.AptOptions{SHA512: true}})
	want := e.up.File("dists/bookworm/main/binary-amd64/Packages.gz")
	s := sha512.Sum512(want)
	body := e.mustGet(t, "/dists/bookworm/main/binary-amd64/by-hash/SHA512/"+hex.EncodeToString(s[:]))
	if !bytes.Equal(body, want) {
		t.Error("SHA512 by-hash served other bytes")
	}
}

func TestDeb(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	resp, body := e.get(t, "/"+p)
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, e.up.File(p)) {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Content-Type") != "application/vnd.debian.binary-package" || resp.Header.Get("Cache-Control") != immutableCaching ||
		resp.Header.Get("ETag") != `"`+sha256Hex(body)+`"` {
		t.Errorf("headers %v", resp.Header)
	}
	if !auditHas(t, e, "serve", "apt:hello@2.10-3", "", "") {
		t.Errorf("no serve audit event: %v", e.audit.Lines(t))
	}
	// From the cache the second time.
	before := len(e.upstreamRequests(p))
	e.mustGet(t, "/"+p)
	if after := len(e.upstreamRequests(p)); after != before {
		t.Errorf("second download went upstream (%d -> %d)", before, after)
	}
	if resp, body := e.do(t, http.MethodHead, "/"+p, nil); resp.StatusCode != http.StatusOK || len(body) != 0 {
		t.Errorf("HEAD: %d", resp.StatusCode)
	}

	// An epoch version: the file name has none, the coordinates do.
	e.mustGet(t, "/"+fakeupstream.DebPath("main", "libfoo", "1:2.3-1", "amd64"))
	if !auditHas(t, e, "serve", "apt:libfoo@1:2.3-1", "", "") {
		t.Error("no serve audit event with the epoch version")
	}
	// An architecture-independent package listed in binary-amd64.
	e.mustGet(t, "/"+fakeupstream.DebPath("contrib", "docs", "1.0", "all"))

	for _, p := range []string{
		"/" + fakeupstream.DebPath("main", "hello", "2.10-3", "i386"),
		"/" + fakeupstream.DebPath("main", "hello", "9.9", "amd64"),
		"/" + fakeupstream.DebPath("main", "hello", "2.10-4", "amd64"), // in bookworm-updates, not configured
	} {
		resp, body := e.get(t, p)
		if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "not listed") {
			t.Errorf("%s: status %d: %s", p, resp.StatusCode, body)
		}
	}
}

func TestDebArchAll(t *testing.T) {
	e := newEnv(t, envOptions{archive: fakeupstream.AptOptions{AllIndex: true}, archs: []string{"arm64"}})
	e.mustGet(t, "/"+fakeupstream.DebPath("contrib", "docs", "1.0", "all"))
	if got := e.upstreamRequests("binary-all"); len(got) == 0 {
		t.Errorf("binary-all not consulted: %v", e.up.Requests())
	}
	// A file name without an architecture is looked up in binary-all and
	// the configured architectures.
	e2 := newEnv(t, envOptions{populate: func(t *testing.T, a *fakeupstream.Apt) {
		a.Add(t, "bookworm", "main", "hello", "2.10-3", "arm64", nil)
	}, archs: []string{"arm64"}})
	if resp, _ := e2.get(t, "/pool/main/h/hello/hello.deb"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unlisted name without architecture: %d", resp.StatusCode)
	}
}

func TestDebIntegrity(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	e.up.Tamper(p, []byte("evil"))
	resp, body := e.get(t, "/"+p)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "does not match") {
		t.Errorf("status %d: %s", resp.StatusCode, body)
	}
	if !auditHas(t, e, "decision", "apt:hello@2.10-3", "deny", IntegrityRule) {
		t.Errorf("no integrity refusal audited: %v", e.audit.Lines(t))
	}
	if !strings.HasSuffix(e.metric("stowhouse_integrity_failures_total"), " 1") {
		t.Errorf("integrity metric %q", e.metric("stowhouse_integrity_failures_total"))
	}
}

func TestDebPolicy(t *testing.T) {
	p := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	// min-age refuses a version first seen just now: a stand-in for any
	// refusing rule.
	rule := config.Rule{Name: "age", Type: config.RuleMinAge, MinAge: config.Duration(time.Hour)}
	e := newEnv(t, envOptions{rules: []config.Rule{rule}})
	resp, body := e.get(t, "/"+p)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "hello 2.10-3 is refused by stowhouse policy rule age") {
		t.Errorf("status %d: %s", resp.StatusCode, body)
	}
	if !auditHas(t, e, "decision", "apt:hello@2.10-3", "deny", "age") {
		t.Errorf("refusal not audited: %v", e.audit.Lines(t))
	}
	if got := e.upstreamRequests(p); len(got) != 0 {
		t.Errorf("a refused .deb was fetched: %v", got)
	}

	e = newEnv(t, envOptions{rules: []config.Rule{rule}, dryRun: true})
	resp, _ = e.get(t, "/"+p)
	if resp.StatusCode != http.StatusOK || resp.Header.Get(format.PolicyHeader) != "dry-run would-refuse age" {
		t.Errorf("dry run: status %d, header %q", resp.StatusCode, resp.Header.Get(format.PolicyHeader))
	}
}

func TestDebSeveralDistributions(t *testing.T) {
	e := newEnv(t, envOptions{dists: []string{"bookworm", "bookworm-updates"}})
	e.mustGet(t, "/"+fakeupstream.DebPath("main", "hello", "2.10-4", "amd64"))
	e.mustGet(t, "/dists/bookworm-updates/InRelease")

	// A broken distribution does not hide another's .deb, but is the
	// answer when no distribution lists the file.
	e = newEnv(t, envOptions{dists: []string{"bookworm", "bookworm-updates"}})
	e.up.Tamper("dists/bookworm/InRelease", []byte("garbage"))
	e.mustGet(t, "/"+fakeupstream.DebPath("main", "hello", "2.10-4", "amd64"))
	if resp, _ := e.get(t, "/"+fakeupstream.DebPath("main", "nothere", "1", "amd64")); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("unlisted with a broken distribution: %d, want 502", resp.StatusCode)
	}
	// A broken Packages index is reported the same way.
	e = newEnv(t, envOptions{})
	gz := e.up.File("dists/bookworm/main/binary-amd64/Packages.gz")
	e.up.Tamper("dists/bookworm/main/binary-amd64/by-hash/SHA256/"+sha256Hex(gz), []byte("x"))
	if resp, _ := e.get(t, "/"+fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("deb in a tampered index: %d, want 502", resp.StatusCode)
	}
}

func TestDebCompressedOnly(t *testing.T) {
	for c, typ := range map[string]string{"xz": "application/x-xz", "zst": "application/zstd"} {
		e := newEnv(t, envOptions{archive: fakeupstream.AptOptions{Only: c}})
		e.mustGet(t, "/"+fakeupstream.DebPath("main", "hello", "2.10-3", "amd64"))
		resp, _ := e.get(t, "/dists/bookworm/main/binary-amd64/Packages."+c)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != typ {
			t.Errorf("%s index: %d %v", c, resp.StatusCode, resp.Header)
		}
	}
	e := newEnv(t, envOptions{archive: fakeupstream.AptOptions{Only: "lz4"}})
	resp, _ := e.get(t, "/"+fakeupstream.DebPath("main", "hello", "2.10-3", "amd64"))
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("deb of an lz4-only archive: %d, want 404", resp.StatusCode)
	}
}

func TestDebPackagesXZDictionary(t *testing.T) {
	// An xz index listed with a 4 GiB dictionary is refused unread.
	e := newEnv(t, envOptions{archive: fakeupstream.AptOptions{Only: "xz"}})
	bad := bytes.Clone(e.up.File("dists/bookworm/main/binary-amd64/Packages.xz"))
	bad[12+bytes.Index(bad[12:], []byte{0x21, 0x01})+2] = 40
	e.up.Tamper("dists/bookworm/main/binary-amd64/Packages.xz", bad)
	ref := fileRef{path: "main/binary-amd64/Packages.xz", size: int64(len(bad)), digest: sha256.Sum256(bad)}
	vr := &verifiedRelease{release: &release{files: map[string]fileRef{ref.path: ref}}}
	_, err := e.handler.index(t.Context(), distSuite("bookworm"), vr, indexFile{dir: "main/binary-amd64", name: packagesName})
	if !errors.Is(err, errMalformed) || !strings.Contains(err.Error(), "LZMA2 dictionary larger than 64 MiB") {
		t.Errorf("a 4 GiB xz dictionary: %v", err)
	}
}

func TestDebPackagesVariants(t *testing.T) {
	e := newEnv(t, envOptions{})
	h := e.handler
	// Only the uncompressed Packages is listed, and upstream lacks it (as
	// Debian's archive does): no variant can be read.
	plain := e.up.File("dists/bookworm/main/binary-amd64/Packages")
	ref := fileRef{path: "main/binary-amd64/Packages", size: int64(len(plain)), digest: sha256.Sum256(plain)}
	vr := &verifiedRelease{release: &release{files: map[string]fileRef{ref.path: ref}}}
	if _, err := h.index(t.Context(), distSuite("bookworm"), vr, indexFile{dir: "main/binary-amd64", name: packagesName}); err == nil || !strings.Contains(err.Error(), "no readable Packages variant") {
		t.Errorf("packages without a readable variant upstream: %v", err)
	}
	if idx, err := h.index(t.Context(), distSuite("bookworm"), vr, indexFile{dir: "nothing/binary-amd64", name: packagesName}); err != nil || len(idx) != 0 {
		t.Errorf("unlisted directory: %v %v", idx, err)
	}
	// Upstream serving the plain file: it is read as is.
	e.up.Tamper("dists/bookworm/main/binary-amd64/Packages", plain)
	idx, err := h.index(t.Context(), distSuite("bookworm"), vr, indexFile{dir: "main/binary-amd64", name: packagesName})
	if err != nil || len(idx) != 2 {
		t.Errorf("plain Packages: %d entries, %v", len(idx), err)
	}
}

func TestRouting(t *testing.T) {
	e := newEnv(t, envOptions{})
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodPost, "/dists/bookworm/InRelease", http.StatusMethodNotAllowed},
		{http.MethodGet, "/dists/sid/InRelease", http.StatusNotFound},
		{http.MethodGet, "/dists/bookworm%2fInRelease", http.StatusNotFound},
		{http.MethodGet, "/pool/main/h/hello/hello_2.10-3.dsc", http.StatusNotFound},
		{http.MethodGet, "/", http.StatusNotFound},
	} {
		req, err := http.NewRequestWithContext(t.Context(), tc.method, e.repoURL+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s %s: %d, want %d", tc.method, tc.path, resp.StatusCode, tc.want)
		}
	}
	// A request outside the mount (the handler is mounted on the prefix).
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/other/dists/bookworm/InRelease", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("outside the mount: %d", rec.Code)
	}
}

func TestNew(t *testing.T) {
	e := newEnv(t, envOptions{})
	deps := e.handler.deps
	key := testutil.NewPGPKey(t)
	good := config.Repository{Name: "x", Format: config.FormatApt, Type: config.TypeProxy,
		Apt: &config.AptSettings{Keys: []string{string(key.ArmoredPublicKey(t))}, Distributions: []string{"bookworm"}}}
	if _, err := New(good, deps); err != nil {
		t.Fatalf("inline keys: %v", err)
	}
	if _, err := (Format{}).NewHandler(good, deps); err != nil || (Format{}).Name() != "apt" {
		t.Errorf("Format: %v", err)
	}
	expired := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{Created: time.Now().Add(-48 * time.Hour), Lifetime: time.Hour})
	bad := filepath.Join(t.TempDir(), "bad.gpg")
	if err := os.WriteFile(bad, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(r *config.Repository){
		"wrong format":    func(r *config.Repository) { r.Format = config.FormatNPM },
		"no apt block":    func(r *config.Repository) { r.Apt = nil },
		"missing keyring": func(r *config.Repository) { r.Apt.KeyringFiles = []string{"/nonexistent/k.gpg"} },
		"bad keyring":     func(r *config.Repository) { r.Apt.KeyringFiles = []string{bad} },
		"bad inline key":  func(r *config.Repository) { r.Apt.Keys = []string{"junk"} },
		"no keys":         func(r *config.Repository) { r.Apt.Keys = nil },
		"expired keyring": func(r *config.Repository) { r.Apt.Keys = []string{string(expired.ArmoredPublicKey(t))} },
	} {
		r := good.Clone()
		mod(&r)
		if _, err := New(r, deps); err == nil {
			t.Errorf("%s: New succeeded", name)
		}
	}
	if _, err := New(good, format.Deps{}); err == nil {
		t.Error("missing deps accepted")
	}
}

func TestReleaseOfAnotherDistribution(t *testing.T) {
	e := newEnv(t, envOptions{dists: []string{"bookworm", "trixie"}})
	// A validly signed Release of bookworm served as trixie's.
	e.up.Tamper("dists/trixie/InRelease", e.up.File("dists/bookworm/InRelease"))
	resp, body := e.get(t, "/dists/trixie/InRelease")
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "not of trixie") {
		t.Errorf("status %d: %s", resp.StatusCode, body)
	}
	if !strings.HasSuffix(e.metric("stowhouse_integrity_failures_total"), " 1") {
		t.Errorf("integrity metric %q", e.metric("stowhouse_integrity_failures_total"))
	}
	if resp, _ := e.get(t, "/dists/trixie/main/binary-amd64/Packages.gz"); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("index under the misplaced Release: %d", resp.StatusCode)
	}
	e.mustGet(t, "/dists/bookworm/InRelease")
}

func TestReleaseReplay(t *testing.T) {
	e := newEnv(t, envOptions{})
	h := e.handler
	signed := func(date time.Time) signedDoc {
		text := "Suite: stable\nCodename: bookworm\nDate: " + date.UTC().Format(time.RFC1123) + "\nSHA256:\n " +
			sha256Hex(nil) + " 0 main/binary-amd64/Packages\n"
		body := e.up.Key.Clearsign(t, []byte(text))
		return signedDoc{body: body, doc: &upstream.Document{Digest: sha256.Sum256(body)}}
	}
	now := time.Now()
	if _, err := h.verify(distSuite("bookworm"), inReleaseFile, signed(now)); err != nil {
		t.Fatalf("current release: %v", err)
	}
	if _, err := h.verify(distSuite("bookworm"), inReleaseFile, signed(now.Add(-24*time.Hour))); !errors.Is(err, errUnverified) || !strings.Contains(err.Error(), "older than") {
		t.Errorf("older release: %v, want refused as a replay", err)
	}
	if _, err := h.verify(distSuite("bookworm"), inReleaseFile, signed(now.Add(time.Hour))); err != nil {
		t.Errorf("newer release: %v", err)
	}
	// The newest accepted is the floor now, even for a release verified
	// (and cached) before it.
	if _, err := h.verify(distSuite("bookworm"), inReleaseFile, signed(now)); !errors.Is(err, errUnverified) {
		t.Errorf("the first release again after a newer one: %v", err)
	}
	// Per distribution.
	if _, err := h.verify(distSuite("stable"), inReleaseFile, signed(now.Add(-48*time.Hour))); err != nil {
		t.Errorf("another distribution: %v", err)
	}
}

func TestDebSameNameTwoPoolPaths(t *testing.T) {
	a := []byte("!<arch>\nfirst package bytes\n")
	b := []byte("!<arch>\nsecond, different package bytes\n")
	e := newEnv(t, envOptions{populate: func(t *testing.T, up *fakeupstream.Apt) {
		up.Add(t, "bookworm", "main", "hello", "2.10-3", "amd64", a)
		up.Add(t, "bookworm", "contrib", "hello", "2.10-3", "amd64", b)
	}})
	pa, pb := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64"), fakeupstream.DebPath("contrib", "hello", "2.10-3", "amd64")
	type result struct {
		status int
		body   []byte
	}
	got := make([]result, 2)
	var wg sync.WaitGroup
	for i, p := range []string{pa, pb} {
		wg.Go(func() {
			resp, body := e.get(t, "/"+p)
			got[i] = result{resp.StatusCode, body}
		})
	}
	wg.Wait()
	if got[0].status != http.StatusOK || !bytes.Equal(got[0].body, a) || got[1].status != http.StatusOK || !bytes.Equal(got[1].body, b) {
		t.Fatalf("concurrent fetches: %d %q, %d %q", got[0].status, got[0].body, got[1].status, got[1].body)
	}
	before := len(e.upstreamRequests("/pool/"))
	for _, p := range []string{pa, pb, pa} {
		e.mustGet(t, "/"+p)
	}
	if after := len(e.upstreamRequests("/pool/")); after != before {
		t.Errorf("the two cache entries replaced each other: %d more upstream fetches", after-before)
	}
}

func TestDebMissingUpstream(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	e.up.Remove(p)
	if resp, body := e.get(t, "/"+p); resp.StatusCode != http.StatusNotFound {
		t.Errorf("listed .deb absent upstream: %d: %s", resp.StatusCode, body)
	}
}

func TestPackagesGzipRoundTrip(t *testing.T) {
	// The fake's Packages.gz parses to its stanzas.
	e := newEnv(t, envOptions{})
	zr, err := gzip.NewReader(bytes.NewReader(e.up.File("dists/bookworm/main/binary-amd64/Packages.gz")))
	if err != nil {
		t.Fatal(err)
	}
	idx, err := parsePackages(zr)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := idx[fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")]; !ok || len(idx) != 2 {
		t.Errorf("index %v", idx)
	}
}

// A .deb download resumes: one Range is cut from the verified file, under
// an If-Range naming the ETag or the Last-Modified date of the response
// the partial bytes came from (apt sends the date).
func TestDebRange(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	whole := e.up.File(p)
	size := len(whole)
	if size < 8 {
		t.Fatalf("test .deb of %d bytes", size)
	}
	// The first response is a cache miss: a range is served from it too.
	resp, body := e.do(t, http.MethodGet, "/"+p, http.Header{"Range": {"bytes=4-"}})
	if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(body, whole[4:]) {
		t.Fatalf("first ranged GET: status %d, %d bytes", resp.StatusCode, len(body))
	}
	if got, want := resp.Header.Get("Content-Range"), fmt.Sprintf("bytes 4-%d/%d", size-1, size); got != want {
		t.Errorf("Content-Range %q, want %q", got, want)
	}
	served := false
	for _, l := range e.audit.Lines(t) {
		if n, _ := l["size"].(float64); l["action"] == "serve" && l["coords"] == "apt:hello@2.10-3" && int(n) == size-4 {
			served = true
		}
	}
	if !served {
		t.Errorf("no serve audit event with the ranged size %d: %v", size-4, e.audit.Lines(t))
	}

	full, _ := e.get(t, "/"+p)
	etag, modified := full.Header.Get("ETag"), full.Header.Get("Last-Modified")
	if full.Header.Get("Accept-Ranges") != "bytes" || etag == "" {
		t.Errorf("headers %v", full.Header)
	}
	if _, err := http.ParseTime(modified); err != nil {
		t.Fatalf("Last-Modified %q: %v", modified, err)
	}
	if again, _ := e.get(t, "/"+p); again.Header.Get("Last-Modified") != modified {
		t.Errorf("Last-Modified changed between downloads: %q, %q", modified, again.Header.Get("Last-Modified"))
	}
	stale, err := http.ParseTime(modified)
	if err != nil {
		t.Fatal(err)
	}
	staleDate := stale.Add(-time.Hour).Format(http.TimeFormat)

	for _, tc := range []struct {
		name         string
		hdr          http.Header
		status       int
		want         []byte
		contentRange string
	}{
		{"open range", http.Header{"Range": {"bytes=2-"}}, http.StatusPartialContent, whole[2:], fmt.Sprintf("bytes 2-%d/%d", size-1, size)},
		{"closed range", http.Header{"Range": {"bytes=1-3"}}, http.StatusPartialContent, whole[1:4], fmt.Sprintf("bytes 1-3/%d", size)},
		{"last byte", http.Header{"Range": {fmt.Sprintf("bytes=%d-", size-1)}}, http.StatusPartialContent, whole[size-1:], fmt.Sprintf("bytes %d-%d/%d", size-1, size-1, size)},
		{"end past the file", http.Header{"Range": {"bytes=3-99999999"}}, http.StatusPartialContent, whole[3:], fmt.Sprintf("bytes 3-%d/%d", size-1, size)},
		{"If-Range ETag", http.Header{"Range": {"bytes=5-"}, "If-Range": {etag}}, http.StatusPartialContent, whole[5:], fmt.Sprintf("bytes 5-%d/%d", size-1, size)},
		{"If-Range date, as apt sends", http.Header{"Range": {"bytes=5-"}, "If-Range": {modified}}, http.StatusPartialContent, whole[5:], fmt.Sprintf("bytes 5-%d/%d", size-1, size)},
		{"If-Range another ETag", http.Header{"Range": {"bytes=5-"}, "If-Range": {`"0000"`}}, http.StatusOK, whole, ""},
		{"If-Range another date", http.Header{"Range": {"bytes=5-"}, "If-Range": {staleDate}}, http.StatusOK, whole, ""},
		{"suffix range", http.Header{"Range": {"bytes=-3"}}, http.StatusOK, whole, ""},
		{"several ranges", http.Header{"Range": {"bytes=0-1,3-4"}}, http.StatusOK, whole, ""},
		{"another unit", http.Header{"Range": {"items=0-1"}}, http.StatusOK, whole, ""},
	} {
		resp, body := e.do(t, http.MethodGet, "/"+p, tc.hdr)
		if resp.StatusCode != tc.status || !bytes.Equal(body, tc.want) || resp.Header.Get("Content-Range") != tc.contentRange {
			t.Errorf("%s: status %d, %d bytes, Content-Range %q; want %d, %d bytes, %q",
				tc.name, resp.StatusCode, len(body), resp.Header.Get("Content-Range"), tc.status, len(tc.want), tc.contentRange)
		}
		if got := resp.Header.Get("Content-Length"); got != strconv.Itoa(len(tc.want)) {
			t.Errorf("%s: Content-Length %q, want %d", tc.name, got, len(tc.want))
		}
		if resp.Header.Get("ETag") != etag {
			t.Errorf("%s: ETag %q, want %q", tc.name, resp.Header.Get("ETag"), etag)
		}
	}

	// A partial file that is already the whole .deb: 416 with the size.
	resp, body = e.do(t, http.MethodGet, "/"+p, http.Header{"Range": {fmt.Sprintf("bytes=%d-", size)}})
	if resp.StatusCode != http.StatusRequestedRangeNotSatisfiable || resp.Header.Get("Content-Range") != fmt.Sprintf("bytes */%d", size) ||
		resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("range at the end: status %d, headers %v: %s", resp.StatusCode, resp.Header, body)
	}
	// If-Match is judged before the range: bytes of another representation
	// are not continued with a part of this one.
	for value, want := range map[string]int{`"0000"`: http.StatusPreconditionFailed, "W/" + etag: http.StatusPreconditionFailed,
		etag: http.StatusPartialContent, "*": http.StatusPartialContent, `"0000", ` + etag: http.StatusPartialContent} {
		resp, body := e.do(t, http.MethodGet, "/"+p, http.Header{"Range": {"bytes=2-"}, "If-Match": {value}})
		if resp.StatusCode != want || (want == http.StatusPreconditionFailed && resp.Header.Get("Content-Range") != "") {
			t.Errorf("If-Match %s with Range: status %d, want %d: %.80s", value, resp.StatusCode, want, body)
		}
	}
	// If-Match on several header lines is one list (RFC 9110 section 5.3).
	if resp, body := e.do(t, http.MethodGet, "/"+p, http.Header{"Range": {"bytes=2-"}, "If-Match": {`"0000"`, etag}}); resp.StatusCode != http.StatusPartialContent {
		t.Errorf("If-Match on two lines, the second the ETag: status %d, want 206: %.80s", resp.StatusCode, body)
	}
	if resp, _ := e.do(t, http.MethodGet, "/"+p, http.Header{"If-Match": {`"0000"`, `"1111"`}}); resp.StatusCode != http.StatusPreconditionFailed {
		t.Errorf("If-Match on two lines, neither the ETag: status %d, want 412", resp.StatusCode)
	}
	if resp, _ := e.do(t, http.MethodGet, "/"+p, http.Header{"If-Match": {`"0000"`}}); resp.StatusCode != http.StatusPreconditionFailed {
		t.Errorf("If-Match of another ETag without Range: status %d, want 412", resp.StatusCode)
	}
	// HEAD ignores Range.
	resp, body = e.do(t, http.MethodHead, "/"+p, http.Header{"Range": {"bytes=2-"}})
	if resp.StatusCode != http.StatusOK || len(body) != 0 || resp.Header.Get("Content-Length") != strconv.Itoa(size) {
		t.Errorf("HEAD with Range: status %d, headers %v", resp.StatusCode, resp.Header)
	}
}

// republish makes the archive serve deb at the pool path of hello 2.10-3
// amd64 under a new release, and the handler see that release.
func (e *env) republish(t *testing.T, deb []byte) {
	t.Helper()
	e.up.Reset("bookworm")
	e.up.Add(t, "bookworm", "main", "hello", "2.10-3", "amd64", deb)
	e.up.Publish(t)
	if err := e.store.DeleteDocument(t.Context(), testRepo, "dists/bookworm/InRelease"); err != nil {
		t.Fatal(err)
	}
}

// A Last-Modified date names one content of a pool path (RFC 9110 section
// 8.8.2.2): a path republished with other bytes gets another date, even
// when the upstream dates both contents alike and the earlier content's
// cache row is gone, so an If-Range date from the earlier content gets
// the whole file. The ETag still resumes.
func TestDebRangeDateNamesOneContent(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	// The archive dates every content of the path alike.
	upstreamDate := time.Now().Add(-48 * time.Hour).UTC().Truncate(time.Second)
	e.up.SetModified(p, upstreamDate)
	first := e.up.File(p)
	full, _ := e.get(t, "/"+p)
	firstDate := full.Header.Get("Last-Modified")
	if firstDate != upstreamDate.Format(http.TimeFormat) {
		t.Fatalf("Last-Modified %q, want the upstream's own %q", firstDate, upstreamDate.Format(http.TimeFormat))
	}
	hdr := http.Header{"Range": {"bytes=5-"}, "If-Range": {firstDate}}
	if resp, body := e.do(t, http.MethodGet, "/"+p, hdr); resp.StatusCode != http.StatusPartialContent || !bytes.Equal(body, first[5:]) {
		t.Fatalf("If-Range date of the content served: status %d, %d bytes", resp.StatusCode, len(body))
	}

	// The earlier content's cache row goes (retention), and the path is
	// republished with other bytes.
	arts, err := e.store.ListPackageArtifacts(t.Context(), testRepo, "hello", 0)
	if err != nil || len(arts) != 1 {
		t.Fatalf("cached rows %v, %v", arts, err)
	}
	if !e.store.RemoveArtifact(arts[0].ArtifactKey) {
		t.Fatal("the cache row was not removed")
	}
	second := fakeupstream.MinimalDeb(t, "hello", "2.10-3", "amd64")
	second = append(second, []byte("\n")...)
	if bytes.Equal(first, second) {
		t.Fatal("the republished .deb is the same content")
	}
	e.republish(t, second)

	resp, body := e.do(t, http.MethodGet, "/"+p, hdr)
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, second) || resp.Header.Get("Content-Range") != "" {
		t.Fatalf("If-Range date of the earlier content: status %d, %d bytes, Content-Range %q; want 200 and the whole new file",
			resp.StatusCode, len(body), resp.Header.Get("Content-Range"))
	}
	secondDate, etag := resp.Header.Get("Last-Modified"), resp.Header.Get("ETag")
	if secondDate == firstDate || secondDate != upstreamDate.Add(time.Second).Format(http.TimeFormat) {
		t.Errorf("Last-Modified of the second content %q; want the next free second after %q", secondDate, firstDate)
	}
	for name, h := range map[string]http.Header{
		"If-Range date of this content": {"Range": {"bytes=5-"}, "If-Range": {secondDate}},
		"If-Range ETag":                 {"Range": {"bytes=5-"}, "If-Range": {etag}},
		"no If-Range":                   {"Range": {"bytes=5-"}},
	} {
		if resp, body := e.do(t, http.MethodGet, "/"+p, h); resp.StatusCode != http.StatusPartialContent || !bytes.Equal(body, second[5:]) {
			t.Errorf("%s: status %d, %d bytes, want 206", name, resp.StatusCode, len(body))
		}
	}
	// The date is the path's, kept in the store: another replica (a
	// handler with no memory of it) sends the same one.
	e.handler.pathDates = dateCache{}
	if again, _ := e.get(t, "/"+p); again.Header.Get("Last-Modified") != secondDate {
		t.Errorf("Last-Modified from the store %q, want %q", again.Header.Get("Last-Modified"), secondDate)
	}
}

// A second migration 0034 closed (two contents of the path shared it as
// their cache time) is given to neither: the file is dated the next
// second, and the shared date resumes nothing.
func TestDebRangeDateOfClosedSecond(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	shared := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	e.up.SetModified(p, shared)
	e.store.ClosePathSecond(testRepo, p, shared)
	whole := e.up.File(p)
	full, _ := e.get(t, "/"+p)
	if got, want := full.Header.Get("Last-Modified"), shared.Add(time.Second).Format(http.TimeFormat); got != want {
		t.Fatalf("Last-Modified %q, want %q", got, want)
	}
	hdr := http.Header{"Range": {"bytes=5-"}, "If-Range": {shared.Format(http.TimeFormat)}}
	if resp, body := e.do(t, http.MethodGet, "/"+p, hdr); resp.StatusCode != http.StatusOK || !bytes.Equal(body, whole) {
		t.Errorf("If-Range of the closed second: status %d, %d bytes; want 200 and the whole file", resp.StatusCode, len(body))
	}
}

// The upstream's own Last-Modified is the date only when it is usable;
// otherwise the time the file was cached is.
func TestDebLastModifiedWithoutUpstreamDate(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	e.up.SetModified(p, time.Time{})
	before := time.Now().Truncate(time.Second)
	full, _ := e.get(t, "/"+p)
	got, err := http.ParseTime(full.Header.Get("Last-Modified"))
	if err != nil || got.Before(before) || got.After(time.Now()) {
		t.Errorf("Last-Modified %q (%v); want the time the file was cached", full.Header.Get("Last-Modified"), err)
	}
}

// When the metadata store cannot date the file, the response has no
// Last-Modified and no date resumes it; the ETag does.
func TestDebRangeWithoutPathDate(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	// Sixty-four other contents hold every second the file could take.
	at := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	e.up.SetModified(p, at)
	for i := range 64 {
		if _, err := e.store.PathDate(t.Context(), testRepo, p, blob.Sum([]byte{byte(i)}), at); err != nil {
			t.Fatal(err)
		}
	}
	whole := e.up.File(p)
	full, body := e.get(t, "/"+p)
	if full.StatusCode != http.StatusOK || !bytes.Equal(body, whole) || full.Header.Get("Last-Modified") != "" {
		t.Fatalf("status %d, Last-Modified %q; want 200 without a date", full.StatusCode, full.Header.Get("Last-Modified"))
	}
	// Later requests are cache hits, which would date the file from the
	// time it was cached: those seconds are held too.
	for i := range 64 {
		if _, err := e.store.PathDate(t.Context(), testRepo, p, blob.Sum([]byte{1, byte(i)}), time.Now().Add(-2*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		hdr    http.Header
		status int
	}{
		"If-Range date":              {http.Header{"Range": {"bytes=5-"}, "If-Range": {at.Format(http.TimeFormat)}}, http.StatusOK},
		"If-Range ETag":              {http.Header{"Range": {"bytes=5-"}, "If-Range": {full.Header.Get("ETag")}}, http.StatusPartialContent},
		"If-Unmodified-Since":        {http.Header{"If-Unmodified-Since": {time.Now().UTC().Format(http.TimeFormat)}}, http.StatusPreconditionFailed},
		"If-Unmodified-Since, bogus": {http.Header{"If-Unmodified-Since": {"soon"}}, http.StatusOK},
	} {
		if resp, _ := e.do(t, http.MethodGet, "/"+p, tc.hdr); resp.StatusCode != tc.status {
			t.Errorf("%s: status %d, want %d", name, resp.StatusCode, tc.status)
		}
	}
}

// If-Unmodified-Since is judged against Last-Modified, before the range,
// and only when the request has no If-Match (RFC 9110 section 13.2.2).
func TestDebIfUnmodifiedSince(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	mod := time.Now().Add(-24 * time.Hour).UTC().Truncate(time.Second)
	e.up.SetModified(p, mod)
	full, _ := e.get(t, "/"+p)
	etag := full.Header.Get("ETag")
	date := func(d time.Duration) string { return mod.Add(d).Format(http.TimeFormat) }
	for name, tc := range map[string]struct {
		hdr    http.Header
		status int
	}{
		"the date itself":               {http.Header{"If-Unmodified-Since": {date(0)}}, http.StatusOK},
		"a later date":                  {http.Header{"If-Unmodified-Since": {date(time.Hour)}}, http.StatusOK},
		"an earlier date":               {http.Header{"If-Unmodified-Since": {date(-time.Second)}}, http.StatusPreconditionFailed},
		"an earlier date with a Range":  {http.Header{"If-Unmodified-Since": {date(-time.Hour)}, "Range": {"bytes=2-"}}, http.StatusPreconditionFailed},
		"a later date with a Range":     {http.Header{"If-Unmodified-Since": {date(time.Hour)}, "Range": {"bytes=2-"}}, http.StatusPartialContent},
		"not a date":                    {http.Header{"If-Unmodified-Since": {"last week"}}, http.StatusOK},
		"If-Match wins: matching":       {http.Header{"If-Unmodified-Since": {date(-time.Hour)}, "If-Match": {etag}}, http.StatusOK},
		"If-Match wins: not matching":   {http.Header{"If-Unmodified-Since": {date(time.Hour)}, "If-Match": {`"0000"`}}, http.StatusPreconditionFailed},
		"HEAD with an earlier date":     {http.Header{"If-Unmodified-Since": {date(-time.Hour)}}, http.StatusPreconditionFailed},
		"an earlier date, cached again": {http.Header{"If-Unmodified-Since": {date(-time.Second)}}, http.StatusPreconditionFailed},
	} {
		method := http.MethodGet
		if strings.HasPrefix(name, "HEAD") {
			method = http.MethodHead
		}
		resp, body := e.do(t, method, "/"+p, tc.hdr)
		if resp.StatusCode != tc.status || (tc.status == http.StatusPreconditionFailed && resp.Header.Get("Content-Range") != "") {
			t.Errorf("%s: status %d, want %d: %.80s", name, resp.StatusCode, tc.status, body)
		}
	}
}

// A ranged download reads its range from the blob store, not the whole
// file: a resumed download costs the bytes it sends.
func TestDebRangeReadsTheRange(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	whole := e.up.File(p)
	e.mustGet(t, "/"+p)
	counted := &countingBlobs{Store: e.handler.deps.Blobs}
	e.handler.deps.Blobs = counted
	resp, body := e.do(t, http.MethodGet, "/"+p, http.Header{"Range": {"bytes=7-20"}})
	if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(body, whole[7:21]) {
		t.Fatalf("ranged GET: status %d, %d bytes", resp.StatusCode, len(body))
	}
	if counted.ranges != 1 || counted.rangeBytes != 14 || counted.gets != 0 {
		t.Errorf("store reads through the handler: %d ranged (%d bytes), %d whole; want 1 ranged of 14 bytes", counted.ranges, counted.rangeBytes, counted.gets)
	}
	// A store that cannot read a range serves it from a checked read of
	// the whole file.
	e.handler.deps.Blobs = wholeOnlyBlobs{counted}
	resp, body = e.do(t, http.MethodGet, "/"+p, http.Header{"Range": {"bytes=7-20"}})
	if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(body, whole[7:21]) || counted.gets != 1 {
		t.Errorf("ranged GET without ranged reads: status %d, %d bytes, %d whole reads", resp.StatusCode, len(body), counted.gets)
	}
	// A blob that is not the size the index recorded sends nothing as a
	// range.
	e.handler.deps.Blobs = resizedBlobs{counted}
	resp, body = e.do(t, http.MethodGet, "/"+p, http.Header{"Range": {"bytes=7-20"}})
	if resp.StatusCode != http.StatusInternalServerError || resp.Header.Get("Content-Range") != "" {
		t.Errorf("range of a resized blob: status %d, Content-Range %q: %s", resp.StatusCode, resp.Header.Get("Content-Range"), body)
	}
}

// countingBlobs counts the reads made through it.
type countingBlobs struct {
	blob.Store
	gets, ranges int
	rangeBytes   int64
}

func (c *countingBlobs) Get(ctx context.Context, d blob.Digest) (io.ReadCloser, blob.Info, error) {
	c.gets++
	return c.Store.Get(ctx, d)
}

func (c *countingBlobs) GetRange(ctx context.Context, d blob.Digest, off, n int64) (io.ReadCloser, blob.Info, error) {
	c.ranges++
	c.rangeBytes += n
	return c.Store.(blob.RangeGetter).GetRange(ctx, d, off, n)
}

// wholeOnlyBlobs hides a store's ranged read.
type wholeOnlyBlobs struct{ blob.Store }

// resizedBlobs reports every blob one byte larger than it is.
type resizedBlobs struct{ *countingBlobs }

func (r resizedBlobs) GetRange(ctx context.Context, d blob.Digest, off, n int64) (io.ReadCloser, blob.Info, error) {
	rc, info, err := r.countingBlobs.GetRange(ctx, d, off, n)
	info.Size++
	return rc, info, err
}

// A range changes neither policy nor the integrity check: a refused
// version stays 403, and a .deb whose bytes do not match its Packages
// stanza is never served in part.
func TestDebRangeRefusals(t *testing.T) {
	hdr := http.Header{"Range": {"bytes=2-"}}
	p := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")

	// As in TestDebPolicy: min-age cannot judge apt, so it refuses.
	e := newEnv(t, envOptions{rules: []config.Rule{{Name: "age", Type: config.RuleMinAge, MinAge: config.Duration(time.Hour)}}})
	if resp, body := e.do(t, http.MethodGet, "/"+p, hdr); resp.StatusCode != http.StatusForbidden {
		t.Errorf("refused version with Range: status %d: %s", resp.StatusCode, body)
	}

	e = newEnv(t, envOptions{})
	e.up.Tamper(p, []byte("not the listed bytes"))
	resp, body := e.do(t, http.MethodGet, "/"+p, hdr)
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("Content-Range") != "" {
		t.Errorf("tampered .deb with Range: status %d, headers %v: %s", resp.StatusCode, resp.Header, body)
	}
}

// A date resumes a download of a package with any number of cached files:
// the date is looked up by the file's path, not found by listing the
// package's cache rows, which one listing returns 1000 of.
func TestDebRangeDateWithManyCachedFiles(t *testing.T) {
	e := newEnv(t, envOptions{})
	ctx := t.Context()
	p := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	whole := e.up.File(p)
	full, _ := e.get(t, "/"+p)
	arts, err := e.store.ListPackageArtifacts(ctx, testRepo, "hello", 0)
	if err != nil || len(arts) != 1 {
		t.Fatalf("cached rows %v, %v", arts, err)
	}
	for i := 1; i < meta.DefaultArtifactLimit+10; i++ {
		a := arts[0]
		a.Filename = fmt.Sprintf("pool/main/h/hello/other-%d.deb#sha256=%064d", i, i)
		a.Digest = blob.Sum([]byte(a.Filename))
		a.CreatedAt, a.Pin = a.CreatedAt.Add(-time.Hour), testutil.PinBlob(t, e.store, a.Digest)
		if err := e.store.PutArtifact(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	e.handler.pathDates = dateCache{}
	for name, validator := range map[string]string{"date": full.Header.Get("Last-Modified"), "ETag": full.Header.Get("ETag")} {
		hdr := http.Header{"Range": {"bytes=5-"}, "If-Range": {validator}}
		if resp, body := e.do(t, http.MethodGet, "/"+p, hdr); resp.StatusCode != http.StatusPartialContent || !bytes.Equal(body, whole[5:]) {
			t.Errorf("If-Range %s with %d cached files: status %d, %d bytes; want 206", name, meta.DefaultArtifactLimit+10, resp.StatusCode, len(body))
		}
	}
}

// TestRangesCountOnce fetches a package in parts: the answer with its last
// byte is the one download (ADR 0081).
func TestRangesCountOnce(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := "/" + fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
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
