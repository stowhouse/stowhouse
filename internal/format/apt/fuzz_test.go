package apt

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// FuzzParseRelease checks that a Release file either parses into a file
// list of safe relative paths or fails with errMalformed, and never
// panics.
func FuzzParseRelease(f *testing.F) {
	f.Add([]byte(sampleRelease))
	f.Add([]byte("SHA256:\n " + hashA + " 0 main/binary-amd64/Packages\n"))
	f.Add([]byte("Suite: x\n\nSuite: y\n"))
	f.Add([]byte("SHA256:\n " + hashA + " 0 ../../etc/passwd\n"))
	f.Add([]byte("Valid-Until: Sat, 16 Nov 2024 08:31:45 UTC\nSHA256:\n"))
	f.Fuzz(func(t *testing.T, text []byte) {
		rel, err := parseRelease(text)
		if err != nil {
			if !errors.Is(err, errMalformed) {
				t.Fatalf("error %v does not wrap errMalformed", err)
			}
			return
		}
		for p, ref := range rel.files {
			if p != ref.path || !validRelPath(p) || ref.size < 0 {
				t.Fatalf("unsafe entry %q: %+v", p, ref)
			}
		}
		for _, p := range rel.sha512 {
			if _, ok := rel.files[p]; !ok {
				t.Fatalf("SHA512 entry %q not in the SHA256 list", p)
			}
		}
	})
}

// FuzzParsePackages checks that a Packages file parses into entries keyed
// by safe paths, with valid coordinates, or fails with errMalformed.
func FuzzParsePackages(f *testing.F) {
	f.Add([]byte(stanza("hello", "2.10-3", "pool/main/h/hello/hello_2.10-3_amd64.deb", "3", hashA)))
	f.Add([]byte(stanza("c", "1", "pool/c.deb", "1", hashA) + stanza("c", "1", "pool/c.deb", "1", hashB)))
	f.Add([]byte("Package: a\n continued\n\n\n# c\nPackage: b\n"))
	f.Add([]byte(" orphan\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		idx, err := parsePackages(bytes.NewReader(data))
		if err != nil {
			if !errors.Is(err, errMalformed) {
				t.Fatalf("error %v does not wrap errMalformed", err)
			}
			return
		}
		for p, e := range idx {
			if !validRelPath(p) || e.pkg == "" || e.version == "" || e.size < 0 || strings.ContainsAny(e.version, " \t\n") {
				t.Fatalf("bad entry %q: %+v", p, e)
			}
		}
	})
}

// FuzzParseFlatPath checks that every route parseFlatPath accepts names
// only safe segments, rebuilds the request path, and is a release only
// directly inside a configured directory.
func FuzzParseFlatPath(f *testing.F) {
	for _, s := range []string{
		"/InRelease", "/Packages.gz", "/by-hash/SHA256/" + hashA, "/hello_1.0_amd64.deb", "/stable/Release.gpg",
		"/stable/hello_1.0.dsc", "/stable/../InRelease", "/other/InRelease", "/a/b/c.udeb", "//", "", "/./InRelease",
	} {
		f.Add(s)
	}
	dirs := []suite{flatSuite("."), flatSuite("stable"), flatSuite("stable/extra")}
	f.Fuzz(func(t *testing.T, p string) {
		rt, ok := parseFlatPath(p, dirs)
		if !ok {
			return
		}
		switch rt.kind {
		case routeRelease, routeIndex:
			if !slices.Contains(dirs, rt.suite) {
				t.Fatalf("route %+v for an unconfigured directory", rt)
			}
			if p != "/"+rt.suite.root+rt.file || !validRelPath(rt.file) {
				t.Fatalf("route %+v does not rebuild %q", rt, p)
			}
			if isRelease(rt.file) != (rt.kind == routeRelease) {
				t.Fatalf("route %+v: wrong kind", rt)
			}
			for _, d := range dirs {
				if len(d.root) > len(rt.suite.root) && strings.HasPrefix(p, "/"+d.root) {
					t.Fatalf("route %+v misses the longer directory %s", rt, d.name)
				}
			}
		case routeDeb, routeSource:
			if p != "/"+rt.file || !validRelPath(rt.file) {
				t.Fatalf("route %+v for %q", rt, p)
			}
			if _, deb := debName(path.Base(rt.file)); deb != (rt.kind == routeDeb) {
				t.Fatalf("route %+v: wrong kind", rt)
			}
		default:
			t.Fatalf("route kind %d", rt.kind)
		}
	})
}

// FuzzParsePath checks that every route parsePath accepts names only safe
// segments under a configured distribution or pool/.
func FuzzParsePath(f *testing.F) {
	for _, s := range []string{
		"/dists/bookworm/InRelease", "/dists/bookworm/updates/main/binary-amd64/by-hash/SHA256/" + hashA,
		"/pool/main/h/hello/hello_2.10-3_amd64.deb", "/dists/bookworm/../../x", "/pool/a/b/c.udeb", "//", "",
	} {
		f.Add(s)
	}
	dists := []string{"bookworm", "bookworm/updates"}
	f.Fuzz(func(t *testing.T, p string) {
		rt, ok := parsePath(p, dists)
		if !ok {
			return
		}
		switch rt.kind {
		case routeRelease, routeIndex:
			if rt.suite != distSuite(dists[0]) && rt.suite != distSuite(dists[1]) {
				t.Fatalf("route %+v for an unconfigured distribution", rt)
			}
			if p != "/"+rt.suite.root+rt.file || !validRelPath(rt.file) {
				t.Fatalf("route %+v does not rebuild %q", rt, p)
			}
			if isRelease(rt.file) != (rt.kind == routeRelease) {
				t.Fatalf("route %+v: wrong kind for %q", rt, rt.file)
			}
		case routeDeb, routeSource:
			if _, deb := debName(path.Base(rt.file)); deb != (rt.kind == routeDeb) {
				t.Fatalf("route %+v: wrong kind for %q", rt, p)
			}
			if p != "/"+rt.file || !strings.HasPrefix(rt.file, "pool/") || !validRelPath(rt.file) {
				t.Fatalf("route %+v for %q", rt, p)
			}
		default:
			t.Fatalf("route kind %d", rt.kind)
		}
	})
}

// FuzzVerifyInRelease drives the signature path end to end: an InRelease
// either verifies against the keyring and parses, or is refused as
// unverified or malformed.
func FuzzVerifyInRelease(f *testing.F) {
	key := testutil.NewPGPKey(f)
	kr, err := pgp.ParseKeyring(key.PublicKey(f))
	if err != nil {
		f.Fatal(err)
	}
	h := &Handler{keyring: kr, now: time.Now}
	f.Add(key.Clearsign(f, []byte(sampleRelease)))
	f.Add(key.Clearsign(f, []byte("Suite: x\n")))
	f.Add(testutil.NewPGPKey(f).Clearsign(f, []byte(sampleRelease)))
	f.Add([]byte(sampleRelease))
	f.Fuzz(func(t *testing.T, msg []byte) {
		h.releases = releaseCache{} // every input is verified afresh
		d := signedDoc{body: msg, doc: &upstream.Document{Digest: blob.Digest(sha256.Sum256(msg))}}
		vr, err := h.verify(distSuite("bookworm"), inReleaseFile, d)
		if err != nil {
			if !errors.Is(err, errUnverified) && !errors.Is(err, errMalformed) {
				t.Fatalf("error %v is neither unverified nor malformed", err)
			}
			return
		}
		if vr.signer != kr.Fingerprints()[0] {
			t.Fatalf("verified by %q", vr.signer)
		}
	})
}
