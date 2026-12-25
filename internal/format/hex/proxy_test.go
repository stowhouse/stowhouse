package hex

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestProxy: a proxy verifies what its upstream signed, leaves out what
// policy refuses, signs the rest with its own key under its own name and
// serves a tarball only with the checksums the registry states.
func TestProxy(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, pkgOf("alpha", "0.9.0", "MIT"))
	tarball := e.up.Add(t, fakeupstream.HexPackage{Name: "alpha", Version: "1.2.0", Licences: []string{"MIT"},
		Requirements: []fakeupstream.HexRequirement{{Package: "beta", Requirement: "~> 1.0", Optional: true}}})
	e.up.Add(t, pkgOf("alpha", "2.0.0-rc.1", "GPL-3.0-only"))
	e.up.Add(t, pkgOf("beta", "1.0.0"))
	e.up.Release("alpha", "1.2.0").Retired, e.up.Release("alpha", "1.2.0").RetiredMessage = 3, "use 2.0"

	if got := e.releases("one", "alpha"); got != "1.2.0(retired security: use 2.0), 2.0.0-rc.1" {
		t.Fatalf("releases: %q", got)
	}
	if e.audited(meta.ActionDecision, "hex:alpha@0.9.0", "no-old") != 1 {
		t.Errorf("the refusal of 0.9.0 is not audited once:\n%s", e.audit.String())
	}
	// What the upstream says of a release is passed on as it is.
	p := e.pkg("one", "alpha")
	want := fakeupstream.HexPackagePayload("alpha", "one", []*fakeupstream.HexRelease{e.up.Release("alpha", "1.2.0"), e.up.Release("alpha", "2.0.0-rc.1")})
	if got := encodePackage("alpha", "one", [][]byte{p.releases[0].raw, p.releases[1].raw}, nil); !bytes.Equal(got, want) {
		t.Errorf("the kept releases are not the upstream's")
	}
	// The indexes list what the upstream has; versions are judged where
	// they are resolved.
	if got := e.listed("one", tokReader); got != "alpha: 0.9.0 1.2.0 2.0.0-rc.1 retired[1], beta: 1.0.0" {
		t.Errorf("indexes: %q", got)
	}

	if got := e.get("one", "tarballs/alpha-1.2.0.tar"); !bytes.Equal(got, tarball) {
		t.Fatal("the tarball is not the upstream's")
	}
	e.get("one", "tarballs/alpha-1.2.0.tar")
	if n := e.up.Hits("tarballs/alpha-1.2.0.tar"); n != 1 {
		t.Errorf("the tarball was fetched %d times", n)
	}
	if e.audited(meta.ActionServe, "hex:alpha@1.2.0", "") != 2 {
		t.Errorf("serves not audited:\n%s", e.audit.String())
	}
	e.want(http.StatusForbidden, "too old", http.MethodGet, "one", "tarballs/alpha-0.9.0.tar", tokReader, nil)
	e.want(http.StatusNotFound, "no release 3.0.0", http.MethodGet, "one", "tarballs/alpha-3.0.0.tar", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "one", "packages/nothere", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "one", "packages/Alpha", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "one", "tarballs/alpha-1.2.tar", tokReader, nil)
	e.want(http.StatusUnauthorized, "", http.MethodGet, "one", "packages/alpha", "", nil)
	e.want(http.StatusMethodNotAllowed, "", http.MethodPut, "one", "tarballs/alpha-1.2.0.tar", tokWriter, nil)
	e.apiError(e.publish("one", "alpha", tokWriter, tarball), http.StatusNotFound, "proxy")

	// An unchanged resource is confirmed, not sent again.
	etag := e.do(http.MethodGet, "one", "packages/alpha", tokReader, nil).Header().Get("ETag")
	if rec := e.request(http.MethodGet, "one", "packages/alpha", tokReader, nil, http.Header{"If-None-Match": {etag}}); etag == "" || rec.Code != http.StatusNotModified {
		t.Errorf("If-None-Match %q = %d", etag, rec.Code)
	}

	// The licences are those of the tarball's metadata.config.
	e.get("lic", "tarballs/alpha-1.2.0.tar")
	e.want(http.StatusForbidden, "mit-only", http.MethodGet, "lic", "tarballs/alpha-2.0.0-rc.1.tar", tokReader, nil)
	e.want(http.StatusForbidden, "mit-only", http.MethodGet, "lic", "tarballs/beta-1.0.0.tar", tokReader, nil)

	// An upstream that is down serves what is cached and says so of the
	// rest.
	e.up.SetDown(true)
	e.get("one", "tarballs/alpha-1.2.0.tar")
	e.want(http.StatusServiceUnavailable, "", http.MethodGet, "one", "packages/gamma", tokReader, nil)
}

// TestProxyAge: a minimum age counts from the time the registry states,
// and from the first sight of a release that states none.
func TestProxyAge(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, pkgOf("alpha", "1.0.0"))
	e.up.Add(t, pkgOf("alpha", "1.1.0"))
	e.up.Add(t, pkgOf("alpha", "1.2.0"))
	e.up.Release("alpha", "1.1.0").Published = time.Now().Add(-time.Hour)
	e.up.Release("alpha", "1.2.0").Published = time.Time{}
	if got := e.releases("aged", "alpha"); got != "1.0.0" {
		t.Fatalf("releases: %q", got)
	}
	e.want(http.StatusForbidden, "age", http.MethodGet, "aged", "tarballs/alpha-1.1.0.tar", tokReader, nil)
	e.want(http.StatusForbidden, "age", http.MethodGet, "aged", "tarballs/alpha-1.2.0.tar", tokReader, nil)
	e.ahead.Store(int64(73 * time.Hour))
	if got := e.releases("aged", "alpha"); got != "1.0.0, 1.1.0, 1.2.0" {
		t.Fatalf("releases three days on: %q", got)
	}
	e.get("aged", "tarballs/alpha-1.2.0.tar")
}

// TestProxyRefusesWhatIsNotSigned: a registry resource is served only when
// a key of the upstream signed exactly it, for the package asked.
func TestProxyRefusesWhatIsNotSigned(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, pkgOf("alpha", "1.0.0"))
	e.up.Add(t, pkgOf("beta", "1.0.0"))
	rel := []*fakeupstream.HexRelease{e.up.Release("alpha", "1.0.0")}
	good := fakeupstream.HexPackagePayload("alpha", "hexpm", rel)
	other := fakeupstream.HexKey(t)
	for other.Equal(e.up.Key()) {
		other = fakeupstream.HexKey(t)
	}
	signed, err := decodeSigned(mustGunzip(t, fakeupstream.HexSigned(t, e.up.Key(), good)))
	if err != nil {
		t.Fatal(err)
	}
	flipped := bytes.Clone(good)
	flipped[len(flipped)-1] ^= 1
	evil := fakeupstream.HexPackagePayload("alpha", "hexpm", []*fakeupstream.HexRelease{{Version: "6.6.6", Inner: make([]byte, 32)}})
	old := maxPackageBytes
	maxPackageBytes = 1 << 20
	t.Cleanup(func() { maxPackageBytes = old })

	cases := []struct {
		name, want string
		body       []byte
		integrity  bool
	}{
		{"another key", "vouches", fakeupstream.HexSigned(t, other, good), true},
		{"a changed payload", "vouches", fakeupstream.HexGzip(t, fakeupstream.HexSignedWith(flipped, signed.signature)), true},
		{"another payload under the signature", "vouches", fakeupstream.HexGzip(t, fakeupstream.HexSignedWith(evil, signed.signature)), true},
		{"no signature", "vouches", fakeupstream.HexGzip(t, fakeupstream.HexSignedWith(good, nil)), true},
		{"a truncated signature", "vouches", fakeupstream.HexGzip(t, fakeupstream.HexSignedWith(good, signed.signature[:100])), true},
		{"the payload alone", "vouches", fakeupstream.HexGzip(t, good), true},
		// Signed by the upstream, for another package: a replay.
		{"another package's resource", "vouches", fakeupstream.HexSigned(t, e.up.Key(), fakeupstream.HexPackagePayload("beta", "hexpm", rel)), true},
		{"not protobuf", "cannot be used", fakeupstream.HexGzip(t, []byte{0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f, 1}), false},
		{"a truncated gzip", "cannot be used", fakeupstream.HexSigned(t, e.up.Key(), good)[:40], false},
		{"a gzip bomb", "cannot be used", fakeupstream.HexGzip(t, make([]byte, 2<<20)), false},
		{"nothing", "cannot be used", []byte{}, false},
	}
	for _, c := range cases {
		e.up.SetRaw("packages/alpha", c.body)
		before := e.audited(meta.ActionDecision, "hex:alpha", "hex:integrity")
		e.want(http.StatusBadGateway, c.want, http.MethodGet, "one", "packages/alpha", tokReader, nil)
		e.want(http.StatusBadGateway, c.want, http.MethodGet, "one", "tarballs/alpha-1.0.0.tar", tokReader, nil)
		if got := e.audited(meta.ActionDecision, "hex:alpha", "hex:integrity") - before; (got == 1) != c.integrity {
			t.Errorf("%s: %d refusals audited for the package, integrity %v", c.name, got, c.integrity)
		}
	}
	if n := e.up.Hits("tarballs/alpha-1.0.0.tar"); n != 0 {
		t.Errorf("a tarball was fetched %d times for a registry that is not the upstream's", n)
	}
	e.up.SetRaw("names", fakeupstream.HexSigned(t, other, []byte{}))
	e.want(http.StatusBadGateway, "vouches", http.MethodGet, "one", "names", tokReader, nil)
	// Nothing of it was kept: the upstream's own is served again.
	e.up.SetRaw("packages/alpha", nil)
	e.up.SetRaw("names", nil)
	if got := e.releases("one", "alpha"); got != "1.0.0" {
		t.Fatalf("after the upstream is itself again: %q", got)
	}
	e.listed("one", tokReader)
}

func mustGunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	out, err := gunzip(b, 1<<24)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestProxyRefusesAnotherTarball: a tarball is served only with the outer
// checksum, and the files of the inner checksum, that the registry states.
func TestProxyRefusesAnotherTarball(t *testing.T) {
	e := newEnv(t)
	good := e.up.Add(t, pkgOf("alpha", "1.0.0"))
	evil, evilInner, evilOuter := fakeupstream.HexTarball(t, fakeupstream.HexPackage{Name: "alpha", Version: "1.0.0", Licences: []string{"Evil"}})
	path := "tarballs/alpha-1.0.0.tar"
	refused := func(why string) {
		t.Helper()
		before := e.audited(meta.ActionDecision, "hex:alpha@1.0.0", "hex:integrity")
		e.want(http.StatusBadGateway, "vouches", http.MethodGet, "one", path, tokReader, nil)
		if e.audited(meta.ActionDecision, "hex:alpha@1.0.0", "hex:integrity") != before+1 {
			t.Errorf("%s: the refusal is not audited:\n%s", why, e.audit.String())
		}
	}
	e.up.SetFile(path, evil)
	refused("another tarball")
	e.up.SetFile(path, append(bytes.Clone(good), 0))
	refused("a byte more")
	e.up.SetFile(path, good[:len(good)-512])
	refused("truncated")

	// A registry of the time before outer checksums states the inner one
	// alone: the files are held to it.
	rel := e.up.Release("alpha", "1.0.0")
	rel.Outer = nil
	e.up.SetFile(path, evil)
	refused("other files, no outer checksum")
	// The right checksums of a tarball that says it is another release.
	wrong, wrongInner, wrongOuter := fakeupstream.HexTarball(t, pkgOf("alpha", "1.0.1"))
	rel.Inner, rel.Outer = wrongInner, wrongOuter
	e.up.SetFile(path, wrong)
	refused("another release's tarball")
	// A checksum of the wrong size is of no release.
	rel.Inner, rel.Outer = evilInner[:20], evilOuter
	e.want(http.StatusNotFound, "", http.MethodGet, "one", path, tokReader, nil)

	// Nothing refused was kept.
	rel.Inner, rel.Outer = evilInner, evilOuter
	e.up.SetFile(path, evil)
	if got := e.get("one", path); !bytes.Equal(got, evil) {
		t.Fatal("the tarball the registry now states is not served")
	}
	if !strings.Contains(e.audit.String(), "hex:integrity") {
		t.Error("no integrity refusal in the audit log")
	}
}

// TestProxyKeys: the keys of an upstream are required, read and checked
// when the repository is built.
func TestProxyKeys(t *testing.T) {
	e := newEnv(t)
	h := e.raw["one"].(*Handler)
	if h.keys.Len() != 1 || h.signer.repository != "one" {
		t.Fatalf("keys %d, repository %q", h.keys.Len(), h.signer.repository)
	}
	if !bytes.Contains(e.get("one", "public_key"), h.signer.key.PublicKey()) {
		t.Error("public_key is not the signing key's")
	}
	if bytes.Contains(e.get("one", "public_key"), []byte("PRIVATE")) {
		t.Error("public_key has a private key")
	}
}
