package fakeupstream

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

// Hex is a fake Hex repository as repo.hex.pm serves it: /names,
// /versions and /packages/<name>, each a gzip-compressed Signed message
// with an RSA signature of its payload, /tarballs/<name>-<version>.tar and
// /public_key.
type Hex struct {
	*httptest.Server

	// Repository is the name the payloads state: "hexpm".
	Repository string

	key      *rsa.PrivateKey
	mu       sync.Mutex
	packages map[string][]*HexRelease
	files    map[string][]byte
	raw      map[string][]byte // by path: what is served instead
	down     bool
	hits     map[string]int
}

// HexRelease is a release of the fake repository. A test may change it
// under no lock before the next request.
type HexRelease struct {
	Version      string
	Inner, Outer []byte
	Requirements []HexRequirement
	// Retired is the reason of a retirement plus one, 0 for none.
	Retired        int
	RetiredMessage string
	Published      time.Time
}

// HexRequirement is a dependency of a release.
type HexRequirement struct {
	Package, Requirement, App, Repository string
	Optional                              bool
}

// HexPackage is what HexTarball writes into a tarball's metadata.config.
type HexPackage struct {
	Name, Version string
	Licences      []string
	Requirements  []HexRequirement
	// Description replaces the one written.
	Description string
	// OldRequirements writes the requirements as tarballs of older
	// versions do: a list of property lists with the name among them.
	OldRequirements bool
	// Metadata replaces metadata.config when it is not "".
	Metadata string
	// Extra are files added to the outer tar.
	Extra map[string]string
	// NoChecksum leaves out the CHECKSUM file, and Checksum replaces it.
	NoChecksum bool
	Checksum   string
	// TarVersion replaces the "3" of VERSION.
	TarVersion string
}

// NewHex starts a fake repository, with a key of its own, that is closed
// with the test.
func NewHex(t testing.TB) *Hex {
	t.Helper()
	h := &Hex{Repository: "hexpm", key: HexKey(t), packages: map[string][]*HexRelease{}, files: map[string][]byte{}, raw: map[string][]byte{}, hits: map[string]int{}}
	h.Server = httptest.NewServer(h)
	t.Cleanup(h.Close)
	return h
}

var hexKeys struct {
	sync.Mutex
	keys []*rsa.PrivateKey
	next int
}

// HexKey returns an RSA key. The first few a test binary asks for are
// made, and later ones are those again in turn: making one takes long.
func HexKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	hexKeys.Lock()
	defer hexKeys.Unlock()
	if len(hexKeys.keys) < 3 {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		hexKeys.keys = append(hexKeys.keys, k)
		return k
	}
	hexKeys.next++
	return hexKeys.keys[hexKeys.next%len(hexKeys.keys)]
}

// HexPrivatePEM is key in the form a signing key's environment variable
// holds.
func HexPrivatePEM(t testing.TB, key *rsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// HexPublicPEM is the public key of key as /public_key serves it.
func HexPublicPEM(t testing.TB, key *rsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// PublicKey is the repository's public key in PEM.
func (h *Hex) PublicKey(t testing.TB) string { return HexPublicPEM(t, h.key) }

// Key is the repository's key.
func (h *Hex) Key() *rsa.PrivateKey { return h.key }

func hexBinary(s string) string {
	var b strings.Builder
	b.WriteString(`<<"`)
	for _, r := range s {
		switch r {
		case '"', '\\':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	b.WriteString(`"/utf8>>`)
	return b.String()
}

// HexMetadata writes the metadata.config of p as mix hex.build does.
func HexMetadata(p HexPackage) string {
	if p.Metadata != "" {
		return p.Metadata
	}
	var b strings.Builder
	kv := func(k, v string) { fmt.Fprintf(&b, "{%s,%s}.\n", hexBinary(k), v) }
	list := func(items []string) string {
		q := make([]string, len(items))
		for i, s := range items {
			q[i] = hexBinary(s)
		}
		return "[" + strings.Join(q, ",") + "]"
	}
	kv("app", hexBinary(p.Name))
	kv("build_tools", list([]string{"mix"}))
	description := p.Description
	if description == "" {
		description = "What " + p.Name + " does: \"tests\", ünïcode and a \\ backslash."
	}
	kv("description", hexBinary(description))
	kv("elixir", hexBinary("~> 1.15"))
	kv("files", list([]string{"lib", "lib/" + p.Name + ".ex", "mix.exs"}))
	kv("licenses", list(p.Licences))
	kv("links", "[{"+hexBinary("GitHub")+","+hexBinary("https://example.org/"+p.Name)+"}]")
	kv("name", hexBinary(p.Name))
	reqs := make([]string, len(p.Requirements))
	for i, r := range p.Requirements {
		app := r.App
		if app == "" {
			app = r.Package
		}
		repo := r.Repository
		if repo == "" {
			repo = "hexpm"
		}
		props := fmt.Sprintf("{%s,%s},\n   {%s,%t},\n   {%s,%s},\n   {%s,%s}", hexBinary("app"), hexBinary(app), hexBinary("optional"), r.Optional,
			hexBinary("repository"), hexBinary(repo), hexBinary("requirement"), hexBinary(r.Requirement))
		if p.OldRequirements {
			reqs[i] = fmt.Sprintf("[{%s,%s},\n   %s]", hexBinary("name"), hexBinary(r.Package), props)
		} else {
			reqs[i] = fmt.Sprintf("{%s,\n  [%s]}", hexBinary(r.Package), props)
		}
	}
	kv("requirements", "["+strings.Join(reqs, ",\n ")+"]")
	kv("version", hexBinary(p.Version))
	return b.String()
}

// HexTarball builds the package tarball mix hex.build writes, and returns
// it with its inner and outer checksums.
func HexTarball(t testing.TB, p HexPackage) (tarball, inner, outer []byte) {
	t.Helper()
	var contents bytes.Buffer
	zw := gzip.NewWriter(&contents)
	tw := tar.NewWriter(zw)
	for _, f := range [][2]string{{"mix.exs", "defmodule " + p.Name + ".MixProject do\nend\n"}, {"lib/" + p.Name + ".ex", "# " + p.Name + " " + p.Version + "\n"}} {
		if err := tw.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1]))}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(f[1]))
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	version := "3"
	if p.TarVersion != "" {
		version = p.TarVersion
	}
	metadata := HexMetadata(p)
	sum := sha256.Sum256([]byte(version + metadata + contents.String()))
	files := [][2]string{{"VERSION", version}, {"CHECKSUM", strings.ToUpper(hex.EncodeToString(sum[:]))}, {"metadata.config", metadata}, {"contents.tar.gz", contents.String()}}
	if p.Checksum != "" {
		files[1][1] = p.Checksum
	}
	if p.NoChecksum {
		files = append(files[:1], files[2:]...)
	}
	extra := make([]string, 0, len(p.Extra))
	for n := range p.Extra {
		extra = append(extra, n)
	}
	sort.Strings(extra)
	for _, n := range extra {
		files = append(files, [2]string{n, p.Extra[n]})
	}
	var out bytes.Buffer
	tw = tar.NewWriter(&out)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1]))}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(f[1]))
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	o := sha256.Sum256(out.Bytes())
	return out.Bytes(), sum[:], o[:]
}

// Add publishes a release with its tarball and returns the tarball.
func (h *Hex) Add(t testing.TB, p HexPackage) []byte {
	t.Helper()
	b, inner, outer := HexTarball(t, p)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.packages[p.Name] = append(h.packages[p.Name], &HexRelease{Version: p.Version, Inner: inner, Outer: outer, Requirements: p.Requirements, Published: time.Now().Add(-240 * time.Hour)})
	h.files["tarballs/"+p.Name+"-"+p.Version+".tar"] = b
	return b
}

// Release returns a release to change.
func (h *Hex) Release(name, version string) *HexRelease {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.packages[name] {
		if r.Version == version {
			return r
		}
	}
	return nil
}

// SetFile replaces what is served at path, a tarball's for one; nil
// removes the file.
func (h *Hex) SetFile(path string, b []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if b == nil {
		delete(h.files, path)
	} else {
		h.files[path] = b
	}
}

// SetRaw serves b at path, a registry resource's for one, in place of
// what the repository would; nil ends that.
func (h *Hex) SetRaw(path string, b []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if b == nil {
		delete(h.raw, path)
	} else {
		h.raw[path] = b
	}
}

// SetDown makes every request fail with 503.
func (h *Hex) SetDown(down bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.down = down
}

// Hits is the number of requests for path.
func (h *Hex) Hits(path string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hits[path]
}

// HexSigned wraps payload in a Signed message with key's signature and
// compresses it, as a repository serves a registry resource.
func HexSigned(t testing.TB, key *rsa.PrivateKey, payload []byte) []byte {
	t.Helper()
	sum := sha512.Sum512(payload)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA512, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return HexGzip(t, HexSignedWith(payload, sig))
}

// HexSignedWith is the Signed message of payload and sig, not compressed.
func HexSignedWith(payload, sig []byte) []byte {
	b := protowire.AppendTag(nil, 1, protowire.BytesType)
	b = protowire.AppendBytes(b, payload)
	b = protowire.AppendTag(b, 2, protowire.BytesType)
	return protowire.AppendBytes(b, sig)
}

// HexGzip compresses b.
func HexGzip(t testing.TB, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	_, _ = zw.Write(b)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func hexStr(b []byte, n protowire.Number, s string) []byte {
	return protowire.AppendString(protowire.AppendTag(b, n, protowire.BytesType), s)
}

func hexMsg(b []byte, n protowire.Number, m []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(b, n, protowire.BytesType), m)
}

// HexPackagePayload is the Package message of name's releases, stating
// repository.
func HexPackagePayload(name, repository string, releases []*HexRelease) []byte {
	var b []byte
	for _, r := range releases {
		m := hexStr(nil, 1, r.Version)
		m = hexMsg(m, 2, r.Inner)
		for _, d := range r.Requirements {
			dm := hexStr(nil, 1, d.Package)
			dm = hexStr(dm, 2, d.Requirement)
			if d.Optional {
				dm = protowire.AppendVarint(protowire.AppendTag(dm, 3, protowire.VarintType), 1)
			}
			if d.App != "" {
				dm = hexStr(dm, 4, d.App)
			}
			if d.Repository != "" {
				dm = hexStr(dm, 5, d.Repository)
			}
			m = hexMsg(m, 3, dm)
		}
		if r.Retired > 0 {
			rm := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), uint64(r.Retired-1)) //nolint:gosec // A test's small number.
			if r.RetiredMessage != "" {
				rm = hexStr(rm, 2, r.RetiredMessage)
			}
			m = hexMsg(m, 4, rm)
		}
		if r.Outer != nil {
			m = hexMsg(m, 5, r.Outer)
		}
		if !r.Published.IsZero() {
			ts := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), uint64(r.Published.Unix())) //nolint:gosec // After 1970.
			m = hexMsg(m, 7, ts)
		}
		b = hexMsg(b, 1, m)
	}
	b = hexStr(b, 2, name)
	return hexStr(b, 3, repository)
}

func (h *Hex) resource(path string) ([]byte, bool) {
	names := make([]string, 0, len(h.packages))
	for n := range h.packages {
		names = append(names, n)
	}
	sort.Strings(names)
	var payload []byte
	switch {
	case path == "names":
		for _, n := range names {
			payload = hexMsg(payload, 1, hexStr(nil, 1, n))
		}
		payload = hexStr(payload, 2, h.Repository)
	case path == "versions":
		for _, n := range names {
			m := hexStr(nil, 1, n)
			var retired []byte
			for i, r := range h.packages[n] {
				m = hexStr(m, 2, r.Version)
				if r.Retired > 0 {
					retired = protowire.AppendVarint(retired, uint64(i)) //nolint:gosec // An index.
				}
			}
			if retired != nil {
				m = hexMsg(m, 3, retired)
			}
			payload = hexMsg(payload, 1, m)
		}
		payload = hexStr(payload, 2, h.Repository)
	case strings.HasPrefix(path, "packages/"):
		name := strings.TrimPrefix(path, "packages/")
		if _, ok := h.packages[name]; !ok {
			return nil, false
		}
		payload = HexPackagePayload(name, h.Repository, h.packages[name])
	default:
		return nil, false
	}
	sum := sha512.Sum512(payload)
	sig, err := rsa.SignPKCS1v15(rand.Reader, h.key, crypto.SHA512, sum[:])
	if err != nil {
		return nil, false
	}
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	_, _ = zw.Write(HexSignedWith(payload, sig))
	_ = zw.Close()
	return out.Bytes(), true
}

func (h *Hex) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	h.mu.Lock()
	h.hits[path]++
	down := h.down
	body, ok := h.raw[path]
	if !ok {
		body, ok = h.files[path]
	}
	if !ok {
		body, ok = h.resource(path)
	}
	h.mu.Unlock()
	switch {
	case down:
		http.Error(w, "down", http.StatusServiceUnavailable)
	case path == "public_key":
		der, _ := x509.MarshalPKIXPublicKey(&h.key.PublicKey)
		_, _ = w.Write(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	case !ok:
		http.NotFound(w, r)
	default:
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(body)
	}
}
