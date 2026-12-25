package fakeupstream

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/sumdb/note"
)

// Go is a fake Go module proxy (the GOPROXY protocol) with its own
// checksum database, a separate server like sum.golang.org is.
//
// The proxy serves the responses recorded from proxy.golang.org under
// internal/format/goproxy/testdata/upstream (github.com/BurntSushi/toml,
// whose path needs case-encoding, and a golang.org/x/xerrors
// pseudo-version), and synthetic modules a test adds. The checksum
// database is golang.org/x/mod/sumdb's own server over an in-memory log
// signed with a key generated per fake; it records the hashes of the
// proxy's genuine content, so a test that tampers with what the proxy
// serves (Tamper) gets content that fails verification.
type Go struct {
	requestLog
	// URL is the proxy's base URL, without a trailing slash.
	URL string
	// SumDBURL is the checksum database's base URL.
	SumDBURL string
	// SumDBName and SumDBKey are the database's name and verifier key (the
	// GOSUMDB value, "<name>+<hash>+<key>").
	SumDBName, SumDBKey string

	fixtures string

	mu       sync.Mutex
	mods     map[string]*goModule
	lists    map[string][]string // list overrides by module path
	tampered map[string][]byte   // by "<path>@<version><ext>"
	down     bool
}

// SetDown makes every answer of the proxy a 503, or no longer.
func (g *Go) SetDown(down bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.down = down
}

type goModule struct {
	versions map[string]goVersion
	order    []string
}

type goVersion struct {
	info, mod, zip []byte
}

// NewGo starts a fake proxy and checksum database.
func NewGo(t testing.TB) *Go {
	t.Helper()
	const name = "sum.stowhouse.test"
	skey, vkey, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		t.Fatal(err)
	}
	g := &Go{
		SumDBName: name,
		SumDBKey:  vkey,
		fixtures:  filepath.Join(RepoRoot(t), "internal", "format", "goproxy", "testdata", "upstream"),
		mods:      map[string]*goModule{},
		lists:     map[string][]string{},
		tampered:  map[string][]byte{},
	}
	proxy := httptest.NewServer(http.HandlerFunc(g.serve))
	t.Cleanup(proxy.Close)
	g.URL = proxy.URL
	db := httptest.NewServer(sumdb.NewServer(sumdb.NewTestServer(skey, g.gosum)))
	t.Cleanup(db.Close)
	g.SumDBURL = db.URL
	return g
}

// Add publishes a synthetic version of module mod at published, with the
// given files (paths relative to the module root). Without a "go.mod" in
// files, one declaring the module is added. Versions are listed in the
// order added, pseudo-versions excepted, and the last one added is
// @latest.
func (g *Go) Add(t testing.TB, mod, version string, files map[string]string, published time.Time) {
	t.Helper()
	if err := module.Check(mod, version); err != nil {
		t.Fatal(err)
	}
	gomod, ok := files["go.mod"]
	if !ok {
		gomod = "module " + mod + "\n"
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(files)+1)
	for n := range files {
		names = append(names, n)
	}
	if !ok {
		names = append(names, "go.mod")
	}
	for _, n := range names {
		body, ok := files[n]
		if !ok {
			body = gomod
		}
		w, err := zw.Create(mod + "@" + version + "/" + n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := json.Marshal(map[string]any{"Version": version, "Time": published.UTC()})
	if err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	m := g.mods[mod]
	if m == nil {
		m = &goModule{versions: map[string]goVersion{}}
		g.mods[mod] = m
	}
	if _, dup := m.versions[version]; !dup {
		m.order = append(m.order, version)
	}
	m.versions[version] = goVersion{info: info, mod: []byte(gomod), zip: buf.Bytes()}
}

// SetList makes the proxy list exactly versions for mod (a recorded or
// synthetic module), whatever it has.
func (g *Go) SetList(mod string, versions ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.lists[mod] = versions
}

// Tamper makes the proxy serve body for mod at version with ext (".zip",
// ".mod" or ".info") instead of the genuine content. The checksum
// database keeps the genuine hashes.
func (g *Go) Tamper(mod, version, ext string, body []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tampered[mod+"@"+version+ext] = body
}

func (g *Go) serve(w http.ResponseWriter, req *http.Request) {
	g.add(req.URL.EscapedPath())
	g.mu.Lock()
	down := g.down
	g.mu.Unlock()
	if down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	p := req.URL.EscapedPath()
	var esc, file string
	if e, ok := strings.CutSuffix(p, "/@latest"); ok {
		esc, file = e, "@latest"
	} else if i := strings.LastIndex(p, "/@v/"); i > 0 {
		esc, file = p[:i], p[i+len("/@v/"):]
	} else {
		http.NotFound(w, req)
		return
	}
	mod, err := module.UnescapePath(strings.TrimPrefix(esc, "/"))
	if err != nil {
		http.NotFound(w, req)
		return
	}
	body, ok := g.answer(mod, strings.TrimPrefix(esc, "/"), file)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	switch {
	case strings.HasSuffix(file, ".zip"):
		w.Header().Set("Content-Type", "application/zip")
	case strings.HasSuffix(file, ".info"), file == "@latest":
		w.Header().Set("Content-Type", "application/json")
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	_, _ = w.Write(body) //nolint:gosec // Test fixture server; the bytes are fixtures.
}

// answer returns the body for file ("list", "@latest" or
// "<escaped version>.<ext>") of module mod.
func (g *Go) answer(mod, esc, file string) ([]byte, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if file == "list" {
		if l, ok := g.lists[mod]; ok {
			return []byte(strings.Join(l, "\n") + "\n"), true
		}
	}
	if file != "list" && file != "@latest" {
		ext := path.Ext(file)
		ver, err := module.UnescapeVersion(strings.TrimSuffix(file, ext))
		if err != nil {
			return nil, false
		}
		if b, ok := g.tampered[mod+"@"+ver+ext]; ok {
			return b, true
		}
	}
	if m := g.mods[mod]; m != nil {
		return m.answer(file)
	}
	b, ok := readFile(filepath.Join(g.fixtures, filepath.FromSlash(esc), filepath.FromSlash(fileDir(file))))
	return b, ok
}

// fileDir maps a protocol file to its recorded path below the module.
func fileDir(file string) string {
	if file == "@latest" {
		return "@latest"
	}
	return "@v/" + path.Base(file)
}

func (m *goModule) answer(file string) ([]byte, bool) {
	switch file {
	case "list":
		var b strings.Builder
		for _, v := range m.order {
			if !module.IsPseudoVersion(v) {
				b.WriteString(v + "\n")
			}
		}
		return []byte(b.String()), true
	case "@latest":
		if len(m.order) == 0 {
			return nil, false
		}
		return m.versions[m.order[len(m.order)-1]].info, true
	}
	ext := path.Ext(file)
	ver, err := module.UnescapeVersion(strings.TrimSuffix(file, ext))
	if err != nil {
		return nil, false
	}
	v, ok := m.versions[ver]
	if !ok {
		return nil, false
	}
	switch ext {
	case ".info":
		return v.info, true
	case ".mod":
		return v.mod, true
	case ".zip":
		return v.zip, true
	}
	return nil, false
}

// genuine returns the untampered .mod and .zip of mod at version.
func (g *Go) genuine(mod, version string) (gomod, zipData []byte, ok bool) {
	esc, err := module.EscapePath(mod)
	if err != nil {
		return nil, nil, false
	}
	ev, err := module.EscapeVersion(version)
	if err != nil {
		return nil, nil, false
	}
	g.mu.Lock()
	m := g.mods[mod]
	var v goVersion
	if m != nil {
		v, ok = m.versions[version]
	}
	g.mu.Unlock()
	if m != nil {
		return v.mod, v.zip, ok
	}
	dir := filepath.Join(g.fixtures, filepath.FromSlash(esc), "@v")
	gomod, ok1 := readFile(filepath.Join(dir, ev+".mod"))
	zipData, ok2 := readFile(filepath.Join(dir, ev+".zip"))
	return gomod, zipData, ok1 && ok2
}

// gosum is the checksum database's record source: the go.sum lines of the
// genuine content, or os.ErrNotExist (a 404) for a version the proxy
// cannot serve whole.
func (g *Go) gosum(mod, version string) ([]byte, error) {
	gomod, zipData, ok := g.genuine(mod, version)
	if !ok {
		return nil, os.ErrNotExist
	}
	zh, err := ZipHash(zipData)
	if err != nil {
		return nil, err
	}
	mh, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(gomod)), nil
	})
	if err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, "%s %s %s\n%s %s/go.mod %s\n", mod, version, zh, mod, version, mh), nil
}

// ZipHash returns the "h1:" dirhash of a module zip, as go.sum records it.
func ZipHash(data []byte) (string, error) {
	f, err := os.CreateTemp("", "fakeupstream-*.zip")
	if err != nil {
		return "", err
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()
	if _, err := f.Write(data); err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return dirhash.HashZip(f.Name(), dirhash.Hash1)
}
