package fakeupstream

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Cargo is a fake Cargo sparse registry: the index and the download
// location its config.json names, on one origin.
//
// It serves the index files recorded from index.crates.io under
// internal/format/cargo/testdata/upstream/index (cfg-if, itoa, Inflector,
// whose name has capitals, cfg_aliases, and anu, whose only version is
// yanked) with the recorded .crate files under .../crates, and synthetic
// crates a test adds. Its config.json "dl" has no markers, like crates.io's,
// so clients append "/{crate}/{version}/download".
type Cargo struct {
	requestLog
	// URL is the index's base URL, without a trailing slash.
	URL      string
	fixtures string

	mu       sync.Mutex
	crates   map[string]*cargoCrate // by lowercase name
	indexes  map[string][]byte      // raw index file overrides by lowercase name
	tampered map[string][]byte      // download overrides by "<name>/<version>"
	dl       string                 // config.json dl override
}

type cargoCrate struct {
	versions []cargoVersion
}

type cargoVersion struct {
	name, vers string
	deps       []CargoDep
	published  time.Time
	crate      []byte
}

// CargoDep is a normal dependency of a synthetic crate.
type CargoDep struct {
	// Name is the dependency's crate name.
	Name string
	// Req is its version requirement, such as "^1.0".
	Req string
}

// NewCargo starts a fake registry.
func NewCargo(t testing.TB) *Cargo {
	t.Helper()
	c := &Cargo{
		fixtures: filepath.Join(RepoRoot(t), "internal", "format", "cargo", "testdata", "upstream"),
		crates:   map[string]*cargoCrate{},
		indexes:  map[string][]byte{},
		tampered: map[string][]byte{},
	}
	srv := httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(srv.Close)
	c.URL = srv.URL
	return c
}

// Add publishes a synthetic library crate name at version, depending on
// deps, at published. Its .crate is a valid package (Cargo.toml and
// src/lib.rs under "<name>-<version>/"), so cargo can fetch and build it.
func (c *Cargo) Add(t testing.TB, name, version string, deps []CargoDep, published time.Time) {
	t.Helper()
	root := name + "-" + version + "/"
	var manifest strings.Builder
	fmt.Fprintf(&manifest, "[package]\nname = %q\nversion = %q\nedition = \"2021\"\n\n[lib]\npath = \"src/lib.rs\"\n\n[dependencies]\n", name, version)
	for _, d := range deps {
		fmt.Fprintf(&manifest, "%s = %q\n", d.Name, d.Req)
	}
	crate, err := tarGz(map[string][]byte{
		root + "Cargo.toml": []byte(manifest.String()),
		root + "src/lib.rs": fmt.Appendf(nil, "pub const NAME: &str = %q;\n", name+"@"+version),
	})
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k := strings.ToLower(name)
	cr := c.crates[k]
	if cr == nil {
		cr = &cargoCrate{}
		c.crates[k] = cr
	}
	cr.versions = append(cr.versions, cargoVersion{name: name, vers: version, deps: deps, published: published.UTC(), crate: crate})
}

// SetIndex replaces the index file of crate name with raw.
func (c *Cargo) SetIndex(name string, raw []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.indexes[strings.ToLower(name)] = raw
}

// SetDL replaces config.json's dl template.
func (c *Cargo) SetDL(tmpl string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dl = tmpl
}

// Tamper makes downloads of name at version answer b instead of the real
// file, while the index keeps the real checksum.
func (c *Cargo) Tamper(name, version string, b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tampered[name+"/"+version] = b
}

func (c *Cargo) serve(w http.ResponseWriter, req *http.Request) {
	c.add(req.URL.EscapedPath())
	p := strings.TrimPrefix(req.URL.Path, "/")
	if p == "config.json" {
		c.mu.Lock()
		dl := c.dl
		c.mu.Unlock()
		if dl == "" {
			dl = c.URL + "/crates"
		}
		b, _ := json.Marshal(map[string]string{"dl": dl, "api": c.URL})
		writeBody(w, "application/json", b)
		return
	}
	if rest, ok := strings.CutPrefix(p, "crates/"); ok {
		if b, ok := c.download(rest); ok {
			writeBody(w, "application/gzip", b)
			return
		}
		http.NotFound(w, req)
		return
	}
	if b, ok := c.index(p); ok {
		writeBody(w, "text/plain", b)
		return
	}
	http.NotFound(w, req)
}

// download answers "<crate>/<version>/download".
func (c *Cargo) download(rest string) ([]byte, bool) {
	parts := strings.Split(rest, "/")
	if len(parts) != 3 || parts[2] != "download" {
		return nil, false
	}
	name, vers := parts[0], parts[1]
	c.mu.Lock()
	if b, ok := c.tampered[name+"/"+vers]; ok {
		c.mu.Unlock()
		return b, true
	}
	if cr := c.crates[strings.ToLower(name)]; cr != nil {
		for _, v := range cr.versions {
			if v.name == name && v.vers == vers {
				c.mu.Unlock()
				return v.crate, true
			}
		}
	}
	c.mu.Unlock()
	if strings.ContainsAny(name+vers, `/\`) || strings.Contains(name+vers, "..") {
		return nil, false
	}
	return readFile(filepath.Join(c.fixtures, "crates", name+"-"+vers+".crate"))
}

// index answers an index path: an override, a synthetic crate, or a
// recorded file.
func (c *Cargo) index(p string) ([]byte, bool) {
	name := p[strings.LastIndexByte(p, '/')+1:]
	c.mu.Lock()
	if b, ok := c.indexes[name]; ok {
		c.mu.Unlock()
		return b, true
	}
	if cr := c.crates[name]; cr != nil {
		b := cargoIndex(cr)
		c.mu.Unlock()
		return b, true
	}
	c.mu.Unlock()
	if strings.Contains(p, "..") || p == "" {
		return nil, false
	}
	return readFile(filepath.Join(c.fixtures, "index", filepath.FromSlash(p)))
}

// cargoIndex renders a synthetic crate's index file in crates.io's line
// format.
func cargoIndex(cr *cargoCrate) []byte {
	type dep struct {
		Name            string   `json:"name"`
		Req             string   `json:"req"`
		Features        []string `json:"features"`
		Optional        bool     `json:"optional"`
		DefaultFeatures bool     `json:"default_features"`
		Target          *string  `json:"target"`
		Kind            string   `json:"kind"`
	}
	type line struct {
		Name     string              `json:"name"`
		Vers     string              `json:"vers"`
		Deps     []dep               `json:"deps"`
		Cksum    string              `json:"cksum"`
		Features map[string][]string `json:"features"`
		Yanked   bool                `json:"yanked"`
		Pubtime  string              `json:"pubtime"`
	}
	var out []byte
	for _, v := range cr.versions {
		sum := sha256.Sum256(v.crate)
		l := line{
			Name: v.name, Vers: v.vers, Deps: []dep{}, Cksum: hex.EncodeToString(sum[:]),
			Features: map[string][]string{}, Pubtime: v.published.Format(time.RFC3339),
		}
		for _, d := range v.deps {
			l.Deps = append(l.Deps, dep{Name: d.Name, Req: d.Req, Features: []string{}, DefaultFeatures: true, Kind: "normal"})
		}
		b, _ := json.Marshal(l)
		out = append(out, b...)
		out = append(out, '\n')
	}
	return out
}
