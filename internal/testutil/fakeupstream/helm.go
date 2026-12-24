package fakeupstream

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Helm is a fake Helm chart repository: an index.yaml in the layout
// `helm repo index` writes, and the archives it names below charts/.
type Helm struct {
	requestLog
	// URL is the repository's base URL, without a trailing slash.
	URL string

	mu      sync.Mutex
	entries []HelmEntry
	index   []byte            // raw index override
	files   map[string][]byte // by path below URL
}

// HelmEntry is one version of a chart in the index.
type HelmEntry struct {
	Name, Version string
	// URL replaces the entry's relative URL.
	URL string
	// Digest replaces the archive's SHA-256; "-" states none.
	Digest string
	// Extra is further YAML of the entry, each line indented by four
	// spaces.
	Extra string
}

// NewHelm starts a fake chart repository.
func NewHelm(t testing.TB) *Helm {
	t.Helper()
	h := &Helm{files: map[string][]byte{}}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	h.URL = srv.URL
	return h
}

// HelmChart returns the archive of a chart with one template, a ConfigMap,
// and extra lines in its Chart.yaml.
func HelmChart(t testing.TB, name, version, extra string) []byte {
	t.Helper()
	b, err := tarGz(map[string][]byte{
		name + "/Chart.yaml": fmt.Appendf(nil, "apiVersion: v2\nname: %s\nversion: %s\ndescription: The %s chart\n%s", name, version, name, extra),
		name + "/templates/configmap.yaml": []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\n" +
			"data:\n  chart: {{ .Chart.Name }}-{{ .Chart.Version }}\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Add publishes a chart as e says and returns its archive.
func (h *Helm) Add(t testing.TB, e HelmEntry) []byte {
	t.Helper()
	b := HelmChart(t, e.Name, e.Version, "")
	h.mu.Lock()
	defer h.mu.Unlock()
	file := e.Name + "-" + e.Version + ".tgz"
	h.files["/charts/"+file] = b
	if e.URL == "" {
		e.URL = "charts/" + file
	}
	if e.Digest == "" {
		sum := sha256.Sum256(b)
		e.Digest = hex.EncodeToString(sum[:])
	}
	h.entries = append(h.entries, e)
	return b
}

// SetFile serves b at path, which starts with '/'.
func (h *Helm) SetFile(path string, b []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.files[path] = b
}

// SetIndex replaces index.yaml.
func (h *Helm) SetIndex(b []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.index = b
}

// Index returns the index.yaml served.
func (h *Helm) Index() []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.index != nil {
		return h.index
	}
	byName := map[string][]HelmEntry{}
	var names []string
	for _, e := range h.entries {
		if byName[e.Name] == nil {
			names = append(names, e.Name)
		}
		byName[e.Name] = append(byName[e.Name], e)
	}
	var b strings.Builder
	b.WriteString("apiVersion: v1\nentries:\n")
	for _, n := range names {
		b.WriteString("  " + n + ":\n")
		for _, e := range byName[n] {
			b.WriteString("  - apiVersion: v2\n    created: \"2016-10-06T16:23:20.499814565-06:00\"\n    description: The " + n + " chart\n")
			if e.Digest != "-" {
				b.WriteString("    digest: " + e.Digest + "\n")
			}
			b.WriteString(e.Extra + "    name: " + e.Name + "\n    urls:\n    - " + e.URL + "\n    version: " + e.Version + "\n")
		}
	}
	b.WriteString("generated: \"2016-10-06T16:23:20.499029981-06:00\"\n")
	return []byte(b.String())
}

// ServeHTTP implements http.Handler.
func (h *Helm) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.add(r.URL.Path)
	if r.URL.Path == "/index.yaml" {
		_, _ = w.Write(h.Index())
		return
	}
	h.mu.Lock()
	b, ok := h.files[r.URL.Path]
	h.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write(b)
}
