package fakeupstream

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// Terraform is a fake registry of providers: the discovery document, the
// provider registry protocol below /v1/providers/, and the files it names
// below /files/, with their checksums signed by Key.
type Terraform struct {
	requestLog
	// URL is the registry's URL, without a trailing slash.
	URL string
	Key *testutil.PGPKey

	mu       sync.Mutex
	versions map[string][]string             // by provider, in order
	zips     map[string]map[string][]byte    // by provider@version, then file
	files    map[string][]byte               // by path, in place of what would be served
	edits    map[string]func(map[string]any) // of the answer at a path
	down     bool
}

// NewTerraform starts a fake registry.
func NewTerraform(t testing.TB) *Terraform {
	t.Helper()
	r := &Terraform{
		Key: testutil.NewPGPKey(t), versions: map[string][]string{}, zips: map[string]map[string][]byte{},
		files: map[string][]byte{}, edits: map[string]func(map[string]any){},
	}
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	r.URL = srv.URL
	return r
}

// TerraformZip returns the zip of a provider named typ. Its program does
// nothing, which `terraform init` does not mind.
func TerraformZip(t testing.TB, typ, version, note string) []byte {
	t.Helper()
	return zipOf(t, map[string]string{
		"terraform-provider-" + typ + "_v" + version: "#!/bin/sh\nexit 1\n# " + note + "\n", "LICENSE.txt": "MPL-2.0\n",
	})
}

// TerraformModule returns the .tar.gz or the .zip of a module with one
// output.
func TerraformModule(t testing.TB, kind, value string) []byte {
	t.Helper()
	files := map[string]string{"main.tf": fmt.Sprintf("output \"value\" {\n  value = %q\n}\n", value), "docs/README.md": "A module\n"}
	if kind == ".zip" {
		return zipOf(t, files)
	}
	m := map[string][]byte{}
	for n, s := range files {
		m[n] = []byte(s)
	}
	b, err := tarGz(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func zipOf(t testing.TB, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		h := &zip.FileHeader{Name: n, Method: zip.Deflate}
		h.SetMode(0o755)
		w, err := zw.CreateHeader(h)
		if err == nil {
			_, err = w.Write([]byte(files[n]))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TerraformFile is the name of a provider's zip for a platform
// "<os>_<arch>".
func TerraformFile(provider, version, platform string) string {
	_, typ, _ := strings.Cut(provider, "/")
	return "terraform-provider-" + typ + "_" + version + "_" + platform + ".zip"
}

// Add publishes a version of provider, "<namespace>/<type>", for platforms
// ("<os>_<arch>"), and returns their zips.
func (r *Terraform) Add(t testing.TB, provider, version string, platforms ...string) map[string][]byte {
	t.Helper()
	_, typ, _ := strings.Cut(provider, "/")
	out := map[string][]byte{}
	r.mu.Lock()
	defer r.mu.Unlock()
	key := provider + "@" + version
	if r.zips[key] == nil {
		r.zips[key] = map[string][]byte{}
		r.versions[provider] = append(r.versions[provider], version)
	}
	for _, p := range platforms {
		b := TerraformZip(t, typ, version, provider+" "+p)
		r.zips[key][TerraformFile(provider, version, p)] = b
		out[p] = b
	}
	return out
}

// SetFile serves b at path, which starts with '/'; nil undoes it.
func (r *Terraform) SetFile(path string, b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b == nil {
		delete(r.files, path)
		return
	}
	r.files[path] = b
}

// Edit changes the JSON answer at path, which starts with '/', before it is
// sent; nil undoes it.
func (r *Terraform) Edit(path string, edit func(map[string]any)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.edits[path] = edit
}

// SetDown makes every answer a 503, or no longer.
func (r *Terraform) SetDown(down bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.down = down
}

// DownloadPath is where the registry describes a provider's zip.
func (*Terraform) DownloadPath(provider, version, platform string) string {
	return "/v1/providers/" + provider + "/" + version + "/download/" + strings.Replace(platform, "_", "/", 1)
}

// SumsPath is where a version's list of checksums is; its signature has
// ".sig" added.
func (*Terraform) SumsPath(provider, version string) string {
	_, typ, _ := strings.Cut(provider, "/")
	return "/files/" + provider + "/" + version + "/terraform-provider-" + typ + "_" + version + "_SHA256SUMS"
}

func (r *Terraform) sums(key string) []byte {
	var b bytes.Buffer
	names := make([]string, 0)
	for n := range r.zips[key] {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		sum := sha256.Sum256(r.zips[key][n])
		fmt.Fprintf(&b, "%s  %s\n", hex.EncodeToString(sum[:]), n)
	}
	return b.Bytes()
}

// ServeHTTP implements http.Handler.
func (r *Terraform) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.add(req.URL.Path)
	r.mu.Lock()
	defer r.mu.Unlock()
	path := req.URL.Path
	if r.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if b, ok := r.files[path]; ok {
		_, _ = w.Write(b)
		return
	}
	if path == "/.well-known/terraform.json" {
		r.answer(w, path, map[string]any{"providers.v1": "/v1/providers/", "modules.v1": "/v1/modules/", "login.v1": map[string]any{"client": "x"}})
		return
	}
	seg := strings.Split(strings.TrimPrefix(path, "/"), "/")
	switch {
	case len(seg) == 5 && seg[0] == "v1" && seg[1] == "providers" && seg[4] == "versions":
		name := seg[2] + "/" + seg[3]
		if len(r.versions[name]) == 0 {
			break
		}
		vs := []any{}
		for _, v := range r.versions[name] {
			ps := []any{}
			for file := range r.zips[name+"@"+v] {
				goos, arch := platformOf(file)
				ps = append(ps, map[string]any{"os": goos, "arch": arch})
			}
			vs = append(vs, map[string]any{"version": v, "protocols": []string{"5.0"}, "platforms": ps})
		}
		r.answer(w, path, map[string]any{"id": name, "versions": vs, "warnings": nil})
		return
	case len(seg) == 8 && seg[0] == "v1" && seg[1] == "providers" && seg[5] == "download":
		name, v := seg[2]+"/"+seg[3], seg[4]
		file := TerraformFile(name, v, seg[6]+"_"+seg[7])
		b, ok := r.zips[name+"@"+v][file]
		if !ok {
			break
		}
		sum := sha256.Sum256(b)
		sums := r.URL + r.SumsPath(name, v)
		r.answer(w, path, map[string]any{
			"protocols": []string{"5.0"}, "os": seg[6], "arch": seg[7], "filename": file,
			"download_url": "/files/" + name + "/" + v + "/" + file, "shasum": hex.EncodeToString(sum[:]),
			"shasums_url": sums, "shasums_signature_url": sums + ".sig",
			"signing_keys": map[string]any{"gpg_public_keys": []any{map[string]any{
				"key_id": strings.ToUpper(hex.EncodeToString(r.Key.Fingerprint()[12:])), "ascii_armor": string(r.Key.ArmoredPublicKey(noFail{})),
			}}},
		})
		return
	case len(seg) == 5 && seg[0] == "files":
		key := seg[1] + "/" + seg[2] + "@" + seg[3]
		if b, ok := r.zips[key][seg[4]]; ok {
			_, _ = w.Write(b)
			return
		}
		switch sums := r.sums(key); {
		case len(sums) == 0:
		case strings.HasSuffix(seg[4], "_SHA256SUMS"):
			_, _ = w.Write(sums)
			return
		case strings.HasSuffix(seg[4], "_SHA256SUMS.sig"):
			_, _ = w.Write(r.Key.DetachSign(noFail{}, sums, false))
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`{"errors":["Not Found"]}`))
}

// noFail lets the server use the key outside a test's goroutine.
type noFail struct{ testing.TB }

func (noFail) Helper()           {}
func (noFail) Fatal(args ...any) { panic(fmt.Sprint(args...)) }

func platformOf(file string) (goos, arch string) {
	seg := strings.Split(strings.TrimSuffix(file, ".zip"), "_")
	return seg[len(seg)-2], seg[len(seg)-1]
}

func (r *Terraform) answer(w http.ResponseWriter, path string, doc map[string]any) {
	if edit := r.edits[path]; edit != nil {
		edit(doc)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(doc)
}
