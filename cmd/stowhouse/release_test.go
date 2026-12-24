package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/builds"
	"github.com/stowhouse/stowhouse/internal/bundle"
)

const releaseManifestJSON = `{"kind":"stowhouse.release","schema_version":1,"installation_id":"i","name":"acme/app","version":"1.0","created_at":"2026-12-24T10:00:00Z","created_by":"ci","entries":[` +
	`{"repository":"npm","format":"npm","package":"@acme/lib","version":"1.0.0","files":[{"path":"lib.tgz","sha256":"abc","size":3}]}]}` + "\n"

// TestReleaseCommands: what the commands send, print and exit with, and that a
// manifest is verified offline.
func TestReleaseCommands(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := bundle.SignDetached(builds.SignContext, []byte(releaseManifestJSON), []ed25519.PrivateKey{key})
	if err != nil {
		t.Fatal(err)
	}
	var sent string
	const one = "/api/v1/releases/acme%2Fapp/1.0"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sent = string(b)
		switch r.Method + " " + r.URL.EscapedPath() {
		case "PUT " + one:
			w.WriteHeader(http.StatusCreated)
			fallthrough
		case "GET " + one:
			fmt.Fprint(w, `{"name":"acme/app","version":"1.0","created_at":"2026-12-24T10:00:00Z","created_by":"ci","signed":true,"entries":[{"repository":"npm","format":"npm","package":"@acme/lib","version":"1.0.0","state":"present"},`+
				`{"repository":"files","format":"generic","path":"a.txt","state":"gone"}],"promotions":[{"id":1,"promoted_at":"2026-12-24T11:00:00Z","versions":[{"from":"npm","to":"prod","package":"@acme/lib"}]}]}`)
		case "GET /api/v1/releases":
			fmt.Fprint(w, `{"releases":[{"name":"acme/app","version":"1.0","created_at":"2026-12-24T10:00:00Z","entries":[{"repository":"npm"}],"hidden_entries":2}]}`)
		case "GET " + one + "/manifest":
			fmt.Fprint(w, releaseManifestJSON)
		case "GET " + one + "/signature":
			_, _ = w.Write(sig)
		case "POST " + one + "/promotions":
			if strings.Contains(sent, "gated") {
				w.WriteHeader(http.StatusUnprocessableEntity)
				fmt.Fprint(w, `{"error":"nothing was promoted: versions says what stands in the way","code":"refused","versions":[{"from":"npm","to":"gated","package":"@acme/lib","version":"1.0.0","status":"failed","error":"refused by week"}]}`)
				return
			}
			fmt.Fprint(w, `{"id":1,"versions":[{"from":"npm","to":"prod","package":"@acme/lib","version":"1.0.0","status":"promoted"},{"from":"files","to":"files-prod","package":"a.txt","version":"","status":"unchanged"}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"no such release"}`)
		}
	}))
	defer srv.Close()
	t.Setenv("STOWHOUSE_URL", srv.URL)
	t.Setenv("STOWHOUSE_TOKEN", "stw_x")
	dir := t.TempDir()
	run := func(want int, args ...string) (stdout, stderr string) {
		t.Helper()
		code, stdout, stderr := runCLI(t, "", append([]string{"release"}, args...)...)
		if code != want {
			t.Errorf("release %v = %d, want %d\n%s%s", args, code, want, stdout, stderr)
		}
		return stdout, stderr
	}
	out, _ := run(0, "create", "-file", "files/dir/a.txt", "acme/app", "1.0", "npm/@acme/lib@1.0.0", "images/team/app@sha256:ab")
	var doc struct{ Entries []map[string]string }
	if err := json.Unmarshal([]byte(sent), &doc); err != nil || len(doc.Entries) != 3 || doc.Entries[0]["package"] != "@acme/lib" || doc.Entries[1]["version"] != "sha256:ab" ||
		doc.Entries[1]["package"] != "team/app" || doc.Entries[2]["path"] != "dir/a.txt" {
		t.Errorf("sent %s, %v", sent, err)
	}
	if !strings.Contains(out, "signed") || !strings.Contains(out, "gone     files/a.txt") || !strings.Contains(out, "to prod") {
		t.Errorf("create printed %s", out)
	}
	if out, _ := run(0, "ls", "acme/app"); !strings.Contains(out, "3 versions") {
		t.Errorf("ls printed %s", out)
	}
	if out, _ := run(0, "promote", "acme/app", "1.0", "npm=prod", "files=files-prod"); !strings.Contains(out, "promoted npm/@acme/lib@1.0.0 to prod") || !strings.Contains(out, "unchanged files/a.txt to files-prod") {
		t.Errorf("promote printed %s", out)
	}
	if out, stderr := run(1, "promote", "acme/app", "1.0", "npm=gated"); out != "" || !strings.Contains(stderr, "refused by week") || !strings.Contains(stderr, "nothing was promoted") {
		t.Errorf("a refused promotion printed %s%s", out, stderr)
	}
	if out, _ := run(1, "promote", "-json", "acme/app", "1.0", "npm=gated"); !strings.Contains(out, `"error": "`) && !strings.Contains(out, `"error":"`) {
		t.Errorf("a refused promotion printed %s", out)
	}
	if _, stderr := run(1, "show", "acme/app", "9"); !strings.Contains(stderr, "no such release") {
		t.Errorf("show printed %s", stderr)
	}

	run(0, "manifest", "-out", dir, "acme/app", "1.0")
	manifest := filepath.Join(dir, "release.json")
	if b, err := os.ReadFile(manifest); err != nil || string(b) != releaseManifestJSON { //nolint:gosec // Of the test.
		t.Fatalf("saved %q, %v", b, err)
	}
	srv.Close() // Nothing below asks it.
	trusted := filepath.Join(dir, "release.pub")
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trusted, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, _ := run(0, "verify", "-trusted-key", trusted, manifest); !strings.Contains(out, "acme/app 1.0") || !strings.Contains(out, "npm/@acme/lib@1.0.0") || !strings.Contains(out, bundle.KeyID(pub)) {
		t.Errorf("verify printed %s", out)
	}
	if err := os.WriteFile(manifest, []byte(strings.Replace(releaseManifestJSON, "abc", "abd", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	run(1, "verify", "-trusted-key", trusted, manifest)
	for _, args := range [][]string{{}, {"nope"}, {"create", "a", "1"}, {"create", "a", "1", "npm"}, {"create", "a", "1", "npm/lib"}, {"create", "-file", "x", "a", "1"}, {"promote", "a", "1", "npm"}, {"verify", manifest}, {"show", "a"}} {
		run(2, args...)
	}
}
