//go:build e2e

package e2e

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// The huggingface_hub the test installs, and the day after which nothing
// it depends on is taken: both older than the two weeks of ADR 0006.
const (
	hfHubVersion      = "2.5.0"
	hfHubExcludeNewer = "2026-12-10T00:00:00Z"
	// requireHFEnv, set to "1", fails the test where it would skip for
	// want of the client.
	requireHFEnv = "STOWHOUSE_REQUIRE_HF"
)

// huggingfaceConfig is a node with a proxy of a Hub, a hosted repository
// and a group of both. %[1]s is the Hub's URL, %[2]s and %[3]s the sha256
// of a token that may write and of one that may only read. The doubled
// verbs are boot's.
const huggingfaceConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: hf-up
    format: huggingface
    type: proxy
    upstream: {url: %[1]q}
    policy: [no-evil]
    huggingface: {refuse_files: ["**/*.bin", "**/*.pkl", "**/*.pt", "**/*.ckpt"]}
  - {name: hf-int, format: huggingface, type: hosted}
  - name: hf
    format: huggingface
    type: group
    group: {members: [hf-int, hf-up], writable_member: hf-int}
policy:
  rules:
    - name: no-evil
      type: package-list
      package_list: {deny: [{ecosystem: huggingface, packages: ["evil/**"], reason: not here}]}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[3]s, repositories: ["*"], scopes: [read]}
`

func hfSHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

var (
	hfVenvOnce sync.Once
	hfPython   string
	hfVenvErr  error
)

// hfClient returns the python of a venv with huggingface_hub, installed
// once for the test binary. Without uv, or without the package index, the
// test is skipped, or failed under requireHFEnv.
func hfClient(t *testing.T) string {
	t.Helper()
	missing := func(format string, args ...any) {
		t.Helper()
		if os.Getenv(requireHFEnv) == "1" || os.Getenv(testutil.RequireClientsEnv) == "1" {
			t.Fatalf(format, args...)
		}
		t.Skipf(format, args...)
	}
	uv, err := exec.LookPath("uv")
	if err != nil {
		missing("uv is not on PATH, so huggingface_hub cannot be installed")
	}
	hfVenvOnce.Do(func() {
		venv := filepath.Join(stowhouseBuildDir, "hf-venv")
		for _, args := range [][]string{
			{"venv", "--quiet", venv},
			{"pip", "install", "--quiet", "--python", filepath.Join(venv, "bin", "python"), "--exclude-newer", hfHubExcludeNewer, "huggingface_hub==" + hfHubVersion},
		} {
			cmd := exec.CommandContext(t.Context(), uv, args...) //nolint:gosec // Test runs the uv found on PATH.
			cmd.Env = append(os.Environ(), "UV_NO_PROGRESS=1")
			if out, err := cmd.CombinedOutput(); err != nil {
				hfVenvErr = fmt.Errorf("uv %s: %w\n%s", strings.Join(args, " "), err, out)
				return
			}
		}
		hfPython = filepath.Join(venv, "bin", "python")
	})
	if hfVenvErr != nil {
		missing("huggingface_hub could not be installed: %v", hfVenvErr)
	}
	return hfPython
}

// hfCLI runs huggingface_hub against a repository of a node, with a cache
// of its own.
type hfCLI struct {
	t      *testing.T
	python string
	home   string
	env    []string
}

func newHFCLI(t *testing.T, n *node, repo, token string) *hfCLI {
	t.Helper()
	home := t.TempDir()
	return &hfCLI{t: t, python: hfClient(t), home: home, env: append([]string{
		"HOME=" + home, "PATH=" + os.Getenv("PATH"), "TMPDIR=" + home,
		// What the client setup page says to set.
		"HF_ENDPOINT=" + n.url + "/repository/" + repo,
		"HF_TOKEN=" + token,
		"HF_HOME=" + filepath.Join(home, "hf"),
		"HF_HUB_DISABLE_TELEMETRY=1", "HF_HUB_DISABLE_PROGRESS_BARS=1", "PYTHONNOUSERSITE=1",
	}, testutil.LoaderEnv()...)}
}

// py runs a Python program that imports huggingface_hub and prints one
// JSON value, which it returns decoded into out.
func (c *hfCLI) py(out any, program string, args ...string) (string, error) {
	c.t.Helper()
	cmd := exec.CommandContext(c.t.Context(), c.python, append([]string{"-c", program}, args...)...) //nolint:gosec // Test runs the client under test.
	cmd.Dir, cmd.Env = c.home, c.env
	var stderr strings.Builder
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		return string(b) + stderr.String(), err
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			c.t.Fatalf("python printed %q: %v\n%s", b, err, stderr.String())
		}
	}
	return string(b) + stderr.String(), nil
}

func (c *hfCLI) must(out any, program string, args ...string) {
	c.t.Helper()
	if msg, err := c.py(out, program, args...); err != nil {
		c.t.Fatalf("python: %v\n%s\n%s", err, program, msg)
	}
}

// cacheDir is the client's cache of a repository: "models--acme--bert".
func (c *hfCLI) cacheDir(kind, repo string) string {
	return filepath.Join(c.home, "hf", "hub", kind+"s--"+strings.ReplaceAll(repo, "/", "--"))
}

const hfSnapshot = `
import json, sys
from huggingface_hub import snapshot_download
print(json.dumps(snapshot_download(sys.argv[1], repo_type=sys.argv[2], revision=sys.argv[3] if len(sys.argv) > 3 else None)))
`

const hfDownload = `
import json, sys
from huggingface_hub import hf_hub_download
print(json.dumps(hf_hub_download(sys.argv[1], sys.argv[2], repo_type=sys.argv[3])))
`

// hfError runs a download that must fail and prints the exception's class.
const hfError = `
import json, sys
from huggingface_hub import hf_hub_download
try:
    hf_hub_download(sys.argv[1], sys.argv[2])
except Exception as e:
    print(json.dumps(type(e).__name__ + ": " + str(e)))
else:
    print(json.dumps("downloaded"))
`

// TestExitHuggingFaceProxy downloads models and a dataset through a proxy
// with huggingface_hub, and checks the client's cache: the layout it would
// have from the Hub itself.
func TestExitHuggingFaceProxy(t *testing.T) {
	t.Parallel()
	hfClient(t)
	hub := fakeupstream.NewHuggingFace(t)
	old := time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)
	weights := []byte(strings.Repeat("safetensors ", 100_000))
	config := []byte(`{"model_type":"bert"}`)
	files := map[string]fakeupstream.HFFile{
		"README.md":               {Data: []byte("---\nlicense: mit\n---\n# bert\n")},
		"config.json":             {Data: config},
		"model.safetensors":       {Data: weights, LFS: true},
		"pytorch_model.bin":       {Data: []byte("\x80\x04pickle"), LFS: true},
		"onnx/model.onnx":         {Data: []byte("onnx"), LFS: true},
		"tokenizer/special+a.txt": {Data: []byte("tokens")},
	}
	commit := hub.Commit("models", "acme/bert", "main", old, "mit", files)
	hub.Commit("models", "evil/bert", "main", old, "mit", files)
	dataCommit := hub.Commit("datasets", "acme/reviews", "main", old, "apache-2.0", map[string]fakeupstream.HFFile{"data/train.parquet": {Data: []byte("PAR1 rows"), LFS: true}})

	_, writeSum := newToken(t)
	token, readSum := newToken(t)
	n := boot(t, fmt.Sprintf(huggingfaceConfig, hub.URL, writeSum, readSum), 60*time.Second)
	c := newHFCLI(t, n, "hf-up", token)

	var snapshot string
	c.must(&snapshot, hfSnapshot, "acme/bert", "model")
	cache := c.cacheDir("model", "acme/bert")
	if want := filepath.Join(cache, "snapshots", commit); snapshot != want {
		t.Fatalf("snapshot at %s, want %s", snapshot, want)
	}
	if ref, err := os.ReadFile(filepath.Join(cache, "refs", "main")); err != nil || string(ref) != commit {
		t.Errorf("refs/main = %q, %v; want %s", ref, err, commit)
	}
	// A file is a link into blobs/, named by the ETag: the SHA-256 of a
	// file in LFS, the git blob id of another.
	for name, blob := range map[string]string{
		"model.safetensors":       hfSHA256(weights),
		"config.json":             fakeupstream.GitBlobID(config),
		"onnx/model.onnx":         hfSHA256([]byte("onnx")),
		"tokenizer/special+a.txt": fakeupstream.GitBlobID([]byte("tokens")),
	} {
		link, err := filepath.EvalSymlinks(filepath.Join(snapshot, filepath.FromSlash(name)))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		want, _ := filepath.EvalSymlinks(filepath.Join(cache, "blobs", blob))
		if link != want {
			t.Errorf("%s links to %s, want blobs/%s", name, link, blob)
		}
		if got, err := os.ReadFile(link); err != nil || string(got) != string(files[name].Data) {
			t.Errorf("%s: %d bytes, %v; want %d", name, len(got), err, len(files[name].Data))
		}
	}
	// refuse_files kept the pickle out of the snapshot.
	if exists(filepath.Join(snapshot, "pytorch_model.bin")) {
		t.Error("the snapshot holds pytorch_model.bin, which refuse_files refuses")
	}
	var msg string
	c.must(&msg, hfError, "acme/bert", "pytorch_model.bin")
	if !strings.HasPrefix(msg, "GatedRepoError") || !strings.Contains(msg, "refuse_files") {
		t.Errorf("download of a refused file: %s", msg)
	}
	n.requireRefusal(t, "huggingface:acme/bert@"+commit, "huggingface:file", "pytorch_model.bin")
	c.must(&msg, hfError, "evil/bert", "config.json")
	if !strings.HasPrefix(msg, "GatedRepoError") || !strings.Contains(msg, "no-evil") {
		t.Errorf("download of a denied model: %s", msg)
	}
	c.must(&msg, hfError, "acme/none", "config.json")
	if !strings.HasPrefix(msg, "RepositoryNotFoundError") {
		t.Errorf("download from a missing model: %s", msg)
	}
	c.must(&msg, hfError, "acme/bert", "none.json")
	if !strings.HasPrefix(msg, "EntryNotFoundError") && !strings.HasPrefix(msg, "RemoteEntryNotFoundError") {
		t.Errorf("download of a missing file: %s", msg)
	}

	// A dataset, one file of it.
	var file string
	c.must(&file, hfDownload, "acme/reviews", "data/train.parquet", "dataset")
	if want := filepath.Join(c.cacheDir("dataset", "acme/reviews"), "snapshots", dataCommit, "data", "train.parquet"); file != want {
		t.Errorf("dataset file at %s, want %s", file, want)
	}
	if got, _ := os.ReadFile(file); string(got) != "PAR1 rows" {
		t.Errorf("dataset file = %q", got)
	}
	if !slices.ContainsFunc(n.audit(t), func(l auditLine) bool {
		return l.Action == "serve" && l.Coords == "huggingface:datasets/acme/reviews@"+dataCommit && l.Principal == "reader"
	}) {
		t.Error("audit log lacks the serve of the dataset's commit")
	}

	// A second client with an empty cache is served with the Hub gone.
	asked := len(hub.Requests())
	c2 := newHFCLI(t, n, "hf-up", token)
	c2.must(&snapshot, hfSnapshot, "acme/bert", "model", commit)
	if got, _ := os.ReadFile(filepath.Join(snapshot, "model.safetensors")); len(got) != len(weights) {
		t.Errorf("second client's weights: %d bytes", len(got))
	}
	for _, req := range hub.Requests()[asked:] {
		if strings.Contains(req, "/resolve/") {
			t.Errorf("a cached file was fetched again: %s", req)
		}
	}
}

// hfPut uploads body as the file at path of a revision, as the client setup
// page says to with curl.
func hfPut(t *testing.T, n *node, repo, path, token string, body []byte) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, n.url+"/repository/"+repo+"/"+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// TestExitHuggingFaceHostedAndGroup publishes a model to the hosted
// repository by PUT and downloads it with huggingface_hub through the
// group, where it comes before the public model of the same name.
func TestExitHuggingFaceHostedAndGroup(t *testing.T) {
	t.Parallel()
	hfClient(t)
	hub := fakeupstream.NewHuggingFace(t)
	old := time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)
	hub.Commit("models", "acme/bert", "main", old, "mit", map[string]fakeupstream.HFFile{
		"config.json": {Data: []byte("public")}, "extra.json": {Data: []byte("public only")}})
	pub := hub.Commit("models", "public/gpt", "main", old, "mit", map[string]fakeupstream.HFFile{"config.json": {Data: []byte("gpt")}})

	writer, writeSum := newToken(t)
	reader, readSum := newToken(t)
	n := boot(t, fmt.Sprintf(huggingfaceConfig, hub.URL, writeSum, readSum), 60*time.Second)

	weights := []byte(strings.Repeat("internal weights ", 50_000))
	files := map[string][]byte{
		"README.md":         []byte("---\nlicense: apache-2.0\n---\n# internal bert\n"),
		"config.json":       []byte("internal"),
		"model.safetensors": weights,
		"onnx/model.onnx":   []byte("onnx"),
	}
	for name, body := range files {
		if code := hfPut(t, n, "hf", "acme/bert/resolve/main/"+name, writer, body); code != http.StatusCreated {
			t.Fatalf("PUT %s = %d", name, code)
		}
	}
	if code := hfPut(t, n, "hf", "acme/bert/resolve/main/config.json", reader, []byte("x")); code != http.StatusForbidden {
		t.Errorf("PUT by a reader = %d", code)
	}
	if code := hfPut(t, n, "hf", "acme/bert/resolve/main/config.json", writer, []byte("x")); code != http.StatusConflict {
		t.Errorf("PUT of a file that exists = %d", code)
	}

	c := newHFCLI(t, n, "hf", reader)
	var snapshot string
	c.must(&snapshot, hfSnapshot, "acme/bert", "model")
	cache := c.cacheDir("model", "acme/bert")
	commit := filepath.Base(snapshot)
	if ref, err := os.ReadFile(filepath.Join(cache, "refs", "main")); err != nil || string(ref) != commit || len(commit) != 40 {
		t.Errorf("refs/main = %q, %v; the snapshot is %s", ref, err, commit)
	}
	for name, body := range files {
		got, err := os.ReadFile(filepath.Join(snapshot, filepath.FromSlash(name)))
		if err != nil || string(got) != string(body) {
			t.Errorf("%s: %d bytes, %v; want %d", name, len(got), err, len(body))
		}
		if !exists(filepath.Join(cache, "blobs", hfSHA256(body))) {
			t.Errorf("%s is not cached as blobs/<sha256>", name)
		}
	}
	// The public model of the same name never completes the internal one.
	if exists(filepath.Join(snapshot, "extra.json")) {
		t.Error("the snapshot holds a file of the public model of the same name")
	}
	var msg string
	c.must(&msg, hfError, "acme/bert", "extra.json")
	if !strings.Contains(msg, "EntryNotFoundError") {
		t.Errorf("download of a file only the public model has: %s", msg)
	}
	// A public model comes through the group from the proxy.
	var file string
	c.must(&file, hfDownload, "public/gpt", "config.json", "model")
	if want := filepath.Join(c.cacheDir("model", "public/gpt"), "snapshots", pub, "config.json"); file != want {
		t.Errorf("public file at %s, want %s", file, want)
	}
	// A new upload moves the revision: the client takes a new snapshot.
	if code := hfPut(t, n, "hf-int", "acme/bert/resolve/main/tokenizer.json", writer, []byte("{}")); code != http.StatusCreated {
		t.Fatalf("PUT tokenizer.json = %d", code)
	}
	var next string
	c.must(&next, hfSnapshot, "acme/bert", "model")
	if next == snapshot || !exists(filepath.Join(next, "tokenizer.json")) || !exists(filepath.Join(next, "model.safetensors")) {
		t.Errorf("snapshot after an upload at %s (before: %s)", next, snapshot)
	}
}
