package huggingface

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const proxyRepo = `  - name: hf
    format: huggingface
    type: proxy
    upstream: {url: "` + hubBase + `", artifact_hosts: [cdn.example], metadata_ttl: 1h}
`

var (
	weights = []byte(strings.Repeat("safetensors ", 1000))
	pickle  = []byte("\x80\x04pickled weights")
)

func bertFiles() map[string]fakeupstream.HFFile {
	return map[string]fakeupstream.HFFile{
		"README.md":            {Data: []byte("---\nlicense: mit\n---\n# bert\n")},
		"config.json":          {Data: []byte(`{"model_type":"bert"}`)},
		"model.safetensors":    {Data: weights, LFS: true},
		"pytorch_model.bin":    {Data: pickle, LFS: true},
		"onnx/model+v1 a.onnx": {Data: []byte("onnx")},
	}
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func siblingNames(t *testing.T, body []byte) []string {
	t.Helper()
	var doc struct {
		SHA      string
		Siblings []sibling
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("%v in %.300q", err, body)
	}
	var names []string
	for _, s := range doc.Siblings {
		names = append(names, s.RFilename)
	}
	return names
}

// TestProxyServesARepository walks what huggingface_hub asks of a model:
// its description, its tree, the metadata of a file and the file.
func TestProxyServesARepository(t *testing.T) {
	e := newEnv(t, proxyRepo)
	commit := e.hub.Commit("models", "acme/bert", "main", old, "mit", bertFiles())

	rec := e.get("hf", "api/models/acme/bert")
	if got := siblingNames(t, rec.Body.Bytes()); len(got) != 5 || got[0] != "README.md" {
		t.Errorf("siblings = %v", got)
	}
	if !strings.Contains(rec.Body.String(), `"sha":"`+commit+`"`) || !strings.Contains(rec.Body.String(), `"downloads":7`) {
		t.Errorf("description lacks the commit or the Hub's other members: %s", rec.Body)
	}
	e.get("hf", "api/models/acme/bert/revision/main")
	e.get("hf", "api/models/acme/bert/revision/"+commit)

	var entries []treeEntry
	rec = e.get("hf", "api/models/acme/bert/tree/"+commit+"?recursive=true")
	if err := json.Unmarshal(rec.Body.Bytes(), &entries); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, en := range entries {
		paths = append(paths, en.Type+":"+en.Path)
		if en.Path == "model.safetensors" && (en.LFS == nil || en.LFS.OID != sha(weights) || en.Size != int64(len(weights))) {
			t.Errorf("tree entry of the weights = %+v", en)
		}
		if en.Path == "config.json" && en.OID != fakeupstream.GitBlobID([]byte(`{"model_type":"bert"}`)) {
			t.Errorf("tree entry of config.json has oid %s", en.OID)
		}
	}
	if want := []string{"file:README.md", "file:config.json", "file:model.safetensors", "directory:onnx", "file:onnx/model+v1 a.onnx", "file:pytorch_model.bin"}; !slices.Equal(paths, want) {
		t.Errorf("recursive tree = %v, want %v", paths, want)
	}
	rec = e.get("hf", "api/models/acme/bert/tree/main")
	if strings.Contains(rec.Body.String(), "a.onnx") || !strings.Contains(rec.Body.String(), `"type":"directory"`) {
		t.Errorf("flat tree = %s", rec.Body)
	}
	e.get("hf", "api/models/acme/bert/tree/main/onnx")
	if rec := e.want(http.StatusNotFound, "", http.MethodGet, "hf", "api/models/acme/bert/tree/main/none"); rec.Header().Get("X-Error-Code") != "EntryNotFound" {
		t.Errorf("code = %q", rec.Header().Get("X-Error-Code"))
	}

	// A HEAD is answered from the description: no request for the file.
	before := len(e.hub.Requests())
	rec = e.want(http.StatusOK, "", http.MethodHead, "hf", "acme/bert/resolve/main/model.safetensors")
	hdr := rec.Header()
	if hdr.Get("X-Repo-Commit") != commit || hdr.Get("ETag") != `"`+sha(weights)+`"` || hdr.Get("X-Linked-Etag") != `"`+sha(weights)+`"` ||
		hdr.Get("X-Linked-Size") != "12000" || hdr.Get("Content-Length") != "12000" || hdr.Get("Location") != "" {
		t.Errorf("HEAD headers = %v", hdr)
	}
	if n := len(e.hub.Requests()); n != before {
		t.Errorf("a HEAD asked upstream: %v", e.hub.Requests()[before:])
	}
	rec = e.want(http.StatusOK, "", http.MethodHead, "hf", "acme/bert/resolve/"+commit+"/config.json")
	if got, want := rec.Header().Get("ETag"), `"`+fakeupstream.GitBlobID([]byte(`{"model_type":"bert"}`))+`"`; got != want || rec.Header().Get("X-Linked-Etag") != "" {
		t.Errorf("ETag of a file outside LFS = %s, want its git blob id %s", got, want)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Errorf("Cache-Control of a file by commit = %q", cc)
	}

	// The file comes through the CDN redirect and is cached under the commit.
	rec = e.get("hf", "acme/bert/resolve/main/model.safetensors")
	if rec.Body.String() != string(weights) || rec.Header().Get("X-Repo-Commit") != commit || rec.Header().Get("ETag") != `"`+sha(weights)+`"` {
		t.Errorf("GET of the weights: %d bytes, headers %v", rec.Body.Len(), rec.Header())
	}
	before = len(e.hub.Requests())
	rec = e.get("hf", "acme/bert/resolve/"+commit+"/model.safetensors")
	if rec.Body.Len() != len(weights) || len(e.hub.Requests()) != before {
		t.Errorf("second GET: %d bytes, upstream asked %v", rec.Body.Len(), e.hub.Requests()[before:])
	}
	if rec := e.get("hf", "acme/bert/resolve/main/onnx/model%2Bv1%20a.onnx"); rec.Body.String() != "onnx" {
		t.Errorf("file in a directory = %q", rec.Body)
	}
	if !strings.Contains(e.audit.String(), `"huggingface:acme/bert@`+commit+`"`) {
		t.Errorf("audit lacks the serve of the commit: %s", e.audit.String())
	}
}

// TestProxyRanges covers the resumed download of a large file.
func TestProxyRanges(t *testing.T) {
	e := newEnv(t, proxyRepo)
	e.hub.Commit("models", "acme/bert", "main", old, "mit", bertFiles())
	etag := `"` + sha(weights) + `"`
	rec := e.want(http.StatusPartialContent, "", http.MethodGet, "hf", "acme/bert/resolve/main/model.safetensors", "Range", "bytes=11990-")
	if rec.Body.String() != string(weights[11990:]) || rec.Header().Get("Content-Range") != "bytes 11990-11999/12000" || rec.Header().Get("ETag") != etag {
		t.Errorf("range = %q, headers %v", rec.Body, rec.Header())
	}
	rec = e.want(http.StatusPartialContent, "", http.MethodGet, "hf", "acme/bert/resolve/main/model.safetensors", "Range", "bytes=0-3", "If-Range", etag)
	if rec.Body.String() != "safe" {
		t.Errorf("range with If-Range = %q", rec.Body)
	}
	if rec := e.get("hf", "acme/bert/resolve/main/model.safetensors", "Range", "bytes=0-3", "If-Range", `"other"`); rec.Body.Len() != len(weights) {
		t.Errorf("a range under a stale If-Range sent %d bytes, want the whole file", rec.Body.Len())
	}
	rec = e.want(http.StatusRequestedRangeNotSatisfiable, "", http.MethodGet, "hf", "acme/bert/resolve/main/model.safetensors", "Range", "bytes=12000-")
	if rec.Header().Get("Content-Range") != "bytes */12000" {
		t.Errorf("Content-Range of a 416 = %q", rec.Header().Get("Content-Range"))
	}
}

// TestProxyRevisions shows that a branch is resolved again after the
// metadata TTL, while a commit's content stays.
func TestProxyRevisions(t *testing.T) {
	e := newEnv(t, proxyRepo)
	first := e.hub.Commit("models", "acme/bert", "main", old, "mit", map[string]fakeupstream.HFFile{"config.json": {Data: []byte("one")}})
	if rec := e.get("hf", "acme/bert/resolve/main/config.json"); rec.Body.String() != "one" || rec.Header().Get("X-Repo-Commit") != first {
		t.Fatalf("first = %q at %s", rec.Body, rec.Header().Get("X-Repo-Commit"))
	}
	second := e.hub.Commit("models", "acme/bert", "main", old, "mit", map[string]fakeupstream.HFFile{"config.json": {Data: []byte("two")}})
	if rec := e.get("hf", "acme/bert/resolve/main/config.json"); rec.Header().Get("X-Repo-Commit") != first {
		t.Errorf("within the TTL main moved to %s", rec.Header().Get("X-Repo-Commit"))
	}
	e.now = e.now.Add(2 * 60 * 60 * 1e9)
	if rec := e.get("hf", "acme/bert/resolve/main/config.json"); rec.Body.String() != "two" || rec.Header().Get("X-Repo-Commit") != second {
		t.Errorf("after the TTL main = %q at %s, want %s", rec.Body, rec.Header().Get("X-Repo-Commit"), second)
	}
	// The Hub gone, the old commit and the branch are still served.
	e.web.down = true
	e.now = e.now.Add(2 * 60 * 60 * 1e9)
	if rec := e.get("hf", "acme/bert/resolve/"+first+"/config.json"); rec.Body.String() != "one" {
		t.Errorf("first commit with the Hub down = %q", rec.Body)
	}
	if rec := e.get("hf", "acme/bert/resolve/main/config.json"); rec.Body.String() != "two" {
		t.Errorf("stale main with the Hub down = %q", rec.Body)
	}
	e.want(http.StatusServiceUnavailable, "", http.MethodGet, "hf", "api/models/acme/other")
}

// TestProxyNotFound covers the error codes huggingface_hub reads.
func TestProxyNotFound(t *testing.T) {
	e := newEnv(t, proxyRepo)
	e.hub.Commit("models", "acme/bert", "main", old, "mit", bertFiles())
	for _, tt := range []struct {
		path, code string
		status     int
	}{
		{"api/models/acme/none", codeRepo, 404},
		{"acme/none/resolve/main/config.json", codeRepo, 404},
		{"api/models/acme/bert/revision/v9", codeRevision, 404},
		{"acme/bert/resolve/v9/config.json", codeRevision, 404},
		{"acme/bert/resolve/main/none.json", codeEntry, 404},
		{"acme/bert/resolve/main/../../x", "", 404},
		{"spaces/acme/app/resolve/main/app.py", "", 404},
		{"api/whoami-v2", "", 404},
		{"acme/bert/resolve/main/a%00b", "", 404},
	} {
		rec := e.do(http.MethodGet, "hf", tt.path, tokReader, nil)
		if rec.Code != tt.status || rec.Header().Get("X-Error-Code") != tt.code {
			t.Errorf("GET %s = %d %q, want %d %q (%s)", tt.path, rec.Code, rec.Header().Get("X-Error-Code"), tt.status, tt.code, rec.Body)
		}
	}
	if rec := e.do(http.MethodPost, "hf", "api/models/acme/bert/commit/main", tokWriter, []byte("{}")); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST to a proxy = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "hf", "api/models/acme/bert", "", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous read = %d", rec.Code)
	}
}

// TestProxyDatasets reads a dataset, whose paths differ from a model's.
func TestProxyDatasets(t *testing.T) {
	e := newEnv(t, proxyRepo)
	commit := e.hub.Commit("datasets", "acme/reviews", "main", old, "apache-2.0", map[string]fakeupstream.HFFile{"data/train.parquet": {Data: []byte("PAR1"), LFS: true}})
	e.hub.Commit("models", "gpt2", "main", old, "mit", map[string]fakeupstream.HFFile{"config.json": {Data: []byte("{}")}})
	e.get("hf", "api/datasets/acme/reviews/revision/main")
	if rec := e.get("hf", "datasets/acme/reviews/resolve/main/data/train.parquet"); rec.Body.String() != "PAR1" {
		t.Errorf("dataset file = %q", rec.Body)
	}
	if !strings.Contains(e.audit.String(), `"huggingface:datasets/acme/reviews@`+commit+`"`) {
		t.Errorf("audit lacks the dataset's coordinates: %s", e.audit.String())
	}
	// A model without an organisation.
	if rec := e.get("hf", "gpt2/resolve/main/config.json"); rec.Body.String() != "{}" {
		t.Errorf("gpt2 config = %q", rec.Body)
	}
	e.get("hf", "api/models/gpt2/revision/main")
}

// TestProxyPolicy covers the rules a model is judged by.
func TestProxyPolicy(t *testing.T) {
	e := newEnv(t, `  - name: hf
    format: huggingface
    type: proxy
    upstream: {url: "`+hubBase+`", artifact_hosts: [cdn.example], exclude: ["blocked/**"]}
    policy: [deny-evil, min-age, licences]
`)
	commit := e.hub.Commit("models", "acme/bert", "main", old, "mit", bertFiles())
	e.hub.Commit("models", "acme/gpl", "main", old, "gpl-3.0", bertFiles())
	e.hub.Commit("models", "acme/unlicensed", "main", old, "", bertFiles())
	e.hub.Commit("models", "evil/bert", "main", old, "mit", bertFiles())
	e.hub.Commit("datasets", "evil/data", "main", old, "mit", bertFiles())
	e.hub.Commit("models", "blocked/bert", "main", old, "mit", bertFiles())

	// The commit's date is its author's word: min-age counts from the
	// first time the repository saw the commit.
	rec := e.want(http.StatusForbidden, "min-age", http.MethodGet, "hf", "api/models/acme/bert")
	if !strings.Contains(rec.Body.String(), "first seen") || rec.Header().Get("X-Error-Message") == "" {
		t.Errorf("min-age refusal = %s, X-Error-Message %q", rec.Body, rec.Header().Get("X-Error-Message"))
	}
	before := len(e.hub.Requests())
	e.want(http.StatusForbidden, "min-age", http.MethodGet, "hf", "acme/bert/resolve/main/model.safetensors")
	e.want(http.StatusForbidden, "min-age", http.MethodHead, "hf", "acme/bert/resolve/"+commit+"/model.safetensors")
	for _, req := range e.hub.Requests()[before:] {
		if strings.Contains(req, "/resolve/") || strings.Contains(req, "/lfs/") {
			t.Errorf("a refused file was fetched: %s", req)
		}
	}
	e.age()
	e.get("hf", "api/models/acme/bert")
	e.get("hf", "acme/bert/resolve/main/model.safetensors")
	// A new commit is held again.
	e.hub.Commit("models", "acme/bert", "main", old, "mit", map[string]fakeupstream.HFFile{"config.json": {Data: []byte("new")}})
	e.now = e.now.Add(2 * 60 * 60 * 1e9)
	e.want(http.StatusForbidden, "min-age", http.MethodGet, "hf", "acme/bert/resolve/main/config.json")
	e.get("hf", "acme/bert/resolve/"+commit+"/config.json")

	e.want(http.StatusForbidden, "min-age", http.MethodGet, "hf", "api/models/acme/gpl")
	e.want(http.StatusForbidden, "min-age", http.MethodGet, "hf", "api/models/acme/unlicensed")
	e.age()
	e.want(http.StatusForbidden, "licences", http.MethodGet, "hf", "acme/gpl/resolve/main/config.json")
	e.want(http.StatusForbidden, "licences", http.MethodGet, "hf", "api/models/acme/unlicensed")
	e.want(http.StatusForbidden, "deny-evil", http.MethodGet, "hf", "evil/bert/resolve/main/config.json")
	e.want(http.StatusForbidden, "deny-evil", http.MethodGet, "hf", "api/datasets/evil/data")
	e.want(http.StatusForbidden, "upstream patterns", http.MethodGet, "hf", "api/models/blocked/bert")
	for _, rule := range []string{`"rule":"min-age"`, `"rule":"licences"`, `"rule":"deny-evil"`, `"rule":"upstream:patterns"`} {
		if !strings.Contains(e.audit.String(), rule) {
			t.Errorf("audit lacks a refusal by %s", rule)
		}
	}
}

// TestProxyRefuseFiles keeps pickled weights out: of the listings, so a
// snapshot download skips them, and of the downloads.
func TestProxyRefuseFiles(t *testing.T) {
	e := newEnv(t, `  - name: hf
    format: huggingface
    type: proxy
    upstream: {url: "`+hubBase+`", artifact_hosts: [cdn.example]}
    huggingface: {refuse_files: ["**/*.bin", "**/*.pkl", "**/*.pt", "**/*.ckpt", "**/*.onnx"]}
`)
	e.hub.Commit("models", "acme/bert", "main", old, "mit", bertFiles())
	if got, want := siblingNames(t, e.get("hf", "api/models/acme/bert").Body.Bytes()), []string{"README.md", "config.json", "model.safetensors"}; !slices.Equal(got, want) {
		t.Errorf("siblings = %v, want %v", got, want)
	}
	if rec := e.get("hf", "api/models/acme/bert/tree/main?recursive=1"); strings.Contains(rec.Body.String(), ".bin") || strings.Contains(rec.Body.String(), "onnx") {
		t.Errorf("tree lists refused files: %s", rec.Body)
	}
	before := len(e.hub.Requests())
	e.want(http.StatusForbidden, "refuse_files", http.MethodGet, "hf", "acme/bert/resolve/main/pytorch_model.bin")
	e.want(http.StatusForbidden, "refuse_files", http.MethodHead, "hf", "acme/bert/resolve/main/onnx/model%2Bv1%20a.onnx")
	if n := len(e.hub.Requests()); n != before {
		t.Errorf("a refused file asked upstream: %v", e.hub.Requests()[before:])
	}
	e.get("hf", "acme/bert/resolve/main/model.safetensors")
	if !strings.Contains(e.audit.String(), `"rule":"huggingface:file"`) {
		t.Errorf("audit lacks the refusal: %s", e.audit.String())
	}
}

// TestProxyIntegrity refuses content that is not what the description
// lists, from the Hub or from its CDN, and a CDN outside artifact_hosts.
func TestProxyIntegrity(t *testing.T) {
	e := newEnv(t, proxyRepo+`  - name: nocdn
    format: huggingface
    type: proxy
    upstream: {url: "`+hubBase+`"}
`)
	e.hub.Commit("models", "acme/bert", "main", old, "mit", map[string]fakeupstream.HFFile{
		"model.safetensors": {Data: weights, LFS: true, Serve: []byte(strings.Repeat("tampered !!!", 1000))},
		"config.json":       {Data: []byte("{}"), Serve: []byte("{ }")},
		"short.json":        {Data: []byte("{}"), Serve: []byte("{")},
		"good.safetensors":  {Data: []byte("good"), LFS: true},
	})
	for _, f := range []string{"model.safetensors", "config.json", "short.json"} {
		rec := e.want(http.StatusBadGateway, "does not match", http.MethodGet, "hf", "acme/bert/resolve/main/"+f)
		if strings.Contains(rec.Body.String(), "tampered") {
			t.Errorf("%s: the tampered content was sent", f)
		}
	}
	if !strings.Contains(e.audit.String(), `"rule":"huggingface:integrity"`) {
		t.Errorf("audit lacks the integrity refusal: %s", e.audit.String())
	}
	e.get("hf", "acme/bert/resolve/main/good.safetensors")
	// The redirect leaves the allowed hosts: nothing is fetched from it.
	e.want(http.StatusBadGateway, "does not fetch from", http.MethodGet, "nocdn", "acme/bert/resolve/main/good.safetensors")
}

// TestProxyPrivate reads a private and a gated model with the upstream
// credential, which the CDN never sees, and answers as the Hub does
// without one.
func TestProxyPrivate(t *testing.T) {
	e := newEnv(t, proxyRepo+`  - name: authed
    format: huggingface
    type: proxy
    upstream: {url: "`+hubBase+`", artifact_hosts: [cdn.example], credentials: {token_env: HF_TEST_TOKEN}}
`)
	e.hub.Token = "hub-secret"
	e.hub.Commit("models", "acme/secret", "main", old, "mit", bertFiles())
	e.hub.Restrict("models", "acme/secret", true, false)
	e.hub.Commit("models", "acme/gated", "main", old, "mit", bertFiles())
	e.hub.Restrict("models", "acme/gated", false, true)
	if rec := e.want(http.StatusNotFound, "private", http.MethodGet, "hf", "api/models/acme/secret"); rec.Header().Get("X-Error-Code") != codeRepo {
		t.Errorf("code = %q", rec.Header().Get("X-Error-Code"))
	}
	if rec := e.want(http.StatusForbidden, "gated", http.MethodGet, "hf", "acme/gated/resolve/main/config.json"); rec.Header().Get("X-Error-Code") != codeGated {
		t.Errorf("code = %q", rec.Header().Get("X-Error-Code"))
	}
	e.get("authed", "api/models/acme/secret")
	if rec := e.get("authed", "acme/secret/resolve/main/model.safetensors"); rec.Body.Len() != len(weights) {
		t.Errorf("private weights: %d bytes", rec.Body.Len())
	}
	e.get("authed", "acme/gated/resolve/main/config.json")
}

func TestParseRef(t *testing.T) {
	for in, want := range map[string]ref{
		"api/models/gpt2":                             {repo: "gpt2", op: opInfo, rev: "main"},
		"api/models/acme/bert":                        {repo: "acme/bert", op: opInfo, rev: "main"},
		"api/models/acme/revision":                    {repo: "acme/revision", op: opInfo, rev: "main"},
		"api/models/gpt2/revision/main":               {repo: "gpt2", op: opInfo, rev: "main"},
		"api/models/acme/bert/revision/refs%2Fpr%2F1": {repo: "acme/bert", op: opInfo, rev: "refs/pr/1"},
		"api/datasets/acme/d/tree/v1/a/b":             {dataset: true, repo: "acme/d", op: opTree, rev: "v1", path: "a/b"},
		"api/models/gpt2/tree/main":                   {repo: "gpt2", op: opTree, rev: "main"},
		"gpt2/resolve/main/config.json":               {repo: "gpt2", op: opResolve, rev: "main", path: "config.json"},
		"acme/bert/resolve/main/a/b.bin":              {repo: "acme/bert", op: opResolve, rev: "main", path: "a/b.bin"},
		"datasets/acme/d/resolve/main/x":              {dataset: true, repo: "acme/d", op: opResolve, rev: "main", path: "x"},
		"datasets/squad/resolve/main/x":               {dataset: true, repo: "squad", op: opResolve, rev: "main", path: "x"},
	} {
		if got, err := parseRef(in); err != nil || got != want {
			t.Errorf("parseRef(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "api", "api/models", "api/spaces/a/b", "acme/bert", "acme/bert/resolve/main", "acme/bert/resolve/main/", "a/b/c/resolve/main/x",
		"acme/bert/resolve/main/a//b", "acme/bert/resolve/main/%2e%2e/x", "acme/b%2Fert/resolve/main/x", ".acme/bert/resolve/main/x", "acme/bert/blob/main/x",
		"api/models/acme/bert/commits/main", "api/models/acme/bert/revision/a/b", "datasets", "acme/bert/resolve/ma%20in/x", "acme/bert/resolve/main/a%5Cb"} {
		if got, err := parseRef(in); err == nil {
			t.Errorf("parseRef(%q) = %+v, want an error", in, got)
		}
	}
}

func FuzzParseRef(f *testing.F) {
	f.Add("api/models/acme/bert/revision/main")
	f.Add("datasets/acme/d/resolve/main/a/b")
	f.Fuzz(func(t *testing.T, in string) {
		rf, err := parseRef(in)
		if err != nil {
			return
		}
		if !validRepo(rf.repo) || rf.rev == "" || rf.op == opResolve && !ValidPath(rf.path) || strings.Contains(rf.path, "..") && !ValidPath(rf.path) {
			t.Errorf("parseRef(%q) = %+v", in, rf)
		}
	})
}
