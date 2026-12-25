package huggingface

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const hostedRepos = `  - name: int
    format: huggingface
    type: hosted
    policy: [licences, deny-evil]
  - name: redeploy
    format: huggingface
    type: hosted
    hosted: {deployment: allow_redeploy, max_upload_bytes: 100}
    huggingface: {refuse_files: ["**/*.bin"]}
  - name: up
    format: huggingface
    type: proxy
    upstream: {url: "` + hubBase + `", artifact_hosts: [cdn.example]}
  - name: all
    format: huggingface
    type: group
    group: {members: [up, int], writable_member: int}
`

const card = "---\nlicense: apache-2.0\ntags:\n- text\n---\n# model\n"

func (e *env) put(status int, repo, p, token string, body []byte, hdr ...string) {
	e.t.Helper()
	if rec := e.do(http.MethodPut, repo, p, token, body, hdr...); rec.Code != status {
		e.t.Fatalf("PUT %s/%s = %d %s, want %d", repo, p, rec.Code, rec.Body, status)
	}
}

func TestHostedPublishAndRead(t *testing.T) {
	e := newEnv(t, hostedRepos)
	e.put(http.StatusCreated, "int", "acme/bert/resolve/main/README.md", tokWriter, []byte(card))
	e.put(http.StatusCreated, "int", "acme/bert/resolve/main/model.safetensors", tokWriter, weights, "X-Checksum-Sha256", sha(weights))
	e.put(http.StatusCreated, "int", "acme/bert/resolve/main/onnx/model.onnx", tokScoped, []byte("onnx"))

	rec := e.get("int", "api/models/acme/bert")
	var info struct {
		ID, SHA  string
		Siblings []sibling
		CardData struct{ License string } `json:"cardData"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	if !IsCommit(info.SHA) || info.ID != "acme/bert" || len(info.Siblings) != 3 || info.CardData.License != "apache-2.0" || rec.Header().Get("X-Repo-Commit") != info.SHA {
		t.Fatalf("description = %s", rec.Body)
	}
	if s := info.Siblings[1]; s.RFilename != "model.safetensors" || s.LFS == nil || s.LFS.SHA256 != sha(weights) || *s.Size != 12000 {
		t.Errorf("sibling = %+v", s)
	}
	// The commit names the revision's files, by name and by id.
	for _, rev := range []string{"main", info.SHA} {
		rec = e.want(http.StatusOK, "", http.MethodHead, "int", "acme/bert/resolve/"+rev+"/model.safetensors")
		if hdr := rec.Header(); hdr.Get("X-Repo-Commit") != info.SHA || hdr.Get("ETag") != `"`+sha(weights)+`"` || hdr.Get("X-Linked-Etag") != hdr.Get("ETag") || hdr.Get("Content-Length") != "12000" {
			t.Errorf("HEAD at %s: %v", rev, hdr)
		}
		if rec := e.get("int", "acme/bert/resolve/"+rev+"/model.safetensors"); rec.Body.String() != string(weights) {
			t.Errorf("GET at %s: %d bytes", rev, rec.Body.Len())
		}
		e.get("int", "api/models/acme/bert/revision/"+rev)
		if rec := e.get("int", "api/models/acme/bert/tree/"+rev+"?recursive=true"); !strings.Contains(rec.Body.String(), `"path":"onnx/model.onnx"`) || !strings.Contains(rec.Body.String(), `"type":"directory"`) {
			t.Errorf("tree at %s = %s", rev, rec.Body)
		}
	}
	rec = e.want(http.StatusPartialContent, "", http.MethodGet, "int", "acme/bert/resolve/main/model.safetensors", "Range", "bytes=11996-")
	if rec.Body.String() != "ors " || rec.Header().Get("Content-Range") != "bytes 11996-11999/12000" {
		t.Errorf("range = %q %v", rec.Body, rec.Header())
	}
	e.want(http.StatusRequestedRangeNotSatisfiable, "", http.MethodGet, "int", "acme/bert/resolve/main/model.safetensors", "Range", "bytes=99999-")

	// Another file makes another commit; the old id names nothing now.
	e.put(http.StatusCreated, "int", "acme/bert/resolve/main/config.json", tokWriter, []byte("{}"))
	rec = e.get("int", "api/models/acme/bert")
	var next struct{ SHA string }
	_ = json.Unmarshal(rec.Body.Bytes(), &next)
	if next.SHA == info.SHA || !IsCommit(next.SHA) {
		t.Errorf("commit after an upload = %s, before %s", next.SHA, info.SHA)
	}
	if rec := e.want(http.StatusNotFound, "", http.MethodGet, "int", "acme/bert/resolve/"+info.SHA+"/config.json"); rec.Header().Get("X-Error-Code") != codeRevision {
		t.Errorf("old commit: code %q", rec.Header().Get("X-Error-Code"))
	}
	// A second revision, and a dataset.
	e.put(http.StatusCreated, "int", "acme/bert/resolve/v1.0/README.md", tokWriter, []byte(card))
	e.put(http.StatusCreated, "int", "datasets/acme/reviews/resolve/main/README.md", tokWriter, []byte("---\nlicense: [mit, apache-2.0]\n---\n"))
	e.put(http.StatusCreated, "int", "datasets/acme/reviews/resolve/main/data/train.parquet", tokWriter, []byte("PAR1"))
	if got := siblingNames(t, e.get("int", "api/models/acme/bert/revision/v1.0").Body.Bytes()); !slices.Equal(got, []string{"README.md"}) {
		t.Errorf("v1.0 lists %v", got)
	}
	if rec := e.get("int", "datasets/acme/reviews/resolve/main/data/train.parquet"); rec.Body.String() != "PAR1" {
		t.Errorf("dataset file = %q", rec.Body)
	}
	if rec := e.get("int", "api/datasets/acme/reviews"); !strings.Contains(rec.Body.String(), `"license":["mit","apache-2.0"]`) {
		t.Errorf("dataset description = %s", rec.Body)
	}
	for _, want := range []string{`"action":"hosted_publish"`, `"huggingface:acme/bert@main"`, `"huggingface:datasets/acme/reviews@main"`} {
		if !strings.Contains(e.audit.String(), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
}

func TestHostedRefusals(t *testing.T) {
	e := newEnv(t, hostedRepos)
	// The card first: the licence rule judges an upload by it.
	e.put(http.StatusForbidden, "int", "acme/bert/resolve/main/config.json", tokWriter, []byte("{}"))
	e.put(http.StatusCreated, "int", "acme/bert/resolve/main/README.md", tokWriter, []byte(card))
	e.put(http.StatusCreated, "int", "acme/bert/resolve/main/config.json", tokWriter, []byte("{}"))
	// disable_redeploy is the default.
	e.put(http.StatusConflict, "int", "acme/bert/resolve/main/config.json", tokWriter, []byte("{ }"))
	e.put(http.StatusBadRequest, "int", "acme/bert/resolve/main/x.json", tokWriter, []byte("{}"), "X-Checksum-Sha256", sha([]byte("other")))
	e.put(http.StatusBadRequest, "int", "acme/bert/resolve/main/y.json", tokWriter, []byte("{}"), "X-Checksum-Sha256", "zz")
	e.put(http.StatusBadRequest, "int", "acme/bert/resolve/"+strings.Repeat("a", 40)+"/x.json", tokWriter, []byte("{}"))
	e.put(http.StatusBadRequest, "int", "acme/bert/resolve/refs%2Fpr%2F1/x.json", tokWriter, []byte("{}"))
	e.put(http.StatusNotFound, "int", "acme/bert/resolve/main/..%2Fx", tokWriter, []byte("{}"))
	e.put(http.StatusForbidden, "int", "acme/bert/resolve/main/x.json", tokReader, []byte("{}"))
	e.put(http.StatusForbidden, "int", "other/bert/resolve/main/x.json", tokScoped, []byte("{}"))
	e.put(http.StatusUnauthorized, "int", "acme/bert/resolve/main/x.json", "", []byte("{}"))
	e.put(http.StatusMethodNotAllowed, "int", "api/models/acme/bert", tokWriter, []byte("{}"))
	if rec := e.do(http.MethodPost, "int", "api/models/acme/bert/commit/main", tokWriter, []byte("{}")); rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST commit = %d", rec.Code)
	}
	// Policy: the licence of the card, and the name.
	e.put(http.StatusForbidden, "int", "acme/gpl/resolve/main/README.md", tokWriter, []byte("---\nlicense: gpl-3.0\n---\n"))
	e.get("int", "acme/bert/resolve/main/config.json")
	e.put(http.StatusForbidden, "int", "evil/bert/resolve/main/README.md", tokWriter, []byte(card))
	if !strings.Contains(e.audit.String(), "refused by policy rule deny-evil") || !strings.Contains(e.audit.String(), "refused by policy rule licences") {
		t.Errorf("audit lacks the refused uploads: %s", e.audit.String())
	}

	// Redeploy, the upload limit, refused files and deletes.
	e.put(http.StatusCreated, "redeploy", "acme/bert/resolve/main/config.json", tokWriter, []byte("one"))
	e.put(http.StatusOK, "redeploy", "acme/bert/resolve/main/config.json", tokWriter, []byte("two"))
	if rec := e.get("redeploy", "acme/bert/resolve/main/config.json"); rec.Body.String() != "two" {
		t.Errorf("redeployed file = %q", rec.Body)
	}
	e.put(http.StatusRequestEntityTooLarge, "redeploy", "acme/bert/resolve/main/big", tokWriter, weights)
	e.put(http.StatusForbidden, "redeploy", "acme/bert/resolve/main/pytorch_model.bin", tokWriter, pickle)
	if rec := e.do(http.MethodDelete, "redeploy", "acme/bert/resolve/main/config.json", tokReader, nil); rec.Code != http.StatusForbidden {
		t.Errorf("DELETE by a reader = %d", rec.Code)
	}
	if rec := e.do(http.MethodDelete, "redeploy", "acme/bert/resolve/main/config.json", tokWriter, nil); rec.Code != http.StatusNoContent {
		t.Errorf("DELETE = %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(http.MethodDelete, "redeploy", "acme/bert/resolve/main/config.json", tokWriter, nil); rec.Code != http.StatusNotFound {
		t.Errorf("second DELETE = %d", rec.Code)
	}
	if rec := e.want(http.StatusNotFound, "", http.MethodGet, "redeploy", "api/models/acme/bert"); rec.Header().Get("X-Error-Code") != codeRepo {
		t.Errorf("emptied model: code %q", rec.Header().Get("X-Error-Code"))
	}
}

// TestGroup serves a hosted model before the proxy's of the same name, and
// never completes it from the proxy.
func TestGroup(t *testing.T) {
	e := newEnv(t, hostedRepos)
	e.hub.Commit("models", "acme/bert", "main", old, "mit", bertFiles())
	pub := e.hub.Commit("models", "public/gpt", "main", old, "mit", map[string]fakeupstream.HFFile{"config.json": {Data: []byte("public")}})
	e.put(http.StatusCreated, "all", "acme/bert/resolve/main/README.md", tokWriter, []byte(card))
	e.put(http.StatusCreated, "all", "acme/bert/resolve/main/config.json", tokWriter, []byte("internal"))

	if rec := e.get("all", "acme/bert/resolve/main/config.json"); rec.Body.String() != "internal" {
		t.Errorf("group served %q for a name the hosted member has", rec.Body)
	}
	if got := siblingNames(t, e.get("all", "api/models/acme/bert").Body.Bytes()); !slices.Equal(got, []string{"README.md", "config.json"}) {
		t.Errorf("group description lists %v", got)
	}
	// The public model of the name has this file; the internal one does not.
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "acme/bert/resolve/main/model.safetensors")
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "api/models/acme/bert/revision/v9")
	if rec := e.get("all", "public/gpt/resolve/main/config.json"); rec.Body.String() != "public" || rec.Header().Get("X-Repo-Commit") != pub {
		t.Errorf("group served %q for a public model", rec.Body)
	}
	e.get("all", "api/models/public/gpt/tree/main?recursive=true")
	rec := e.want(http.StatusNotFound, "", http.MethodGet, "all", "api/models/nobody/none")
	if rec.Header().Get("Stowhouse-Hosted-Claim") != "" {
		t.Error("an internal header reached the client")
	}
	// The name stays internal once everything under it is deleted.
	for _, f := range []string{"README.md", "config.json"} {
		if rec := e.do(http.MethodDelete, "int", "acme/bert/resolve/main/"+f, tokWriter, nil); rec.Code != http.StatusNoContent {
			t.Fatalf("DELETE %s = %d %s", f, rec.Code, rec.Body)
		}
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "acme/bert/resolve/main/config.json")
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "api/models/acme/bert")
}

func TestFrontMatterLicences(t *testing.T) {
	for card, want := range map[string][]string{
		"---\nlicense: mit\n---\n":                                  {"mit"},
		"---\r\nlicense: \"apache-2.0\"  # ok\r\n---\r\n":           {"apache-2.0"},
		"---\ntags: [a]\nlicense: [mit, 'bsd-3-clause']\n---\n":     {"mit", "bsd-3-clause"},
		"---\nlicense:\n- mit\n  - apache-2.0\nlanguage: en\n---\n": {"mit", "apache-2.0"},
		"---\nlanguage: en\n---\nlicense: mit\n":                    nil,
		"license: mit\n":                                            nil,
		"# title\n---\nlicense: mit\n---\n":                         nil,
		"---\n  license: nested\n---\n":                             nil,
		"":                                                          nil,
		"---\nlicense: " + strings.Repeat("x", 300) + "\n---\n":     nil,
	} {
		if got := FrontMatterLicences([]byte(card)); !slices.Equal(got, want) {
			t.Errorf("FrontMatterLicences(%q) = %v, want %v", card, got, want)
		}
	}
}

func FuzzFrontMatterLicences(f *testing.F) {
	f.Add([]byte(card))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, l := range FrontMatterLicences(b) {
			if l == "" || len(l) > 255 {
				t.Errorf("licence %q", l)
			}
		}
	})
}
