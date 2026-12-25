package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/gitlfs"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const gitlfsConfig = `version: 1
file_definitions_enabled: true
server:
  listen: "127.0.0.1:0"
  shutdown_drain_delay: 0s
  base_url: "https://stow.example/base"
storage:
  blob: {type: fs, fs: {path: %q}}
  metadata: {type: postgres, postgres: {dsn_env: STOWHOUSE_SERVER_TEST_DSN}}
osv: {enabled: false}
repositories:
  - {name: lfs, format: gitlfs, type: hosted, hosted: {max_upload_bytes: 1000}, quota: {max_bytes: 1500}}
  - {name: lfs-open, format: gitlfs, type: hosted, anonymous_read: true}
  - {name: lfs-ro, format: gitlfs, type: hosted, hosted: {deployment: read_only}}
auth:
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: owner, sha256: %s, repositories: ["*"], scopes: [read, write, delete]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["acme/*"]}
    - {name: elsewhere, sha256: %s, repositories: [lfs-open], scopes: [read, write]}
`

// gitlfsTokens are the tokens of gitlfsConfig, by name.
func gitlfsToken(name string) string { return "stw_gitlfs_" + name }

type gitlfsWorld struct {
	t     *testing.T
	r     *running
	store *fakeStore
}

func gitlfsStart(t *testing.T) *gitlfsWorld {
	t.Helper()
	names := []any{t.TempDir()}
	for _, n := range []string{"writer", "owner", "reader", "scoped", "elsewhere"} {
		names = append(names, auth.Hash(gitlfsToken(n)))
	}
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(gitlfsConfig, names...)))
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	return &gitlfsWorld{t: t, r: r, store: store}
}

// do sends a request as git-lfs does: Basic credentials, the token as the
// password. It returns the status, the body and the headers.
func (w *gitlfsWorld) do(method, path, token string, body any, hdr ...string) (int, []byte, http.Header) {
	w.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	case string:
		rd = strings.NewReader(b)
	default:
		w.t.Fatalf("body of %T", body)
	}
	req, err := http.NewRequestWithContext(w.t.Context(), method, w.r.url+"/repository/"+path, rd)
	if err != nil {
		w.t.Fatal(err)
	}
	if token != "" {
		req.SetBasicAuth("git", gitlfsToken(token))
	}
	if _, isJSON := body.(string); isJSON {
		req.Header.Set("Content-Type", gitlfs.MediaType)
		req.Header.Set("Accept", gitlfs.MediaType)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		w.t.Fatal(err)
	}
	return resp.StatusCode, b, resp.Header
}

// want is do that fails the test on another status.
func (w *gitlfsWorld) want(status int, method, path, token string, body any, hdr ...string) []byte {
	w.t.Helper()
	code, b, _ := w.do(method, path, token, body, hdr...)
	if code != status {
		w.t.Fatalf("%s %s as %q = %d %s, want %d", method, path, token, code, b, status)
	}
	return b
}

func gitlfsOID(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type gitlfsBatch struct {
	Transfer string
	HashAlgo string `json:"hash_algo"`
	Objects  []struct {
		OID     string
		Size    int64
		Actions map[string]struct {
			Href   string
			Header map[string]string
		}
		Error *struct {
			Code    int
			Message string
		}
	}
}

// batch sends a batch request for the objects, given as oid, size pairs.
func (w *gitlfsWorld) batch(status int, project, token, op string, objects ...any) gitlfsBatch {
	w.t.Helper()
	var list []string
	for i := 0; i+1 < len(objects); i += 2 {
		list = append(list, fmt.Sprintf(`{"oid":%q,"size":%d}`, objects[i], objects[i+1]))
	}
	body := fmt.Sprintf(`{"operation":%q,"transfers":["basic"],"objects":[%s],"hash_algo":"sha256"}`, op, strings.Join(list, ","))
	var out gitlfsBatch
	b := w.want(status, http.MethodPost, project+"/objects/batch", token, body)
	if status == http.StatusOK {
		if err := json.Unmarshal(b, &out); err != nil {
			w.t.Fatalf("batch response %s: %v", b, err)
		}
	}
	return out
}

func TestGitLFSObjects(t *testing.T) {
	w := gitlfsStart(t)
	data, other := []byte(strings.Repeat("large file ", 50)), []byte("another")
	oid, otherOID := gitlfsOID(data), gitlfsOID(other)
	absent := strings.Repeat("0", 64)

	// An upload batch: where to send the object, and where to verify it.
	// The links are absolute, from server.base_url.
	up := w.batch(200, "lfs/acme/app", "writer", "upload", oid, len(data))
	const base = "https://stow.example/base/repository/lfs/acme/app/objects/"
	if up.Transfer != "basic" || up.HashAlgo != "sha256" || len(up.Objects) != 1 || up.Objects[0].Error != nil ||
		up.Objects[0].Actions["upload"].Href != base+oid || up.Objects[0].Actions["verify"].Href != base+oid+"/verify" ||
		len(up.Objects[0].Actions["upload"].Header) != 0 {
		t.Fatalf("upload batch = %+v", up)
	}
	// The endpoint git-lfs derives from a remote is the same project.
	if got := w.batch(200, "lfs/acme/app.git/info/lfs", "writer", "upload", oid, len(data)); got.Objects[0].Actions["upload"].Href != base+oid {
		t.Errorf("batch at .git/info/lfs = %+v", got)
	}
	// Content that is not the object's is stored nowhere.
	w.want(400, http.MethodPut, "lfs/acme/app/objects/"+oid, "writer", other)
	w.want(404, http.MethodGet, "lfs/acme/app/objects/"+oid, "reader", nil)
	w.want(404, http.MethodPost, "lfs/acme/app/objects/"+oid+"/verify", "writer", fmt.Sprintf(`{"oid":%q,"size":%d}`, oid, len(data)))
	w.want(200, http.MethodPut, "lfs/acme/app/objects/"+oid, "writer", data)
	w.want(200, http.MethodPost, "lfs/acme/app/objects/"+oid+"/verify", "writer", fmt.Sprintf(`{"oid":%q,"size":%d}`, oid, len(data)))
	w.want(422, http.MethodPost, "lfs/acme/app/objects/"+oid+"/verify", "writer", fmt.Sprintf(`{"oid":%q,"size":%d}`, oid, len(data)+1))
	w.want(422, http.MethodPost, "lfs/acme/app/objects/"+oid+"/verify", "writer", fmt.Sprintf(`{"oid":%q,"size":%d}`, otherOID, len(other)))
	// Again is fine, and sends nothing: the object is its content.
	w.want(200, http.MethodPut, "lfs/acme/app/objects/"+oid, "writer", data)
	if got := w.batch(200, "lfs/acme/app", "writer", "upload", oid, len(data)); len(got.Objects) != 1 || len(got.Objects[0].Actions) != 0 || got.Objects[0].Error != nil {
		t.Errorf("upload batch of a stored object = %+v", got)
	}

	// A download batch, which a token that only reads may send.
	down := w.batch(200, "lfs/acme/app", "reader", "download", oid, len(data), absent, 3, oid, 7, "nonsense", 1)
	if len(down.Objects) != 4 || down.Objects[0].Actions["download"].Href != base+oid ||
		down.Objects[1].Error == nil || down.Objects[1].Error.Code != 404 ||
		down.Objects[2].Error == nil || down.Objects[2].Error.Code != 422 ||
		down.Objects[3].Error == nil || down.Objects[3].Error.Code != 422 {
		t.Fatalf("download batch = %+v", down)
	}
	if got := w.want(200, http.MethodGet, "lfs/acme/app/objects/"+oid, "reader", nil); !bytes.Equal(got, data) {
		t.Errorf("download = %d bytes", len(got))
	}
	code, part, hdr := w.do(http.MethodGet, "lfs/acme/app/objects/"+oid, "reader", nil, "Range", "bytes=540-")
	if code != 206 || string(part) != string(data[540:]) || hdr.Get("Content-Range") != fmt.Sprintf("bytes 540-549/%d", len(data)) {
		t.Errorf("range = %d %q %v", code, part, hdr)
	}
	w.want(416, http.MethodGet, "lfs/acme/app/objects/"+oid, "reader", nil, "Range", "bytes=9999-")

	// A project serves only what was uploaded to it, whatever the blob
	// store holds.
	w.want(404, http.MethodGet, "lfs/acme/other/objects/"+oid, "reader", nil)
	w.want(404, http.MethodGet, "lfs-open/acme/app/objects/"+oid, "", nil)
	if got := w.batch(200, "lfs/acme/other", "reader", "download", oid, len(data)); got.Objects[0].Error == nil || got.Objects[0].Error.Code != 404 {
		t.Errorf("download batch in another project = %+v", got)
	}
	w.want(404, http.MethodPost, "lfs/acme/other/objects/"+oid+"/verify", "writer", fmt.Sprintf(`{"oid":%q,"size":%d}`, oid, len(data)))

	// A file that something other than an upload placed at an object's
	// path, with other content, is not the object: no route serves it.
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if _, err := w.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "lfs", Name: "acme/app", Time: at, Actor: "import",
		Version: &meta.HostedVersion{Version: otherOID},
		Files:   []meta.HostedFile{{Path: gitlfs.StoredPath("acme/app", otherOID), Digest: blob.Sum(data), Size: int64(len(data)), SHA1: make([]byte, 20), ContentType: "application/octet-stream"}},
	}); err != nil {
		t.Fatal(err)
	}
	w.want(404, http.MethodGet, "lfs/acme/app/objects/"+otherOID, "reader", nil)
	w.want(404, http.MethodGet, "lfs/acme/app/objects/"+otherOID, "reader", nil, "Range", "bytes=0-3")
	w.want(404, http.MethodPost, "lfs/acme/app/objects/"+otherOID+"/verify", "writer", fmt.Sprintf(`{"oid":%q,"size":%d}`, otherOID, len(data)))
	if got := w.batch(200, "lfs/acme/app", "reader", "download", otherOID, len(data)); got.Objects[0].Error == nil || got.Objects[0].Error.Code != 404 {
		t.Errorf("download batch of a planted file = %+v", got)
	}

	for _, want := range []string{`"action":"hosted_publish"`, `"coords":"gitlfs:acme/app@` + oid + `"`, `"action":"serve"`} {
		if !strings.Contains(w.r.audit.String(), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
}

func TestGitLFSRefusals(t *testing.T) {
	w := gitlfsStart(t)
	data := []byte(strings.Repeat("x", 900))
	oid := gitlfsOID(data)
	batch := func(op string) string {
		return fmt.Sprintf(`{"operation":%q,"objects":[{"oid":%q,"size":%d}]}`, op, oid, len(data))
	}

	// Who may do what. Without credentials: 401, which makes git-lfs ask
	// for them.
	code, _, hdr := w.do(http.MethodPost, "lfs/acme/app/objects/batch", "", batch("download"))
	if code != 401 || !strings.HasPrefix(hdr.Get("WWW-Authenticate"), "Basic") {
		t.Errorf("batch without credentials = %d %v", code, hdr)
	}
	w.want(401, http.MethodPut, "lfs/acme/app/objects/"+oid, "", data)
	w.want(401, http.MethodGet, "lfs/acme/app/objects/"+oid, "", nil)
	w.want(401, http.MethodPost, "lfs/acme/app/locks", "", `{"path":"a"}`)
	// A reader downloads and does not upload, by any route.
	w.want(200, http.MethodPost, "lfs/acme/app/objects/batch", "reader", batch("download"))
	w.want(403, http.MethodPost, "lfs/acme/app/objects/batch", "reader", batch("upload"))
	w.want(403, http.MethodPut, "lfs/acme/app/objects/"+oid, "reader", data)
	w.want(403, http.MethodPost, "lfs/acme/app/objects/"+oid+"/verify", "reader", batch("x"))
	w.want(403, http.MethodPost, "lfs/acme/app/locks", "reader", `{"path":"a"}`)
	w.want(403, http.MethodPost, "lfs/acme/app/locks/verify", "reader", `{}`)
	w.want(403, http.MethodPost, "lfs/acme/app/locks/1/unlock", "reader", `{}`)
	// A token of another repository.
	w.want(403, http.MethodPost, "lfs/acme/app/objects/batch", "elsewhere", batch("download"))
	w.want(403, http.MethodPut, "lfs/acme/app/objects/"+oid, "elsewhere", data)
	// A token scoped to acme/* has nothing of another project.
	w.want(200, http.MethodPut, "lfs/acme/app/objects/"+oid, "scoped", data)
	w.want(403, http.MethodPost, "lfs/other/app/objects/batch", "scoped", batch("download"))
	w.want(403, http.MethodPost, "lfs/other/app/objects/batch", "scoped", batch("upload"))
	w.want(403, http.MethodPut, "lfs/other/app/objects/"+oid, "scoped", data)
	w.want(403, http.MethodGet, "lfs/other/app/objects/"+oid, "scoped", nil)
	w.want(403, http.MethodGet, "lfs/other/app/locks", "scoped", nil)
	w.want(403, http.MethodPost, "lfs/other/app/locks", "scoped", `{"path":"a"}`)
	// Anonymous read lets anyone download, and no one upload.
	w.want(200, http.MethodPost, "lfs-open/acme/app/objects/batch", "", batch("download"))
	w.want(401, http.MethodPost, "lfs-open/acme/app/objects/batch", "", batch("upload"))
	w.want(401, http.MethodPut, "lfs-open/acme/app/objects/"+oid, "", data)
	w.want(401, http.MethodPost, "lfs-open/acme/app/locks", "", `{"path":"a"}`)
	// A read-only repository.
	w.want(405, http.MethodPost, "lfs-ro/acme/app/objects/batch", "writer", batch("upload"))
	w.want(405, http.MethodPut, "lfs-ro/acme/app/objects/"+oid, "writer", data)
	w.want(405, http.MethodPost, "lfs-ro/acme/app/locks", "writer", `{"path":"a"}`)
	w.want(200, http.MethodPost, "lfs-ro/acme/app/objects/batch", "writer", batch("download"))

	// Limits: the upload limit per object, the quota for the batch and
	// for each upload.
	big := []byte(strings.Repeat("y", 1001))
	got := w.batch(200, "lfs/acme/app", "writer", "upload", gitlfsOID(big), len(big))
	if got.Objects[0].Error == nil || got.Objects[0].Error.Code != 413 || len(got.Objects[0].Actions) != 0 {
		t.Errorf("batch of an object over the upload limit = %+v", got)
	}
	w.want(413, http.MethodPut, "lfs/acme/app/objects/"+gitlfsOID(big), "writer", big)
	more := []byte(strings.Repeat("z", 700))
	if b := w.want(507, http.MethodPost, "lfs/acme/app/objects/batch", "writer",
		fmt.Sprintf(`{"operation":"upload","objects":[{"oid":%q,"size":700}]}`, gitlfsOID(more))); !strings.Contains(string(b), `"message"`) {
		t.Errorf("batch over the quota = %s", b)
	}
	w.want(507, http.MethodPut, "lfs/acme/app/objects/"+gitlfsOID(more), "writer", more)
	w.want(404, http.MethodGet, "lfs/acme/app/objects/"+gitlfsOID(more), "reader", nil)

	// Malformed requests.
	for name, body := range map[string]string{
		"no operation":  `{"objects":[]}`,
		"an operation":  `{"operation":"delete","objects":[]}`,
		"not JSON":      `operation=download`,
		"other adapter": `{"operation":"download","transfers":["tus"],"objects":[]}`,
	} {
		if code, b, _ := w.do(http.MethodPost, "lfs/acme/app/objects/batch", "writer", body); code != 422 {
			t.Errorf("batch with %s = %d %s, want 422", name, code, b)
		}
	}
	w.want(409, http.MethodPost, "lfs/acme/app/objects/batch", "writer", `{"operation":"download","hash_algo":"sha512","objects":[]}`)
	many := strings.TrimSuffix(strings.Repeat(`{"oid":"`+oid+`","size":1},`, gitlfs.MaxBatchObjects+1), ",")
	w.want(413, http.MethodPost, "lfs/acme/app/objects/batch", "writer", `{"operation":"download","objects":[`+many+`]}`)
	for _, path := range []string{
		"lfs/objects/batch",                // no project
		"lfs/acme/app/objects/" + oid[:63], // not an OID
		"lfs/acme/app/objects/" + strings.ToUpper(oid),
		"lfs/acme/..%2Fapp/objects/" + oid,
		"lfs/acme/%2e%2e/objects/" + oid,
		"lfs/acme/a%2Fb/objects/" + oid,
		"lfs/acme/app/objects/" + oid + "/x",
		"lfs/acme/app/other",
	} {
		if code, b, _ := w.do(http.MethodGet, path, "owner", nil); code != 404 {
			t.Errorf("GET %s = %d %s, want 404", path, code, b)
		}
	}
	w.want(405, http.MethodDelete, "lfs/acme/app/objects/"+oid, "owner", nil)
	w.want(405, http.MethodGet, "lfs/acme/app/objects/batch", "owner", nil)
}

func TestGitLFSLocks(t *testing.T) {
	w := gitlfsStart(t)
	type lock struct {
		ID, Path string
		LockedAt string `json:"locked_at"`
		Owner    struct{ Name string }
	}
	var created struct {
		Lock    lock
		Message string
	}
	decode := func(b []byte, v any) {
		t.Helper()
		if err := json.Unmarshal(b, v); err != nil {
			t.Fatalf("%s: %v", b, err)
		}
	}
	decode(w.want(201, http.MethodPost, "lfs/acme/app/locks", "writer", `{"path":"art/hero.psd","ref":{"name":"refs/heads/main"}}`), &created)
	hero := created.Lock
	if hero.ID == "" || hero.Path != "art/hero.psd" || hero.Owner.Name != "writer" || hero.LockedAt == "" {
		t.Fatalf("lock = %+v", hero)
	}
	// A locked path is told with who holds it.
	decode(w.want(409, http.MethodPost, "lfs/acme/app/locks", "owner", `{"path":"art/hero.psd"}`), &created)
	if created.Lock != hero || created.Message == "" {
		t.Errorf("conflict = %+v", created)
	}
	decode(w.want(201, http.MethodPost, "lfs/acme/app/locks", "owner", `{"path":"art/villain.psd"}`), &created)
	villain := created.Lock
	// The same path of another project is free.
	w.want(201, http.MethodPost, "lfs/acme/other/locks", "owner", `{"path":"art/hero.psd"}`)
	w.want(400, http.MethodPost, "lfs/acme/app/locks", "writer", `{"path":""}`)
	w.want(400, http.MethodPost, "lfs/acme/app/locks", "writer", `{`)

	var list struct {
		Locks      []lock
		NextCursor string `json:"next_cursor"`
	}
	decode(w.want(200, http.MethodGet, "lfs/acme/app/locks", "reader", nil), &list)
	if len(list.Locks) != 2 || list.Locks[0] != hero || list.Locks[1] != villain || list.NextCursor != "" {
		t.Errorf("list = %+v", list)
	}
	decode(w.want(200, http.MethodGet, "lfs/acme/app/locks?path=art%2Fvillain.psd", "reader", nil), &list)
	if len(list.Locks) != 1 || list.Locks[0] != villain {
		t.Errorf("list by path = %+v", list)
	}
	decode(w.want(200, http.MethodGet, "lfs/acme/app/locks?id="+hero.ID, "reader", nil), &list)
	if len(list.Locks) != 1 || list.Locks[0] != hero {
		t.Errorf("list by id = %+v", list)
	}
	decode(w.want(200, http.MethodGet, "lfs/acme/app/locks?limit=1", "reader", nil), &list)
	if len(list.Locks) != 1 || list.NextCursor == "" {
		t.Fatalf("first page = %+v", list)
	}
	decode(w.want(200, http.MethodGet, "lfs/acme/app/locks?limit=1&cursor="+list.NextCursor, "reader", nil), &list)
	if len(list.Locks) != 1 || list.Locks[0] != villain {
		t.Errorf("second page = %+v", list)
	}
	w.want(400, http.MethodGet, "lfs/acme/app/locks?cursor=x", "reader", nil)

	var verify struct{ Ours, Theirs []lock }
	decode(w.want(200, http.MethodPost, "lfs/acme/app/locks/verify", "writer", `{"ref":{"name":"refs/heads/main"}}`), &verify)
	if len(verify.Ours) != 1 || verify.Ours[0] != hero || len(verify.Theirs) != 1 || verify.Theirs[0] != villain {
		t.Errorf("verify = %+v", verify)
	}

	// Another's lock: not without force, and force takes the delete scope.
	w.want(403, http.MethodPost, "lfs/acme/app/locks/"+villain.ID+"/unlock", "writer", `{}`)
	w.want(403, http.MethodPost, "lfs/acme/app/locks/"+villain.ID+"/unlock", "writer", `{"force":true}`)
	// A lock is released only through its own project.
	w.want(404, http.MethodPost, "lfs/acme/other/locks/"+hero.ID+"/unlock", "owner", `{"force":true}`)
	w.want(404, http.MethodPost, "lfs-open/acme/app/locks/"+hero.ID+"/unlock", "elsewhere", `{}`)
	w.want(404, http.MethodPost, "lfs/acme/app/locks/nope/unlock", "writer", `{}`)
	w.want(200, http.MethodPost, "lfs/acme/app/locks/"+hero.ID+"/unlock", "owner", `{"force":true}`)
	w.want(404, http.MethodPost, "lfs/acme/app/locks/"+hero.ID+"/unlock", "writer", `{}`)
	w.want(200, http.MethodPost, "lfs/acme/app/locks/"+villain.ID+"/unlock", "owner", `{}`)
	decode(w.want(200, http.MethodGet, "lfs/acme/app/locks", "reader", nil), &list)
	if len(list.Locks) != 0 {
		t.Errorf("locks after the unlocks = %+v", list)
	}
}
