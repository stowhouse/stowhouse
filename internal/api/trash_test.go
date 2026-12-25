package api_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// trashEnv is an environment with the trash on, runtime hosted
// repositories npm-int (npm), files (generic, quota 3 bytes) and final
// (generic, with the trash off for itself), and some content in each.
func trashEnv(t *testing.T) *env {
	t.Helper()
	e := newEnvEdit(t, true, func(c string) string { return c + "trash: {enabled: true, retention: 2d}\n" })
	for _, spec := range []map[string]any{
		{"name": "npm-int", "format": "npm", "type": "hosted"},
		{"name": "files", "format": "generic", "type": "hosted", "quota": map[string]any{"max_bytes": 3}},
		{"name": "final", "format": "generic", "type": "hosted", "trash": map[string]any{"enabled": false}},
	} {
		expect(t, "create "+spec["name"].(string), e.do(t, http.MethodPost, "/api/v1/repositories", admin(), spec), http.StatusCreated, "")
	}
	for _, p := range []meta.HostedPublish{
		{Repo: "npm-int", Name: "widget", Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{"name": "widget", "version": "1.0.0"}`)},
			Files: []meta.HostedFile{hostedFile("widget/-/widget-1.0.0.tgz", "a")}, DistTags: map[string]string{"latest": "1.0.0"}},
		{Repo: "npm-int", Name: "widget", Version: &meta.HostedVersion{Version: "1.1.0"}, Files: []meta.HostedFile{hostedFile("widget/-/widget-1.1.0.tgz", "b")}},
		{Repo: "files", Name: "dist/a.txt", Files: []meta.HostedFile{hostedFile("dist/a.txt", "12")}},
		{Repo: "final", Name: "x.txt", Files: []meta.HostedFile{hostedFile("x.txt", "x")}},
	} {
		e.publish(t, p)
	}
	return e
}

func (e *env) publish(t *testing.T, p meta.HostedPublish) {
	t.Helper()
	p.Actor, p.Time = "ci", time.Now()
	testutil.PinFiles(t, e.store, p.Files)
	if _, err := e.store.PutHosted(t.Context(), p); err != nil {
		t.Fatal(err)
	}
}

type trashEntryReply struct {
	ID         int64
	Repository string
	Kind       string
	Package    string
	Version    string
	DeletedBy  string    `json:"deleted_by"`
	DeletedAt  time.Time `json:"deleted_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Cause      string
	Files      int
	Size       int64
	Contents   *struct {
		VersionDeleted bool `json:"version_deleted"`
		Files          []hostedFileReply
		DistTags       []string `json:"dist_tags"`
	}
}

type trashListReply struct {
	Entries    []trashEntryReply
	NextBefore int64 `json:"next_before"`
	Usage      []struct {
		Repository    string
		Entries, Size int64
	}
}

func (e *env) trash(t *testing.T, query string) trashListReply {
	t.Helper()
	var out trashListReply
	r := e.do(t, http.MethodGet, "/api/v1/trash"+query, admin(), nil)
	expect(t, "list trash"+query, r, http.StatusOK, "")
	if err := decode(t, r, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestTrashAPI: an admin delete goes to the trash, the entry is listed and
// read, a restore puts everything back and a second one is a 404.
func TestTrashAPI(t *testing.T) {
	e := trashEnv(t)
	h := admin()
	versions := "/api/v1/hosted/npm-int/packages/widget/versions"
	expect(t, "delete", e.do(t, http.MethodDelete, versions+"/1.0.0", h, nil), http.StatusOK, "")
	if r := e.do(t, http.MethodGet, versions, h, nil); strings.Contains(body(r), `"1.0.0"`) {
		t.Fatalf("the deleted version is still listed: %s", body(r))
	}
	list := e.trash(t, "")
	if len(list.Entries) != 1 {
		t.Fatalf("trash = %+v", list)
	}
	got := list.Entries[0]
	if got.Repository != "npm-int" || got.Kind != "version" || got.Package != "widget" || got.Version != "1.0.0" || got.Cause != "admin" ||
		got.DeletedBy == "" || got.Files != 1 || got.Size != 1 || got.Contents != nil {
		t.Errorf("entry = %+v", got)
	}
	// What each repository holds, whatever else is filtered; another
	// repository's is not in the answer about one.
	for query, want := range map[string]string{"": "[{npm-int 1 1}]", "?cause=client": "[{npm-int 1 1}]", "?repo=npm-int": "[{npm-int 1 1}]", "?repo=files": "[]"} {
		if u := e.trash(t, query).Usage; u == nil || fmt.Sprint(u) != want {
			t.Errorf("usage of %q = %v, want %s", query, u, want)
		}
	}
	if keep := got.ExpiresAt.Sub(got.DeletedAt); keep != 48*time.Hour {
		t.Errorf("the entry expires after %s, want trash.retention", keep)
	}
	for query, want := range map[string]int{
		"?repo=npm-int": 1, "?repo=files": 0, "?package=widget": 1, "?package=widge": 0, "?cause=admin": 1, "?cause=client": 0,
		"?deleted_by=" + got.DeletedBy: 1, "?deleted_by=nobody": 0, "?since=2000-01-01": 1, "?until=2000-01-01": 0,
		fmt.Sprintf("?before=%d", got.ID): 0, "?limit=1": 1,
	} {
		if n := len(e.trash(t, query).Entries); n != want {
			t.Errorf("%s lists %d entries, want %d", query, n, want)
		}
	}
	entry := fmt.Sprintf("/api/v1/trash/npm-int/%d", got.ID)
	var one trashEntryReply
	r := e.do(t, http.MethodGet, entry, h, nil)
	expect(t, "get", r, http.StatusOK, "")
	if err := decode(t, r, &one); err != nil || one.Contents == nil || !one.Contents.VersionDeleted || len(one.Contents.Files) != 1 ||
		one.Contents.Files[0].Path != "widget/-/widget-1.0.0.tgz" || strings.Join(one.Contents.DistTags, ",") != "latest" {
		t.Errorf("entry = %s (%v)", body(r), err)
	}

	var restored struct {
		Restored        trashEntryReply
		SkippedDistTags []string `json:"skipped_dist_tags"`
	}
	r = e.do(t, http.MethodPost, entry+"/restore", h, nil)
	expect(t, "restore", r, http.StatusOK, "")
	if err := decode(t, r, &restored); err != nil || restored.Restored.ID != got.ID || len(restored.SkippedDistTags) != 0 {
		t.Errorf("restore = %s (%v)", body(r), err)
	}
	if r := e.do(t, http.MethodGet, versions, h, nil); !strings.Contains(body(r), `"version":"1.0.0"`) || !strings.Contains(body(r), `"latest":"1.0.0"`) {
		t.Errorf("after the restore: %s", body(r))
	}
	if n := len(e.trash(t, "").Entries); n != 0 {
		t.Errorf("%d entries after the restore", n)
	}
	expect(t, "restore again", e.do(t, http.MethodPost, entry+"/restore", h, nil), http.StatusNotFound, "")
	expect(t, "get again", e.do(t, http.MethodGet, entry, h, nil), http.StatusNotFound, "")

	_ = e.srv.Audit().Flush(t.Context())
	log := e.auditLog.String()
	for _, action := range []string{meta.ActionHostedDelete, meta.ActionTrashMove, meta.ActionTrashRestore} {
		if !strings.Contains(log, `"action":"`+action+`"`) {
			t.Errorf("no %s event in the audit log:\n%s", action, log)
		}
	}
}

// TestTrashAPIConflictsAndPurge: a restore replaces nothing and respects
// the quota; a purge and an empty delete for good.
func TestTrashAPIConflictsAndPurge(t *testing.T) {
	e := trashEnv(t)
	h := admin()
	expect(t, "delete file", e.do(t, http.MethodDelete, "/api/v1/hosted/files/files/dist/a.txt", h, nil), http.StatusOK, "")
	list := e.trash(t, "?repo=files")
	if len(list.Entries) != 1 || list.Entries[0].Kind != "file" || list.Entries[0].Package != "dist/a.txt" || list.Entries[0].Version != "" {
		t.Fatalf("trash = %+v", list)
	}
	entry := fmt.Sprintf("/api/v1/trash/files/%d", list.Entries[0].ID)

	// The path is taken again: the restore is refused and the entry stays.
	e.publish(t, meta.HostedPublish{Repo: "files", Name: "dist/a.txt", Files: []meta.HostedFile{hostedFile("dist/a.txt", "9")}})
	r := e.do(t, http.MethodPost, entry+"/restore", h, nil)
	expect(t, "restore over a file", r, http.StatusConflict, "")
	if !strings.Contains(body(r), `"code":"exists"`) {
		t.Errorf("restore over a file = %s", body(r))
	}
	if f, err := e.store.GetHostedFile(t.Context(), "files", "dist/a.txt"); err != nil || f.Size != 1 {
		t.Errorf("the file in the way changed: %+v, %v", f, err)
	}

	// The way is free but the repository is full: 2 bytes into 3 with 2 used.
	expect(t, "delete the new file", e.do(t, http.MethodDelete, "/api/v1/hosted/files/files/dist/a.txt", h, nil), http.StatusOK, "")
	e.publish(t, meta.HostedPublish{Repo: "files", Name: "other.txt", Files: []meta.HostedFile{hostedFile("other.txt", "zz")}})
	r = e.do(t, http.MethodPost, entry+"/restore", h, nil)
	expect(t, "restore over the quota", r, http.StatusConflict, "")
	if !strings.Contains(body(r), "quota") || !strings.Contains(body(r), `"code":"conflict"`) {
		t.Errorf("restore over the quota = %s", body(r))
	}
	if n := len(e.trash(t, "?repo=files").Entries); n != 2 {
		t.Fatalf("%d entries after two refused restores, want 2", n)
	}

	// The wrong repository does not find the entry, for any operation.
	wrong := strings.Replace(entry, "/files/", "/npm-int/", 1)
	expect(t, "get through another repository", e.do(t, http.MethodGet, wrong, h, nil), http.StatusNotFound, "")
	expect(t, "restore through another repository", e.do(t, http.MethodPost, wrong+"/restore", h, nil), http.StatusNotFound, "")
	expect(t, "purge through another repository", e.do(t, http.MethodDelete, wrong, h, nil), http.StatusNotFound, "")

	expect(t, "purge", e.do(t, http.MethodDelete, entry, h, nil), http.StatusOK, "")
	expect(t, "purge again", e.do(t, http.MethodDelete, entry, h, nil), http.StatusNotFound, "")
	r = e.do(t, http.MethodDelete, "/api/v1/trash/files", h, nil)
	expect(t, "empty", r, http.StatusOK, "")
	if strings.TrimSpace(body(r)) != `{"repository":"files","purged":1,"size":1}` {
		t.Errorf("empty = %s", body(r))
	}
	if n := len(e.trash(t, "").Entries); n != 0 {
		t.Errorf("%d entries after the empty", n)
	}
	_ = e.srv.Audit().Flush(t.Context())
	if log := e.auditLog.String(); strings.Count(log, `"action":"`+meta.ActionTrashPurge+`"`) != 2 {
		t.Errorf("want two %s events:\n%s", meta.ActionTrashPurge, log)
	}
}

// TestTrashAPIOffAndRefusals: a repository with the trash off deletes for
// good; a viewer and a repository token have no part in the trash; bad
// input is a 400.
func TestTrashAPIOffAndRefusals(t *testing.T) {
	e := trashEnv(t)
	h := admin()
	expect(t, "delete in final", e.do(t, http.MethodDelete, "/api/v1/hosted/final/files/x.txt", h, nil), http.StatusOK, "")
	if n := len(e.trash(t, "").Entries); n != 0 {
		t.Fatalf("a repository with trash.enabled false left %d entries", n)
	}
	expect(t, "delete", e.do(t, http.MethodDelete, "/api/v1/hosted/npm-int/packages/widget/versions/1.1.0", h, nil), http.StatusOK, "")
	list := e.trash(t, "")
	if len(list.Entries) != 1 {
		t.Fatalf("trash = %+v", list)
	}
	entry := fmt.Sprintf("/api/v1/trash/npm-int/%d", list.Entries[0].ID)
	for name, hdr := range map[string]map[string]string{
		"viewer":           viewerToken(),
		"repository token": {"Authorization": "Bearer " + tokenRead},
	} {
		const want = http.StatusForbidden
		for _, c := range [][2]string{
			{http.MethodGet, "/api/v1/trash"}, {http.MethodGet, "/api/v1/trash?repo=npm-int"}, {http.MethodGet, entry},
			{http.MethodPost, entry + "/restore"}, {http.MethodDelete, entry}, {http.MethodDelete, "/api/v1/trash/npm-int"},
		} {
			if r := e.do(t, c[0], c[1], hdr, nil); r.StatusCode != want {
				t.Errorf("%s: %s %s = %d, want %d: %s", name, c[0], c[1], r.StatusCode, want, body(r))
			}
		}
	}
	if n := len(e.trash(t, "").Entries); n != 1 {
		t.Fatalf("a refused caller changed the trash: %d entries", n)
	}
	for path, field := range map[string]string{
		"/api/v1/trash?cause=mistake": "cause", "/api/v1/trash?limit=0": "limit", "/api/v1/trash?limit=501": "limit",
		"/api/v1/trash?since=yesterday": "since", "/api/v1/trash?before=-1": "before", "/api/v1/trash/npm-int/abc": "id", "/api/v1/trash/npm-int/0": "id",
	} {
		expect(t, path, e.do(t, http.MethodGet, path, h, nil), http.StatusBadRequest, field)
	}
	// An entry outlives its repository's trash setting and can be emptied
	// for a repository that is not there.
	expect(t, "empty a missing repository", e.do(t, http.MethodDelete, "/api/v1/trash/gone", h, nil), http.StatusOK, "")
}
