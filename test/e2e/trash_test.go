//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// trashConfig is a node with the trash on, one hosted npm repository and
// four tokens: "publisher" reads and writes it, "installer" reads it,
// "maintainer" also deletes (npm unpublish), and "admin" has the admin
// API. %[1]s..%[4]s are their sha256s and %[5]q the node's URL; the
// doubled verbs are boot's.
const trashConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %[5]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
trash: {enabled: true, retention: 2d}
repositories:
  - {name: npmhosted, format: npm, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: [npmhosted], scopes: [read, write]}
    - {name: installer, sha256: %[2]s, repositories: [npmhosted], scopes: [read]}
    - {name: maintainer, sha256: %[3]s, repositories: [npmhosted], scopes: [read, write, delete]}
    - {name: admin, sha256: %[4]s, repositories: ["*"], scopes: [read, admin]}
ui: {enabled: true, local_users: {enabled: true}}
`

// trashAPI is one request to the admin API with token; the answer is
// decoded into out when out is not nil.
func trashAPI(t *testing.T, token, method, target string, out any) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	if out != nil && resp.StatusCode < 300 {
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatalf("%s %s: %v\n%s", method, target, err, b)
		}
	}
	return resp.StatusCode
}

type trashedEntry struct {
	ID        int64
	Package   string
	Version   string
	Cause     string
	DeletedBy string    `json:"deleted_by"`
	DeletedAt time.Time `json:"deleted_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// TestTrashNPM publishes with npm, deletes a version with npm unpublish and
// another through the admin API, sees a real npm install fail for each,
// restores them from the trash and sees the same install succeed; a purged
// entry is gone for good.
func TestTrashNPM(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	pubTok, pubDigest := newToken(t)
	instTok, instDigest := newToken(t)
	maintTok, maintDigest := newToken(t)
	adminTok, adminDigest := newToken(t)
	n := bootAt(t, func(base string) string {
		return fmt.Sprintf(trashConfig, pubDigest, instDigest, maintDigest, adminDigest, base)
	}, 60*time.Second)
	registry := n.url + "/repository/npmhosted"
	const name = "@e2e/kept"

	for _, v := range []string{"1.0.0", "1.1.0"} {
		if out, err := npmRun(t, npm, npmHostedPackage(t, name, v), registry, pubTok, "publish"); err != nil {
			t.Fatalf("npm publish %s@%s: %v\n%s", name, v, err, out)
		}
	}
	// install installs exactly version into a clean project, with a clean
	// cache, and says whether npm could.
	install := func(version string) (string, error) {
		t.Helper()
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{
			"name": "consumer", "version": "1.0.0", "private": true, "dependencies": map[string]any{name: version},
		})
		out, err := npmRun(t, npm, dir, registry, instTok, "install")
		if err != nil {
			return out, err
		}
		return npmVersion(t, dir, name), nil
	}
	mustInstall := func(when, version string) {
		t.Helper()
		if got, err := install(version); err != nil || got != version {
			t.Fatalf("%s: npm install %s@%s = %q, %v", when, name, version, got, err)
		}
	}
	mustNotInstall := func(when, version string) {
		t.Helper()
		if out, err := install(version); err == nil {
			t.Fatalf("%s: npm install %s@%s succeeded: %s", when, name, version, out)
		}
	}
	trash := func() []trashedEntry {
		t.Helper()
		var page struct{ Entries []trashedEntry }
		if code := trashAPI(t, adminTok, http.MethodGet, n.url+"/api/v1/trash?repo=npmhosted", &page); code != http.StatusOK {
			t.Fatalf("list trash = %d", code)
		}
		return page.Entries
	}
	entryURL := func(id int64) string { return fmt.Sprintf("%s/api/v1/trash/npmhosted/%d", n.url, id) }
	mustInstall("before any delete", "1.1.0")

	// A client's own delete: npm unpublish.
	if out, err := npmRun(t, npm, t.TempDir(), registry, maintTok, "unpublish", name+"@1.1.0"); err != nil {
		t.Fatalf("npm unpublish: %v\n%s", err, out)
	}
	mustNotInstall("after npm unpublish", "1.1.0")
	entries := trash()
	if len(entries) != 1 || entries[0].Package != name || entries[0].Version != "1.1.0" || entries[0].Cause != "client" || entries[0].DeletedBy != "maintainer" ||
		entries[0].ExpiresAt.Sub(entries[0].DeletedAt) != 48*time.Hour {
		t.Fatalf("trash after npm unpublish = %+v", entries)
	}
	// Only the admin API's callers reach the trash.
	for _, tok := range []string{pubTok, instTok, maintTok, ""} {
		if code := trashAPI(t, tok, http.MethodPost, entryURL(entries[0].ID)+"/restore", nil); code != http.StatusForbidden && code != http.StatusUnauthorized {
			t.Errorf("restore with a repository token, or none = %d", code)
		}
	}
	mustNotInstall("after refused restores", "1.1.0")
	var restored struct {
		SkippedDistTags []string `json:"skipped_dist_tags"`
	}
	if code := trashAPI(t, adminTok, http.MethodPost, entryURL(entries[0].ID)+"/restore", &restored); code != http.StatusOK {
		t.Fatalf("restore = %d", code)
	}
	mustInstall("after the restore", "1.1.0")
	// The unpublish moved "latest" to 1.0.0; the restore leaves a tag that
	// exists alone and says so.
	if strings.Join(restored.SkippedDistTags, ",") != "latest" {
		t.Errorf("skipped dist-tags = %v, want latest", restored.SkippedDistTags)
	}
	doc := npmHostedPackument(t, registry, instTok, name)
	if versions, _ := doc["versions"].(map[string]any); versions["1.1.0"] == nil || versions["1.0.0"] == nil {
		t.Errorf("packument after the restore: %v", doc["versions"])
	}
	// Restored is not republishable: the version is there again.
	if out, err := npmRun(t, npm, npmHostedPackage(t, name, "1.1.0"), registry, pubTok, "publish"); err == nil {
		t.Errorf("publishing over the restored version succeeded:\n%s", out)
	}
	if code := trashAPI(t, adminTok, http.MethodPost, entryURL(entries[0].ID)+"/restore", nil); code != http.StatusNotFound {
		t.Errorf("a second restore = %d, want 404", code)
	}

	// An administrator's delete, restored the same way.
	versionURL := n.url + "/api/v1/hosted/npmhosted/packages/" + strings.Replace(name, "/", "%2F", 1) + "/versions/1.0.0"
	if code := trashAPI(t, adminTok, http.MethodDelete, versionURL, nil); code != http.StatusOK {
		t.Fatalf("admin delete = %d", code)
	}
	mustNotInstall("after the admin delete", "1.0.0")
	entries = trash()
	if len(entries) != 1 || entries[0].Version != "1.0.0" || entries[0].Cause != "admin" || entries[0].DeletedBy != "admin" {
		t.Fatalf("trash after the admin delete = %+v", entries)
	}
	if code := trashAPI(t, adminTok, http.MethodPost, entryURL(entries[0].ID)+"/restore", nil); code != http.StatusOK {
		t.Fatalf("restore = %d", code)
	}
	mustInstall("after the second restore", "1.0.0")

	// Purged is gone: nothing to restore, and the version stays deleted.
	if code := trashAPI(t, adminTok, http.MethodDelete, versionURL, nil); code != http.StatusOK {
		t.Fatalf("admin delete = %d", code)
	}
	entries = trash()
	if len(entries) != 1 {
		t.Fatalf("trash = %+v", entries)
	}
	if code := trashAPI(t, adminTok, http.MethodDelete, entryURL(entries[0].ID), nil); code != http.StatusOK {
		t.Fatalf("purge = %d", code)
	}
	if code := trashAPI(t, adminTok, http.MethodPost, entryURL(entries[0].ID)+"/restore", nil); code != http.StatusNotFound {
		t.Errorf("restore of a purged entry = %d, want 404", code)
	}
	mustNotInstall("after the purge", "1.0.0")
	mustInstall("after the purge", "1.1.0")

	counts := map[string]int{}
	for _, l := range n.audit(t) {
		switch {
		case l.Action == "trash_move" && l.Principal == "maintainer" && l.Coords == "npm:"+name+"@1.1.0",
			l.Action == "trash_move" && l.Principal == "admin" && l.Coords == "npm:"+name+"@1.0.0",
			l.Action == "trash_restore" && l.Principal == "admin",
			l.Action == "trash_purge" && l.Principal == "admin":
			counts[l.Action]++
		}
	}
	if counts["trash_move"] != 3 || counts["trash_restore"] != 2 || counts["trash_purge"] != 1 {
		t.Errorf("audit: %v, want 3 trash_move, 2 trash_restore, 1 trash_purge", counts)
	}
}
