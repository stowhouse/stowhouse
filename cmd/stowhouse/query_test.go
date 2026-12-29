package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// queryServer answers queries with two generic files, the files of a
// version of an npm package and one cached from an upstream, in pages of
// two, and records what it was asked: "METHOD path body".
func queryServer(t *testing.T) (asked func() []string) {
	t.Helper()
	var mu sync.Mutex
	var log []string
	sum := sha256.Sum256([]byte("content"))
	digest := hex.EncodeToString(sum[:])
	row := func(repo, format, typ, pkg, version, path string) map[string]any {
		return map[string]any{"repository": repo, "format": format, "type": typ, "package": pkg, "version": version, "path": path, "size": 7, "sha256": digest}
	}
	rows := []map[string]any{
		row("files", "generic", "hosted", "", "", "dist/a.zip"), row("files", "generic", "hosted", "", "", "dist/b\x1b.zip"),
		row("libs", "npm", "hosted", "app", "1.0.0", "app/-/app-1.0.0.tgz"), row("libs", "npm", "hosted", "app", "1.0.0", "app/-/app-1.0.0.sig"),
		row("up", "npm", "proxy", "left-pad", "1.3.0", "left-pad-1.3.0.tgz"),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		log = append(log, strings.TrimSpace(r.Method+" "+r.URL.RequestURI()+" "+string(body)))
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+artifactToken {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"send a token","code":"unauthenticated"}`)
			return
		}
		switch {
		case r.URL.Path == "/api/v1/query":
			var q struct {
				Find, Where, After string
				Limit              int
			}
			_ = json.Unmarshal(body, &q)
			from := 0
			if q.After != "" {
				_, _ = fmt.Sscanf(q.After, "c%d", &from)
			}
			found := rows
			switch {
			case strings.Contains(q.Where, "nothing"):
				found = nil
			case strings.Contains(q.Where, "generic"):
				found = rows[:2]
			case strings.Contains(q.Where, "tgz"):
				found = rows[2:3]
			case strings.Contains(q.Where, "bad"):
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"error":"where: unknown field bad","code":"invalid","offset":0}`)
				return
			case q.Find == "builds":
				found = []map[string]any{{"name": "web", "number": "7", "artifacts": []any{map[string]any{"repository": "libs", "package": "app"}}}}
			}
			to := min(from+min(q.Limit, 2), len(found))
			page := map[string]any{"find": "artifacts", "rows": found[min(from, len(found)):to]}
			if to < len(found) {
				page["next"] = fmt.Sprintf("c%d", to)
			}
			_ = json.NewEncoder(w).Encode(page)
		case r.URL.Path == "/api/v1/query/properties":
			var p struct {
				DryRun *bool `json:"dry_run"`
			}
			_ = json.Unmarshal(body, &p)
			status := "applied"
			if p.DryRun == nil || *p.DryRun {
				status = "planned"
			}
			fmt.Fprintf(w, `{"dry_run":%t,"summary":{%q:1,"forbidden":1},"items":[{"repository":"libs","package":"app","version":"1.0.0","status":%q},{"repository":"files","path":"dist/a.zip","status":"forbidden"}]}`,
				status == "planned", status, status)
		case r.URL.Path == "/api/v1/hosted/libs/packages/app/versions/1.0.0/properties":
			fmt.Fprint(w, `{"properties":{"team":"web","build":"7"}}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/hosted/libs/packages/app/versions/1.0.0":
			fmt.Fprint(w, `{"files":2}`)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/repository/files/dist/"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repository/"):
			w.Header().Set("X-Checksum-Sha256", digest)
			fmt.Fprint(w, "content")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("STOWHOUSE_URL", srv.URL)
	t.Setenv("STOWHOUSE_TOKEN", artifactToken)
	return func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(log) }
}

func TestArtifactQuery(t *testing.T) {
	asked := queryServer(t)
	for _, tc := range []struct {
		name   string
		args   []string
		code   int
		stdout []string
		stderr string
	}{
		{"a table", []string{"query", "size > 0"}, 0, []string{"REPOSITORY", "SHA256", "files", "dist/a.zip", "left-pad-1.3.0.tgz", "dist/b\uFFFD.zip"}, ""},
		{"selected", []string{"query", "-select", "path,size", "size > 0"}, 0, []string{"PATH  ", "SIZE", "dist/a.zip           7"}, ""},
		{"limited", []string{"query", "-limit", "3", "size > 0"}, 0, []string{"app-1.0.0.tgz"}, "only the first 3"},
		{"as JSON", []string{"query", "-json", "-limit", "1", "size > 0"}, 0, []string{`"path": "dist/a.zip"`, `"more": true`}, "only the first 1"},
		{"builds", []string{"query", "-find", "builds", "dependency(package = left-pad)"}, 0, []string{"NAME", "web", `[{"package":"app","repository":"libs"}]`}, ""},
		{"nothing", []string{"query", "nothing = 1"}, 1, nil, "matches nothing"},
		{"refused", []string{"query", "bad = 1"}, 1, nil, "unknown field bad"},
		{"two conditions", []string{"query", "size > 0", "size < 9"}, 2, nil, "2 arguments"},
		{"a limit", []string{"query", "-limit", "-1"}, 2, nil, "-limit is 1 to"},
		{"properties", []string{"props", "get", "libs", "app", "1.0.0"}, 0, []string{"build=7\nteam=web\n"}, ""},
		{"properties need a query", []string{"props", "set", "team=web"}, 2, nil, "-query"},
		{"not a pair", []string{"props", "set", "-query", "size > 0", "team"}, 2, nil, "KEY=VALUE"},
		{"a dry run of properties", []string{"props", "set", "-query", "size > 0", "team=web"}, 1, []string{"planned libs app@1.0.0", "nothing was changed"}, "files/dist/a.zip: forbidden"},
		{"properties applied", []string{"props", "rm", "-apply", "-query", "size > 0", "team"}, 1, []string{"applied libs app@1.0.0", "1 applied, 1 forbidden"}, "forbidden"},
		{"get and a spec", []string{"get", "-query", "size > 0", "files/a"}, 2, nil, "exclude each other"},
		{"apply without a query", []string{"rm", "-apply", "files/a"}, 2, nil, "go with -query"},
		{"dry run and apply", []string{"rm", "-apply", "-dry-run", "-query", "size > 0"}, 2, nil, "exclude each other"},
		{"over the limit", []string{"rm", "-apply", "-limit", "3", "-query", "size > 0"}, 1, nil, "more files than -limit"},
		{"rm of nothing", []string{"rm", "-apply", "-query", "nothing = 1"}, 1, nil, "matches no file"},
	} {
		code, stdout, stderr := runArtifact(t, "", tc.args...)
		if code != tc.code || !strings.Contains(stderr, tc.stderr) || tc.stderr == "" && stderr != "" {
			t.Errorf("%s: %d\n%s\n%s", tc.name, code, stdout, stderr)
		}
		for _, want := range tc.stdout {
			if !strings.Contains(stdout, want) {
				t.Errorf("%s: no %q in\n%s", tc.name, want, stdout)
			}
		}
	}
	if slices.ContainsFunc(asked(), func(l string) bool { return strings.HasPrefix(l, "DELETE") }) {
		t.Fatalf("something was deleted: %v", asked())
	}
	if l := asked(); !slices.ContainsFunc(l, func(l string) bool { return strings.Contains(l, `"dry_run":true`) }) ||
		!slices.ContainsFunc(l, func(l string) bool {
			return strings.Contains(l, `"dry_run":false`) && strings.Contains(l, `"remove":["team"]`)
		}) {
		t.Errorf("the changes of properties sent: %v", l)
	}
}

// TestArtifactQueryRemove: rm -query names what it would delete, and
// deletes it only with -apply, each the way it is deleted alone.
func TestArtifactQueryRemove(t *testing.T) {
	asked := queryServer(t)
	deletes := func() []string {
		var out []string
		for _, l := range asked() {
			if strings.HasPrefix(l, "DELETE") {
				out = append(out, l)
			}
		}
		slices.Sort(out)
		return out
	}
	code, stdout, stderr := runArtifact(t, "", "rm", "-query", "size > 0")
	if code != 1 || !strings.Contains(stdout, "planned files/dist/a.zip") || !strings.Contains(stdout, "planned libs/app/-/app-1.0.0.tgz") ||
		!strings.Contains(stdout, "nothing was changed") || !strings.Contains(stderr, "cached from an upstream") || len(deletes()) != 0 {
		t.Fatalf("without -apply: %d\n%s\n%s\n%v", code, stdout, stderr, deletes())
	}
	code, stdout, stderr = runArtifact(t, "", "rm", "-query", "format = generic")
	if code != 0 || !strings.Contains(stderr, "give -apply") || len(deletes()) != 0 {
		t.Fatalf("without -apply, all deletable: %d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, stderr = runArtifact(t, "", "rm", "-apply", "-parallel", "1", "-query", "size > 0")
	want := []string{"DELETE /api/v1/hosted/libs/packages/app/versions/1.0.0", "DELETE /repository/files/dist/a.zip", "DELETE /repository/files/dist/b%1B.zip"}
	if code != 1 || strings.Count(stdout, "deleted ") != 4 || !strings.Contains(stdout, "4 deleted, 1 failed") || !strings.Contains(stderr, "up/left-pad-1.3.0.tgz: it is cached") ||
		!slices.Equal(deletes(), want) {
		t.Errorf("with -apply: %d\n%s\n%s\n%v", code, stdout, stderr, deletes())
	}
}

// TestArtifactQueryRemoveWholeVersion: a version is deleted whole, so a
// query that selects one of its files names the others as well, before
// and with -apply. The server answers the question for a version's files
// with every row it has: only the version's own are added.
func TestArtifactQueryRemoveWholeVersion(t *testing.T) {
	asked := queryServer(t)
	const (
		query = "repository = libs and path ~ *.tgz"
		tgz   = "libs/app/-/app-1.0.0.tgz (version app@1.0.0)\n"
		sig   = "libs/app/-/app-1.0.0.sig (version app@1.0.0; not selected by the query)\n"
	)
	code, stdout, stderr := runArtifact(t, "", "rm", "-query", query)
	if code != 0 || !strings.Contains(stdout, "planned "+tgz) || !strings.Contains(stdout, "planned "+sig) || !strings.Contains(stdout, "2 planned") ||
		!strings.Contains(stderr, "1 of them the query does not select") {
		t.Fatalf("without -apply: %d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, stderr = runArtifact(t, "", "rm", "-json", "-query", query)
	var rep struct {
		Files []struct {
			Path, Package, Version string
			Unselected             bool
		}
	}
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil || code != 0 || len(rep.Files) != 2 {
		t.Fatalf("as JSON: %d, %v\n%s\n%s", code, err, stdout, stderr)
	}
	if a, b := rep.Files[0], rep.Files[1]; a.Path != "app/-/app-1.0.0.tgz" || a.Package != "app" || a.Version != "1.0.0" || a.Unselected ||
		b.Path != "app/-/app-1.0.0.sig" || b.Package != "app" || b.Version != "1.0.0" || !b.Unselected {
		t.Errorf("as JSON: %+v", rep.Files)
	}
	code, stdout, stderr = runArtifact(t, "", "rm", "-apply", "-query", query)
	var deletes []string
	for _, l := range asked() {
		if strings.HasPrefix(l, "DELETE") {
			deletes = append(deletes, l)
		}
	}
	if code != 0 || !strings.Contains(stdout, "deleted "+tgz) || !strings.Contains(stdout, "deleted "+sig) || !strings.Contains(stdout, "2 deleted") ||
		!slices.Equal(deletes, []string{"DELETE /api/v1/hosted/libs/packages/app/versions/1.0.0"}) {
		t.Errorf("with -apply: %d\n%s\n%s\n%v", code, stdout, stderr, deletes)
	}
}

func TestArtifactQueryGet(t *testing.T) {
	queryServer(t)
	dir := t.TempDir()
	code, stdout, stderr := runArtifact(t, "", "get", "-out", dir, "-query", "size > 0")
	if code != 1 || !strings.Contains(stdout, "downloaded files/dist/a.zip") || !strings.Contains(stdout, "downloaded libs/app/-/app-1.0.0.tgz") || !strings.Contains(stderr, "cached from an upstream") {
		t.Errorf("get: %d\n%s\n%s", code, stdout, stderr)
	}
	for _, name := range []string{"files/dist/a.zip", "libs/app/-/app-1.0.0.tgz", "libs/app/-/app-1.0.0.sig"} {
		if b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name))); err != nil || string(b) != "content" {
			t.Errorf("%s: %q, %v", name, b, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "up")); err == nil {
		t.Error("what a proxy holds was downloaded")
	}
	if code, stdout, _ := runArtifact(t, "", "get", "-dry-run", "-out", filepath.Join(dir, "none"), "-query", "format = generic"); code != 1 || !strings.Contains(stdout, "planned files/dist/a.zip") {
		t.Errorf("dry run: %d %s", code, stdout)
	}
	if _, err := os.Stat(filepath.Join(dir, "none")); err == nil {
		t.Error("a dry run wrote files")
	}
}
