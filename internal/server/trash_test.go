package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestTrashEveryHostedFormat publishes a package of every hosted format
// the trash covers as its client does, deletes a version, restores it from
// the trash through the admin API and compares the repository with what
// it held before: the same files, with their digests and publish times,
// the same versions and the same search entry. For generic, Maven and PyPI
// the delete is the client's own request, and the file is downloaded
// again after the restore.
func TestTrashEveryHostedFormat(t *testing.T) {
	cases := append(indexCases(), indexCase{format: config.FormatGeneric, name: "dist/web-1.0.0.txt", publish: func(_ *testing.T, v string) []indexUpload {
		return put("dist/web-"+v+".txt", []byte("file "+v))
	}})
	t.Setenv("INDEX_TEST_PGP", string(testutil.NewPGPKey(t).SecretKey(t)))
	t.Setenv("INDEX_TEST_APK", fakeupstream.NewAPKKey(t, 1).PrivateKey(t))
	var repos strings.Builder
	var covered []string
	for _, c := range cases {
		covered = append(covered, c.format)
		extra := c.extra
		if extra != "" {
			extra = ", " + extra
		}
		fmt.Fprintf(&repos, "  - {name: %s-t, format: %s, type: hosted%s}\n", c.format, c.format, extra)
	}
	for f := range formats {
		if want := f != config.FormatOCI; slices.Contains(covered, f) != want {
			t.Errorf("format %s: tested here %v, want %v: the trash covers every hosted format but oci", f, !want, want)
		}
	}
	const token, admin = "trash-everything-token", "trash-admin-token"
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: "http://127.0.0.1"}
auth:
  tokens:
    - {name: all, sha256: %s, repositories: ["*"], scopes: [read, write, delete]}
    - {name: root, sha256: %s, repositories: ["*"], scopes: [read, admin]}
storage:
  blob: {type: fs, fs: {path: %q}}
osv: {enabled: false}
trash: {enabled: true}
ui: {enabled: true, local_users: {enabled: true}}
repositories:
%s`, auth.Hash(token), auth.Hash(admin), filepath.Join(t.TempDir(), "blobs"), repos.String())))
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("ci:"+token))
	api := func(t *testing.T, method, path string, out any) int {
		t.Helper()
		code, body := r.send(t, method, path, "", "Authorization", "Bearer "+admin)
		if out != nil && code/100 == 2 {
			if err := json.Unmarshal([]byte(body), out); err != nil {
				t.Fatalf("%s %s: %v\n%s", method, path, err, body)
			}
		}
		return code
	}
	// clientDelete is the request a client deletes version 1.0.0 with, and
	// download the one that fetches a file of it, where this test sends them.
	clientDelete := map[string]string{
		config.FormatGeneric: "dist/web-1.0.0.txt",
		config.FormatMaven:   "org/example/web/1.0.0/web-1.0.0.pom",
		config.FormatPyPI:    "files/web/1.0.0/web-1.0.0.tar.gz",
	}
	for _, c := range cases {
		t.Run(c.format, func(t *testing.T) {
			repo := c.format + "-t"
			for _, v := range []string{"1.0.0", "1.2.0"} {
				for _, u := range c.publish(t, v) {
					hdr := append([]string{"Authorization", basic, "X-NuGet-ApiKey", token}, u.hdr...)
					if code, out := r.send(t, u.method, "/repository/"+repo+"/"+u.path, u.body, hdr...); code/100 != 2 {
						t.Fatalf("publish %s: %s = %d %s", v, u.path, code, out)
					}
				}
			}
			type state struct {
				Files    []meta.HostedFile
				Versions []meta.HostedVersionSummary
				Search   []meta.SearchEntry
			}
			read := func() state {
				t.Helper()
				var s state
				var err error
				if s.Files, err = store.ListHostedFiles(t.Context(), meta.HostedFileFilter{Repo: repo, Limit: 1000}); err != nil {
					t.Fatal(err)
				}
				if c.format != config.FormatGeneric {
					if s.Versions, err = store.ListHostedVersionSummaries(t.Context(), repo, c.name); err != nil {
						t.Fatal(err)
					}
				}
				if s.Search, err = store.SearchPackages(t.Context(), meta.SearchQuery{Repos: []string{repo}}); err != nil {
					t.Fatal(err)
				}
				for i := range s.Search {
					s.Search[i].UpdatedAt = time.Time{} // The restore indexes the package again.
				}
				return s
			}
			before := read()
			if len(before.Files) < 2 {
				t.Fatalf("files after the publishes: %+v", before.Files)
			}

			path, byClient := clientDelete[c.format]
			var content string
			wantCause, wantBy := meta.TrashCauseAdmin, "root"
			if byClient {
				var code int
				if code, content = r.send(t, http.MethodGet, "/repository/"+repo+"/"+path, "", "Authorization", basic); code != http.StatusOK {
					t.Fatalf("GET %s before the delete = %d", path, code)
				}
				if code, out := r.send(t, http.MethodDelete, "/repository/"+repo+"/"+path, "", "Authorization", basic); code/100 != 2 {
					t.Fatalf("DELETE %s = %d %s", path, code, out)
				}
				if code, _ := r.send(t, http.MethodGet, "/repository/"+repo+"/"+path, "", "Authorization", basic); code != http.StatusNotFound {
					t.Errorf("GET %s after the delete = %d, want 404", path, code)
				}
				wantCause, wantBy = meta.TrashCauseClient, "all"
			} else {
				version := before.Versions[0].Version
				if code := api(t, http.MethodDelete, "/api/v1/hosted/"+repo+"/packages/"+url.PathEscape(c.name)+"/versions/"+url.PathEscape(version), nil); code != http.StatusOK {
					t.Fatalf("admin delete of %s = %d", version, code)
				}
			}
			after := read()
			if len(after.Files) >= len(before.Files) {
				t.Fatalf("the delete left %d of %d files", len(after.Files), len(before.Files))
			}

			var page struct {
				Entries []struct {
					ID        int64
					Cause     string
					DeletedBy string `json:"deleted_by"`
					Files     int
				}
			}
			if code := api(t, http.MethodGet, "/api/v1/trash?repo="+repo, &page); code != http.StatusOK || len(page.Entries) != 1 {
				t.Fatalf("trash = %d %+v", code, page)
			}
			e := page.Entries[0]
			if e.Cause != wantCause || e.DeletedBy != wantBy || e.Files != len(before.Files)-len(after.Files) {
				t.Errorf("entry = %+v, want cause %s by %s with %d files", e, wantCause, wantBy, len(before.Files)-len(after.Files))
			}
			if code := api(t, http.MethodPost, fmt.Sprintf("/api/v1/trash/%s/%d/restore", repo, e.ID), nil); code != http.StatusOK {
				t.Fatalf("restore = %d", code)
			}
			if got := read(); !reflect.DeepEqual(got, before) {
				t.Errorf("after the restore:\n%+v\nbefore the delete:\n%+v", got, before)
			}
			if byClient {
				if code, got := r.send(t, http.MethodGet, "/repository/"+repo+"/"+path, "", "Authorization", basic); code != http.StatusOK || got != content {
					t.Errorf("GET %s after the restore = %d, %d bytes; want the %d bytes it had", path, code, len(got), len(content))
				}
			}
			if code := api(t, http.MethodGet, "/api/v1/trash?repo="+repo, &page); code != http.StatusOK || len(page.Entries) != 0 {
				t.Errorf("trash after the restore = %d %+v", code, page)
			}
		})
	}
}
