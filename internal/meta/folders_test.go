package meta

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// putFolderFiles stores a file without a version at each path of repo.
func putFolderFiles(t *testing.T, s Store, repo string, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if _, err := s.PutHosted(context.Background(), HostedPublish{Repo: repo, Name: "all", Actor: "ci", Time: t0, Files: []HostedFile{hostedFile(p, p)}}); err != nil {
			t.Fatalf("PutHosted(%q): %v", p, err)
		}
	}
}

// folderWords writes entries as "path" for a file and "path=count" for a
// folder, with a "+" when there are more.
func folderWords(es []HostedEntry) []string {
	out := []string{}
	for _, e := range es {
		w := e.Path
		if e.Folder {
			w = fmt.Sprintf("%s=%d", e.Path, e.Files)
		}
		if e.More {
			w += "+"
		}
		out = append(out, w)
	}
	return out
}

// testHostedFolders lists levels of a repository: files and folders in one
// order, whatever bytes their names have, and pages that neither repeat nor
// leave out an entry.
func testHostedFolders(t *testing.T, s Store) {
	ctx := context.Background()
	putFolderFiles(t, s, "files",
		"a", "a.txt", "a/1", "a/2", "a/b/3", "a/b/c/4", "a0", "a/b.txt", "a!/x",
		"/lead", "d//e", "d//f/g", "d/../h", "d/%2F", "d/a%2Fb/i", "end/", "end/j", "é/k", "é/\U0010FFFF/l", "_/m", "%/n", `b\c/o`)
	putFolderFiles(t, s, "files2", "other/file")
	putFolderFiles(t, s, "file", "other/file")
	for _, tt := range []struct {
		folder string
		want   []string
	}{
		{"", []string{"%/=1", "/=1", "_/=1", "a", "a!/=1", "a.txt", "a/=5", "a0", `b\c/=1`, "d/=5", "end/=2", "é/=2"}},
		{"a/", []string{"a/1", "a/2", "a/b.txt", "a/b/=2"}},
		{"a/b/", []string{"a/b/3", "a/b/c/=1"}},
		{"a!/", []string{"a!/x"}},
		{"/", []string{"/lead"}},
		{"d/", []string{"d/%2F", "d/../=1", "d//=2", "d/a%2Fb/=1"}},
		{"d//", []string{"d//e", "d//f/=1"}},
		{"d/../", []string{"d/../h"}},
		{"d/a%2Fb/", []string{"d/a%2Fb/i"}},
		{"end/", []string{"end/", "end/j"}},
		{"é/", []string{"é/k", "é/\U0010FFFF/=1"}},
		{"%/", []string{"%/n"}},
		{"none/", []string{}},
		{"a/1/", []string{}},
		{"other/", []string{}},
		{"nul\x00/", []string{}},
	} {
		want := slices.Clone(tt.want)
		slices.Sort(want)
		got, err := s.ListHostedFolder(ctx, HostedFolderFilter{Repo: "files", Folder: tt.folder})
		if err != nil || got == nil {
			t.Fatalf("ListHostedFolder(%q) = %v, %v", tt.folder, got, err)
		}
		words := folderWords(got)
		slices.SortFunc(want, func(a, b string) int { return strings.Compare(entryPath(a), entryPath(b)) })
		if !slices.Equal(words, want) {
			t.Errorf("ListHostedFolder(%q) = %q, want %q", tt.folder, words, want)
		}
		for limit := 1; limit <= 3; limit++ {
			var paged []string
			after := ""
			for range len(want) + 2 {
				page, err := s.ListHostedFolder(ctx, HostedFolderFilter{Repo: "files", Folder: tt.folder, After: after, Limit: limit})
				if err != nil {
					t.Fatal(err)
				}
				if len(page) == 0 {
					break
				}
				paged, after = append(paged, folderWords(page)...), page[len(page)-1].Path
			}
			if !slices.Equal(paged, words) && len(words) > 0 {
				t.Errorf("ListHostedFolder(%q) by %d = %q, want %q", tt.folder, limit, paged, words)
			}
		}
	}

	got, err := s.ListHostedFolder(ctx, HostedFolderFilter{Repo: "files", Folder: "a/", After: "a/1", Limit: 1})
	if err != nil || len(got) != 1 {
		t.Fatalf("one file = %v, %v", got, err)
	}
	if f, err := s.GetHostedFile(ctx, "files", "a/2"); err != nil || got[0].File.Digest != f.Digest || !got[0].File.CreatedAt.Equal(f.CreatedAt) ||
		got[0].File.Repo != "files" || got[0].File.Name != "all" || got[0].File.CreatedBy != "ci" || got[0].File.Size != 3 {
		t.Errorf("entry's file = %+v, want %+v (%v)", got[0].File, f, err)
	}
	for _, after := range []string{"zzz", "a0", "\U0010FFFF"} {
		if got, err := s.ListHostedFolder(ctx, HostedFolderFilter{Repo: "files", Folder: "a/", After: after}); err != nil || len(got) != 0 {
			t.Errorf("a/ after %q = %q, %v", after, folderWords(got), err)
		}
	}
	if got, err := s.ListHostedFolder(ctx, HostedFolderFilter{Repo: "files", Folder: "a/", After: "Z"}); err != nil || len(got) != 4 {
		t.Errorf("a/ after what sorts before it = %q, %v", folderWords(got), err)
	}
	if _, err := s.ListHostedFolder(ctx, HostedFolderFilter{Repo: "files", Folder: "a"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a folder without its slash: %v", err)
	}
}

func entryPath(word string) string {
	p, _, _ := strings.Cut(word, "=")
	return p
}

// testHostedFolderCount stops counting at MaxFolderCount.
func testHostedFolderCount(t *testing.T, s Store) {
	ctx := context.Background()
	files := make([]HostedFile, 0, 2*MaxFolderCount+1)
	for i := range MaxFolderCount + 1 {
		if i < MaxFolderCount {
			files = append(files, hostedFile(fmt.Sprintf("full/%d/f", i), "x"))
		}
		files = append(files, hostedFile(fmt.Sprintf("over/%d", i), "x"))
	}
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "counted", Name: "all", Actor: "ci", Time: t0, Files: files}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListHostedFolder(ctx, HostedFolderFilter{Repo: "counted"})
	if want := []string{"full/=1000", "over/=1000+"}; err != nil || !slices.Equal(folderWords(got), want) {
		t.Errorf("counts = %q, %v; want %q", folderWords(got), err, want)
	}
}

// TestPostgresFolderPlan runs the level query on a repository whose folders
// hold far more files than the level has entries, with the plan the server
// uses for any parameters, and checks how many index entries it read: the
// level's and the counts', never all there are.
func TestPostgresFolderPlan(t *testing.T) {
	ctx := context.Background()
	s := newTestPostgres(t)
	const folders, each = 6, 5000
	for _, q := range []string{
		`INSERT INTO hosted_files (repo, path, name, digest, size, content_type, sha1, created_at, created_by)
			SELECT r, 'top/d' || d || '/' || i, 'all', sha256('x'), 1, 'a/b', substr(sha256('x'), 1, 20), now(), 'ci'
			FROM unnest(ARRAY['big', 'next']) r, generate_series(1, ` + fmt.Sprint(folders) + `) d, generate_series(1, ` + fmt.Sprint(each) + `) i`,
		`ANALYZE hosted_files`,
	} {
		if _, err := s.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, q := range []string{`SET LOCAL plan_cache_mode = force_generic_plan`, hostedFolderSettings} {
		if _, err := tx.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	for name, q := range map[string]struct {
		sql  string
		args []any
	}{
		"root":  {hostedRootQuery, []any{"big", "", "", int64(51)}},
		"level": {hostedLevelQuery, []any{"big", "top/", "top/", int64(51), "top0"}},
	} {
		var plan []struct{ Plan map[string]any }
		if err := tx.QueryRow(ctx, `EXPLAIN (ANALYZE, FORMAT JSON) `+q.sql, q.args...).Scan(&plan); err != nil {
			t.Fatal(err)
		}
		read := 0.0
		var walk func(n map[string]any)
		walk = func(n map[string]any) {
			if rel, ok := n["Relation Name"]; ok {
				if kind := n["Node Type"]; rel != "hosted_files" || (kind != "Index Only Scan" && kind != "Index Scan") || n["Index Name"] != "hosted_files_pkey" {
					t.Errorf("%s: %v of %v with %v", name, kind, rel, n["Index Name"])
				}
				removed, _ := n["Rows Removed by Filter"].(float64)
				read += (n["Actual Rows"].(float64) + removed) * n["Actual Loops"].(float64)
			}
			for _, sub := range slices.Collect(maps.Values(n)) {
				if children, ok := sub.([]any); ok {
					for _, c := range children {
						if m, ok := c.(map[string]any); ok {
							walk(m)
						}
					}
				}
			}
		}
		walk(plan[0].Plan)
		// Each entry as the entry, looked up as a file, and its count.
		if most := float64(folders * (MaxFolderCount + 10)); read == 0 || read > most {
			t.Errorf("%s: read %v rows of %d, want at most %v", name, read, folders*each, most)
		}
	}
}
