package meta

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // npm metadata carries SHA-1; not used for security here.
	"crypto/sha512"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// hostedFile returns a file at path whose digests are those of content.
func hostedFile(path, content string) HostedFile {
	s1 := sha1.Sum([]byte(content)) //nolint:gosec // See the import.
	s512 := sha512.Sum512([]byte(content))
	return HostedFile{Path: path, Digest: blob.Sum([]byte(content)), Size: int64(len(content)),
		ContentType: "application/octet-stream", SHA1: s1[:], SHA512: s512[:]}
}

// sameJSON reports whether a and b are the same JSON value (Postgres
// jsonb may reorder keys and drop white space).
func sameJSON(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatalf("%s: %v", a, err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	return reflect.DeepEqual(x, y)
}

func paths(fs []HostedFile) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, f.Path)
	}
	return out
}

func testHosted(t *testing.T, s Store) {
	ctx := context.Background()
	if _, err := s.GetHostedVersion(ctx, "npm", "left-pad", "1.0.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing version: %v", err)
	}
	if _, err := s.GetHostedFile(ctx, "npm", "left-pad/-/left-pad-1.0.0.tgz"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing file: %v", err)
	}
	if vs, err := s.ListHostedVersions(ctx, "npm", "left-pad"); err != nil || vs == nil || len(vs) != 0 {
		t.Fatalf("no versions = %v, %v", vs, err)
	}
	if vs, err := s.ListHostedVersionSummaries(ctx, "npm", "left-pad"); err != nil || vs == nil || len(vs) != 0 {
		t.Fatalf("no version summaries = %v, %v", vs, err)
	}
	if tags, err := s.GetHostedDistTags(ctx, "npm", "left-pad"); err != nil || tags == nil || len(tags) != 0 {
		t.Fatalf("no tags = %v, %v", tags, err)
	}

	// An npm publish: a version, its tarball and dist-tags.
	f1 := hostedFile("left-pad/-/left-pad-1.0.0.tgz", "one")
	f1.Version = "ignored: set from the publish"
	res, err := s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: "left-pad",
		Version:  &HostedVersion{Version: "1.0.0", Metadata: []byte(`{"name": "left-pad", "version": "1.0.0"}`)},
		Files:    []HostedFile{f1},
		DistTags: map[string]string{"latest": "1.0.0", "stable": "1.0.0"},
		Actor:    "ci", Time: t0})
	if err != nil || res.Replaced || res.Superseded != nil {
		t.Fatalf("publish = %+v, %v", res, err)
	}
	v, err := s.GetHostedVersion(ctx, "npm", "left-pad", "1.0.0")
	if err != nil || v.Repo != "npm" || v.Name != "left-pad" || v.Version != "1.0.0" || v.Deprecated != "" ||
		!v.CreatedAt.Equal(us(t0)) || v.CreatedAt.Location() != time.UTC || v.CreatedBy != "ci" ||
		!sameJSON(t, v.Metadata, []byte(`{"version":"1.0.0","name":"left-pad"}`)) {
		t.Fatalf("version = %+v, %v", v, err)
	}
	got, err := s.GetHostedFile(ctx, "npm", f1.Path)
	want := f1
	want.Repo, want.Name, want.Version, want.CreatedAt, want.CreatedBy = "npm", "left-pad", "1.0.0", us(t0), "ci"
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("file = %+v, %v; want %+v", got, err, want)
	}
	if tags, err := s.GetHostedDistTags(ctx, "npm", "left-pad"); err != nil || !maps.Equal(tags, map[string]string{"latest": "1.0.0", "stable": "1.0.0"}) {
		t.Fatalf("tags = %v, %v", tags, err)
	}

	// Publishing it again without redeploy fails and writes nothing, even
	// the parts that are new.
	_, err = s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: "left-pad",
		Version: &HostedVersion{Version: "1.0.0", Metadata: []byte(`{"v": 2}`)},
		Files:   []HostedFile{hostedFile("left-pad/-/new.tgz", "x")}, Actor: "ci", Time: t0.Add(time.Hour)})
	var exists *ExistsError
	if !errors.As(err, &exists) || !errors.Is(err, ErrExists) || !errors.Is(err, ErrConflict) ||
		*exists != (ExistsError{Repo: "npm", Name: "left-pad", Version: "1.0.0"}) || !strings.Contains(err.Error(), "version 1.0.0 already exists") {
		t.Fatalf("republish err = %v", err)
	}
	if _, err := s.GetHostedFile(ctx, "npm", "left-pad/-/new.tgz"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused publish wrote a file: %v", err)
	}
	// A new version whose file path is taken fails the same way.
	_, err = s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: "left-pad",
		Version: &HostedVersion{Version: "2.0.0"}, Files: []HostedFile{hostedFile(f1.Path, "y")}, Actor: "ci", Time: t0})
	if !errors.As(err, &exists) || exists.Path != f1.Path || !strings.Contains(err.Error(), "file") {
		t.Fatalf("taken path err = %v", err)
	}
	if _, err := s.GetHostedVersion(ctx, "npm", "left-pad", "2.0.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused publish wrote a version: %v", err)
	}

	// Redeploy replaces the version and the file.
	f1b := hostedFile(f1.Path, "one again")
	f1b.SHA512 = nil
	res, err = s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: "left-pad",
		Version: &HostedVersion{Version: "1.0.0", Metadata: []byte(`{"v": 2}`), Deprecated: "old"},
		Files:   []HostedFile{f1b}, Redeploy: true, Actor: "cd", Time: t0.Add(time.Hour)})
	if err != nil || !res.Replaced {
		t.Fatalf("redeploy = %+v, %v", res, err)
	}
	if v, err := s.GetHostedVersion(ctx, "npm", "left-pad", "1.0.0"); err != nil || !sameJSON(t, v.Metadata, []byte(`{"v":2}`)) ||
		v.Deprecated != "old" || v.CreatedBy != "cd" || !v.CreatedAt.Equal(us(t0.Add(time.Hour))) {
		t.Fatalf("redeployed version = %+v, %v", v, err)
	}
	if f, err := s.GetHostedFile(ctx, "npm", f1.Path); err != nil || f.Digest != f1b.Digest || f.SHA512 != nil || f.CreatedBy != "cd" {
		t.Fatalf("redeployed file = %+v, %v", f, err)
	}
	// Redeploy of nothing that exists replaces nothing; no metadata is {}.
	res, err = s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: "left-pad", Version: &HostedVersion{Version: "0.9.0"},
		Files: []HostedFile{hostedFile("left-pad/-/left-pad-0.9.0.tgz", "zero")}, Redeploy: true, Actor: "ci", Time: t0.Add(-time.Hour)})
	if err != nil || res.Replaced {
		t.Fatalf("redeploy of new = %+v, %v", res, err)
	}
	vs, err := s.ListHostedVersions(ctx, "npm", "left-pad")
	if err != nil || len(vs) != 2 || vs[0].Version != "0.9.0" || vs[1].Version != "1.0.0" || !sameJSON(t, vs[0].Metadata, []byte(`{}`)) {
		t.Fatalf("versions = %+v, %v", vs, err)
	}
	sums, err := s.ListHostedVersionSummaries(ctx, "npm", "left-pad")
	if err != nil || len(sums) != 2 {
		t.Fatalf("version summaries = %+v, %v", sums, err)
	}
	for i, v := range vs {
		if want := (HostedVersionSummary{Version: v.Version, Deprecated: v.Deprecated, CreatedAt: v.CreatedAt}); sums[i] != want {
			t.Fatalf("version summary %d = %+v, want %+v", i, sums[i], want)
		}
	}
	mustPut := func(repo, name string) {
		t.Helper()
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: repo, Name: name, Version: &HostedVersion{Version: "3.0.0"}, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	mustPut("summaries", "left-pad")
	mustPut("summaries", "unasked")
	mustPut("npm", "right-pad")
	of, err := s.ListHostedVersionSummariesOf(ctx, "npm", []string{"right-pad", "left-pad", "left-pad", "absent", "\x00"})
	if err != nil || len(of) != 2 || !slices.Equal(of["left-pad"], sums) || len(of["right-pad"]) != 1 || of["right-pad"][0].Version != "3.0.0" {
		t.Fatalf("version summaries of several = %+v, %v; want %+v for left-pad", of, err, sums)
	}
	for _, names := range [][]string{nil, {"\x00"}} {
		if of, err := s.ListHostedVersionSummariesOf(ctx, "npm", names); err != nil || of == nil || len(of) != 0 {
			t.Fatalf("version summaries of %q = %+v, %v", names, of, err)
		}
	}
	if _, err := s.DeleteHostedPackage(ctx, "npm", "right-pad"); err != nil {
		t.Fatal(err)
	}

	// A PyPI release: each file uploaded on its own, added to the version.
	for i, file := range []string{"six-1.0.tar.gz", "six-1.0-py3-none-any.whl"} {
		res, err := s.PutHosted(ctx, HostedPublish{Repo: "pypi", Name: "six",
			Version:      &HostedVersion{Version: "1.0", Metadata: fmt.Appendf(nil, `{"upload": %d}`, i)},
			AddToVersion: true, Files: []HostedFile{hostedFile("six/1.0/"+file, file)}, Actor: "ci", Time: t0.Add(time.Duration(i) * time.Minute)})
		if err != nil || res.Replaced {
			t.Fatalf("upload %s = %+v, %v", file, res, err)
		}
	}
	if v, err := s.GetHostedVersion(ctx, "pypi", "six", "1.0"); err != nil || !sameJSON(t, v.Metadata, []byte(`{"upload":0}`)) || !v.CreatedAt.Equal(us(t0)) {
		t.Fatalf("added-to version = %+v, %v; want the first upload's", v, err)
	}
	// Adding a file that exists is still refused without redeploy.
	_, err = s.PutHosted(ctx, HostedPublish{Repo: "pypi", Name: "six", Version: &HostedVersion{Version: "1.0"}, AddToVersion: true,
		Files: []HostedFile{hostedFile("six/1.0/six-1.0.tar.gz", "again")}, Actor: "ci", Time: t0})
	if !errors.As(err, &exists) || exists.Path != "six/1.0/six-1.0.tar.gz" || exists.Version != "1.0" {
		t.Fatalf("re-upload err = %v", err)
	}

	// A generic file: no version.
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "files", Name: "releases/app.tar.gz",
		Files: []HostedFile{hostedFile("releases/app.tar.gz", "app")}, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"releases/b/x", "releases/a", "other/x", "releasesx"} {
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: "files", Name: p, Files: []HostedFile{hostedFile(p, p)}, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	if f, err := s.GetHostedFile(ctx, "files", "releases/app.tar.gz"); err != nil || f.Version != "" || f.Name != "releases/app.tar.gz" {
		t.Fatalf("generic file = %+v, %v", f, err)
	}

	listFiles := func(f HostedFileFilter) []string {
		t.Helper()
		fs, err := s.ListHostedFiles(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		return paths(fs)
	}
	for _, tt := range []struct {
		f    HostedFileFilter
		want []string
	}{
		{HostedFileFilter{Repo: "files"}, []string{"other/x", "releases/a", "releases/app.tar.gz", "releases/b/x", "releasesx"}},
		{HostedFileFilter{Repo: "files", Prefix: "releases/"}, []string{"releases/a", "releases/app.tar.gz", "releases/b/x"}},
		{HostedFileFilter{Repo: "files", Prefix: "releases/", Limit: 2}, []string{"releases/a", "releases/app.tar.gz"}},
		{HostedFileFilter{Repo: "files", Prefix: "releases/", After: "releases/app.tar.gz"}, []string{"releases/b/x"}},
		{HostedFileFilter{Repo: "files", After: "releases/b/x"}, []string{"releasesx"}},
		{HostedFileFilter{Repo: "files", Name: "other/x"}, []string{"other/x"}},
		{HostedFileFilter{Repo: "pypi", Name: "six"}, []string{"six/1.0/six-1.0-py3-none-any.whl", "six/1.0/six-1.0.tar.gz"}},
		{HostedFileFilter{Repo: "npm", Name: "six"}, []string{}},
		{HostedFileFilter{}, []string{}},
		{HostedFileFilter{Repo: "files", Prefix: "\x00"}, []string{}},
	} {
		if got := listFiles(tt.f); !slices.Equal(got, tt.want) {
			t.Errorf("ListHostedFiles(%+v) = %q, want %q", tt.f, got, tt.want)
		}
	}

	// Names come from versions and from files.
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: "@acme/tool", Version: &HostedVersion{Version: "1.0.0"}, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		f    HostedNameFilter
		want []string
	}{
		{HostedNameFilter{Repo: "npm"}, []string{"@acme/tool", "left-pad"}},
		{HostedNameFilter{Repo: "npm", Limit: 1}, []string{"@acme/tool"}},
		{HostedNameFilter{Repo: "npm", After: "@acme/tool"}, []string{"left-pad"}},
		{HostedNameFilter{Repo: "npm", Prefix: "@acme/"}, []string{"@acme/tool"}},
		{HostedNameFilter{Repo: "files", Prefix: "releases"}, []string{"releases/a", "releases/app.tar.gz", "releases/b/x", "releasesx"}},
		{HostedNameFilter{Repo: "pypi"}, []string{"six"}},
		{HostedNameFilter{Repo: "nope"}, []string{}},
		{HostedNameFilter{}, []string{}},
		{HostedNameFilter{Repo: "npm", After: "\xff\xfe"}, []string{}},
	} {
		got, err := s.ListHostedNames(ctx, tt.f)
		if err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("ListHostedNames(%+v) = %q, %v; want %q", tt.f, got, err, tt.want)
		}
	}
}

func testHostedDelete(t *testing.T, s Store) {
	ctx := context.Background()
	publish := func(name, version string, files ...string) {
		t.Helper()
		var fs []HostedFile
		for _, f := range files {
			fs = append(fs, hostedFile(f, f))
		}
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: name, Version: &HostedVersion{Version: version},
			Files: fs, DistTags: map[string]string{version: version}, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	publish("a", "1", "a/-/a-1.tgz", "a/-/a-1.extra")
	publish("a", "2", "a/-/a-2.tgz")
	publish("b", "1", "b/-/b-1.tgz")

	// Dist-tags.
	if err := s.SetHostedDistTag(ctx, "npm", "a", "latest", "2"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHostedDistTag(ctx, "npm", "a", "latest", "1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHostedDistTag(ctx, "npm", "a", "next", "3"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("tag of a missing version: %v", err)
	}
	if err := s.SetHostedDistTag(ctx, "npm", "a", "", "1"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty tag: %v", err)
	}
	if err := s.SetHostedDistTag(ctx, "npm", "a", "t", "\x00"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unstorable version: %v", err)
	}
	if tags, _ := s.GetHostedDistTags(ctx, "npm", "a"); !maps.Equal(tags, map[string]string{"1": "1", "2": "2", "latest": "1"}) {
		t.Fatalf("tags = %v", tags)
	}
	if err := s.DeleteHostedDistTag(ctx, "npm", "a", "2"); err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"2", "", "\x00"} {
		if err := s.DeleteHostedDistTag(ctx, "npm", "a", tag); !errors.Is(err, ErrNotFound) {
			t.Fatalf("delete missing tag %q: %v", tag, err)
		}
	}

	// Deprecation.
	if err := s.SetHostedDeprecated(ctx, "npm", "a", "1", "use 2"); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.GetHostedVersion(ctx, "npm", "a", "1"); v.Deprecated != "use 2" {
		t.Fatalf("deprecated = %q", v.Deprecated)
	}
	if err := s.SetHostedDeprecated(ctx, "npm", "a", "1", ""); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.GetHostedVersion(ctx, "npm", "a", "1"); v.Deprecated != "" {
		t.Fatalf("undeprecated = %q", v.Deprecated)
	}
	if err := s.SetHostedDeprecated(ctx, "npm", "a", "9", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deprecate missing: %v", err)
	}
	if err := s.SetHostedDeprecated(ctx, "npm", "a", "1", "bad\x00"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("deprecate with NUL: %v", err)
	}

	// Deleting one file keeps its version.
	f, err := s.DeleteHostedFile(ctx, "npm", "a/-/a-1.extra")
	if err != nil || f.Path != "a/-/a-1.extra" || f.Version != "1" || f.Digest != blob.Sum([]byte("a/-/a-1.extra")) {
		t.Fatalf("delete file = %+v, %v", f, err)
	}
	if _, err := s.DeleteHostedFile(ctx, "npm", "a/-/a-1.extra"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing file: %v", err)
	}
	if _, err := s.GetHostedVersion(ctx, "npm", "a", "1"); err != nil {
		t.Fatalf("version of a deleted file: %v", err)
	}

	// Deleting the last file of a version deletes the version and the
	// tags naming it, in the same transaction.
	publish("c", "1", "c/1/c-1.tar.gz", "c/1/c-1.whl")
	if f, err := s.DeleteHostedFile(ctx, "npm", "c/1/c-1.whl"); err != nil || f.Version != "1" {
		t.Fatalf("delete one of two files = %+v, %v", f, err)
	}
	if _, err := s.GetHostedVersion(ctx, "npm", "c", "1"); err != nil {
		t.Fatalf("version with a file left: %v", err)
	}
	if f, err := s.DeleteHostedFile(ctx, "npm", "c/1/c-1.tar.gz"); err != nil || f.Path != "c/1/c-1.tar.gz" {
		t.Fatalf("delete last file = %+v, %v", f, err)
	}
	if _, err := s.GetHostedVersion(ctx, "npm", "c", "1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("version of a deleted last file: %v", err)
	}
	if tags, _ := s.GetHostedDistTags(ctx, "npm", "c"); len(tags) != 0 {
		t.Fatalf("tags of a version pruned with its last file = %v", tags)
	}
	if names, _ := s.ListHostedNames(ctx, HostedNameFilter{Repo: "npm", Prefix: "c"}); len(names) != 0 {
		t.Fatalf("names after pruning = %q", names)
	}

	// Deleting a version deletes its files and the tags naming it.
	files, err := s.DeleteHostedVersion(ctx, "npm", "a", "1")
	if err != nil || !slices.Equal(paths(files), []string{"a/-/a-1.tgz"}) || files[0].Repo != "npm" {
		t.Fatalf("delete version = %+v, %v", files, err)
	}
	if tags, _ := s.GetHostedDistTags(ctx, "npm", "a"); !maps.Equal(tags, map[string]string{}) {
		t.Fatalf("tags after deleting their version = %v", tags)
	}
	if _, err := s.DeleteHostedVersion(ctx, "npm", "a", "1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing version: %v", err)
	}
	if fs, _ := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "npm"}); !slices.Equal(paths(fs), []string{"a/-/a-2.tgz", "b/-/b-1.tgz"}) {
		t.Fatalf("files = %q", paths(fs))
	}

	// Deleting a package deletes everything of it, and only of it.
	files, err = s.DeleteHostedPackage(ctx, "npm", "a")
	if err != nil || !slices.Equal(paths(files), []string{"a/-/a-2.tgz"}) {
		t.Fatalf("delete package = %+v, %v", files, err)
	}
	if vs, _ := s.ListHostedVersions(ctx, "npm", "a"); len(vs) != 0 {
		t.Fatalf("versions after package delete = %+v", vs)
	}
	if _, err := s.DeleteHostedPackage(ctx, "npm", "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing package: %v", err)
	}
	if names, _ := s.ListHostedNames(ctx, HostedNameFilter{Repo: "npm"}); !slices.Equal(names, []string{"b"}) {
		t.Fatalf("names = %q", names)
	}
	if tags, _ := s.GetHostedDistTags(ctx, "npm", "b"); !maps.Equal(tags, map[string]string{"1": "1"}) {
		t.Fatalf("b's tags = %v", tags)
	}
	// A package of files only (generic) deletes too.
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "g", Name: "x", Files: []HostedFile{hostedFile("x", "x")}, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if files, err := s.DeleteHostedPackage(ctx, "g", "x"); err != nil || len(files) != 1 {
		t.Fatalf("delete file-only package = %+v, %v", files, err)
	}
}

func testHostedValidation(t *testing.T, s Store) {
	ctx := context.Background()
	good := hostedFile("p", "c")
	withFile := func(mod func(*HostedFile)) []HostedFile {
		f := good
		mod(&f)
		return []HostedFile{f}
	}
	v1 := &HostedVersion{Version: "1"}
	for name, p := range map[string]HostedPublish{
		"no repo":                {Name: "n", Files: []HostedFile{good}, Actor: "a", Time: t0},
		"no name":                {Repo: "r", Files: []HostedFile{good}, Actor: "a", Time: t0},
		"no actor":               {Repo: "r", Name: "n", Files: []HostedFile{good}, Time: t0},
		"no time":                {Repo: "r", Name: "n", Files: []HostedFile{good}, Actor: "a"},
		"nothing":                {Repo: "r", Name: "n", Actor: "a", Time: t0},
		"tags without version":   {Repo: "r", Name: "n", Files: []HostedFile{good}, DistTags: map[string]string{"latest": "1"}, Actor: "a", Time: t0},
		"add without version":    {Repo: "r", Name: "n", Files: []HostedFile{good}, AddToVersion: true, Actor: "a", Time: t0},
		"tag of other version":   {Repo: "r", Name: "n", Version: v1, DistTags: map[string]string{"latest": "2"}, Actor: "a", Time: t0},
		"empty tag":              {Repo: "r", Name: "n", Version: v1, DistTags: map[string]string{"": "1"}, Actor: "a", Time: t0},
		"unstorable tag":         {Repo: "r", Name: "n", Version: v1, DistTags: map[string]string{"\xff": "1"}, Actor: "a", Time: t0},
		"unstorable name":        {Repo: "r", Name: "n\x00", Files: []HostedFile{good}, Actor: "a", Time: t0},
		"empty version":          {Repo: "r", Name: "n", Version: &HostedVersion{}, Actor: "a", Time: t0},
		"metadata array":         {Repo: "r", Name: "n", Version: &HostedVersion{Version: "1", Metadata: []byte(`[]`)}, Actor: "a", Time: t0},
		"metadata NUL":           {Repo: "r", Name: "n", Version: &HostedVersion{Version: "1", Metadata: []byte(`{"a": "\u0000"}`)}, Actor: "a", Time: t0},
		"metadata NUL key":       {Repo: "r", Name: "n", Version: &HostedVersion{Version: "1", Metadata: []byte(`{"\u0000": 1}`)}, Actor: "a", Time: t0},
		"metadata surrogate":     {Repo: "r", Name: "n", Version: &HostedVersion{Version: "1", Metadata: []byte(`{"a": ["x\ud800"]}`)}, Actor: "a", Time: t0},
		"metadata low first":     {Repo: "r", Name: "n", Version: &HostedVersion{Version: "1", Metadata: []byte(`{"a": "\udc00\ud800"}`)}, Actor: "a", Time: t0},
		"metadata bad pair":      {Repo: "r", Name: "n", Version: &HostedVersion{Version: "1", Metadata: []byte(`{"a": "\ud800\u0041"}`)}, Actor: "a", Time: t0},
		"metadata invalid UTF8":  {Repo: "r", Name: "n", Version: &HostedVersion{Version: "1", Metadata: []byte("{\"a\": \"\xff\"}")}, Actor: "a", Time: t0},
		"same file, new version": {Repo: "r", Name: "n", Version: v1, Files: []HostedFile{good}, SameFile: func(_, _ HostedFile) bool { return true }, Actor: "a", Time: t0},
		"check, new version":     {Repo: "r", Name: "n", Version: v1, Files: []HostedFile{good}, CheckVersion: func(HostedVersion) error { return nil }, Actor: "a", Time: t0},
		"deprecated NUL":         {Repo: "r", Name: "n", Version: &HostedVersion{Version: "1", Deprecated: "\x00"}, Actor: "a", Time: t0},
		"duplicate paths":        {Repo: "r", Name: "n", Files: []HostedFile{good, good}, Actor: "a", Time: t0},
		"no path":                {Repo: "r", Name: "n", Files: withFile(func(f *HostedFile) { f.Path = "" }), Actor: "a", Time: t0},
		"zero digest":            {Repo: "r", Name: "n", Files: withFile(func(f *HostedFile) { f.Digest = blob.Digest{} }), Actor: "a", Time: t0},
		"negative size":          {Repo: "r", Name: "n", Files: withFile(func(f *HostedFile) { f.Size = -1 }), Actor: "a", Time: t0},
		"short sha1":             {Repo: "r", Name: "n", Files: withFile(func(f *HostedFile) { f.SHA1 = f.SHA1[:19] }), Actor: "a", Time: t0},
		"short sha512":           {Repo: "r", Name: "n", Files: withFile(func(f *HostedFile) { f.SHA512 = f.SHA512[:63] }), Actor: "a", Time: t0},
		"unstorable path":        {Repo: "r", Name: "n", Files: withFile(func(f *HostedFile) { f.Path = "\xff" }), Actor: "a", Time: t0},
		"unstorable type":        {Repo: "r", Name: "n", Files: withFile(func(f *HostedFile) { f.ContentType = "\x00" }), Actor: "a", Time: t0},
	} {
		if _, err := s.PutHosted(ctx, p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	if names, _ := s.ListHostedNames(ctx, HostedNameFilter{Repo: "r"}); len(names) != 0 {
		t.Fatalf("invalid publishes wrote %q", names)
	}
	// Reads of values that are not storable find nothing.
	bad := "\x00"
	if _, err := s.GetHostedVersion(ctx, bad, "n", "1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetHostedVersion: %v", err)
	}
	if _, err := s.GetHostedFile(ctx, "r", bad); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetHostedFile: %v", err)
	}
	if vs, err := s.ListHostedVersions(ctx, "r", bad); err != nil || len(vs) != 0 {
		t.Errorf("ListHostedVersions: %v, %v", vs, err)
	}
	if vs, err := s.ListHostedVersionSummaries(ctx, "r", bad); err != nil || len(vs) != 0 {
		t.Errorf("ListHostedVersionSummaries: %v, %v", vs, err)
	}
	if tags, err := s.GetHostedDistTags(ctx, bad, "n"); err != nil || len(tags) != 0 {
		t.Errorf("GetHostedDistTags: %v, %v", tags, err)
	}
	if err := s.SetHostedDeprecated(ctx, "r", "n", bad, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetHostedDeprecated: %v", err)
	}
	if _, err := s.DeleteHostedVersion(ctx, "r", bad, "1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteHostedVersion: %v", err)
	}
	if _, err := s.DeleteHostedFile(ctx, bad, "p"); !errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteHostedFile: %v", err)
	}
	if _, err := s.DeleteHostedPackage(ctx, "r", bad); !errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteHostedPackage: %v", err)
	}
	if err := s.DeleteHostedDistTag(ctx, "r", "n", bad); !errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteHostedDistTag: %v", err)
	}
}

// testHostedConcurrent races publishes of the same new version (and of the
// same new generic file) without redeploy: exactly one wins, every other
// gets an *ExistsError, and the winner's content is what is stored. Files
// added to one version concurrently all land.
func testHostedConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	const writers = 8
	race := func(publish func(i int) HostedPublish) (winner int) {
		t.Helper()
		var wins, exists atomic.Int32
		var won atomic.Int32
		var wg sync.WaitGroup
		for i := range writers {
			wg.Go(func() {
				_, err := s.PutHosted(ctx, publish(i))
				switch {
				case err == nil:
					wins.Add(1)
					won.Store(int32(i)) //nolint:gosec // i < writers.
				case errors.Is(err, ErrExists):
					exists.Add(1)
				default:
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if wins.Load() != 1 || exists.Load() != writers-1 {
			t.Fatalf("wins %d, exists %d; want 1 and %d", wins.Load(), exists.Load(), writers-1)
		}
		return int(won.Load())
	}

	w := race(func(i int) HostedPublish {
		return HostedPublish{Repo: "npm", Name: "race", Version: &HostedVersion{Version: "1.0.0", Metadata: fmt.Appendf(nil, `{"writer": %d}`, i)},
			Files: []HostedFile{hostedFile("race/-/race-1.0.0.tgz", fmt.Sprint(i))}, DistTags: map[string]string{"latest": "1.0.0"},
			Actor: fmt.Sprint(i), Time: t0}
	})
	v, err := s.GetHostedVersion(ctx, "npm", "race", "1.0.0")
	if err != nil || !sameJSON(t, v.Metadata, fmt.Appendf(nil, `{"writer": %d}`, w)) || v.CreatedBy != fmt.Sprint(w) {
		t.Fatalf("stored version = %+v, %v; want writer %d's", v, err, w)
	}
	if f, err := s.GetHostedFile(ctx, "npm", "race/-/race-1.0.0.tgz"); err != nil || f.Digest != blob.Sum([]byte(fmt.Sprint(w))) {
		t.Fatalf("stored file = %+v, %v; want writer %d's", f, err, w)
	}

	w = race(func(i int) HostedPublish {
		return HostedPublish{Repo: "files", Name: "bin/tool", Files: []HostedFile{hostedFile("bin/tool", fmt.Sprint(i))}, Actor: "ci", Time: t0}
	})
	if f, err := s.GetHostedFile(ctx, "files", "bin/tool"); err != nil || f.Digest != blob.Sum([]byte(fmt.Sprint(w))) {
		t.Fatalf("stored generic file = %+v, %v; want writer %d's", f, err, w)
	}

	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			name := fmt.Sprintf("pkg/1.0/pkg-1.0-%d.whl", i)
			if _, err := s.PutHosted(ctx, HostedPublish{Repo: "pypi", Name: "pkg", Version: &HostedVersion{Version: "1.0"}, AddToVersion: true,
				Files: []HostedFile{hostedFile(name, name)}, Actor: "ci", Time: t0}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if fs, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "pypi", Name: "pkg"}); err != nil || len(fs) != writers {
		t.Fatalf("files added concurrently = %d, %v; want %d", len(fs), err, writers)
	}
}

// testHostedKeepNewerFileTimes replaces a file with ones dated earlier
// and later: with KeepNewerFileTimes the path's time never goes back,
// whether the time is the publish's or the file's own (an import's);
// without it the replacement's time is stored as before.
func testHostedKeepNewerFileTimes(t *testing.T, s Store) {
	ctx := t.Context()
	const path = "repodata/updateinfo.xml"
	put := func(content string, at time.Time, keepFileTimes, keepNewer bool) {
		t.Helper()
		f := hostedFile(path, content)
		if keepFileTimes {
			f.CreatedAt, f.CreatedBy = at, "importer"
		}
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: "rpms", Name: path, Version: &HostedVersion{Version: "current"},
			Files: []HostedFile{f}, Redeploy: true, KeepFileTimes: keepFileTimes, KeepNewerFileTimes: keepNewer, Actor: "ci", Time: at}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(what, content string, at time.Time) {
		t.Helper()
		f, err := s.GetHostedFile(ctx, "rpms", path)
		if err != nil || f.Digest != hostedFile(path, content).Digest || !f.CreatedAt.Equal(us(at)) {
			t.Fatalf("%s: file = %+v, %v; want %q dated %s", what, f, err, content, at)
		}
	}
	put("one", t0, false, true)
	want("first", "one", t0)
	put("two", t0.Add(-time.Hour), false, true)
	want("an earlier publish", "two", t0)
	put("three", t0.Add(-48*time.Hour), true, true)
	want("an earlier import", "three", t0)
	put("four", t0.Add(time.Hour), false, true)
	want("a later publish", "four", t0.Add(time.Hour))
	put("five", t0, false, false)
	want("without it", "five", t0)
}

// testHostedRevision walks a repository through every kind of write and
// checks its revision marker after each: never earlier than the store's
// clock when the write began, never earlier than a file the write
// carried, and never back, whatever times the files carry (an import
// replacing a file with one uploaded earlier, a publish dated before the
// one it follows). A write that changes no file leaves it alone, and so
// does a write to another repository.
func testHostedRevision(t *testing.T, s Store) {
	ctx := t.Context()
	rev := func(repo string) time.Time {
		t.Helper()
		at, err := s.HostedRevision(ctx, repo)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	if at := rev("rev-none"); !at.IsZero() {
		t.Errorf("a repository never written to has the revision %v", at)
	}
	if at, err := s.HostedRevision(ctx, "rev\x00"); err != nil || !at.IsZero() {
		t.Errorf("a repository that is not storable has the revision %v, %v", at, err)
	}
	// step runs a write to rev-a and checks the marker moved to the
	// clock (the store's is this host's) and not back.
	last := rev("rev-a")
	step := func(what string, write func()) {
		t.Helper()
		began := us(time.Now())
		write()
		at := rev("rev-a")
		if at.Before(began) {
			t.Errorf("%s: the revision %v is before the write began (%v)", what, at, began)
		}
		if at.Before(last) {
			t.Errorf("%s: the revision went back: %v after %v", what, at, last)
		}
		last = at
	}
	put := func(path, content string, at time.Time, keepFileTimes bool) {
		t.Helper()
		f := hostedFile(path, content)
		if keepFileTimes {
			f.CreatedAt, f.CreatedBy = at, "importer"
		}
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: "rev-a", Name: "pkg", Version: &HostedVersion{Version: "1.0"},
			Files: []HostedFile{f}, Redeploy: true, AddToVersion: true, KeepFileTimes: keepFileTimes, Actor: "ci", Time: at}); err != nil {
			t.Fatal(err)
		}
	}
	step("a publish", func() { put("Packages/a.rpm", "a1", time.Now(), false) })
	step("a publish dated earlier", func() { put("Packages/b.rpm", "b1", t0.Add(-time.Hour), false) })
	step("an import replacing a file with an older one", func() { put("Packages/a.rpm", "a0", t0.Add(-48*time.Hour), true) })
	// A replica whose clock is ahead: the marker is never earlier than a
	// file, and later writes do not take it back.
	ahead := us(time.Now().Add(24 * time.Hour))
	step("a publish dated ahead", func() { put("Packages/c.rpm", "c1", ahead, false) })
	if last.Before(ahead) {
		t.Errorf("the revision %v is before a file of the repository (%v)", last, ahead)
	}
	step("a deletion", func() {
		if _, err := s.DeleteHostedFile(ctx, "rev-a", "Packages/c.rpm"); err != nil {
			t.Fatal(err)
		}
	})
	if last.Before(ahead) {
		t.Errorf("the revision went back to %v after deleting the newest file (%v)", last, ahead)
	}

	// The clock from here on: a fresh repository.
	stepIn := func(repo, what string, write func()) {
		t.Helper()
		before, began := rev(repo), us(time.Now())
		write()
		if at := rev(repo); at.Before(began) || at.Before(before) {
			t.Errorf("%s: the revision of %s is %v; the write began at %v and it was %v", what, repo, at, began, before)
		}
	}
	src := publishForPromotion(t, s, "rev-b", "lib", "1.0", "ci", t0, "lib/1.0/f", "one")
	if at := rev("rev-b"); at.Before(us(t0)) || at.IsZero() {
		t.Errorf("the revision after a first publish is %v", at)
	}
	other := rev("rev-a")
	stepIn("rev-c", "a promotion into it", func() {
		if _, err := s.PromoteHosted(ctx, promotion(s, "rev-b", "rev-c", "lib", "1.0", src)); err != nil {
			t.Fatal(err)
		}
	})
	stepIn("rev-c", "deleting a version", func() {
		if _, err := s.DeleteHostedVersion(ctx, "rev-c", "lib", "1.0"); err != nil {
			t.Fatal(err)
		}
	})
	moved := promotion(s, "rev-b", "rev-c", "lib", "1.0", src)
	moved.Move = true
	stepIn("rev-b", "a move out of it", func() {
		if _, err := s.PromoteHosted(ctx, moved); err != nil {
			t.Fatal(err)
		}
	})
	stepIn("rev-c", "deleting a package", func() {
		if _, err := s.DeleteHostedPackage(ctx, "rev-c", "lib"); err != nil {
			t.Fatal(err)
		}
	})
	if at := rev("rev-a"); !at.Equal(other) {
		t.Errorf("writes to other repositories moved the revision of rev-a from %v to %v", other, at)
	}

	// Writes that change no file: a refused publish, a missing file.
	before := rev("rev-a")
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "rev-a", Name: "pkg", Version: &HostedVersion{Version: "1.0"},
		Files: []HostedFile{hostedFile("Packages/a.rpm", "a2")}, Actor: "ci", Time: time.Now()}); !errors.Is(err, ErrExists) {
		t.Fatalf("a publish over a file without redeploy: %v", err)
	}
	if _, err := s.DeleteHostedFile(ctx, "rev-a", "Packages/none.rpm"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleting a missing file: %v", err)
	}
	if at := rev("rev-a"); !at.Equal(before) {
		t.Errorf("writes that changed nothing moved the revision from %v to %v", before, at)
	}
}

// testHostedExactFiles replaces a version with ExactFiles: the files of
// the version the publish does not list are removed and returned, files
// of another version stay, the bytes removed count for the quota of the
// same write, a new version removes nothing, and a ListHostedFiles filter
// by version returns only that version's files.
func testHostedExactFiles(t *testing.T, s Store) {
	ctx := t.Context()
	put := func(version string, exact bool, maxBytes int64, contents ...string) (HostedPutResult, error) {
		t.Helper()
		var files []HostedFile
		for _, c := range contents {
			files = append(files, hostedFile("lib/"+version+"/"+c, c))
		}
		return s.PutHosted(ctx, HostedPublish{Repo: "exact", Name: "lib", Version: &HostedVersion{Version: version},
			Files: files, Redeploy: true, ExactFiles: exact, Actor: "ci", Time: t0, MaxBytes: maxBytes})
	}
	list := func(version string) []string {
		t.Helper()
		fs, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "exact", Name: "lib", Version: version})
		if err != nil {
			t.Fatal(err)
		}
		return paths(fs)
	}
	if res, err := put("1", true, 0, "aaaa", "bbbb", "cccc"); err != nil || len(res.Removed) != 0 {
		t.Fatalf("new version = %+v, %v", res, err)
	}
	if _, err := put("2", false, 0, "dddd"); err != nil {
		t.Fatal(err)
	}
	// Without ExactFiles a redeploy leaves the files it does not list.
	if res, err := put("1", false, 0, "aaaa"); err != nil || len(res.Removed) != 0 || len(list("1")) != 3 {
		t.Fatalf("plain redeploy = %+v, %v; files %v", res, err, list("1"))
	}
	// The repository holds 16 bytes. Dropping 8 and adding 6 fits a quota
	// of 14 only if the removed bytes are free to the same write.
	res, err := put("1", true, 14, "aaaa", "eeeeee")
	if err != nil {
		t.Fatalf("exact redeploy: %v", err)
	}
	if got := paths(res.Removed); !slices.Equal(got, []string{"lib/1/bbbb", "lib/1/cccc"}) || !res.Replaced {
		t.Errorf("Removed = %v, Replaced %v", got, res.Replaced)
	}
	if got := list("1"); !slices.Equal(got, []string{"lib/1/aaaa", "lib/1/eeeeee"}) {
		t.Errorf("version 1 holds %v", got)
	}
	if got := list("2"); !slices.Equal(got, []string{"lib/2/dddd"}) {
		t.Errorf("version 2 holds %v", got)
	}
	if u, err := s.GetUsage(ctx, "exact"); err != nil || u.Bytes != 14 || u.Files != 3 {
		t.Errorf("usage = %+v, %v; want 14 bytes in 3 files", u, err)
	}
	// Over the quota: nothing is removed either.
	var qe *QuotaError
	if _, err := put("1", true, 14, "ffffffffffffffff"); !errors.As(err, &qe) {
		t.Fatalf("over quota = %v", err)
	}
	if got := list("1"); len(got) != 2 {
		t.Errorf("after a refused write version 1 holds %v", got)
	}
	for name, p := range map[string]HostedPublish{
		"no version":     {Repo: "exact", Name: "lib", Files: []HostedFile{hostedFile("x", "x")}, ExactFiles: true, Actor: "ci", Time: t0},
		"add to version": {Repo: "exact", Name: "lib", Version: &HostedVersion{Version: "1"}, AddToVersion: true, ExactFiles: true, Actor: "ci", Time: t0},
	} {
		if _, err := s.PutHosted(ctx, p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

// testHostedCheckVersion adds files to one version at once, each of which
// refuses to join metadata other than its own: only files that agree are
// stored, and a refused one changes nothing.
func testHostedCheckVersion(t *testing.T, s Store) {
	ctx := context.Background()
	errOther := errors.New("other metadata")
	upload := func(path, build string) error {
		md := fmt.Appendf(nil, `{"build": %q}`, build)
		_, err := s.PutHosted(ctx, HostedPublish{Repo: "conda", Name: "web", Version: &HostedVersion{Version: "1", Metadata: md}, AddToVersion: true,
			CheckVersion: func(v HostedVersion) error {
				if v.Version != "1" || !sameJSON(t, v.Metadata, md) {
					return errOther
				}
				return nil
			},
			Files: []HostedFile{hostedFile(path, path)}, Actor: "ci", Time: t0})
		return err
	}
	const writers = 8
	var stored atomic.Int32
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			switch err := upload(fmt.Sprintf("web/%d", i), fmt.Sprint(i%2)); {
			case err == nil:
				stored.Add(1)
			case !errors.Is(err, errOther):
				t.Error(err)
			}
		})
	}
	wg.Wait()
	fs, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "conda"})
	if err != nil || stored.Load() != writers/2 || len(fs) != writers/2 {
		t.Errorf("%d uploads succeeded and %q are stored, %v; want the %d that agree", stored.Load(), paths(fs), err, writers/2)
	}
}

// testHostedSameFile publishes files a SameFile function calls the same
// under different paths: refused without redeploy, superseded with it,
// and one winner when they race. It also round-trips metadata with
// escapes jsonb accepts.
func testHostedSameFile(t *testing.T, s Store) {
	ctx := context.Background()
	// Every sdist of a release is the same file.
	sdist := func(_, _ HostedFile) bool { return true }
	upload := func(path string, redeploy bool) (HostedPutResult, error) {
		return s.PutHosted(ctx, HostedPublish{Repo: "pypi", Name: "acme", Version: &HostedVersion{Version: "1"},
			AddToVersion: true, SameFile: sdist, Files: []HostedFile{hostedFile(path, path)}, Redeploy: redeploy, Actor: "ci", Time: t0})
	}
	if res, err := upload("acme/1/acme-1.0.tar.gz", false); err != nil || res.Replaced || len(res.Superseded) != 0 {
		t.Fatalf("first sdist = %+v, %v", res, err)
	}
	_, err := upload("acme/1/ACME-1.0.zip", false)
	var exists *ExistsError
	if !errors.As(err, &exists) || exists.Path != "acme/1/acme-1.0.tar.gz" || exists.Version != "1" {
		t.Fatalf("second sdist without redeploy: %v", err)
	}
	if _, err := s.GetHostedFile(ctx, "pypi", "acme/1/ACME-1.0.zip"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused sdist was stored: %v", err)
	}
	res, err := upload("acme/1/ACME-1.0.zip", true)
	if err != nil || !res.Replaced || !slices.Equal(paths(res.Superseded), []string{"acme/1/acme-1.0.tar.gz"}) ||
		res.Superseded[0].Digest != blob.Sum([]byte("acme/1/acme-1.0.tar.gz")) {
		t.Fatalf("redeployed sdist = %+v, %v", res, err)
	}
	if fs, _ := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "pypi"}); !slices.Equal(paths(fs), []string{"acme/1/ACME-1.0.zip"}) {
		t.Fatalf("files after superseding = %q", paths(fs))
	}

	// Racing different spellings: one winner.
	const writers = 8
	var wins, conflicts atomic.Int32
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			path := fmt.Sprintf("race/1/race-1.0.%d.tar.gz", i)
			_, err := s.PutHosted(ctx, HostedPublish{Repo: "pypi", Name: "race", Version: &HostedVersion{Version: "1"},
				AddToVersion: true, SameFile: sdist, Files: []HostedFile{hostedFile(path, path)}, Actor: "ci", Time: t0})
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, ErrExists):
				conflicts.Add(1)
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if fs, _ := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "pypi", Name: "race"}); wins.Load() != 1 || conflicts.Load() != writers-1 || len(fs) != 1 {
		t.Fatalf("wins %d, conflicts %d, files %q; want 1, %d, one", wins.Load(), conflicts.Load(), paths(fs), writers-1)
	}

	// Metadata Postgres jsonb takes reads back as the same JSON value.
	for _, md := range []string{`{"a": "\ud83d\ude00"}`, `{"a": "\\u0000"}`, `{"a": "\u00e9\"\\"}`} {
		name := fmt.Sprint("md", len(md))
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: "pypi", Name: name, Version: &HostedVersion{Version: "1", Metadata: []byte(md)},
			Actor: "ci", Time: t0}); err != nil {
			t.Fatalf("metadata %s: %v", md, err)
		}
		if v, err := s.GetHostedVersion(ctx, "pypi", name, "1"); err != nil || !sameJSON(t, v.Metadata, []byte(md)) {
			t.Fatalf("metadata %s read back as %s, %v", md, v.Metadata, err)
		}
	}
}

// testHostedPruneRace races deleting a version's only file with adding
// another file to the version, many times: whatever the order, a file is
// never left without its version, and the version is left only with a
// file.
func testHostedPruneRace(t *testing.T, s Store) {
	ctx := context.Background()
	for i := range 50 {
		ver := fmt.Sprint(i)
		add := func(file string) error {
			path := "p/" + ver + "/" + file
			_, err := s.PutHosted(ctx, HostedPublish{Repo: "pypi", Name: "p", Version: &HostedVersion{Version: ver},
				AddToVersion: true, Files: []HostedFile{hostedFile(path, path)}, Actor: "ci", Time: t0})
			return err
		}
		if err := add("p.tar.gz"); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			if _, err := s.DeleteHostedFile(ctx, "pypi", "p/"+ver+"/p.tar.gz"); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			if err := add("p.whl"); err != nil {
				t.Error(err)
			}
		})
		wg.Wait()
		if _, err := s.GetHostedFile(ctx, "pypi", "p/"+ver+"/p.whl"); err != nil {
			t.Fatalf("round %d: the added file: %v", i, err)
		}
		if _, err := s.GetHostedVersion(ctx, "pypi", "p", ver); err != nil {
			t.Fatalf("round %d: the added file was left without its version: %v", i, err)
		}
	}
}

func TestJSONBStorable(t *testing.T) {
	for in, want := range map[string]bool{
		`{}`:                       true,
		`{"a": "\u00e9"}`:          true,
		`{"a": "\ud83d\ude00"}`:    true,
		`{"a": "\ud83D\uDE00"}`:    true,
		`{"a": "\\u0000"}`:         true,
		`{"a": "\"\\", "b": "\/"}`: true,
		`{"a": "\u0000"}`:          false,
		`{"\u0000": 1}`:            false,
		`{"a": "\ud800"}`:          false,
		`{"a": "\ud800"} `:         false,
		`{"a": "\ud800\n"}`:        false,
		`{"a": "\ud800\u0041"}`:    false,
		`{"a": "\udfff"}`:          false,
		`{"a": "\u12"}`:            false,
		`{"a": "\uzzzz"}`:          false,
		`{"a": "\ud800\udbff"}`:    false,
		`{"a": "\ud800\uZZZZ"}`:    false,
	} {
		if got := jsonbStorable([]byte(in)); got != want {
			t.Errorf("jsonbStorable(%s) = %v, want %v", in, got, want)
		}
	}
}

func testRobotTokens(t *testing.T, s Store) {
	ctx := context.Background()
	if g, err := s.RobotTokenGeneration(ctx); err != nil || g != 0 {
		t.Fatalf("generation = %d, %v", g, err)
	}
	if ts, g, err := s.ListRobotTokens(ctx); err != nil || ts == nil || len(ts) != 0 || g != 0 {
		t.Fatalf("empty list = %v, %d, %v", ts, g, err)
	}
	digest := strings.Repeat("ab", 32)
	in := RobotToken{Name: "ci", SHA256: digest, Repositories: []string{"npm-hosted"}, Scopes: []string{"read", "write"},
		Paths: []string{"@acme/*"}, ExpiresAt: t0.Add(24 * time.Hour), CreatedAt: t0, CreatedBy: "alice",
		ID: 99, RevokedAt: t0, LastUsedAt: t0} // ID and the last two are ignored.
	got, err := s.CreateRobotToken(ctx, in)
	if err != nil || got.ID == 0 || got.ID == 99 || !got.RevokedAt.IsZero() || !got.LastUsedAt.IsZero() ||
		!got.CreatedAt.Equal(us(t0)) || !got.ExpiresAt.Equal(us(t0.Add(24*time.Hour))) || got.SHA256 != digest ||
		!slices.Equal(got.Paths, in.Paths) || !slices.Equal(got.Scopes, in.Scopes) || got.CreatedBy != "alice" {
		t.Fatalf("create = %+v, %v", got, err)
	}
	second, err := s.CreateRobotToken(ctx, RobotToken{Name: "deploy", SHA256: strings.Repeat("cd", 32), Repositories: []string{"*"},
		Scopes: []string{"read"}, CreatedAt: t0, CreatedBy: "alice"})
	if err != nil || second.Paths == nil || len(second.Paths) != 0 || !second.ExpiresAt.IsZero() || second.ID == got.ID {
		t.Fatalf("second = %+v, %v", second, err)
	}
	for name, tok := range map[string]RobotToken{
		"same name":   {Name: "ci", SHA256: strings.Repeat("ef", 32), Repositories: []string{"x"}, Scopes: []string{"read"}, CreatedAt: t0, CreatedBy: "a"},
		"same digest": {Name: "other", SHA256: digest, Repositories: []string{"x"}, Scopes: []string{"read"}, CreatedAt: t0, CreatedBy: "a"},
	} {
		if _, err := s.CreateRobotToken(ctx, tok); !errors.Is(err, ErrConflict) {
			t.Errorf("%s: %v, want ErrConflict", name, err)
		}
	}
	if g, _ := s.RobotTokenGeneration(ctx); g != 2 {
		t.Fatalf("generation after two creates = %d", g)
	}

	if byName, err := s.GetRobotToken(ctx, "ci"); err != nil || !reflect.DeepEqual(byName, got) {
		t.Fatalf("get = %+v, %v; want %+v", byName, err, got)
	}
	if byDigest, err := s.GetRobotTokenByDigest(ctx, digest); err != nil || !reflect.DeepEqual(byDigest, got) {
		t.Fatalf("by digest = %+v, %v", byDigest, err)
	}
	for _, d := range []string{strings.Repeat("00", 32), "nothex", strings.ToUpper(digest)} {
		if _, err := s.GetRobotTokenByDigest(ctx, d); !errors.Is(err, ErrNotFound) {
			t.Errorf("by digest %q: %v", d, err)
		}
	}
	for _, n := range []string{"nope", "\x00"} {
		if _, err := s.GetRobotToken(ctx, n); !errors.Is(err, ErrNotFound) {
			t.Errorf("get %q: %v", n, err)
		}
		if err := s.TouchRobotToken(ctx, n, t0); !errors.Is(err, ErrNotFound) {
			t.Errorf("touch %q: %v", n, err)
		}
		if _, err := s.RevokeRobotToken(ctx, n, t0); !errors.Is(err, ErrNotFound) {
			t.Errorf("revoke %q: %v", n, err)
		}
	}
	if _, err := s.RevokeRobotToken(ctx, "ci", time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("revoke without time: %v", err)
	}

	// Touches move last_used_at forward only and leave the generation.
	for _, at := range []time.Time{t0.Add(2 * time.Minute), t0.Add(time.Minute)} {
		if err := s.TouchRobotToken(ctx, "ci", at); err != nil {
			t.Fatal(err)
		}
	}
	if tok, _ := s.GetRobotToken(ctx, "ci"); !tok.LastUsedAt.Equal(us(t0.Add(2 * time.Minute))) {
		t.Fatalf("last used = %v", tok.LastUsedAt)
	}
	if g, _ := s.RobotTokenGeneration(ctx); g != 2 {
		t.Fatalf("generation after touches = %d", g)
	}

	// Revoking sets the time once and bumps the generation each time.
	rev, err := s.RevokeRobotToken(ctx, "ci", t0.Add(time.Hour))
	if err != nil || !rev.RevokedAt.Equal(us(t0.Add(time.Hour))) || rev.Active(t0.Add(2*time.Hour)) {
		t.Fatalf("revoke = %+v, %v", rev, err)
	}
	again, err := s.RevokeRobotToken(ctx, "ci", t0.Add(2*time.Hour))
	if err != nil || !again.RevokedAt.Equal(rev.RevokedAt) {
		t.Fatalf("revoke again = %+v, %v", again, err)
	}
	ts, g, err := s.ListRobotTokens(ctx)
	if err != nil || g != 4 || len(ts) != 2 || ts[0].Name != "ci" || ts[1].Name != "deploy" || ts[0].RevokedAt.IsZero() {
		t.Fatalf("list = %+v, %d, %v", ts, g, err)
	}
	// A revoked token keeps its name.
	if _, err := s.CreateRobotToken(ctx, RobotToken{Name: "ci", SHA256: strings.Repeat("ef", 32), Repositories: []string{"x"},
		Scopes: []string{"read"}, CreatedAt: t0, CreatedBy: "a"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("reuse revoked name: %v", err)
	}
}

func testRobotTokenValidation(t *testing.T, s Store) {
	ctx := context.Background()
	ok := RobotToken{Name: "r", SHA256: strings.Repeat("a", 64), Repositories: []string{"npm"}, Scopes: []string{"read"}, CreatedAt: t0, CreatedBy: "a"}
	for name, mod := range map[string]func(*RobotToken){
		"no name":          func(r *RobotToken) { r.Name = "" },
		"no creator":       func(r *RobotToken) { r.CreatedBy = "" },
		"bad digest":       func(r *RobotToken) { r.SHA256 = strings.Repeat("A", 64) },
		"no repositories":  func(r *RobotToken) { r.Repositories = nil },
		"no scopes":        func(r *RobotToken) { r.Scopes = []string{} },
		"no time":          func(r *RobotToken) { r.CreatedAt = time.Time{} },
		"expires at birth": func(r *RobotToken) { r.ExpiresAt = t0.Add(time.Nanosecond) },
		"empty repository": func(r *RobotToken) { r.Repositories = []string{""} },
		"empty path":       func(r *RobotToken) { r.Paths = []string{""} },
		"unstorable scope": func(r *RobotToken) { r.Scopes = []string{"\x00"} },
		"unstorable name":  func(r *RobotToken) { r.Name = "\xff" },
	} {
		tok := ok
		mod(&tok)
		if _, err := s.CreateRobotToken(ctx, tok); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	if g, _ := s.RobotTokenGeneration(ctx); g != 0 {
		t.Fatalf("invalid creates bumped the generation to %d", g)
	}
}

func TestRobotTokenActive(t *testing.T) {
	tok := RobotToken{ExpiresAt: t0.Add(time.Hour)}
	for _, tt := range []struct {
		tok  RobotToken
		at   time.Time
		want bool
	}{
		{RobotToken{}, t0, true},
		{tok, t0, true},
		{tok, t0.Add(time.Hour), false},
		{RobotToken{RevokedAt: t0}, t0.Add(-time.Hour), false},
	} {
		if got := tt.tok.Active(tt.at); got != tt.want {
			t.Errorf("%+v.Active(%v) = %v", tt.tok, tt.at, got)
		}
	}
}

// FuzzJSONBStorable checks jsonbStorable against a strict decode of valid
// JSON: jsontext refuses an escaped unpaired surrogate as jsonb does, and
// a decoded NUL anywhere is what jsonb cannot hold, so the two must agree.
// jsonb keeps the last of duplicate names, so they are allowed.
func FuzzJSONBStorable(f *testing.F) {
	for _, s := range []string{`{}`, `{"a": "\u0000"}`, `{"a": "\ud83d\ude00"}`, `{"a": "\ud800"}`, `{"\\u0000": "\\"}`, `["\udc00\ud800"]`, `{"a":1,"a":2}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if !json.Valid(b) || !utf8.Valid(b) {
			return
		}
		strict := true
		dec := jsontext.NewDecoder(bytes.NewReader(b), jsontext.AllowDuplicateNames(true))
		for {
			tok, err := dec.ReadToken()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				strict = false
				break
			}
			if tok.Kind() == '"' && strings.ContainsRune(tok.String(), 0) {
				strict = false
				break
			}
		}
		if got := jsonbStorable(b); got != strict {
			t.Fatalf("jsonbStorable(%s) = %t, strict decode says %t", b, got, strict)
		}
	})
}

// testHostedClaims claims names on publish and keeps the claims through
// every kind of delete until DeleteHostedClaim releases them.
func testHostedClaims(t *testing.T, s Store) {
	ctx := context.Background()
	if _, err := s.GetHostedClaim(ctx, "npm", "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing claim: %v", err)
	}
	if _, err := s.DeleteHostedClaim(ctx, "npm", "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("release of a missing claim: %v", err)
	}
	publish := func(repo, name, version, path, actor string, at time.Time, claim bool) error {
		_, err := s.PutHosted(ctx, HostedPublish{Repo: repo, Name: name, Version: &HostedVersion{Version: version},
			Files: []HostedFile{hostedFile(path, path)}, Claim: claim, Actor: actor, Time: at})
		return err
	}
	for _, p := range []struct {
		repo, name, version, path, actor string
		at                               time.Time
		claim                            bool
	}{
		{"npm", "a", "1", "a/-/a-1.tgz", "first", t0, true},
		{"npm", "a", "2", "a/-/a-2.tgz", "second", t0.Add(time.Hour), true},
		{"npm", "@s/b", "1", "@s/b/-/b-1.tgz", "ci", t0, true},
		{"npm", "c", "1", "c/-/c-1.tgz", "ci", t0, false},
		{"npm2", "a", "1", "a/-/a-1.tgz", "ci", t0, true},
	} {
		if err := publish(p.repo, p.name, p.version, p.path, p.actor, p.at, p.claim); err != nil {
			t.Fatal(err)
		}
	}
	// A publish that fails claims nothing.
	if err := publish("npm", "d", "1", "a/-/a-1.tgz", "ci", t0, true); !errors.Is(err, ErrExists) {
		t.Fatalf("publish over an existing file: %v", err)
	}
	if _, err := s.GetHostedClaim(ctx, "npm", "d"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("claim of a failed publish: %v", err)
	}
	c, err := s.GetHostedClaim(ctx, "npm", "a")
	if err != nil || c != (HostedClaim{Repo: "npm", Name: "a", ClaimedAt: us(t0), ClaimedBy: "first"}) {
		t.Fatalf("claim = %+v, %v; want the first publish's", c, err)
	}
	names := func(f HostedNameFilter) []string {
		t.Helper()
		cs, err := s.ListHostedClaims(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, c := range cs {
			if c.Repo != f.Repo {
				t.Errorf("claim %+v listed for %s", c, f.Repo)
			}
			out = append(out, c.Name)
		}
		return out
	}
	for _, tt := range []struct {
		f    HostedNameFilter
		want []string
	}{
		{HostedNameFilter{Repo: "npm"}, []string{"@s/b", "a"}},
		{HostedNameFilter{Repo: "npm", Limit: 1}, []string{"@s/b"}},
		{HostedNameFilter{Repo: "npm", After: "@s/b"}, []string{"a"}},
		{HostedNameFilter{Repo: "npm", Prefix: "@s/"}, []string{"@s/b"}},
		{HostedNameFilter{Repo: "npm2"}, []string{"a"}},
		{HostedNameFilter{Repo: ""}, []string{}},
		{HostedNameFilter{Repo: "npm", Prefix: "\x00"}, []string{}},
	} {
		if got := names(tt.f); !slices.Equal(got, tt.want) {
			t.Errorf("ListHostedClaims(%+v) = %q, want %q", tt.f, got, tt.want)
		}
	}

	// Deleting content keeps the claim; releasing it needs the package
	// gone.
	if _, err := s.DeleteHostedVersion(ctx, "npm", "a", "1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedClaim(ctx, "npm", "a"); !errors.Is(err, ErrClaimInUse) || !errors.Is(err, ErrConflict) {
		t.Fatalf("release with a version left: %v", err)
	}
	if _, err := s.DeleteHostedFile(ctx, "npm", "a/-/a-2.tgz"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedPackage(ctx, "npm", "@s/b"); err != nil {
		t.Fatal(err)
	}
	if got := names(HostedNameFilter{Repo: "npm"}); !slices.Equal(got, []string{"@s/b", "a"}) {
		t.Fatalf("claims after the deletes = %q", got)
	}
	// A file without a version (generic) holds the name too.
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: "@s/b", Files: []HostedFile{hostedFile("@s/b/readme", "r")}, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedClaim(ctx, "npm", "@s/b"); !errors.Is(err, ErrClaimInUse) {
		t.Fatalf("release with a file left: %v", err)
	}
	if c, err := s.DeleteHostedClaim(ctx, "npm", "a"); err != nil || c.Name != "a" || c.ClaimedBy != "first" {
		t.Fatalf("release = %+v, %v", c, err)
	}
	if _, err := s.GetHostedClaim(ctx, "npm", "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("released claim: %v", err)
	}
	if c, err := s.GetHostedClaim(ctx, "npm2", "a"); err != nil || c.Repo != "npm2" {
		t.Fatalf("other repository's claim = %+v, %v", c, err)
	}
	// Publishing again claims the name anew.
	if err := publish("npm", "a", "3", "a/-/a-3.tgz", "third", t0.Add(2*time.Hour), true); err != nil {
		t.Fatal(err)
	}
	if c, err := s.GetHostedClaim(ctx, "npm", "a"); err != nil || c.ClaimedBy != "third" || !c.ClaimedAt.Equal(us(t0.Add(2*time.Hour))) {
		t.Fatalf("new claim = %+v, %v", c, err)
	}
	for _, bad := range []string{"", "\x00"} {
		if _, err := s.GetHostedClaim(ctx, "npm", bad); !errors.Is(err, ErrNotFound) {
			t.Errorf("GetHostedClaim(%q): %v", bad, err)
		}
		if _, err := s.DeleteHostedClaim(ctx, bad, "a"); !errors.Is(err, ErrNotFound) {
			t.Errorf("DeleteHostedClaim(%q): %v", bad, err)
		}
	}
}

// testHostedClaimRace races releasing a claim with publishing under the
// name: whichever order the store picks, a publish that succeeded leaves
// the name claimed.
func testHostedClaimRace(t *testing.T, s Store) {
	ctx := context.Background()
	for i := range 20 {
		name := fmt.Sprintf("race-%d", i)
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: name, Version: &HostedVersion{Version: "1"},
			Files: []HostedFile{hostedFile(name+"/1", "1")}, Claim: true, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DeleteHostedPackage(ctx, "npm", name); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var pubErr, relErr error
		wg.Go(func() {
			_, pubErr = s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: name, Version: &HostedVersion{Version: "2"},
				Files: []HostedFile{hostedFile(name+"/2", "2")}, Claim: true, Actor: "ci", Time: t0})
		})
		wg.Go(func() { _, relErr = s.DeleteHostedClaim(ctx, "npm", name) })
		wg.Wait()
		if pubErr != nil {
			t.Fatal(pubErr)
		}
		if relErr != nil && !errors.Is(relErr, ErrClaimInUse) {
			t.Fatal(relErr)
		}
		if _, err := s.GetHostedClaim(ctx, "npm", name); err != nil {
			t.Fatalf("round %d: published name not claimed (release err %v): %v", i, relErr, err)
		}
	}
}
