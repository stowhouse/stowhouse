package hex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestHosted: a release published through the API is in the registry the
// repository signs, with the checksums of its tarball.
func TestHosted(t *testing.T) {
	e := newEnv(t)
	p := fakeupstream.HexPackage{Name: "corp_lib", Version: "1.0.0", Licences: []string{"MIT"},
		Requirements: []fakeupstream.HexRequirement{{Package: "plug", Requirement: "~> 1.15", App: "plug"}, {Package: "inner", Requirement: ">= 0.0.0", Repository: "int", Optional: true}}}
	tarball, inner, outer := fakeupstream.HexTarball(t, p)
	rec := e.publish("int", "corp_lib", tokWriter, tarball)
	v, ok := etfDecode(rec.Body.Bytes())
	doc, _ := v.(map[string]any)
	if rec.Code != http.StatusCreated || !ok || doc["version"] != "1.0.0" || doc["url"] != "https://stow.example/base/repository/int/api/packages/corp_lib/releases/1.0.0" ||
		!strings.Contains(rec.Header().Get("Content-Type"), erlangContentType) {
		t.Fatalf("publish = %d %q (%v)", rec.Code, rec.Body, v)
	}
	if got, _ := doc["checksum"].(string); got == "" || !strings.EqualFold(got, hexOf(outer)) {
		t.Errorf("checksum %q, want the outer checksum", got)
	}
	e.mustPublish("int", pkgOf("corp_lib", "1.1.0", "MIT"))
	e.mustPublish("int", pkgOf("other", "2.0.0-rc.1+build.5"))

	pd := e.pkg("int", "corp_lib")
	if got := e.describe("int", pd); got != "1.0.0, 1.1.0" {
		t.Fatalf("releases: %q", got)
	}
	r := pd.releases[0]
	if !bytes.Equal(r.inner, inner) || !bytes.Equal(r.outer, outer) || r.published.IsZero() {
		t.Errorf("release 1.0.0: inner %x outer %x published %v", r.inner, r.outer, r.published)
	}
	// A requirement on hex.pm's repository or this one names none: it is
	// looked for where the package came from.
	var deps []string
	_ = fields(r.raw, func(f protowire.Number, _ protowire.Type, val []byte, _ uint64) error {
		if f == 3 {
			d := ""
			_ = fields(val, func(f protowire.Number, _ protowire.Type, val []byte, _ uint64) error {
				switch f {
				case 1, 2, 4, 5:
					d += string(val) + "|"
				case 3:
					d += "optional|"
				}
				return nil
			})
			deps = append(deps, d)
		}
		return nil
	})
	if got := strings.Join(deps, " "); got != "inner|>= 0.0.0|optional|inner| plug|~> 1.15|plug|" {
		t.Errorf("dependencies: %q", got)
	}
	if got := e.listed("int", tokReader); got != "corp_lib: 1.0.0 1.1.0, other: 2.0.0-rc.1+build.5" {
		t.Errorf("indexes: %q", got)
	}
	if got := e.listed("int", tokScoped); got != "corp_lib: 1.0.0 1.1.0" {
		t.Errorf("indexes of a token for corp*: %q", got)
	}
	if got := e.get("int", "tarballs/corp_lib-1.0.0.tar"); !bytes.Equal(got, tarball) {
		t.Fatal("the tarball is not what was published")
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "int", "tarballs/corp_lib-9.0.0.tar", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", "packages/nothere", tokReader, nil)
	e.want(http.StatusForbidden, "", http.MethodGet, "int", "packages/other", tokScoped, nil)
	if e.audited(meta.ActionHostedPublish, "hex:corp_lib@1.0.0", "") != 1 {
		t.Errorf("publish not audited:\n%s", e.audit.String())
	}

	// The API describes a package and a release, in JSON to who asks so.
	var info struct {
		Name     string `json:"name"`
		Latest   string `json:"latest_version"`
		Releases []struct {
			Version string `json:"version"`
		} `json:"releases"`
		Meta struct {
			Licenses []string `json:"licenses"`
		} `json:"meta"`
	}
	body := e.want(http.StatusOK, "", http.MethodGet, "int", "api/packages/corp_lib", tokReader, nil).Body.Bytes()
	if err := json.Unmarshal(body, &info); err != nil || info.Name != "corp_lib" || info.Latest != "1.1.0" || len(info.Releases) != 2 || info.Releases[0].Version != "1.1.0" || strings.Join(info.Meta.Licenses, ",") != "MIT" {
		t.Errorf("package: %v %s", err, body)
	}
	e.want(http.StatusOK, `"requirements":{"inner":{"app":"inner","optional":true,"requirement":"\u003e= 0.0.0"},"plug"`, http.MethodGet, "int", "api/repos/acme/packages/corp_lib/releases/1.0.0", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", "api/packages/nothere", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", "api/packages/corp_lib/releases/7.0.0", tokReader, nil)
	e.want(http.StatusOK, `"username":"reader"`, http.MethodGet, "int", "api/users/me", tokReader, nil)
	e.want(http.StatusNotFound, "documentation", http.MethodPost, "int", "api/packages/corp_lib/releases/1.0.0/docs", tokWriter, nil)

	// Retiring is advice the registry passes on.
	retire := func(body string) int {
		return e.request(http.MethodPost, "int", "api/packages/corp_lib/releases/1.0.0/retire", tokWriter, []byte(body), http.Header{"Content-Type": {"application/json"}}).Code
	}
	if got := retire(`{"reason":"security","message":"CVE-1  leaks\nkeys"}`); got != http.StatusNoContent {
		t.Fatalf("retire = %d", got)
	}
	if got := e.releases("int", "corp_lib"); got != "1.0.0(retired security: CVE-1 leaks keys), 1.1.0" {
		t.Fatalf("releases after retiring: %q", got)
	}
	if got := e.listed("int", tokReader); !strings.HasPrefix(got, "corp_lib: 1.0.0 1.1.0 retired[0],") {
		t.Errorf("indexes after retiring: %q", got)
	}
	e.get("int", "tarballs/corp_lib-1.0.0.tar")
	etf := etfEncode(map[string]any{"reason": "renamed", "message": "now corp_core"})
	if rec := e.request(http.MethodPost, "int", "api/packages/corp_lib/releases/1.1.0/retire", tokWriter, etf, http.Header{"Content-Type": {erlangContentType}}); rec.Code != http.StatusNoContent {
		t.Fatalf("retire with Erlang terms = %d %q", rec.Code, rec.Body)
	}
	if got := e.releases("int", "corp_lib"); !strings.HasSuffix(got, "1.1.0(retired renamed: now corp_core)") {
		t.Fatalf("releases after retiring with Erlang terms: %q", got)
	}
	for body, want := range map[string]int{`{"reason":"because"}`: 422, `{"reason":"other","message":"` + strings.Repeat("x", 141) + `"}`: 422, `[1]`: 400, `{`: 400, strings.Repeat(" ", maxParamBytes+1): 400} {
		if got := retire(body); got != want {
			t.Errorf("retire %.40q = %d, want %d", body, got, want)
		}
	}
	e.want(http.StatusForbidden, "", http.MethodPost, "int", "api/packages/corp_lib/releases/1.0.0/retire", tokReader, []byte(`{"reason":"other"}`))
	e.want(http.StatusNotFound, "", http.MethodDelete, "int", "api/packages/corp_lib/releases/5.0.0/retire", tokWriter, nil)
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", "api/packages/corp_lib/releases/1.0.0/retire", tokWriter, nil)
	if got := e.releases("int", "corp_lib"); !strings.HasPrefix(got, "1.0.0, ") {
		t.Fatalf("releases after unretiring: %q", got)
	}

	// A release is deleted by who may delete; the name stays the
	// repository's.
	e.want(http.StatusForbidden, "", http.MethodDelete, "int", "api/packages/corp_lib/releases/1.0.0", tokWriter, nil)
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", "api/packages/corp_lib/releases/1.0.0", tokDeleter, nil)
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", "api/packages/corp_lib/releases/1.1.0", tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodDelete, "int", "api/packages/corp_lib/releases/1.1.0", tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", "tarballs/corp_lib-1.0.0.tar", tokReader, nil)
	if got := e.releases("int", "corp_lib"); got != "" {
		t.Fatalf("releases after the deletes: %q", got)
	}
	if got := e.listed("int", tokReader); got != "other: 2.0.0-rc.1+build.5" {
		t.Errorf("indexes after the deletes: %q", got)
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

// TestHostedRefuses: who may not publish, and what is no package.
func TestHostedRefuses(t *testing.T) {
	e := newEnv(t)
	good, _, _ := fakeupstream.HexTarball(t, pkgOf("corp_lib", "1.0.0", "MIT"))
	build := func(p fakeupstream.HexPackage) []byte {
		b, _, _ := fakeupstream.HexTarball(t, p)
		return b
	}
	if rec := e.publish("int", "corp_lib", "", good); rec.Code != http.StatusUnauthorized {
		t.Errorf("no key = %d", rec.Code)
	}
	if rec := e.publish("int", "corp_lib", "stw_hex_nobody", good); rec.Code != http.StatusUnauthorized {
		t.Errorf("an unknown key = %d", rec.Code)
	}
	if rec := e.publish("int", "corp_lib", tokReader, good); rec.Code != http.StatusForbidden {
		t.Errorf("a key that may read = %d", rec.Code)
	}
	if rec := e.publish("int", "other", tokScoped, build(pkgOf("other", "1.0.0"))); rec.Code != http.StatusForbidden {
		t.Errorf("a key for other packages = %d", rec.Code)
	}
	e.apiError(e.publish("int", "corp_old", tokWriter, build(pkgOf("corp_old", "0.5.0"))), http.StatusForbidden, "too old")

	flipped := bytes.Clone(good)
	flipped[bytes.LastIndex(flipped, []byte{0x1f, 0x8b})+20] ^= 1 // In contents.tar.gz.
	cases := []struct {
		name, want string
		body       []byte
	}{
		{"another package's tarball", "not corp_lib", build(pkgOf("corp_other", "1.0.0"))},
		{"a changed file", "CHECKSUM is not the checksum", flipped},
		{"a wrong CHECKSUM", "CHECKSUM is not the checksum", build(fakeupstream.HexPackage{Name: "corp_lib", Version: "1.0.0", Checksum: strings.Repeat("0", 64)})},
		{"no CHECKSUM", "no CHECKSUM", build(fakeupstream.HexPackage{Name: "corp_lib", Version: "1.0.0", NoChecksum: true})},
		{"an old tarball version", "version 3", build(fakeupstream.HexPackage{Name: "corp_lib", Version: "1.0.0", TarVersion: "2"})},
		{"a file too many", "it has a file", build(fakeupstream.HexPackage{Name: "corp_lib", Version: "1.0.0", Extra: map[string]string{"../../evil": "x"}})},
		{"a file twice", "twice", build(fakeupstream.HexPackage{Name: "corp_lib", Version: "1.0.0", Extra: map[string]string{"VERSION": "3"}})},
		{"a version that is none", "not a semantic version", build(pkgOf("corp_lib", "1.0"))},
		{"a version with a path", "not a semantic version", build(pkgOf("corp_lib", "1.0.0-../../x"))},
		{"metadata that is no terms", "metadata.config", build(fakeupstream.HexPackage{Name: "corp_lib", Version: "1.0.0", Metadata: `{<<"name">>,<<"corp_lib">>`})},
		{"metadata with code", "metadata.config", build(fakeupstream.HexPackage{Name: "corp_lib", Version: "1.0.0", Metadata: `{<<"name">>,os:cmd("id")}.`})},
		{"metadata nested deeply", "metadata.config", build(fakeupstream.HexPackage{Name: "corp_lib", Version: "1.0.0", Metadata: strings.Repeat("[", 5000) + strings.Repeat("]", 5000) + "."})},
		{"not a tar", "not a tar", []byte(strings.Repeat("no tarball ", 100))},
		{"nothing", "lacks", nil},
		{"a truncated tar", "", good[:len(good)-1500]},
	}
	for _, c := range cases {
		rec := e.publish("int", "corp_lib", tokWriter, c.body)
		e.apiError(rec, http.StatusUnprocessableEntity, c.want)
	}
	e.apiError(e.publish("int", "Corp-Lib", tokWriter, good), http.StatusNotFound, "no package name")
	e.want(http.StatusNotFound, "", http.MethodGet, "int", "packages/corp_lib", tokReader, nil)
	if n, err := e.store.ListHostedVersions(t.Context(), "int", "corp_lib"); err != nil || len(n) != 0 {
		t.Fatalf("versions stored by refused uploads: %v %v", n, err)
	}

	// A release is published once, unless the repository allows more.
	e.apiError(e.publish("free", "corp_lib", tokWriter, bytes.Repeat([]byte{0}, 70000)), http.StatusRequestEntityTooLarge, "")
	if rec := e.publish("int", "corp_lib", tokWriter, good); rec.Code != http.StatusCreated {
		t.Fatalf("publish = %d %q", rec.Code, rec.Body)
	}
	again := build(pkgOf("corp_lib", "1.0.0", "Apache-2.0"))
	if rec := e.publish("int", "corp_lib", tokWriter, again); rec.Code/100 != 4 {
		t.Fatalf("publishing a release again = %d %q", rec.Code, rec.Body)
	}
	if got := e.get("int", "tarballs/corp_lib-1.0.0.tar"); !bytes.Equal(got, good) {
		t.Fatal("the release changed")
	}
	e.mustPublish("free", pkgOf("corp_lib", "1.0.0", "MIT"))
	if rec := e.publish("free", "corp_lib", tokWriter, again); rec.Code != http.StatusOK {
		t.Fatalf("publishing again where it is allowed = %d %q", rec.Code, rec.Body)
	}
	if got := e.get("free", "tarballs/corp_lib-1.0.0.tar"); !bytes.Equal(got, again) {
		t.Fatal("the release did not change")
	}

	// A tarball is also taken where it is served, for the release its
	// path names.
	two := build(pkgOf("corp_lib", "2.0.0"))
	e.want(http.StatusUnprocessableEntity, "not corp_lib 2.0.1", http.MethodPut, "int", "tarballs/corp_lib-2.0.1.tar", tokWriter, two)
	e.want(http.StatusUnprocessableEntity, "not other 2.0.0", http.MethodPut, "int", "tarballs/other-2.0.0.tar", tokWriter, two)
	e.want(http.StatusForbidden, "", http.MethodPut, "int", "tarballs/corp_lib-2.0.0.tar", tokReader, two)
	e.want(http.StatusCreated, `"version":"2.0.0"`, http.MethodPut, "int", "tarballs/corp_lib-2.0.0.tar", tokWriter, two)
	if got := e.releases("int", "corp_lib"); got != "1.0.0, 2.0.0" {
		t.Fatalf("releases after the PUT: %q", got)
	}
	e.want(http.StatusMethodNotAllowed, "api", http.MethodPut, "int", "packages/corp_lib", tokWriter, good)
}

// badFileStore answers for the file at path with err.
type badFileStore struct {
	meta.Hosted
	path string
	err  error
}

func (s badFileStore) GetHostedFile(ctx context.Context, repo, path string) (meta.HostedFile, error) {
	if path == s.path {
		return meta.HostedFile{}, s.err
	}
	return s.Hosted.GetHostedFile(ctx, repo, path)
}

func (s badFileStore) ListHostedFiles(ctx context.Context, f meta.HostedFileFilter) ([]meta.HostedFile, error) {
	files, err := s.Hosted.ListHostedFiles(ctx, f)
	return slices.DeleteFunc(files, func(f meta.HostedFile) bool { return f.Path == s.path }), err
}

// TestHostedPackageStoreFails: a release whose file the store cannot read is
// not left out of what is signed: the request fails. One whose file is gone
// is left out.
func TestHostedPackageStoreFails(t *testing.T) {
	e := newEnv(t)
	e.mustPublish("int", pkgOf("corp_lib", "1.0.0", "MIT"))
	e.mustPublish("int", pkgOf("corp_lib", "1.1.0", "MIT"))
	h := e.raw["int"].(*HostedHandler)
	bad := badFileStore{Hosted: h.deps.Hosted, path: tarballsDir + tarballName("corp_lib", "1.1.0"), err: errors.New("store down")}
	h.deps.Hosted = bad
	e.want(http.StatusInternalServerError, "", http.MethodGet, "int", packagesDir+"corp_lib", tokReader, nil)
	bad.err = meta.ErrNotFound
	h.deps.Hosted = bad
	if got := e.releases("int", "corp_lib"); got != "1.0.0" {
		t.Errorf("releases with the file of 1.1.0 gone: %q, want 1.0.0", got)
	}
	h.deps.Hosted = bad.Hosted
	if got := e.releases("int", "corp_lib"); got != "1.0.0, 1.1.0" {
		t.Errorf("releases once the store answers: %q", got)
	}
}
