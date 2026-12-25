package nuget

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// snupkg is the symbol package of id at version, as `dotnet pack
// --include-symbols -p:SymbolPackageFormat=snupkg` writes one: the .nuspec
// with the SymbolsPackage type, and the portable PDBs.
func snupkg(t *testing.T, id, vers, pdb string) []byte {
	t.Helper()
	spec := string(fakeupstream.NuGetPackage{ID: id, Version: vers}.Nuspec())
	spec = strings.Replace(spec, "</metadata>", `<packageTypes><packageType name="SymbolsPackage" /></packageTypes></metadata>`, 1)
	return fakeupstream.Zip(t, id+".nuspec", spec, "lib/net8.0/"+id+".pdb", pdb)
}

// putSymbols pushes a .snupkg as `dotnet nuget push` does.
func (e *env) putSymbols(repo, token string, b []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	ct, body := form(e.t, b)
	return e.do(http.MethodPut, repo, symbolPublishPath, "", body, "Content-Type", ct, APIKeyHeader, token)
}

// TestHostedSymbols: the SymbolPackagePublish resource takes the .snupkg
// of a stored version, which is then served and deleted with it.
func TestHostedSymbols(t *testing.T) {
	e := newEnv(t)
	sym := "https://stow.example/base/repository/int/" + symbolPublishPath
	if u := resources(t, e.get("int", serviceIndexPath))[symbolPublishType]; u != sym {
		t.Errorf("symbols are pushed to %q, want %q", u, sym)
	}
	if u := resources(t, e.get("all", serviceIndexPath))[symbolPublishType]; !strings.HasSuffix(u, "/repository/all/"+symbolPublishPath) {
		t.Errorf("the group's symbols are pushed to %q", u)
	}
	if _, ok := resources(t, e.get("up", serviceIndexPath))[symbolPublishType]; ok {
		t.Error("a proxy takes symbols")
	}
	symPath := HostedSymbolsPath("acme.core", "1.0.0")
	s := snupkg(t, "Acme.Core", "1.0.0", "BSJB one")

	// The package comes first.
	if rec := e.putSymbols("int", tokWriter, s); rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "before its symbols") {
		t.Errorf("symbols of a version that is not stored = %d %s", rec.Code, rec.Body)
	}
	nupkg := e.push("int", pkg{ID: "Acme.Core", Version: "1.0.0"})
	e.want(http.StatusNotFound, "no symbol package", http.MethodGet, "int", symPath, tokReader, nil)

	for _, tc := range []struct {
		token string
		want  int
	}{{"", http.StatusUnauthorized}, {tokReader, http.StatusForbidden}, {tokScoped, http.StatusCreated}} {
		if rec := e.putSymbols("int", tc.token, s); rec.Code != tc.want {
			t.Errorf("push of symbols with %q = %d %s, want %d", tc.token, rec.Code, rec.Body, tc.want)
		}
	}
	if !bytes.Equal(e.get("int", symPath), s) {
		t.Error("the symbol package is not served as it was pushed")
	}
	// As clients spell it, and through the group.
	if !bytes.Equal(e.get("int", flatDir+"acme.core/1.0.0/Acme.Core.1.0.0.snupkg"), s) || !bytes.Equal(e.get("all", symPath), s) {
		t.Error("the symbol package is not served under the client's spelling, or not through the group")
	}
	// The package and what lists it are as before.
	if !bytes.Equal(e.get("int", pkgPath("acme.core", "1.0.0")), nupkg) {
		t.Error("the package changed")
	}
	e.wantVersions("int", "acme.core", "1.0.0")
	if e.audited(meta.ActionHostedPublish, "nuget:acme.core@1.0.0", "") < 2 {
		t.Error("the push of symbols is not audited")
	}

	// Refused: again without redeploy, a package at the symbols endpoint,
	// symbols of another spelling of nothing, a hostile archive.
	if rec := e.putSymbols("int", tokWriter, s); rec.Code != http.StatusConflict {
		t.Errorf("symbols again = %d %s", rec.Code, rec.Body)
	}
	if rec := e.putSymbols("int", tokWriter, nupkg); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "not a symbol package") {
		t.Errorf("a package as symbols = %d %s", rec.Code, rec.Body)
	}
	if rec := e.put("int", tokWriter, s); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), symbolPublishPath) {
		t.Errorf("symbols as a package = %d %s", rec.Code, rec.Body)
	}
	spec := string(pkg{ID: "Acme.Core", Version: "1.0.0"}.Nuspec())
	spec = strings.Replace(spec, "</metadata>", `<packageTypes><packageType name="SymbolsPackage" /></packageTypes></metadata>`, 1)
	for name, body := range map[string][]byte{
		"not a zip": []byte("hello"),
		"traversal": fakeupstream.Zip(t, "a.nuspec", spec, "../evil.pdb", "x"),
		"no nuspec": fakeupstream.Zip(t, "lib/a.pdb", "x"),
	} {
		if rec := e.putSymbols("int", tokWriter, body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d %s, want 400", name, rec.Code, rec.Body)
		}
	}
	e.want(http.StatusMethodNotAllowed, "", http.MethodGet, "int", symbolPublishPath, tokReader, nil)
	e.want(http.StatusMethodNotAllowed, "", http.MethodPut, "up", symbolPublishPath, tokWriter, nil)

	// Redeploy replaces them; through the group they reach the writable member.
	e.push("again", pkg{ID: "Acme.Core", Version: "1.0.0"})
	if rec := e.putSymbols("again", tokWriter, s); rec.Code != http.StatusCreated {
		t.Fatalf("symbols = %d %s", rec.Code, rec.Body)
	}
	next := snupkg(t, "Acme.Core", "1.0.0", "BSJB two")
	if rec := e.putSymbols("again", tokWriter, next); rec.Code != http.StatusOK || !bytes.Equal(e.get("again", symPath), next) {
		t.Errorf("symbols again under allow_redeploy = %d %s", rec.Code, rec.Body)
	}
	e.push("all", pkg{ID: "Acme.Extra", Version: "2.0.0"})
	if rec := e.putSymbols("all", tokWriter, snupkg(t, "Acme.Extra", "2.0.0", "BSJB")); rec.Code != http.StatusCreated {
		t.Errorf("symbols through the group = %d %s", rec.Code, rec.Body)
	}
	e.want(http.StatusOK, "", http.MethodGet, "int", HostedSymbolsPath("acme.extra", "2.0.0"), tokReader, nil)

	// Deleted alone, and with the version.
	e.want(http.StatusForbidden, "", http.MethodDelete, "int", symPath, tokWriter, nil)
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", symPath, tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", symPath, tokReader, nil)
	e.want(http.StatusOK, "", http.MethodGet, "int", pkgPath("acme.core", "1.0.0"), tokReader, nil)
	if rec := e.putSymbols("int", tokWriter, s); rec.Code != http.StatusCreated {
		t.Fatalf("symbols after their delete = %d %s", rec.Code, rec.Body)
	}
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", pkgPath("acme.core", "1.0.0"), tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", symPath, tokReader, nil)
	if files, err := e.store.ListHostedFiles(t.Context(), meta.HostedFileFilter{Repo: "int", Prefix: flatDir + "acme.core/"}); err != nil || len(files) != 0 {
		t.Errorf("files left of a deleted version: %v, %v", files, err)
	}
	if !HostedFilePath("acme.core", "1.0.0", symPath) || HostedFilePath("acme.core", "1.0.0", flatDir+"acme.core/1.0.0/other.1.0.0.snupkg") {
		t.Error("HostedFilePath does not tell a version's symbol package from another's")
	}
}
