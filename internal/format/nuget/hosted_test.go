package nuget

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

func TestHosted(t *testing.T) {
	e := newEnv(t)
	b := e.push("int", pkg{ID: "Acme.Core", Version: "1.0.0.0", License: "MIT", Dependencies: []string{"Other 1.0.0"}})
	e.push("int", pkg{ID: "acme.core", Version: "1.10.0"})
	e.push("int", pkg{ID: "Acme.Core", Version: "1.9.0-Beta.2+sha.abc"})
	e.wantVersions("int", "acme.core", "1.0.0 1.9.0-beta.2 1.10.0")
	if !bytes.Equal(e.get("int", pkgPath("acme.core", "1.0.0")), b) {
		t.Error("the package is not served as it was pushed")
	}
	if !bytes.Contains(e.get("int", flatDir+"acme.core/1.0.0/acme.core.nuspec"), []byte("<id>Acme.Core</id>")) {
		t.Error("no .nuspec")
	}
	item := e.registration("int", "acme.core")[0]
	sum := sha512.Sum512(b)
	if c := item.CatalogEntry; string(c.PackageHash) != base64.StdEncoding.EncodeToString(sum[:]) || c.LicenseExpression != "MIT" || c.Published == "" ||
		!*c.Listed || len(c.DependencyGroups.v) != 1 || c.DependencyGroups.v[0].Dependencies[0].ID != "Other" {
		t.Errorf("entry = %+v", c)
	}
	if u := resources(t, e.get("int", serviceIndexPath))[publishType]; u != "https://stow.example/base/repository/int/api/v2/package" {
		t.Errorf("publish at %q", u)
	}
	v, err := e.store.GetHostedVersion(t.Context(), "int", "acme.core", "1.0.0")
	if err != nil || !slices.Equal(StoredLicences(v.Metadata), []string{"MIT"}) {
		t.Errorf("stored licences: %v, %v", StoredLicences(v.Metadata), err)
	}

	// No spelling of a version that exists can be pushed again.
	for _, p := range []pkg{{ID: "ACME.CORE", Version: "1.0"}, {ID: "acme.core", Version: "1.9.0-beta.2+other"}} {
		if rec := e.put("int", tokWriter, p.Nupkg(t)); rec.Code != http.StatusConflict {
			t.Errorf("push of %s %s again = %d %s", p.ID, p.Version, rec.Code, rec.Body)
		}
	}
	e.push("again", pkg{ID: "Acme.Core", Version: "1.0.0"})
	next := pkg{ID: "Acme.Core", Version: "1.0", License: "MIT"}.Nupkg(t)
	if rec := e.put("again", tokWriter, next); rec.Code != http.StatusOK || !bytes.Equal(e.get("again", pkgPath("acme.core", "1.0.0")), next) {
		t.Errorf("redeploy = %d %s", rec.Code, rec.Body)
	}
	if e.audited(meta.ActionHostedPublish, "nuget:acme.core@1.0.0", "") == 0 {
		t.Error("the push is not audited")
	}
}

func TestHostedAuth(t *testing.T) {
	e := newEnv(t)
	acme, other := pkg{ID: "Acme.Core", Version: "1.0.0"}.Nupkg(t), pkg{ID: "Other", Version: "1.0.0"}.Nupkg(t)
	for _, tc := range []struct {
		token string
		body  []byte
		want  int
	}{
		{"", acme, http.StatusUnauthorized},
		{"wrong", acme, http.StatusUnauthorized},
		{"stw_wrong", acme, http.StatusUnauthorized},
		{tokReader, acme, http.StatusForbidden},
		{tokScoped, other, http.StatusForbidden},
		{tokScoped, acme, http.StatusCreated},
		{tokWriter, other, http.StatusCreated},
	} {
		if rec := e.put("int", tc.token, tc.body); rec.Code != tc.want {
			t.Errorf("push with %q = %d %s, want %d", tc.token, rec.Code, rec.Body, tc.want)
		}
	}
	// curl -T without a form, with a password.
	if rec := e.do(http.MethodPut, "int", publishPath, tokWriter, pkg{ID: "Raw", Version: "1.0.0"}.Nupkg(t)); rec.Code != http.StatusCreated {
		t.Errorf("push of a plain body = %d %s", rec.Code, rec.Body)
	}
	e.want(http.StatusForbidden, "", http.MethodGet, "int", flatDir+"other/index.json", tokScoped, nil)
	e.want(http.StatusForbidden, "", http.MethodDelete, "int", publishPath+"/other/1.0.0", tokScoped, nil)
	e.want(http.StatusForbidden, "", http.MethodDelete, "int", pkgPath("other", "1.0.0"), tokWriter, nil)
}

func TestHostedUnlistAndDelete(t *testing.T) {
	e := newEnv(t)
	b := e.push("int", pkg{ID: "Acme.Core", Version: "1.0.0"})
	e.push("int", pkg{ID: "Acme.Core", Version: "2.0.0"})
	listed := func() (out []bool) {
		for _, it := range e.registration("int", "acme.core") {
			out = append(out, *it.CatalogEntry.Listed)
		}
		return out
	}
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", publishPath+"/Acme.Core/2.0", tokWriter, nil)
	if got := listed(); !slices.Equal(got, []bool{true, false}) {
		t.Errorf("listed = %v", got)
	}
	// It still restores, and its version stays taken.
	e.wantVersions("int", "acme.core", "1.0.0 2.0.0")
	e.get("int", pkgPath("acme.core", "2.0.0"))
	if rec := e.put("int", tokWriter, pkg{ID: "Acme.Core", Version: "2.0.0"}.Nupkg(t)); rec.Code != http.StatusConflict {
		t.Errorf("push over an unlisted version = %d", rec.Code)
	}
	if got := string(e.get("int", searchPath+"?q=acme")); !strings.Contains(got, `"version":"1.0.0"`) {
		t.Errorf("search after the unlist: %s", got)
	}
	e.want(http.StatusOK, "", http.MethodPost, "int", publishPath+"/Acme.Core/2.0.0", tokWriter, nil)
	if got := listed(); !slices.Equal(got, []bool{true, true}) {
		t.Errorf("listed again = %v", got)
	}
	e.want(http.StatusNotFound, "", http.MethodDelete, "int", publishPath+"/acme.core/9.0.0", tokWriter, nil)
	if n := e.audited(meta.ActionHostedDeprecate, "nuget:acme.core@2.0.0", ""); n != 2 {
		t.Errorf("%d listing changes audited, want 2", n)
	}

	e.want(http.StatusNoContent, "", http.MethodDelete, "int", pkgPath("acme.core", "1.0.0"), tokDeleter, nil)
	e.wantVersions("int", "acme.core", "2.0.0")
	e.want(http.StatusNotFound, "", http.MethodDelete, "int", pkgPath("acme.core", "1.0.0"), tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", pkgPath("acme.core", "1.0.0"), tokReader, nil)
	if rec := e.put("int", tokWriter, b); rec.Code != http.StatusCreated {
		t.Errorf("push of a deleted version = %d %s", rec.Code, rec.Body)
	}
}

func TestHostedRefusesPackages(t *testing.T) {
	e := newEnv(t)
	spec := string(pkg{ID: "Acme.Core", Version: "1.0.0"}.Nuspec())
	symbols := strings.Replace(spec, "</metadata>", `<packageTypes><packageType name="SymbolsPackage" /></packageTypes></metadata>`, 1)
	for name, tc := range map[string]struct {
		body []byte
		says string
	}{
		"not a zip":     {[]byte("hello"), "no zip archive"},
		"no nuspec":     {fakeupstream.Zip(t, "a.txt", "a"), "no .nuspec"},
		"two nuspecs":   {fakeupstream.Zip(t, "a.nuspec", spec, "b.nuspec", spec), "more than one .nuspec"},
		"traversal":     {fakeupstream.Zip(t, "a.nuspec", spec, "../evil", "x"), "leaves the package"},
		"escaped":       {fakeupstream.Zip(t, "a.nuspec", spec, "lib/%2e%2e/%2e%2e/evil", "x"), "leaves the package"},
		"absolute":      {fakeupstream.Zip(t, "a.nuspec", spec, "/etc/evil", "x"), "leaves the package"},
		"backslash":     {fakeupstream.Zip(t, "a.nuspec", spec, `lib\..\..\evil`, "x"), "leaves the package"},
		"same name":     {fakeupstream.Zip(t, "a.nuspec", spec, "lib/a.dll", "x", "lib/A.dll", "y"), "two files"},
		"symbols":       {fakeupstream.Zip(t, "a.nuspec", symbols), "symbol package"},
		"bad id":        {fakeupstream.Zip(t, "a.nuspec", strings.Replace(spec, "Acme.Core", "Acme..Core", 1)), "its id"},
		"foreign id":    {fakeupstream.Zip(t, "a.nuspec", strings.Replace(spec, "Acme.Core", "Аcme.Core", 1)), "its id"},
		"bad version":   {fakeupstream.Zip(t, "a.nuspec", strings.Replace(spec, "1.0.0", "one", 1)), "its version"},
		"two ids":       {fakeupstream.Zip(t, "a.nuspec", strings.Replace(spec, "<authors>", "<id>Evil</id><authors>", 1)), "one <id>"},
		"large nuspec":  {fakeupstream.Zip(t, "a.nuspec", strings.Repeat(" ", maxNuspecBytes)+spec), "larger than"},
		"entity nuspec": {fakeupstream.Zip(t, "a.nuspec", `<!DOCTYPE p [<!ENTITY e "x">]><package><metadata><id>&e;</id><version>1</version></metadata></package>`), "not one"},
	} {
		rec := e.put("int", tokWriter, tc.body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.says) {
			t.Errorf("%s: %d %s, want 400 with %q", name, rec.Code, rec.Body, tc.says)
		}
	}
	rec := e.put("gated", tokWriter, pkg{ID: "Acme.Core", Version: "1.0.0", License: "GPL-3.0-only"}.Nupkg(t))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Header().Get(warningHeader), "no-gpl") {
		t.Errorf("push of a refused licence = %d, %q", rec.Code, rec.Header().Get(warningHeader))
	}
	if got := e.versions("int", "acme.core"); got != "404" {
		t.Errorf("after refused pushes the package lists %q", got)
	}
}

func TestGroup(t *testing.T) {
	e := newEnv(t)
	// Fake.Lib is in both proxies; the first refuses 1.0.0 (no-old).
	e.up.Add(t, pkg{ID: "Fake.Lib", Version: "1.0.0"})
	first := e.up.Add(t, pkg{ID: "Fake.Lib", Version: "1.1.0"})
	e.up2.Add(t, pkg{ID: "Fake.Lib", Version: "1.0.0"})
	e.up2.Add(t, pkg{ID: "Fake.Lib", Version: "1.1.0", License: "MIT"})
	second := e.up2.Add(t, pkg{ID: "Fake.Lib", Version: "1.2.0"})
	// The confusion: Acme.Core is ours, and corp.* always is.
	for _, up := range []*fakeupstream.NuGet{e.up, e.up2} {
		up.Add(t, pkg{ID: "Acme.Core", Version: "99.0.0"})
		up.Add(t, pkg{ID: "Corp.New", Version: "1.0.0"})
	}
	ours := pkg{ID: "Acme.Core", Version: "1.0.0"}.Nupkg(t)
	if rec := e.put("all", tokWriter, ours); rec.Code != http.StatusCreated {
		t.Fatalf("push to the group = %d %s", rec.Code, rec.Body)
	}

	e.wantVersions("all", "fake.lib", "1.1.0 1.2.0")
	if !bytes.Equal(e.get("all", pkgPath("fake.lib", "1.1.0")), first) || !bytes.Equal(e.get("all", pkgPath("fake.lib", "1.2.0")), second) {
		t.Error("a version is not from the first member that has it")
	}
	rec := e.want(http.StatusForbidden, "no-old", http.MethodGet, "all", pkgPath("fake.lib", "1.0.0"), tokReader, nil)
	if !strings.Contains(rec.Header().Get(warningHeader), "no-old") {
		t.Error("the group drops the reason a client shows")
	}
	e.want(http.StatusForbidden, "no-old", http.MethodGet, "all", registrationDir+"fake.lib/1.0.0.json", tokReader, nil)

	before := len(e.up.Requests()) + len(e.up2.Requests())
	e.wantVersions("all", "ACME.core", "1.0.0")
	if !bytes.Equal(e.get("all", pkgPath("acme.core", "1.0.0")), ours) {
		t.Error("the group serves another Acme.Core")
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "all", pkgPath("acme.core", "99.0.0"), tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "all", registrationDir+"acme.core/99.0.0.json", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "all", flatDir+"acme.core/99.0.0/acme.core.nuspec", tokReader, nil)
	for _, p := range []string{flatDir + "corp.new/index.json", registrationDir + "Corp.New/index.json", pkgPath("corp.new", "1.0.0")} {
		e.want(http.StatusNotFound, "", http.MethodGet, "all", p, tokReader, nil)
	}
	// The name stays ours when its last version is gone.
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", pkgPath("acme.core", "1.0.0"), tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "all", flatDir+"acme.core/index.json", tokReader, nil)
	if after := len(e.up.Requests()) + len(e.up2.Requests()); after != before {
		t.Errorf("the upstreams were asked for internal names: %q", e.up.Requests())
	}

	// A version's document has the group's URLs, whichever member it is of.
	var leaf servedLeaf
	if err := json.Unmarshal(e.get("all", registrationDir+"fake.lib/1.2.0.json"), &leaf); err != nil {
		t.Fatal(err)
	}
	const base = "https://stow.example/base/repository/all/"
	if leaf.PackageContent != base+pkgPath("fake.lib", "1.2.0") || leaf.CatalogEntry != base+registrationDir+"fake.lib/1.2.0.json" || leaf.PackageHash == "" {
		t.Errorf("leaf = %+v", leaf)
	}
	e.push("int", pkg{ID: "Acme.Core", Version: "1.0.0"})
	e.want(http.StatusNoContent, "", http.MethodDelete, "all", publishPath+"/acme.core/1.0.0", tokWriter, nil)
	if it := e.registration("all", "acme.core")[0]; *it.CatalogEntry.Listed {
		t.Error("the unlist through the group did nothing")
	}
}
