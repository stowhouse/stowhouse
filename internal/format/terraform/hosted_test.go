package terraform

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

func providerFile(provider, version, plat string) string {
	return providersDir + provider + "/" + version + "/" + fakeupstream.TerraformFile(provider, version, plat)
}

// push uploads a provider's zip to repo and returns it.
func (e *env) push(repo, provider, version, plat string) []byte {
	e.t.Helper()
	b := fakeupstream.TerraformZip(e.t, typeName(provider), version, "hosted "+plat)
	e.want(http.StatusCreated, hexSum(b), http.MethodPut, repo, providerFile(provider, version, plat), tokWriter, b)
	return b
}

func TestHostedProviders(t *testing.T) {
	e := newEnv(t)
	linux := e.push("int", "corp/web", "1.0.0", "linux_amd64")
	mac := e.push("int", "corp/web", "1.0.0", "darwin_arm64")
	e.push("int", "corp/web", "1.1.0", "linux_amd64")
	e.push("int", "corp/webby", "3.0.0", "linux_amd64") // Another name that starts as this one.
	if got := e.listed("int", "corp/web"); got != "1.0.0 1.1.0" {
		t.Errorf("versions: %q", got)
	}
	if got := e.mirrored("int", "any.example:8443/corp/web"); got != "1.0.0 1.1.0" {
		t.Errorf("mirrored: %q", got)
	}
	for p, want := range map[string][]byte{"linux_amd64": linux, "darwin_arm64": mac} {
		if !bytes.Equal(e.viaRegistry("int", "corp/web", "1.0.0", p), want) || !bytes.Equal(e.viaMirror("int", "any.example/corp/web", "1.0.0", p), want) {
			t.Errorf("another zip for %s", p)
		}
	}
	// The signed list has every platform, for a client's lock file.
	list := e.want(http.StatusOK, hexSum(mac), http.MethodGet, "int", strings.TrimSuffix(providerFile("corp/web", "1.0.0", "linux_amd64"), ".zip")+sumsSuffix, tokReader, nil)
	if !strings.Contains(list.Body.String(), hexSum(linux)) {
		t.Errorf("list: %s", list.Body)
	}
	const down = providersDir + "corp/web/1.0.0/download/"
	for _, c := range []struct {
		status           int
		sub, method, tok string
		p                string
		body             []byte
	}{
		{409, "exists", http.MethodPut, tokWriter, providerFile("corp/web", "1.0.0", "linux_amd64"), linux},
		{403, "", http.MethodPut, tokReader, providerFile("corp/web", "2.0.0", "linux_amd64"), linux},
		{403, "", http.MethodPut, tokScoped, providerFile("team/web", "2.0.0", "linux_amd64"), linux},
		{401, "", http.MethodPut, "", providerFile("corp/web", "2.0.0", "linux_amd64"), linux},
		{403, "too old", http.MethodPut, tokWriter, providerFile("corp/web", "0.1.0", "linux_amd64"), linux},
		{400, "at its root", http.MethodPut, tokWriter, providerFile("corp/other", "2.0.0", "linux_amd64"), linux},
		{400, "not a usable archive", http.MethodPut, tokWriter, providerFile("corp/web", "2.0.0", "linux_amd64"), []byte("PK")},
		{400, "is stored at", http.MethodPut, tokWriter, providersDir + "corp/web/2.0.0/web.zip", linux},
		{400, "is stored at", http.MethodPut, tokWriter, providersDir + "corp/web/v2.0.0/terraform-provider-web_v2.0.0_linux_amd64.zip", linux},
		{400, "is stored at", http.MethodPut, tokWriter, "any.example/corp/web/2.0.0/terraform-provider-web_2.0.0_linux_amd64.zip", linux},
		{400, "is stored at", http.MethodPut, tokWriter, strings.TrimSuffix(providerFile("corp/web", "2.0.0", "linux_amd64"), ".zip") + sumsSuffix, linux},
		{405, "", http.MethodPost, tokWriter, providerFile("corp/web", "2.0.0", "linux_amd64"), linux},
		{404, "", http.MethodGet, tokReader, down + "plan9/mips", nil},
		{404, "", http.MethodGet, tokReader, providersDir + "corp/none/versions", nil},
		{404, "", http.MethodGet, tokReader, providersDir + "corp/web/3.0.0/download/linux/amd64", nil},
		{404, "", http.MethodGet, tokReader, providerFile("corp/web", "3.0.0", "linux_amd64"), nil},
		{200, "", http.MethodGet, tokScoped, down + "linux/amd64", nil},
	} {
		e.want(c.status, c.sub, c.method, "int", c.p, c.tok, c.body)
	}
	e.want(http.StatusForbidden, "", http.MethodDelete, "int", providerFile("corp/web", "1.0.0", "linux_amd64"), tokWriter, nil)
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", providerFile("corp/web", "1.0.0", "linux_amd64"), tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", down+"linux/amd64", tokReader, nil)
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", providerFile("corp/web", "1.0.0", "darwin_arm64"), tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodDelete, "int", providerFile("corp/web", "1.0.0", "darwin_arm64"), tokDeleter, nil)
	if got := e.listed("int", "corp/web"); got != "1.1.0" {
		t.Errorf("versions left: %q", got)
	}
}

// TestHostedWithoutKey: without a key to sign with a repository is a
// network mirror, and says so to a client of the registry protocol.
func TestHostedWithoutKey(t *testing.T) {
	e := newEnv(t)
	b := e.push("unsigned", "corp/web", "0.1.0", "linux_amd64")
	if !bytes.Equal(e.viaMirror("unsigned", "any.example/corp/web", "0.1.0", "linux_amd64"), b) {
		t.Error("another zip")
	}
	e.want(http.StatusNotImplemented, "network_mirror", http.MethodGet, "unsigned", providersDir+"corp/web/0.1.0/download/linux/amd64", tokReader, nil)
	// It allows redeploys.
	b2 := fakeupstream.TerraformZip(t, "web", "0.1.0", "again")
	e.want(http.StatusOK, hexSum(b2), http.MethodPut, "unsigned", providerFile("corp/web", "0.1.0", "linux_amd64"), tokWriter, b2)
	if !bytes.Equal(e.viaMirror("unsigned", "any.example/corp/web", "0.1.0", "linux_amd64"), b2) {
		t.Error("the replaced zip is served")
	}
}

func (e *env) module(repo, name, version string) []byte {
	e.t.Helper()
	from := modulesDir + name + "/" + version + "/download"
	rec := e.want(http.StatusNoContent, "", http.MethodGet, repo, from, tokReader, nil)
	link := rec.Header().Get("X-Terraform-Get")
	if !strings.HasPrefix(link, "../") {
		e.t.Fatalf("link %q, which clients do not take for a relative one", link)
	}
	return e.follow(http.StatusOK, repo, from, link)
}

func TestHostedModules(t *testing.T) {
	e := newEnv(t)
	tgz, zip := fakeupstream.TerraformModule(t, ".tar.gz", "one"), fakeupstream.TerraformModule(t, ".zip", "two")
	const mod = "corp/net/aws"
	e.want(http.StatusCreated, "", http.MethodPut, "int", modulesDir+mod+"/1.0.0/module.tar.gz", tokWriter, tgz)
	e.want(http.StatusCreated, "", http.MethodPut, "int", modulesDir+mod+"/1.1.0/module.zip", tokWriter, zip)
	if !bytes.Equal(e.module("int", mod, "1.0.0"), tgz) || !bytes.Equal(e.module("int", "Corp/Net/aws", "1.1.0"), zip) {
		t.Error("another archive")
	}
	var doc moduleVersions
	e.get("int", modulesDir+mod+"/versions", &doc)
	if len(doc.Modules) != 1 || len(doc.Modules[0].Versions) != 2 || doc.Modules[0].Versions[1].Version != "1.1.0" {
		t.Errorf("versions: %+v", doc)
	}
	if n := e.audited(meta.ActionServe, "terraform:corp/net/aws@1.0.0", ""); n != 1 {
		t.Errorf("%d downloads audited", n)
	}
	// A version is one archive.
	e.want(http.StatusConflict, "", http.MethodPut, "int", modulesDir+mod+"/1.0.0/module.zip", tokWriter, zip)
	e.want(http.StatusCreated, "", http.MethodPut, "unsigned", modulesDir+mod+"/1.0.0/module.tar.gz", tokWriter, tgz)
	e.want(http.StatusOK, "", http.MethodPut, "unsigned", modulesDir+mod+"/1.0.0/module.zip", tokWriter, zip)
	if !bytes.Equal(e.module("unsigned", mod, "1.0.0"), zip) {
		t.Error("the replaced archive is served")
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "unsigned", modulesDir+mod+"/1.0.0/module.tar.gz", tokReader, nil)
	e.want(http.StatusBadRequest, "no .tf file", http.MethodPut, "int", modulesDir+mod+"/2.0.0/module.tar.gz", tokWriter,
		tarOf(t, tar.Header{Name: "net-aws-2.0.0/main.tf"}))
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", modulesDir+mod+"/1.0.0/module.tar.gz", tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", modulesDir+mod+"/1.0.0/download", tokReader, nil)
}

func tarOf(t testing.TB, hs ...tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for _, h := range hs {
		if h.Typeflag != tar.TypeXGlobalHeader {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
