package terraform

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const twoHost = "registry.two.example/"

// TestGroup: a name comes from one member, hosted ones first, and a name
// that is or was hosted, or is exclusive, never from a registry.
func TestGroup(t *testing.T) {
	e := newEnv(t)
	one := e.up.Add(t, "acme/web", "1.0.0", "linux_amd64")["linux_amd64"]
	two := e.up2.Add(t, "acme/web", "1.0.0", "linux_arm64")["linux_arm64"]
	e.up2.Add(t, "acme/web", "2.0.0", "linux_amd64")
	only := e.up2.Add(t, "acme/db", "1.0.0", "linux_amd64")["linux_amd64"]
	e.up2.Add(t, "evil/web", "1.0.0", "linux_amd64")

	if got := e.listed("all", "acme/web"); got != "1.0.0" {
		t.Errorf("the first registry's versions: %q", got)
	}
	if !bytes.Equal(e.viaRegistry("all", "acme/web", "1.0.0", "linux_amd64"), one) || !bytes.Equal(e.viaRegistry("all", "acme/db", "1.0.0", "linux_amd64"), only) {
		t.Error("another zip")
	}
	// The host name tells apart two registries' providers of one name.
	if !bytes.Equal(e.viaMirror("all", oneHost+"acme/web", "1.0.0", "linux_amd64"), one) || !bytes.Equal(e.viaMirror("all", twoHost+"acme/web", "1.0.0", "linux_arm64"), two) {
		t.Error("another zip through the mirror")
	}
	if got := e.mirrored("all", twoHost+"acme/web"); got != "1.0.0 2.0.0" {
		t.Errorf("the second registry's versions: %q", got)
	}
	e.want(http.StatusForbidden, "upstream patterns", http.MethodGet, "all", twoHost+"evil/web/index.json", tokReader, nil)

	// Hosted: neither its versions nor others come from a registry.
	mine := fakeupstream.TerraformZip(t, "db", "3.0.0", "mine")
	e.want(http.StatusCreated, "", http.MethodPut, "all", providerFile("acme/db", "3.0.0", "linux_amd64"), tokWriter, mine)
	if got := e.listed("all", "acme/db"); got != "3.0.0" {
		t.Errorf("a hosted name's versions: %q", got)
	}
	if !bytes.Equal(e.viaRegistry("all", "acme/db", "3.0.0", "linux_amd64"), mine) {
		t.Error("another zip of a hosted name")
	}
	for _, p := range []string{twoHost + "acme/db/1.0.0.json", providersDir + "acme/db/1.0.0/download/linux/amd64", providerFile("acme/db", "1.0.0", "linux_amd64"),
		twoHost + "acme/db/1.0.0/" + fakeupstream.TerraformFile("acme/db", "1.0.0", "linux_amd64")} {
		e.want(http.StatusNotFound, "", http.MethodGet, "all", p, tokReader, nil)
	}
	// Claimed: also when nothing of it is left.
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", providerFile("acme/db", "3.0.0", "linux_amd64"), tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "all", twoHost+"acme/db/index.json", tokReader, nil)
	// Exclusive.
	e.up.Add(t, "corp/web", "1.0.0", "linux_amd64")
	e.want(http.StatusOK, "", http.MethodGet, "one", oneHost+"corp/web/index.json", tokReader, nil)
	for _, p := range []string{oneHost + "corp/web/index.json", oneHost + "Corp/Web/index.json", providersDir + "corp/web/versions"} {
		e.want(http.StatusNotFound, "", http.MethodGet, "all", p, tokReader, nil)
	}
	// Modules come from the hosted member, and a token limited to names is
	// held to them.
	mod := fakeupstream.TerraformModule(t, ".tar.gz", "x")
	e.want(http.StatusCreated, "", http.MethodPut, "all", modulesDir+"corp/net/aws/1.0.0/module.tar.gz", tokScoped, mod)
	if !bytes.Equal(e.module("all", "corp/net/aws", "1.0.0"), mod) {
		t.Error("another module")
	}
	e.want(http.StatusForbidden, "", http.MethodGet, "all", providersDir+"acme/web/versions", tokScoped, nil)
	e.want(http.StatusNotFound, "protocol", http.MethodGet, "all", "nothing", tokReader, nil)
}

// TestGroupOneRegistry: once a registry has a name, no other one answers for
// it: not for a version it lacks, not when its own checks fail and not when
// it does not answer, as nobody can tell then whether it has the name.
func TestGroupOneRegistry(t *testing.T) {
	// What a client asks for of a version, by either protocol.
	paths := func(host, version string) []string {
		file := fakeupstream.TerraformFile("acme/web", version, "linux_amd64")
		dir := providersDir + "acme/web/" + version + "/"
		return []string{
			dir + "download/linux/amd64", dir + file, dir + strings.TrimSuffix(file, zipSuffix) + sumsSuffix, dir + strings.TrimSuffix(file, zipSuffix) + sigSuffix,
			host + "acme/web/" + version + ".json", host + "acme/web/" + version + "/" + file,
		}
	}
	setup := func(t *testing.T) *env {
		e := newEnv(t)
		e.up.Add(t, "acme/web", "1.0.0", "linux_amd64")
		e.up2.Add(t, "acme/web", "1.0.0", "linux_amd64")
		e.up2.Add(t, "acme/web", "2.0.0", "linux_amd64")
		e.up2.Add(t, "acme/db", "1.0.0", "linux_amd64")
		return e
	}
	untouched := func(t *testing.T, e *env) {
		t.Helper()
		for _, p := range e.up2.Requests() {
			if strings.Contains(p, "acme/web") {
				t.Errorf("the second registry was asked for %s", p)
			}
		}
	}
	t.Run("a version only the second has", func(t *testing.T) {
		e := setup(t)
		for _, p := range paths(oneHost, "2.0.0") {
			e.want(http.StatusNotFound, "", http.MethodGet, "all", p, tokReader, nil)
		}
		untouched(t, e)
		// The second registry's own name for it is not in doubt.
		e.viaMirror("all", twoHost+"acme/web", "2.0.0", "linux_amd64")
	})
	t.Run("the first cannot be verified", func(t *testing.T) {
		e := setup(t)
		e.up.SetFile(e.up.SumsPath("acme/web", "1.0.0"), []byte("evil"))
		for _, p := range paths(oneHost, "1.0.0") {
			e.want(http.StatusBadGateway, "", http.MethodGet, "all", p, tokReader, nil)
		}
		untouched(t, e)
	})
	t.Run("the first does not answer", func(t *testing.T) {
		e := setup(t)
		e.up.SetDown(true)
		for _, p := range append(paths(oneHost, "1.0.0"), providersDir+"acme/web/versions", providersDir+"acme/db/versions") {
			if rec := e.do(http.MethodGet, "all", p, tokReader, nil); rec.Code < 500 {
				t.Errorf("%s = %d, want the first registry's failure", p, rec.Code)
			}
		}
		untouched(t, e)
		// The mirror names the registry, so another one's failure is no
		// reason to doubt whose provider it is.
		e.viaMirror("all", twoHost+"acme/web", "2.0.0", "linux_amd64")
	})
}
