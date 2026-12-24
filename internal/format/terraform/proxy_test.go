package terraform

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const oneHost = "registry.one.example/"

func TestProxy(t *testing.T) {
	e := newEnv(t)
	zips := e.up.Add(t, "acme/web", "1.2.0", "linux_amd64", "darwin_arm64")
	e.up.Add(t, "acme/web", "1.10.0-beta.1", "linux_amd64")
	e.up.Add(t, "acme/web", "0.9.0", "linux_amd64")

	// Both protocols list what policy lets through.
	if got := e.listed("one", "acme/web"); got != "1.2.0 1.10.0-beta.1" {
		t.Errorf("versions: %q", got)
	}
	if got := e.mirrored("one", oneHost+"acme/web"); got != "1.10.0-beta.1 1.2.0" {
		t.Errorf("mirrored: %q", got)
	}
	for _, p := range []string{"linux_amd64", "darwin_arm64"} {
		if b := e.viaMirror("one", oneHost+"acme/web", "1.2.0", p); !bytes.Equal(b, zips[p]) {
			t.Errorf("mirror: another zip for %s", p)
		}
		if b := e.viaRegistry("one", "acme/web", "1.2.0", p); !bytes.Equal(b, zips[p]) {
			t.Errorf("registry: another zip for %s", p)
		}
	}
	// A name's case does not matter, nor does it to a link.
	if b := e.viaMirror("one", "Registry.One.Example/ACME/Web", "1.2.0", "linux_amd64"); !bytes.Equal(b, zips["linux_amd64"]) {
		t.Error("another zip for a name in capitals")
	}
	if n := e.audited(meta.ActionServe, "terraform:acme/web@1.2.0", ""); n != 5 {
		t.Errorf("%d downloads audited, want 5", n)
	}
	fetched := 0
	for _, p := range e.up.Requests() {
		if strings.HasSuffix(p, "_linux_amd64.zip") {
			fetched++
		}
	}
	if fetched != 1 {
		t.Errorf("the zip was fetched %d times", fetched)
	}

	// Refused by policy at each step, whatever the client was told before.
	const old = "acme/web/0.9.0"
	for _, p := range []string{
		oneHost + old + ".json", oneHost + old + "/terraform-provider-web_0.9.0_linux_amd64.zip",
		providersDir + old + "/download/linux/amd64", providersDir + old + "/terraform-provider-web_0.9.0_linux_amd64.zip",
	} {
		e.want(http.StatusForbidden, "too old", http.MethodGet, "one", p, tokReader, nil)
	}
	if e.audited(meta.ActionDecision, "terraform:acme/web@0.9.0", "no-old") == 0 {
		t.Error("no refusal audited")
	}
	for _, c := range []struct {
		status     int
		sub, p     string
		method, to string
	}{
		{404, "", oneHost + "acme/none/index.json", http.MethodGet, "one"},
		{404, "", oneHost + "acme/web/3.0.0.json", http.MethodGet, "one"},
		{404, "", providersDir + "acme/web/1.2.0/download/plan9/mips", http.MethodGet, "one"},
		{404, "mirrors registry.one.example", "registry.two.example/acme/web/index.json", http.MethodGet, "one"},
		{404, "serves providers, not modules", modulesDir + "acme/net/aws/versions", http.MethodGet, "one"},
		{404, "protocol", "acme/web", http.MethodGet, "one"},
		{404, "protocol", oneHost + "acme/web/v1.2.0.json", http.MethodGet, "one"},
		{404, "not found", oneHost + "acme%2fweb/index.json", http.MethodGet, "one"},
		{405, "read-only", providersDir + "acme/web/1.2.0/terraform-provider-web_1.2.0_linux_amd64.zip", http.MethodPut, "one"},
		{403, "upstream patterns", providersDir + "evil/web/versions", http.MethodGet, "two"},
	} {
		e.want(c.status, c.sub, c.method, c.to, c.p, tokReader, nil)
	}

	// min-age counts from when the repository first saw a version.
	if got := e.listed("aged", "acme/web"); got != "" {
		t.Errorf("listed before their time: %q", got)
	}
	e.want(http.StatusForbidden, "age", http.MethodGet, "aged", providersDir+"acme/web/1.2.0/download/linux/amd64", tokReader, nil)
}

func TestDiscovery(t *testing.T) {
	e := newEnv(t)
	for repo, want := range map[string]services{
		"one": {Providers: "../v1/providers/"}, "int": {Providers: "../v1/providers/", Modules: "../v1/modules/"},
		"unsigned": {Modules: "../v1/modules/"}, "all": {Providers: "../v1/providers/", Modules: "../v1/modules/"},
	} {
		var got services
		e.get(repo, DiscoveryPath, &got)
		if got != want {
			t.Errorf("%s: %+v, want %+v", repo, got, want)
		}
		e.want(http.StatusUnauthorized, "", http.MethodGet, repo, DiscoveryPath, "", nil)
	}
	rec := httptest.NewRecorder()
	ServeDiscovery(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/"+DiscoveryPath, nil), config.Repository{Type: config.TypeHosted, Terraform: &config.TerraformSettings{SigningKeyEnv: "X"}}, "https://stow.example/repository/int")
	if want := `{"modules.v1":"https://stow.example/repository/int/v1/modules/","providers.v1":"https://stow.example/repository/int/v1/providers/"}`; strings.TrimSpace(rec.Body.String()) != want {
		t.Errorf("of the host: %s", rec.Body)
	}
}

// TestProxyUnverified: what a registry does not vouch for as it should is
// not served, and audited.
func TestProxyUnverified(t *testing.T) {
	const down = providersDir + "acme/web/1.0.0/download/linux/amd64"
	const zipPath = providersDir + "acme/web/1.0.0/terraform-provider-web_1.0.0_linux_amd64.zip"
	other := testutil.NewPGPKey(t)
	set := func(key string, v any) func(*testing.T, *fakeupstream.Terraform) {
		return func(_ *testing.T, up *fakeupstream.Terraform) {
			up.Edit("/"+down, func(d map[string]any) { d[key] = v })
		}
	}
	for name, tc := range map[string]struct {
		change func(*testing.T, *fakeupstream.Terraform)
		rule   string // audited
		sub    string
	}{
		"zip changed": {func(_ *testing.T, up *fakeupstream.Terraform) {
			up.SetFile("/files/acme/web/1.0.0/terraform-provider-web_1.0.0_linux_amd64.zip", []byte("evil"))
		}, config.RuleTerraformDigest, "cannot be verified"},
		"list changed": {func(_ *testing.T, up *fakeupstream.Terraform) {
			up.SetFile(up.SumsPath("acme/web", "1.0.0"), []byte(strings.Repeat("0", 64)+"  terraform-provider-web_1.0.0_linux_amd64.zip\n"))
		}, config.RuleTerraformSignature, "not signed"},
		"another key": {func(t *testing.T, up *fakeupstream.Terraform) {
			up.Edit("/"+down, func(d map[string]any) {
				d["signing_keys"] = map[string]any{"gpg_public_keys": []any{map[string]any{"ascii_armor": string(other.ArmoredPublicKey(t))}}}
			})
		}, config.RuleTerraformSignature, "not signed"},
		"no readable key":  {set("signing_keys", map[string]any{"gpg_public_keys": []any{map[string]any{"ascii_armor": "x"}}}), config.RuleTerraformSignature, "no key can be read"},
		"another shasum":   {set("shasum", strings.Repeat("ab", 32)), config.RuleTerraformDigest, "do not agree"},
		"another platform": {set("arch", "arm64"), "", "describes"},
		"another file":     {set("filename", "terraform-provider-web_2.0.0_linux_amd64.zip"), "", "the file is named"},
		"path in filename": {set("filename", "../x.zip"), "", "the file is named"},
		"no shasum":        {set("shasum", ""), "", "no SHA-256"},
		"no signature":     {set("shasums_signature_url", ""), "", "no signature"},
		"missing list":     {set("shasums_url", "/files/none"), "", "which it names"},
		"git URL":          {set("download_url", "git::https://github.com/acme/web.git"), "", "not an https one"},
		"file URL":         {set("download_url", "file:///etc/passwd"), "", "not an https one"},
		"URL with a user":  {set("download_url", "https://u:p@files.example/x.zip"), "", "user name"},
		"another host":     {set("download_url", "https://169.254.169.254/x.zip"), "", "upstream.artifact_hosts"},
		"http on it":       {set("shasums_url", "http://files.example/x"), "", "upstream.artifact_hosts"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.up.Add(t, "acme/web", "1.0.0", "linux_amd64")
			tc.change(t, e.up)
			rec := e.want(http.StatusBadGateway, tc.sub, http.MethodGet, "one", zipPath, tokReader, nil)
			if strings.Contains(rec.Body.String(), "u:p") {
				t.Errorf("credentials in the answer: %s", rec.Body)
			}
			if n := e.audited(meta.ActionDecision, "terraform:acme/web@1.0.0", tc.rule); (tc.rule != "") != (n > 0) {
				t.Errorf("%d refusals audited by %q", n, tc.rule)
			}
		})
	}
}

// TestProxyUnverifiedOnce: a list or a signature that fails its check is not
// kept, so the version is served as soon as the registry answers right.
func TestProxyUnverifiedOnce(t *testing.T) {
	const file = "terraform-provider-web_1.0.0_linux_amd64.zip"
	for name, wrong := range map[string]func(*testing.T, *fakeupstream.Terraform) (path string, body []byte){
		"list": func(_ *testing.T, up *fakeupstream.Terraform) (string, []byte) {
			return up.SumsPath("acme/web", "1.0.0"), []byte("<html>try again</html>")
		},
		"list with the zip's checksum": func(t *testing.T, up *fakeupstream.Terraform) (string, []byte) {
			return up.SumsPath("acme/web", "1.0.0"), []byte(hexSum(up.Add(t, "acme/web", "1.0.0", "linux_amd64")["linux_amd64"]) + "  " + file + "\n\n")
		},
		"signature": func(_ *testing.T, up *fakeupstream.Terraform) (string, []byte) {
			return up.SumsPath("acme/web", "1.0.0") + ".sig", []byte("<html>try again</html>")
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.up.Add(t, "acme/web", "1.0.0", "linux_amd64")
			path, body := wrong(t, e.up)
			e.up.SetFile(path, body)
			const down = providersDir + "acme/web/1.0.0/download/linux/amd64"
			rec := e.want(http.StatusBadGateway, "", http.MethodGet, "one", down, tokReader, nil)
			if strings.Contains(rec.Body.String(), "#") {
				t.Errorf("a cache key in the answer: %s", rec.Body)
			}
			e.up.SetFile(path, nil)
			e.viaRegistry("one", "acme/web", "1.0.0", "linux_amd64")
		})
	}
}

// TestMirrorNewPlatform: a platform the registry adds to a version is in the
// mirror's list, though what the registry says of the others is unchanged.
func TestMirrorNewPlatform(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, "acme/web", "1.0.0", "linux_amd64")
	e.viaMirror("one", oneHost+"acme/web", "1.0.0", "linux_amd64")
	e.up.Add(t, "acme/web", "1.0.0", "linux_arm64")
	e.viaMirror("one", oneHost+"acme/web", "1.0.0", "linux_arm64")
}

// TestProxySignedAgain: a registry that signs a version again, with another
// key or for a platform more, is believed again.
func TestProxySignedAgain(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, "acme/web", "1.0.0", "linux_amd64")
	e.viaRegistry("one", "acme/web", "1.0.0", "linux_amd64")
	e.up.Key = testutil.NewPGPKey(t)
	e.up.Add(t, "acme/web", "1.0.0", "linux_arm64")
	e.viaRegistry("one", "acme/web", "1.0.0", "linux_arm64")
	e.viaRegistry("one", "acme/web", "1.0.0", "linux_amd64")
	e.viaMirror("one", oneHost+"acme/web", "1.0.0", "linux_arm64")
}

// TestProxyWithoutKeys: a registry may name no key, as OpenTofu's does for
// providers whose authors gave it none. The checksums still have to agree.
func TestProxyWithoutKeys(t *testing.T) {
	e := newEnv(t)
	zips := e.up.Add(t, "acme/web", "1.0.0", "linux_amd64")
	const down = providersDir + "acme/web/1.0.0/download/linux/amd64"
	e.up.Edit("/"+down, func(d map[string]any) { d["signing_keys"] = map[string]any{"gpg_public_keys": nil} })
	if b := e.viaMirror("one", oneHost+"acme/web", "1.0.0", "linux_amd64"); !bytes.Equal(b, zips["linux_amd64"]) {
		t.Error("another zip")
	}
	e.want(http.StatusOK, `"gpg_public_keys":[]`, http.MethodGet, "one", down, tokReader, nil)
	e.up.SetFile(e.up.SumsPath("acme/web", "1.0.0"), []byte(strings.Repeat("0", 64)+"  terraform-provider-web_1.0.0_linux_amd64.zip\n"))
	e.want(http.StatusBadGateway, "do not agree", http.MethodGet, "aged", providersDir+"acme/web/1.0.0/terraform-provider-web_1.0.0_linux_amd64.zip", tokReader, nil)
}

func TestProxyOfNoRegistry(t *testing.T) {
	for body, sub := range map[string]string{
		`{}`: "names no providers.v1", `[`: "unusable", `{"providers.v1": 4}`: "not a URL",
		`{"providers.v1": "https://elsewhere.example/v1/"}`: "on another host",
	} {
		e := newEnv(t)
		e.up.SetFile("/"+DiscoveryPath, []byte(body))
		e.want(http.StatusBadGateway, sub, http.MethodGet, "one", providersDir+"acme/web/versions", tokReader, nil)
	}
}

// TestLinks: a client is given links it can follow without credentials,
// and a link opens nothing else.
func TestLinks(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, "acme/web", "1.0.0", "linux_amd64")
	const from = providersDir + "acme/web/1.0.0/download/linux/amd64"
	var d providerDownload
	hdr := e.get("one", from, &d)
	if cc := hdr.Get("Cache-Control"); cc != "no-store" || hdr.Get("ETag") != "" {
		t.Errorf("an answer with links: Cache-Control %q, ETag %q", cc, hdr.Get("ETag"))
	}
	_, query, _ := strings.Cut(d.URL, "?")
	if query == "" {
		t.Fatalf("no permission in %q", d.URL)
	}
	e.follow(http.StatusUnauthorized, "one", from, withoutQuery(d.URL))
	e.follow(http.StatusUnauthorized, "one", from, withoutQuery(d.SumsURL)+"?"+query)
	// The version was let through, so its download is; a rule still decides.
	if n := e.audited(meta.ActionServe, "terraform:acme/web@1.0.0", ""); n != 0 {
		t.Errorf("%d downloads", n)
	}
	e.follow(http.StatusOK, "one", from, d.URL)
	for _, l := range e.audit.Lines(t) {
		if l["action"] == meta.ActionServe && l["principal"] != "reader" {
			t.Errorf("a download by link is audited as %v's", l["principal"])
		}
	}
	if strings.Contains(e.auditText(), query) {
		t.Error("a link's permission is in the audit log")
	}
}

func (e *env) auditText() string { return e.audit.String() }

func TestLogged(t *testing.T) {
	err := errors.New(`Get "https://a.example/x.zip?token=secret&b=c": EOF`)
	if got := logged(err); got != `Get "https://a.example/x.zip?...": EOF` {
		t.Error(got)
	}
}
