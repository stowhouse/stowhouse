package server

import (
	"crypto/sha1" //nolint:gosec // The hosted store keeps SHA-1 checksums; not used for security.
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// putVersion stores a version of a hosted repository with files at paths,
// each of which holds its own path.
func putVersion(t *testing.T, r *running, store *fakeStore, repo, name, version string, paths ...string) {
	t.Helper()
	pub := meta.HostedPublish{Repo: repo, Name: name, Actor: "ci", Time: time.Now(), Claim: true,
		Version: &meta.HostedVersion{Version: version, Metadata: []byte(`{}`)}}
	if strings.HasSuffix(repo, "-nuget") { // It serves no file of a version whose metadata is another's.
		pub.Version.Metadata = fmt.Appendf(nil, `{"id":%q,"version":%q}`, name, version)
	}
	for _, p := range paths {
		info, err := r.srv.blobs.Put(t.Context(), strings.NewReader(p), blob.Sum([]byte(p)))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha1.Sum([]byte(p)) //nolint:gosec // See the import.
		pub.Files = append(pub.Files, meta.HostedFile{Path: p, Digest: info.Digest, Size: int64(len(p)), SHA1: sum[:], Pin: info.Pin})
	}
	if _, err := store.PutHosted(t.Context(), pub); err != nil {
		t.Fatal(err)
	}
}

type latestBody struct {
	Repository, Format, Name, Version string
	Files                             []struct{ Name, Path, URL, SHA256 string }
}

const latestKeyEnv = "STOWHOUSE_SERVER_TEST_LATEST_KEY"

// latestWorld is evaluateAccessWorld with a hosted repository of every
// format, named by it, and "closed", which anonymous readers may not read.
func latestWorld(t *testing.T, anonymous bool, change func(*config.Config)) (*running, *fakeStore) {
	t.Helper()
	key := testutil.NewPGPKey(t)
	t.Setenv(latestKeyEnv, string(key.SecretKey(t)))
	t.Setenv(apkKeyEnv, fakeupstream.NewAPKKey(t, 1).PrivateKey(t))
	r, store, _ := evaluateAccessWorld(t, anonymous, func(c *config.Config) {
		h := config.DefaultHosted()
		for _, f := range []string{config.FormatNPM, config.FormatPyPI, config.FormatGo, config.FormatCargo, config.FormatMaven,
			config.FormatHelm, config.FormatNuGet, config.FormatApt, config.FormatRPM, config.FormatAPK, config.FormatConda, config.FormatRubyGems, config.FormatTerraform, config.FormatComposer, config.FormatConan, config.FormatGeneric, config.FormatOCI} {
			repo := config.Repository{Name: "hosted-" + f, Format: f, Type: config.TypeHosted, Hosted: &h}
			switch f {
			case config.FormatApt:
				repo.Apt = &config.AptSettings{Distributions: []string{"stable"}, Architectures: []string{"amd64"}, SigningKeyEnv: latestKeyEnv}
			case config.FormatRPM:
				repo.RPM = &config.RPMSettings{SigningKeyEnv: latestKeyEnv}
			case config.FormatAPK:
				repo.APK = &config.APKSettings{SigningKeyEnv: apkKeyEnv}
			}
			c.Repositories = append(c.Repositories, repo)
		}
		no := false
		c.Repositories = append(c.Repositories, config.Repository{Name: "closed", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h, AnonymousRead: &no})
		if change != nil {
			change(c)
		}
	})
	return r, store
}

func latestPath(repo, name string) string {
	return "/api/v1/hosted/" + repo + "/packages/" + url.PathEscape(name) + "/latest"
}

// TestLatestOfEveryFormat follows the redirect, and the URL the answer
// lists, to the newest version's file in a hosted repository of each
// format, straight and through a proxy that serves the server below a
// path.
func TestLatestOfEveryFormat(t *testing.T) {
	r, store := latestWorld(t, false, nil)
	target, err := url.Parse(r.url)
	if err != nil {
		t.Fatal(err)
	}
	below := httptest.NewServer(http.StripPrefix("/stow", &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) { p.SetURL(target) }}))
	t.Cleanup(below.Close)
	for _, tc := range []struct{ repo, name, version, path string }{
		{"hosted-npm", "@acme/widget", "1.10.0", "@acme/widget/-/widget-1.10.0.tgz"},
		{"hosted-pypi", "Acme_Tool", "1.10", "acme-tool/1.10/acme_tool-1.10-py3-none-any.whl"},
		{"hosted-go", "example.com/Acme/tool", "v1.10.0", "example.com/!acme/tool/@v/v1.10.0.zip"},
		{"hosted-cargo", "ACME-tool", "1.10.0+a.b", "acme-tool/1.10.0+a.b.crate"},
		{"hosted-maven", "com.acme:tool", "1.10", "com/acme/tool/1.10/tool-1.10.jar"},
		{"hosted-helm", "tool", "1.10.0+a", "charts/tool/tool-1.10.0+a.tgz"},
		{"hosted-nuget", "Acme.Tool", "1.10.0", "v3/flatcontainer/acme.tool/1.10.0/acme.tool.1.10.0.nupkg"},
		{"hosted-apt", "tool", "1:1.10~a+b-1", "pool/main/t/tool/tool_1.10~a+b-1_amd64.deb"},
		{"hosted-rpm", "tool", "1.10^git1-1.x86_64", "Packages/t/tool-1.10^git1-1.x86_64.rpm"},
		{"hosted-apk", "tool", "1.10_p1-r2.x86_64", "x86_64/tool-1.10_p1-r2.apk"},
		{"hosted-conda", "tool", "1.10-h1_0.linux-64", "linux-64/tool-1.10-h1_0.conda"},
		{"hosted-rubygems", "tool", "1.10-java", "gems/tool-1.10-java.gem"},
		{"hosted-terraform", "acme/tool", "1.10.0", "v1/providers/acme/tool/1.10.0/terraform-provider-tool_1.10.0_linux_amd64.zip"},
		{"hosted-composer", "acme/tool", "v1.10.0", "dists/acme/tool/v1.10.0.zip"},
		{"hosted-conan", "tool", "1.10#0123456789abcdef0123456789abcdef", "v2/conans/tool/1.10/_/_/revisions/0123456789abcdef0123456789abcdef/files/conanfile.py"},
		{"hosted-terraform", "acme/net/aws", "1.10.0", "v1/modules/acme/net/aws/1.10.0/module.tar.gz"},
	} {
		stored := tc.name
		switch tc.repo {
		case "hosted-pypi":
			stored = "acme-tool"
		case "hosted-cargo":
			stored = "acme-tool"
		case "hosted-nuget":
			stored = "acme.tool"
		}
		putVersion(t, r, store, tc.repo, stored, tc.version, tc.path)
		older := strings.ReplaceAll(tc.version, "1.10", "1.9")
		putVersion(t, r, store, tc.repo, stored, older, strings.ReplaceAll(tc.path, "1.10", "1.9"))

		for _, base := range []string{"", below.URL + "/stow"} {
			at := *r
			if base != "" {
				at.url = base
			}
			code, body := at.get(t, latestPath(tc.repo, tc.name), bearer(tokenReader)...)
			var got latestBody
			if err := json.Unmarshal([]byte(body), &got); err != nil || code != 200 {
				t.Errorf("%s: latest = %d %s", tc.repo, code, body)
				continue
			}
			if want := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(tc.version, ".x86_64"), "-h1_0.linux-64"), "-java"); got.Version != want || got.Name != stored || len(got.Files) != 1 ||
				got.Files[0].Path != tc.path || got.Files[0].SHA256 != blob.Sum([]byte(tc.path)).Hex() {
				t.Errorf("%s: latest = %s", tc.repo, body)
				continue
			}
			if code, body := at.get(t, latestPath(tc.repo, tc.name)+"/download", bearer(tokenReader)...); code != 200 || body != tc.path {
				t.Errorf("%s: download from %q = %d %q, want %q", tc.repo, base, code, body, tc.path)
			}
			if base != "" {
				continue // Without base_url the URLs are of the host the proxy asked.
			}
			at.url = got.Files[0].URL
			if code, body := at.get(t, "", bearer(tokenReader)...); code != 200 || body != tc.path {
				t.Errorf("%s: %s = %d %q, want %q", tc.repo, at.url, code, body, tc.path)
			}
		}
	}
	for _, repo := range []string{"hosted-generic", "hosted-oci"} {
		if code, body := r.get(t, latestPath(repo, "a/b"), bearer(tokenReader)...); code != 400 || !strings.Contains(body, `"invalid"`) {
			t.Errorf("%s = %d %s, want 400", repo, code, body)
		}
	}
}

// TestLatestAccess: the credentials are the repository's, and who may not
// read a repository or a package is answered alike whether it exists or
// not.
func TestLatestAccess(t *testing.T) {
	for _, anonymous := range []bool{false, true} {
		r, store := latestWorld(t, anonymous, nil)
		for _, repo := range []string{"hosted-npm", "closed"} {
			for _, name := range []string{"app-lib", "secret"} {
				putVersion(t, r, store, repo, name, "1.0.0", name+"/-/"+name+"-1.0.0.tgz")
			}
		}
		putVersion(t, r, store, "hosted-cargo", "Secret", "1.0.0", "secret/1.0.0.crate")
		open := 401
		if anonymous {
			open = 200
		}
		scoped := 403
		if anonymous {
			scoped = 200 // A token never reads less than no token.
		}
		missing := 403
		if anonymous {
			missing = 404
		}
		for _, tc := range []struct {
			what, token, repo, name string
			code                    int
		}{
			{"a reader", tokenReader, "hosted-npm", "app-lib", 200},
			{"anonymous", "", "hosted-npm", "app-lib", open},
			{"anonymous, closed", "", "closed", "app-lib", 401},
			{"anonymous, no such repository", "", "nope", "app-lib", 401},
			{"an unknown token", "stw_nope", "hosted-npm", "app-lib", 401},
			{"another repository's token", tokenOneRepo, "closed", "app-lib", 403},
			{"another repository's token, no such repository", tokenOneRepo, "nope", "app-lib", 403},
			{"a token that only writes", tokenPublish, "closed", "app-lib", 403},
			{"a token's paths", tokenScoped, "closed", "app-lib", 200},
			{"outside a token's paths", tokenScoped, "closed", "secret", 403},
			{"outside a token's paths, no such package", tokenScoped, "closed", "never-was", 403},
			{"outside a token's paths, open repository", tokenScoped, "hosted-npm", "secret", scoped},
			{"a crate outside a token's paths", tokenScoped, "hosted-cargo", "secret", scoped},
			{"no such crate", tokenScoped, "hosted-cargo", "never-was", missing},
			{"no such package", tokenReader, "closed", "never-was", 404},
			{"no such repository, to one who reads all", tokenReader, "nope", "app-lib", 404},
			{"a proxy", tokenReader, "npm", "app-lib", 404},
		} {
			hdr := []string{}
			if tc.token != "" {
				hdr = bearer(tc.token)
			}
			for _, p := range []string{"", "/download"} {
				code, body := r.get(t, latestPath(tc.repo, tc.name)+p, hdr...)
				if code != tc.code {
					t.Errorf("anonymous read %t: %s%s = %d %s, want %d", anonymous, tc.what, p, code, body, tc.code)
				}
				if strings.Contains(body, "Secret") && tc.code >= 400 {
					t.Errorf("%s: %s names the crate as it is stored", tc.what, body)
				}
			}
		}
		// The two refusals of a token's paths differ in the name asked for.
		_, a := r.get(t, latestPath("closed", "secret"), bearer(tokenScoped)...)
		_, b := r.get(t, latestPath("closed", "never-was"), bearer(tokenScoped)...)
		if strings.ReplaceAll(a, "secret", "never-was") != b {
			t.Errorf("a package the token may not read is told from a missing one: %s and %s", a, b)
		}
	}
}

// TestLatestRefusalsAreSeen: a refusal is logged and counted as one of the
// repository's own is, and a name that is no repository adds no series.
func TestLatestRefusalsAreSeen(t *testing.T) {
	r, _ := latestWorld(t, false, nil)
	for _, tc := range []struct {
		repo string
		hdr  []string
		code int
	}{
		{"closed", bearer(tokenScoped), 403}, {"closed", bearer(tokenOneRepo), 403}, {"closed", nil, 401},
		{"nope", bearer(tokenOneRepo), 403}, {"nope", nil, 401},
	} {
		if code, body := r.get(t, latestPath(tc.repo, "secret"), tc.hdr...); code != tc.code {
			t.Fatalf("%s with %v = %d %s, want %d", tc.repo, tc.hdr, code, body, tc.code)
		}
	}
	for _, want := range []string{"closed", "nope"} {
		r.logs.WaitLine(t, 10*time.Second, func(l map[string]any) bool {
			return l["msg"] == "auth: refused" && l["repo"] == want && l["reason"] == "forbidden" && l["client_ip"] != ""
		})
	}
	r.logs.WaitLine(t, 10*time.Second, func(l map[string]any) bool { return l["msg"] == "auth: refused" && l["path"] == "secret" })
	_, metrics := r.get(t, "/metrics", bearer(tokenReader)...)
	for _, want := range []string{`{repo="closed",reason="forbidden"} 2`, `{repo="closed",reason="missing"} 1`, `{repo="",reason="missing"} `} {
		if !strings.Contains(metrics, "stowhouse_auth_failures_total"+want) {
			t.Errorf("no %s among the metrics", want)
		}
	}
	if strings.Contains(metrics, `repo="nope"`) {
		t.Error("a repository that does not exist has a series")
	}
}

// TestLatestPolicy: the version named is the newest stored, and the
// download is judged where every download is: the client gets the rule's
// refusal, not an older version, and it is audited once.
func TestLatestPolicy(t *testing.T) {
	r, store := latestWorld(t, false, func(c *config.Config) {
		c.Policy.Rules = append(c.Policy.Rules, config.Rule{Name: "blocked", Type: config.RulePackageList, OnError: config.FailClosed,
			Params: &config.PackageList{Deny: []config.PackageListEntry{{Ecosystem: "npm", Packages: []string{"app-lib"}, Versions: []string{"=2.0.0"}, Reason: "SEC-9"}}}})
		for i := range c.Repositories {
			if c.Repositories[i].Name == "hosted-npm" {
				c.Repositories[i].Policy = []string{"blocked"}
			}
		}
	})
	tarball := func(v string) string { return "app-lib/-/app-lib-" + v + ".tgz" }
	putVersion(t, r, store, "hosted-npm", "app-lib", "1.0.0", tarball("1.0.0"))
	putVersion(t, r, store, "hosted-npm", "app-lib", "2.0.0", tarball("2.0.0"))
	at := latestPath("hosted-npm", "app-lib")
	if code, body := r.get(t, at, bearer(tokenReader)...); code != 200 || !strings.Contains(body, `"version":"2.0.0"`) {
		t.Errorf("latest = %d %s, want 2.0.0", code, body)
	}
	events := func() int { return strings.Count(r.audit.String(), `"coords":"npm:app-lib@2.0.0"`) }
	direct, reason := r.get(t, "/repository/hosted-npm/"+tarball("2.0.0"), bearer(tokenReader)...)
	n := events()
	code, body := r.get(t, at+"/download", bearer(tokenReader)...)
	if code != 403 || code != direct || body != reason || !strings.Contains(body, "SEC-9") {
		t.Errorf("download = %d %s, want the client's own %d %s", code, body, direct, reason)
	}
	if got := events(); n == 0 || got != 2*n {
		t.Errorf("%d audit events of the client's download, %d after the second:\n%s", n, got, r.audit.String())
	}
	if code, body := r.get(t, at+"/download?prefix=1", bearer(tokenReader)...); code != 200 || body != tarball("1.0.0") {
		t.Errorf("download of 1.x = %d %s", code, body)
	}
}

// TestLatestAnswers checks the headers: the relative redirect, the ETag
// and the caching, and the error for several files.
func TestLatestAnswers(t *testing.T) {
	r, store := latestWorld(t, false, nil)
	putVersion(t, r, store, "hosted-pypi", "six", "1", "six/1.0/six-1.0.tar.gz", "six/1.0/six-1.0-py3-none-any.whl")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	type answer struct {
		code   int
		header http.Header
	}
	do := func(method, path string, hdr ...string) answer {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, r.url+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return answer{resp.StatusCode, resp.Header}
	}
	at := latestPath("hosted-pypi", "six")
	auth := bearer(tokenReader)
	resp := do(http.MethodGet, at, auth...)
	tag := resp.header.Get("ETag")
	if resp.code != 200 || tag == "" || resp.header.Get("Cache-Control") != "private, no-cache" {
		t.Errorf("latest = %d %v", resp.code, resp.header)
	}
	if got := do(http.MethodHead, at, auth...); got.code != 200 || got.header.Get("ETag") != tag {
		t.Errorf("HEAD = %d %v", got.code, got.header)
	}
	if got := do(http.MethodGet, at, append(auth, "If-None-Match", tag)...); got.code != 304 {
		t.Errorf("If-None-Match = %d", got.code)
	}
	if got := do(http.MethodGet, at, "If-None-Match", tag); got.code != 401 {
		t.Errorf("If-None-Match without a token = %d", got.code)
	}
	resp = do(http.MethodGet, at+"/download?file=*.whl", auth...)
	if want := "../../../../../../../repository/hosted-pypi/files/six/1.0/six-1.0-py3-none-any.whl"; resp.code != http.StatusFound || resp.header.Get("Location") != want {
		t.Errorf("download = %d to %q, want %q", resp.code, resp.header.Get("Location"), want)
	}
	code, body := r.get(t, at+"/download", auth...)
	if code != 400 || !strings.Contains(body, "six-1.0-py3-none-any.whl, six-1.0.tar.gz") {
		t.Errorf("download of two files = %d %s", code, body)
	}
	putVersion(t, r, store, "hosted-pypi", "six", "2", "six/2.0/six-2.0.tar.gz")
	if got := do(http.MethodGet, at, append(auth, "If-None-Match", tag)...); got.code != 200 {
		t.Errorf("If-None-Match after a publish = %d", got.code)
	}
	if code, body := r.get(t, at+"?nope=1", auth...); code != 400 || !strings.Contains(body, "unknown parameter") {
		t.Errorf("an unknown parameter = %d %s", code, body)
	}
}
