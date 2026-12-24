package server

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const tokenPathsCI = "stw_server_paths_ci" //nolint:gosec // Test token.

func propertiesPath(repo, name, version string) string {
	if version == "" {
		return "/api/v1/hosted/" + repo + "/properties/" + name
	}
	return "/api/v1/hosted/" + repo + "/packages/" + url.PathEscape(name) + "/versions/" + url.PathEscape(version) + "/properties"
}

// patch sends a merge patch with token, none for "".
func (r *running) patch(t *testing.T, path, token, body string) (int, string) {
	t.Helper()
	hdr := []string{"Content-Type", "application/merge-patch+json"}
	if token != "" {
		hdr = append(hdr, bearer(token)...)
	}
	return r.send(t, http.MethodPatch, path, body, hdr...)
}

type propertiesBody struct {
	Repository, Name, Version string
	Properties                map[string]string
}

// TestPropertiesOfEveryFormat sets, reads, changes and removes properties of
// a version of each format, by the name and version a client would write.
func TestPropertiesOfEveryFormat(t *testing.T) {
	r, store := latestWorld(t, false, nil)
	for _, tc := range []struct{ repo, stored, storedVersion, name, version string }{
		{"hosted-npm", "@acme/widget", "1.0.0", "@acme/widget", "1.0.0"},
		{"hosted-pypi", "acme-tool", "1", "Acme_Tool", "1.0.0"},
		{"hosted-go", "example.com/Acme/tool", "v1.0.0", "example.com/Acme/tool", "v1.0.0"},
		{"hosted-cargo", "ACME-tool", "1.0.0+a.b", "acme_tool", "1.0.0+a.b"},
		{"hosted-maven", "com.acme:tool", "1.0", "com.acme:tool", "1.0"},
		{"hosted-helm", "tool", "1.0.0+a", "tool", "1.0.0+a"},
		{"hosted-nuget", "acme.tool", "1.0.0-rc.1", "Acme.Tool", "1.0-RC.1"},
		{"hosted-apt", "tool", "1:1.0~a-1", "tool", "1:1.0~a-1"},
		{"hosted-rpm", "tool", "1.0-1.x86_64", "tool", "1.0-1.x86_64"},
		{"hosted-apk", "tool", "1.0-r0.x86_64", "tool", "1.0-r0.x86_64"},
		{"hosted-conda", "tool", "1.0-h1_0.linux-64", "tool", "1.0-h1_0.linux-64"},
		{"hosted-rubygems", "tool", "1.0-java", "tool", "1.0-java"},
		{"hosted-conan", "acme/stable/tool", "1.0#0123456789abcdef0123456789abcdef", "acme/stable/tool", "1.0#0123456789abcdef0123456789abcdef"},
		{"hosted-generic", "dir/x y.bin", "", "dir/x%20y.bin", ""},
	} {
		if tc.version == "" {
			f := meta.HostedPublish{Repo: tc.repo, Name: tc.stored, Actor: "ci", Time: time.Now(), Files: []meta.HostedFile{genericFile(t, r, tc.stored)}}
			if _, err := store.PutHosted(t.Context(), f); err != nil {
				t.Fatal(err)
			}
		} else {
			file := "x/" + tc.stored + ".bin"
			if tc.repo == "hosted-cargo" {
				file = "acme-tool/1.0.0+a.b.crate"
			}
			putVersion(t, r, store, tc.repo, tc.stored, tc.storedVersion, file)
		}
		at := propertiesPath(tc.repo, tc.name, tc.version)
		read := func(want map[string]string) {
			t.Helper()
			code, body := r.get(t, at, bearer(tokenReader)...)
			var got propertiesBody
			if err := json.Unmarshal([]byte(body), &got); err != nil || code != 200 || got.Properties == nil || !maps.Equal(got.Properties, want) ||
				got.Repository != tc.repo || got.Name != tc.stored || got.Version != tc.storedVersion {
				t.Errorf("%s: properties = %d %s, want %v", tc.repo, code, body, want)
			}
		}
		read(map[string]string{})
		if code, body := r.patch(t, at, tokenPublish, `{"build":"7","env":"ci"}`); code != 200 {
			t.Errorf("%s: PATCH = %d %s", tc.repo, code, body)
		}
		read(map[string]string{"build": "7", "env": "ci"})
		if code, body := r.patch(t, at, tokenPublish, `{"build":"8","env":null}`); code != 200 {
			t.Errorf("%s: the second PATCH = %d %s", tc.repo, code, body)
		}
		read(map[string]string{"build": "8"})
	}
}

func genericFile(t *testing.T, r *running, path string) meta.HostedFile {
	t.Helper()
	info, err := r.srv.blobs.Put(t.Context(), strings.NewReader(path), blob.Sum([]byte(path)))
	if err != nil {
		t.Fatal(err)
	}
	return meta.HostedFile{Path: path, Digest: info.Digest, Size: int64(len(path)), SHA1: make([]byte, 20), Pin: info.Pin}
}

// TestPropertiesAccess: who reads a package reads its properties, who
// publishes it writes them, and nobody else learns what there is.
func TestPropertiesAccess(t *testing.T) {
	for _, anonymous := range []bool{false, true} {
		r, store := latestWorld(t, anonymous, func(c *config.Config) {
			h := config.DefaultHosted()
			h.Deployment = config.DeployReadOnly
			c.Repositories = append(c.Repositories, config.Repository{Name: "frozen", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h})
			c.Auth.Tokens = append(c.Auth.Tokens, config.Token{Name: "ci", SHA256: auth.Hash(tokenPathsCI), Repositories: []string{"*"},
				Scopes: []string{config.ScopeRead, config.ScopeWrite}, Paths: []string{"app-*"}})
		})
		for _, repo := range []string{"hosted-npm", "closed", "frozen"} {
			for _, name := range []string{"app-lib", "secret"} {
				putVersion(t, r, store, repo, name, "1.0.0", name+"/-/"+name+"-1.0.0.tgz")
			}
		}
		putVersion(t, r, store, "hosted-cargo", "Secret", "1.0.0", "secret/1.0.0.crate")
		open := 401
		if anonymous {
			open = 200
		}
		const get, patch = http.MethodGet, http.MethodPatch
		for _, tc := range []struct {
			what, method, token, repo, name, version string
			code                                     int
		}{
			{"a reader", get, tokenReader, "closed", "app-lib", "1.0.0", 200},
			{"anonymous", get, "", "hosted-npm", "app-lib", "1.0.0", open},
			{"anonymous, closed", get, "", "closed", "app-lib", "1.0.0", 401},
			{"a token that only writes", get, tokenPublish, "closed", "app-lib", "1.0.0", 403},
			{"outside a token's paths", get, tokenScoped, "closed", "secret", "1.0.0", 403},
			{"outside a token's paths, no such package", get, tokenScoped, "closed", "never-was", "1.0.0", 403},
			{"another repository's token, no such repository", get, tokenOneRepo, "nope", "app-lib", "1.0.0", 403},
			{"no such version", get, tokenReader, "closed", "app-lib", "2.0.0", 404},
			{"no such repository, to one who reads all", get, tokenReader, "nope", "app-lib", "1.0.0", 404},
			{"a proxy", get, tokenReader, "npm", "app-lib", "1.0.0", 404},
			{"a read-only repository", get, tokenReader, "frozen", "app-lib", "1.0.0", 200},

			{"a writer", patch, tokenPublish, "closed", "app-lib", "1.0.0", 200},
			{"a writer within its paths", patch, tokenPathsCI, "closed", "app-lib", "1.0.0", 200},
			{"a writer outside its paths", patch, tokenPathsCI, "closed", "secret", "1.0.0", 403},
			{"a writer outside its paths, no such package", patch, tokenPathsCI, "closed", "never-was", "1.0.0", 403},
			{"a crate outside a writer's paths", patch, tokenPathsCI, "hosted-cargo", "secret", "1.0.0", 403},
			{"a reader writes", patch, tokenReader, "hosted-npm", "app-lib", "1.0.0", 403},
			{"anonymous writes", patch, "", "hosted-npm", "app-lib", "1.0.0", 401},
			{"anonymous writes, no such repository", patch, "", "nope", "app-lib", "1.0.0", 401},
			{"an unknown token writes", patch, "stw_nope", "hosted-npm", "app-lib", "1.0.0", 401},
			{"no such version to write", patch, tokenPublish, "closed", "app-lib", "2.0.0", 404},
			{"no such repository to write", patch, tokenPublish, "nope", "app-lib", "1.0.0", 404},
			{"a read-only repository written", patch, tokenPublish, "frozen", "app-lib", "1.0.0", 405},
			{"a read-only repository, by a reader", patch, tokenReader, "frozen", "app-lib", "1.0.0", 403},
			{"an image", patch, tokenPublish, "hosted-oci", "app", "v1", 400},
			{"a version of a generic repository", patch, tokenPublish, "hosted-generic", "app", "1", 400},
			{"a file of a version", patch, tokenPublish, "closed", "app-lib/-/app-lib-1.0.0.tgz", "", 400},
			{"no such file", patch, tokenPublish, "hosted-generic", "app", "", 404},
		} {
			var hdr []string
			if tc.token != "" {
				hdr = bearer(tc.token)
			}
			at := propertiesPath(tc.repo, tc.name, tc.version)
			var code int
			var body string
			if tc.method == get {
				code, body = r.get(t, at, hdr...)
			} else {
				code, body = r.patch(t, at, tc.token, `{"build":"7"}`)
			}
			if code != tc.code || code >= 400 && !strings.Contains(body, `"code"`) {
				t.Errorf("anonymous read %t: %s = %d %s, want %d", anonymous, tc.what, code, body, tc.code)
			}
			if strings.Contains(body, "Secret") {
				t.Errorf("%s: %s names the crate as it is stored", tc.what, body)
			}
		}
		// A refusal for the paths says the same of a missing package.
		for _, m := range []func(name string) (int, string){
			func(name string) (int, string) {
				return r.get(t, propertiesPath("closed", name, "1.0.0"), bearer(tokenScoped)...)
			},
			func(name string) (int, string) {
				return r.patch(t, propertiesPath("closed", name, "1.0.0"), tokenPathsCI, `{}`)
			},
		} {
			_, a := m("secret")
			if _, b := m("never-was"); a != b {
				t.Errorf("a package out of reach is told from a missing one: %s and %s", a, b)
			}
		}
		// What others wrote is not told to a token that only writes.
		if anonymous {
			continue
		}
		if _, body := r.patch(t, propertiesPath("closed", "app-lib", "1.0.0"), tokenPublish, `{"mine":"1"}`); strings.Contains(body, "properties") || strings.Contains(body, "build") {
			t.Errorf("a token that only writes reads %s", body)
		}
		if _, body := r.patch(t, propertiesPath("closed", "app-lib", "1.0.0"), tokenPathsCI, `{}`); !strings.Contains(body, `"properties":{"build":"7","mine":"1"}`) {
			t.Errorf("a token that reads too is told %s", body)
		}
	}
}

// TestPropertiesRequests: what a PATCH may say, and what the audit log says
// of it: the keys, never a value.
func TestPropertiesRequests(t *testing.T) {
	r, store := latestWorld(t, false, nil)
	putVersion(t, r, store, "hosted-npm", "app-lib", "1.0.0", "app-lib/-/app-lib-1.0.0.tgz")
	at := propertiesPath("hosted-npm", "app-lib", "1.0.0")
	events := func() []string {
		var out []string
		for l := range strings.Lines(r.audit.String()) {
			if strings.Contains(l, `"`+meta.ActionHostedProperties+`"`) {
				out = append(out, l)
			}
		}
		return out
	}
	many := map[string]string{}
	for i := range meta.MaxProperties + 1 {
		many[fmt.Sprint("k", i)] = "v"
	}
	tooMany, _ := json.Marshal(many)
	for _, tc := range []struct {
		what, body, says string
		code             int
	}{
		{"not JSON", "build=7", "one JSON object", 400},
		{"a number", `{"build":7}`, "build", 400},
		{"a bad key", `{"a b":"x"}`, "letters", 400},
		{"a control character", `{"note":"s3cret\u001b[31m"}`, "U+001B", 400},
		{"a long value", `{"note":"` + strings.Repeat("s", meta.MaxPropertyValueBytes+1) + `"}`, "1024", 400},
		{"too many", string(tooMany), "32", 400},
		{"a large body", `{"note":"` + strings.Repeat("s", 65<<10) + `"}`, "65536", 413},
		{"nothing", `{}`, "", 200},
		{"a key that is not there", `{"nope":null}`, "", 200},
	} {
		code, body := r.patch(t, at, tokenPublish, tc.body)
		if code != tc.code || !strings.Contains(body, tc.says) || strings.Contains(body, "s3cret") || strings.Contains(body, "invalid metadata") {
			t.Errorf("%s = %d %.200s, want %d with %q", tc.what, code, body, tc.code, tc.says)
		}
	}
	if code, body := r.send(t, http.MethodPatch, at, `{}`, append(bearer(tokenPublish), "Content-Type", "text/plain")...); code != 415 {
		t.Errorf("text/plain = %d %s", code, body)
	}
	if got := events(); len(got) != 0 {
		t.Errorf("events of requests that changed nothing: %q", got)
	}
	if code, body := r.patch(t, at, tokenPublish, `{"build":"s3cret-7","env":"ci"}`); code != 200 {
		t.Fatalf("PATCH = %d %s", code, body)
	}
	if code, body := r.patch(t, at, tokenPublish, `{"build":"s3cret-8","env":null,"nope":null}`); code != 200 {
		t.Fatalf("PATCH = %d %s", code, body)
	}
	got := events()
	if len(got) != 2 || strings.Contains(strings.Join(got, ""), "s3cret") {
		t.Fatalf("events = %q", got)
	}
	for _, want := range []string{`set the properties build; removed the properties env"`, `"principal":"publish"`, `"coords":"npm:app-lib@1.0.0"`, `"repo":"hosted-npm"`} {
		if !strings.Contains(got[1], want) {
			t.Errorf("the event %s does not have %s", got[1], want)
		}
	}
}
