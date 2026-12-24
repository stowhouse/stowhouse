package api_test

import (
	"crypto/sha1" //nolint:gosec // What a search is asked for.
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// cursor and uncursor encode and decode the next of a page.
func cursor(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func uncursor(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type assetsReply struct {
	Assets []struct {
		Repository, Format, Name, Group, Version, Path, SHA256, SHA1 string
		Size                                                         int64
		CreatedAt                                                    time.Time `json:"created_at"`
	}
	Next string
}

func (p assetsReply) found() []string {
	out := []string{}
	for _, a := range p.Assets {
		out = append(out, a.Repository+" "+a.Name+"@"+a.Version+" "+a.Path)
	}
	return out
}

// cache stores content as file of name@version in proxy repository repo.
func (e *env) cache(t *testing.T, repo, ecosystem, name, version, file, content string) {
	t.Helper()
	d := blob.Sum([]byte(content))
	if err := e.store.PutArtifact(t.Context(), meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: repo,
		Coordinates: coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: version}, Filename: file},
		Digest: d, Size: int64(len(content)), SHA1: sha1.Sum([]byte(content)), UpstreamURL: "https://secret.example/" + file, //nolint:gosec // As above.
		Pin: testutil.PinBlob(t, e.store, d)}); err != nil {
		t.Fatal(err)
	}
}

func sha1Hex(s string) string {
	h := sha1.Sum([]byte(s)) //nolint:gosec // As above.
	return hex.EncodeToString(h[:])
}

func (e *env) repository(t *testing.T, spec map[string]any) {
	t.Helper()
	expect(t, "create "+spec["name"].(string), e.do(t, http.MethodPost, "/api/v1/repositories", admin(), spec), http.StatusCreated, "")
}

// TestAssetSearchAPI finds stored files by checksum and coordinates, in
// each order, a page at a time, and refuses what is no search.
func TestAssetSearchAPI(t *testing.T) {
	e := hostedEnv(t)
	e.repository(t, map[string]any{"name": "central", "format": "maven", "type": "proxy", "upstream": map[string]any{"url": publicUpstream}})
	e.cache(t, "central", "maven", "org.example:lib", "1.0", "lib-1.0.jar", "jar one")
	e.cache(t, "central", "maven", "org.example:lib", "1.10", "lib-1.10.jar", "jar ten!")
	e.cache(t, "central", "maven", "org.example.sub:other", "1.0", "other-1.0.jar", "jar one")
	e.cache(t, "npm", "npm", "@acme/widget", "9.0.0", "widget-9.0.0.tgz", "nine")

	search := func(name string, q url.Values, want ...string) assetsReply {
		t.Helper()
		r := e.do(t, http.MethodGet, "/api/v1/search/assets?"+q.Encode(), viewerToken(), nil)
		expect(t, name, r, http.StatusOK, "")
		var p assetsReply
		if err := decode(t, r, &p); err != nil || p.Assets == nil {
			t.Fatalf("%s = %s", name, body(r))
		}
		if got := p.found(); !slices.Equal(got, append([]string{}, want...)) {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
		if strings.Contains(string(r.Body), "secret.example") {
			t.Errorf("%s shows where a file came from: %s", name, r.Body)
		}
		return p
	}
	const (
		one   = "central org.example:lib@1.0 lib-1.0.jar"
		ten   = "central org.example:lib@1.10 lib-1.10.jar"
		other = "central org.example.sub:other@1.0 other-1.0.jar"
		w10   = "npm-int @acme/widget@1.0.0 @acme/widget/-/widget-1.0.0.tgz"
		w11   = "npm-int @acme/widget@1.1.0 @acme/widget/-/widget-1.1.0.tgz"
		w9    = "npm @acme/widget@9.0.0 widget-9.0.0.tgz"
	)
	sum := blob.Sum([]byte("jar one"))
	p := search("sha256", url.Values{"sha256": {sum.Hex()}}, other, one)
	if a := p.Assets[1]; a.Format != "maven" || a.Group != "org.example" || a.Size != 7 || a.SHA256 != sum.Hex() || a.SHA1 != sha1Hex("jar one") || a.CreatedAt.IsZero() {
		t.Errorf("asset = %+v", a)
	}
	search("sha256 as a digest, pasted", url.Values{"sha256": {" SHA256:" + strings.ToUpper(sum.Hex()) + "\n"}}, other, one)
	search("sha1", url.Values{"sha1": {sha1Hex("jar one")}, "group": {"org.example"}}, one)
	search("an unknown checksum", url.Values{"sha1": {sha1Hex("nothing")}})
	search("name", url.Values{"name": {"widget"}}, w10, w11, w9)
	search("whole name", url.Values{"name": {"@Acme/Widget"}, "version": {"1.*"}}, w10, w11)
	search("start of a name", url.Values{"name": {"oth*"}}, other)
	search("group", url.Values{"group": {"org.example"}}, one, ten)
	search("start of a group", url.Values{"group": {"org.exam*"}, "version": {"1.0"}}, other, one)
	search("format", url.Values{"group": {"@acme"}, "format": {"maven"}})
	search("repository", url.Values{"name": {"widget"}, "repo": {"npm"}}, w9)
	search("reversed", url.Values{"name": {"lib"}, "sort": {"-version"}}, ten, one)
	search("by size", url.Values{"group": {"org.example*"}, "sort": {"-size"}}, ten, one, other)
	search("wildcards are text", url.Values{"name": {"w%dget"}})
	e.repository(t, map[string]any{"name": "npm-all", "format": "npm", "type": "group", "group": map[string]any{"members": []string{"npm-int", "npm"}}})
	search("a group, to one who reads its members", url.Values{"name": {"widget"}, "repo": {"npm-all"}}, w10, w11, w9)

	for _, sort := range []string{"", "name", "-name", "version", "-version", "repository", "-repository", "created", "-created", "size", "-size"} {
		q := url.Values{"name": {"wid*"}}
		if sort != "" {
			q.Set("sort", sort)
		}
		r := e.do(t, http.MethodGet, "/api/v1/search/assets?"+q.Encode(), admin(), nil)
		var whole assetsReply
		if err := decode(t, r, &whole); err != nil || len(whole.Assets) != 3 || whole.Next != "" {
			t.Fatalf("sort %q = %v %s", sort, err, r.Body)
		}
		var got []string
		q.Set("limit", "1")
		for range 5 {
			r := e.do(t, http.MethodGet, "/api/v1/search/assets?"+q.Encode(), admin(), nil)
			var page assetsReply
			if err := decode(t, r, &page); err != nil || len(page.Assets) != 1 {
				t.Fatalf("sort %q, a page = %v %s", sort, err, r.Body)
			}
			got = append(got, page.found()...)
			if page.Next == "" {
				break
			}
			q.Set("after", page.Next)
		}
		if !slices.Equal(got, whole.found()) {
			t.Errorf("sort %q page by page = %q, want %q", sort, got, whole.found())
		}
	}

	next := search("a page", url.Values{"name": {"widget"}, "limit": {"2"}}, w10, w11).Next
	for _, tt := range []struct{ name, query, field string }{
		{"nothing", "", "name"},
		{"a version alone", "version=1.0", "name"},
		{"a format alone", "format=npm", "name"},
		{"a short sha256", "sha256=abcd", "sha256"},
		{"a sha256 of zeros", "sha256=" + strings.Repeat("0", 64), "sha256"},
		{"a sha1 as sha256", "sha256=" + sha1Hex("x"), "sha256"},
		{"not hexadecimal", "sha1=" + strings.Repeat("g", 40), "sha1"},
		{"a sha1 of zeros", "name=widget&sha1=" + strings.Repeat("0", 40), "sha1"},
		{"a short start", "name=wi*", "name"},
		{"everything", "group=*", "group"},
		{"every version", "name=widget&version=*", "version"},
		{"a long name", "name=" + strings.Repeat("a", 501), "name"},
		{"NUL", "name=a%00b", "name"},
		{"not UTF-8", "name=widget&version=%ff", "version"},
		{"an unknown format", "name=widget&format=deb", "format"},
		{"an unknown order", "name=widget&sort=digest", "sort"},
		{"a double minus", "name=widget&sort=--name", "sort"},
		{"no limit", "name=widget&limit=0", "limit"},
		{"a large limit", "name=widget&limit=501", "limit"},
		{"a made-up cursor", "name=widget&after=x", "after"},
		{"a cursor that is no position", "name=widget&after=e30", "after"},
		{"a cursor of another order", "name=widget&sort=size&after=" + next, "after"},
		{"a cursor with NUL", "name=widget&after=" + cursor(`{"o":"name","n":"a\u0000","c":"2026-01-01T00:00:00Z"}`), "after"},
	} {
		expect(t, tt.name, e.do(t, http.MethodGet, "/api/v1/search/assets?"+tt.query, admin(), nil), http.StatusBadRequest, tt.field)
	}
	expect(t, "unknown repository", e.do(t, http.MethodGet, "/api/v1/search/assets?name=widget&repo=nope", admin(), nil), http.StatusNotFound, "")
	expect(t, "anonymous", e.do(t, http.MethodGet, "/api/v1/search/assets?name=widget", nil, nil), http.StatusUnauthorized, "")
}

// TestLimitedAssetSearch: a caller with roles on single repositories finds
// what these hold, and of a group's members' files only what the group
// serves, under its name. Neither a page's length nor its cursor tells of
// the files left out.
func TestLimitedAssetSearch(t *testing.T) {
	e := rolesEnv(t, `  - {name: zzhid-a, format: npm, type: proxy, upstream: {url: "https://zzhid.example/", artifact_hosts: [], exclude: [wid-excluded]}}
  - {name: zzhid-b, format: npm, type: proxy, upstream: {url: "https://zzhid.example/", artifact_hosts: []}}
  - {name: zzhid-h, format: npm, type: hosted}
  - {name: front, format: npm, type: group, group: {members: [zzhid-a, zzhid-h, zzhid-b], exclusive: ["wid-private-*"]}}
`)

	e.cache(t, "zzhid-a", "npm", "wid-both", "1.0.0", "wid-both-1.0.0.tgz", "both a")
	e.cache(t, "zzhid-b", "npm", "wid-both", "1.0.0", "wid-both-1.0.0.tgz", "both b")
	e.cache(t, "zzhid-b", "npm", "wid-later", "1.0.0", "wid-later-1.0.0.tgz", "later")
	e.cache(t, "zzhid-a", "npm", "wid-excluded", "1.0.0", "wid-excluded-1.0.0.tgz", "x a")
	e.cache(t, "zzhid-b", "npm", "wid-excluded", "2.0.0", "wid-excluded-2.0.0.tgz", "x b")
	e.cache(t, "zzhid-b", "npm", "wid-taken", "1.0.0", "wid-taken-1.0.0.tgz", "taken")
	for i := range 30 { // More than a page, and between what is shown.
		e.cache(t, "zzhid-b", "npm", fmt.Sprintf("wid-private-%02d", i), "1.0.0", "p.tgz", fmt.Sprint("private ", i))
	}
	for repo, name := range map[string]string{"zzhid-h": "wid-taken", testutil.RolesBound: "wid-mine", testutil.RolesUnbound: "wid-mine"} {
		pub := meta.HostedPublish{Repo: repo, Name: name, Version: &meta.HostedVersion{Version: "3.0.0"}, Actor: "ci", Time: time.Now(),
			Files: []meta.HostedFile{hostedFile(name+"/-/"+name+"-3.0.0.tgz", "f")}}
		testutil.PinFiles(t, e.store, pub.Files)
		if _, err := e.store.PutHosted(t.Context(), pub); err != nil {
			t.Fatal(err)
		}
	}
	const (
		both  = "front wid-both@1.0.0 wid-both-1.0.0.tgz"
		later = "front wid-later@1.0.0 wid-later-1.0.0.tgz"
		taken = "front wid-taken@3.0.0 wid-taken/-/wid-taken-3.0.0.tgz"
		mine  = "lib wid-mine@3.0.0 wid-mine/-/wid-mine-3.0.0.tgz"
	)
	for _, tt := range []struct {
		who  string
		role []string
		want []string
	}{
		{"group", []string{"front"}, []string{both, later, taken}},
		{"hosted", []string{testutil.RolesBound}, []string{mine}},
		{"two", []string{"front", testutil.RolesBound}, []string{both, later, mine, taken}},
	} {
		roles := map[string]meta.RepositoryRole{}
		for _, r := range tt.role {
			roles[r] = meta.RepositoryReader
		}
		c := e.bound(t, tt.who, meta.UserRoleNone, roles)
		for _, limit := range []int{1, 2, 3, 500} {
			got, after := []string{}, ""
			for range 10 {
				r := e.asLimited(t, c, http.MethodGet, fmt.Sprintf("/api/v1/search/assets?name=wid*&limit=%d&after=%s", limit, after), nil)
				checkHidden(t, tt.who, r, false)
				var page assetsReply
				if err := decode(t, r, &page); err != nil || r.StatusCode != http.StatusOK {
					t.Fatalf("%s = %d %s", tt.who, r.StatusCode, r.Body)
				}
				got, after = append(got, page.found()...), page.Next
				if after == "" {
					break
				}
				if len(page.Assets) != limit {
					t.Errorf("%s: a page of %d of %d with a next one", tt.who, len(page.Assets), limit)
				}
				checkHidden(t, tt.who+"'s cursor", &reply{Body: uncursor(t, after)}, false)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("%s, %d at a time = %q, want %q", tt.who, limit, got, tt.want)
			}
		}
		// A checksum is no way around it.
		for _, content := range []string{"both b", "x a", "x b", "taken", "private 7"} {
			r := e.asLimited(t, c, http.MethodGet, "/api/v1/search/assets?sha1="+sha1Hex(content), nil)
			if r.StatusCode != http.StatusOK || strings.TrimSpace(string(r.Body)) != `{"assets":[]}` {
				t.Errorf("%s finds %q by its checksum: %d %s", tt.who, content, r.StatusCode, r.Body)
			}
		}
	}

	none := e.bound(t, "none", meta.UserRoleNone, nil)
	if r := e.asLimited(t, none, http.MethodGet, "/api/v1/search/assets?name=wid*", nil); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("a user with no role at all = %d %s", r.StatusCode, r.Body)
	}
	// A token that only reads packages is not let in.
	expect(t, "a repository token", e.do(t, http.MethodGet, "/api/v1/search/assets?name=wid*", map[string]string{"Authorization": "Bearer " + tokenRead}, nil), http.StatusForbidden, "")
}
