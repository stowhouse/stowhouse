package server

import (
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// catalogConfig has oci repositories of every type. %q is the blob path;
// %s are the tokens of catalogTokens.
const catalogConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %q}}
  metadata: {type: postgres, postgres: {dsn_env: STOWHOUSE_SERVER_TEST_DSN}}
osv: {enabled: false}
repositories:
  - {name: team, format: oci, type: hosted}
  - {name: team-b, format: oci, type: hosted}
  - {name: open, format: oci, type: hosted, anonymous_read: true}
  - {name: files, format: generic, type: hosted, anonymous_read: true}
  - {name: hub, format: oci, type: proxy, upstream: {url: "https://registry-1.docker.io", token_realm_hosts: [auth.docker.io], exclude: [banned/*]}}
  - {name: all, format: oci, type: group, group: {members: [team, team-b, hub], exclusive: ["internal/**"]}}
auth:
  tokens:
%s`

// catalogTokens are the callers of the catalog tests: token name to
// repositories and, after a '|', path patterns.
var catalogTokens = map[string]string{
	"everything": `["*"]`,
	"team":       `[team]`,
	"files":      `[files]`,
	"group":      `[all]`,
	"web":        `[team, hub, all]|["web/**"]`,
	"suffix":     `[team]|["*-public", "nothing/x"]`,
}

func startCatalog(t *testing.T) (*running, *fakeStore) {
	t.Helper()
	var tokens strings.Builder
	for name, spec := range catalogTokens {
		repos, paths, _ := strings.Cut(spec, "|")
		if paths != "" {
			paths = ", paths: " + paths
		}
		fmt.Fprintf(&tokens, "    - {name: %s, sha256: %s, repositories: %s, scopes: [read]%s}\n", name, auth.Hash("stw_"+name), repos, paths)
	}
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(catalogConfig, t.TempDir(), tokens.String())))
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	return r, store
}

// cacheImage records an entry of image name in proxy repo's cache.
func cacheImage(t *testing.T, r *running, store *fakeStore, repo, name, file string) {
	t.Helper()
	content := repo + name + file
	d := blob.Sum([]byte(content))
	info, err := r.srv.blobs.Put(t.Context(), strings.NewReader(content), d)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PutArtifact(t.Context(), meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: repo, Filename: file,
		Coordinates: coord.Coordinates{Ecosystem: "oci", Name: name, Version: d.String()}}, Digest: d, Size: info.Size, CreatedAt: time.Now(), Pin: info.Pin}); err != nil {
		t.Fatal(err)
	}
}

// catalog returns one page as token ("" for none) and its next link.
func (r *running) catalog(t *testing.T, token, query string) (response, []string, string) {
	t.Helper()
	var hdr []string
	if token != "" {
		hdr = basic("stw_" + token)
	}
	resp, body := r.do(t, http.MethodGet, "/v2/_catalog"+query, hdr...)
	if resp.StatusCode != http.StatusOK {
		return resp, nil, ""
	}
	var out struct {
		Repositories []string `json:"repositories"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || out.Repositories == nil {
		t.Fatalf("catalog body %q: %v", body, err)
	}
	next := ""
	if l := resp.Header.Get("Link"); l != "" {
		m := regexp.MustCompile(`^</v2/_catalog(\?[^>]*)>; rel="next"$`).FindStringSubmatch(l)
		if m == nil {
			t.Fatalf("Link = %q", l)
		}
		next = m[1]
	}
	return resp, out.Repositories, next
}

// TestOCICatalog lists the catalog as several callers, whole and in pages
// of every size: each sees exactly the images it may pull, in byte order.
func TestOCICatalog(t *testing.T) {
	r, store := startCatalog(t)
	for _, img := range []string{"team app", "team web", "team web/ui", "team website", "team x-public", "team-b app", "team-b zz", "open tool"} {
		repo, name, _ := strings.Cut(img, " ")
		seedImage(t, r, store, repo, name, "1.0")
	}
	// Claimed in a hosted repository, with nothing to pull: not listed, and
	// never served from the proxy through the group.
	if err := store.ClaimOCIName(t.Context(), meta.HostedClaim{Repo: "team", Name: "library/claimed", ClaimedAt: time.Now(), ClaimedBy: "ci"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"library/alpine", "library/claimed", "banned/tool", "internal/base", "app"} {
		cacheImage(t, r, store, "hub", name, meta.OCICachedManifestFilename)
	}
	cacheImage(t, r, store, "hub", "library/alpine", "blob")
	cacheImage(t, r, store, "hub", "library/blobs-only", "blob")

	open := []string{"open/tool"}
	team := []string{"team/app", "team/web", "team/web/ui", "team/website", "team/x-public"}
	teamB := []string{"team-b/app", "team-b/zz"}
	hub := []string{"hub/app", "hub/internal/base", "hub/library/alpine", "hub/library/claimed"}
	group := []string{"all/app", "all/library/alpine", "all/web", "all/web/ui", "all/website", "all/x-public", "all/zz"}
	for token, want := range map[string][]string{
		"":           open,
		"files":      open,
		"team":       slices.Concat(open, team),
		"everything": slices.Concat(group, hub, open, teamB, team),
		"group":      slices.Concat(group, open),
		// Path patterns limit reads of hosted images and of a group, not of
		// a proxy.
		"web":    {"all/web", "all/web/ui", "hub/app", "hub/internal/base", "hub/library/alpine", "hub/library/claimed", "open/tool", "team/web", "team/web/ui"},
		"suffix": {"open/tool", "team/x-public"},
	} {
		if !slices.IsSorted(want) {
			t.Fatalf("%s: the wanted names are not in byte order", token)
		}
		resp, got, next := r.catalog(t, token, "")
		if !slices.Equal(got, want) || next != "" {
			t.Errorf("catalog of %q = %d %q (next %q)\nwant %q", token, resp.StatusCode, got, next, want)
		}
		if challenged := resp.Header.Get("WWW-Authenticate") != ""; challenged != (token == "") {
			t.Errorf("catalog of %q: challenge = %t", token, challenged)
		}
		for n := 1; n <= len(want)+1; n++ {
			var paged []string
			q := fmt.Sprintf("?n=%d", n)
			for q != "" {
				_, page, next := r.catalog(t, token, q)
				if len(page) > n || len(page) == 0 || next != "" && len(page) != n {
					t.Fatalf("catalog of %q%s = %q, next %q", token, q, page, next)
				}
				paged, q = append(paged, page...), next
			}
			if !slices.Equal(paged, want) {
				t.Errorf("catalog of %q in pages of %d = %q", token, n, paged)
			}
		}
		// Every listed name can be continued from, and so can any other.
		for _, last := range append(slices.Clone(want), "", "a", "all", "all/", "team", "team-", "team-b/", "team/", "team/web!", "zzz", "hub/library/blobs-only", "~") {
			i, found := slices.BinarySearch(want, last)
			if found {
				i++
			}
			if _, got, _ := r.catalog(t, token, "?last="+url.QueryEscape(last)); !slices.Equal(got, want[i:]) {
				t.Errorf("catalog of %q after %q = %q, want %q", token, last, got, want[i:])
			}
		}
	}

	if resp, got, next := r.catalog(t, "everything", "?n=0"); resp.StatusCode != http.StatusOK || len(got) != 0 || next != "" {
		t.Errorf("n=0 = %d %q %q", resp.StatusCode, got, next)
	}
	for _, q := range []string{"?n=-1", "?n=x", "?last=%00", "?last=%ff"} {
		if resp, _, _ := r.catalog(t, "team", q); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("GET %s = %d, want 400", q, resp.StatusCode)
		}
	}
	if resp, _, _ := r.catalog(t, "wrong", ""); resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") == "" {
		t.Errorf("a bad token = %d %v", resp.StatusCode, resp.Header)
	}
	if resp, body := r.do(t, http.MethodPost, "/v2/_catalog", basic("stw_team")...); resp.StatusCode != http.StatusMethodNotAllowed || !strings.Contains(body, "UNSUPPORTED") {
		t.Errorf("POST = %d %s", resp.StatusCode, body)
	}
	if resp, body := r.do(t, http.MethodHead, "/v2/_catalog", basic("stw_team")...); resp.StatusCode != http.StatusOK || body != "" {
		t.Errorf("HEAD = %d %q", resp.StatusCode, body)
	}
}

// TestOCICatalogClosed: with no repository open to anonymous reads the
// catalog asks for credentials, and a token that reads no oci repository
// gets an empty list, not a refusal naming one.
func TestOCICatalogClosed(t *testing.T) {
	w := newWorld(t)
	cfg := w.configWith(t, "public", closedAuth())
	cfg.Repositories = append(cfg.Repositories, imagesRepo("images"))
	store := newFakeStore()
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	seedImage(t, r, store, "images", "app", "1.0")
	resp, body := r.do(t, http.MethodGet, "/v2/_catalog")
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != `Basic realm="stowhouse"` ||
		!strings.Contains(body, "UNAUTHORIZED") || strings.Contains(body, "images") {
		t.Errorf("anonymous = %d %v %s", resp.StatusCode, resp.Header, body)
	}
	if resp, body := r.do(t, http.MethodGet, "/v2/_catalog", basic(tokenNPM)...); resp.StatusCode != http.StatusOK || body != `{"repositories":[]}`+"\n" {
		t.Errorf("a token of another repository = %d %s", resp.StatusCode, body)
	}
	if resp, body := r.do(t, http.MethodGet, "/v2/_catalog", basic(tokenCI)...); resp.StatusCode != http.StatusOK || body != `{"repositories":["images/app"]}`+"\n" {
		t.Errorf("a token of every repository = %d %s", resp.StatusCode, body)
	}
	for range 30 {
		if resp, _ = r.do(t, http.MethodGet, "/v2/_catalog", basic("stw_wrong")...); resp.StatusCode == http.StatusTooManyRequests {
			break
		}
	}
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Errorf("repeated bad tokens = %d %v", resp.StatusCode, resp.Header)
	}
}
