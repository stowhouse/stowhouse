package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/oci"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// closedWriterAuth is writerAuth with anonymous read off.
func closedWriterAuth() string {
	return "auth:\n  tokens:\n    - {name: writer, sha256: " + auth.Hash(tokenWriter) + ", repositories: [\"*\"], scopes: [read, write]}\n"
}

// anonymous returns r with its own anonymous_read set.
func anonymous(r config.Repository, open bool) config.Repository {
	r.AnonymousRead = &open
	return r
}

// formatRepos returns a proxy and a hosted repository of every format this
// build serves (hosted apt, rpm and apk need a signing key and share the guard
// and Authorize with the rest), named <prefix><format>-<type>.
func formatRepos(prefix, upstream, aptKey, apkKey string, open bool) []config.Repository {
	var out []config.Repository
	for f := range formats {
		up := config.DefaultUpstream()
		up.URL, up.ArtifactHosts = upstream, []string{}
		r := config.Repository{Name: prefix + f + "-proxy", Format: f, Type: config.TypeProxy, Upstream: up}
		switch f {
		case config.FormatApt:
			r.Apt = &config.AptSettings{Distributions: []string{"stable"}, Keys: []string{aptKey}}
		case config.FormatRPM:
			r.RPM = &config.RPMSettings{VerifyRepomd: true, Keys: []string{aptKey}}
		case config.FormatAPK:
			r.APK = &config.APKSettings{Keys: []string{apkKey}, FilterIndex: true, SigningKeyEnv: apkKeyEnv}
		case config.FormatHex:
			r.Hex = &config.HexSettings{Keys: []string{apkKey}, SigningKeyEnv: apkKeyEnv}
		}
		if f != config.FormatGitLFS { // Hosted only.
			out = append(out, anonymous(r.WithDefaults(), open))
		}
		if f != config.FormatApt && f != config.FormatRPM && f != config.FormatAPK {
			h := config.DefaultHosted()
			hr := config.Repository{Name: prefix + f + "-hosted", Format: f, Type: config.TypeHosted, Hosted: &h}
			if f == config.FormatHex {
				hr.Hex = &config.HexSettings{SigningKeyEnv: apkKeyEnv}
			}
			out = append(out, anonymous(hr.WithDefaults(), open))
		}
	}
	return out
}

// readPath is a read of repository r that its format answers.
func readPath(r config.Repository) string {
	mount := "/repository/" + r.Name + "/"
	switch r.Format {
	case config.FormatNPM:
		return mount + "is-number"
	case config.FormatPyPI:
		return mount + "simple/six/"
	case config.FormatGo:
		return mount + "example.com/m/@v/list"
	case config.FormatCargo:
		return mount + "config.json"
	case config.FormatApt:
		return mount + "dists/stable/Release"
	case config.FormatRPM:
		return mount + "repodata/repomd.xml"
	case config.FormatMaven:
		return mount + "com/acme/lib/maven-metadata.xml"
	case config.FormatHelm:
		return mount + "index.yaml"
	case config.FormatAPK:
		return mount + "x86_64/APKINDEX.tar.gz"
	case config.FormatHex:
		return mount + "public_key"
	case config.FormatHuggingFace:
		return mount + "api/models/acme/bert"
	case config.FormatGitLFS:
		return mount + "acme/app/locks"
	case config.FormatConda:
		return mount + "noarch/repodata.json"
	case config.FormatRubyGems:
		return mount + "versions"
	case config.FormatTerraform:
		return mount + ".well-known/terraform.json"
	case config.FormatComposer:
		return mount + "packages.json"
	case config.FormatConan:
		return mount + "v2/conans/search?q=lib"
	case config.FormatNuGet:
		return mount + "index.json"
	case config.FormatOCI:
		return "/v2/" + r.Name + "/acme/app/tags/list"
	}
	return mount
}

// TestAnonymousReadEveryFormat serves an open and a closed repository of
// every format and type under each global setting: only the closed ones ask
// an anonymous reader for credentials, and no write is anonymous.
func TestAnonymousReadEveryFormat(t *testing.T) {
	for _, global := range []bool{false, true} {
		t.Run(fmt.Sprintf("global %t", global), func(t *testing.T) {
			w := newWorld(t)
			aptKey := string(fakeupstream.NewApt(t, fakeupstream.AptOptions{}).Key.PublicKey(t))
			apkKey := fakeupstream.NewAPKKey(t, 0).PublicKey(t)
			t.Setenv(apkKeyEnv, fakeupstream.NewAPKKey(t, 1).PrivateKey(t))
			block := closedWriterAuth()
			if global {
				block = writerAuth()
			}
			cfg := w.configWith(t, "public", block)
			cfg.Repositories = append(cfg.Repositories, formatRepos("open-", w.npm.URL, aptKey, apkKey, true)...)
			cfg.Repositories = append(cfg.Repositories, formatRepos("closed-", w.npm.URL, aptKey, apkKey, false)...)
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			r := start(t, fakeOptions(cfg, newFakeStore()))
			r.waitReady(t)
			for _, repo := range cfg.Repositories {
				path, open := readPath(repo), global
				if repo.AnonymousRead != nil {
					open = *repo.AnonymousRead
				}
				resp, body := r.do(t, http.MethodGet, path)
				if refused := resp.StatusCode == http.StatusUnauthorized; refused == open {
					t.Errorf("anonymous GET %s = %d, open %t", path, resp.StatusCode, open)
				}
				if !open && resp.Header.Get("WWW-Authenticate") == "" {
					t.Errorf("GET %s: a refusal without a challenge", path)
				}
				if open && repo.Format == config.FormatCargo && strings.Contains(body, `"auth-required":true`) {
					t.Errorf("GET %s: %s", path, body)
				}
				tokenResp, tokenBody := r.do(t, http.MethodGet, path, bearer(tokenWriter)...)
				if tokenResp.StatusCode == http.StatusUnauthorized || tokenResp.StatusCode == http.StatusForbidden {
					t.Errorf("GET %s with a token = %d", path, tokenResp.StatusCode)
				}
				if !open && repo.Format == config.FormatCargo && !strings.Contains(tokenBody, `"auth-required":true`) {
					t.Errorf("GET %s: %s", path, tokenBody)
				}
				if cc := resp.Header.Get("Cache-Control") + tokenResp.Header.Get("Cache-Control"); strings.Contains(cc, "public") {
					t.Errorf("GET %s: Cache-Control %q", path, cc)
				}
				if repo.Type != config.TypeHosted {
					continue
				}
				for _, method := range []string{http.MethodPut, http.MethodPost, http.MethodPatch, http.MethodDelete} {
					if code, _ := r.send(t, method, path, "x"); code != http.StatusUnauthorized {
						t.Errorf("anonymous %s %s = %d, want 401", method, path, code)
					}
				}
			}
		})
	}
}

// TestAnonymousReadGroup: a group open by its own setting stays closed to
// anonymous readers while a member is closed, and the refusal names
// neither the member nor what it holds; a group of open members is open.
func TestAnonymousReadGroup(t *testing.T) {
	w := newWorld(t)
	cfg := w.configWith(t, "public", closedWriterAuth())
	cfg.Repositories = append(cfg.Repositories, anonymous(filesRepo("shared"), true), filesRepo("secret-member"),
		anonymous(groupRepo("mixed", "shared", "shared", "secret-member"), true), anonymous(groupRepo("allopen", "shared", "shared"), true))
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)
	for path, body := range map[string]string{"/repository/shared/pub.txt": "pub", "/repository/secret-member/plan.txt": "plan"} {
		if code, b := r.send(t, http.MethodPut, path, body, bearer(tokenWriter)...); code != http.StatusCreated {
			t.Fatalf("PUT %s = %d %s", path, code, b)
		}
	}
	for path, want := range map[string]int{
		"/repository/shared/pub.txt": 200, "/repository/allopen/pub.txt": 200, "/repository/allopen/": 200,
		"/repository/secret-member/plan.txt": 401, "/repository/mixed/plan.txt": 401, "/repository/mixed/": 401,
		// Same answer for what an open member holds and for nothing at all.
		"/repository/mixed/pub.txt": 401, "/repository/mixed/none.txt": 401,
	} {
		code, body := r.get(t, path)
		if code != want || strings.Contains(body, "secret-member") || strings.Contains(body, "plan") {
			t.Errorf("anonymous GET %s = %d %q, want %d", path, code, body, want)
		}
	}
	if code, body := r.get(t, "/repository/mixed/plan.txt", bearer(tokenWriter)...); code != http.StatusOK || body != "plan" {
		t.Errorf("GET through the group with a token = %d %q", code, body)
	}
	if code, _ := r.send(t, http.MethodPut, "/repository/allopen/new.txt", "x"); code != http.StatusUnauthorized {
		t.Errorf("anonymous PUT through an open group = %d, want 401", code)
	}
	if logs := r.logs.String(); !strings.Contains(logs, "a member is closed to anonymous reads") || !strings.Contains(logs, "it is readable without a token") {
		t.Error("no warnings about the open repositories and the closed group")
	}
}

// TestAnonymousReadOCI: anonymous pulls of an open oci repository work
// beside a closed one that challenges, and GET /v2/ answers without
// credentials only while every oci repository is open.
func TestAnonymousReadOCI(t *testing.T) {
	const challenge = `Basic realm="stowhouse"`
	for _, tc := range []struct {
		name       string
		global     bool
		repos      []config.Repository
		base       int
		pub, priv  int
		privBearer int
	}{
		{"open beside closed", false, []config.Repository{anonymous(imagesRepo("pub"), true), imagesRepo("priv")}, 401, 200, 401, 200},
		{"closed under a global open", true, []config.Repository{imagesRepo("pub"), anonymous(imagesRepo("priv"), false)}, 401, 200, 401, 200},
		{"all open", false, []config.Repository{anonymous(imagesRepo("pub"), true), anonymous(imagesRepo("priv"), true)}, 200, 200, 200, 200},
		{"none, closed", false, nil, 401, 404, 404, 404},
		{"none, open", true, nil, 200, 404, 404, 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			block := closedWriterAuth()
			if tc.global {
				block = writerAuth()
			}
			cfg := w.configWith(t, "public", block)
			cfg.Repositories = append(cfg.Repositories, tc.repos...)
			store := newFakeStore()
			r := start(t, fakeOptions(cfg, store))
			r.waitReady(t)
			for _, repo := range tc.repos {
				seedImage(t, r, store, repo.Name, "acme/app", "1.0")
			}
			resp, _ := r.do(t, http.MethodGet, "/v2/")
			if resp.StatusCode != tc.base || resp.Header.Get("WWW-Authenticate") != challenge {
				t.Errorf("anonymous GET /v2/ = %d %v, want %d", resp.StatusCode, resp.Header, tc.base)
			}
			// What containers/image sends after the challenge without a login.
			if resp, _ := r.do(t, http.MethodGet, "/v2/pub/acme/app/manifests/1.0", "Authorization", "Basic Og=="); resp.StatusCode != tc.pub {
				t.Errorf("pull with empty Basic credentials = %d, want %d", resp.StatusCode, tc.pub)
			}
			if resp, _ := r.do(t, http.MethodGet, "/v2/pub/acme/app/manifests/1.0"); resp.StatusCode != tc.pub {
				t.Errorf("anonymous pull = %d, want %d", resp.StatusCode, tc.pub)
			}
			resp, body := r.do(t, http.MethodGet, "/v2/priv/acme/app/manifests/1.0")
			if resp.StatusCode != tc.priv || resp.Header.Get(oci.APIVersionHeader) == "" ||
				tc.priv == 401 && (resp.Header.Get("WWW-Authenticate") != challenge || !strings.Contains(body, "UNAUTHORIZED")) {
				t.Errorf("anonymous pull of priv = %d %v %s, want %d", resp.StatusCode, resp.Header, body, tc.priv)
			}
			if resp, _ := r.do(t, http.MethodGet, "/v2/priv/acme/app/manifests/1.0", basic(tokenWriter)...); resp.StatusCode != tc.privBearer {
				t.Errorf("pull of priv with a token = %d, want %d", resp.StatusCode, tc.privBearer)
			}
			if resp, _ := r.do(t, http.MethodPost, "/v2/pub/acme/app/blobs/uploads/"); len(tc.repos) > 0 && resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("anonymous push = %d, want 401", resp.StatusCode)
			}
		})
	}
}

// TestAnonymousReadRuntimeAcrossReplicas opens and closes a runtime
// repository, alone and as a member of a runtime group, and restores an
// earlier version: each change applies at once on the replica that wrote it
// and by the poll on the other.
func TestAnonymousReadRuntimeAcrossReplicas(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", closedWriterAuth()+runtimeBlock(false))
	a, b := start(t, fakeOptions(cfg, store)), start(t, fakeOptions(cfg, store))
	a.waitReady(t)
	b.waitReady(t)
	ctx := t.Context()
	const path, viaGroup = "/repository/rfiles/notes.txt", "/repository/rgroup/notes.txt"

	created, err := a.srv.Admin().Create(ctx, "alice", filesRepo("rfiles"))
	if err != nil || created.AnonymousRead {
		t.Fatalf("created = %+v, %v", created, err)
	}
	group, err := a.srv.Admin().Create(ctx, "alice", anonymous(groupRepo("rgroup", "", "rfiles"), true))
	if err != nil || group.AnonymousRead {
		t.Fatalf("group of a closed member = %+v, %v", group, err)
	}
	if code, body := a.send(t, http.MethodPut, path, "v1", bearer(tokenWriter)...); code != http.StatusCreated {
		t.Fatalf("PUT = %d %s", code, body)
	}
	check := func(step string, want int) {
		t.Helper()
		for _, p := range []string{path, viaGroup} {
			if code, _ := a.get(t, p); code != want {
				t.Errorf("%s: writing replica GET %s = %d, want %d", step, p, code, want)
			}
			b.waitFor(t, p, want)
		}
		for _, name := range []string{"rfiles", "rgroup"} {
			if got, err := b.srv.Admin().Get(ctx, name); err != nil || got.AnonymousRead != (want == http.StatusOK) {
				t.Errorf("%s: effective setting of %s = %t, %v", step, name, got.AnonymousRead, err)
			}
		}
	}
	check("created", http.StatusUnauthorized)

	opened, err := a.srv.Admin().Update(ctx, "alice", "rfiles", created.Version, anonymous(filesRepo("rfiles"), true))
	if err != nil {
		t.Fatal(err)
	}
	check("opened", http.StatusOK)
	if code, _ := b.send(t, http.MethodPut, path, "x"); code != http.StatusUnauthorized {
		t.Errorf("anonymous PUT to an open repository = %d, want 401", code)
	}

	closed, err := a.srv.Admin().Update(ctx, "alice", "rfiles", opened.Version, anonymous(filesRepo("rfiles"), false))
	if err != nil {
		t.Fatal(err)
	}
	check("closed", http.StatusUnauthorized)

	changes, err := a.srv.Admin().History(ctx, "rfiles", 10)
	if err != nil || len(changes) != 3 || changes[1].Config.AnonymousRead == nil || !*changes[1].Config.AnonymousRead {
		t.Fatalf("history = %+v, %v", changes, err)
	}
	if _, _, err := a.srv.Admin().RestoreRepository(ctx, "alice", "rfiles", changes[1].ID, closed.Version); err != nil {
		t.Fatal(err)
	}
	check("restored", http.StatusOK)
}

// TestAnonymousReadHidesClaims: a dependency-confusion refusal on an open
// proxy does not name the closed hosted repository that claims the name,
// or the internal name a look-alike resembles; on a closed proxy it does.
func TestAnonymousReadHidesClaims(t *testing.T) {
	w := newWorld(t)
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	w.npm.Add(t, "acme-widget", "1.0.0", nil, old)
	w.npm.Add(t, "acme-widgett", "1.0.0", nil, old)
	cfg := w.configWith(t, "public", closedWriterAuth())
	cfg.Policy.Rules = append(cfg.Policy.Rules, config.Rule{Name: "confusion", Type: config.RuleDependencyConfusion, OnError: config.FailClosed,
		Params: &config.DependencyConfusion{HostedClaims: true}})
	h := config.DefaultHosted()
	proxy := cfg.Repositories[0]
	proxy.Policy = []string{"confusion"}
	open := anonymous(proxy, true)
	open.Name = "npm-open"
	cfg.Repositories[0] = proxy
	cfg.Repositories = append(cfg.Repositories, open, config.Repository{Name: "secret-npm", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "secret-npm", Name: "acme-widget", Version: &meta.HostedVersion{Version: "0.1.0"},
		Claim: true, Actor: "ci", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	for _, name := range []string{"acme-widget", "acme-widgett"} {
		tarball := "/" + name + "/-/" + name + "-1.0.0.tgz"
		code, body := r.get(t, "/repository/npm-open"+tarball)
		if code != http.StatusForbidden || strings.Contains(body, "secret-npm") || name == "acme-widgett" && strings.Contains(body, `acme-widget\"`) {
			t.Errorf("anonymous %s = %d %s", name, code, body)
		}
		code, body = r.get(t, "/repository/npm"+tarball, bearer(tokenWriter)...)
		if code != http.StatusForbidden || !strings.Contains(body, "secret-npm") {
			t.Errorf("%s through the closed proxy = %d %s", name, code, body)
		}
	}
}
