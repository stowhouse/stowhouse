package huggingface

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const twoProxies = `  - name: first
    format: huggingface
    type: proxy
    upstream: {url: "` + hubBase + `", artifact_hosts: [cdn.example]}
  - name: second
    format: huggingface
    type: proxy
    upstream: {url: "` + hub2Base + `"}
  - name: both
    format: huggingface
    type: group
    group: {members: [first, second]}
`

func hubFiles(from string, paths ...string) map[string]fakeupstream.HFFile {
	files := map[string]fakeupstream.HFFile{}
	for _, p := range paths {
		files[p] = fakeupstream.HFFile{Data: []byte(from)}
	}
	return files
}

// notAsked fails the test when hub was asked about repo.
func notAsked(t *testing.T, hub *fakeupstream.HuggingFace, repo string) {
	t.Helper()
	for _, req := range hub.Requests() {
		if strings.Contains(req, repo) {
			t.Errorf("the hub was asked: %s", req)
		}
	}
}

// TestGroupHostedWithoutMain: a hosted model is internal whatever its
// revisions are called, so the public one of its name is never asked for a
// revision or a file it lacks.
func TestGroupHostedWithoutMain(t *testing.T) {
	for _, kind := range []string{"models", "datasets"} {
		t.Run(kind, func(t *testing.T) {
			e := newEnv(t, hostedRepos)
			prefix := ""
			if kind == "datasets" {
				prefix = "datasets/"
			}
			for _, branch := range []string{"main", "v1.0"} {
				e.hub.Commit(kind, "acme/internal", branch, old, "mit", hubFiles("public", "README.md", "config.json", "extra.json"))
			}
			e.put(http.StatusCreated, "int", prefix+"acme/internal/resolve/v1.0/README.md", tokWriter, []byte(card))
			e.put(http.StatusCreated, "int", prefix+"acme/internal/resolve/v1.0/config.json", tokWriter, []byte("internal"))

			if rec := e.get("all", prefix+"acme/internal/resolve/v1.0/config.json"); rec.Body.String() != "internal" {
				t.Errorf("group served %q for a file the hosted member has", rec.Body)
			}
			for _, p := range []string{
				prefix + "acme/internal/resolve/main/config.json",
				prefix + "acme/internal/resolve/v1.0/extra.json",
				"api/" + kind + "/acme/internal",
				"api/" + kind + "/acme/internal/revision/main",
				"api/" + kind + "/acme/internal/tree/main",
			} {
				for _, method := range []string{http.MethodGet, http.MethodHead} {
					rec := e.do(method, "all", p, tokReader, nil)
					if rec.Code != http.StatusNotFound {
						t.Errorf("%s %s = %d %.100q, want 404", method, p, rec.Code, rec.Body)
					}
					if rec.Header().Get(format.HeaderHostedClaim) != "" {
						t.Errorf("%s %s: the claim header reached the client", method, p)
					}
				}
			}
			notAsked(t, e.hub, "acme/internal")
		})
	}
}

// TestHostedClaimIsForGroups: a client of the hosted repository itself does
// not see the claim, and one that may not read the name learns nothing.
func TestHostedClaimIsForGroups(t *testing.T) {
	e := newEnv(t, hostedRepos)
	e.put(http.StatusCreated, "int", "other/internal/resolve/v1.0/README.md", tokWriter, []byte(card))
	rec := e.want(http.StatusNotFound, "no revision main", http.MethodGet, "int", "api/models/other/internal")
	if rec.Header().Get(format.HeaderHostedClaim) != "" {
		t.Error("the claim header reached a client of the hosted repository")
	}
	for _, repo := range []string{"int", "all"} {
		has := e.do(http.MethodGet, repo, "api/models/other/internal", tokScoped, nil)
		none := e.do(http.MethodGet, repo, "api/models/other/nothing", tokScoped, nil)
		if has.Code != http.StatusForbidden || none.Code != has.Code || has.Header().Get(format.HeaderHostedClaim) != "" ||
			strings.ReplaceAll(has.Body.String(), "internal", "nothing") != none.Body.String() {
			t.Errorf("%s: an unreadable name answers %d %s, an absent one %d %s", repo, has.Code, has.Body, none.Code, none.Body)
		}
	}
}

// TestGroupOneProxy: the files of one model come from one proxy, the first
// that has the name.
func TestGroupOneProxy(t *testing.T) {
	missing := func(t *testing.T, e *env, paths ...string) {
		t.Helper()
		for _, p := range paths {
			if rec := e.do(http.MethodGet, "both", p, tokReader, nil); rec.Code != http.StatusNotFound {
				t.Errorf("GET %s = %d %.100q, want 404", p, rec.Code, rec.Body)
			}
		}
		notAsked(t, e.hub2, "acme/shared")
	}
	t.Run("lacks a file or revision", func(t *testing.T) {
		e := newEnv(t, twoProxies)
		e.hub.Commit("models", "acme/shared", "main", old, "mit", hubFiles("first", "config.json"))
		for _, branch := range []string{"main", "v2"} {
			e.hub2.Commit("models", "acme/shared", branch, old, "mit", hubFiles("second", "config.json", "extra.json"))
		}
		if rec := e.get("both", "acme/shared/resolve/main/config.json"); rec.Body.String() != "first" {
			t.Errorf("group served %q", rec.Body)
		}
		missing(t, e, "acme/shared/resolve/main/extra.json", "acme/shared/resolve/v2/config.json",
			"api/models/acme/shared/revision/v2", "api/models/acme/shared/tree/v2")
	})
	// Without main, the revision asked for says that the proxy has the name.
	t.Run("has no main", func(t *testing.T) {
		e := newEnv(t, twoProxies)
		e.hub.Commit("models", "acme/shared", "v1.0", old, "mit", hubFiles("first", "config.json"))
		e.hub2.Commit("models", "acme/shared", "v1.0", old, "mit", hubFiles("second", "config.json", "extra.json"))
		missing(t, e, "acme/shared/resolve/v1.0/extra.json", "api/models/acme/shared/tree/v1.0/none")
	})
	t.Run("does not answer", func(t *testing.T) {
		e := newEnv(t, twoProxies)
		e.hub2.Commit("models", "acme/shared", "main", old, "mit", hubFiles("second", "config.json"))
		e.web.down = true
		if rec := e.do(http.MethodGet, "both", "acme/shared/resolve/main/config.json", tokReader, nil); rec.Code < 500 {
			t.Errorf("GET = %d %.100q, want the first proxy's failure", rec.Code, rec.Body)
		}
		notAsked(t, e.hub2, "acme/shared")
	})
	t.Run("gated", func(t *testing.T) {
		e := newEnv(t, twoProxies)
		e.hub.Commit("models", "acme/shared", "main", old, "mit", hubFiles("first", "config.json"))
		e.hub.Restrict("models", "acme/shared", false, true)
		e.hub2.Commit("models", "acme/shared", "main", old, "mit", hubFiles("second", "config.json"))
		e.want(http.StatusForbidden, "gated", http.MethodGet, "both", "acme/shared/resolve/main/config.json")
		notAsked(t, e.hub2, "acme/shared")
	})
}

// TestGroupNextProxy: a repository the first proxy does not have, for which
// the Hub answers 401, comes from the second.
func TestGroupNextProxy(t *testing.T) {
	e := newEnv(t, twoProxies)
	e.hub2.Commit("models", "acme/only", "main", old, "mit", hubFiles("second", "config.json"))
	e.hub2.Commit("models", "acme/only", "v1.0", old, "mit", hubFiles("second v1.0", "config.json"))
	for rev, want := range map[string]string{"main": "second", "v1.0": "second v1.0"} {
		if rec := e.get("both", "acme/only/resolve/"+rev+"/config.json"); rec.Body.String() != want {
			t.Errorf("%s = %q, want %q", rev, rec.Body, want)
		}
	}
	e.get("both", "api/models/acme/only")
	e.want(http.StatusNotFound, "", http.MethodGet, "both", "api/models/acme/none")
}
