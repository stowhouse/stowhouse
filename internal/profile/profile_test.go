package profile

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/clientconfig"
	"github.com/stowhouse/stowhouse/internal/config"
)

// The endpoint, with its credentials, is tested through the server in
// internal/server; these hold Build alone to what it makes of a profile.

const base = "https://stow.example.com"

// lookup is what Build asks for a repository.
type lookup func(string) (config.Repository, bool)

// served returns the lookup over repos by name.
func served(repos ...config.Repository) lookup {
	return func(name string) (config.Repository, bool) {
		i := slices.IndexFunc(repos, func(r config.Repository) bool { return r.Name == name })
		if i < 0 {
			return config.Repository{}, false
		}
		return repos[i], true
	}
}

func names(c ClientConfig) []string {
	var out []string
	for _, r := range c.Repositories {
		out = append(out, r.Format+":"+r.Repository)
	}
	return out
}

func TestBuild(t *testing.T) {
	t.Parallel()
	npm := config.Repository{Name: "npm-all", Format: config.FormatNPM, Type: config.TypeGroup}
	pypi := config.Repository{Name: "pypi-proxy", Format: config.FormatPyPI, Type: config.TypeProxy}
	goRepo := config.Repository{Name: "go-proxy", Format: config.FormatGo, Type: config.TypeProxy}
	p := config.Profile{Name: "agents", Repositories: map[string]string{"pypi": "pypi-proxy", "npm": "npm-all", "go": "go-proxy"}}

	got := Build(base, p, served(npm, pypi, goRepo))
	if got.Profile != "agents" || got.URL != base || !got.Complete {
		t.Errorf("Build = profile %q at %q, complete %t", got.Profile, got.URL, got.Complete)
	}
	if got.TokenEnv != clientconfig.TokenEnv || got.TokenPlaceholder != clientconfig.TokenPlaceholder || got.BasicPlaceholder != clientconfig.BasicPlaceholder {
		t.Errorf("Build names %q, %q and %q for the token, not clientconfig's", got.TokenEnv, got.TokenPlaceholder, got.BasicPlaceholder)
	}
	// By format, whatever the order of the map.
	if want := []string{"go:go-proxy", "npm:npm-all", "pypi:pypi-proxy"}; !slices.Equal(names(got), want) {
		t.Fatalf("repositories %q, want %q", names(got), want)
	}

	paths := map[string]int{}
	for _, f := range got.Files {
		paths[f.Path]++
		if !slices.Contains(clientconfig.Paths, f.Path) {
			t.Errorf("file %q is none a client configuration may name", f.Path)
		}
	}
	if !slices.IsSortedFunc(got.Files, func(a, b clientconfig.File) int { return strings.Compare(a.Path, b.Path) }) {
		t.Errorf("files are not sorted by path: %v", paths)
	}
	for _, r := range got.Repositories {
		if r.URL != base+"/repository/"+r.Repository && !strings.HasPrefix(r.URL, base+"/repository/"+r.Repository+"/") {
			t.Errorf("%s: URL %q, want the repository's below %s", r.Repository, r.URL, base)
		}
		if r.Type == "" || len(r.Snippets) == 0 || len(r.Files) == 0 {
			t.Errorf("%s: type %q, %d snippets, %d files; want what its clients need", r.Repository, r.Type, len(r.Snippets), len(r.Files))
		}
		// Each of a repository's files is one of the profile's, once.
		for _, path := range r.Files {
			if paths[path] != 1 {
				t.Errorf("%s: its file %q is %d times among the profile's", r.Repository, path, paths[path])
			}
		}
		// A profile is for clients that install: nothing in it publishes.
		_, all := clientconfig.Snippets(base, served(npm, pypi, goRepo).must(t, r.Repository), true)
		_, install := clientconfig.Snippets(base, served(npm, pypi, goRepo).must(t, r.Repository), false)
		if len(r.Snippets) != len(install) || len(install) > len(all) {
			t.Errorf("%s: %d snippets, want the %d that do not publish (of %d)", r.Repository, len(r.Snippets), len(install), len(all))
		}
	}
	// No file holds a token: the placeholder stands where one goes.
	for _, f := range got.Files {
		if strings.Contains(f.Text, "stw_") {
			t.Errorf("%s holds something like a token:\n%s", f.Path, f.Text)
		}
	}

	// pip and go both read ~/.netrc: the profile has it once, with the
	// parts of both, and each repository names it.
	netrc := slices.IndexFunc(got.Files, func(f clientconfig.File) bool { return f.Path == ".netrc" })
	if netrc < 0 {
		t.Fatalf("no .netrc among %v", paths)
	}
	alone := func(r config.Repository) string {
		c := Build(base, config.Profile{Name: "one", Repositories: map[string]string{r.Format: r.Name}}, served(r))
		i := slices.IndexFunc(c.Files, func(f clientconfig.File) bool { return f.Path == ".netrc" })
		if i < 0 {
			t.Fatalf("%s alone has no .netrc", r.Name)
		}
		return c.Files[i].Text
	}
	for _, r := range []config.Repository{pypi, goRepo} {
		for line := range strings.Lines(alone(r)) {
			if strings.Count(got.Files[netrc].Text, line) != 1 {
				t.Errorf(".netrc has %q of %s %d times, want once:\n%s", line, r.Name, strings.Count(got.Files[netrc].Text, line), got.Files[netrc].Text)
			}
		}
	}
}

// must is the lookup for a repository the test knows is there.
func (f lookup) must(t *testing.T, name string) config.Repository {
	t.Helper()
	r, ok := f(name)
	if !ok {
		t.Fatalf("no repository %s", name)
	}
	return r
}

// TestBuildLeavesOut: a repository the caller may not read, that is not
// served, or that is of another format than the profile says is left out,
// and all the answer tells is that something is.
func TestBuildLeavesOut(t *testing.T) {
	t.Parallel()
	npm := config.Repository{Name: "npm-all", Format: config.FormatNPM, Type: config.TypeGroup}
	// A runtime repository made with the name the profile has for npm.
	wrong := config.Repository{Name: "js", Format: config.FormatPyPI, Type: config.TypeHosted}
	for _, tc := range []struct {
		name   string
		repos  map[string]string
		served lookup
		want   []string
		// absent may not be in the answer.
		absent []string
	}{
		{"one that is not served", map[string]string{"npm": "npm-all", "cargo": "not-made-yet"}, served(npm), []string{"npm:npm-all"}, []string{"not-made-yet", "cargo"}},
		{"one of another format", map[string]string{"npm": "js"}, served(wrong), nil, []string{`"js"`, "pypi", "npm"}},
		{"one of another format beside one that fits", map[string]string{"npm": "js", "pypi": "js"}, served(wrong), []string{"pypi:js"}, []string{`"npm"`}},
		{"all", map[string]string{"npm": "npm-all"}, served(), nil, []string{"npm"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := Build(base, config.Profile{Name: "p", Repositories: tc.repos}, tc.served)
			if got.Complete || !slices.Equal(names(got), tc.want) {
				t.Errorf("Build = %q, complete %t; want %q and not complete", names(got), got.Complete, tc.want)
			}
			b, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			// Which repository is left out, and of what format, is not said.
			for _, word := range tc.absent {
				if strings.Contains(string(b), word) {
					t.Errorf("the answer has %s, which is of what is left out: %s", word, b)
				}
			}
		})
	}
}

// TestBuildJSON: a client reads lists, also where there is nothing.
func TestBuildJSON(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]ClientConfig{
		"an empty profile": Build(base, config.Profile{Name: "empty"}, served()),
		"nothing readable": Build(base, config.Profile{Name: "p", Repositories: map[string]string{"npm": "x"}}, served()),
		"one repository": Build(base, config.Profile{Name: "p", Repositories: map[string]string{"npm": "x"}},
			served(config.Repository{Name: "x", Format: config.FormatNPM, Type: config.TypeHosted})),
	} {
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "null") {
			t.Errorf("%s: a list is null in %s", name, b)
		}
		var back map[string]any
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"profile", "url", "complete", "token_env", "token_placeholder", "basic_placeholder", "repositories", "files"} {
			if _, ok := back[key]; !ok {
				t.Errorf("%s: no %q in %s", name, key, b)
			}
		}
	}
	if c := Build(base, config.Profile{Name: "empty"}, served()); !c.Complete {
		t.Error("a profile that names nothing leaves something out")
	}
}

func TestPathOf(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"agents", "ci-runners_2", "a/b", "a b", "a?b#c", "%2e%2e"} {
		var got string
		mux := http.NewServeMux()
		NewHandler(HandlerOptions{}).Mount(func(pattern string, _ http.Handler) {
			mux.HandleFunc(pattern, func(_ http.ResponseWriter, r *http.Request) { got = r.PathValue("name") })
		})
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://stow.example.com"+PathOf(name), nil)
		if err != nil {
			t.Fatalf("PathOf(%q) = %q, which is no path: %v", name, PathOf(name), err)
		}
		mux.ServeHTTP(httptest.NewRecorder(), r)
		if got != name {
			t.Errorf("PathOf(%q) names the profile %q", name, got)
		}
	}
}
