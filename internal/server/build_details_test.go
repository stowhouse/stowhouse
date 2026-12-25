package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestBuildDetails: a record keeps what the job says of itself and of what
// it used, shows it to who may read it, and is found by it.
func TestBuildDetails(t *testing.T) {
	r, store := queryWorld(t)
	putVersion(t, r, store, "dev", "app-lib", "1.1.0", tgz("app-lib", "1.1.0"))
	log4j := strings.Repeat("ab", 32)
	// A value that is a secret's by its name, and one by what it holds.
	doc := func(artifact, deps string) string {
		return `{"started_at":"2026-12-01T10:00:00Z","finished_at":"2026-12-01T10:02:30Z","url":"https://ci.example/7","revision":"abc123",
"vcs":{"url":"https://git.example/acme/app.git","branch":"main"},"agent":{"name":"github-actions","version":"2.330"},
"environment":{"RUNNER_OS":"Linux","NPM_` + `TOKEN":"hunter2","MIRROR":"https://user:` + `pw@mirror.example/"},
"issues":[{"key":"APP-12","url":"https://issues.example/APP-12","summary":"Ship it"}],
"dependencies":[` + deps + `],
"artifacts":[` + artifact + `]}`
	}
	dep := func(module, repo, name, version, sha string) string {
		out := `{"module":"` + module + `","package":"` + name + `","version":"` + version + `","scope":"compile"`
		if repo != "" {
			out += `,"repository":"` + repo + `"`
		}
		if sha != "" {
			out += `,"sha256":"` + sha + `"`
		}
		return out + "}"
	}
	lib := func(v string) string {
		return `{"repository":"dev","package":"app-lib","version":"` + v + `","module":"lib"}`
	}
	deps1 := dep("lib", "", "org.apache.logging.log4j:log4j-core", "2.14.1", log4j) + "," + dep("lib", "vault", "app-secret", "1.0.0", "") + "," + dep("lib", "", "left-pad", "1.3.0", "")
	code, body := r.build(t, http.MethodPut, buildPath("app", "1"), tokenBuildOwner, doc(lib("1.0.0"), deps1))
	if code != 201 {
		t.Fatalf("record = %d %s", code, body)
	}
	for _, want := range []string{`"finished_at":"2026-12-01T10:02:30Z"`, `"duration_seconds":150`, `"vcs":{"url":"https://git.example/acme/app.git","branch":"main"}`,
		`"agent":{"name":"github-actions","version":"2.330"}`, `"RUNNER_OS":"Linux"`, `"issues":[{"key":"APP-12"`, `"module":"lib"`,
		`"package":"org.apache.logging.log4j:log4j-core","version":"2.14.1","sha256":"` + log4j + `","scope":"compile"`, `"repository":"vault","package":"app-secret"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the record has no %s:\n%s", want, body)
		}
	}
	// Neither secret is stored, whoever asks.
	for _, secret := range []string{"hunter2", "user:" + "pw"} {
		if strings.Contains(body, secret) {
			t.Fatalf("the record holds a secret: %s", body)
		}
	}
	if strings.Count(body, meta.RedactedEnvironmentValue) != 2 {
		t.Errorf("redacted values: %s", body)
	}
	// The same document again is the same build; another is refused.
	if code, body := r.build(t, http.MethodPut, buildPath("app", "1"), tokenBuildOwner, doc(lib("1.0.0"), deps1)); code != 200 {
		t.Errorf("the same again = %d %s", code, body)
	}
	if code, body := r.build(t, http.MethodPut, buildPath("app", "1"), tokenBuildOwner, doc(lib("1.0.0"), dep("lib", "", "left-pad", "1.3.0", ""))); code != 409 {
		t.Errorf("other dependencies = %d %s", code, body)
	}
	for name, bad := range map[string]string{
		"a dependency without a name": doc(lib("1.0.0"), `{"version":"1"}`),
		"a bad digest":                doc(lib("1.0.0"), dep("", "", "x", "1", "zz")),
		"an unknown field":            doc(lib("1.0.0"), `{"package":"x","licence":"MIT"}`),
		"a source with a password":    strings.Replace(doc(lib("1.0.0"), ""), "https://git.example", "https://u:"+"p@git.example", 1),
		"finished before it started":  strings.Replace(doc(lib("1.0.0"), ""), "10:02:30", "09:00:00", 1),
	} {
		if code, body := r.build(t, http.MethodPut, buildPath("app", "9"), tokenBuildOwner, bad); code != 400 {
			t.Errorf("%s = %d %s", name, code, body)
		}
	}

	// Team A reads dev/app-* and vault/app-*; team B reads neither, so it
	// is shown no build. only-a reads dev/app-lib: the dependency taken
	// from vault is counted and not named.
	code, body = r.build(t, http.MethodGet, buildPath("app", "1"), tokenBuildOnlyA, "")
	if code != 200 || strings.Contains(body, "app-secret") || !strings.Contains(body, `"hidden_dependencies":1`) || !strings.Contains(body, "log4j-core") {
		t.Errorf("for only-a = %d %s", code, body)
	}
	if code, _ := r.build(t, http.MethodGet, buildPath("app", "1"), tokenBuildB, ""); code != 404 {
		t.Errorf("for team B = %d", code)
	}
	// A list says nothing of them.
	if _, body := r.build(t, http.MethodGet, "/api/v1/builds?name=app", tokenBuildOwner, ""); strings.Contains(body, "dependencies") || strings.Contains(body, "environment") {
		t.Errorf("the list = %s", body)
	}

	// The next build uses another log4j and no left-pad.
	deps2 := dep("lib", "", "org.apache.logging.log4j:log4j-core", "2.17.1", "") + "," + dep("lib", "vault", "app-secret", "1.0.0", "") + "," + dep("lib", "", "express", "4.0.0", "")
	if code, body := r.build(t, http.MethodPut, buildPath("app", "2"), tokenBuildOwner, doc(lib("1.1.0"), deps2)); code != 201 {
		t.Fatalf("record 2 = %d %s", code, body)
	}
	code, body = r.build(t, http.MethodGet, buildPath("app", "2")+"/diff?from=1", tokenBuildOwner, "")
	if code != 200 || !strings.Contains(body, `"dependencies":{"added":[{"module":"lib","package":"express"`) || !strings.Contains(body, `"removed":[{"module":"lib","package":"left-pad"`) ||
		!strings.Contains(body, `"version":"2.14.1"`) || !strings.Contains(body, `"to":{"module":"lib","package":"org.apache.logging.log4j:log4j-core","version":"2.17.1"`) || !strings.Contains(body, `"unchanged":1}`) {
		t.Errorf("diff = %d %s", code, body)
	}

	// Which builds used log4j-core 2.14.1, and what was made with it.
	used := `dependency(package = \"org.apache.logging.log4j:log4j-core\" and version = 2.14.1)`
	code, body = r.build(t, http.MethodPost, "/api/v1/query", tokenBuildOwner, `{"find":"builds","where":"`+used+`","select":["name","number","branch","agent","duration"]}`)
	if code != 200 || !strings.Contains(body, `"number":"1"`) || strings.Contains(body, `"number":"2"`) || !strings.Contains(body, `"branch":"main"`) || !strings.Contains(body, `"agent":"github-actions"`) {
		t.Errorf("which builds used it = %d %s", code, body)
	}
	code, body = r.build(t, http.MethodPost, "/api/v1/query", tokenBuildOwner, `{"where":"used_by(name = app)","select":["package"]}`)
	if code != 200 {
		t.Errorf("used_by = %d %s", code, body)
	}
	code, body = r.build(t, http.MethodPost, "/api/v1/query", tokenBuildOwner, `{"where":"repository = dev and not build(recorded newer than 90d)","select":["package","version"]}`)
	if code != 200 || !strings.Contains(body, "web-ui") || strings.Contains(body, "app-lib") {
		t.Errorf("in no build in 90 days = %d %s", code, body)
	}
}
