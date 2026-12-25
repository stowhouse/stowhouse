package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

func runBuild(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut strings.Builder
	code = run(append([]string{"build"}, args...), strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

// buildServer records builds as it is sent them and answers with what it
// was sent; it finds one file by its SHA-256. sent returns the documents.
func buildServer(t *testing.T) (sent func() []string) {
	t.Helper()
	var mu sync.Mutex
	var docs []string
	stored := strings.Repeat("ab", 32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.Header.Get("Authorization") != "Bearer "+artifactToken:
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/api/v1/search/assets":
			switch r.URL.Query().Get("sha256") {
			case stored:
				fmt.Fprintf(w, `{"assets":[{"repository":"libs","format":"maven","name":"org.acme:app","version":"1.0","path":"org/acme/app/1.0/app-1.0.jar","size":3,"sha256":%q}]}`, stored)
			case strings.Repeat("cd", 32):
				fmt.Fprintf(w, `{"assets":[{"repository":"files","format":"generic","name":"dist/app.zip","path":"dist/app.zip","size":3,"sha256":%q}]}`, strings.Repeat("cd", 32))
			default:
				fmt.Fprint(w, `{"assets":[]}`)
			}
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/v1/builds/"):
			mu.Lock()
			docs = append(docs, r.URL.Path+" "+string(body))
			mu.Unlock()
			var d map[string]any
			_ = json.Unmarshal(body, &d)
			d["name"], d["number"], d["recorded_at"], d["recorded_by"] = "web", "7", "2026-12-01T10:05:00Z", "ci"
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(d)
		case r.URL.Path == "/api/v1/builds/web/7":
			fmt.Fprint(w, `{"name":"web","number":"7","recorded_at":"2026-12-01T10:05:00Z","revision":"abc","duration_seconds":150,"vcs":{"url":"https://git.example/web","branch":"main"},
"agent":{"name":"jenkins","version":"2.4"},"artifacts":[{"repository":"libs","format":"npm","package":"app","version":"1.0.0","state":"present","module":"ui"}],"hidden_artifacts":1,
"dependencies":[{"package":"left-pad","version":"1.3.0","scope":"dev","module":"ui"}],"hidden_dependencies":2,"environment":{"OS":"linux\u001b"}}`)
		case r.URL.Path == "/api/v1/builds/web/7/diff" && r.URL.Query().Get("from") == "6":
			fmt.Fprint(w, `{"name":"web","from":{"number":"6"},"to":{"number":"7"},"added":[],"removed":[],"changed":[{"from":{"repository":"libs","format":"npm","package":"app","version":"0.9.0"},"to":{"repository":"libs","format":"npm","package":"app","version":"1.0.0"}}],"unchanged":0,
"dependencies":{"added":[{"package":"express","version":"4"}],"removed":[],"changed":[{"from":{"package":"log4j-core","version":"2.14.1"},"to":{"package":"log4j-core","version":"2.17.1"}}],"unchanged":3}}`)
		case r.URL.Path == "/api/v1/builds/web/7/promotions":
			if strings.Contains(string(body), `"to":"closed"`) {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":"nothing was promoted","code":"forbidden","versions":[{"from":"libs","to":"closed","package":"app","version":"1.0.0","status":"failed","error":"you may not publish it"}]}`)
				return
			}
			fmt.Fprint(w, `{"versions":[{"from":"libs","to":"prod","package":"app","version":"1.0.0","status":"promoted"}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"no such build","code":"not_found"}`)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("STOWHOUSE_URL", srv.URL)
	t.Setenv("STOWHOUSE_TOKEN", artifactToken)
	return func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(docs) }
}

func TestBuildPublish(t *testing.T) {
	sent := buildServer(t)
	dir := t.TempDir()
	put := filepath.Join(dir, "put.json")
	digest := strings.Repeat("ef", 32)
	writeFile(t, put, `{"dry_run":false,"summary":{"uploaded":1},"files":[{"status":"uploaded","repository":"files","path":"dist/a.zip","size":3,"sha256":"`+digest+`"}]}`)
	sbom := filepath.Join(dir, "bom.json")
	writeFile(t, sbom, `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"group":"org.acme","name":"core","version":"2.0","scope":"required","hashes":[{"alg":"SHA-1","content":"aa"},{"alg":"SHA-256","content":"`+strings.ToUpper(digest)+`"}]},{"name":"zlib","version":"1.3"}]}`)
	// A variable that is a secret's by its name is named and not sent;
	// one that is not named is never read.
	secret := "hunter" + "2-value"
	t.Setenv("STOWHOUSE_TEST_OS", "linux")
	t.Setenv("STOWHOUSE_TEST_API_TOKEN", secret)
	t.Setenv("STOWHOUSE_TEST_UNNAMED", "not-for-the-record")
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_SERVER_URL", "https://github.example")
	t.Setenv("GITHUB_REPOSITORY", "acme/web")
	t.Setenv("GITHUB_RUN_ID", "99")
	t.Setenv("GITHUB_SHA", "abc123")
	t.Setenv("GITHUB_REF_NAME", "main")
	code, stdout, stderr := runBuild(t, "", "publish", "-ci", "-module", "ui", "-from-put", put, "-sbom", sbom, "-dep", "@acme/lib@1.2.3", "-file", "files/notes.txt",
		"-env", "STOWHOUSE_TEST_OS", "-env", "STOWHOUSE_TEST_API_TOKEN", "-env", "STOWHOUSE_TEST_NOT_SET", "-issue", "WEB-1=https://issues.example/WEB-1",
		"-started", "2026-12-01T10:00:00Z", "-finished", "2026-12-01T10:02:30Z", "-revision", "fromflag", "web", "7", "libs/@acme/app@1.0.0")
	if code != 0 || !strings.Contains(stderr, "-env STOWHOUSE_TEST_API_TOKEN looks like a secret") || !strings.Contains(stdout, "web 7, recorded") {
		t.Fatalf("publish: %d\n%s\n%s", code, stdout, stderr)
	}
	docs := sent()
	if len(docs) != 1 {
		t.Fatalf("sent %v", docs)
	}
	doc := docs[0]
	for _, want := range []string{"/api/v1/builds/web/7 ", `"started_at":"2026-12-01T10:00:00Z"`, `"finished_at":"2026-12-01T10:02:30Z"`, `"revision":"fromflag"`,
		`"url":"https://github.example/acme/web/actions/runs/99"`, `"vcs":{"url":"https://github.example/acme/web","branch":"main"}`, `"agent":{"name":"github-actions"}`,
		`"environment":{"STOWHOUSE_TEST_API_TOKEN":"[redacted]","STOWHOUSE_TEST_OS":"linux"}`, `"issues":[{"key":"WEB-1","url":"https://issues.example/WEB-1"}]`,
		`{"repository":"libs","package":"@acme/app","version":"1.0.0","module":"ui"}`, `{"repository":"files","path":"notes.txt","module":"ui"}`,
		`{"repository":"files","path":"dist/a.zip","sha256":"` + digest + `","module":"ui"}`, `{"module":"ui","package":"@acme/lib","version":"1.2.3"}`,
		`{"module":"ui","package":"org.acme:core","version":"2.0","sha256":"` + digest + `","scope":"required"}`, `{"module":"ui","package":"zlib","version":"1.3"}`} {
		if !strings.Contains(doc, want) {
			t.Errorf("the document has no %s:\n%s", want, doc)
		}
	}
	for _, never := range []string{secret, "not-for-the-record", "STOWHOUSE_TEST_UNNAMED", "STOWHOUSE_TEST_NOT_SET", artifactToken} {
		if strings.Contains(doc, never) || strings.Contains(stdout, never) {
			t.Errorf("%q was sent or printed:\n%s\n%s", never, doc, stdout)
		}
	}
	dry := filepath.Join(dir, "dry.json")
	writeFile(t, dry, `{"dry_run":true,"files":[{"status":"planned","repository":"files","path":"x"}]}`)
	failed := filepath.Join(dir, "failed.json")
	writeFile(t, failed, `{"dry_run":false,"files":[{"status":"failed","repository":"files","path":"x"}]}`)
	for _, tc := range []struct {
		name   string
		args   []string
		code   int
		stderr string
	}{
		{"nothing published", []string{"publish", "web", "8"}, 2, "name what the build published"},
		{"no version", []string{"publish", "web", "8", "libs/app"}, 2, "REPO/PACKAGE@VERSION"},
		{"a bad time", []string{"publish", "-started", "yesterday", "web", "8", "libs/app@1"}, 2, "-started is a time"},
		{"a bad dependency", []string{"publish", "-dep", "left-pad", "web", "8", "libs/app@1"}, 2, "PACKAGE@VERSION"},
		{"a dry run's output", []string{"publish", "-from-put", dry, "web", "8"}, 1, "dry run"},
		{"an upload that failed", []string{"publish", "-from-put", failed, "web", "8"}, 1, "was not uploaded"},
		{"no CycloneDX", []string{"publish", "-sbom", put, "web", "8", "libs/app@1"}, 1, "no CycloneDX"},
	} {
		if code, _, stderr := runBuild(t, "", tc.args...); code != tc.code || !strings.Contains(stderr, tc.stderr) {
			t.Errorf("%s: %d %s", tc.name, code, stderr)
		}
	}
	if len(sent()) != 1 {
		t.Errorf("a refused command recorded a build: %v", sent())
	}
	// The output of put on stdin, as a pipeline hands it over.
	if code, _, stderr := runBuild(t, `{"files":[{"status":"unchanged","repository":"files","path":"dist/b.zip","sha256":"`+digest+`"}]}`, "publish", "-from-put", "-", "web", "8"); code != 0 ||
		len(sent()) != 2 || !strings.Contains(sent()[1], `"artifacts":[{"repository":"files","path":"dist/b.zip","sha256":"`+digest+`"}]`) {
		t.Errorf("from stdin: %d %s %v", code, stderr, sent())
	}
}

func TestBuildShowDiffPromote(t *testing.T) {
	buildServer(t)
	for _, tc := range []struct {
		name   string
		args   []string
		code   int
		stdout []string
		stderr string
	}{
		{"show", []string{"show", "web", "7"}, 0, []string{"web 7, recorded 2026-12-01T10:05:00Z", "source: https://git.example/web main abc", "ran on: jenkins 2.4", "took: 2m30s",
			"present  libs/app@1.0.0  module ui", "and 1 you may not read", "left-pad@1.3.0  dev  module ui", "and 2 from repositories you may not read", "OS=linux\uFFFD"}, ""},
		{"show as JSON", []string{"show", "-json", "web", "7"}, 0, []string{`"hidden_dependencies": 2`}, ""},
		{"show none", []string{"show", "web", "9"}, 1, nil, "no such build"},
		{"diff", []string{"diff", "web", "6", "7"}, 0, []string{"web 7 since 6", "published: 1 changed", "~ libs/app@1.0.0 (was 0.9.0)", "used: 1 changed, 1 added, 0 removed, 3 unchanged",
			"~ log4j-core@2.17.1 (was 2.14.1)", "+ express@4"}, ""},
		{"promote", []string{"promote", "web", "7", "libs=prod"}, 0, []string{"promoted libs/app@1.0.0 to prod"}, ""},
		{"promote refused", []string{"promote", "web", "7", "libs=closed"}, 1, nil, "libs/app@1.0.0 to closed: you may not publish it"},
		{"promote nowhere", []string{"promote", "web", "7", "libs"}, 2, nil, "FROM=TO"},
		{"another command", []string{"delete", "web", "7"}, 2, nil, "unknown build command"},
	} {
		code, stdout, stderr := runBuild(t, "", tc.args...)
		if code != tc.code || !strings.Contains(stderr, tc.stderr) || tc.stderr == "" && stderr != "" {
			t.Errorf("%s: %d\n%s\n%s", tc.name, code, stdout, stderr)
		}
		for _, want := range tc.stdout {
			if !strings.Contains(stdout, want) {
				t.Errorf("%s: no %q in\n%s", tc.name, want, stdout)
			}
		}
	}
}

func TestBuildImport(t *testing.T) {
	sent := buildServer(t)
	stored, file, missing := strings.Repeat("ab", 32), strings.Repeat("cd", 32), strings.Repeat("12", 32)
	secret := "s3cr3t" + "-value"
	info := filepath.Join(t.TempDir(), "build-info.json")
	writeFile(t, info, `{"version":"1.0.1","name":"web","number":"7","type":"MAVEN","started":"2026-12-01T10:00:00.000+0000","durationMillis":150000,
"url":"https://jenkins.example/job/web/7/","agent":{"name":"Jenkins","version":"2.4"},"buildAgent":{"name":"Maven","version":"3.9"},
"vcs":[{"revision":"abc","url":"https://git.example/web.git","branch":"main"}],"principal":"admin","artifactoryPrincipal":"deployer",
"properties":{"buildInfo.env.JAVA_HOME":"/opt/java","buildInfo.env.DEPLOY_PASSWORD":"`+secret+`","buildInfo.env.HOME":"/root","java.version":"21"},
"issues":{"tracker":{"name":"JIRA"},"affectedIssues":[{"key":"WEB-1","url":"https://issues.example/WEB-1","summary":"Ship","aggregated":false}]},
"modules":[{"id":"org.acme:app:1.0","artifacts":[
 {"type":"jar","name":"app-1.0.jar","sha256":"`+stored+`","sha1":"x","md5":"y"},
 {"type":"pom","name":"app-1.0.pom","sha256":"`+stored+`"},
 {"type":"zip","name":"app.zip","path":"dist/app.zip","sha256":"`+file+`"},
 {"type":"jar","name":"lost.jar","sha256":"`+missing+`"},
 {"type":"txt","name":"old.txt","sha1":"only"}],
"dependencies":[{"type":"jar","id":"org.apache.logging.log4j:log4j-core:2.14.1","sha256":"`+missing+`","scopes":["compile","runtime"]},{"id":"plain"}]}]}`)
	code, stdout, stderr := runBuild(t, "", "import", "-dry-run", "-env", "JAVA_HOME", "-env", "DEPLOY_PASSWORD", info)
	if code != 0 || !strings.Contains(stdout, "web 7 would be recorded with 2 artifacts and 2 dependencies") || len(sent()) != 0 {
		t.Fatalf("dry run: %d\n%s\n%s\n%v", code, stdout, stderr, sent())
	}
	for _, want := range []string{"not carried over: the field principal", "the field artifactoryPrincipal", "artifact lost.jar of module org.acme:app:1.0: the server stores no file",
		"artifact old.txt of module org.acme:app:1.0: it has no SHA-256", "2 properties and environment variables: only those named with -env", "buildAgent"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("the report has no %q:\n%s", want, stderr)
		}
	}
	code, stdout, stderr = runBuild(t, "", "import", "-env", "JAVA_HOME", "-env", "DEPLOY_PASSWORD", "-number", "7b", info)
	if code != 0 || len(sent()) != 1 {
		t.Fatalf("import: %d\n%s\n%s", code, stdout, stderr)
	}
	doc := sent()[0]
	for _, want := range []string{"/api/v1/builds/web/7b ", `"started_at":"2026-12-01T10:00:00Z"`, `"finished_at":"2026-12-01T10:02:30Z"`, `"revision":"abc"`, `"vcs":{"url":"https://git.example/web.git","branch":"main"}`,
		`"agent":{"name":"Jenkins","version":"2.4"}`, `"environment":{"DEPLOY_PASSWORD":"[redacted]","JAVA_HOME":"/opt/java"}`, `"issues":[{"key":"WEB-1","url":"https://issues.example/WEB-1","summary":"Ship"}]`,
		`"artifacts":[{"repository":"libs","package":"org.acme:app","version":"1.0","module":"org.acme:app:1.0"},{"repository":"files","path":"dist/app.zip","sha256":"` + file + `","module":"org.acme:app:1.0"}]`,
		`{"module":"org.acme:app:1.0","package":"org.apache.logging.log4j:log4j-core","version":"2.14.1","sha256":"` + missing + `","scope":"compile,runtime"}`, `{"module":"org.acme:app:1.0","package":"plain"}`} {
		if !strings.Contains(doc, want) {
			t.Errorf("the document has no %s:\n%s", want, doc)
		}
	}
	for _, never := range []string{secret, "/root", "java.version", "admin"} {
		if strings.Contains(doc, never) {
			t.Errorf("%q was sent: %s", never, doc)
		}
	}
	other := filepath.Join(t.TempDir(), "other.json")
	writeFile(t, other, `{"bomFormat":"CycloneDX"}`)
	if code, _, stderr := runBuild(t, "", "import", other); code != 1 || !strings.Contains(stderr, "no Build Info JSON document") {
		t.Errorf("another document: %d %s", code, stderr)
	}
	writeFile(t, other, `{"name":"web","number":"8","modules":[{"id":"m","artifacts":[{"name":"lost.jar","sha256":"`+missing+`"}]}]}`)
	if code, _, stderr := runBuild(t, "", "import", other); code != 1 || !strings.Contains(stderr, "none of the build's artifacts is stored here") {
		t.Errorf("nothing stored: %d %s", code, stderr)
	}
}
