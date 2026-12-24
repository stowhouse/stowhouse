package migrate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// rawSource is a source with one hosted repository of plain files.
func rawSource(t testing.TB, nexus bool, files ...fakeupstream.LegacyFile) *fakeupstream.Legacy {
	t.Helper()
	src := fakeupstream.NewArtifactory(t)
	format, kind := "generic", "local"
	if nexus {
		src, format, kind = fakeupstream.NewNexus(t), "raw", "hosted"
	}
	src.AddRepo("files", format, kind, nil)
	src.Put(t, "files", files...)
	return src
}

func rawFile(path, body string) fakeupstream.LegacyFile {
	return fakeupstream.LegacyFile{Path: path, Body: []byte(body), Modified: published, By: "ci", Name: path}
}

// contentPath is where a source serves a file of repository files.
func contentPath(nexus bool, path string) string {
	if nexus {
		return "repository/files/" + path
	}
	return "files/" + path
}

func (tg *target) item(status, path string) *Item {
	for i := range tg.items {
		if tg.items[i].Status == status && tg.items[i].Path == path {
			return &tg.items[i]
		}
	}
	return nil
}

// TestDownloadChecked: content that is not what the listing states is never
// stored, a transfer that breaks off is tried again, and a file with only
// an MD5 is refused.
func TestDownloadChecked(t *testing.T) {
	eachProduct(t, func(t *testing.T, nexus bool) {
		weak := rawFile("weak.txt", "weak")
		weak.OnlyMD5 = true
		src := rawSource(t, nexus, rawFile("bad.txt", "genuine"), rawFile("cut.txt", "cut off once"), rawFile("long.txt", "long"),
			rawFile("busy.txt", "busy"), weak)
		src.Tamper(contentPath(nexus, "bad.txt"), []byte("altered"))
		src.Tamper(contentPath(nexus, "long.txt"), []byte("longer than stated"))
		src.Fault(contentPath(nexus, "cut.txt"), fakeupstream.LegacyFault{Cut: 4})
		src.Fault(contentPath(nexus, "busy.txt"), fakeupstream.LegacyFault{Status: 503, RetryAfter: "7"}, fakeupstream.LegacyFault{Status: 429})
		tg := newTarget(t, testutil.NewStore(), "")
		var waits []time.Duration
		o := tg.options(src, nexus, ClientOptions{Sleep: func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }})
		o.Apply, o.Concurrency = true, 1
		rep := tg.run(o)
		c := rep.repo(t, "files").Content
		if c.Copied != 2 || c.Failed != 3 || !rep.Incomplete() {
			t.Fatalf("%+v %+v", c, tg.items)
		}
		tg.file("files", "cut.txt")
		tg.file("files", "busy.txt")
		for _, p := range []string{"bad.txt", "long.txt", "weak.txt"} {
			if it := tg.item(StatusFailed, p); it == nil || it.Reason == "" {
				t.Errorf("%s was not reported as failed", p)
			}
			if _, err := tg.store.GetHostedFile(t.Context(), "files", p); !errors.Is(err, meta.ErrNotFound) {
				t.Errorf("%s was stored: %v", p, err)
			}
		}
		if !slices.ContainsFunc(waits, func(d time.Duration) bool { return d >= 7*time.Second }) {
			t.Errorf("waits %v ignore Retry-After", waits)
		}
	})
}

// TestConflicts: what the target holds under a path stays unless the run
// replaces, and other files are not touched either way.
func TestConflicts(t *testing.T) {
	eachProduct(t, func(t *testing.T, nexus bool) {
		src := rawSource(t, nexus, rawFile("a.txt", "one"), rawFile("b.txt", "two"))
		tg := newTarget(t, testutil.NewStore(), "")
		o := tg.options(src, nexus, ClientOptions{})
		o.Apply = true
		tg.run(o)
		src.Put(t, "files", rawFile("a.txt", "changed"), rawFile("c.txt", "three"))
		before := tg.file("files", "a.txt")

		rep := tg.run(o)
		if c := rep.repo(t, "files").Content; c.Conflicts != 1 || c.Held != 1 || c.Copied != 1 || !rep.Incomplete() {
			t.Fatalf("skip: %+v", c)
		}
		if got := tg.file("files", "a.txt"); got.Digest != before.Digest {
			t.Error("the target's file was replaced")
		}
		o.OnConflict = bundle.ConflictReplace
		if c := tg.run(o).repo(t, "files").Content; c.Copied != 1 || c.Held != 2 || c.Conflicts != 0 {
			t.Fatalf("replace: %+v", c)
		}
		if got := tg.file("files", "a.txt"); got.Digest == before.Digest || got.Size != int64(len("changed")) {
			t.Errorf("not replaced: %+v", got)
		}
	})
}

// TestResume: a run the source stops keeps what it wrote, and the next one
// copies only the rest.
func TestResume(t *testing.T) {
	eachProduct(t, func(t *testing.T, nexus bool) {
		var files []fakeupstream.LegacyFile
		for i := range batchUnits + 20 {
			files = append(files, rawFile(fmt.Sprintf("f/%03d", i), fmt.Sprint("content ", i)))
		}
		src := rawSource(t, nexus, files...)
		last := contentPath(nexus, files[len(files)-1].Path)
		down := make([]fakeupstream.LegacyFault, defaultAttempts)
		for i := range down {
			down[i].Status = 502
		}
		src.Fault(last, down...)
		tg := newTarget(t, testutil.NewStore(), "")
		o := tg.options(src, nexus, ClientOptions{})
		o.Apply = true
		rep, err := Run(t.Context(), o)
		if !errors.Is(err, ErrSource) || rep.repo(t, "files").Content.Copied != batchUnits {
			t.Fatalf("stopped run: %v, %+v", err, rep.repo(t, "files").Content)
		}
		if c := tg.run(o).repo(t, "files").Content; c.Held != batchUnits || c.Copied != 20 {
			t.Fatalf("resumed: %+v", c)
		}
	})
}

// TestListingPages lists more files than an AQL page, and the same without
// AQL.
func TestListingPages(t *testing.T) {
	var files []fakeupstream.LegacyFile
	for i := range aqlPage + 5 {
		files = append(files, rawFile(fmt.Sprintf("d%d/f%d", i%7, i), "x"))
	}
	files = append(files, rawFile("root.txt", "x"))
	src := rawSource(t, false, files...)
	for _, aql := range []bool{true, false} {
		if !aql {
			src.DisableAQL()
		}
		tg := newTarget(t, testutil.NewStore(), "")
		seen := map[string]bool{}
		o := tg.options(src, false, ClientOptions{})
		o.Detail = func(it Item) error { seen[it.Path] = true; return nil }
		if c := tg.run(o).repo(t, "files").Content; c.Planned != int64(len(files)) || len(seen) != len(files) {
			t.Errorf("aql %v: %+v, %d distinct", aql, c, len(seen))
		}
	}
}

// TestUntrustedPaths: names that would leave the repository, or that the
// format has no place for, are reported and never asked for or stored.
func TestUntrustedPaths(t *testing.T) {
	bad := []string{"../../etc/passwd", "a/../b", "a//b", "a/./b", "a b", "x\x00y", "-/ok/.."}
	eachProduct(t, func(t *testing.T, nexus bool) {
		var files []fakeupstream.LegacyFile
		for _, p := range bad {
			files = append(files, rawFile(p, "x"))
		}
		src := rawSource(t, nexus, append(files, rawFile("good", "x"))...)
		tg := newTarget(t, testutil.NewStore(), "")
		o := tg.options(src, nexus, ClientOptions{})
		o.Apply = true
		if c := tg.run(o).repo(t, "files").Content; c.Copied != 1 || c.Unsupported != int64(len(bad)) {
			t.Fatalf("%+v %+v", c, tg.items)
		}
	})
}

// TestCredentials: they go to the source and nowhere else, a redirect to
// another host needs leave, and neither errors nor items hold them.
func TestCredentials(t *testing.T) {
	const secret = "s3cret-pass"
	var leaked, asked int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if r.Header.Get("Authorization") != "" || r.Header.Get("Referer") != "" {
			leaked++
		}
		_, _ = w.Write([]byte("hello"))
	}))
	t.Cleanup(other.Close)
	host := strings.TrimPrefix(other.URL, "http://")
	eachProduct(t, func(t *testing.T, nexus bool) {
		asked = 0
		src := rawSource(t, nexus, rawFile("a.txt", "hello"))
		src.RequireAuth("admin", secret, false)
		src.Redirect(contentPath(nexus, "a.txt"), other.URL+"/store?X-Amz-Signature=sig")
		tg := newTarget(t, testutil.NewStore(), "")
		creds := Credentials{Username: "admin", Password: secret}
		o := tg.options(src, nexus, ClientOptions{Credentials: creds})
		o.Apply = true
		_, err := Run(t.Context(), o)
		if !errors.Is(err, ErrRedirect) || !strings.Contains(err.Error(), host) || strings.Contains(err.Error(), "sig") || asked != 0 {
			t.Fatalf("redirect: %v (%d requests)", err, asked)
		}
		o = tg.options(src, nexus, ClientOptions{Credentials: creds, RedirectHosts: []string{host}})
		o.Apply = true
		if c := tg.run(o).repo(t, "files").Content; c.Copied != 1 || leaked != 0 {
			t.Fatalf("%+v; %d requests with credentials", c, leaked)
		}

		o = tg.options(src, nexus, ClientOptions{Credentials: Credentials{Username: "admin", Password: "wrong-" + secret}})
		if _, err := Run(t.Context(), o); !errors.Is(err, ErrSource) || strings.Contains(err.Error(), secret) {
			t.Errorf("wrong password: %v", err)
		}
	})
}

func TestNewClientRefuses(t *testing.T) {
	creds := Credentials{Username: "u", Password: "hunter2"}
	for name, o := range map[string]ClientOptions{
		"no scheme":         {URL: "nexus.example.com"},
		"userinfo":          {URL: "https://u:hunter2@nexus.example.com"},   //nolint:gosec // Refused.
		"unparsable":        {URL: "https://u:hunter2@nexus example.com:x"}, //nolint:gosec // Refused.
		"query":             {URL: "https://nexus.example.com?a=b"},
		"plain http":        {URL: "http://nexus.example.com", Credentials: creds},
		"line break":        {URL: "https://nexus.example.com", Credentials: Credentials{Token: "a\nb"}},
		"bad redirect host": {URL: "https://nexus.example.com", RedirectHosts: []string{"https://x"}},
	} {
		if _, err := NewClient(o); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, o := range []ClientOptions{{URL: "http://nexus.example.com"}, {URL: "http://127.0.0.1:8081", Credentials: creds}, {URL: "http://nexus.example.com", Credentials: creds, AllowHTTP: true}} {
		if _, err := NewClient(o); err != nil {
			t.Errorf("%s: %v", o.URL, err)
		}
	}
}

// TestPolicyAndQuota: migrated content is judged as imported content is.
func TestPolicyAndQuota(t *testing.T) {
	src := fakeupstream.NewNexus(t)
	src.AddRepo("npm-old", "npm", "hosted", nil)
	npm := fakeupstream.NewNPM(t)
	npm.Add(t, "blocked", "1.0.0", nil, published)
	npm.Add(t, "fine", "1.0.0", nil, published)
	src.PutNPM(t, "npm-old", npm)
	const rule = `policy:
  rules:
    - {name: no-blocked, type: package-list, package_list: {deny: [{ecosystem: npm, packages: [blocked], reason: test}]}}
`
	const repos = "repositories:\n  - {name: npm-old, format: npm, type: hosted, %s}\n"
	tg := newTarget(t, testutil.NewStore(), rule+fmt.Sprintf(repos, "policy: [no-blocked]"))
	o := tg.options(src, true, ClientOptions{})
	o.Apply = true
	rep := tg.run(o)
	it := tg.item(StatusRefused, "blocked/-/blocked-1.0.0.tgz")
	if c := rep.repo(t, "npm-old").Content; c.Copied != 1 || c.Refused != 1 || it == nil || !strings.Contains(it.Reason, "no-blocked") {
		t.Fatalf("policy: %+v %+v", c, tg.items)
	}
	o.SkipPublishPolicy = true
	if c := tg.run(o).repo(t, "npm-old").Content; c.Copied != 1 || c.Held != 1 {
		t.Fatalf("policy skipped: %+v", c)
	}
	if log := tg.audit.String(); !strings.Contains(log, `"skip_publish_policy":false`) || !strings.Contains(log, `"skip_publish_policy":true`) {
		t.Errorf("the audit log does not tell the runs apart: %s", log)
	}

	tg = newTarget(t, testutil.NewStore(), fmt.Sprintf(repos, "quota: {max_bytes: 10}"))
	o = tg.options(src, true, ClientOptions{})
	o.Apply = true
	if c := tg.run(o).repo(t, "npm-old").Content; c.Refused != 2 || c.Copied != 0 {
		t.Fatalf("quota: %+v", c)
	}
	o.IgnoreQuota = true
	if c := tg.run(o).repo(t, "npm-old").Content; c.Copied != 2 {
		t.Fatalf("quota ignored: %+v", c)
	}
	if log := tg.audit.String(); !strings.Contains(log, "quota ignored") {
		t.Errorf("the audit log does not say that the quota was ignored: %s", log)
	}
}

// TestImageFailures: an image with a layer the source has not got, or
// serves altered, is not written at all.
func TestImageFailures(t *testing.T) {
	eachProduct(t, func(t *testing.T, nexus bool) {
		w := newWorld(t, nexus)
		up := fakeupstream.NewOCI(t)
		img := up.AddImage(t, "broken", "1", "linux/amd64")
		up.Tamper(img.Blobs[1], []byte("altered"))
		w.src.AddRepo("broken-hosted", "docker", map[bool]string{true: "hosted", false: "local"}[nexus], nil)
		w.src.PutOCI(t, "broken-hosted", up)
		tg := newTarget(t, testutil.NewStore(), "")
		o := tg.options(w.src, nexus, ClientOptions{})
		o.Apply, o.Repos = true, []string{"broken-hosted"}
		if c := tg.run(o).repo(t, "broken-hosted").Content; c.Copied != 0 || c.Failed != 3 {
			t.Fatalf("%+v %+v", c, tg.items)
		}
		if _, err := tg.store.GetOCITag(t.Context(), "broken-hosted", "broken", "1"); !errors.Is(err, meta.ErrNotFound) {
			t.Errorf("tag written: %v", err)
		}
	})
}

type lockHeld struct{ meta.Store }

func (lockHeld) TryLock(context.Context, string) (func(), bool, error) { return nil, false, nil }

func TestRunRefuses(t *testing.T) {
	src := rawSource(t, true, rawFile("a", "x"))
	tg := newTarget(t, testutil.NewStore(), "")
	good := tg.options(src, true, ClientOptions{})
	for name, tc := range map[string]struct {
		change func(*Options)
		want   string
	}{
		"unknown repo":        {func(o *Options) { o.Repos = []string{"nope"} }, `no repository "nope"`},
		"unknown mapping":     {func(o *Options) { o.Map = map[string]string{"nope": "x"} }, `names repository "nope"`},
		"unknown credentials": {func(o *Options) { o.UpstreamCredentials = map[string]UpstreamCredential{"nope": {}} }, `"nope"`},
		"conflict mode":       {func(o *Options) { o.OnConflict = bundle.ConflictFail }, "skip or replace"},
		"concurrency":         {func(o *Options) { o.Concurrency = 1000 }, "concurrency"},
		"no blobs":            {func(o *Options) { o.Apply, o.Blobs = true, nil }, "blob store"},
		"locked":              {func(o *Options) { o.Apply, o.Store = true, lockHeld{tg.store} }, ErrLocked.Error()},
		"detail fails":        {func(o *Options) { o.Detail = func(Item) error { return errors.New("disk full") } }, "disk full"},
	} {
		o := good
		tc.change(&o)
		if _, err := Run(t.Context(), o); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Run(t.Context(), tg.options(fakeupstream.NewNexus(t), false, ClientOptions{})); err == nil {
		t.Error("a Nexus was taken for an Artifactory")
	}
}

// definitions is a source with repositories of every kind.
func definitions(t testing.TB, nexus bool) *fakeupstream.Legacy {
	t.Helper()
	if !nexus {
		s := fakeupstream.NewArtifactory(t)
		s.AddRepo("npm-local", "npm", "local", nil)
		s.AddRepo("npm-remote", "npm", "remote", map[string]any{"url": "https://registry.npmjs.org/"})
		s.AddRepo("private-remote", "npm", "remote", map[string]any{"url": "https://npm.partner.example", "username": "robot", "password": ""})
		s.AddRepo("npm", "npm", "virtual", map[string]any{"repositories": []string{"npm-local", "npm-remote"}, "defaultDeploymentRepo": "npm-local"})
		s.AddRepo("npm-all", "npm", "virtual", map[string]any{"repositories": []string{"npm", "private-remote"}})
		s.AddRepo("go-remote", "go", "remote", map[string]any{"url": "https://proxy.golang.org"})
		s.AddRepo("go", "go", "virtual", map[string]any{"repositories": []string{"go-remote"}})
		s.AddRepo("Libs", "maven", "federated", map[string]any{"excludesPattern": "com/secret/**"})
		s.AddRepo("conan-local", "conan", "local", nil)
		return s
	}
	s := fakeupstream.NewNexus(t)
	proxy := func(u string) map[string]any { return map[string]any{"proxy": map[string]any{"remoteUrl": u}} }
	s.AddRepo("npm-local", "npm", "hosted", map[string]any{"storage": map[string]any{"writePolicy": "ALLOW"}})
	s.AddRepo("npm-remote", "npm", "proxy", proxy("https://registry.npmjs.org/"))
	private := proxy("https://npm.partner.example")
	private["httpClient"] = map[string]any{"authentication": map[string]any{"type": "username", "username": "robot", "password": nil}}
	s.AddRepo("private-remote", "npm", "proxy", private)
	s.AddRepo("npm", "npm", "group", map[string]any{"group": map[string]any{"memberNames": []string{"npm-local", "npm-remote"}, "writableMember": "npm-local"}})
	s.AddRepo("npm-all", "npm", "group", map[string]any{"group": map[string]any{"memberNames": []string{"npm", "private-remote"}}})
	s.AddRepo("go-remote", "go", "proxy", proxy("https://proxy.golang.org"))
	s.AddRepo("go", "go", "group", map[string]any{"group": map[string]any{"memberNames": []string{"go-remote"}}})
	s.AddRepo("Libs", "maven2", "hosted", map[string]any{"maven": map[string]any{"versionPolicy": "RELEASE"}, "storage": map[string]any{"writePolicy": "DENY"}})
	s.AddRepo("conan-local", "conan", "hosted", nil)
	return s
}

// TestDefinitions maps every kind of repository, creates what can be
// created, and leaves what is there alone.
func TestDefinitions(t *testing.T) {
	eachProduct(t, func(t *testing.T, nexus bool) {
		src := definitions(t, nexus)
		tg := newTarget(t, testutil.NewStore(), "")
		o := tg.options(src, nexus, ClientOptions{})
		o.DefinitionsOnly, o.Apply = true, true
		rep := tg.run(o)
		for name, want := range map[string]struct{ action, reason string }{
			"npm-local":      {ActionCreate, ""},
			"npm-remote":     {ActionCreate, ""},
			"npm":            {ActionCreate, ""},
			"go-remote":      {ActionCreate, ""},
			"Libs":           {ActionCreate, ""},
			"private-remote": {ActionSkip, `as "robot"`},
			"npm-all":        {ActionSkip, `"private-remote" (skipped)`},
			"go":             {ActionSkip, "no groups of go"},
			"conan-local":    {ActionSkip, noFormat},
		} {
			if rr := rep.repo(t, name); rr.Action != want.action || !strings.Contains(rr.Reason, want.reason) {
				t.Errorf("%s: %s %q, want %s %q", name, rr.Action, rr.Reason, want.action, want.reason)
			}
		}
		svcRepos, _, err := tg.store.ListRuntimeRepositories(t.Context())
		if err != nil || len(svcRepos) != 5 {
			t.Fatalf("runtime repositories = %d, %v", len(svcRepos), err)
		}
		if d := rep.repo(t, "npm").Definition; !slices.Equal(d.Group.Members, []string{"npm-local", "npm-remote"}) || d.Group.WritableMember != "npm-local" {
			t.Errorf("group = %+v", d.Group)
		}
		if rr := rep.repo(t, "Libs"); rr.Target != "libs" || len(rr.Notes) == 0 || nexus && rr.Definition.Hosted.Deployment != config.DeployReadOnly {
			t.Errorf("Libs = %q %q %+v", rr.Target, rr.Notes, rr.Definition.Hosted)
		}

		// Again, with the credentials named: a runtime repository may use
		// only variables the file lists.
		t.Setenv("PARTNER_USER", "robot")
		t.Setenv("PARTNER_PASS", "x")
		o.UpstreamCredentials = map[string]UpstreamCredential{"private-remote": {UsernameEnv: "PARTNER_USER", PasswordEnv: "PARTNER_PASS"}}
		rep = tg.run(o)
		if rr := rep.repo(t, "private-remote"); rr.Action != ActionFile || !strings.Contains(rr.Reason, "credential_env") {
			t.Errorf("unlisted variables: %s %q", rr.Action, rr.Reason)
		}
		if rr := rep.repo(t, "npm-all"); rr.Action != ActionFile {
			t.Errorf("group of a file repository: %s %q", rr.Action, rr.Reason)
		}
		cfg := *tg.cfg
		cfg.RuntimeRepositories.CredentialEnv = []string{"PARTNER_USER", "PARTNER_PASS"}
		o.Config = &cfg
		rep = tg.run(o)
		if rr := rep.repo(t, "npm-all"); rr.Action != ActionCreate || !slices.Equal(rr.Definition.Group.Members, []string{"npm-local", "npm-remote", "private-remote"}) {
			t.Errorf("npm-all: %s %q (%q)", rr.Action, rr.Reason, rep.repo(t, "private-remote").Reason)
		}
		if rr := rep.repo(t, "npm"); rr.Action != ActionExists {
			t.Errorf("again npm: %s %q", rr.Action, rr.Reason)
		}

		// Two sources of one name, and one over a repository of another
		// format: neither is used.
		o.Map = map[string]string{"go-remote": "npm-local", "Libs": "npm-remote"}
		rep = tg.run(o)
		for name, want := range map[string]string{"go-remote": "the target has a repository", "npm-local": `repository "go-remote" is mapped to`, "Libs": "the target has a repository"} {
			if rr := rep.repo(t, name); rr.Action != ActionSkip || !strings.Contains(rr.Reason, want) {
				t.Errorf("%s: %s %q, want %q", name, rr.Action, rr.Reason, want)
			}
		}
	})
}

// TestDefinitionsForFile: without runtime repositories the definitions come
// out as configuration that loads.
func TestDefinitionsForFile(t *testing.T) {
	eachProduct(t, func(t *testing.T, nexus bool) {
		src := definitions(t, nexus)
		apt, kind := "debian", "local"
		if nexus {
			apt, kind = "apt", "hosted"
		}
		src.AddRepo("debs", apt, kind, map[string]any{"apt": map[string]any{"distribution": "noble"}})
		tg := newTarget(t, testutil.NewStore(), "")
		cfg := *tg.cfg
		cfg.RuntimeRepositories.Enabled = false
		tg.cfg = &cfg
		o := tg.options(src, nexus, ClientOptions{})
		o.DefinitionsOnly = true
		rep := tg.run(o)
		if rr := rep.repo(t, "npm"); rr.Action != ActionFile {
			t.Errorf("npm: %s %q", rr.Action, rr.Reason)
		}
		out, err := rep.Definitions()
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := config.Parse(strings.NewReader(baseConfig + string(out)))
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if len(loaded.Repositories) != 6 || !strings.Contains(string(out), "STOWHOUSE_DEBS_SIGNING_KEY") {
			t.Errorf("%d repositories:\n%s", len(loaded.Repositories), out)
		}
	})
}

// TestLimitedAccount: an account that may not read settings still maps and
// copies hosted repositories, and says what it could not see.
func TestLimitedAccount(t *testing.T) {
	eachProduct(t, func(t *testing.T, nexus bool) {
		src := definitions(t, nexus)
		src.SetAPI(map[bool]string{true: "service/rest/v1/security/users", false: "api/security/users"}[nexus], []string{})
		src.RequireAuth("reader", "x", true)
		tg := newTarget(t, testutil.NewStore(), "")
		o := tg.options(src, nexus, ClientOptions{Credentials: Credentials{Username: "reader", Password: "x"}})
		rep := tg.run(o)
		if rr := rep.repo(t, "npm"); rr.Action != ActionSkip || !strings.Contains(rr.Reason, "administrator") {
			t.Errorf("group: %s %q", rr.Action, rr.Reason)
		}
		if rr := rep.repo(t, "npm-remote"); rr.Action != ActionCreate || len(rr.Notes) == 0 {
			t.Errorf("proxy: %s %q %q", rr.Action, rr.Reason, rr.Notes)
		}
		if err := o.Source.People(t.Context(), func(Grant) error { return nil }); err == nil || !strings.Contains(err.Error(), "administrator") {
			t.Errorf("people: %v", err)
		}
	})
}

func TestPeople(t *testing.T) {
	nexus := fakeupstream.NewNexus(t)
	nexus.SetAPI("service/rest/v1/security/users", []map[string]any{
		{"userId": "admin", "emailAddress": "admin@corp.example", "source": "default", "status": "active", "roles": []string{"nx-admin"}},
		{"userId": "ci", "source": "default", "status": "active", "roles": []string{"deployers"}},
		{"userId": "gone", "source": "LDAP", "status": "disabled", "roles": []string{}},
	})
	nexus.SetAPI("service/rest/v1/security/roles", []map[string]any{
		{"id": "nx-admin", "privileges": []string{"nx-all"}},
		{"id": "deployers", "privileges": []string{"npm-edit"}, "roles": []string{"readers", "deployers"}},
		{"id": "readers", "privileges": []string{"all-read", "nx-search-read"}},
	})
	nexus.SetAPI("service/rest/v1/security/privileges", []map[string]any{
		{"name": "nx-all", "type": "wildcard", "pattern": "nexus:*"},
		{"name": "npm-edit", "type": "repository-view", "format": "npm", "repository": "npm-local", "actions": []string{"READ", "EDIT", "ADD"}},
		{"name": "all-read", "type": "repository-view", "format": "*", "repository": "*", "actions": []string{"BROWSE", "READ"}},
		{"name": "nx-search-read", "type": "application", "actions": []string{"READ"}},
	})
	art := fakeupstream.NewArtifactory(t)
	art.SetAPI("api/security/users", []map[string]any{{"name": "admin", "realm": "internal"}, {"name": "ci", "realm": "ldap"}})
	art.SetAPI("api/v2/security/permissions", []map[string]any{{"name": "deploy"}})
	art.SetAPI("api/v2/security/permissions/deploy", map[string]any{"name": "deploy", "repo": map[string]any{"repositories": []string{"npm-local"},
		"actions": map[string]any{"users": map[string]any{"ci": []string{"read", "write"}}, "groups": map[string]any{"ops": []string{"read", "delete"}}}}})
	for _, tc := range []struct {
		src   *fakeupstream.Legacy
		nexus bool
		want  []string
	}{
		{nexus, true, []string{"user admin * maintainer", "user ci * reader", "user ci npm-local publisher", "user gone  "}},
		{art, false, []string{"user admin  ", "user ci npm-local publisher", "group ops npm-local maintainer"}},
	} {
		tg := newTarget(t, testutil.NewStore(), "")
		var got []string
		if err := tg.options(tc.src, tc.nexus, ClientOptions{}).Source.People(t.Context(), func(g Grant) error {
			got = append(got, strings.Join([]string{g.Kind, g.Account, g.Repository, g.Role}, " "))
			return nil
		}); err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("people = %q, %v; want %q", got, err, tc.want)
		}
	}
}

// TestPostgres runs the migration of every format against the real store.
func TestPostgres(t *testing.T) {
	dsn := os.Getenv("STOWHOUSE_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("STOWHOUSE_TEST_POSTGRES_DSN is unset")
	}
	eachProduct(t, func(t *testing.T, nexus bool) {
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		schema := "migrate_" + hex.EncodeToString(b)
		t.Cleanup(func() {
			ctx := context.Background()
			conn, err := pgx.Connect(ctx, dsn)
			if err != nil {
				t.Errorf("drop schema: %v", err)
				return
			}
			defer conn.Close(ctx)
			if _, err := conn.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
				t.Errorf("drop schema: %v", err)
			}
		})
		store, err := meta.OpenPostgres(t.Context(), dsn, config.PostgresMetadata{Schema: schema, MaxConns: 8})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		testEveryFormat(t, newWorld(t, nexus), newTarget(t, store, signedRepos))
	})
}
