package promote

import (
	"context"
	"crypto/sha1" //nolint:gosec // The checksum clients ask for.
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// newFilesEnv is newEnv with generic repositories beside files and files2.
func newFilesEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	minAge := config.Rule{Name: "week", Type: "min-age", MinAge: config.Duration(7 * 24 * time.Hour), OnError: config.FailClosed}
	for name, r := range map[string]Repository{
		"files-prod":   hostedRepo(t, e.store, "files-prod", config.FormatGeneric, config.DeployReadOnly, false, promoteGate(), testutil.PublishGateRule()),
		"files-any":    hostedRepo(t, e.store, "files-any", config.FormatGeneric, config.DeployAllowRedeploy, false),
		"files-aged":   hostedRepo(t, e.store, "files-aged", config.FormatGeneric, config.DeployDisableRedeploy, false, minAge),
		"files-dry":    hostedRepo(t, e.store, "files-dry", config.FormatGeneric, config.DeployDisableRedeploy, true, promoteGate()),
		"files-frozen": hostedRepo(t, e.store, "files-frozen", config.FormatGeneric, config.DeployReadOnly, false),
		"files-proxy":  {Config: config.Repository{Name: "files-proxy", Format: config.FormatGeneric, Type: config.TypeProxy}},
	} {
		e.repos[name] = r
	}
	replica := hostedRepo(t, e.store, "files-replica", config.FormatGeneric, config.DeployReadOnly, false)
	replica.Config.Replication = &config.Replication{SourceURL: "https://source.example"}
	e.repos["files-replica"] = replica
	return e
}

// put stores files, whose content is their path, in repo at t0.
func (e *env) put(repo string, paths ...string) {
	e.t.Helper()
	for _, p := range paths {
		e.putContent(repo, p, p)
	}
}

func (e *env) putContent(repo, path, content string) {
	e.t.Helper()
	info, err := e.blobs.Put(context.Background(), strings.NewReader(content), blob.Sum([]byte(content)))
	if err != nil {
		e.t.Fatal(err)
	}
	sum := sha1.Sum([]byte(content)) //nolint:gosec // The checksum clients ask for.
	if _, err := e.store.PutHosted(context.Background(), meta.HostedPublish{Repo: repo, Name: path, Claim: true, Redeploy: true, Actor: "ci", Time: t0,
		Files: []meta.HostedFile{{Path: path, Digest: blob.Sum([]byte(content)), Size: int64(len(content)), ContentType: "text/plain", SHA1: sum[:], Pin: info.Pin}}}); err != nil {
		e.t.Fatal(err)
	}
}

// held are the paths repo holds, as one string.
func (e *env) held(repo string) string {
	e.t.Helper()
	files, err := e.store.Store.ListHostedFiles(context.Background(), meta.HostedFileFilter{Repo: repo})
	if err != nil {
		e.t.Fatal(err)
	}
	return strings.Join(slices.Collect(func(yield func(string) bool) {
		for _, f := range files {
			if !yield(f.Path) {
				return
			}
		}
	}), " ")
}

func fileStatuses(out []FileOutcome) string {
	var s []string
	for _, f := range out {
		s = append(s, f.ToPath+":"+f.Status)
	}
	return strings.Join(s, " ")
}

func TestPromoteFile(t *testing.T) {
	e := newFilesEnv(t)
	e.put("files", "rc/app.tgz", "b.bin")
	out, err := e.svc.PromoteFiles(t.Context(), admin, FilesRequest{From: "files", To: "files-prod", Path: "rc/app.tgz", ToPath: "v1/app.tgz"})
	if err != nil || fileStatuses(out) != "v1/app.tgz:promoted" || out[0].File.Digest != blob.Sum([]byte("rc/app.tgz")) || out[0].Result.Promotion.ID == 0 {
		t.Fatalf("PromoteFiles = %+v, %v", out, err)
	}
	if e.held("files") != "b.bin rc/app.tgz" || e.held("files-prod") != "v1/app.tgz" {
		t.Errorf("source %s, target %s", e.held("files"), e.held("files-prod"))
	}
	// Both stages judged the target path and the file's digest and time.
	seen := takeSeen()
	if len(seen) == 0 || seen[0].Coordinates.String() != "generic:v1/app.tgz" || seen[0].ArtifactDigest != blob.Sum([]byte("rc/app.tgz")).String() || !seen[0].Published.Equal(t0) {
		t.Errorf("judged %+v", seen)
	}
	// Each repository's event has its own path.
	var reasons []string
	for _, l := range e.auditLines(meta.ActionPromote) {
		reasons = append(reasons, l["repo"].(string)+": "+l["reason"].(string))
	}
	if want := []string{"files-prod: promoted generic:v1/app.tgz from files", "files: promoted generic:rc/app.tgz to files-prod"}; !slices.Equal(reasons, want) {
		t.Errorf("audit = %q, want %q", reasons, want)
	}

	// Again: nothing to do, and nothing in the log. A folder as the target
	// keeps the file's name, "/" being the root.
	out, err = e.svc.PromoteFiles(t.Context(), admin, FilesRequest{From: "files", To: "files-prod", Path: "rc/app.tgz", ToPath: "v1/"})
	if err != nil || fileStatuses(out) != "v1/app.tgz:unchanged" {
		t.Errorf("again = %s, %v", fileStatuses(out), err)
	}
	out, err = e.svc.PromoteFiles(t.Context(), admin, FilesRequest{From: "files", To: "files-prod", Path: "rc/app.tgz", ToPath: "/", Move: true})
	if err != nil || fileStatuses(out) != "app.tgz:promoted" || e.held("files") != "b.bin" {
		t.Errorf("move to the root = %s, %v; source %s", fileStatuses(out), err, e.held("files"))
	}
	if n := len(e.auditLines(meta.ActionPromote)); n != 4 {
		t.Errorf("%d events, want 4", n)
	}

	// Search finds the file where it is.
	found := func(repo, name string) bool {
		es, err := e.store.SearchPackages(t.Context(), meta.SearchQuery{Text: name, Repos: []string{repo}})
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(es, func(s meta.SearchEntry) bool { return s.Name == name })
	}
	if !found("files-prod", "app.tgz") || found("files", "rc/app.tgz") {
		t.Error("the search index does not follow a move")
	}
}

func TestPromoteFolder(t *testing.T) {
	e := newFilesEnv(t)
	e.put("files", "rc/a", "rc/sub/b", "rc/sub/c", "rc2/d")
	out, err := e.svc.PromoteFiles(t.Context(), admin, FilesRequest{From: "files", To: "files2", Path: "rc/", ToPath: "v1/"})
	if err != nil || fileStatuses(out) != "v1/a:promoted v1/sub/b:promoted v1/sub/c:promoted" {
		t.Fatalf("copy = %s, %v", fileStatuses(out), err)
	}
	// A move of what is there already empties the source.
	out, err = e.svc.PromoteFiles(t.Context(), admin, FilesRequest{From: "files", To: "files2", Path: "rc/", ToPath: "v1/", Move: true})
	if err != nil || e.held("files") != "rc2/d" || e.held("files2") != "v1/a v1/sub/b v1/sub/c" {
		t.Errorf("move = %s, %v; source %s, target %s", fileStatuses(out), err, e.held("files"), e.held("files2"))
	}
	out, err = e.svc.PromoteFiles(t.Context(), admin, FilesRequest{From: "files", To: "files2", Path: "rc2/", ToPath: "/"})
	if err != nil || fileStatuses(out) != "d:promoted" {
		t.Errorf("to the root = %s, %v", fileStatuses(out), err)
	}
}

// TestPromoteFolderAllOrNothing: one file that may not go keeps them all.
func TestPromoteFolderAllOrNothing(t *testing.T) {
	e := newFilesEnv(t)
	e.put("files", "rc/a", "rc/b", "rc/evil")
	for name, tc := range map[string]struct {
		c    Caller
		to   string
		want string
		is   func(error) bool
	}{
		"a rule":      {admin, "files-prod", "rc/a:not_attempted rc/b:not_attempted rc/evil:failed", refusedIn("files-prod", "promote-gate")},
		"a conflict":  {admin, "files2", "rc/a:not_attempted rc/b:failed rc/evil:not_attempted", is(ErrConflict)},
		"write right": {Caller{Principal: "ci", Authorize: onlyPaths("files2", auth.ActionWrite, "rc/a")}, "files2", "rc/a:not_attempted rc/b:failed rc/evil:failed", isDenied},
	} {
		e.putContent("files2", "rc/b", "other")
		out, err := e.svc.PromoteFiles(t.Context(), tc.c, FilesRequest{From: "files", To: tc.to, Path: "rc/", Move: name != "write right"})
		if !tc.is(err) || fileStatuses(out) != tc.want {
			t.Errorf("%s = %s, %v", name, fileStatuses(out), err)
		}
	}
	if e.held("files") != "rc/a rc/b rc/evil" || e.held("files-prod") != "" || e.held("files2") != "rc/b" {
		t.Errorf("something was promoted: files %s, files-prod %s, files2 %s", e.held("files"), e.held("files-prod"), e.held("files2"))
	}
	// allow_redeploy takes the target's place.
	e.putContent("files-any", "rc/b", "other")
	out, err := e.svc.PromoteFiles(t.Context(), admin, FilesRequest{From: "files", To: "files-any", Path: "rc/"})
	if err != nil || !out[1].Result.Promotion.Replaced || out[0].Result.Promotion.Replaced {
		t.Errorf("redeploy = %s, %v", fileStatuses(out), err)
	}
}

func refusedIn(repo, rule string) func(error) bool {
	return func(err error) bool {
		var re *RefusedError
		return errors.As(err, &re) && re.Stage == StagePromote && re.Rule == rule && re.Repo == repo
	}
}

func isDenied(err error) bool {
	var de *auth.DeniedError
	return errors.As(err, &de)
}

// onlyPaths allows everything but action in repo on other paths.
func onlyPaths(repo string, action auth.Action, paths ...string) func(string, auth.Action, string) error {
	return func(r string, a auth.Action, p string) error {
		if r == repo && a == action && p != "" && !slices.Contains(paths, p) {
			return auth.DeniedUser("ci", r, a, p)
		}
		return nil
	}
}

// TestPromoteFolderInPart: a quota stops a folder's move part way. Every file
// is in one of the repositories, and the same call does the rest.
func TestPromoteFolderInPart(t *testing.T) {
	e := newFilesEnv(t)
	e.put("files", "rc/a", "rc/b", "rc/c")
	small := e.repos["files2"]
	small.Config.Quota = &config.RepositoryQuota{MaxBytes: 5}
	e.repos["files2"] = small
	req := FilesRequest{From: "files", To: "files2", Path: "rc/", Move: true}
	out, err := e.svc.PromoteFiles(t.Context(), admin, req)
	if !errors.Is(err, ErrConflict) || fileStatuses(out) != "rc/a:promoted rc/b:failed rc/c:not_attempted" {
		t.Fatalf("over the quota = %s, %v", fileStatuses(out), err)
	}
	if e.held("files") != "rc/b rc/c" || e.held("files2") != "rc/a" {
		t.Errorf("source %s, target %s", e.held("files"), e.held("files2"))
	}
	small.Config.Quota.MaxBytes = 100
	if out, err = e.svc.PromoteFiles(t.Context(), admin, req); err != nil || fileStatuses(out) != "rc/b:promoted rc/c:promoted" || e.held("files2") != "rc/a rc/b rc/c" {
		t.Errorf("repeated = %s, %v; target %s", fileStatuses(out), err, e.held("files2"))
	}
}

// stopAfter ends a context once a file was promoted.
type stopAfter struct {
	Store
	cancel context.CancelFunc
}

func (s stopAfter) PromoteHostedFile(ctx context.Context, p meta.FilePromotion) (meta.FilePromoteResult, error) {
	res, err := s.Store.PromoteHostedFile(ctx, p)
	s.cancel()
	return res, err
}

// TestPromoteFolderStopped: a client that goes away, or the time limit, stops
// a folder between two files, and the file under way is finished, its audit
// events too.
func TestPromoteFolderStopped(t *testing.T) {
	e := newFilesEnv(t)
	e.put("files", "rc/a", "rc/b")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	svc := New(Options{Repositories: e.repos, Store: stopAfter{e.store, cancel}, Blobs: e.blobs, Audit: e.rec})
	req := FilesRequest{From: "files", To: "files2", Path: "rc/", Move: true}
	out, err := svc.PromoteFiles(ctx, admin, req)
	if !errors.Is(err, ErrStopped) || fileStatuses(out) != "rc/a:promoted rc/b:not_attempted" || e.held("files") != "rc/b" {
		t.Errorf("client gone = %s, %v; source %s", fileStatuses(out), err, e.held("files"))
	}
	if n := len(e.auditLines(meta.ActionPromote)); n != 2 {
		t.Errorf("%d events, want 2", n)
	}

	defer func(d time.Duration) { maxFilesTime = d }(maxFilesTime)
	maxFilesTime = 0
	if out, err = e.svc.PromoteFiles(t.Context(), admin, req); !errors.Is(err, ErrStopped) || slices.ContainsFunc(out, func(f FileOutcome) bool { return f.Status != BuildNotAttempted }) {
		t.Errorf("out of time = %s, %v", fileStatuses(out), err)
	}
	if status, msg := Status(err); status != http.StatusServiceUnavailable || !strings.Contains(msg, "the longest one request may take") {
		t.Errorf("Status = %d %q", status, msg)
	}
}

func TestPromoteFolderBounds(t *testing.T) {
	e := newFilesEnv(t)
	e.put("files", "rc/a", "rc/b", "rc/c")
	req := FilesRequest{From: "files", To: "files2", Path: "rc/"}
	defer func(n, m int) { maxFiles, maxFileFailures = n, m }(maxFiles, maxFileFailures)
	maxFiles = 2
	if out, err := e.svc.PromoteFiles(t.Context(), admin, req); !errors.Is(err, ErrInvalid) || out != nil {
		t.Errorf("too many files = %v, %v", out, err)
	}
	maxFiles, maxFileFailures = 3, 2
	for _, p := range []string{"rc/a", "rc/b", "rc/c"} {
		e.putContent("files2", p, "other")
	}
	if out, err := e.svc.PromoteFiles(t.Context(), admin, req); !errors.Is(err, ErrConflict) || fileStatuses(out) != "rc/a:failed rc/b:failed rc/c:not_attempted" {
		t.Errorf("too many failures = %s, %v", fileStatuses(out), err)
	}
	if n := len(e.auditLines(meta.ActionPromoteRefuse)); n != 3 { // The folder, then two files.
		t.Errorf("%d refusals audited, want 3", n)
	}
}

func TestPromoteFilesRefusals(t *testing.T) {
	e := newFilesEnv(t)
	e.put("files", "rc/a", "rc/secret", "evil")
	e.put("files-frozen", "a")
	e.putContent("files2", "taken", "other")
	reader := func(paths ...string) Caller {
		return Caller{Principal: "ci", Authorize: onlyPaths("files", auth.ActionRead, paths...)}
	}
	for name, tc := range map[string]struct {
		c    Caller
		req  FilesRequest
		is   func(error) bool
		text string
	}{
		"nothing":            {admin, FilesRequest{}, is(ErrInvalid), "from, to, path required"},
		"same repository":    {admin, FilesRequest{From: "files", To: "files", Path: "rc/a", ToPath: "b"}, is(ErrInvalid), "same repository"},
		"the root":           {admin, FilesRequest{From: "files", To: "files2", Path: "/"}, is(ErrInvalid), "root"},
		"folder to a file":   {admin, FilesRequest{From: "files", To: "files2", Path: "rc/", ToPath: "x"}, is(ErrInvalid), "must be one too"},
		"dots":               {admin, FilesRequest{From: "files", To: "files2", Path: "rc/a", ToPath: "../a"}, is(ErrInvalid), "to_path"},
		"a leading slash":    {admin, FilesRequest{From: "files", To: "files2", Path: "/rc/a"}, is(ErrInvalid), "path"},
		"an empty segment":   {admin, FilesRequest{From: "files", To: "files2", Path: "rc//"}, is(ErrInvalid), "path"},
		"an at sign":         {admin, FilesRequest{From: "files", To: "files2", Path: "rc/a", ToPath: "a@b"}, is(ErrInvalid), "to_path"},
		"too long":           {admin, FilesRequest{From: "files", To: "files2", Path: "rc/", ToPath: strings.Repeat("x", 1021) + "/"}, is(ErrInvalid), "longer than"},
		"no source":          {admin, FilesRequest{From: "nowhere", To: "files2", Path: "a"}, is(ErrNotFound), "no repository nowhere"},
		"no source folder":   {admin, FilesRequest{From: "nowhere", To: "files2", Path: "a/"}, is(ErrNotFound), "no repository nowhere"},
		"no target":          {admin, FilesRequest{From: "files", To: "nowhere", Path: "rc/a"}, is(ErrNotFound), "no repository nowhere"},
		"no file":            {admin, FilesRequest{From: "files", To: "files2", Path: "rc"}, is(ErrNotFound), "no file rc"},
		"no folder":          {admin, FilesRequest{From: "files", To: "files2", Path: "none/"}, is(ErrNotFound), "no files below none/"},
		"npm":                {admin, FilesRequest{From: "staging", To: "prod", Path: "a"}, is(ErrInvalid), "by package and version"},
		"npm folder":         {admin, FilesRequest{From: "staging", To: "prod", Path: "a/"}, is(ErrInvalid), "by package and version"},
		"npm target":         {admin, FilesRequest{From: "files", To: "prod", Path: "rc/a"}, is(ErrInvalid), "one format"},
		"a proxy":            {admin, FilesRequest{From: "files-proxy", To: "files2", Path: "a"}, is(ErrInvalid), "hosted repositories only"},
		"into a proxy":       {admin, FilesRequest{From: "files", To: "files-proxy", Path: "rc/a"}, is(ErrInvalid), "only a hosted"},
		"a replica":          {admin, FilesRequest{From: "files", To: "files-replica", Path: "rc/a"}, is(ErrConflict), "replica"},
		"move from frozen":   {admin, FilesRequest{From: "files-frozen", To: "files2", Path: "a", Move: true}, is(ErrConflict), "read-only"},
		"occupied":           {admin, FilesRequest{From: "files", To: "files2", Path: "rc/a", ToPath: "taken"}, is(ErrConflict), "another file at taken"},
		"a rule":             {admin, FilesRequest{From: "files", To: "files-prod", Path: "evil"}, refusedIn("files-prod", "promote-gate"), "evil"},
		"too young":          {admin, FilesRequest{From: "files", To: "files-aged", Path: "rc/a"}, refusedIn("files-aged", "week"), "minimum age"},
		"unreadable file":    {reader("rc/a"), FilesRequest{From: "files", To: "files2", Path: "rc/secret"}, isDenied, "rc/secret"},
		"partly unreadable":  {reader("rc/a"), FilesRequest{From: "files", To: "files2", Path: "rc/"}, isDenied, `"rc/"`},
		"wholly unreadable":  {reader(), FilesRequest{From: "files", To: "files2", Path: "rc/"}, is(ErrNotFound), "no files below rc/"},
		"no delete to move":  {Caller{Principal: "ci", Authorize: onlyPaths("files", auth.ActionDelete)}, FilesRequest{From: "files", To: "files2", Path: "rc/", Move: true}, isDenied, "delete"},
		"no write, no files": {Caller{Principal: "ci", Authorize: func(r string, a auth.Action, p string) error { return auth.DeniedUser("ci", r, a, p) }}, FilesRequest{From: "files", To: "files2", Path: "rc/"}, isDenied, "files"},
	} {
		_, err := e.svc.PromoteFiles(t.Context(), tc.c, tc.req)
		if err == nil || !tc.is(err) || !strings.Contains(err.Error(), tc.text) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && strings.Contains(name, "partly") && strings.Contains(err.Error(), "secret") {
			t.Errorf("%s names a file the caller may not read: %v", name, err)
		}
	}
	if e.held("files") != "evil rc/a rc/secret" || e.held("files2") != "taken" {
		t.Errorf("a refused promotion wrote: files %s, files2 %s", e.held("files"), e.held("files2"))
	}
	if out, err := e.svc.PromoteFiles(t.Context(), admin, FilesRequest{From: "files", To: "files-dry", Path: "evil"}); err != nil || !slices.Equal(out[0].Result.DryRunFindings, []string{"promote-gate"}) {
		t.Errorf("dry run = %+v, %v", out, err)
	}
	// The other endpoint says where files go.
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "files", To: "files2", Package: "rc/a", Version: "1"}); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), FilesPath) {
		t.Errorf("by version: %v", err)
	}
}

// TestPromoteFilesList: a renamed file's promotion is for those who may read
// it under both its paths.
func TestPromoteFilesList(t *testing.T) {
	e := newFilesEnv(t)
	e.put("files", "rc/secret")
	if _, err := e.svc.PromoteFiles(t.Context(), admin, FilesRequest{From: "files", To: "files2", Path: "rc/secret", ToPath: "open"}); err != nil {
		t.Fatal(err)
	}
	for want, c := range map[int]Caller{0: {Authorize: onlyPaths("files", auth.ActionRead, "open")}, 1: {Authorize: onlyPaths("files", auth.ActionRead, "rc/secret")}} {
		if ps, _, err := e.svc.List(t.Context(), c, meta.PromotionFilter{}); err != nil || len(ps) != want {
			t.Errorf("listed %+v, %v, want %d", ps, err, want)
		}
	}
}

// TestPromoteBuildFiles: a build's generic file is promoted to its path while
// it is what the build recorded.
func TestPromoteBuildFiles(t *testing.T) {
	e := newFilesEnv(t)
	e.put("files", "app.tgz")
	lib := e.publish("staging", "a", "1.0.0", npmTarball("a", "1.0.0"))
	item := func(content string) BuildItem {
		return BuildItem{Request: Request{From: "files", To: "files2", Package: "app.tgz"}, File: true,
			Pin: Pin{Files: []meta.PromotedFile{{Path: "app.tgz", Digest: blob.Sum([]byte(content))}}}}
	}
	items := []BuildItem{buildItem("staging", "prod", "a", lib), item("replaced since")}
	if out, err := e.svc.PromoteBuild(t.Context(), admin, items); !errors.Is(err, ErrConflict) || statuses(out) != "not_attempted failed" {
		t.Errorf("another file = %s, %v", statuses(out), err)
	}
	items[1] = item("app.tgz")
	if out, err := e.svc.PromoteBuild(t.Context(), admin, items); err != nil || statuses(out) != "promoted promoted" || e.held("files2") != "app.tgz" {
		t.Errorf("PromoteBuild = %s, %v", statuses(out), err)
	}
	if out, err := e.svc.PromoteBuild(t.Context(), admin, items); err != nil || statuses(out) != "unchanged unchanged" {
		t.Errorf("repeated = %s, %v", statuses(out), err)
	}
}

func TestHTTPPromoteFiles(t *testing.T) {
	e := newHTTPEnv(t)
	files := e.repos["files"]
	files.Config.Name = "staging"
	e.repos["staging"], e.repos["prod"] = files, hostedRepo(t, e.store, "prod", config.FormatGeneric, config.DeployReadOnly, false, promoteGate())
	e.put("staging", "rc/a", "rc/b", "bad/evil", "bad/ok")
	post := func(token, body string) reply {
		return e.do(t, http.MethodPost, FilesPath, token, "application/json", body)
	}
	r := post(tokPromoter, `{"from":"staging","to":"prod","path":"rc/","to_path":"v1/","move":true}`)
	got := r.body["files"].([]any)[0].(map[string]any)
	if r.status != http.StatusOK || r.body["promoted"] != 2.0 || r.body["unchanged"] != 0.0 || r.body["move"] != true ||
		got["path"] != "rc/a" || got["to_path"] != "v1/a" || got["status"] != "promoted" || got["size"] != 4.0 || got["promotion_id"] == nil ||
		got["sha256"] != blob.Sum([]byte("rc/a")).Hex() {
		t.Errorf("move = %d %s", r.status, r.raw)
	}
	r = post(tokPromoter, `{"from":"staging","to":"prod","path":"bad/"}`)
	got = r.body["files"].([]any)[0].(map[string]any)
	if r.status != http.StatusUnprocessableEntity || r.body["code"] != CodeRefused || !strings.HasPrefix(fmt.Sprint(r.body["error"]), "nothing was promoted") ||
		got["status"] != "failed" || got["code"] != CodeRefused || got["rule"] != "promote-gate" || got["stage"] != StagePromote {
		t.Errorf("refused = %d %s", r.status, r.raw)
	}
	for _, tc := range []struct {
		token, body string
		status      int
		code        string
	}{
		{"", `{}`, http.StatusUnauthorized, "unauthenticated"},
		{tokPromoter, `{"from":"staging","to":"prod","package":"a"}`, http.StatusBadRequest, "invalid"},
		{tokPromoter, `{"from":"staging","to":"prod"}`, http.StatusBadRequest, "invalid"},
		{tokPromoter, `{"from":"staging","to":"prod","path":"gone"}`, http.StatusNotFound, "not_found"},
		{tokPromoter, `{"from":"staging","to":"prod","path":"gone/"}`, http.StatusNotFound, "not_found"},
		{tokReader, `{"from":"staging","to":"prod","path":"bad/ok"}`, http.StatusForbidden, "forbidden"},
	} {
		if r := post(tc.token, tc.body); r.status != tc.status || r.body["code"] != tc.code || r.body["error"] == "" {
			t.Errorf("%s = %d %s, want %d %s", tc.body, r.status, r.raw, tc.status, tc.code)
		}
	}
	// The log has both paths.
	r = e.do(t, http.MethodGet, Path+"?package=v1/a", tokPromoter, "", "")
	if r.status != http.StatusOK || !strings.Contains(r.raw, `"version":""`) || !strings.Contains(r.raw, `"source_path":"rc/a"`) {
		t.Errorf("log = %d %s", r.status, r.raw)
	}
	// A store that fails part way is a 500 that says how far it got.
	e.put("staging", "x/a")
	e.store.fail = "file"
	if r = post(tokPromoter, `{"from":"staging","to":"prod","path":"x/a"}`); r.status != http.StatusInternalServerError || strings.Contains(r.raw, errStore.Error()) {
		t.Errorf("store failure = %d %s", r.status, r.raw)
	}
}
