package retention

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // npm and PyPI metadata carry SHA-1; the tests compute it like the formats do.
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/trash"
)

const day = 24 * time.Hour

// clock is a settable clock shared by the store (the database clock) and
// retention (this process's clock).
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// exclusive is a store whose named locks are exclusive, as Postgres's are,
// and can be lost while held (a LockWatcher).
type exclusive struct {
	*testutil.Store
	mu       sync.Mutex
	held     map[string]chan struct{}
	untagged []string
	// fail, when set, makes the named method fail.
	fail map[string]error
	// suffixPrunes counts PruneRetentionArmingSuffix calls.
	suffixPrunes int
	// onFinish, when set, is called before a run's end is recorded.
	onFinish func()
}

func (x *exclusive) TryLock(ctx context.Context, name string) (func(), bool, error) {
	_, unlock, ok, err := x.TryLockWatched(ctx, name)
	return unlock, ok, err
}

func (x *exclusive) TryLockWatched(_ context.Context, name string) (<-chan struct{}, func(), bool, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if err := x.fail["TryLock"]; err != nil {
		return nil, nil, false, err
	}
	if _, held := x.held[name]; held {
		return nil, nil, false, nil
	}
	lost := make(chan struct{})
	x.held[name] = lost
	var once sync.Once
	return lost, func() {
		once.Do(func() {
			x.mu.Lock()
			delete(x.held, name)
			x.mu.Unlock()
		})
	}, true, nil
}

// lose reports the named lock lost, as a dead database session would.
func (x *exclusive) lose(name string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if ch, ok := x.held[name]; ok {
		close(ch)
		delete(x.held, name)
	}
}

func (x *exclusive) failing(method string) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.fail[method]
}

func (x *exclusive) PreRetentionSessions(_ context.Context) ([]string, error) {
	if err := x.failing("PreRetentionSessions"); err != nil {
		return nil, err
	}
	return x.untagged, nil
}

func (x *exclusive) GCClock(ctx context.Context) (time.Time, error) {
	if err := x.failing("GCClock"); err != nil {
		return time.Time{}, err
	}
	return x.Store.GCClock(ctx)
}

func (x *exclusive) AccessTrackingSince(ctx context.Context) (time.Time, error) {
	if err := x.failing("AccessTrackingSince"); err != nil {
		return time.Time{}, err
	}
	return x.Store.AccessTrackingSince(ctx)
}

func (x *exclusive) ArmRetention(ctx context.Context, repo, hash string, now time.Time) (time.Time, error) {
	if err := x.failing("ArmRetention"); err != nil {
		return time.Time{}, err
	}
	return x.Store.ArmRetention(ctx, repo, hash, now)
}

func (x *exclusive) ListHostedNames(ctx context.Context, f meta.HostedNameFilter) ([]string, error) {
	if err := x.failing("ListHostedNames"); err != nil {
		return nil, err
	}
	return x.Store.ListHostedNames(ctx, f)
}

func (x *exclusive) DeleteHostedVersionIf(ctx context.Context, c meta.HostedVersionCond) ([]meta.HostedFile, error) {
	if err := x.failing("DeleteHostedVersionIf"); err != nil {
		return nil, err
	}
	return x.Store.DeleteHostedVersionIf(ctx, c)
}

func (x *exclusive) AddRetentionItems(ctx context.Context, items []meta.RetentionItem) error {
	if err := x.failing("AddRetentionItems"); err != nil {
		return err
	}
	return x.Store.AddRetentionItems(ctx, items)
}

func (x *exclusive) StartRetentionRun(ctx context.Context, r meta.RetentionRun) (int64, error) {
	if err := x.failing("StartRetentionRun"); err != nil {
		return 0, err
	}
	return x.Store.StartRetentionRun(ctx, r)
}

func (x *exclusive) FinishRetentionRun(ctx context.Context, r meta.RetentionRun) error {
	if err := x.failing("FinishRetentionRun"); err != nil {
		return err
	}
	if x.onFinish != nil {
		x.onFinish()
	}
	return x.Store.FinishRetentionRun(ctx, r)
}

func (x *exclusive) SweepOrphanAccess(ctx context.Context, repo, kind string, before time.Time, limit int) (int64, error) {
	if err := x.failing("SweepOrphanAccess"); err != nil {
		return 0, err
	}
	return x.Store.SweepOrphanAccess(ctx, repo, kind, before, limit)
}

func (x *exclusive) SweepOrphanFacts(ctx context.Context, before time.Time) (int64, error) {
	if err := x.failing("SweepOrphanFacts"); err != nil {
		return 0, err
	}
	return x.Store.SweepOrphanFacts(ctx, before)
}

func (x *exclusive) PurgeRetentionHistory(ctx context.Context, before time.Time) error {
	if err := x.failing("PurgeRetentionHistory"); err != nil {
		return err
	}
	return x.Store.PurgeRetentionHistory(ctx, before)
}

func (x *exclusive) RetentionHostedFiles(ctx context.Context, repo, after string, limit int) ([]meta.RetentionHostedFile, error) {
	if err := x.failing("RetentionHostedFiles"); err != nil {
		return nil, err
	}
	return x.Store.RetentionHostedFiles(ctx, repo, after, limit)
}

func (x *exclusive) ListPackages(ctx context.Context, f meta.PackageFilter) ([]string, error) {
	if err := x.failing("ListPackages"); err != nil {
		return nil, err
	}
	return x.Store.ListPackages(ctx, f)
}

func (x *exclusive) ListOCINames(ctx context.Context, repo, after string, limit int) ([]string, error) {
	if err := x.failing("ListOCINames"); err != nil {
		return nil, err
	}
	return x.Store.ListOCINames(ctx, repo, after, limit)
}

func (x *exclusive) RetentionOCIImage(ctx context.Context, repo, name string) (meta.RetentionOCIImage, error) {
	if err := x.failing("RetentionOCIImage"); err != nil {
		return meta.RetentionOCIImage{}, err
	}
	return x.Store.RetentionOCIImage(ctx, repo, name)
}

func (x *exclusive) RetentionHostedVersions(ctx context.Context, repo, name string) ([]meta.RetentionVersion, error) {
	if err := x.failing("RetentionHostedVersions"); err != nil {
		return nil, err
	}
	return x.Store.RetentionHostedVersions(ctx, repo, name)
}

func (x *exclusive) RetentionCachedVersions(ctx context.Context, repo, name string) ([]meta.RetentionCached, error) {
	if err := x.failing("RetentionCachedVersions"); err != nil {
		return nil, err
	}
	return x.Store.RetentionCachedVersions(ctx, repo, name)
}

func (x *exclusive) PruneRetentionArmingSuffix(ctx context.Context, suffix string, keep []string) error {
	x.mu.Lock()
	x.suffixPrunes++
	x.mu.Unlock()
	if err := x.failing("PruneRetentionArmingSuffix"); err != nil {
		return err
	}
	return x.Store.PruneRetentionArmingSuffix(ctx, suffix, keep)
}

func (x *exclusive) setFail(method string, err error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.fail == nil {
		x.fail = map[string]error{}
	}
	x.fail[method] = err
}

// env is a Retention over the in-memory store, at a clock far enough
// ahead that content can be published days and months in the past, with
// access tracking begun a year before it.
type env struct {
	t     *testing.T
	clk   *clock
	store *testutil.Store
	x     *exclusive
	cfg   config.Retention
	repos []config.Repository
	reg   *metrics.Registry
	audit *testutil.SyncBuffer
	rec   *audit.Recorder
	r     *Retention
	// blobs holds the content of the POMs deployFiles stored.
	blobs *pomBlobs
	// trash, when a test sets it before build, is the trash can.
	trash *trash.Service
}

// pomBlobs is the blob store a plan reads POMs from: content by digest.
type pomBlobs struct {
	mu sync.Mutex
	m  map[blob.Digest]string
	// reads counts Get calls.
	reads int
}

func (b *pomBlobs) put(content string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.m[blob.Sum([]byte(content))] = content
}

func (b *pomBlobs) Get(_ context.Context, d blob.Digest) (io.ReadCloser, blob.Info, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reads++
	c, ok := b.m[d]
	if !ok {
		return nil, blob.Info{}, blob.ErrNotFound
	}
	return io.NopCloser(strings.NewReader(c)), blob.Info{Digest: d, Size: int64(len(c))}, nil
}

func newEnv(t *testing.T, repos ...config.Repository) *env {
	t.Helper()
	e := &env{t: t, clk: &clock{t: time.Now().Add(400 * day).UTC().Truncate(time.Microsecond)}, store: testutil.NewStore(),
		cfg: config.DefaultRetention(), repos: repos, reg: metrics.NewRegistry(), audit: &testutil.SyncBuffer{},
		blobs: &pomBlobs{m: map[blob.Digest]string{}}}
	e.cfg.ArmAfter = e.cfg.Interval
	e.store.SetGCClock(e.clk.Now)
	e.store.SetAccessTrackingSince(e.clk.Now().Add(-365 * day))
	e.x = &exclusive{Store: e.store, held: map[string]chan struct{}{}}
	var err error
	if e.rec, err = audit.New(audit.Options{Output: e.audit}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.rec.Close(context.Background()) })
	e.build()
	return e
}

// build (re)creates the Retention from e.cfg and e.repos.
func (e *env) build() {
	e.t.Helper()
	e.reg = metrics.NewRegistry()
	r, err := New(Options{Config: e.cfg, Store: e.x, Blobs: e.blobs, Repositories: func() []config.Repository { return e.repos },
		Latest: pickLatest, Audit: e.rec, Trash: e.trash, Metrics: NewMetrics(e.reg), Now: e.clk.Now})
	if err != nil {
		e.t.Fatal(err)
	}
	e.r = r
}

// pickLatest stands in for npm.PickLatest: the greatest version string.
func pickLatest(vs []string) string {
	best := ""
	for _, v := range vs {
		if v > best {
			best = v
		}
	}
	return best
}

func hostedRepo(name, format string, b *config.RepositoryRetention) config.Repository {
	return config.Repository{Name: name, Format: format, Type: config.TypeHosted, Retention: b}
}

func proxyRepo(name, format string, b *config.RepositoryRetention) config.Repository {
	return config.Repository{Name: name, Format: format, Type: config.TypeProxy, Retention: b}
}

func fileOf(path, content string) meta.HostedFile {
	s1 := sha1.Sum([]byte(content)) //nolint:gosec // See the import.
	return meta.HostedFile{Path: path, Digest: blob.Sum([]byte(content)), Size: int64(len(content)), ContentType: "application/octet-stream", SHA1: s1[:]}
}

// publish publishes version of name in repo age ago with the dist-tags
// named.
func (e *env) publish(repo, name, version string, age time.Duration, tags ...string) {
	e.t.Helper()
	files := []meta.HostedFile{fileOf(name+"/-/"+name+"-"+version+".tgz", repo+"/"+name+"@"+version)}
	testutil.PinFiles(e.t, e.store, files)
	dt := map[string]string{}
	for _, tag := range tags {
		dt[tag] = version
	}
	_, err := e.store.PutHosted(e.t.Context(), meta.HostedPublish{Repo: repo, Name: name, Version: &meta.HostedVersion{Version: version},
		Files: files, DistTags: dt, Claim: true, Redeploy: true, Actor: "ci", Time: e.clk.Now().Add(-age)})
	if err != nil {
		e.t.Fatalf("publish %s %s@%s: %v", repo, name, version, err)
	}
}

// putFile stores a generic file at path age ago.
func (e *env) putFile(repo, path string, age time.Duration) { //nolint:unparam // Named like the store calls it wraps; tests vary it when they need to.
	e.t.Helper()
	files := []meta.HostedFile{fileOf(path, repo+"/"+path+age.String())}
	testutil.PinFiles(e.t, e.store, files)
	_, err := e.store.PutHosted(e.t.Context(), meta.HostedPublish{Repo: repo, Name: path, Files: files, Redeploy: true, Actor: "ci",
		Time: e.clk.Now().Add(-age)})
	if err != nil {
		e.t.Fatal(err)
	}
}

// promote promotes version of name from from to to age ago.
func (e *env) promote(from, to, name, version string, age time.Duration) { //nolint:unparam // Named like the store calls it wraps; tests vary it when they need to.
	e.t.Helper()
	ctx := e.t.Context()
	files, err := e.store.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: from, Name: name})
	if err != nil {
		e.t.Fatal(err)
	}
	var expect []meta.HostedFile
	for _, f := range files {
		if f.Version == version {
			expect = append(expect, f)
		}
	}
	v, err := e.store.GetHostedVersion(ctx, from, name, version)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.store.PromoteHosted(ctx, meta.HostedPromotion{From: from, To: to, Name: name, Version: version, Expect: expect,
		ExpectVersion: v, Claim: true, Actor: "promoter", Time: e.clk.Now().Add(-age)}); err != nil {
		e.t.Fatal(err)
	}
}

// cache stores a proxy's cached artifact age ago.
func (e *env) cache(repo, eco, name, version, file string, age time.Duration) {
	e.t.Helper()
	d := blob.Sum([]byte(repo + name + version + file))
	err := e.store.PutArtifact(e.t.Context(), meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: repo,
		Coordinates: coord.Coordinates{Ecosystem: eco, Name: name, Version: version}, Filename: file},
		Digest: d, Size: 7, UpstreamURL: "https://up.example/" + file, CreatedAt: e.clk.Now().Add(-age), Pin: testutil.PinBlob(e.t, e.store, d)})
	if err != nil {
		e.t.Fatal(err)
	}
}

// touch records a download of a unit age ago.
func (e *env) touch(repo, name, version string, age time.Duration) {
	e.t.Helper()
	if _, err := e.store.TouchAccess(e.t.Context(), []meta.AccessTouch{{Repo: repo, Name: name, Version: version, At: e.clk.Now().Add(-age)}}, time.Minute); err != nil {
		e.t.Fatal(err)
	}
}

// link links blob content under image name age ago and returns its digest.
func (e *env) link(repo, name, content string, age time.Duration) blob.Digest { //nolint:unparam // Named like the store calls it wraps; tests vary it when they need to.
	e.t.Helper()
	d := blob.Sum([]byte(content))
	err := e.store.LinkOCIBlob(e.t.Context(), meta.OCIBlobLink{Repo: repo, Name: name, Digest: d, CreatedAt: e.clk.Now().Add(-age),
		CreatedBy: "ci", Pin: testutil.PinBlob(e.t, e.store, d)})
	if err != nil {
		e.t.Fatal(err)
	}
	return d
}

// push stores a manifest of content under image name age ago, tagged tag
// (when set), with subject and refs.
func (e *env) push(repo, name, content, tag string, age time.Duration, subject blob.Digest, refs ...meta.OCIRef) blob.Digest { //nolint:unparam // Named like the store calls it wraps; tests vary it when they need to.
	e.t.Helper()
	d := blob.Sum([]byte(content))
	_, err := e.store.PutOCIManifest(e.t.Context(), meta.OCIManifestPut{Manifest: meta.OCIManifest{Repo: repo, Name: name, Digest: d,
		MediaType: "application/vnd.oci.image.manifest.v1+json", Subject: subject, Size: int64(len(content))},
		Refs: refs, Tag: tag, MoveTag: true, Actor: "ci", Time: e.clk.Now().Add(-age), Pin: testutil.PinBlob(e.t, e.store, d)})
	if err != nil {
		e.t.Fatalf("push %s: %v", content, err)
	}
	return d
}

func (e *env) run(mode string, force bool) (meta.RetentionRun, error) {
	e.t.Helper()
	return e.r.Do(e.t.Context(), Request{Mode: mode, Force: force, Trigger: TriggerCLI, Principal: "alice"})
}

func (e *env) mustRun(mode string, force bool) meta.RetentionRun {
	e.t.Helper()
	rep, err := e.run(mode, force)
	if err != nil {
		e.t.Fatalf("%s run: %v", mode, err)
	}
	return rep
}

// apply runs in delete mode with force, so arming and the brake do not
// get in the way of a test of the criteria.
func (e *env) apply() meta.RetentionRun {
	e.t.Helper()
	return e.mustRun(meta.RetentionModeDelete, true)
}

func (e *env) versions(repo, name string) []string {
	e.t.Helper()
	vs, err := e.store.ListHostedVersions(e.t.Context(), repo, name)
	if err != nil {
		e.t.Fatal(err)
	}
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.Version
	}
	return out
}

func (e *env) items(runID int64, action string) []meta.RetentionItem {
	e.t.Helper()
	page, err := e.store.ListRetentionItems(e.t.Context(), meta.RetentionItemFilter{RunID: runID, Action: action, Limit: 10000})
	if err != nil {
		e.t.Fatal(err)
	}
	return page.Items
}

// auditEvents returns the audit lines with action.
func (e *env) auditEvents(action string) []map[string]any {
	e.t.Helper()
	if err := e.rec.Flush(e.t.Context()); err != nil {
		e.t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(e.audit.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			e.t.Fatalf("audit line %q: %v", line, err)
		}
		if m["action"] == action {
			out = append(out, m)
		}
	}
	return out
}

func (e *env) metrics() string {
	var b bytes.Buffer
	e.reg.WriteTo(&b)
	return b.String()
}

func summary(t *testing.T, rep meta.RetentionRun, repo string) meta.RetentionRepoSummary {
	t.Helper()
	for _, s := range rep.Summary.Repos {
		if s.Repo == repo {
			return s
		}
	}
	t.Fatalf("no summary for %s in %+v", repo, rep.Summary)
	return meta.RetentionRepoSummary{}
}
