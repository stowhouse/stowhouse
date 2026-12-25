package trash_test

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // Hosted files carry a SHA-1 beside the digest.
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/trash"
)

const day = 24 * time.Hour

type recorded struct {
	req audit.Request
	act audit.Activity
}

// auditLog collects the events the service records.
type auditLog struct {
	mu sync.Mutex
	ev []recorded
}

func (a *auditLog) Activity(_ context.Context, req audit.Request, act audit.Activity) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ev = append(a.ev, recorded{req, act})
	return nil
}

func (a *auditLog) of(action string) []recorded {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []recorded
	for _, e := range a.ev {
		if e.act.Action == action {
			out = append(out, e)
		}
	}
	return out
}

type env struct {
	t     *testing.T
	store *testutil.Store
	now   time.Time
	repos map[string]config.Repository
	log   *auditLog
	reg   *metrics.Registry
	svc   *trash.Service
	// restored are the packages the service asked to index again.
	restored []string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	off := false
	e := &env{t: t, store: testutil.NewStore(), now: time.Now().UTC().Truncate(time.Microsecond), log: &auditLog{}, reg: metrics.NewRegistry(),
		repos: map[string]config.Repository{
			"npm":    {Name: "npm", Format: config.FormatNPM, Type: config.TypeHosted},
			"files":  {Name: "files", Format: config.FormatGeneric, Type: config.TypeHosted, Trash: &config.RepositoryTrash{Retention: config.Duration(day)}},
			"final":  {Name: "final", Format: config.FormatGeneric, Type: config.TypeHosted, Trash: &config.RepositoryTrash{Enabled: &off}},
			"mirror": {Name: "mirror", Format: config.FormatNPM, Type: config.TypeHosted, Replication: &config.Replication{}},
			"images": {Name: "images", Format: config.FormatOCI, Type: config.TypeHosted},
			"proxy":  {Name: "proxy", Format: config.FormatNPM, Type: config.TypeProxy},
		}}
	cfg := &config.Config{Trash: config.Trash{Enabled: true, Retention: config.Duration(7 * day), PurgeInterval: config.Duration(time.Hour)}}
	var err error
	e.svc, err = trash.New(trash.Options{Config: cfg, Store: e.store, Audit: e.log, Metrics: e.reg, Now: func() time.Time { return e.now },
		Repository: func(name string) (config.Repository, bool) { r, ok := e.repos[name]; return r, ok },
		Restored: func(_ context.Context, repo config.Repository, name string) {
			e.restored = append(e.restored, repo.Name+"/"+name)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func file(path, content string) meta.HostedFile {
	sum := sha1.Sum([]byte(content)) //nolint:gosec // See the import.
	return meta.HostedFile{Path: path, Digest: blob.Sum([]byte(content)), Size: int64(len(content)), SHA1: sum[:], ContentType: "application/octet-stream"}
}

func (e *env) publish(repo, name, version string) {
	e.t.Helper()
	p := meta.HostedPublish{Repo: repo, Name: name, Actor: "ci", Time: e.now.Add(-30 * day)}
	if version == "" {
		p.Files = []meta.HostedFile{file(name, repo+name)}
	} else {
		p.Version = &meta.HostedVersion{Version: version}
		p.Files = []meta.HostedFile{file(name+"/-/"+name+"-"+version+".tgz", repo+name+version)}
	}
	testutil.PinFiles(e.t, e.store, p.Files)
	if _, err := e.store.PutHosted(e.t.Context(), p); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) entries(repo string) []meta.TrashEntry {
	e.t.Helper()
	es, err := e.store.ListTrash(e.t.Context(), meta.TrashFilter{Repo: repo})
	if err != nil {
		e.t.Fatal(err)
	}
	return es
}

func (e *env) metrics() string {
	var b bytes.Buffer
	e.reg.WriteTo(&b)
	return b.String()
}

// TestEnabled: the installation's block, a repository's override, and the
// repositories the trash never covers.
func TestEnabled(t *testing.T) {
	e := newEnv(t)
	for repo, want := range map[string]time.Duration{"npm": 7 * day, "files": day, "final": 0, "mirror": 0, "images": 0, "proxy": 0, "missing": 0} {
		if keep, on := e.svc.Enabled(repo); keep != want || on != (want > 0) {
			t.Errorf("%s: Enabled = %s, %v; want %s", repo, keep, on, want)
		}
		ctx := e.svc.Context(t.Context(), repo, "ada", meta.TrashCauseAdmin)
		if _, on, err := meta.TrashFrom(ctx); err != nil || on != (want > 0) {
			t.Errorf("%s: the delete's context carries an intent: %v, %v", repo, on, err)
		}
	}
	var none *trash.Service
	if ctx := none.Context(t.Context(), "npm", "ada", meta.TrashCauseAdmin); ctx != t.Context() {
		t.Error("a nil Service changed the context")
	}
}

// TestHostedStore: a handler's delete through the wrapped store goes to
// the trash as the request's principal; a repository the trash does not
// cover gets the store itself.
func TestHostedStore(t *testing.T) {
	e := newEnv(t)
	for _, name := range []string{"mirror", "images", "proxy"} {
		if h := e.svc.Hosted(e.store, e.repos[name]); h != meta.Hosted(e.store) {
			t.Errorf("%s: the store is wrapped", name)
		}
	}
	// A repository with the trash off for itself is asked at each delete,
	// and deletes for good.
	e.publish("final", "x.txt", "")
	if _, err := e.svc.Hosted(e.store, e.repos["final"]).DeleteHostedFile(t.Context(), "final", "x.txt"); err != nil || len(e.entries("final")) != 0 {
		t.Fatalf("delete with the trash off: %v, %d entries", err, len(e.entries("final")))
	}
	e.publish("npm", "widget", "1.0.0")
	e.publish("npm", "widget", "2.0.0")
	e.publish("npm", "gone", "1.0.0")
	e.publish("files", "a.txt", "")
	ctx := auth.WithPrincipal(t.Context(), "robot-ci")
	npm, files := e.svc.Hosted(e.store, e.repos["npm"]), e.svc.Hosted(e.store, e.repos["files"])
	if _, err := npm.DeleteHostedVersion(ctx, "npm", "widget", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := npm.DeleteHostedPackage(ctx, "npm", "gone"); err != nil {
		t.Fatal(err)
	}
	if _, err := files.DeleteHostedFile(ctx, "files", "a.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := npm.DeleteHostedVersion(ctx, "npm", "widget", "9.9.9"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("deleting a missing version = %v", err)
	}
	got := append(e.entries("npm"), e.entries("files")...)
	if len(got) != 3 {
		t.Fatalf("trash = %+v", got)
	}
	for _, en := range got {
		want := 7 * day
		if en.Repo == "files" {
			want = day
		}
		if en.DeletedBy != "robot-ci" || en.Cause != meta.TrashCauseClient || !en.ExpiresAt.Equal(e.now.Add(want)) {
			t.Errorf("entry = %+v", en)
		}
	}
	moved := e.log.of(meta.ActionTrashMove)
	if len(moved) != 3 || moved[0].req.Principal != "robot-ci" || moved[0].req.Repo != "npm" || moved[0].act.Coordinates.Ecosystem != config.FormatNPM {
		t.Errorf("trash_move events = %+v", moved)
	}
	if m := e.metrics(); !strings.Contains(m, `stowhouse_trash_moved_total{cause="client"} 3`) {
		t.Errorf("metrics:\n%s", m)
	}
	// The other version was not touched.
	if _, err := e.store.GetHostedVersion(t.Context(), "npm", "widget", "2.0.0"); err != nil {
		t.Errorf("widget 2.0.0: %v", err)
	}
}

// TestRestorePurgeEmpty walks an entry through each end it can have.
func TestRestorePurgeEmpty(t *testing.T) {
	e := newEnv(t)
	for _, v := range []string{"1.0.0", "2.0.0", "3.0.0", "4.0.0"} {
		e.publish("npm", "widget", v)
		if _, err := e.store.DeleteHostedVersion(e.svc.Context(t.Context(), "npm", "ada", meta.TrashCauseAdmin), "npm", "widget", v); err != nil {
			t.Fatal(err)
		}
	}
	es := e.entries("npm") // Newest first: 4, 3, 2, 1.
	if len(es) != 4 {
		t.Fatalf("trash = %+v", es)
	}
	id := func(version string) int64 {
		for _, en := range es {
			if en.Version == version {
				return en.ID
			}
		}
		t.Fatalf("no entry of %s", version)
		return 0
	}

	// Through another repository an entry does not exist.
	if _, err := e.svc.Get(t.Context(), "files", id("1.0.0")); !errors.Is(err, trash.ErrNotFound) {
		t.Errorf("get through another repository = %v", err)
	}
	if _, err := e.svc.Restore(t.Context(), "bob", "files", id("1.0.0")); !errors.Is(err, trash.ErrNotFound) {
		t.Errorf("restore through another repository = %v", err)
	}
	if _, err := e.svc.Purge(t.Context(), "bob", "files", id("1.0.0")); !errors.Is(err, trash.ErrNotFound) {
		t.Errorf("purge through another repository = %v", err)
	}
	for _, repo := range []string{"missing", "proxy", "mirror", "images"} {
		if _, err := e.svc.Restore(t.Context(), "bob", repo, id("1.0.0")); !errors.Is(err, trash.ErrRepository) {
			t.Errorf("restore into %s = %v", repo, err)
		}
	}
	if len(e.entries("npm")) != 4 || len(e.log.of(meta.ActionTrashRestore))+len(e.log.of(meta.ActionTrashPurge)) != 0 {
		t.Fatal("a refused operation changed the trash or was audited as done")
	}

	// Restore: back, audited as the restorer, indexed again.
	res, err := e.svc.Restore(t.Context(), "bob", "npm", id("1.0.0"))
	if err != nil || res.Entry.Version != "1.0.0" {
		t.Fatalf("restore = %+v, %v", res, err)
	}
	if v, err := e.store.GetHostedVersion(t.Context(), "npm", "widget", "1.0.0"); err != nil || v.CreatedBy != "ci" {
		t.Errorf("the restored version = %+v, %v; want it as it was published", v, err)
	}
	if ev := e.log.of(meta.ActionTrashRestore); len(ev) != 1 || ev[0].req.Principal != "bob" || ev[0].act.Coordinates.Version != "1.0.0" {
		t.Errorf("trash_restore events = %+v", ev)
	}
	if len(e.restored) != 1 || e.restored[0] != "npm/widget" {
		t.Errorf("indexed again: %v", e.restored)
	}

	// A version published again is in the way of its entry.
	e.publish("npm", "widget", "2.0.0")
	if _, err := e.svc.Restore(t.Context(), "bob", "npm", id("2.0.0")); !errors.Is(err, trash.ErrConflict) {
		t.Errorf("restore over a republished version = %v", err)
	}

	// Purge one, empty the rest.
	if en, err := e.svc.Purge(t.Context(), "bob", "npm", id("2.0.0")); err != nil || en.Version != "2.0.0" {
		t.Fatalf("purge = %+v, %v", en, err)
	}
	if n, size, err := e.svc.Empty(t.Context(), "bob", "npm"); err != nil || n != 2 || size == 0 {
		t.Fatalf("empty = %d, %d, %v", n, size, err)
	}
	if _, _, err := e.svc.Empty(t.Context(), "bob", ""); !errors.Is(err, meta.ErrInvalid) {
		t.Errorf("empty without a repository = %v", err)
	}
	if len(e.entries("")) != 0 {
		t.Errorf("trash after the empty: %+v", e.entries(""))
	}
	purged := e.log.of(meta.ActionTrashPurge)
	if len(purged) != 3 || purged[0].req.Principal != "bob" {
		t.Errorf("trash_purge events = %+v", purged)
	}
	m := e.metrics()
	for _, want := range []string{`stowhouse_trash_restored_total 1`, `stowhouse_trash_purged_total{reason="manual"} 1`,
		`stowhouse_trash_purged_total{reason="emptied"} 2`, `stowhouse_trash_purged_total{reason="expired"} 0`} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics lack %s:\n%s", want, m)
		}
	}
	if strings.Contains(m, `stowhouse_trash_entries{repo="npm"}`) {
		t.Errorf("an empty trash still has a gauge:\n%s", m)
	}
}

// TestPurgeOnce: the job purges what has expired and nothing else, as the
// system, and entries outlive their repository's setting and the
// repository itself.
func TestPurgeOnce(t *testing.T) {
	e := newEnv(t)
	e.publish("npm", "widget", "1.0.0")
	e.publish("files", "a.txt", "")
	if _, err := e.store.DeleteHostedVersion(e.svc.Context(t.Context(), "npm", "ada", meta.TrashCauseAdmin), "npm", "widget", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.DeleteHostedFile(e.svc.Context(t.Context(), "files", "ada", meta.TrashCauseAdmin), "files", "a.txt"); err != nil {
		t.Fatal(err)
	}
	if n, ran, err := e.svc.PurgeOnce(t.Context()); err != nil || !ran || n != 0 {
		t.Fatalf("purge before anything expired = %d, %v, %v", n, ran, err)
	}
	if m := e.metrics(); !strings.Contains(m, `stowhouse_trash_entries{repo="npm"} 1`) || !strings.Contains(m, `stowhouse_trash_bytes{repo="files"} 10`) {
		t.Errorf("metrics:\n%s", m)
	}
	// The repository is deleted and the trash turned off: its entry still
	// expires. One day on, files' entry (retention 1d) is due and npm's
	// (7d) is not.
	delete(e.repos, "files")
	e.now = e.now.Add(day + time.Second)
	if n, ran, err := e.svc.PurgeOnce(t.Context()); err != nil || !ran || n != 1 {
		t.Fatalf("purge after a day = %d, %v, %v", n, ran, err)
	}
	if len(e.entries("files")) != 0 || len(e.entries("npm")) != 1 {
		t.Fatalf("after a day: files %d, npm %d", len(e.entries("files")), len(e.entries("npm")))
	}
	ev := e.log.of(meta.ActionTrashPurge)
	if len(ev) != 1 || ev[0].req.Principal != meta.AuditPrincipalSystem || ev[0].act.Coordinates.Ecosystem != meta.AuditEcosystemTrash {
		t.Errorf("trash_purge events = %+v", ev)
	}
	e.now = e.now.Add(7 * day)
	if n, _, err := e.svc.PurgeOnce(t.Context()); err != nil || n != 1 {
		t.Fatalf("purge after a week = %d, %v", n, err)
	}
	if m := e.metrics(); !strings.Contains(m, `stowhouse_trash_purged_total{reason="expired"} 2`) {
		t.Errorf("metrics:\n%s", m)
	}
}
