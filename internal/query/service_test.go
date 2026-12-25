package query

import (
	"context"
	"crypto/sha1" //nolint:gosec // The digest hosted files carry.
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

var t0 = time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)

// world is a store with hosted repositories and a proxy, and a service
// over it.
type world struct {
	t     *testing.T
	store *testutil.Store
	svc   *Service
	// changes are the calls of the Changer.
	mu      sync.Mutex
	changes []string
}

func (w *world) ChangeHostedProperties(ctx context.Context, by audit.Request, name, version string, c meta.PropertyChange) (meta.Properties, error) {
	if name == "broken" {
		return nil, errors.New("the database is away")
	}
	res, err := w.store.ChangeHostedProperties(ctx, by.Repo, name, version, c)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.changes = append(w.changes, fmt.Sprintf("%s %s %s by %s from %s", by.Repo, name, version, by.Principal, by.ClientIP))
	return res.Properties, err
}

func (w *world) publish(repo, name, version, path, content string, at time.Time) {
	w.t.Helper()
	sum := sha1.Sum([]byte(content)) //nolint:gosec // See the import.
	files := []meta.HostedFile{{Path: path, Digest: blob.Sum([]byte(content)), Size: int64(len(content)), SHA1: sum[:], ContentType: "application/octet-stream"}}
	testutil.PinFiles(w.t, w.store, files)
	p := meta.HostedPublish{Repo: repo, Name: name, Files: files, Claim: true, Actor: "ci", Time: at}
	if version != "" {
		p.Version = &meta.HostedVersion{Version: version, Metadata: []byte(`{}`)}
	}
	if _, err := w.store.PutHosted(w.t.Context(), p); err != nil {
		w.t.Fatal(err)
	}
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, store: testutil.NewStore()}
	h := config.DefaultHosted()
	repos := []config.Repository{
		{Name: "libs", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h},
		{Name: "apps", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h},
		{Name: "files", Format: config.FormatGeneric, Type: config.TypeHosted, Hosted: &h},
		{Name: "images", Format: config.FormatOCI, Type: config.TypeHosted, Hosted: &h},
		{Name: "up", Format: config.FormatNPM, Type: config.TypeProxy},
		{Name: "all", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"libs", "up"}}},
	}
	w.svc = New(Options{Store: w.store, Changer: w, Repositories: func() []config.Repository { return repos }, Now: func() time.Time { return now }, MaxConcurrent: 2})
	for i, v := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		w.publish("libs", "@acme/core", v, "@acme/core/-/core-"+v+".tgz", "core"+v, t0.Add(time.Duration(i)*time.Hour))
		w.publish("libs", "@acme/secret", v, "@acme/secret/-/secret-"+v+".tgz", "secret"+v, t0.Add(time.Duration(i)*time.Hour))
	}
	w.publish("libs", "lodash", "4.0.0", "lodash/-/lodash-4.0.0.tgz", "lodash", t0)
	w.publish("apps", "shop", "9.0.0", "shop/-/shop-9.0.0.tgz", "shop", t0)
	w.publish("files", "team/a.zip", "", "team/a.zip", "a", t0)
	w.publish("files", "other/b.zip", "", "other/b.zip", "b", t0)
	if err := w.store.PutArtifact(t.Context(), meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "up", Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "left-pad", Version: "1.0.0"}, Filename: "left-pad-1.0.0.tgz"},
		Digest: blob.Sum([]byte("pad")), Pin: testutil.PinBlob(t, w.store, blob.Sum([]byte("pad"))), Size: 3, UpstreamURL: "https://up.example/left-pad-1.0.0.tgz", CreatedAt: t0}); err != nil {
		t.Fatal(err)
	}
	return w
}

// caller is a caller with read on the repositories of grants: each either
// whole ("libs") or limited to the names a pattern matches ("libs:@acme/*"),
// with "!" before a pattern for all but those. write names repositories it
// may also write.
func caller(write []string, grants ...string) Caller {
	type grant struct {
		pattern string
		exclude bool
	}
	by := map[string][]grant{}
	for _, g := range grants {
		repo, pattern, _ := strings.Cut(g, ":")
		exclude := strings.HasPrefix(pattern, "!")
		by[repo] = append(by[repo], grant{strings.TrimPrefix(pattern, "!"), exclude})
	}
	whole := func(repo string) bool {
		return slices.ContainsFunc(by[repo], func(g grant) bool { return g.pattern == "" })
	}
	return Caller{Principal: "alice", ClientIP: "192.0.2.7", Whole: whole,
		Authorize: func(repo string, action auth.Action, path string) error {
			gs, ok := by[repo]
			allowed := ok && (path == "" && action == auth.ActionRead || slices.ContainsFunc(gs, func(g grant) bool {
				return g.pattern == "" || path != "" && config.MatchPathPattern(g.pattern, path) != g.exclude
			}))
			if !allowed || action == auth.ActionWrite && !slices.Contains(write, repo) || action != auth.ActionRead && action != auth.ActionWrite {
				return auth.ErrForbidden
			}
			return nil
		}}
}

func lines(res Result) []string {
	out := []string{}
	for _, r := range res.Rows {
		out = append(out, fmt.Sprint(r["repository"], "/", r["path"]))
	}
	return out
}

func (w *world) run(c Caller, r Request) []string {
	w.t.Helper()
	res, err := w.svc.Run(w.t.Context(), c, r)
	if err != nil {
		w.t.Fatalf("%+v: %v", r, err)
	}
	return lines(res)
}

// TestRunAuthorizes: a caller finds what it may read and nothing else,
// whatever it asks.
func TestRunAuthorizes(t *testing.T) {
	w := newWorld(t)
	everything := w.run(caller(nil, "libs", "apps", "files", "up", "images", "all"), Request{})
	slices.Sort(everything)
	if len(everything) != 11 {
		t.Fatalf("everything = %v", everything)
	}
	only := func(prefixes ...string) []string {
		var out []string
		for _, l := range everything {
			if slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(l, p) }) {
				out = append(out, l)
			}
		}
		return out
	}
	// Conditions that would find the rows of other repositories and paths,
	// were they not left out first.
	hostile := []string{"", `repository = apps or repository = libs or repository = files or repository = up`, `not repository = nowhere`,
		`package ~ "*"`, `size >= 0`, `not package = x`, `repository in (apps, libs, files, up)`, `path ~ "*secret*" or size >= 0`,
		`not build(name exists)`, `not used_by(name exists)`, `published older than 1m`, `not properties.x exists`}
	for _, tc := range []struct {
		name   string
		c      Caller
		want   []string
		hidden string
	}{
		{"one repository", caller(nil, "apps"), only("apps/"), "libs/"},
		{"a proxy", caller(nil, "up"), only("up/"), "libs/"},
		{"nothing", caller(nil), nil, "/"},
		{"a group alone finds nothing of its members", caller(nil, "all"), nil, "/"},
		{"paths", caller(nil, "libs:@acme/core", "files:team/**"), only("libs/@acme/core/", "files/team/"), "secret"},
		{"a pattern", caller(nil, "libs:@acme/*"), only("libs/@acme/"), "lodash"},
		{"all but excluded paths", caller(nil, "libs:!@acme/secret"), only("libs/@acme/core/", "libs/lodash"), "secret"},
		{"one whole, one in part", caller(nil, "apps", "libs:lodash"), only("apps/", "libs/lodash"), "@acme"},
	} {
		for _, where := range hostile {
			for _, sort := range []string{"", "-size", "published", "-path"} {
				got := w.run(tc.c, Request{Where: where, Sort: sort, Select: []string{"repository", "path", "properties", "builds"}})
				slices.Sort(got)
				if !slices.Equal(got, tc.want) && (len(got) > 0 || len(tc.want) > 0) {
					t.Errorf("%s, where %q by %q:\n got %v\nwant %v", tc.name, where, sort, got, tc.want)
				}
				if slices.ContainsFunc(got, func(l string) bool { return strings.Contains(l, tc.hidden) }) {
					t.Fatalf("%s, where %q: found what is hidden: %v", tc.name, where, got)
				}
			}
		}
	}
}

// TestRunCountsOnlyWhatIsShown: a page is full of what the caller may read,
// and its cursor is that of the last row shown.
func TestRunCountsOnlyWhatIsShown(t *testing.T) {
	w := newWorld(t)
	for i := range 40 {
		w.publish("libs", fmt.Sprintf("@acme/secret-%02d", i), "1.0.0", fmt.Sprintf("@acme/secret-%02d/-/x.tgz", i), "s", t0)
	}
	c := caller(nil, "libs:!@acme/secret*")
	var got []string
	req := Request{Limit: 2, Select: []string{"repository", "path"}}
	for range 10 {
		res, err := w.svc.Run(t.Context(), c, req)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, lines(res)...)
		if res.Next == "" {
			break
		}
		if len(res.Rows) != 2 {
			t.Fatalf("a page before the last has %d rows", len(res.Rows))
		}
		cur, err := decodeCursor(queryID(req, meta.QueryArtifacts), res.Next)
		if err != nil || strings.Contains(cur.Name, "secret") {
			t.Fatalf("the cursor is of a hidden row: %+v, %v", cur, err)
		}
		req.After = res.Next
	}
	want := []string{"libs/@acme/core/-/core-1.0.0.tgz", "libs/@acme/core/-/core-1.1.0.tgz", "libs/@acme/core/-/core-2.0.0.tgz", "libs/lodash/-/lodash-4.0.0.tgz"}
	if !slices.Equal(got, want) {
		t.Errorf("pages = %v, want %v", got, want)
	}
}

// TestRunPages: every order in pages of every size gives each row once.
func TestRunPages(t *testing.T) {
	w := newWorld(t)
	c := caller(nil, "libs", "apps", "files", "up")
	for _, sort := range []string{"", "-repository", "package", "-version", "size", "-published", "downloads", "path"} {
		all := w.run(c, Request{Sort: sort, Limit: meta.MaxQueryLimit})
		if len(all) != 11 {
			t.Fatalf("by %q: %d rows", sort, len(all))
		}
		for _, size := range []int{1, 2, 5, 11} {
			var paged []string
			req := Request{Sort: sort, Limit: size}
			for {
				res, err := w.svc.Run(t.Context(), c, req)
				if err != nil {
					t.Fatal(err)
				}
				paged = append(paged, lines(res)...)
				if req.After = res.Next; res.Next == "" {
					break
				}
			}
			if !slices.Equal(paged, all) {
				t.Errorf("by %q in pages of %d:\n got %v\nwant %v", sort, size, paged, all)
			}
		}
	}
	// A cursor is of one query.
	res, err := w.svc.Run(t.Context(), c, Request{Limit: 1})
	if err != nil || res.Next == "" {
		t.Fatalf("first page: %+v, %v", res, err)
	}
	for name, req := range map[string]Request{
		"another order":     {Limit: 1, Sort: "size", After: res.Next},
		"another condition": {Limit: 1, Where: "size > 1", After: res.Next},
		"another entity":    {Limit: 1, Find: "builds", After: res.Next},
		"not a cursor":      {Limit: 1, After: "e30"},
		"not base64":        {Limit: 1, After: "!!"},
		"too long":          {Limit: 1, After: strings.Repeat("a", maxCursorBytes+1)},
	} {
		if _, err := w.svc.Run(t.Context(), c, req); !errors.Is(err, meta.ErrInvalid) || !strings.Contains(err.Error(), "after") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRunSelectsAndRefuses(t *testing.T) {
	w := newWorld(t)
	c := caller(nil, "libs", "up")
	res, err := w.svc.Run(t.Context(), c, Request{Where: `package = lodash`})
	if err != nil || len(res.Rows) != 1 || res.Find != "artifacts" {
		t.Fatalf("lodash = %+v, %v", res, err)
	}
	row := res.Rows[0]
	if row["repository"] != "libs" || row["format"] != "npm" || row["package"] != "lodash" || row["version"] != "4.0.0" ||
		row["size"] != int64(6) || row["sha256"] != blob.Sum([]byte("lodash")).Hex() {
		t.Errorf("the usual fields = %v", row)
	}
	res, err = w.svc.Run(t.Context(), c, Request{Where: `type = proxy`, Select: []string{"type", "size"}})
	if err != nil || len(res.Rows) != 1 || len(res.Rows[0]) != 2 || res.Rows[0]["type"] != "proxy" || res.Rows[0]["size"] != int64(3) {
		t.Fatalf("proxy = %+v, %v", res, err)
	}
	for name, req := range map[string]Request{
		"entity":            {Find: "users"},
		"select unknown":    {Select: []string{"created_by"}},
		"select of builds":  {Select: []string{"artifacts"}},
		"sort unknown":      {Sort: "sha256x"},
		"sort injected":     {Sort: "size; DROP TABLE builds"},
		"limit":             {Limit: meta.MaxQueryLimit + 1},
		"limit negative":    {Limit: -1},
		"where of builds":   {Where: "branch = main"},
		"where too deep":    {Where: strings.Repeat("not (", 40) + "size = 1" + strings.Repeat(")", 40)},
		"where not closed":  {Where: "(size = 1"},
		"where with a NUL":  {Where: "size = 1\x00"},
		"where and a field": {Where: "x.digest = 1"},
		"where too long":    {Where: "size = 1 " + strings.Repeat(" ", MaxTextBytes)},
	} {
		_, err := w.svc.Run(t.Context(), c, req)
		if !errors.Is(err, meta.ErrInvalid) && !errors.Is(err, ErrSyntax) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// blockingStore holds every query until released.
type blockingStore struct {
	meta.Queries
	entered, release chan struct{}
}

func (s blockingStore) QueryArtifacts(ctx context.Context, q meta.Query) ([]meta.QueryArtifact, error) {
	s.entered <- struct{}{}
	select {
	case <-s.release:
		return s.Queries.QueryArtifacts(ctx, q)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type failingStore struct {
	meta.Queries
	err error
}

func (s failingStore) QueryArtifacts(context.Context, meta.Query) ([]meta.QueryArtifact, error) {
	return nil, s.err
}

// endlessStore always has another full page, and counts what it is asked.
type endlessStore struct {
	meta.Queries
	calls, rows *int
}

func (s endlessStore) QueryArtifacts(_ context.Context, q meta.Query) ([]meta.QueryArtifact, error) {
	out := make([]meta.QueryArtifact, q.PageLimit())
	for i := range out {
		out[i] = meta.QueryArtifact{Repo: "libs", Name: "hidden", Path: "hidden"}
	}
	*s.calls++
	*s.rows += len(out)
	return out, nil
}

// TestRunBounds: only so many queries run at once, and a query reads no
// more than its bound however much is hidden from its caller.
func TestRunBounds(t *testing.T) {
	w := newWorld(t)
	c := caller(nil, "libs")
	bs := blockingStore{w.store, make(chan struct{}, 8), make(chan struct{})}
	w.svc.o.Store = bs
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if _, err := w.svc.Run(t.Context(), c, Request{}); err != nil {
				t.Errorf("a query that had a place: %v", err)
			}
		})
	}
	<-bs.entered
	<-bs.entered
	if _, err := w.svc.Run(t.Context(), c, Request{}); !errors.Is(err, ErrBusy) {
		t.Errorf("a third query = %v, want ErrBusy", err)
	}
	if _, err := w.svc.Annotate(t.Context(), c, BulkRequest{Where: "size > 0", Set: meta.Properties{"a": "b"}}); !errors.Is(err, ErrBusy) {
		t.Errorf("a change of properties meanwhile = %v, want ErrBusy", err)
	}
	// Refused before it takes a place: a query that cannot run costs none.
	if _, err := w.svc.Run(t.Context(), c, Request{Where: "("}); !errors.Is(err, ErrSyntax) {
		t.Errorf("a query that does not parse = %v", err)
	}
	close(bs.release)
	wg.Wait()
	if _, err := w.svc.Run(t.Context(), c, Request{}); err != nil {
		t.Errorf("afterwards: %v", err)
	}

	w.svc.o.Store = failingStore{err: meta.ErrQueryTimeout}
	if _, err := w.svc.Run(t.Context(), c, Request{}); !errors.Is(err, meta.ErrQueryTimeout) {
		t.Errorf("a query the store gave up = %v", err)
	}
	var calls, rows int
	w.svc.o.Store = endlessStore{calls: &calls, rows: &rows}
	if _, err := w.svc.Run(t.Context(), caller(nil, "libs:nothing"), Request{}); !errors.Is(err, ErrHidden) {
		t.Errorf("a query over hidden rows without end = %v", err)
	}
	if calls != maxPages || rows > maxPages*meta.MaxQueryLimit {
		t.Errorf("it read %d pages and %d rows", calls, rows)
	}
	calls, rows = 0, 0
	_, err := w.svc.Annotate(t.Context(), caller([]string{"libs"}, "libs:nothing"), BulkRequest{Where: "size >= 0", Set: meta.Properties{"a": "b"}})
	if !errors.Is(err, meta.ErrInvalid) || calls != maxPages {
		t.Errorf("a change over rows without end = %v after %d pages", err, calls)
	}
}

func TestAnnotate(t *testing.T) {
	w := newWorld(t)
	c := caller([]string{"libs", "files", "up"}, "libs:@acme/core", "libs:lodash", "files", "apps", "up")
	set := meta.Properties{"reviewed": "yes"}
	no := new(false)
	item := func(repo, name, version, status string) BulkItem {
		if version == "" {
			return BulkItem{Repository: repo, Path: name, Status: status}
		}
		return BulkItem{Repository: repo, Package: name, Version: version, Status: status}
	}

	// A dry run is the default, and changes nothing. What a proxy holds is
	// left alone, whatever its caller may write.
	where := `package ~ "@acme/*" or repository = apps or path ~ "team/*" or type = proxy`
	for _, dry := range []*bool{nil, new(true)} {
		res, err := w.svc.Annotate(t.Context(), c, BulkRequest{Where: where, Set: set, DryRun: dry})
		want := []BulkItem{item("apps", "shop", "9.0.0", BulkForbidden), item("files", "team/a.zip", "", BulkPlanned),
			item("libs", "@acme/core", "1.0.0", BulkPlanned), item("libs", "@acme/core", "1.1.0", BulkPlanned), item("libs", "@acme/core", "2.0.0", BulkPlanned)}
		if err != nil || !res.DryRun || !slices.Equal(res.Items, want) || res.Summary[BulkPlanned] != 4 || res.Summary[BulkForbidden] != 1 {
			t.Fatalf("dry run = %+v, %v\nwant %+v", res, err, want)
		}
	}
	if len(w.changes) != 0 {
		t.Fatalf("a dry run changed %v", w.changes)
	}

	res, err := w.svc.Annotate(t.Context(), c, BulkRequest{Where: where, Set: set, Remove: []string{"old"}, DryRun: no})
	if err != nil || res.DryRun || res.Summary[BulkApplied] != 4 || res.Summary[BulkForbidden] != 1 || len(res.Items) != 5 {
		t.Fatalf("the change = %+v, %v", res, err)
	}
	// Each as its caller, to its own repository; never what the caller may
	// not read (@acme/secret) or not write (apps).
	wantChanges := []string{"files team/a.zip  by alice from 192.0.2.7", "libs @acme/core 1.0.0 by alice from 192.0.2.7",
		"libs @acme/core 1.1.0 by alice from 192.0.2.7", "libs @acme/core 2.0.0 by alice from 192.0.2.7"}
	if !slices.Equal(w.changes, wantChanges) {
		t.Errorf("changes = %q\nwant %q", w.changes, wantChanges)
	}
	admin := caller(nil, "libs", "apps", "files", "up")
	if got := w.run(admin, Request{Where: `properties.reviewed = yes`}); len(got) != 4 || slices.ContainsFunc(got, func(l string) bool { return strings.Contains(l, "secret") || strings.Contains(l, "shop") }) {
		t.Errorf("what has the property now = %v", got)
	}
	// A query finds what it set, and can take it away again.
	res, err = w.svc.Annotate(t.Context(), c, BulkRequest{Where: `properties.reviewed = yes`, Remove: []string{"reviewed"}, DryRun: no})
	if err != nil || res.Summary[BulkApplied] != 4 {
		t.Fatalf("removing = %+v, %v", res, err)
	}
	if got := w.run(admin, Request{Where: `properties.reviewed exists`}); len(got) != 0 {
		t.Errorf("after removing: %v", got)
	}

	// One that fails does not stop the others, and says so without the
	// store's words.
	w.publish("libs", "broken", "1.0.0", "broken/-/broken-1.0.0.tgz", "broken", t0)
	c = caller([]string{"libs"}, "libs")
	res, err = w.svc.Annotate(t.Context(), c, BulkRequest{Where: `package in (broken, lodash)`, Set: set, DryRun: no})
	if err != nil || res.Summary[BulkFailed] != 1 || res.Summary[BulkApplied] != 1 || strings.Contains(res.Items[0].Error, "database") || res.Items[0].Error == "" {
		t.Errorf("with one that fails = %+v, %v", res, err)
	}

	// More than the limit changes nothing.
	before := len(w.changes)
	_, err = w.svc.Annotate(t.Context(), c, BulkRequest{Where: `repository = libs`, Set: set, DryRun: no, Limit: 3})
	if !errors.Is(err, meta.ErrInvalid) || !strings.Contains(err.Error(), "more than 3") || len(w.changes) != before {
		t.Errorf("over the limit = %v, and %d changes", err, len(w.changes)-before)
	}
	for name, r := range map[string]BulkRequest{
		"no condition":      {Set: set},
		"a blank condition": {Where: "  ", Set: set},
		"nothing to do":     {Where: "size > 0"},
		"a bad key":         {Where: "size > 0", Set: meta.Properties{"a=b": "x"}},
		"a bad value":       {Where: "size > 0", Set: meta.Properties{"a": "line\nbreak"}},
		"set and removed":   {Where: "size > 0", Set: set, Remove: []string{"reviewed"}},
		"too many":          {Where: "size > 0", Set: set, Limit: MaxBulkLimit + 1},
		"a negative limit":  {Where: "size > 0", Set: set, Limit: -1},
		"a bad condition":   {Where: "size >", Set: set},
	} {
		r.DryRun = no
		if _, err := w.svc.Annotate(t.Context(), c, r); !errors.Is(err, meta.ErrInvalid) && !errors.Is(err, ErrSyntax) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(w.changes) != before {
		t.Errorf("refused requests changed %v", w.changes[before:])
	}
	w.svc.o.Changer = nil
	if _, err := w.svc.Annotate(t.Context(), c, BulkRequest{Where: "size > 0", Set: set}); !errors.Is(err, meta.ErrInvalid) {
		t.Errorf("without a changer: %v", err)
	}
}

// TestBuildsRun: builds are found by what they made and used, each with the
// artifacts its caller may read.
func TestBuildsRun(t *testing.T) {
	w := newWorld(t)
	put := func(name, number string, deps []meta.BuildDependency, as ...meta.BuildArtifact) {
		t.Helper()
		b := meta.Build{Name: name, Number: number, Revision: "abc", Artifacts: as, CreatedAt: t0.Add(time.Hour), CreatedBy: "ci",
			BuildDetails: meta.BuildDetails{Branch: "main", Dependencies: deps}}
		if _, _, err := w.store.PutBuild(t.Context(), b, meta.BuildClaim{Repo: as[0].Repo, Package: as[0].Name}); err != nil {
			t.Fatal(err)
		}
	}
	npm := func(repo, name, version string) meta.BuildArtifact {
		return meta.BuildArtifact{Repo: repo, Ecosystem: "npm", Name: name, Version: version}
	}
	log4j := meta.BuildDependency{Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1"}
	put("core", "1", []meta.BuildDependency{log4j}, npm("libs", "@acme/core", "1.0.0"), npm("libs", "@acme/secret", "1.0.0"))
	put("core", "2", nil, npm("libs", "@acme/core", "1.1.0"))
	put("shop", "1", []meta.BuildDependency{log4j}, npm("apps", "shop", "9.0.0"))
	names := func(c Caller, where string) []string {
		t.Helper()
		res, err := w.svc.Run(t.Context(), c, Request{Find: "builds", Where: where, Sort: "name"})
		if err != nil {
			t.Fatalf("%q: %v", where, err)
		}
		out := []string{}
		for _, r := range res.Rows {
			as := r["artifacts"].([]buildArtifactJSON)
			pkgs := make([]string, len(as))
			for i, a := range as {
				pkgs[i] = a.Package
			}
			out = append(out, fmt.Sprint(r["name"], "#", r["number"], " ", pkgs))
		}
		slices.Sort(out)
		return out
	}
	usedLog4j := `dependency(package = "org.apache.logging.log4j:log4j-core" and version = 2.14.1)`
	all := caller(nil, "libs", "apps")
	if got, want := names(all, ""), []string{"core#1 [@acme/core @acme/secret]", "core#2 [@acme/core]", "shop#1 [shop]"}; !slices.Equal(got, want) {
		t.Errorf("every build = %v, want %v", got, want)
	}
	if got, want := names(all, usedLog4j), []string{"core#1 [@acme/core @acme/secret]", "shop#1 [shop]"}; !slices.Equal(got, want) {
		t.Errorf("which builds used log4j = %v, want %v", got, want)
	}
	if got, want := names(caller(nil, "apps"), usedLog4j), []string{"shop#1 [shop]"}; !slices.Equal(got, want) {
		t.Errorf("for a reader of apps = %v, want %v", got, want)
	}
	// A caller limited to paths of libs is shown no build through it, and
	// so learns nothing of what else such a build made.
	part := caller(nil, "libs:@acme/core", "apps")
	for _, where := range []string{"", usedLog4j, `artifact(package = "@acme/secret")`, `not artifact(package = x)`, `name = core`} {
		if got := names(part, where); slices.ContainsFunc(got, func(l string) bool { return strings.Contains(l, "core") }) {
			t.Errorf("limited to paths, where %q = %v", where, got)
		}
	}
	// What the artifacts of a version say of their builds.
	res, err := w.svc.Run(t.Context(), all, Request{Where: `build(name = core and number = 1)`, Select: []string{"package", "builds"}})
	if err != nil || len(res.Rows) != 2 || !slices.Equal(res.Rows[0]["builds"].([]buildRefJSON), []buildRefJSON{{"core", "1"}}) {
		t.Errorf("the artifacts of core 1 = %+v, %v", res, err)
	}
	if got := w.run(all, Request{Where: `repository = libs and not build(recorded newer than 90d)`}); len(got) != 4 {
		t.Errorf("in no build lately = %v", got)
	}
}
