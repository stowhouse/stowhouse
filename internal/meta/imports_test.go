package meta

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// ImportConformance holds a Store to the bundle import writes (Imports and
// PutHosted's KeepFileTimes), for Postgres and the in-memory store.
var ImportConformance = map[string]func(t *testing.T, s Store){
	"ImportHostedClaim":       testImportHostedClaim,
	"ReplaceHostedClaim":      testReplaceHostedClaim,
	"ImportPromotion":         testImportPromotion,
	"ImportRuntimeRule":       testImportRuntimeRule,
	"ImportRuntimeRepository": testImportRuntimeRepository,
	"ImportFederationRule":    testImportFederationRule,
	"BundleImports":           testBundleImports,
	"HostedKeepFileTimes":     testHostedKeepFileTimes,
	"HostedForget":            testHostedForget,
	"MarkImported":            testMarkImported,
}

// TestPostgresImports runs the import conformance suite against Postgres.
func TestPostgresImports(t *testing.T) {
	testDSN(t)
	for name, fn := range ImportConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, autoPin(newTestPostgres(t))) })
	}
}

func testImportHostedClaim(t *testing.T, s Store) {
	ctx := context.Background()
	c := HostedClaim{Repo: "npm-internal", Name: "@acme/lib", ClaimedAt: t0, ClaimedBy: "alice"}
	if created, err := s.ImportHostedClaim(ctx, c); err != nil || !created {
		t.Fatalf("first import = %v, %v", created, err)
	}
	later := c
	later.ClaimedAt, later.ClaimedBy = t0.Add(time.Hour), "bob"
	if created, err := s.ImportHostedClaim(ctx, later); err != nil || created {
		t.Fatalf("second import = %v, %v", created, err)
	}
	got, err := s.GetHostedClaim(ctx, c.Repo, c.Name)
	if err != nil || got.ClaimedBy != "alice" || !got.ClaimedAt.Equal(t0.Truncate(time.Microsecond)) {
		t.Errorf("claim = %+v, %v; want the first one kept", got, err)
	}
	for _, bad := range []HostedClaim{{Name: "x", ClaimedAt: t0, ClaimedBy: "a"}, {Repo: "r", Name: "x\x00", ClaimedAt: t0, ClaimedBy: "a"}, {Repo: "r", Name: "x", ClaimedBy: "a"}} {
		if _, err := s.ImportHostedClaim(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("ImportHostedClaim(%+v) = %v, want ErrInvalid", bad, err)
		}
	}
}

func testImportPromotion(t *testing.T, s Store) {
	ctx := context.Background()
	p := Promotion{Origin: "src-install/7", From: "npm-staging", To: "npm-prod", Name: "@acme/lib", Version: "1.0.0",
		Files: []PromotedFile{{Path: "@acme/lib/-/lib-1.0.0.tgz", Digest: blob.Sum([]byte("x")), Size: 1}},
		Actor: "alice", Time: t0}
	if created, err := s.ImportPromotion(ctx, p); err != nil || !created {
		t.Fatalf("first import = %v, %v", created, err)
	}
	if created, err := s.ImportPromotion(ctx, p); err != nil || created {
		t.Fatalf("repeated import = %v, %v", created, err)
	}
	got, err := s.ListPromotions(ctx, PromotionFilter{Repo: "npm-prod"})
	if err != nil || len(got) != 1 {
		t.Fatalf("ListPromotions = %+v, %v", got, err)
	}
	if g := got[0]; g.Origin != p.Origin || g.Actor != "alice" || !g.Time.Equal(t0.Truncate(time.Microsecond)) || len(g.Files) != 1 || g.ID == 0 {
		t.Errorf("stored = %+v", g)
	}
	for _, bad := range []Promotion{
		{From: "a", To: "b", Name: "n", Version: "1", Actor: "x", Time: t0},
		{Origin: "o/1", From: "a", To: "a", Name: "n", Version: "1", Actor: "x", Time: t0},
		{Origin: "o/1", From: "a", To: "b", Name: "n", Version: "1", Actor: "x"},
		{Origin: "o/1", From: "a", To: "b", Name: "n", Version: "1", Actor: "x", Time: t0, Files: []PromotedFile{{Path: "p"}}},
		{Origin: "o/1\x00", From: "a", To: "b", Name: "n", Version: "1", Actor: "x", Time: t0},
	} {
		if _, err := s.ImportPromotion(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("ImportPromotion(%+v) = %v, want ErrInvalid", bad, err)
		}
	}
}

// runtimeImport is an import of name with spec by bundle b.
func runtimeImport(name, spec string) RuntimeImport {
	return RuntimeImport{Name: name, Spec: []byte(spec), CreatedBy: "alice", CreatedAt: t0, UpdatedBy: "bob",
		UpdatedAt: t0.Add(time.Minute), Actor: "import:b1", Time: t0.Add(time.Hour)}
}

func testImportRuntimeRule(t *testing.T, s Store) {
	ctx := context.Background()
	gen0, err := s.RuntimeGeneration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	w := runtimeImport("young", `{"name": "young", "type": "min-age", "min_age": "72h"}`)
	r, err := s.ImportRuntimeRule(ctx, w)
	if err != nil {
		t.Fatal(err)
	}
	if r.CreatedBy != "alice" || r.UpdatedBy != "bob" || !r.CreatedAt.Equal(t0.Truncate(time.Microsecond)) || r.Version <= gen0 {
		t.Errorf("imported = %+v", r)
	}
	if gen, _ := s.RuntimeGeneration(ctx); gen <= gen0 {
		t.Errorf("generation %d did not move from %d", gen, gen0)
	}
	if _, err := s.ImportRuntimeRule(ctx, w); !errors.Is(err, ErrConflict) {
		t.Errorf("existing without replace = %v, want ErrConflict", err)
	}
	w.Replace, w.UpdatedBy, w.Spec = true, "carol", []byte(`{"name": "young", "type": "min-age", "min_age": "96h"}`)
	if r, err = s.ImportRuntimeRule(ctx, w); err != nil || r.UpdatedBy != "carol" || !sameJSON(t, r.Spec, w.Spec) {
		t.Errorf("replace = %+v, %v", r, err)
	}
	cs, err := s.ListRuntimeRuleChanges(ctx, "young", 10)
	if err != nil || len(cs) != 2 {
		t.Fatalf("changes = %+v, %v", cs, err)
	}
	for _, c := range cs {
		if c.Action != ChangeImport || c.Actor != "import:b1" {
			t.Errorf("change = %+v, want an import by import:b1", c)
		}
	}
	bad := runtimeImport("", `{}`)
	if _, err := s.ImportRuntimeRule(ctx, bad); !errors.Is(err, ErrInvalid) {
		t.Errorf("no name = %v", err)
	}
	bad = runtimeImport("x", `{}`)
	bad.CreatedBy = ""
	if _, err := s.ImportRuntimeRule(ctx, bad); !errors.Is(err, ErrInvalid) {
		t.Errorf("no creator = %v", err)
	}
	bad = runtimeImport("x", `[]`)
	if _, err := s.ImportRuntimeRule(ctx, bad); !errors.Is(err, ErrInvalid) {
		t.Errorf("spec not an object = %v", err)
	}
}

func testImportRuntimeRepository(t *testing.T, s Store) {
	ctx := context.Background()
	w := runtimeImport("npm-mirror", `{"name": "npm-mirror", "format": "npm", "type": "hosted", "policy": ["young"]}`)
	w.RuleRefs = []string{"young"}
	var mr *MissingRulesError
	if _, err := s.ImportRuntimeRepository(ctx, w); !errors.As(err, &mr) || !errors.Is(err, ErrConflict) {
		t.Fatalf("missing rule = %v, want *MissingRulesError", err)
	}
	if _, err := s.ImportRuntimeRule(ctx, runtimeImport("young", `{"name": "young"}`)); err != nil {
		t.Fatal(err)
	}
	r, err := s.ImportRuntimeRepository(ctx, w)
	if err != nil {
		t.Fatal(err)
	}
	if r.CreatedBy != "alice" || len(r.RuleRefs) != 1 {
		t.Errorf("imported = %+v", r)
	}
	if _, err := s.ImportRuntimeRepository(ctx, w); !errors.Is(err, ErrConflict) {
		t.Errorf("existing without replace = %v", err)
	}
	g := runtimeImport("grp", `{"name": "grp", "format": "npm", "type": "group", "group": {"members": ["ghost"]}}`)
	g.MemberRefs = []string{"ghost"}
	var mm *MissingMembersError
	if _, err := s.ImportRuntimeRepository(ctx, g); !errors.As(err, &mm) {
		t.Errorf("missing member = %v, want *MissingMembersError", err)
	}
	w.Replace = true
	w.UpdatedAt = t0.Add(2 * time.Minute)
	if r, err = s.ImportRuntimeRepository(ctx, w); err != nil || !r.UpdatedAt.Equal(w.UpdatedAt.Truncate(time.Microsecond)) {
		t.Errorf("replace = %+v, %v", r, err)
	}
	cs, err := s.ListRuntimeRepositoryChanges(ctx, "npm-mirror", 10)
	if err != nil || len(cs) != 2 || cs[0].Action != ChangeImport {
		t.Errorf("changes = %+v, %v", cs, err)
	}
	bad := runtimeImport("x", `{}`)
	bad.RuleRefs = []string{""}
	if _, err := s.ImportRuntimeRepository(ctx, bad); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty reference = %v", err)
	}
}

func testImportFederationRule(t *testing.T, s Store) {
	ctx := context.Background()
	gen0, err := s.FederationRuleGeneration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	w := runtimeImport("ci", `{"name": "ci", "issuer": "https://issuer.example"}`)
	r, err := s.ImportFederationRule(ctx, w)
	if err != nil || r.CreatedBy != "alice" || r.UpdatedBy != "bob" {
		t.Fatalf("import = %+v, %v", r, err)
	}
	if gen, _ := s.FederationRuleGeneration(ctx); gen <= gen0 {
		t.Errorf("generation %d did not move from %d", gen, gen0)
	}
	if _, err := s.ImportFederationRule(ctx, w); !errors.Is(err, ErrConflict) {
		t.Errorf("existing without replace = %v", err)
	}
	w.Replace = true
	if _, err := s.ImportFederationRule(ctx, w); err != nil {
		t.Errorf("replace = %v", err)
	}
	cs, err := s.ListFederationRuleChanges(ctx, "ci", 10)
	if err != nil || len(cs) != 2 || cs[0].Action != ChangeImport || cs[0].Actor != "import:b1" {
		t.Errorf("changes = %+v, %v", cs, err)
	}
	if _, err := s.ImportFederationRule(ctx, runtimeImport("x", `1`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad spec = %v", err)
	}
}

func testBundleImports(t *testing.T, s Store) {
	ctx := context.Background()
	md, sd := gcDigest(t, "manifest"), gcDigest(t, "sig")
	b := BundleImport{BundleID: "b1", ManifestDigest: md, SignatureDigest: sd, KeyID: "k1",
		Options: []byte(`{"on_conflict": "fail"}`), State: BundleImportRunning, StartedAt: t0, Actor: "importer"}
	if _, err := s.StartBundleImport(ctx, b); !errors.Is(err, ErrBlobUnpinned) {
		t.Fatalf("start without pins = %v, want ErrBlobUnpinned", err)
	}
	b.ManifestPin, _ = gcPin(t, s, md, time.Hour)
	b.SignaturePin, _ = gcPin(t, s, sd, time.Hour)
	id1, err := s.StartBundleImport(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	b.ID, b.State, b.ProgressKind, b.ProgressRecords = id1, BundleImportFailed, "hosted_version", 500
	b.Counts, b.Error, b.FinishedAt = []byte(`{"hosted_version": {"written": 500}}`), "conflict", t0.Add(time.Minute)
	if err := s.UpdateBundleImport(ctx, b); err != nil {
		t.Fatal(err)
	}
	b2 := b
	b2.ID, b2.State, b2.ProgressKind, b2.ProgressRecords, b2.Counts, b2.Error, b2.FinishedAt = 0, BundleImportRunning, "", 0, nil, "", time.Time{}
	id2, err := s.StartBundleImport(ctx, b2)
	if err != nil || id2 <= id1 {
		t.Fatalf("second start = %d, %v", id2, err)
	}
	other := b2
	other.BundleID = "b2"
	if _, err := s.StartBundleImport(ctx, other); err != nil {
		t.Fatal(err)
	}
	runs, err := s.ListBundleImports(ctx, "b1", 0)
	if err != nil || len(runs) != 2 || runs[0].ID != id2 || runs[1].ID != id1 {
		t.Fatalf("runs = %+v, %v", runs, err)
	}
	r := runs[1]
	if r.State != BundleImportFailed || r.ProgressKind != "hosted_version" || r.ProgressRecords != 500 || r.Error != "conflict" ||
		!r.FinishedAt.Equal(t0.Add(time.Minute).Truncate(time.Microsecond)) || r.ManifestDigest != md || r.SignatureDigest != sd ||
		r.KeyID != "k1" || !sameJSON(t, r.Counts, b.Counts) || !sameJSON(t, r.Options, b.Options) || r.Actor != "importer" {
		t.Errorf("run = %+v", r)
	}
	if !runs[0].FinishedAt.IsZero() || !sameJSON(t, runs[0].Counts, []byte(`{}`)) {
		t.Errorf("running run = %+v", runs[0])
	}
	if all, err := s.ListBundleImports(ctx, "", 2); err != nil || len(all) != 2 || all[0].BundleID != "b2" {
		t.Errorf("all runs = %+v, %v", all, err)
	}
	if none, err := s.ListBundleImports(ctx, "\x00", 0); err != nil || len(none) != 0 {
		t.Errorf("unstorable id = %+v, %v", none, err)
	}
	b.ID = id2 + 100
	if err := s.UpdateBundleImport(ctx, b); !errors.Is(err, ErrNotFound) {
		t.Errorf("update of a missing run = %v", err)
	}
	for _, bad := range []BundleImport{
		{BundleID: "x", State: "paused", Actor: "a", StartedAt: t0, ManifestDigest: md, SignatureDigest: sd},
		{BundleID: "x", State: BundleImportRunning, Actor: "a", StartedAt: t0},
		{BundleID: "x", State: BundleImportRunning, Actor: "a", ManifestDigest: md, SignatureDigest: sd},
		{BundleID: "x", State: BundleImportRunning, Actor: "a", StartedAt: t0, ManifestDigest: md, SignatureDigest: sd, Options: []byte(`[]`)},
		{BundleID: "x", State: BundleImportRunning, Actor: "a", StartedAt: t0, ManifestDigest: md, SignatureDigest: sd, ProgressRecords: -1},
		{BundleID: "x", State: BundleImportRunning, Actor: "", StartedAt: t0, ManifestDigest: md, SignatureDigest: sd},
		{BundleID: "x", State: BundleImportRunning, Actor: "a", StartedAt: t0, ManifestDigest: md, SignatureDigest: sd, Counts: []byte(`{"a": "\u0000"}`)},
	} {
		if _, err := s.StartBundleImport(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("StartBundleImport(%+v) = %v, want ErrInvalid", bad, err)
		}
	}
}

// testMarkImported: a unit an import wrote is as young as the import for
// retention, in the plan's view and on the conditional delete's recheck;
// an older import does not move the time back.
func testMarkImported(t *testing.T, s Store) {
	ctx := context.Background()
	old := t0.Add(-30 * 24 * time.Hour)
	p := HostedPublish{Repo: "npm", Name: "lib", Version: &HostedVersion{Version: "1.0.0", Metadata: []byte(`{}`)},
		Files: []HostedFile{hostedFile("lib/-/lib-1.0.0.tgz", "one")}, Actor: "ci", Time: old}
	if _, err := s.PutHosted(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: "lib", Version: &HostedVersion{Version: "2.0.0", Metadata: []byte(`{}`)},
		Files: []HostedFile{hostedFile("lib/-/lib-2.0.0.tgz", "two")}, Actor: "ci", Time: old.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	imported := time.Now().Add(-time.Minute).Truncate(time.Microsecond)
	for _, at := range []time.Time{imported, imported.Add(-time.Hour)} {
		if err := s.MarkImported(ctx, []AccessTouch{{Repo: "npm", Name: "lib", Version: "1.0.0", At: at}}, false); err != nil {
			t.Fatal(err)
		}
	}
	vs, err := s.RetentionHostedVersions(ctx, "npm", "lib")
	if err != nil || len(vs) != 2 || !vs[0].ImportedAt.Equal(imported) || !vs[1].ImportedAt.IsZero() || !vs[0].LastAccessed.Equal(imported) {
		t.Fatalf("versions = %+v, %v", vs, err)
	}
	c := HostedVersionCond{Repo: "npm", Name: "lib", Version: "1.0.0", CreatedAt: old, AgeBefore: imported.Add(-time.Second), KeepNewer: 1,
		ProtectTag: func(string) bool { return false }}
	var k *RetentionKeptError
	if _, err := s.DeleteHostedVersionIf(ctx, c); !errors.As(err, &k) || k.Reason != KeptYoung {
		t.Errorf("delete of a unit imported after AgeBefore = %v, want kept young", err)
	}
	// onlyMissing heals a unit never marked and leaves a marked one.
	later := imported.Add(time.Minute)
	if err := s.MarkImported(ctx, []AccessTouch{{Repo: "npm", Name: "lib", Version: "1.0.0", At: later},
		{Repo: "npm", Name: "lib", Version: "2.0.0", At: later}}, true); err != nil {
		t.Fatal(err)
	}
	vs, err = s.RetentionHostedVersions(ctx, "npm", "lib")
	if err != nil || !vs[0].ImportedAt.Equal(imported) || !vs[1].ImportedAt.Equal(later) {
		t.Errorf("after onlyMissing: %+v, %v", vs, err)
	}
	if err := s.MarkImported(ctx, []AccessTouch{{Repo: "npm", Name: "bad\x00", At: imported}}, false); !errors.Is(err, ErrInvalid) && err != nil {
		t.Errorf("unstorable = %v", err)
	}
}

// testHostedForget: a publish that creates or replaces a version deletes
// the cached decisions of the coordinates it names, since any verdict
// cached before was reached on other bytes (a version retention or an
// admin deleted, published again); one that only adds a file to a
// version keeps them.
func testHostedForget(t *testing.T, s Store) {
	ctx := context.Background()
	c := coord.Coordinates{Ecosystem: "npm", Name: "lib", Version: "1.0.0"}
	decide := func(c coord.Coordinates) {
		t.Helper()
		if err := s.PutDecision(ctx, Decision{Coordinates: c, RuleSetHash: "rules", Verdict: "allow", Reason: "ok",
			DecidedAt: t0, ExpiresAt: t0.Add(24 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	cachedAt := func(c coord.Coordinates) bool {
		_, err := s.GetDecision(ctx, c, "rules", t0.Add(time.Hour))
		return err == nil
	}
	cached := func() bool { return cachedAt(c) }
	decide(c)
	p := HostedPublish{Repo: "npm", Name: "lib", Version: &HostedVersion{Version: "1.0.0", Metadata: []byte(`{}`)},
		Files: []HostedFile{hostedFile("lib/-/lib-1.0.0.tgz", "one")}, Forget: []coord.Coordinates{c}, Actor: "ci", Time: t0}
	if _, err := s.PutHosted(ctx, p); err != nil {
		t.Fatal(err)
	}
	if cached() {
		t.Error("a publish that created the version kept a decision cached before it existed")
	}
	decide(c)
	p.Files, p.Redeploy = []HostedFile{hostedFile("lib/-/lib-1.0.0.tgz", "two")}, true
	if _, err := s.PutHosted(ctx, p); err != nil {
		t.Fatal(err)
	}
	if cached() {
		t.Error("a replacing publish kept the version's cached decision")
	}

	// A file added to a version (PyPI's one upload per file) creates it
	// the first time and replaces nothing after.
	py := coord.Coordinates{Ecosystem: "pypi", Name: "lib", Version: "1.0"}
	decide(py)
	add := HostedPublish{Repo: "pypi", Name: "lib", Version: &HostedVersion{Version: "1.0"}, AddToVersion: true,
		Files: []HostedFile{hostedFile("lib/1.0/lib-1.0.tar.gz", "sdist")}, Forget: []coord.Coordinates{py}, Actor: "ci", Time: t0}
	if _, err := s.PutHosted(ctx, add); err != nil {
		t.Fatal(err)
	}
	if cachedAt(py) {
		t.Error("the first file of a version kept a decision cached before the version existed")
	}
	decide(py)
	add.Files = []HostedFile{hostedFile("lib/1.0/lib-1.0-py3-none-any.whl", "wheel")}
	if _, err := s.PutHosted(ctx, add); err != nil {
		t.Fatal(err)
	}
	if !cachedAt(py) {
		t.Error("a file added to an existing version forgot its decisions")
	}
	add.Files, add.ForgetAdded = []HostedFile{hostedFile("lib/1.0/lib-1.0-py2-none-any.whl", "wheel 2")}, true
	if _, err := s.PutHosted(ctx, add); err != nil {
		t.Fatal(err)
	}
	if cachedAt(py) {
		t.Error("a file added with ForgetAdded kept the version's decision")
	}
	p.Forget = []coord.Coordinates{{Ecosystem: "npm", Name: "lib"}}
	if _, err := s.PutHosted(ctx, p); !errors.Is(err, ErrInvalid) {
		t.Errorf("forget without a version = %v, want ErrInvalid", err)
	}
}

func testHostedKeepFileTimes(t *testing.T, s Store) {
	ctx := context.Background()
	a, b := hostedFile("lib/1.0/a.whl", "a"), hostedFile("lib/1.0/b.tar.gz", "b")
	a.CreatedAt, a.CreatedBy = t0, "alice"
	b.CreatedAt, b.CreatedBy = t0.Add(time.Hour), "bob"
	p := HostedPublish{Repo: "pypi", Name: "lib", Version: &HostedVersion{Version: "1.0"}, Files: []HostedFile{a, b},
		KeepFileTimes: true, Actor: "alice", Time: t0}
	if _, err := s.PutHosted(ctx, p); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetHostedFile(ctx, "pypi", "lib/1.0/b.tar.gz")
	if err != nil || got.CreatedBy != "bob" || !got.CreatedAt.Equal(t0.Add(time.Hour).Truncate(time.Microsecond)) {
		t.Errorf("file = %+v, %v; want its own time and actor", got, err)
	}
	p.Files[1].CreatedBy = ""
	p.Redeploy = true
	if _, err := s.PutHosted(ctx, p); !errors.Is(err, ErrInvalid) {
		t.Errorf("file without its actor = %v, want ErrInvalid", err)
	}
	p.Files[1].CreatedBy = "bob\x00"
	if _, err := s.PutHosted(ctx, p); !errors.Is(err, ErrInvalid) {
		t.Errorf("unstorable actor = %v, want ErrInvalid", err)
	}
}
