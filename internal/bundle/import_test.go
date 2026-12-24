package bundle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// importConfig is the target's configuration file: the source's
// repositories, runtime repositories on, and extra YAML (rules,
// repository settings) spliced in.
func importConfig(t testing.TB, rules, repoExtra map[string]string) *config.Config {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "version: 1\nfile_definitions_enabled: true\nstorage:\n  blob: {type: fs, fs: {path: %q}}\n  metadata: {type: postgres, postgres: {dsn_env: X}}\n", t.TempDir())
	b.WriteString("audit: {output: stderr}\nauth: {anonymous_read: true}\nruntime_repositories: {enabled: true}\naccess: {enabled: true}\n")
	if len(rules) > 0 {
		b.WriteString("policy:\n  rules:\n")
		for _, name := range slices.Sorted(mapsKeys(rules)) {
			fmt.Fprintf(&b, "    - {name: %s, %s}\n", name, rules[name])
		}
	}
	b.WriteString("repositories:\n")
	for _, r := range []struct{ name, spec string }{
		{"npm-internal", "format: npm, type: hosted"},
		{"npm-prod", "format: npm, type: hosted"},
		{"files", "format: generic, type: hosted"},
		{"images", "format: oci, type: hosted"},
		{"pypi-internal", "format: pypi, type: hosted"},
		{"mvn-internal", "format: maven, type: hosted"},
		{"npm-proxy", "format: npm, type: proxy, upstream: {url: \"https://registry.npmjs.org\"}"},
	} {
		extra := ""
		if e := repoExtra[r.name]; e != "" {
			extra = ", " + e
		}
		fmt.Fprintf(&b, "  - {name: %s, %s%s}\n", r.name, r.spec, extra)
	}
	cfg, err := config.Parse(strings.NewReader(b.String()))
	if err != nil {
		t.Fatalf("config: %v\n%s", err, b.String())
	}
	return cfg
}

func mapsKeys(m map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// target is an installation to import into.
type target struct {
	t     testing.TB
	store *testutil.Store
	blobs *blob.FS
	cfg   *config.Config
	audit *bytes.Buffer
	rec   *audit.Recorder
}

func newTarget(t testing.TB, cfg *config.Config) *target {
	t.Helper()
	store := testutil.NewStore()
	fsys, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(fsys, store)
	var buf bytes.Buffer
	rec, err := audit.New(audit.Options{Output: nopCloser{&buf}, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	return &target{t: t, store: store, blobs: fsys, cfg: cfg, audit: &buf, rec: rec}
}

type nopCloser struct{ *bytes.Buffer }

func (nopCloser) Close() error { return nil }

// opts are import options into tg trusting key, judging with the
// target's own policy engines.
func (tg *target) opts(key ed25519.PublicKey) ImportOptions {
	return ImportOptions{Store: tg.store, Blobs: tg.blobs, Config: tg.cfg, TrustedKeys: []ed25519.PublicKey{key},
		Engines: PolicyEngines(tg.store, nil), Audit: tg.rec, Actor: "admin", TempDir: tg.t.TempDir(), ImportConfig: true, ImportFederation: true,
		Now: func() time.Time { return t0.Add(48 * time.Hour) }}
}

// importBytes writes b to a file and imports it.
func (tg *target) importBytes(b []byte, opts ImportOptions) (*ImportReport, error) {
	tg.t.Helper()
	path := filepath.Join(tg.t.TempDir(), "bundle.tar")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		tg.t.Fatal(err)
	}
	f, err := os.Open(path) //nolint:gosec // A test path.
	if err != nil {
		tg.t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	return Import(tg.t.Context(), f, opts)
}

// auditActions returns the actions of the target's audit events.
func (tg *target) auditActions(t *testing.T) []string {
	t.Helper()
	if err := tg.rec.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	es, err := tg.store.ListAudit(t.Context(), meta.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.Action
	}
	return out
}

// importableSource is a seeded source whose runtime configuration is
// what the admin API stores (specs naming their object) and that has no
// federation rules, which a target validates against its own issuers.
func importableSource(t *testing.T) *source {
	t.Helper()
	s := newSource(t)
	s.seed()
	ctx := t.Context()
	r, err := s.store.GetRuntimeRule(ctx, "young")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.UpdateRuntimeRule(ctx, meta.RuntimeRuleWrite{Name: "young", Version: r.Version,
		Spec: []byte(`{"name":"young","type":"min-age","min_age":"1s"}`), Actor: "admin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	fr, err := s.store.GetFederationRule(ctx, "ci")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.store.DeleteFederationRule(ctx, meta.FederationRuleWrite{Name: "ci", Version: fr.Version, Actor: "admin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	return s
}

// fullExport exports everything from s.
func fullExport(s *source) []byte {
	opts := s.opts()
	opts.IncludeConfig, opts.IncludeCache, opts.IncludeOSV = true, true, true
	b, _ := s.export(opts)
	return b
}

// TestImportRoundTripEveryKind: export, verify, import into an empty
// store, export again from the target: every record is the same.
func TestImportRoundTripEveryKind(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, nil, nil))
	opts := tg.opts(s.pub)
	opts.SkipPublishPolicy = true
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if rep.RunID == 0 || rep.KeyID != KeyID(s.pub) || rep.Resumed || len(rep.Conflicts)+len(rep.Refusals) != 0 {
		t.Errorf("report %+v", rep)
	}
	for _, k := range record.Kinds {
		if k.Name == record.KindFederationRule {
			continue
		}
		if c := rep.Counts[k.Name]; c == nil || c.Written == 0 {
			t.Errorf("%s: nothing written: %+v", k.Name, c)
		}
	}

	src := decodeAll(t, b)
	back := &source{t: t, store: tg.store, blobs: tg.blobs, repos: s.repos, key: s.key, pub: s.pub}
	got := decodeAll(t, fullExport(back))
	for _, k := range record.Kinds {
		a, g := src[k.Name], got[k.Name]
		if k.Name == record.KindPromotion {
			// The target's log row is its own, with its own origin.
			for i := range g {
				if i < len(a) {
					g[i].(*record.Promotion).Origin = a[i].(*record.Promotion).Origin
				}
			}
		}
		if k.Name == record.KindAttestation {
			// The source's verification is not carried: the target
			// verifies against its own trusted root.
			for _, r := range a {
				at := r.(*record.Attestation)
				at.Verified, at.Result, at.TrustedRootID, at.VerifiedAt = false, json.RawMessage(`{}`), "", time.Time{}
			}
		}
		if !reflect.DeepEqual(a, g) {
			t.Errorf("%s differs after the round trip:\n src %s\n got %s", k.Name, dump(a), dump(g))
		}
	}

	runs, err := tg.store.ListBundleImports(t.Context(), rep.BundleID, 0)
	if err != nil || len(runs) != 1 || runs[0].State != meta.BundleImportDone || runs[0].KeyID != KeyID(s.pub) {
		t.Fatalf("runs = %+v, %v", runs, err)
	}
	for _, d := range []blob.Digest{runs[0].ManifestDigest, runs[0].SignatureDigest} {
		if ok, err := tg.blobs.Exists(t.Context(), d); err != nil || !ok {
			t.Errorf("manifest or signature blob %s not stored: %v", d, err)
		}
	}
	// Runtime rows say they came from the bundle.
	cs, err := tg.store.ListRuntimeRuleChanges(t.Context(), "young", 10)
	if err != nil || len(cs) != 1 || cs[0].Action != meta.ChangeImport || cs[0].Actor != "import:"+rep.BundleID {
		t.Errorf("rule changes = %+v, %v", cs, err)
	}
	if gen, _ := tg.store.RuntimeGeneration(t.Context()); gen == 0 {
		t.Error("the runtime generation did not move: replicas would not apply the import")
	}
	acts := tg.auditActions(t)
	if !slices.Contains(acts, meta.ActionImport) {
		t.Errorf("audit actions %v lack import", acts)
	}
}

func dump(rs []record.Record) string {
	var b strings.Builder
	for _, r := range rs {
		line, _ := record.Encode(r)
		b.Write(line)
	}
	return b.String()
}

// countingEngines wraps PolicyEngines, counting the engines built.
func countingEngines(store meta.Store, n *int) EngineFunc {
	inner := PolicyEngines(store, nil)
	return func(cfg *config.Config, repo config.Repository) (*policy.Engine, error) {
		*n++
		return inner(cfg, repo)
	}
}

// TestImportRepeatIsNoop: a second import of the same bundle writes
// nothing and evaluates nothing.
func TestImportRepeatIsNoop(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, map[string]string{"open": "type: min-age, min_age: 1s"}, map[string]string{"npm-internal": "policy: [open]"}))
	built := 0
	opts := tg.opts(s.pub)
	opts.Engines = countingEngines(tg.store, &built)
	if _, err := tg.importBytes(b, opts); err != nil {
		t.Fatal(err)
	}
	if built == 0 {
		t.Fatal("the first import judged nothing")
	}
	built = 0
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatal(err)
	}
	if built != 0 {
		t.Errorf("the repeated import built %d policy engines", built)
	}
	if rep.Resumed {
		t.Error("a repeat of a finished import resumed")
	}
	for kind, c := range rep.Counts {
		if c.Written != 0 || c.Conflicts != 0 || c.Refused != 0 {
			t.Errorf("%s: %+v on a repeated import", kind, c)
		}
	}
	if rep.BlobsWritten != 0 {
		t.Errorf("a repeated import copied %d blobs", rep.BlobsWritten)
	}
}

// conflictingTarget is a target holding npm-internal pkg 1.0.0 with other
// metadata than the source's.
func conflictingTarget(t *testing.T) *target {
	t.Helper()
	tg := newTarget(t, importConfig(t, nil, nil))
	content := "npm-internalpkg1.0.0"
	info, err := tg.blobs.Put(t.Context(), strings.NewReader(content), blob.Sum([]byte(content)))
	if err != nil {
		t.Fatal(err)
	}
	src := newSource(t)
	f := src.file("pkg/-/pkg-1.0.0.tgz", content)
	f.Pin = info.Pin
	if _, err := tg.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "npm-internal", Name: "pkg",
		Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{"name":"pkg","version":"1.0.0","local":true}`)},
		Files:   []meta.HostedFile{f}, Claim: true, Actor: "bob", Time: t0}); err != nil {
		t.Fatal(err)
	}
	return tg
}

// TestImportConflictModes: fail stops before writing the batch, skip
// keeps the target's row and reports it, replace writes the bundle's.
func TestImportConflictModes(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	metadata := func(tg *target) string {
		v, err := tg.store.GetHostedVersion(t.Context(), "npm-internal", "pkg", "1.0.0")
		if err != nil {
			t.Fatal(err)
		}
		return string(v.Metadata)
	}

	t.Run("fail", func(t *testing.T) {
		tg := conflictingTarget(t)
		opts := tg.opts(s.pub)
		opts.SkipPublishPolicy = true
		_, err := tg.importBytes(b, opts)
		if !errors.Is(err, ErrStopped) || !strings.Contains(err.Error(), "metadata") || !strings.Contains(err.Error(), "created_by") {
			t.Fatalf("import = %v, want ErrStopped naming the fields", err)
		}
		if !strings.Contains(metadata(tg), "local") {
			t.Error("fail overwrote the target's version")
		}
		// The batch holding the conflict was not written: 2.0.0 is in it.
		if _, err := tg.store.GetHostedVersion(t.Context(), "npm-internal", "pkg", "2.0.0"); !errors.Is(err, meta.ErrNotFound) {
			t.Errorf("a version of the stopped batch was written: %v", err)
		}
		// Earlier kinds' batches stay.
		if _, err := tg.store.GetRuntimeRule(t.Context(), "young"); err != nil {
			t.Errorf("an earlier batch was rolled back: %v", err)
		}
		runs, _ := tg.store.ListBundleImports(t.Context(), "", 0)
		if len(runs) != 1 || runs[0].State != meta.BundleImportFailed || !strings.Contains(runs[0].Error, "metadata") {
			t.Errorf("runs = %+v", runs)
		}
	})
	t.Run("skip", func(t *testing.T) {
		tg := conflictingTarget(t)
		opts := tg.opts(s.pub)
		opts.SkipPublishPolicy, opts.OnConflict = true, ConflictSkip
		rep, err := tg.importBytes(b, opts)
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Conflicts) != 1 || rep.Conflicts[0].Kind != record.KindHostedVersion || rep.Counts[record.KindHostedVersion].Conflicts != 1 {
			t.Errorf("conflicts = %+v", rep.Conflicts)
		}
		if !strings.Contains(metadata(tg), "local") {
			t.Error("skip overwrote the target's version")
		}
		if _, err := tg.store.GetHostedVersion(t.Context(), "npm-internal", "pkg", "2.0.0"); err != nil {
			t.Errorf("skip did not write the rest: %v", err)
		}
	})
	t.Run("replace", func(t *testing.T) {
		tg := conflictingTarget(t)
		opts := tg.opts(s.pub)
		opts.SkipPublishPolicy, opts.OnConflict = true, ConflictReplace
		rep, err := tg.importBytes(b, opts)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(metadata(tg), "local") || len(rep.Conflicts) != 0 {
			t.Errorf("replace kept the target's version: %s, %+v", metadata(tg), rep.Conflicts)
		}
		v, _ := tg.store.GetHostedVersion(t.Context(), "npm-internal", "pkg", "1.0.0")
		if v.CreatedBy != "alice" {
			t.Errorf("replaced version by %q, want the source's actor", v.CreatedBy)
		}
		if !strings.Contains(tg.audit.String(), "override") {
			t.Error("replacing under disable_redeploy was not audited as an override")
		}
	})
}

// TestImportPolicyRefusal: the target's publish-stage rule refuses the
// versions it would refuse a client, under each conflict mode, and
// SkipPublishPolicy lifts it.
func TestImportPolicyRefusal(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	cfg := func(t *testing.T, dryRun bool) *config.Config {
		extra := "policy: [decade]"
		if dryRun {
			extra += ", dry_run: true"
		}
		return importConfig(t, map[string]string{"decade": "type: min-age, min_age: 87600h"}, map[string]string{"npm-internal": extra})
	}
	t.Run("fail", func(t *testing.T) {
		tg := newTarget(t, cfg(t, false))
		_, err := tg.importBytes(b, tg.opts(s.pub))
		if !errors.Is(err, ErrStopped) || !strings.Contains(err.Error(), "decade") {
			t.Fatalf("import = %v, want a stop naming the rule", err)
		}
		if acts := tg.auditActions(t); !slices.Contains(acts, meta.ActionImportRefuse) {
			t.Errorf("audit %v lacks import_refuse", acts)
		}
	})
	for _, mode := range []OnConflict{ConflictSkip, ConflictReplace} {
		t.Run(string(mode), func(t *testing.T) {
			tg := newTarget(t, cfg(t, false))
			opts := tg.opts(s.pub)
			opts.OnConflict = mode
			rep, err := tg.importBytes(b, opts)
			if err != nil {
				t.Fatal(err)
			}
			if c := rep.Counts[record.KindHostedVersion]; c.Refused != 2 || c.Written != 2 {
				t.Errorf("versions %+v: want pkg's two refused, the others written", c)
			}
			if _, err := tg.store.GetHostedVersion(t.Context(), "npm-internal", "pkg", "1.0.0"); !errors.Is(err, meta.ErrNotFound) {
				t.Errorf("a refused version was written: %v", err)
			}
			tags, _ := tg.store.GetHostedDistTags(t.Context(), "npm-internal", "pkg")
			if len(tags) != 0 {
				t.Errorf("the dist-tag naming a refused version was written: %v", tags)
			}
			if rep.Counts[record.KindHostedDistTag].Refused == 0 {
				t.Error("the dist-tag of the refused version was not counted refused")
			}
			if r := rep.Refusals[0]; r.Rule != "decade" || r.Stage == "" || r.Repo != "npm-internal" {
				t.Errorf("refusal %+v", r)
			}
		})
	}
	t.Run("skip-publish-policy", func(t *testing.T) {
		tg := newTarget(t, cfg(t, false))
		opts := tg.opts(s.pub)
		opts.SkipPublishPolicy = true
		rep, err := tg.importBytes(b, opts)
		if err != nil || len(rep.Refusals) != 0 {
			t.Fatalf("import = %+v, %v", rep, err)
		}
		runs, _ := tg.store.ListBundleImports(t.Context(), "", 0)
		if !strings.Contains(string(runs[0].Options), `"skip_publish_policy":true`) {
			t.Errorf("the override is not recorded on the run: %s", runs[0].Options)
		}
		if !strings.Contains(tg.audit.String(), `"skip_publish_policy":true`) {
			t.Error("the override is not audited")
		}
	})
	t.Run("dry-run", func(t *testing.T) {
		tg := newTarget(t, cfg(t, true))
		rep, err := tg.importBytes(b, tg.opts(s.pub))
		if err != nil || len(rep.Refusals) != 0 || len(rep.DryRun) == 0 {
			t.Fatalf("import = %+v, %v; want would-be refusals only", rep, err)
		}
	})
}

// quotaOf refuses every unit of one repository.
type quotaOf string

func (q quotaOf) CheckImport(_ context.Context, repo config.Repository, _, add int64) error {
	if repo.Name == string(q) {
		return fmt.Errorf("repository %s would exceed its quota by %d bytes: %w", q, add, ErrOverQuota)
	}
	return nil
}

// TestImportQuotaRefusal: a quota refusal is handled as a policy refusal
// under each conflict mode, and IgnoreQuota lifts it.
func TestImportQuotaRefusal(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	for _, mode := range []OnConflict{ConflictFail, ConflictSkip, ConflictReplace} {
		t.Run(string(mode), func(t *testing.T) {
			tg := newTarget(t, importConfig(t, nil, nil))
			opts := tg.opts(s.pub)
			opts.OnConflict, opts.Quota = mode, quotaOf("files")
			rep, err := tg.importBytes(b, opts)
			if mode == ConflictFail {
				if !errors.Is(err, ErrStopped) || !strings.Contains(err.Error(), "quota") {
					t.Fatalf("import = %v, want a quota stop", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c := rep.Counts[record.KindHostedFile]; c.Refused != 1 || rep.Refusals[0].Stage != "quota" {
				t.Errorf("generic files %+v, refusals %+v", c, rep.Refusals)
			}
		})
	}
	t.Run("ignore-quota", func(t *testing.T) {
		tg := newTarget(t, importConfig(t, nil, nil))
		opts := tg.opts(s.pub)
		opts.Quota, opts.IgnoreQuota = quotaOf("files"), true
		rep, err := tg.importBytes(b, opts)
		if err != nil || rep.Counts[record.KindHostedFile].Written != 1 {
			t.Fatalf("import = %+v, %v", rep, err)
		}
	})
	// A quota check that fails (not a refusal) fails the import in every
	// mode: skip must not silently leave content out.
	t.Run("check fails", func(t *testing.T) {
		tg := newTarget(t, importConfig(t, nil, nil))
		opts := tg.opts(s.pub)
		opts.OnConflict, opts.Quota = ConflictSkip, failingQuota{}
		if _, err := tg.importBytes(b, opts); !errors.Is(err, errInjected) {
			t.Fatalf("import = %v, want the check's error", err)
		}
	})
}

// failingQuota cannot decide.
type failingQuota struct{}

func (failingQuota) CheckImport(context.Context, config.Repository, int64, int64) error {
	return errInjected
}

// TestImportResume: a crash between batches leaves the run failed at its
// last committed batch; the next run resumes after it and finishes.
func TestImportResume(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, nil, nil))
	opts := tg.opts(s.pub)
	opts.SkipPublishPolicy, opts.BatchSize = true, 1
	crash := errors.New("crash")
	opts.beforeWrite = func(kind string, n int) error {
		if kind == record.KindHostedVersion && n > 6 {
			return crash
		}
		return nil
	}
	if _, err := tg.importBytes(b, opts); !errors.Is(err, crash) {
		t.Fatalf("first run = %v", err)
	}
	runs, _ := tg.store.ListBundleImports(t.Context(), "", 0)
	if len(runs) != 1 || runs[0].State != meta.BundleImportFailed || runs[0].ProgressKind == "" {
		t.Fatalf("runs after the crash = %+v", runs)
	}
	opts.beforeWrite = nil
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Resumed || rep.Counts[record.KindAttestation].Resumed == 0 {
		t.Errorf("second run did not resume: %+v", rep.Counts)
	}
	src := decodeAll(t, b)
	back := &source{t: t, store: tg.store, blobs: tg.blobs, repos: s.repos, key: s.key, pub: s.pub}
	got := decodeAll(t, fullExport(back))
	if !reflect.DeepEqual(src[record.KindHostedVersion], got[record.KindHostedVersion]) ||
		!reflect.DeepEqual(src[record.KindOCITag], got[record.KindOCITag]) {
		t.Error("the resumed import does not hold the bundle's content")
	}
}

// TestImportRefusesBeforeWrite: a bundle that fails verification or the
// preflight is refused with nothing written.
func TestImportRefusesBeforeWrite(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	empty := func(t *testing.T, tg *target) {
		t.Helper()
		runs, _ := tg.store.ListBundleImports(t.Context(), "", 0)
		snap, _ := tg.store.RuntimeSnapshot(t.Context())
		if len(runs) != 0 || len(snap.Rules) != 0 {
			t.Errorf("something was written: runs %v, rules %v", runs, snap.Rules)
		}
		ds, _ := tg.store.ListReferencedDigests(t.Context(), blob.Digest{}, 10)
		if len(ds) != 0 {
			t.Errorf("references written: %v", ds)
		}
	}
	tampered := bytes.Clone(b)
	i := bytes.Index(tampered, []byte("generic file"))
	tampered[i] ^= 1
	cases := []struct {
		name   string
		bundle []byte
		cfg    *config.Config
		mod    func(*ImportOptions)
		want   error
	}{
		{"tampered blob", tampered, nil, nil, ErrInvalid},
		{"untrusted key", b, nil, func(o *ImportOptions) { o.TrustedKeys = nil }, ErrInvalid},
		{"missing repository", b, nil, func(o *ImportOptions) {
			c := *o.Config
			c.Repositories = slices.DeleteFunc(slices.Clone(c.Repositories), func(r config.Repository) bool { return r.Name == "images" })
			o.Config = &c
		}, ErrPreflight},
		{"wrong type", b, nil, func(o *ImportOptions) {
			c := *o.Config
			c.Repositories = slices.Clone(c.Repositories)
			for i := range c.Repositories {
				if c.Repositories[i].Name == "files" {
					c.Repositories[i].Format = config.FormatNPM
				}
			}
			o.Config = &c
		}, ErrPreflight},
		{"runtime repositories off", b, nil, func(o *ImportOptions) {
			c := *o.Config
			c.RuntimeRepositories.Enabled = false
			o.Config = &c
		}, ErrPreflight},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tg := newTarget(t, importConfig(t, nil, nil))
			opts := tg.opts(s.pub)
			if c.mod != nil {
				c.mod(&opts)
			}
			if _, err := tg.importBytes(c.bundle, opts); !errors.Is(err, c.want) {
				t.Fatalf("import = %v, want %v", err, c.want)
			}
			empty(t, tg)
		})
	}
	t.Run("not seekable", func(t *testing.T) {
		tg := newTarget(t, importConfig(t, nil, nil))
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close(); _ = w.Close() }()
		if _, err := Import(t.Context(), r, tg.opts(s.pub)); !errors.Is(err, ErrNotSeekable) {
			t.Fatalf("import from a pipe = %v", err)
		}
	})
}

// TestImportInvalidRuntimeConfig: a runtime rule or repository that does
// not validate against the target's file is refused at preflight.
func TestImportInvalidRuntimeConfig(t *testing.T) {
	s := importableSource(t)
	ctx := t.Context()
	r, _ := s.store.GetRuntimeRule(ctx, "young")
	if _, err := s.store.UpdateRuntimeRule(ctx, meta.RuntimeRuleWrite{Name: "young", Version: r.Version,
		Spec: []byte(`{"name":"young","type":"no-such-type"}`), Actor: "admin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	tg := newTarget(t, importConfig(t, nil, nil))
	_, err := tg.importBytes(fullExport(s), tg.opts(s.pub))
	if !errors.Is(err, ErrPreflight) || !strings.Contains(err.Error(), "young") {
		t.Fatalf("import = %v", err)
	}
}

// TestImportOptionsRequired checks the options Import needs.
func TestImportOptionsRequired(t *testing.T) {
	tg := newTarget(t, importConfig(t, nil, nil))
	f, err := os.CreateTemp(t.TempDir(), "b")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	for _, o := range []ImportOptions{
		{},
		{Store: tg.store, Blobs: tg.blobs, Config: tg.cfg},
		{Store: tg.store, Blobs: tg.blobs, Config: tg.cfg, SkipPublishPolicy: true, OnConflict: "merge"},
	} {
		if _, err := Import(t.Context(), f, o); err == nil {
			t.Errorf("Import(%+v) succeeded", o)
		}
	}
	if _, err := ParseOnConflict("merge"); err == nil {
		t.Error("ParseOnConflict accepted merge")
	}
}

// lockedStore holds the import lock elsewhere.
type lockedStore struct{ meta.Store }

func (lockedStore) TryLock(context.Context, string) (func(), bool, error) { return nil, false, nil }

// TestImportLocked: a second import waits for no one; it fails.
func TestImportLocked(t *testing.T) {
	s := importableSource(t)
	tg := newTarget(t, importConfig(t, nil, nil))
	opts := tg.opts(s.pub)
	opts.Store = lockedStore{tg.store}
	if _, err := tg.importBytes(fullExport(s), opts); !errors.Is(err, ErrLocked) {
		t.Fatalf("import = %v, want ErrLocked", err)
	}
}

// TestImportGCRace: a blob import copied and pinned is not swept by a GC
// mark between the copy and the batch's write, however long after the
// Put's own pin lapsed.
func TestImportGCRace(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, nil, nil))
	clock := t0
	tg.store.SetGCClock(func() time.Time { return clock })
	d := blob.Sum([]byte("generic file"))
	opts := tg.opts(s.pub)
	opts.SkipPublishPolicy, opts.PinTTL = true, 72*time.Hour
	marked := false
	opts.beforeWrite = func(kind string, _ int) error {
		if kind != record.KindHostedFile {
			return nil
		}
		clock = t0.Add(25 * time.Hour)
		n, err := tg.store.MarkBlobs(context.Background(), []meta.GCMark{{Digest: d, Size: 12, MTime: t0.Add(-48 * time.Hour)}})
		if err != nil {
			return err
		}
		marked = n > 0
		return nil
	}
	if _, err := tg.importBytes(b, opts); err != nil {
		t.Fatal(err)
	}
	if marked {
		t.Error("GC marked a blob the import had pinned")
	}
	if f, err := tg.store.GetHostedFile(t.Context(), "files", "docs/readme.txt"); err != nil || f.Digest != d {
		t.Errorf("generic file = %+v, %v", f, err)
	}
}

// TestImportRetentionClock: imported units get an access row at the
// import, so retention's unused_for does not see them as long unused.
func TestImportRetentionClock(t *testing.T) {
	s := importableSource(t)
	tg := newTarget(t, importConfig(t, nil, nil))
	opts := tg.opts(s.pub)
	opts.SkipPublishPolicy = true
	if _, err := tg.importBytes(fullExport(s), opts); err != nil {
		t.Fatal(err)
	}
	for _, u := range [][3]string{{"npm-proxy", "left-pad", "1.3.0"}, {"npm-internal", "pkg", "2.0.0"}, {"files", "docs/readme.txt", ""}} {
		at, err := tg.store.GetAccess(t.Context(), u[0], u[1], u[2])
		if err != nil || !at.Equal(t0.Add(48*time.Hour)) {
			t.Errorf("access of %v = %v, %v; want the import time", u, at, err)
		}
	}
}

// TestImportOCIDependents: a refused manifest refuses the index listing
// it and the tag naming the index.
func TestImportOCIDependents(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	// The OCI push path judges the publish stage, where a licence rule
	// applies: an image declares none.
	tg := newTarget(t, importConfig(t, map[string]string{"mit": "type: licence, licence: {allow: [MIT], on_unknown: deny}"},
		map[string]string{"images": "policy: [mit]"}))
	opts := tg.opts(s.pub)
	opts.OnConflict = ConflictSkip
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatal(err)
	}
	if c := rep.Counts[record.KindOCIManifest]; c.Refused != 3 || c.Written != 0 {
		t.Errorf("manifests %+v", c)
	}
	if c := rep.Counts[record.KindOCITag]; c.Refused != 1 {
		t.Errorf("tags %+v", c)
	}
	if _, err := tg.store.GetOCITag(t.Context(), "images", "app", "v1"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("tag of a refused index = %v", err)
	}
}
