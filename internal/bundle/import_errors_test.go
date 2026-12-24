package bundle

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// flakyStore fails the first PutHosted with err, once.
type flakyStore struct {
	meta.Store
	err   error
	calls *int
}

func (f flakyStore) PutHosted(ctx context.Context, p meta.HostedPublish) (meta.HostedPutResult, error) {
	*f.calls++
	if *f.calls == 1 {
		return meta.HostedPutResult{}, f.err
	}
	return f.Store.PutHosted(ctx, p)
}

// TestImportRetriesLapsedPin: a batch whose pin lapsed before it
// committed is retried once, re-pinning; other write errors fail the run
// cleanly, and a concurrent client write is a conflict.
func TestImportRetriesLapsedPin(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	run := func(t *testing.T, err error, mode OnConflict) (*ImportReport, *target, error) {
		tg := newTarget(t, importConfig(t, nil, nil))
		calls := 0
		opts := tg.opts(s.pub)
		opts.SkipPublishPolicy, opts.OnConflict, opts.Audit = true, mode, nil
		opts.Store = flakyStore{Store: tg.store, err: err, calls: &calls}
		rep, ierr := tg.importBytes(b, opts)
		return rep, tg, ierr
	}
	t.Run("lapsed pin", func(t *testing.T) {
		rep, tg, err := run(t, fmt.Errorf("guard: %w", meta.ErrBlobUnpinned), ConflictFail)
		if err != nil || rep.Counts[record.KindHostedVersion].Written != 4 {
			t.Fatalf("import = %+v, %v", rep, err)
		}
		if _, err := tg.store.GetHostedVersion(t.Context(), "npm-internal", "pkg", "1.0.0"); err != nil {
			t.Error(err)
		}
	})
	t.Run("store failure", func(t *testing.T) {
		_, tg, err := run(t, errors.New("disk on fire"), ConflictFail)
		if err == nil || !strings.Contains(err.Error(), "disk on fire") {
			t.Fatalf("import = %v", err)
		}
		runs, _ := tg.store.ListBundleImports(t.Context(), "", 0)
		if len(runs) != 1 || runs[0].State != meta.BundleImportFailed {
			t.Errorf("runs = %+v", runs)
		}
	})
	t.Run("concurrent write", func(t *testing.T) {
		exists := &meta.ExistsError{Repo: "npm-internal", Name: "pkg", Version: "1.0.0"}
		if _, _, err := run(t, exists, ConflictFail); !errors.Is(err, ErrStopped) {
			t.Errorf("fail: %v", err)
		}
		rep, _, err := run(t, exists, ConflictSkip)
		if err != nil || rep.Counts[record.KindHostedVersion].Conflicts != 1 {
			t.Errorf("skip: %+v, %v", rep, err)
		}
	})
}

// TestImportRuntimeAndFileConflicts: runtime rows and generic files that
// differ are conflicts too; a runtime group's members resolve against the
// target's file and the bundle's repositories.
func TestImportRuntimeAndFileConflicts(t *testing.T) {
	s := importableSource(t)
	ctx := t.Context()
	if _, err := s.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm-rt-group",
		Spec:       []byte(`{"name":"npm-rt-group","format":"npm","type":"group","group":{"members":["npm-internal","npm-runtime"]}}`),
		MemberRefs: []string{"npm-runtime"}, Actor: "admin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, nil, nil))
	if _, err := tg.store.CreateRuntimeRule(ctx, meta.RuntimeRuleWrite{Name: "young",
		Spec: []byte(`{"name":"young","type":"min-age","min_age":"2s"}`), Actor: "bob", Time: t0}); err != nil {
		t.Fatal(err)
	}
	content := "other generic file"
	info, err := tg.blobs.Put(ctx, strings.NewReader(content), blob.Sum([]byte(content)))
	if err != nil {
		t.Fatal(err)
	}
	f := newSource(t).file("docs/readme.txt", content)
	f.Pin = info.Pin
	if _, err := tg.store.PutHosted(ctx, meta.HostedPublish{Repo: "files", Name: f.Path, Files: []meta.HostedFile{f}, Actor: "bob", Time: t0}); err != nil {
		t.Fatal(err)
	}
	opts := tg.opts(s.pub)
	opts.OnConflict, opts.SkipPublishPolicy = ConflictSkip, true
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Counts[record.KindRuntimeRule].Conflicts != 1 || rep.Counts[record.KindHostedFile].Conflicts != 1 {
		t.Errorf("counts rule %+v file %+v", rep.Counts[record.KindRuntimeRule], rep.Counts[record.KindHostedFile])
	}
	if g, err := tg.store.GetRuntimeRepository(ctx, "npm-rt-group"); err != nil || g.CreatedBy != "admin" {
		t.Errorf("group = %+v, %v; counts %+v, conflicts %v", g, err, *rep.Counts[record.KindRuntimeRepository], rep.Conflicts)
	}
	opts.OnConflict = ConflictReplace
	if rep, err = tg.importBytes(b, opts); err != nil || rep.Counts[record.KindRuntimeRule].Written != 1 {
		t.Fatalf("replace = %+v, %v", rep, err)
	}
	if r, _ := tg.store.GetRuntimeRule(ctx, "young"); !strings.Contains(string(r.Spec), `"1s"`) {
		t.Errorf("replaced rule = %s", r.Spec)
	}
}

// TestImportUnsigned: an unsigned bundle is refused unless AllowUnsigned,
// which the run records; its runtime configuration is refused even then
// (B2).
func TestImportUnsigned(t *testing.T) {
	s := importableSource(t)
	opts := s.opts()
	opts.Repos, opts.Signers, opts.Unsigned = []string{"npm-internal", "files"}, nil, true
	b, _ := s.export(opts)
	tg := newTarget(t, importConfig(t, nil, nil))
	io := tg.opts(s.pub)
	io.SkipPublishPolicy = true
	if _, err := tg.importBytes(b, io); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unsigned without AllowUnsigned = %v", err)
	}
	io.AllowUnsigned = true
	rep, err := tg.importBytes(b, io)
	if err != nil || !rep.Unsigned || rep.KeyID != "" {
		t.Fatalf("import = %+v, %v", rep, err)
	}
	runs, _ := tg.store.ListBundleImports(t.Context(), "", 0)
	if !strings.Contains(string(runs[0].Options), `"allow_unsigned":true`) {
		t.Errorf("options = %s", runs[0].Options)
	}
	opts.IncludeConfig = true
	withConfig, _ := s.export(opts)
	tg = newTarget(t, importConfig(t, nil, nil))
	if _, err := tg.importBytes(withConfig, io); !errors.Is(err, ErrPreflight) || !strings.Contains(err.Error(), "never imported unsigned") {
		t.Fatalf("unsigned configuration with ImportConfig = %v", err)
	}
	if _, err := tg.store.GetRuntimeRule(t.Context(), "young"); err == nil {
		t.Error("a runtime rule from an unsigned bundle was written")
	}
}

// TestImportConfigNeedsFlags (B2): runtime configuration is refused at
// the preflight, with nothing written, unless ImportConfig (and, for
// federation rules, ImportFederation) is set; each row written is
// audited.
func TestImportConfigNeedsFlags(t *testing.T) {
	s := newSource(t)
	s.seed()
	r, err := s.store.GetRuntimeRule(t.Context(), "young")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.UpdateRuntimeRule(t.Context(), meta.RuntimeRuleWrite{Name: "young", Version: r.Version,
		Spec: []byte(`{"name":"young","type":"min-age","min_age":"1s"}`), Actor: "admin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	fr, err := s.store.GetFederationRule(t.Context(), "ci")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.UpdateFederationRule(t.Context(), meta.FederationRuleWrite{Name: "ci", Version: fr.Version,
		Spec: []byte(`{"name":"ci","issuer":"https://ci.example","audience":"stowhouse","jwks_url":"https://ci.example/jwks",` +
			`"claims":{"repository":"acme/app"},"repositories":["npm-internal"],"scopes":["read","write"]}`), Actor: "admin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	b := fullExport(s)
	for name, tc := range map[string]struct {
		config, federation bool
		want               string
	}{
		"no flags":        {false, false, "-import-config"},
		"config only":     {true, false, "-import-federation"},
		"federation only": {false, true, "-import-config"},
	} {
		t.Run(name, func(t *testing.T) {
			tg := newTarget(t, importConfig(t, nil, nil))
			opts := tg.opts(s.pub)
			opts.SkipPublishPolicy, opts.ImportConfig, opts.ImportFederation = true, tc.config, tc.federation
			if _, err := tg.importBytes(b, opts); !errors.Is(err, ErrPreflight) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("import = %v, want a preflight refusal naming %s", err, tc.want)
			}
			if _, err := tg.store.GetFederationRule(t.Context(), "ci"); err == nil {
				t.Error("a federation rule was written")
			}
			if runs, _ := tg.store.ListBundleImports(t.Context(), "", 0); len(runs) != 0 {
				t.Errorf("runs = %+v", runs)
			}
		})
	}
	t.Run("both", func(t *testing.T) {
		tg := newTarget(t, importConfig(t, nil, nil))
		opts := tg.opts(s.pub)
		opts.SkipPublishPolicy = true
		if _, err := tg.importBytes(b, opts); err != nil {
			t.Fatal(err)
		}
		if _, err := tg.store.GetFederationRule(t.Context(), "ci"); err != nil {
			t.Error(err)
		}
		audited := 0
		for _, l := range strings.Split(tg.audit.String(), "\n") {
			if strings.Contains(l, `"action":"import"`) && strings.Contains(l, "federation_rule/ci") {
				audited++
			}
		}
		if audited != 1 {
			t.Errorf("federation rule audited %d times:\n%s", audited, tg.audit.String())
		}
	})
}

// TestPreflightTypes: each kind needs its repository type and format.
func TestPreflightTypes(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	for name, tc := range map[string]struct {
		repo   string
		change func(*config.Repository)
	}{
		"hosted into a proxy": {"npm-internal", func(r *config.Repository) {
			r.Type, r.Upstream = config.TypeProxy, config.Upstream{URL: "https://x.example"}
		}},
		"versions into oci":  {"npm-internal", func(r *config.Repository) { r.Format = config.FormatOCI }},
		"artifact into pypi": {"npm-proxy", func(r *config.Repository) { r.Format = config.FormatPyPI }},
	} {
		t.Run(name, func(t *testing.T) {
			tg := newTarget(t, importConfig(t, nil, nil))
			c := *tg.cfg
			c.Repositories = slices.Clone(c.Repositories)
			for i := range c.Repositories {
				if c.Repositories[i].Name == tc.repo {
					tc.change(&c.Repositories[i])
				}
			}
			opts := tg.opts(s.pub)
			opts.Config = &c
			if _, err := tg.importBytes(b, opts); !errors.Is(err, ErrPreflight) {
				t.Errorf("import = %v, want ErrPreflight", err)
			}
		})
	}
}

// TestFileClaims lists the file's hosted repositories' claims.
func TestFileClaims(t *testing.T) {
	tg := newTarget(t, importConfig(t, nil, nil))
	if _, err := tg.store.ImportHostedClaim(t.Context(), meta.HostedClaim{Repo: "npm-internal", Name: "pkg", ClaimedAt: t0, ClaimedBy: "a"}); err != nil {
		t.Fatal(err)
	}
	c := fileClaims{store: tg.store, cfg: tg.cfg}
	got, err := c.HostedClaims(t.Context(), config.FormatNPM)
	if err != nil || len(got) != 1 || got[0].Name != "pkg" || c.ClaimGeneration() != 0 {
		t.Errorf("claims = %+v, %v", got, err)
	}
	if got, err := c.HostedClaims(t.Context(), "cargo"); err != nil || got != nil {
		t.Errorf("no repositories = %+v, %v", got, err)
	}
	if !sameJSON([]byte(`{"a":1, "b":2}`), []byte(`{"b":2,"a":1}`)) || sameJSON([]byte(`not json`), []byte(`not JSON`)) {
		t.Error("sameJSON")
	}
}
