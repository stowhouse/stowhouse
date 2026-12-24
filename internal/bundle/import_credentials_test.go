package bundle

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// TestImportRuntimeCredentials: a bundle's runtime proxy with upstream
// credentials is imported only when the target lists its variable and,
// with ImportOptions.CredentialEnv, when the variable is set and usable
// there (ADR 0022); a refusal writes nothing and names no value.
func TestImportRuntimeCredentials(t *testing.T) {
	s := importableSource(t)
	ctx := t.Context()
	if _, err := s.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm-private", Actor: "admin", Time: t0,
		Spec: []byte(`{"name":"npm-private","format":"npm","type":"proxy","upstream":{"url":"https://npm.corp.example","credentials":{"token_env":"RT_TOKEN"}}}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm-private-group", Actor: "admin", Time: t0,
		Spec:       []byte(`{"name":"npm-private-group","format":"npm","type":"group","group":{"members":["npm-private"]}}`),
		MemberRefs: []string{"npm-private"}}); err != nil {
		t.Fatal(err)
	}
	b := fullExport(s)

	for _, tc := range []struct {
		name   string
		listed bool
		env    map[string]string // nil: no CredentialEnv
		want   string            // "" imports
	}{
		{"not listed", false, map[string]string{"RT_TOKEN": "tok-value"}, "runtime_repositories.credential_env"},
		{"unset", true, map[string]string{}, "RT_TOKEN is unset or empty"},
		{"malformed", true, map[string]string{"RT_TOKEN": "tok-value\n"}, "RT_TOKEN holds no valid bearer token"},
		{"set", true, map[string]string{"RT_TOKEN": "tok-value"}, ""},
		{"check skipped", true, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := importConfig(t, nil, nil)
			if tc.listed {
				cfg.RuntimeRepositories.CredentialEnv = []string{"RT_TOKEN"}
			}
			tg := newTarget(t, cfg)
			opts := tg.opts(s.pub)
			opts.OnConflict, opts.SkipPublishPolicy = ConflictReplace, true
			if tc.env != nil {
				opts.CredentialEnv = func(k string) string { return tc.env[k] }
			}
			_, err := tg.importBytes(b, opts)
			_, getErr := tg.store.GetRuntimeRepository(ctx, "npm-private")
			_, groupErr := tg.store.GetRuntimeRepository(ctx, "npm-private-group")
			if tc.want == "" {
				if err != nil || getErr != nil || groupErr != nil {
					t.Fatalf("import: %v; stored: %v, %v", err, getErr, groupErr)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "tok-value") {
				t.Errorf("import err = %v, want one containing %q and no value", err, tc.want)
			}
			if getErr == nil || groupErr == nil {
				t.Errorf("a refused import stored the proxy (%v) or its group (%v)", getErr, groupErr)
			}
		})
	}
}

// TestImportKeepsExistingCredentialedProxy: a proxy the target already
// holds stays a repository the bundle's content may go to when its
// credential variable is unset where the import runs: the check judges
// what the import writes, not what the target has.
func TestImportKeepsExistingCredentialedProxy(t *testing.T) {
	ctx := t.Context()
	cfg := importConfig(t, nil, nil)
	cfg.RuntimeRepositories.CredentialEnv = []string{"RT_TOKEN"}
	tg := newTarget(t, cfg)
	if _, err := tg.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm-private", Actor: "admin", Time: t0,
		Spec: []byte(`{"name":"npm-private","format":"npm","type":"proxy","upstream":{"url":"https://npm.corp.example","credentials":{"token_env":"RT_TOKEN"}}}`)}); err != nil {
		t.Fatal(err)
	}
	im := &importer{opts: ImportOptions{Store: tg.store, Config: cfg, CredentialEnv: func(string) string { return "" }}}
	if err := im.resolveConfig(ctx); err != nil {
		t.Fatalf("resolveConfig: %v", err)
	}
	if _, ok := im.repos["npm-private"]; !ok {
		t.Error("the target's proxy is not among the repositories the import may write content to")
	}
}

// TestImportRecordsCredentialEnvCheck: whether the run checked credential
// variables is among its recorded options, which decide whether a later
// run resumes it, and in its audit event.
func TestImportRecordsCredentialEnvCheck(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	for _, skip := range []bool{false, true} {
		tg := newTarget(t, importConfig(t, nil, nil))
		opts := tg.opts(s.pub)
		opts.SkipPublishPolicy = true
		if !skip {
			opts.CredentialEnv = func(string) string { return "" }
		}
		rep, err := tg.importBytes(b, opts)
		if err != nil {
			t.Fatal(err)
		}
		runs, err := tg.store.ListBundleImports(t.Context(), rep.BundleID, 1)
		if err != nil || len(runs) != 1 {
			t.Fatalf("runs = %v, %v", runs, err)
		}
		if got := strings.Contains(string(runs[0].Options), `"skip_credential_env_check":true`); got != skip {
			t.Errorf("skip %v: options = %s", skip, runs[0].Options)
		}
		if err := tg.rec.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf(`"skip_credential_env_check":%v`, skip); !strings.Contains(tg.audit.String(), want) {
			t.Errorf("skip %v: the audit log lacks %s", skip, want)
		}
	}
}

// TestImportReplaysIdenticalCredentialedProxy: with OnConflict replace, a
// proxy the target already holds as the bundle has it is not written, so
// a replay of the bundle passes where its credential variable is unset;
// one the target holds differently would be replaced and is still
// checked.
func TestImportReplaysIdenticalCredentialedProxy(t *testing.T) {
	s := importableSource(t)
	ctx := t.Context()
	if _, err := s.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm-private", Actor: "admin", Time: t0,
		Spec: []byte(`{"name":"npm-private","format":"npm","type":"proxy","upstream":{"url":"https://npm.corp.example","credentials":{"token_env":"RT_TOKEN"}}}`)}); err != nil {
		t.Fatal(err)
	}
	b := fullExport(s)
	cfg := importConfig(t, nil, nil)
	cfg.RuntimeRepositories.CredentialEnv = []string{"RT_TOKEN"}
	tg := newTarget(t, cfg)
	opts := tg.opts(s.pub)
	opts.OnConflict, opts.SkipPublishPolicy = ConflictReplace, true
	opts.CredentialEnv = func(string) string { return "tok-value" }
	if _, err := tg.importBytes(b, opts); err != nil {
		t.Fatalf("first import: %v", err)
	}
	before, err := tg.store.GetRuntimeRepository(ctx, "npm-private")
	if err != nil {
		t.Fatal(err)
	}

	opts.CredentialEnv = func(string) string { return "" }
	if _, err := tg.importBytes(b, opts); err != nil {
		t.Fatalf("replay without the variable: %v", err)
	}
	after, err := tg.store.GetRuntimeRepository(ctx, "npm-private")
	if err != nil || after.Version != before.Version {
		t.Fatalf("the replay wrote the identical proxy: version %d -> %d, %v", before.Version, after.Version, err)
	}

	// Held differently: the replay would replace it, so it is checked.
	if _, err := tg.store.ImportRuntimeRepository(ctx, meta.RuntimeImport{Name: "npm-private", Actor: "admin", Time: t0, Replace: true,
		Spec:      []byte(`{"name":"npm-private","format":"npm","type":"proxy","upstream":{"url":"https://other.corp.example","credentials":{"token_env":"RT_TOKEN"}}}`),
		CreatedBy: "admin", CreatedAt: t0, UpdatedBy: "admin", UpdatedAt: t0}); err != nil {
		t.Fatal(err)
	}
	if _, err := tg.importBytes(b, opts); err == nil || !strings.Contains(err.Error(), "RT_TOKEN is unset or empty") {
		t.Fatalf("replay over a different proxy without the variable: %v, want a refusal", err)
	}
	if cur, err := tg.store.GetRuntimeRepository(ctx, "npm-private"); err != nil || !strings.Contains(string(cur.Spec), "other.corp.example") {
		t.Errorf("the refused replay changed the proxy: %s, %v", cur.Spec, err)
	}
}

// TestImportValidatesIdenticalRepositoryAgainstReplacedRule: a repository
// the target holds as the bundle has it is still validated against the
// configuration the import leaves, so a bundle that replaces the rule it
// names with one the target cannot serve it with is refused before
// anything is written. Only the credential variables of such a
// repository go unchecked.
func TestImportValidatesIdenticalRepositoryAgainstReplacedRule(t *testing.T) {
	s := importableSource(t)
	ctx := t.Context()
	cfg := importConfig(t, nil, nil)
	cfg.OSV.Enabled = false
	tg := newTarget(t, cfg)
	opts := tg.opts(s.pub)
	opts.OnConflict, opts.SkipPublishPolicy = ConflictReplace, true
	if _, err := tg.importBytes(fullExport(s), opts); err != nil {
		t.Fatalf("first import: %v", err)
	}
	before, err := tg.store.GetRuntimeRule(ctx, "young")
	if err != nil {
		t.Fatal(err)
	}

	// The source's rule becomes one that needs OSV, which the target has
	// not enabled; the repository naming it is unchanged.
	r, err := s.store.GetRuntimeRule(ctx, "young")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.UpdateRuntimeRule(ctx, meta.RuntimeRuleWrite{Name: "young", Version: r.Version,
		Spec: []byte(`{"name":"young","type":"osv-malicious"}`), Actor: "admin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	_, err = tg.importBytes(fullExport(s), opts)
	if err == nil || !strings.Contains(err.Error(), `runtime repository "npm-runtime"`) || !strings.Contains(err.Error(), "osv.enabled") {
		t.Fatalf("import err = %v, want a refusal of npm-runtime naming osv.enabled", err)
	}
	if after, err := tg.store.GetRuntimeRule(ctx, "young"); err != nil || after.Version != before.Version {
		t.Errorf("the refused import replaced the rule: version %d -> %d, %v", before.Version, after.Version, err)
	}
}

// changingStore is a target an admin changes between the import's
// preflight and its writes: after the runtime snapshot the preflight
// reads, it runs change once.
type changingStore struct {
	meta.Store
	change func()
}

func (c *changingStore) RuntimeSnapshot(ctx context.Context) (meta.RuntimeState, error) {
	st, err := c.Store.RuntimeSnapshot(ctx)
	if c.change != nil {
		c.change()
		c.change = nil
	}
	return st, err
}

// TestImportChecksCredentialsWhenItWrites: the import lock does not keep
// an admin from changing the target. A proxy that was identical at the
// preflight, and so unchecked, but is changed or deleted before the
// import reaches it is written from the bundle only when its credential
// variable is usable; otherwise the run fails and the target's row stays.
func TestImportChecksCredentialsWhenItWrites(t *testing.T) {
	const other = `{"name":"npm-private","format":"npm","type":"proxy","upstream":{"url":"https://other.corp.example","credentials":{"token_env":"RT_TOKEN"}}}`
	s := importableSource(t)
	if _, err := s.store.CreateRuntimeRepository(t.Context(), meta.RuntimeRepositoryWrite{Name: "npm-private", Actor: "admin", Time: t0,
		Spec: []byte(`{"name":"npm-private","format":"npm","type":"proxy","upstream":{"url":"https://npm.corp.example","credentials":{"token_env":"RT_TOKEN"}}}`)}); err != nil {
		t.Fatal(err)
	}
	b := fullExport(s)
	for _, tc := range []struct {
		name     string
		mode     OnConflict
		deleted  bool
		wantSpec string // what the target holds afterwards; "" for none
	}{
		{"changed, replace", ConflictReplace, false, "other.corp.example"},
		{"deleted, replace", ConflictReplace, true, ""},
		{"deleted, skip", ConflictSkip, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			cfg := importConfig(t, nil, nil)
			cfg.RuntimeRepositories.CredentialEnv = []string{"RT_TOKEN"}
			tg := newTarget(t, cfg)
			opts := tg.opts(s.pub)
			opts.OnConflict, opts.SkipPublishPolicy = tc.mode, true
			opts.CredentialEnv = func(string) string { return "tok-value" }
			if _, err := tg.importBytes(b, opts); err != nil {
				t.Fatalf("first import: %v", err)
			}

			opts.CredentialEnv = func(string) string { return "" }
			opts.Store = &changingStore{Store: tg.store, change: func() {
				cur, err := tg.store.GetRuntimeRepository(ctx, "npm-private")
				if err != nil {
					t.Error(err)
					return
				}
				w := meta.RuntimeRepositoryWrite{Name: "npm-private", Version: cur.Version, Actor: "admin", Time: t0, Spec: []byte(other)}
				if tc.deleted {
					err = tg.store.DeleteRuntimeRepository(ctx, w)
				} else {
					_, err = tg.store.UpdateRuntimeRepository(ctx, w)
				}
				if err != nil {
					t.Error(err)
				}
			}}
			_, err := tg.importBytes(b, opts)
			if err == nil || !strings.Contains(err.Error(), "RT_TOKEN is unset or empty") || strings.Contains(err.Error(), "tok-value") {
				t.Errorf("import err = %v, want a refusal over RT_TOKEN", err)
			}
			cur, getErr := tg.store.GetRuntimeRepository(ctx, "npm-private")
			switch {
			case tc.wantSpec == "" && getErr == nil:
				t.Errorf("the import wrote the bundle's proxy unchecked: %s", cur.Spec)
			case tc.wantSpec != "" && (getErr != nil || !strings.Contains(string(cur.Spec), tc.wantSpec)):
				t.Errorf("the target holds %s (%v), want the admin's %s", cur.Spec, getErr, tc.wantSpec)
			}
		})
	}
}

// credentialedSource is a source with a credentialed runtime proxy and a
// runtime group that names it.
func credentialedSource(t *testing.T) *source {
	t.Helper()
	s := importableSource(t)
	if _, err := s.store.CreateRuntimeRepository(t.Context(), meta.RuntimeRepositoryWrite{Name: "npm-private", Actor: "admin", Time: t0,
		Spec: []byte(`{"name":"npm-private","format":"npm","type":"proxy","upstream":{"url":"https://npm.corp.example","credentials":{"token_env":"RT_TOKEN"}}}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.CreateRuntimeRepository(t.Context(), meta.RuntimeRepositoryWrite{Name: "npm-private-group", Actor: "admin", Time: t0,
		Spec:       []byte(`{"name":"npm-private-group","format":"npm","type":"group","group":{"members":["npm-private"]}}`),
		MemberRefs: []string{"npm-private"}}); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestImportResumesAfterCredentialedProxy: a run that wrote a
// credentialed proxy and stopped before the group naming it is run again
// where the variable is unset. The proxy is the bundle's own, which the
// target now holds exactly as the bundle has it, so it is not checked
// again, and it is a member for the bundle's group, which the run still
// has to write.
func TestImportResumesAfterCredentialedProxy(t *testing.T) {
	s := credentialedSource(t)
	b := fullExport(s)
	ctx := t.Context()
	for _, mode := range []OnConflict{ConflictFail, ConflictSkip, ConflictReplace} {
		t.Run(string(mode), func(t *testing.T) {
			cfg := importConfig(t, nil, nil)
			cfg.RuntimeRepositories.CredentialEnv = []string{"RT_TOKEN"}
			tg := newTarget(t, cfg)
			opts := tg.opts(s.pub)
			opts.OnConflict, opts.SkipPublishPolicy = mode, true
			opts.CredentialEnv = func(string) string { return "tok-value" }
			// Groups are written after the other repositories, in a batch
			// of their own: the run dies before it.
			batches := 0
			opts.beforeWrite = func(kind string, _ int) error {
				if kind != record.KindRuntimeRepository {
					return nil
				}
				if batches++; batches == 2 {
					return errInjected
				}
				return nil
			}
			if _, err := tg.importBytes(b, opts); !errors.Is(err, errInjected) {
				t.Fatalf("first run = %v, want it interrupted", err)
			}
			if _, err := tg.store.GetRuntimeRepository(ctx, "npm-private"); err != nil {
				t.Fatalf("setup: the interrupted run did not write the proxy: %v", err)
			}
			if _, err := tg.store.GetRuntimeRepository(ctx, "npm-private-group"); !errors.Is(err, meta.ErrNotFound) {
				t.Fatalf("setup: the interrupted run wrote the group: %v", err)
			}

			opts.beforeWrite = nil
			opts.CredentialEnv = func(string) string { return "" }
			if _, err := tg.importBytes(b, opts); err != nil {
				t.Fatalf("the run resumed where RT_TOKEN is unset: %v", err)
			}
			if _, err := tg.store.GetRuntimeRepository(ctx, "npm-private-group"); err != nil {
				t.Errorf("the resumed run did not write the group: %v", err)
			}
		})
	}
}

// TestImportGroupNeedsUsableMember: a proxy of the target's own, which is
// not the bundle's, stays no member for a group the import writes while
// its variable is unset: the bundle's group meant the bundle's proxy.
func TestImportGroupNeedsUsableMember(t *testing.T) {
	s := credentialedSource(t)
	b := fullExport(s)
	ctx := t.Context()
	cfg := importConfig(t, nil, nil)
	cfg.RuntimeRepositories.CredentialEnv = []string{"RT_TOKEN"}
	tg := newTarget(t, cfg)
	if _, err := tg.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm-private", Actor: "admin", Time: t0,
		Spec: []byte(`{"name":"npm-private","format":"npm","type":"proxy","upstream":{"url":"https://other.corp.example","credentials":{"token_env":"RT_TOKEN"}}}`)}); err != nil {
		t.Fatal(err)
	}
	opts := tg.opts(s.pub)
	opts.OnConflict, opts.SkipPublishPolicy = ConflictSkip, true
	opts.CredentialEnv = func(string) string { return "" }
	if _, err := tg.importBytes(b, opts); !errors.Is(err, ErrPreflight) || !strings.Contains(err.Error(), `runtime repository "npm-private-group"`) {
		t.Fatalf("import = %v, want the preflight to refuse the group", err)
	}
	if _, err := tg.store.GetRuntimeRepository(ctx, "npm-private-group"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the refused import wrote the group: %v", err)
	}
}

// TestImportValidatesRepositoryWhenItWrites: a repository without
// credentials is checked again when it is written, as a credentialed one
// is. Under skip the target held one of the bundle's names with a
// specification of its own, so the preflight never validated the
// bundle's; an admin deletes the target's before the import reaches it.
// The bundle's is then not written unvalidated (it names a rule the
// target does not have, or is of another format than the one the
// bundle's content was checked against): the run fails.
func TestImportValidatesRepositoryWhenItWrites(t *testing.T) {
	for name, tc := range map[string]struct{ bundled, want string }{
		"a rule the target lacks": {`{"name":"npm-extra","format":"npm","type":"hosted","policy":["only-at-the-source"]}`, "only-at-the-source"},
		"another format":          {`{"name":"npm-extra","format":"pypi","type":"hosted"}`, "the import checked the bundle's content against"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s := importableSource(t)
			if _, err := s.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm-extra", Actor: "admin", Time: t0, Spec: []byte(tc.bundled)}); err != nil {
				t.Fatal(err)
			}
			b := fullExport(s)
			tg := newTarget(t, importConfig(t, nil, nil))
			held, err := tg.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm-extra", Actor: "admin", Time: t0,
				Spec: []byte(`{"name":"npm-extra","format":"npm","type":"hosted"}`)})
			if err != nil {
				t.Fatal(err)
			}
			opts := tg.opts(s.pub)
			opts.OnConflict, opts.SkipPublishPolicy = ConflictSkip, true
			opts.Store = &changingStore{Store: tg.store, change: func() {
				if err := tg.store.DeleteRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm-extra", Version: held.Version, Actor: "admin", Time: t0}); err != nil {
					t.Error(err)
				}
			}}
			_, err = tg.importBytes(b, opts)
			if err == nil || !strings.Contains(err.Error(), `runtime repository "npm-extra"`) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("import = %v, want the run to fail over npm-extra (%s)", err, tc.want)
			}
			if cur, err := tg.store.GetRuntimeRepository(ctx, "npm-extra"); !errors.Is(err, meta.ErrNotFound) {
				t.Errorf("the import wrote the bundle's repository unvalidated: %s, %v", cur.Spec, err)
			}
		})
	}
}

// TestImportNamedCredentials: a bundle's runtime proxy that names a
// credential of upstream_credentials.dir (ADR 0088) is imported only when
// the directory here has it for the proxy's upstream, unless the run does
// not check credentials.
func TestImportNamedCredentials(t *testing.T) {
	s := importableSource(t)
	if _, err := s.store.CreateRuntimeRepository(t.Context(), meta.RuntimeRepositoryWrite{Name: "npm-private", Actor: "admin", Time: t0,
		Spec: []byte(`{"name":"npm-private","format":"npm","type":"proxy","upstream":{"url":"https://npm.corp.example","credentials":{"name":"corp"}}}`)}); err != nil {
		t.Fatal(err)
	}
	b := fullExport(s)
	for _, tc := range []struct {
		name, hosts string // hosts "": no credential
		skip        bool
		want        string
	}{
		{"missing", "", false, "there is no credential"},
		{"another host", "other.example", false, "may not be sent to"},
		{"allowed", "npm.corp.example", false, ""},
		{"check skipped", "", true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.hosts != "" {
				if err := os.WriteFile(filepath.Join(dir, "corp.yaml"), []byte("hosts: ["+tc.hosts+"]\ntoken: tok-value\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := importConfig(t, nil, nil)
			cfg.UpstreamCredentials.Dir = dir
			tg := newTarget(t, cfg)
			opts := tg.opts(s.pub)
			opts.OnConflict, opts.SkipPublishPolicy = ConflictReplace, true
			if !tc.skip {
				opts.CredentialEnv = func(string) string { return "" }
				var err error
				if opts.Credentials, err = upstream.NewCredentialDir(t.Context(), upstream.CredentialDirOptions{Config: cfg.UpstreamCredentials}); err != nil {
					t.Fatal(err)
				}
			}
			_, err := tg.importBytes(b, opts)
			_, getErr := tg.store.GetRuntimeRepository(t.Context(), "npm-private")
			if tc.want == "" && (err != nil || getErr != nil) {
				t.Errorf("import: %v; stored: %v", err, getErr)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "tok-value") || getErr == nil) {
				t.Errorf("import err = %v, stored: %v; want a refusal with %q", err, getErr, tc.want)
			}
		})
	}
}

// TestImportSigningKey: a bundle's runtime apt repository and group name a
// key of the target's signing_keys (ADR 0111). They are imported when the
// target lets them use it and, with ImportOptions.CredentialEnv, the key is
// there; the bundle itself holds the name alone.
func TestImportSigningKey(t *testing.T) {
	s := importableSource(t)
	ctx := t.Context()
	for name, spec := range map[string]string{
		"rt-debs":     `{"name":"rt-debs","format":"apt","type":"hosted","apt":{"distributions":["stable"],"signing_key":"packages"}}`,
		"rt-debs-all": `{"name":"rt-debs-all","format":"apt","type":"group","group":{"members":["rt-debs"]},"apt":{"distributions":["stable"],"signing_key":"for-groups"}}`,
	} {
		if _, err := s.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: name, Actor: "admin", Time: t0, Spec: []byte(spec)}); err != nil {
			t.Fatal(err)
		}
	}
	b := fullExport(s)
	key := string(testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{Created: t0.Add(-time.Hour)}).SecretKey(t))
	usable := config.SigningKeys{{Name: "packages", KeyEnvs: []string{"PK"}, Repositories: []string{"rt-debs"}},
		{Name: "for-groups", KeyEnvs: []string{"GK"}, Repositories: []string{"*"}}}
	elsewhere := config.SigningKeys{{Name: "packages", KeyEnvs: []string{"PK"}, Repositories: []string{"x"}}, usable[1]}
	for _, tc := range []struct {
		name string
		keys config.SigningKeys
		env  map[string]string // nil: no CredentialEnv
		want string            // "" imports
	}{
		{"no such key", nil, map[string]string{"PK": key, "GK": key}, `no key named "packages"`},
		{"not for it", elsewhere, map[string]string{"PK": key, "GK": key}, `not for repository "rt-debs"`},
		{"unset", usable, map[string]string{"GK": key}, `"PK" holds no signing key in this command's environment`},
		{"unset for the group", usable, map[string]string{"PK": key}, `"GK" holds no signing key in this command's environment`},
		{"no key", usable, map[string]string{"PK": "tok-value", "GK": key}, "not an OpenPGP secret key"},
		{"set", usable, map[string]string{"PK": key, "GK": key}, ""},
		{"check skipped", usable, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := importConfig(t, nil, nil)
			cfg.SigningKeys = tc.keys
			tg := newTarget(t, cfg)
			opts := tg.opts(s.pub)
			opts.OnConflict, opts.SkipPublishPolicy = ConflictReplace, true
			if tc.env != nil {
				opts.CredentialEnv = func(k string) string { return tc.env[k] }
			}
			_, err := tg.importBytes(b, opts)
			_, getErr := tg.store.GetRuntimeRepository(ctx, "rt-debs")
			_, groupErr := tg.store.GetRuntimeRepository(ctx, "rt-debs-all")
			if tc.want == "" {
				if err != nil || getErr != nil || groupErr != nil {
					t.Fatalf("import: %v; stored: %v, %v", err, getErr, groupErr)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "tok-value") {
				t.Errorf("import err = %v, want one containing %q and no value", err, tc.want)
			}
			if getErr == nil || groupErr == nil {
				t.Errorf("a refused import stored the repository (%v) or its group (%v)", getErr, groupErr)
			}
		})
	}
}
