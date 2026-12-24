package bundle

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// errStore fails the method named fail with errInjected.
type errStore struct {
	meta.Store
	fail string
}

func (e errStore) err(name string) error {
	if e.fail == name {
		return errInjected
	}
	return nil
}

func (e errStore) PinBlob(ctx context.Context, d blob.Digest, ttl time.Duration) (blob.PinID, bool, error) {
	if err := e.err("PinBlob"); err != nil {
		return 0, false, err
	}
	return e.Store.PinBlob(ctx, d, ttl)
}

func (e errStore) ListBundleImports(ctx context.Context, id string, n int) ([]meta.BundleImport, error) {
	if err := e.err("ListBundleImports"); err != nil {
		return nil, err
	}
	return e.Store.ListBundleImports(ctx, id, n)
}

func (e errStore) StartBundleImport(ctx context.Context, b meta.BundleImport) (int64, error) {
	if err := e.err("StartBundleImport"); err != nil {
		return 0, err
	}
	return e.Store.StartBundleImport(ctx, b)
}

func (e errStore) UpdateBundleImport(ctx context.Context, b meta.BundleImport) error {
	if err := e.err("UpdateBundleImport"); err != nil {
		return err
	}
	return e.Store.UpdateBundleImport(ctx, b)
}

func (e errStore) RuntimeSnapshot(ctx context.Context) (meta.RuntimeState, error) {
	if err := e.err("RuntimeSnapshot"); err != nil {
		return meta.RuntimeState{}, err
	}
	return e.Store.RuntimeSnapshot(ctx)
}

func (e errStore) ListFederationRules(ctx context.Context) ([]meta.FederationRule, int64, error) {
	if err := e.err("ListFederationRules"); err != nil {
		return nil, 0, err
	}
	return e.Store.ListFederationRules(ctx)
}

func (e errStore) GetHostedVersion(ctx context.Context, repo, name, version string) (meta.HostedVersion, error) {
	if err := e.err("GetHostedVersion"); err != nil {
		return meta.HostedVersion{}, err
	}
	return e.Store.GetHostedVersion(ctx, repo, name, version)
}

func (e errStore) TryLock(ctx context.Context, name string) (func(), bool, error) {
	if err := e.err("TryLock"); err != nil {
		return nil, false, err
	}
	return e.Store.TryLock(ctx, name)
}

func (e errStore) MarkImported(ctx context.Context, ts []meta.AccessTouch, onlyMissing bool) error {
	if err := e.err("MarkImported"); err != nil {
		return err
	}
	return e.Store.MarkImported(ctx, ts, onlyMissing)
}

// TestImportStoreErrors: a store failure at any step fails the import
// with the error, never a silent partial success.
func TestImportStoreErrors(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	for _, fail := range []string{"PinBlob", "ListBundleImports", "StartBundleImport", "UpdateBundleImport", "RuntimeSnapshot",
		"ListFederationRules", "GetHostedVersion", "TryLock", "MarkImported"} {
		t.Run(fail, func(t *testing.T) {
			tg := newTarget(t, importConfig(t, nil, nil))
			opts := tg.opts(s.pub)
			opts.SkipPublishPolicy, opts.Store = true, errStore{Store: tg.store, fail: fail}
			if _, err := tg.importBytes(b, opts); !errors.Is(err, errInjected) {
				t.Errorf("import = %v, want the injected error", err)
			}
		})
	}
}

// TestImportRuntimeNameMismatch: a runtime record whose spec names
// another object is refused at preflight.
func TestImportRuntimeNameMismatch(t *testing.T) {
	s := importableSource(t)
	ctx := t.Context()
	r, _ := s.store.GetRuntimeRepository(ctx, "npm-runtime")
	if _, err := s.store.UpdateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm-runtime", Version: r.Version,
		Spec: []byte(`{"name":"elsewhere","format":"npm","type":"hosted"}`), Actor: "admin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	tg := newTarget(t, importConfig(t, nil, nil))
	if _, err := tg.importBytes(fullExport(s), tg.opts(s.pub)); !errors.Is(err, ErrPreflight) || !strings.Contains(err.Error(), "elsewhere") {
		t.Fatalf("import = %v", err)
	}
}
