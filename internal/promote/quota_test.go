package promote

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestPromoteOverQuota promotes into a target with a quota: a version that
// would take it over is a conflict (409) naming quota.max_bytes, and
// nothing is copied (ADR 0044).
func TestPromoteOverQuota(t *testing.T) {
	e := newEnv(t)
	small := hostedRepo(t, e.store, "small", config.FormatNPM, config.DeployDisableRedeploy, false)
	tarball := npmTarball("@acme/lib", "1.0.0")
	small.Config.Quota = &config.RepositoryQuota{MaxBytes: int64(len(tarball)) - 1}
	e.repos["small"] = small
	e.publish("staging", "@acme/lib", "1.0.0", tarball)
	_, err := e.svc.Promote(t.Context(), admin, Request{From: "staging", To: "small", Package: "@acme/lib", Version: "1.0.0"})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("Promote = %v, want ErrConflict", err)
	}
	status, msg := Status(err)
	if status != http.StatusConflict || !strings.Contains(msg, "repository small is over its storage quota (quota.max_bytes)") {
		t.Errorf("Status = %d %q", status, msg)
	}
	if _, err := e.store.GetHostedVersion(t.Context(), "small", "@acme/lib", "1.0.0"); err == nil {
		t.Error("the refused promotion copied the version")
	}
	small.Config.Quota.MaxBytes = int64(len(tarball))
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "staging", To: "small", Package: "@acme/lib", Version: "1.0.0"}); err != nil {
		t.Fatalf("a promotion that fits: %v", err)
	}
}

// TestPromoteOverNamespaceQuota promotes into a target whose scope has a
// limit (ADR 0044, amendment): over it is a conflict (409) naming
// quota.namespaces, and nothing is copied.
func TestPromoteOverNamespaceQuota(t *testing.T) {
	e := newEnv(t)
	scoped := hostedRepo(t, e.store, "scoped", config.FormatNPM, config.DeployDisableRedeploy, false)
	tarball := npmTarball("@acme/lib", "1.0.0")
	scoped.Config.Quota = &config.RepositoryQuota{Namespaces: map[string]int64{"@acme": int64(len(tarball)) - 1}}
	e.repos["scoped"] = scoped
	e.publish("staging", "@acme/lib", "1.0.0", tarball)
	_, err := e.svc.Promote(t.Context(), admin, Request{From: "staging", To: "scoped", Package: "@acme/lib", Version: "1.0.0"})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("Promote = %v, want ErrConflict", err)
	}
	status, msg := Status(err)
	if status != http.StatusConflict || !strings.Contains(msg, "namespace @acme of repository scoped is over its storage quota (quota.namespaces)") {
		t.Errorf("Status = %d %q", status, msg)
	}
	if _, err := e.store.GetHostedVersion(t.Context(), "scoped", "@acme/lib", "1.0.0"); err == nil {
		t.Error("the refused promotion copied the version")
	}
	scoped.Config.Quota.Namespaces["@acme"] = int64(len(tarball))
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "staging", To: "scoped", Package: "@acme/lib", Version: "1.0.0"}); err != nil {
		t.Fatalf("a promotion that fits: %v", err)
	}
}
