package ui_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestReplicatedObjects checks an object taken from another installation is
// shown as such, with nothing to change it, and that the settings page lists
// what was refused, with the error's text to admins alone.
func TestReplicatedObjects(t *testing.T) {
	e := newEnvConfig(t, true, nil, func(c *config.Config) {
		c.Replication.Config = &config.RuntimeReplication{SourceURL: "http://127.0.0.1:1", TokenEnv: "STOWHOUSE_T", Interval: config.Duration(time.Hour),
			Rules: []string{"*"}, Repositories: []string{"*"}, RequiredPolicy: []string{}}
	})
	ctx, now := t.Context(), time.Now()
	if _, err := e.store.CreateRuntimeRule(ctx, meta.RuntimeRuleWrite{Name: "theirs", Spec: []byte(`{"name": "theirs", "type": "min-age", "min_age": "3d"}`), Actor: "a", Time: now, Replicated: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "lib", Actor: "a", Time: now, Replicated: true,
		Spec: []byte(`{"name": "lib", "format": "npm", "type": "proxy", "upstream": {"url": "https://registry.example.com"}}`)}); err != nil {
		t.Fatal(err)
	}
	admin, _ := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")
	for _, path := range []string{"/ui/repositories/lib", "/ui/rules/theirs"} {
		r := e.get(t, path, admin)
		if r.code != http.StatusOK || !strings.Contains(r.body, "Managed in the installation it is replicated from") || !strings.Contains(r.body, ">replicated</span>") {
			t.Errorf("%s: %d, not shown as replicated", path, r.code)
		}
		if strings.Contains(r.body, "confirm-delete") || strings.Contains(r.body, path+"/edit") {
			t.Errorf("%s offers a change", path)
		}
		for _, sub := range []string{"/edit", "/delete"} {
			if r := e.get(t, path+sub, admin); r.code != http.StatusConflict {
				t.Errorf("GET %s = %d", path+sub, r.code)
			}
		}
	}
	for _, path := range []string{"/ui/repositories", "/ui/policies"} {
		if r := e.get(t, path, admin); !strings.Contains(r.body, ">replicated</span>") {
			t.Errorf("%s does not tell a replicated object", path)
		}
	}

	const settings = "/ui/settings?tab=usage"
	if r := e.get(t, settings, admin); !strings.Contains(r.body, "no round has run yet") {
		t.Error("no state: not said")
	}
	if err := e.store.PutConfigReplicationState(ctx, meta.ConfigReplicationState{SourceURL: "http://127.0.0.1:1", SourceInstallID: "a", LastSuccess: now, UpdatedAt: now,
		LastError: "dial <b>secret-host", Refusals: []meta.ConfigRefusal{{Kind: "rule", Name: "x", Reason: "file", Message: "stays <i>here", Since: now}}}); err != nil {
		t.Fatal(err)
	}
	r := e.get(t, settings, admin)
	for _, want := range []string{"last round failed", "dial &lt;b&gt;secret-host", "stays &lt;i&gt;here"} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the settings page lacks %q", want)
		}
	}
	if r := e.get(t, settings, viewer); strings.Contains(r.body, "secret-host") || !strings.Contains(r.body, "last round failed") {
		t.Error("a viewer sees the error's text, or not that there is one")
	}
	if r := e.get(t, "/ui/settings", admin); strings.Contains(r.body, "takes-h") {
		t.Error("shown on another tab")
	}
}
