package packaging_test

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestReleaseClientsJob checks that the API clients, whose generators are npm
// and PyPI packages, are made in a job without the credentials of the release
// (ADR 0095), and that the job with them runs nothing that the other could
// have written.
func TestReleaseClientsJob(t *testing.T) {
	type job struct {
		Needs       any // a name or a list of names
		Uses        string
		Secrets     any
		Permissions map[string]string
		Steps       []struct {
			Uses, Run string
			With      map[string]string
			Env       map[string]string
		}
	}
	var wf struct {
		Permissions map[string]string
		Jobs        map[string]job
	}
	decode(t, read(t, ".github/workflows/release.yml"), &wf)
	if len(wf.Permissions) != 0 {
		t.Errorf("every job starts with permissions %v, want none", wf.Permissions)
	}
	clients, release := wf.Jobs["clients"], wf.Jobs["release"]
	if len(wf.Jobs) != 3 || len(clients.Steps) == 0 || len(release.Steps) == 0 {
		t.Fatalf("jobs %v, want ci, clients and release", slices.Sorted(maps.Keys(wf.Jobs)))
	}
	ci := wf.Jobs["ci"]
	for name, j := range map[string]job{"ci": ci, "clients": clients} {
		if want := map[string]string{"contents": "read"}; !maps.Equal(j.Permissions, want) {
			t.Errorf("the %s job has permissions %v, want %v", name, j.Permissions, want)
		}
	}
	// It runs the code of npm and PyPI too, for the tests.
	if ci.Uses != "./.github/workflows/ci.yml" || ci.Secrets != nil {
		t.Errorf("the ci job uses %q with secrets %v, want this commit's ci.yml without any", ci.Uses, ci.Secrets)
	}
	made := false
	for _, s := range clients.Steps {
		made = made || strings.HasPrefix(s.Run, "make clients ")
		for _, v := range slices.Concat([]string{s.Run}, slices.Collect(maps.Values(s.With)), slices.Collect(maps.Values(s.Env))) {
			if strings.Contains(v, "secrets.") || strings.Contains(v, "github.token") {
				t.Errorf("the clients job is given a secret: %q", v)
			}
		}
		if strings.HasPrefix(s.Uses, "actions/checkout@") && s.With["persist-credentials"] != "false" {
			t.Error("the clients job's checkout leaves its token on the disk")
		}
	}
	if !made {
		t.Error("the clients job does not run make clients")
	}
	if !reflect.DeepEqual(release.Needs, []any{"ci", "clients"}) {
		t.Errorf("the release job needs %v, want ci and clients", release.Needs)
	}
	got := false
	for _, s := range release.Steps {
		if strings.HasPrefix(s.Uses, "actions/download-artifact@") {
			got = s.With["path"] == "clients/dist"
		}
		// A cache may come from the clients job.
		if strings.HasPrefix(s.Uses, "actions/cache") {
			t.Errorf("the release job restores a cache (%s)", s.Uses)
		}
		for line := range strings.Lines(s.Run) {
			f := strings.Fields(line)
			if len(f) > 1 && f[0] == "make" && (slices.Contains(f, "clients") || slices.Contains(f, "release")) || slices.Contains(f, "pip") || slices.Contains(f, "npm") {
				t.Errorf("the release job runs %q, which runs code from npm or PyPI", strings.TrimSpace(line))
			}
		}
	}
	if !got {
		t.Error("the release job does not download the clients into clients/dist")
	}
}
