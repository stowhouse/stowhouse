package ui_test

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/replication"
)

// replicationEnv is the test server with a replica ("mirror") and, as a
// replication source that prunes tombstones, a hosted repository
// ("releases").
func replicationEnv(t *testing.T) *env {
	t.Helper()
	return newEnvConfig(t, true, nil, func(c *config.Config) {
		parsed, err := config.Parse(strings.NewReader(testConfig(t, c.Server.BaseURL, c.UI.OIDC.Issuer, true) + `  - name: mirror
    format: npm
    type: hosted
    replication: {source_url: "http://127.0.0.1:1", source_repo: npm-internal}
  - {name: releases, format: npm, type: hosted}
replication: {source: true, tombstone_retention: 48h}
`))
		if err != nil {
			t.Fatal(err)
		}
		*c = *parsed
	})
}

// TestRepositoryReplicaState checks a replica's page shows its puller's
// state: none yet, replicating with its cursor, and each refusal that
// never clears by itself with the command that fixes it; the error's
// text, which quotes the source, only to an admin.
func TestRepositoryReplicaState(t *testing.T) {
	e := replicationEnv(t)
	admin, _ := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")
	page := func(c *http.Cookie) string {
		t.Helper()
		r := e.get(t, "/ui/repositories/mirror", c)
		if r.code != http.StatusOK || !strings.Contains(r.body, `id="replication-h"`) || !strings.Contains(r.body, "<code>npm-internal</code>") {
			t.Fatalf("replica page: %d\n%s", r.code, r.body)
		}
		return r.body
	}
	if body := page(admin); !strings.Contains(body, "no state") || strings.Contains(body, "<dt>Cursor</dt>") {
		t.Errorf("before any round:\n%s", body)
	}

	ctx := t.Context()
	st := meta.ReplicationState{Repo: "mirror", SourceURL: "http://127.0.0.1:1", SourceRepo: "npm-internal", SourceInstallID: "inst-1",
		Cursor: 41, BootstrapHorizon: 7, LastSuccess: time.Now().Add(-time.Minute), UpdatedAt: time.Now()}
	put := func(st meta.ReplicationState) {
		t.Helper()
		if err := e.store.PutReplicationState(ctx, st); err != nil {
			t.Fatal(err)
		}
	}
	put(st)
	body := page(viewer)
	for _, want := range []string{"replicating", "<dt>Cursor</dt><dd>41", "started under horizon 7", "<code>inst-1</code>", "<dt>Refused records</dt><dd>0"} {
		if !strings.Contains(body, want) {
			t.Errorf("a replicating replica's page lacks %q", want)
		}
	}
	if strings.Contains(body, "To fix") || strings.Contains(body, "Last error") {
		t.Error("a replicating replica's page shows an error")
	}

	for reason, tc := range map[string]struct {
		err   error
		badge string
		seed  bool
	}{
		replication.ReasonReseedRequired: {replication.ErrReseedRequired, "re-seed required", false},
		replication.ReasonSourceChanged:  {replication.ErrSourceChanged, "source changed", false},
		replication.ReasonNotEmpty:       {replication.ErrTargetNotEmpty, "not started: holds content", true},
	} {
		failed := st
		failed.LastError = tc.err.Error() + ": the source said <b>secret-detail</b>"
		if reason == replication.ReasonNotEmpty {
			// The record of a refused first pull names no installation.
			failed.SourceInstallID, failed.Cursor, failed.BootstrapHorizon, failed.LastSuccess = "", 0, 0, time.Time{}
		}
		put(failed)
		for who, c := range map[string]*http.Cookie{"admin": admin, "viewer": viewer} {
			body := page(c)
			if !strings.Contains(body, tc.badge) || !strings.Contains(body, "stowhouse replication reseed -config FILE mirror") ||
				strings.Contains(body, "stowhouse replication seed -config FILE mirror BUNDLE_ID") != tc.seed {
				t.Errorf("%s, %s: the page lacks the refusal or its fix:\n%s", reason, who, body)
			}
			if got := strings.Contains(body, "secret-detail"); got != (who == "admin") || strings.Contains(body, "<b>secret-detail") {
				t.Errorf("%s, %s: error text shown = %t", reason, who, got)
			}
			if reason == replication.ReasonNotEmpty && strings.Contains(body, "<dt>Cursor</dt>") {
				t.Errorf("%s: a replica that has not started shows a cursor", reason)
			}
		}
	}
	failed := st
	failed.LastError = "replication: GET /feed: 503 Service Unavailable"
	put(failed)
	if body := page(admin); !strings.Contains(body, "last round failed") || strings.Contains(body, "To fix") || !strings.Contains(body, "503 Service Unavailable") {
		t.Errorf("a transient failure:\n%s", body)
	}

	// Neither a proxy nor a group is a replica or a feed.
	if r := e.get(t, "/ui/repositories/npm", admin); r.code != http.StatusOK || strings.Contains(r.body, `id="replication-h"`) {
		t.Errorf("a proxy's page has a replication section: %d", r.code)
	}
}

// TestRepositoryReseedHorizon checks a source repository's page shows
// whether tombstones are pruned and the re-seed horizon once one was.
func TestRepositoryReseedHorizon(t *testing.T) {
	e := replicationEnv(t)
	c, _ := e.signIn(t, "victor", "viewers")
	r := e.get(t, "/ui/repositories/releases", c)
	if r.code != http.StatusOK || !strings.Contains(r.body, "replication.tombstone_retention") || !strings.Contains(r.body, "pruned 48h after the delete") ||
		!strings.Contains(r.body, "none: no delete of this repository has been pruned") {
		t.Fatalf("before pruning: %d\n%s", r.code, r.body)
	}
	ctx := t.Context()
	if _, err := e.store.EnableReplicationSource(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.PutHosted(ctx, meta.HostedPublish{Repo: "releases", Name: "gone", Claim: true, Actor: "ci", Time: time.Now(),
		Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{"name":"gone"}`)}}); err != nil {
		t.Fatal(err)
	}
	read := func() {
		t.Helper()
		if err := e.store.ReplicationFeed(ctx, "releases", 0, 10, func(meta.FeedHead, []meta.Change, meta.FeedSnapshot) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if _, err := e.store.DeleteHostedVersion(ctx, "releases", "gone", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	read()
	if n, err := e.store.PruneTombstones(ctx, time.Now().Add(time.Hour), 100); n == 0 || err != nil {
		t.Fatalf("PruneTombstones = %d, %v", n, err)
	}
	hz, err := e.store.ReplicationHorizon(ctx, "releases")
	if err != nil || hz.Horizon == 0 {
		t.Fatalf("horizon %+v, %v", hz, err)
	}
	r = e.get(t, "/ui/repositories/releases", c)
	if !strings.Contains(r.body, "<dt>Re-seed horizon</dt><dd>"+strconv.FormatInt(hz.Horizon, 10)+", last pruned") || !strings.Contains(r.body, "reseed_required") {
		t.Errorf("after pruning:\n%s", r.body)
	}
}
