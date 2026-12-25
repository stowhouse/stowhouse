package server

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/loglevel"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// logLevelReplica builds a server over store whose log goes through a
// controller of its own, as main builds it.
func logLevelReplica(t *testing.T, w *world, store meta.Store) (*Server, *loglevel.Controller, *testutil.SyncBuffer) {
	t.Helper()
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n")
	out := &testutil.SyncBuffer{}
	ctl := loglevel.New(loglevel.Options{Default: cfg.Log.SlogLevel()})
	log := slog.New(ctl.Handler(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.Level(-100)})))
	s, err := New(t.Context(), Options{Config: cfg, Logger: log, LogLevel: ctl, AuditOutput: &testutil.SyncBuffer{},
		OpenMeta: func(context.Context, config.Metadata) (meta.Store, error) { return store, nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s, ctl, out
}

// TestRuntimeLogLevelAcrossReplicas: a level set through one replica is in
// force there at once, on another after its poll, and on one that starts
// later from its start; the server's own debug lines then come out.
func TestRuntimeLogLevelAcrossReplicas(t *testing.T) {
	w := newWorld(t)
	store := testutil.NewStore()
	a, actl, aout := logLevelReplica(t, w, store)
	b, bctl, bout := logLevelReplica(t, w, store)
	if !actl.Enabled() || !bctl.Enabled() {
		t.Fatal("the server did not attach the store to the controller")
	}
	a.log.Debug("probe: before")
	if strings.Contains(aout.String(), "probe: before") {
		t.Fatal("a debug line came out at info")
	}

	if _, err := actl.Set(t.Context(), "alice", loglevel.Change{Level: "debug", TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	a.log.Debug("probe: on a")
	b.log.Debug("probe: on b, early")
	if !strings.Contains(aout.String(), "probe: on a") {
		t.Errorf("the replica that took the change does not log at debug:\n%s", aout.String())
	}
	if strings.Contains(bout.String(), "probe: on b, early") {
		t.Error("the other replica changed before its poll")
	}
	if err := bctl.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.log.Debug("probe: on b, polled")
	if !strings.Contains(bout.String(), "probe: on b, polled") {
		t.Errorf("the other replica does not log at debug after its poll:\n%s", bout.String())
	}

	c, cctl, cout := logLevelReplica(t, w, store)
	c.log.Debug("probe: on c")
	if st := cctl.Status(); !st.Override || st.Effective != "debug" || !strings.Contains(cout.String(), "probe: on c") {
		t.Errorf("a replica started later is not at debug: %+v", st)
	}
}
