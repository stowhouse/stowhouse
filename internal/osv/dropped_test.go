package osv

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// TestSyncCountsDroppedAffected checks affected entries left out as
// unstorable are counted in the result and logged.
func TestSyncCountsDroppedAffected(t *testing.T) {
	var logs bytes.Buffer
	s, fs, _, _, obs := newTestSyncer(t, func(o *Options) {
		o.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	})
	rec := []byte(`{"id":"MAL-2099-1","modified":"2026-11-01T00:00:00Z","affected":[
		{"package":{"ecosystem":"npm","name":"good-pkg"},"versions":["1.0.0"]},
		{"package":{"ecosystem":"npm","name":"bad\u0000pkg"},"versions":["1.0.0"]},
		{"package":{"ecosystem":"npm","name":"bad-version"},"versions":["1.0.0\u0000"]},
		{"package":{"ecosystem":"npm","name":""},"versions":["1.0.0"]},
		{"package":{"ecosystem":"PyPI","name":"other\u0000eco"},"versions":["1.0.0"]}]}`)
	fs.set(EcosystemNPM, buildZip(t, map[string][]byte{"MAL-2099-1.json": rec}), `"v1"`)
	r, err := s.SyncOnce(t.Context(), EcosystemNPM)
	if err != nil {
		t.Fatal(err)
	}
	if r.Records != 1 || r.Archive.DroppedAffected != 3 {
		t.Errorf("records %d dropped %d, want 1 and 3", r.Records, r.Archive.DroppedAffected)
	}
	if got := obs.results[len(obs.results)-1].Archive.DroppedAffected; got != 3 {
		t.Errorf("observer saw dropped %d", got)
	}
	if !strings.Contains(logs.String(), `"dropped_affected":3`) || !strings.Contains(logs.String(), "will not be blocked") {
		t.Errorf("logs %s", logs.String())
	}
}
