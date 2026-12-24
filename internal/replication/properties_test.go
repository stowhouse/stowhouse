package replication

import (
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestFeedCarriesProperties: a target that asks for custom properties
// (ADR 0098) is told those of every version, {} for none, and gets a change
// of them; one that does not ask (an earlier release, which would refuse
// the field) is told nothing.
func TestFeedCarriesProperties(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	s.publish("npm", "plain", "1.0.0", nil)
	set := func(p meta.Properties) {
		t.Helper()
		if _, err := s.store.ChangeHostedProperties(t.Context(), "npm", "lib", "1.0.0", meta.PropertyChange{Set: p, Replace: true}); err != nil {
			t.Fatal(err)
		}
	}
	set(meta.Properties{"build": "7"})
	for _, q := range []string{"", "?properties=0", "?promotions=1"} {
		if resp, body := s.get(t, "/api/v1/replication/npm/feed"+q, tokReplicate); resp.StatusCode != http.StatusOK || strings.Contains(string(body), `"properties"`) {
			t.Errorf("feed%s = %d %s", q, resp.StatusCode, body)
		}
	}
	if resp, _ := s.get(t, "/api/v1/replication/npm/feed?properties=yes", tokReplicate); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("properties=yes = %d", resp.StatusCode)
	}

	tg := newTarget(t, s, nil)
	pull := func(want map[string]meta.Properties) {
		t.Helper()
		for tg.round(t) {
		}
		if st := tg.state(t); st.LastError != "" {
			t.Fatalf("state %+v", st)
		}
		for name, p := range want {
			var got meta.Properties
			for _, l := range tg.applier.rows {
				if v, ok := l.Rec.(*record.HostedVersion); ok && v.Name == name {
					got = v.Properties
				}
			}
			if got == nil || !maps.Equal(got, p) {
				t.Errorf("%s: the target was told %#v, want %v", name, got, p)
			}
		}
	}
	pull(map[string]meta.Properties{"lib": {"build": "7"}, "plain": {}})
	set(meta.Properties{"build": "8"})
	pull(map[string]meta.Properties{"lib": {"build": "8"}})
	set(nil)
	pull(map[string]meta.Properties{"lib": {}})
}
