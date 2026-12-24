package ui

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
)

// TestRemoteFormOffline checks the form's upstream connection choice, and
// that a form sent without it (a page loaded before an upgrade) neither
// reconnects an offline remote nor takes one offline.
func TestRemoteFormOffline(t *testing.T) {
	for _, stored := range []bool{false, true} {
		base := &admin.Repository{Name: "npm", Config: config.Repository{Name: "npm", Format: config.FormatNPM, Type: config.TypeProxy,
			Upstream: config.Upstream{URL: "https://up.example", Offline: stored}}}
		shown := formFromRepository(*base)
		if want := map[bool]string{false: dryOff, true: dryOn}[stored]; shown.Offline != want {
			t.Errorf("stored %t: form shows %q, want %q", stored, shown.Offline, want)
		}
		for choice, want := range map[string]bool{"": stored, dryOn: true, dryOff: false} {
			got, errs := remoteForm{URL: "https://up.example", Offline: choice}.spec(nil, base)
			if len(errs) != 0 || got.Upstream.Offline != want {
				t.Errorf("stored %t, choice %q: offline = %t (%v), want %t", stored, choice, got.Upstream.Offline, errs, want)
			}
		}
	}
	if got, errs := (remoteForm{Name: "n", Format: config.FormatNPM, URL: "https://up.example"}).spec(nil, nil); len(errs) != 0 || got.Upstream.Offline {
		t.Errorf("new remote: offline = %t, %v", got.Upstream.Offline, errs)
	}
	if _, errs := (remoteForm{URL: "https://up.example", Offline: "maybe"}).spec(nil, nil); errs["offline"] == "" {
		t.Error("an unknown choice was accepted")
	}
}
