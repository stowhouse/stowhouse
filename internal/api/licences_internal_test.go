package api

import (
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/session"
)

// TestJudgeLicenceUndecided has the report say nothing where a rule goes by
// the stored SBOMs (ADR 0090), unless another refuses anyway.
func TestJudgeLicenceUndecided(t *testing.T) {
	gate := func(name string, dryRun bool, p config.LicenceParams) licenceGate {
		g, err := policy.NewLicenceGate(config.Rule{Name: name, Type: config.RuleLicence, Params: &p})
		if err != nil {
			t.Fatal(err)
		}
		return licenceGate{name: name, dryRun: dryRun, LicenceGate: g}
	}
	sbom := gate("sbom", false, config.LicenceParams{OnUnknown: config.OnUnknownDeny, Sources: []string{config.LicenceSourceSBOM}})
	unknown := config.LicenceParams{OnUnknown: config.OnUnknownDeny}
	if p := judgeLicence([]licenceGate{sbom}, "", nil); p != nil {
		t.Errorf("an SBOM decides: %+v, want nothing", p)
	}
	if p := judgeLicence([]licenceGate{sbom, gate("dry", true, unknown)}, "", nil); p != nil {
		t.Errorf("an SBOM decides, beside a dry run: %+v, want nothing", p)
	}
	if p := judgeLicence([]licenceGate{sbom, gate("strict", false, unknown)}, "", nil); p == nil || p.Outcome != policy.LicenceRefused || p.Rule != "strict" {
		t.Errorf("refused whatever the SBOM says: %+v", p)
	}
	if p := judgeLicence([]licenceGate{sbom}, "", []string{"MIT"}); p == nil || p.Outcome != policy.LicenceAllowed {
		t.Errorf("declared: %+v, want allowed", p)
	}
}

// TestLicenceReportsTakeTurns: only so many pages of the report are read at
// once, and one more waits a while and then says so.
func TestLicenceReportsTakeTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Service{licenceReads: make(chan struct{}, maxLicenceReads)}
		var last func()
		for range maxLicenceReads {
			done, err := s.licenceTurn(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			last = done
		}
		viewer := session.Identity{Principal: "victor", Role: oidc.RoleViewer}
		start := time.Now()
		_, err := s.Licences(t.Context(), viewer, LicenceQuery{})
		if p := Status(err); !errors.Is(err, ErrReportBusy) || p.Status != http.StatusServiceUnavailable || p.Code != CodeBusy || time.Since(start) != licenceReadWait {
			t.Errorf("summary = %v after %v", err, time.Since(start))
		}
		if _, err := s.Licensed(t.Context(), viewer, LicenceQuery{}); !errors.Is(err, ErrReportBusy) {
			t.Errorf("components = %v", err)
		}
		go func() { time.Sleep(licenceReadWait / 2); last() }()
		done, err := s.licenceTurn(t.Context())
		if err != nil {
			t.Fatalf("after one ended: %v", err)
		}
		done()
	})
}
