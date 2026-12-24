package pypi

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// An old release with a young file: the version passes min-age on its own
// and only the file's upload-time check needs the live approval. The
// result served, and so the Serve audit event, must still name it.
func TestWithFileFindingsKeepsFileApproval(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	eng, err := policy.New(policy.Options{
		Repo:  "pypi",
		Rules: []config.Rule{{Name: "min-age", Type: config.RuleMinAge, MinAge: config.Duration(7 * 24 * time.Hour), OnError: config.FailClosed}},
		Store: testutil.NewStore(),
		Now:   func() time.Time { return now },
		Approvals: policy.StaticApprovals{{ID: "wheel-1", Repo: "pypi", Package: "six", Versions: []string{"1.16.0"},
			Rules: []string{"min-age"}, Reason: "new wheel for an old release", Expires: now.Add(time.Hour)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	c := coord.Coordinates{Ecosystem: "pypi", Name: "six", Version: "1.16.0"}
	v, err := eng.Evaluate(ctx, c, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, Published: now.Add(-365 * 24 * time.Hour)}, nil
	}))
	if err != nil || v.Refused() || strings.Contains(v.Reason, "wheel-1") {
		t.Fatalf("old version: %+v, %v", v, err)
	}
	f, err := eng.EvaluateUpload(ctx, c, "six-1.16.0-py3-none-any.whl", now.Add(-time.Hour))
	if err != nil || f.Refused() {
		t.Fatalf("approved young file: %+v, %v", f, err)
	}
	got := withFileFindings(v, f)
	for _, want := range []string{"approved by wheel-1 (new wheel for an old release)", "under the minimum age"} {
		if !strings.Contains(got.Reason, want) {
			t.Errorf("served reason %q lacks %q", got.Reason, want)
		}
	}
	if got.Refused() || len(got.DryRunFindings) != 0 {
		t.Errorf("served result: %+v", got)
	}
	// Without an approval in play the version's result is unchanged.
	if plain := withFileFindings(v, v); plain.Reason != v.Reason {
		t.Errorf("reason changed without a file approval: %q", plain.Reason)
	}
}
