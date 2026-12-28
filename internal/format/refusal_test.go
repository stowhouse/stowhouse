package format

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/policy"
)

func TestRefusalText(t *testing.T) {
	for _, tc := range []struct {
		name string
		res  policy.Result
		want string
	}{
		{
			name: "with rule",
			res:  policy.Result{Verdict: policy.Deny, Rule: "block-cve", Reason: "critical CVE"},
			want: "block-cve: critical CVE",
		},
		{
			name: "without rule",
			res:  policy.Result{Verdict: policy.Deny, Reason: "blocked"},
			want: "deny: blocked",
		},
		{
			name: "hold without rule",
			res:  policy.Result{Verdict: policy.Hold, Reason: "too new"},
			want: "hold: too new",
		},
	} {
		if got := RefusalText(tc.res); got != tc.want {
			t.Errorf("%s: RefusalText(%+v) = %q, want %q", tc.name, tc.res, got, tc.want)
		}
	}
}
