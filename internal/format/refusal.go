package format

import "github.com/stowhouse/stowhouse/internal/policy"

// RefusalText formats a policy refusal as shown to a client: "<rule>: <reason>".
// When res.Rule is empty it falls back to "<verdict>: <reason>".
func RefusalText(res policy.Result) string {
	if res.Rule == "" {
		return string(res.Verdict) + ": " + res.Reason
	}
	return res.Rule + ": " + res.Reason
}
