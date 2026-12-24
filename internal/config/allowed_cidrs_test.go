package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// TestAllowedCIDRs: a token's and a federation rule's ranges are checked in
// the file, the tokens file and at runtime, and an empty list is no way to
// lift them.
func TestAllowedCIDRs(t *testing.T) {
	tooMany := make([]string, MaxAllowedCIDRs+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("10.%d.0.0/16", i)
	}
	base := mustParse(t, minimal)
	digest := strings.Repeat("a", 64)
	for _, tt := range []struct {
		name   string
		ranges []string
		field  string // relative to the token; "" for valid
		msg    string
	}{
		{"none", nil, "", ""},
		{"some", []string{"10.0.0.0/8", "192.0.2.7/32", "2001:db8::/32", "::1/128"}, "", ""},
		{"every address", []string{"0.0.0.0/0", "::/0"}, "", ""},
		{"the most", tooMany[1:], "", ""},
		{"empty list", []string{}, "allowed_cidrs", "omit it"},
		{"too many", tooMany, "allowed_cidrs", "at most 32"},
		{"no range", []string{"10.0.0.1"}, "allowed_cidrs[0]", "must be a CIDR prefix"},
		{"empty", []string{""}, "allowed_cidrs[0]", "must be a CIDR prefix"},
		{"host bits", []string{"10.0.0.0/8", "10.1.2.3/16"}, "allowed_cidrs[1]", "did you mean 10.1.0.0/16?"},
		{"twice", []string{"2001:db8::/32", "2001:DB8:0::/32"}, "allowed_cidrs[1]", "listed twice"},
		{"mapped", []string{"::ffff:10.0.0.0/104"}, "allowed_cidrs[0]", "write it as an IPv4 range"},
	} {
		check := func(where string, err error) {
			t.Helper()
			var fe *FieldError
			switch {
			case tt.field == "" && err != nil:
				t.Errorf("%s, %s: %v", tt.name, where, err)
			case tt.field == "":
			case !errors.As(err, &fe) || !strings.HasSuffix(fe.Path, tt.field) || !strings.Contains(fe.Msg, tt.msg):
				t.Errorf("%s, %s: %v, want %s: %s", tt.name, where, err, tt.field, tt.msg)
			}
		}
		tok := Token{Name: "ci", SHA256: digest, Repositories: []string{"*"}, Scopes: []string{ScopeRead}, AllowedCIDRs: tt.ranges}
		check("runtime token", base.ValidateRuntimeToken(tok))
		rule := FederationRule{Name: "ci", Issuer: "https://idp.example.com", Audience: "stowhouse",
			Claims: map[string]ClaimPatterns{"sub": {"job"}}, Repositories: []string{"*"}, AllowedCIDRs: tt.ranges}
		eff, err := base.MergeRuntimeFederationRule(nil, rule)
		check("federation rule", err)
		if err == nil {
			b, err := MarshalFederationRuleJSON(eff)
			if err != nil {
				t.Fatal(err)
			}
			if back, err := ParseFederationRuleJSON(b); err != nil || !slices.Equal(back.AllowedCIDRs, tt.ranges) || strings.Contains(string(b), "allowed_cidrs") != (tt.ranges != nil) {
				t.Errorf("%s: a stored rule reads back as %q, %v: %s", tt.name, back.AllowedCIDRs, err, b)
			}
		}
		list := "[" + strings.Join(quoted(tt.ranges), ", ") + "]"
		if tt.ranges == nil {
			list = "null"
		}
		file := fmt.Sprintf("tokens:\n  - {name: ci, sha256: %s, repositories: [\"*\"], allowed_cidrs: %s}\n", digest, list)
		toks, err := ParseTokens(strings.NewReader(file), base)
		check("tokens file", err)
		if err == nil && !slices.Equal(toks[0].AllowedCIDRs, tt.ranges) {
			t.Errorf("%s: the tokens file gives %q", tt.name, toks[0].AllowedCIDRs)
		}
	}
}

func quoted(list []string) []string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = fmt.Sprintf("%q", s)
	}
	return out
}
