package ui

import "testing"

// TestSettingText checks lists keep their element boundaries and an
// empty list differs from an unset value.
func TestSettingText(t *testing.T) {
	for _, c := range []struct {
		v    any
		want string
	}{
		{"stderr", "stderr"}, {true, "true"}, {8, "8"}, {0.1, "0.1"},
		{[]string{}, "[]"}, {[]int{}, "[]"}, {[]any{}, "[]"}, {[]int{443, 4954}, "[443, 4954]"},
		{[]string{"admins", "dev"}, `["admins", "dev"]`}, {[]string{"admins, dev"}, `["admins, dev"]`},
	} {
		if got := settingText(c.v); got != c.want {
			t.Errorf("settingText(%#v) = %s, want %s", c.v, got, c.want)
		}
	}
}
