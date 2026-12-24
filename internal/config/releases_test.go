package config

import (
	"slices"
	"strings"
	"testing"
)

func TestReleases(t *testing.T) {
	if c := mustParse(t, "releases: {signing_key_envs: [A_KEY, B_KEY]}\n"+goRepo); !slices.Equal(c.Releases.SigningKeyEnvs, []string{"A_KEY", "B_KEY"}) {
		t.Errorf("releases = %+v", c.Releases)
	}
	for in, want := range map[string]string{
		"[A_KEY, A_KEY]": "listed twice", "[a-b]": "not an environment variable name", "[A,B,C,D,E,F,G,H,I]": "at most 8",
	} {
		if _, err := Parse(strings.NewReader("releases: {signing_key_envs: " + in + "}\n" + goRepo)); err == nil || !strings.Contains(err.Error(), "releases.signing_key_envs") || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", in, err)
		}
	}
}
