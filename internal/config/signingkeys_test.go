package config

import (
	"slices"
	"strings"
	"testing"
)

const signingBase = `version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
auth: {anonymous_read: true}
runtime_repositories: {enabled: true}
signing_keys:
  - {name: packages, key_envs: [CUR, NEXT], repositories: ["*"]}
  - {name: team, key_envs: [TEAM], repositories: [team-debs, debs, team-later]}
`

// TestSigningKeys checks what an apt or rpm repository, hosted or group, of
// the file may sign with (ADR 0111).
func TestSigningKeys(t *testing.T) {
	blocks := map[string]string{
		"apt hosted": "  - {name: debs, format: apt, type: hosted, apt: {distributions: [stable]%s}}\n",
		"rpm hosted": "  - {name: debs, format: rpm, type: hosted, rpm: {filter_metadata: true%s}}\n",
		"apt group":  "  - {name: debs, format: apt, type: group, group: {members: [m]}, apt: {distributions: [stable]%s}}\n  - {name: m, format: apt, type: hosted, apt: {distributions: [stable], signing_key_env: K}}\n",
		"rpm group":  "  - {name: debs, format: rpm, type: group, group: {members: [m]}, rpm: {filter_metadata: true%s}}\n  - {name: m, format: rpm, type: hosted, rpm: {signing_key_env: K}}\n",
	}
	for what, block := range blocks {
		f := what[:3]
		for _, tc := range []struct {
			set, path string // path "" for valid
			envs      []string
		}{
			{"signing_key_env: A", "", []string{"A"}},
			{"signing_key_envs: [A]", "", []string{"A"}},
			{"signing_key_envs: [A, B]", "", []string{"A", "B"}},
			{"signing_key: packages", "", []string{"CUR", "NEXT"}},
			{"signing_key: team", "", []string{"TEAM"}},
			{"signing_key_envs: []", ".signing_key_env", nil},
			{"signing_key_envs: [A, A]", ".signing_key_envs[1]", nil},
			{"signing_key_envs: ['a b']", ".signing_key_envs[0]", nil},
			{"signing_key_envs: [A, B, C]", ".signing_key_envs", nil},
			{"signing_key_env: A, signing_key_envs: [B]", ".signing_key_env", nil},
			{"signing_key_envs: [B], signing_key: team", ".signing_key_envs", nil},
			{"signing_key: nope", ".signing_key", nil},
		} {
			cfg, err := Parse(strings.NewReader(signingBase + "repositories:\n" + strings.Replace(block, "%s", ", "+tc.set, 1)))
			if tc.path != "" {
				if got := fieldPaths(err); !slices.Equal(got, []string{"repositories[0]." + f + tc.path}) {
					t.Errorf("%s, %s: errors at %v (%v), want %s", what, tc.set, got, err, tc.path)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s, %s: %v", what, tc.set, err)
				continue
			}
			if got := cfg.SigningKeys.EnvsFor(cfg.Repositories[0]); !slices.Equal(got, tc.envs) {
				t.Errorf("%s, %s: signs with %v, want %v", what, tc.set, got, tc.envs)
			}
		}
	}
	for f, set := range map[string]string{"apt": "distributions: [s], keyring_files: [/k]", "rpm": "keyring_files: [/k]"} {
		for _, key := range []string{"signing_key_envs: [A]", "signing_key: packages"} {
			_, err := Parse(strings.NewReader(signingBase + "repositories:\n  - {name: p, format: " + f + ", type: proxy, upstream: {url: 'https://r.example.com'}, " + f + ": {" + set + ", " + key + "}}\n"))
			name, _, _ := strings.Cut(key, ":")
			if got := fieldPaths(err); !slices.Equal(got, []string{"repositories[0]." + f + "." + name}) {
				t.Errorf("%s proxy with %s: %v", f, key, err)
			}
		}
	}
}

func TestSigningKeysList(t *testing.T) {
	for entry, path := range map[string]string{
		"{name: a, key_envs: [A], repositories: [x]}":           "",
		"{name: Bad Name, key_envs: [A], repositories: [x]}":    "name",
		"{name: packages, key_envs: [A], repositories: [x]}":    "name",
		"{name: a, repositories: [x]}":                          "key_envs",
		"{name: a, key_envs: [A, B, C], repositories: [x]}":     "key_envs",
		"{name: a, key_envs: [A, A], repositories: [x]}":        "key_envs[1]",
		"{name: a, key_envs: [A]}":                              "repositories",
		"{name: a, key_envs: [A], repositories: []}":            "repositories",
		"{name: a, key_envs: [A], repositories: ['*', x]}":      "repositories",
		"{name: a, key_envs: [A], repositories: [x, x]}":        "repositories[1]",
		"{name: a, key_envs: [A], repositories: [x, 'team-*']}": "repositories[1]",
	} {
		_, err := Parse(strings.NewReader(signingBase + "  - " + entry + "\n"))
		var want []string
		if path != "" {
			want = []string{"signing_keys[2]." + path}
		}
		if got := fieldPaths(err); !slices.Equal(got, want) {
			t.Errorf("%s: errors at %v (%v), want %v", entry, got, err, want)
		}
	}
}

// TestRuntimeSigningKey checks that a repository created at runtime signs
// with a key of signing_keys that is for it, and with nothing else, and
// that its name survives storage.
func TestRuntimeSigningKey(t *testing.T) {
	cfg := mustParse(t, signingBase)
	for _, f := range []string{FormatApt, FormatRPM} {
		repo := func(name string, env string, envs []string, key string) Repository {
			r := Repository{Name: name, Format: f, Type: TypeHosted}
			if f == FormatApt {
				a := DefaultApt()
				a.Distributions, a.SigningKeyEnv, a.SigningKeyEnvs, a.SigningKey = []string{"stable"}, env, envs, key
				r.Apt = &a
			} else {
				s := DefaultRPM()
				s.SigningKeyEnv, s.SigningKeyEnvs, s.SigningKey = env, envs, key
				r.RPM = &s
			}
			return r
		}
		r, err := cfg.MergeRuntimeRepository(repo("team-debs", "", []string{}, "team"))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		b, err := MarshalRepositoryJSON(r)
		if err != nil || !strings.Contains(string(b), `"signing_key":"team"`) || strings.Contains(string(b), "TEAM") || strings.Contains(string(b), "signing_key_envs") {
			t.Errorf("%s: JSON = %s, %v", f, b, err)
		}
		back, err := ParseRepositoryJSON(b)
		if err != nil || back.SigningKeyName() != "team" || !slices.Equal(cfg.SigningKeys.EnvsFor(back), []string{"TEAM"}) {
			t.Errorf("%s: read back as %+v, %v", f, back, err)
		}
		for what, tc := range map[string]struct {
			r    Repository
			path string
		}{
			"a variable":              {repo("team-debs", "HOME", nil, ""), ".signing_key_env"},
			"variables":               {repo("team-debs", "", []string{"TEAM"}, ""), ".signing_key_envs"},
			"variables beside a key":  {repo("team-debs", "", []string{"TEAM"}, "team"), ".signing_key_envs"},
			"another repository's":    {repo("other", "", nil, "team"), ".signing_key"},
			"a key that is not there": {repo("team-debs", "", nil, "nope"), ".signing_key"},
			"none":                    {repo("team-debs", "", nil, ""), ".signing_key_env"},
		} {
			if _, err := cfg.MergeRuntimeRepository(tc.r); !slices.Equal(fieldPaths(err), []string{f + tc.path}) {
				t.Errorf("%s, %s: %v, want an error at %s", f, what, err, tc.path)
			}
		}
	}
	// A repository whose block names none stores none: a replica of an
	// older release still reads it.
	if b, err := MarshalRepositoryJSON(Repository{Name: "p", Format: FormatApt, Apt: &AptSettings{SigningKeyEnvs: nil}}); err != nil || strings.Contains(string(b), "signing_key_envs") || strings.Contains(string(b), `"signing_key"`) {
		t.Errorf("JSON = %s, %v", b, err)
	}
	shared := Repository{Apt: &AptSettings{SigningKeyEnvs: []string{"A"}}, RPM: &RPMSettings{SigningKeyEnvs: []string{"A"}}}
	c := shared.Clone()
	c.Apt.SigningKeyEnvs[0], c.RPM.SigningKeyEnvs[0] = "B", "B"
	if shared.Apt.SigningKeyEnvs[0] != "A" || shared.RPM.SigningKeyEnvs[0] != "A" {
		t.Error("Clone shares signing_key_envs")
	}
}
