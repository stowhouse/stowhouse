package config

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

const aptRepo = `
version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - name: debian
    format: apt
    type: proxy
    upstream: {url: "https://deb.debian.org/debian"}
`

// armoredKey returns a fresh armored Ed25519 public key. (internal/testutil
// imports this package, so its PGPKey cannot be used here.)
func armoredKey(t *testing.T) string {
	t.Helper()
	return armoredKeyWith(t, &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, Curve: packet.Curve25519})
}

// expiredKey returns an armored key that expired a day ago.
func expiredKey(t *testing.T) string {
	t.Helper()
	created := time.Now().Add(-48 * time.Hour)
	return armoredKeyWith(t, &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, Curve: packet.Curve25519,
		Time: func() time.Time { return created }, KeyLifetimeSecs: 3600})
}

func armoredKeyWith(t *testing.T, cfg *packet.Config) string {
	t.Helper()
	e, err := openpgp.NewEntity("test", "", "test@example.invalid", cfg)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	w, err := armor.Encode(&b, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Serialize(w); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// indent indents every line of s by n spaces, for a YAML block scalar.
func indent(s string, n int) string {
	pad := strings.Repeat(" ", n)
	return pad + strings.ReplaceAll(strings.TrimSuffix(s, "\n"), "\n", "\n"+pad) + "\n"
}

func TestAptDefaults(t *testing.T) {
	cfg := mustParse(t, aptRepo+"    apt: {keyring_files: [/usr/share/keyrings/debian-archive-keyring.gpg], distributions: [bookworm]}\n")
	a := cfg.Repositories[0].Apt
	if a == nil || !a.CheckValidUntil || !slices.Equal(a.Architectures, DefaultAptArchitectures) {
		t.Fatalf("apt settings = %+v, want check_valid_until and the default architectures", a)
	}
	if eco := cfg.Repositories[0].OSVEcosystem(); eco != "" {
		t.Errorf("OSV ecosystem %q, want none", eco)
	}

	cfg = mustParse(t, aptRepo+"    apt:\n      distributions: [bookworm, bookworm-updates]\n      architectures: [arm64]\n      check_valid_until: false\n      keys:\n      - |\n"+indent(armoredKey(t), 8))
	a = cfg.Repositories[0].Apt
	if a.CheckValidUntil || !slices.Equal(a.Architectures, []string{"arm64"}) || len(a.Keys) != 1 {
		t.Errorf("explicit apt settings = %+v", a)
	}

	// The block is required in practice: defaults alone have no keyring
	// and no distribution.
	_, err := Parse(strings.NewReader(aptRepo))
	if got := fieldPaths(err); !slices.Equal(got, []string{"repositories[0].apt", "repositories[0].apt.distributions"}) {
		t.Errorf("no apt block: errors at %v (%v)", got, err)
	}
	if _, err := Parse(strings.NewReader(aptRepo + "    apt: {bogus: 1}\n")); err == nil {
		t.Error("an unknown apt field was accepted")
	}
}

func TestAptValidation(t *testing.T) {
	const base = "    apt:\n      keyring_files: [/k.gpg]\n      distributions: [bookworm]\n"
	tests := []struct {
		name  string
		extra string
		paths []string
	}{
		{"nested distribution", "    apt: {keyring_files: [/k.gpg], distributions: [bookworm/updates, stable]}", nil},
		{"relative keyring", "    apt: {keyring_files: [k.gpg, /a.gpg, /a.gpg], distributions: [bookworm]}",
			[]string{"repositories[0].apt.keyring_files[0]", "repositories[0].apt.keyring_files[2]"}},
		{"bad key", "    apt: {keys: [not-a-key], distributions: [bookworm]}", []string{"repositories[0].apt.keys[0]"}},
		{"bad distributions", "    apt: {keyring_files: [/k.gpg], distributions: ['../etc', '', 'a//b', '.x', x, x, 'sp ace']}",
			[]string{"repositories[0].apt.distributions[0]", "repositories[0].apt.distributions[1]", "repositories[0].apt.distributions[2]",
				"repositories[0].apt.distributions[3]", "repositories[0].apt.distributions[5]", "repositories[0].apt.distributions[6]"}},
		{"flat", "    apt: {keyring_files: [/k.gpg], flat: [., stable, a/b]}", nil},
		{"flat and distributions", "    apt: {keyring_files: [/k.gpg], distributions: [bookworm], flat: [.]}", []string{"repositories[0].apt.flat"}},
		{"bad flat", "    apt: {keyring_files: [/k.gpg], flat: ['./', '', '..', 'a/../b', '/abs', x, x, 'stable/']}",
			[]string{"repositories[0].apt.flat[0]", "repositories[0].apt.flat[1]", "repositories[0].apt.flat[2]", "repositories[0].apt.flat[3]",
				"repositories[0].apt.flat[4]", "repositories[0].apt.flat[6]", "repositories[0].apt.flat[7]"}},
		{"long distribution", "    apt: {keyring_files: [/k.gpg], distributions: [" + strings.Repeat("a", 256) + "]}",
			[]string{"repositories[0].apt.distributions[0]"}},
		{"bad architectures", "    apt: {keyring_files: [/k.gpg], distributions: [b], architectures: [AMD64, all, arm64, arm64, '']}",
			[]string{"repositories[0].apt.architectures[0]", "repositories[0].apt.architectures[1]",
				"repositories[0].apt.architectures[3]", "repositories[0].apt.architectures[4]"}},
		{"long architecture", "    apt: {keyring_files: [/k.gpg], distributions: [b], architectures: [" + strings.Repeat("a", 65) + "]}",
			[]string{"repositories[0].apt.architectures[0]"}},
		{"osv rule", base + "    policy: [osv]\npolicy:\n  rules: [{name: osv, type: osv-malicious}]\nosv: {enabled: true}",
			[]string{"repositories[0].policy[0]"}},
		// min-age counts from the first-seen time (ADR 0037 as amended).
		{"min-age rule", base + "    policy: [age]\npolicy:\n  rules: [{name: age, type: min-age, min_age: 72h}]", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(aptRepo + tt.extra + "\n"))
			if got := fieldPaths(err); !slices.Equal(got, tt.paths) {
				t.Errorf("errors at %v, want %v (%v)", got, tt.paths, err)
			}
		})
	}

	_, err := Parse(strings.NewReader(aptRepo + base + "      signing_key_env: K\n      component: c\n"))
	if got := fieldPaths(err); !slices.Equal(got, []string{"repositories[0].apt.signing_key_env"}) {
		t.Errorf("signing key on a proxy: errors at %v (%v)", got, err)
	}
	for _, extra := range []struct{ line, path string }{{"      contents: true\n", "contents"}, {"      valid_until: 7d\n", "valid_until"}} {
		_, err = Parse(strings.NewReader(aptRepo + base + extra.line))
		if got := fieldPaths(err); !slices.Equal(got, []string{"repositories[0].apt." + extra.path}) {
			t.Errorf("%s on a proxy: errors at %v (%v)", extra.path, got, err)
		}
	}
	_, err = Parse(strings.NewReader(aptRepo + base + "      component: c\n"))
	if got := fieldPaths(err); !slices.Equal(got, []string{"repositories[0].apt.component"}) {
		t.Errorf("component on a proxy: errors at %v (%v)", got, err)
	}
	_, err = Parse(strings.NewReader(minimal + "    apt: {distributions: [x]}\n"))
	if got := fieldPaths(err); !slices.Contains(got, "repositories[0].apt") {
		t.Errorf("apt block on an npm repository: %v", err)
	}
	dead := aptRepo + "    apt:\n      distributions: [bookworm]\n      keys:\n      - |\n" + indent(expiredKey(t), 8)
	_, err = Parse(strings.NewReader(dead))
	if got := fieldPaths(err); !slices.Equal(got, []string{"repositories[0].apt.keys"}) || !strings.Contains(err.Error(), "no usable verification key") {
		t.Errorf("expired inline keyring: errors at %v (%v)", got, err)
	}
	if !IsReservedRuleName(RuleAptChecksum) {
		t.Error("apt-checksum is not reserved")
	}
}

func TestAptHostedValidation(t *testing.T) {
	hosted := strings.Replace(aptRepo, "type: proxy\n    upstream: {url: \"https://deb.debian.org/debian\"}", "type: hosted", 1)
	cfg := mustParse(t, hosted+"    apt: {distributions: [stable], signing_key_env: STOWHOUSE_APT_KEY}\n")
	a := cfg.Repositories[0].Apt
	if a.SigningKeyEnv != "STOWHOUSE_APT_KEY" || a.Component != "" || !slices.Equal(a.Architectures, DefaultAptArchitectures) {
		t.Errorf("hosted apt settings = %+v", a)
	}
	tests := []struct {
		name  string
		extra string
		paths []string
	}{
		{"full", "    apt: {distributions: [internal], component: tools, architectures: [amd64, arm64], signing_key_env: K}", nil},
		{"no block", "", []string{"repositories[0].apt.signing_key_env", "repositories[0].apt.distributions", "repositories[0].apt.architectures"}},
		{"bad env", "    apt: {distributions: [s], signing_key_env: 'a b'}", []string{"repositories[0].apt.signing_key_env"}},
		{"keyring", "    apt: {distributions: [s], signing_key_env: K, keyring_files: [/k.gpg]}", []string{"repositories[0].apt"}},
		{"two distributions", "    apt: {distributions: [a, b], signing_key_env: K}", nil},
		{"distributions and components", "    apt: {distributions: [bookworm, trixie], components: [main, contrib], signing_key_env: K}", nil},
		{"no distributions", "    apt: {distributions: [], signing_key_env: K}", []string{"repositories[0].apt.distributions"}},
		{"distribution twice", "    apt: {distributions: [a, b, a], signing_key_env: K}", []string{"repositories[0].apt.distributions[2]"}},
		{"component and components", "    apt: {distributions: [s], component: main, components: [main, contrib], signing_key_env: K}",
			[]string{"repositories[0].apt.components"}},
		{"bad components", "    apt: {distributions: [s], components: [main, a/b, main], signing_key_env: K}",
			[]string{"repositories[0].apt.components[1]", "repositories[0].apt.components[2]"}},
		{"flat", "    apt: {distributions: [s], flat: [.], signing_key_env: K}", []string{"repositories[0].apt.flat"}},
		{"nested distribution", "    apt: {distributions: [a/b], signing_key_env: K}", []string{"repositories[0].apt.distributions[0]"}},
		{"bad component", "    apt: {distributions: [s], component: '..', signing_key_env: K}", []string{"repositories[0].apt.component"}},
		{"no architectures", "    apt: {distributions: [s], architectures: [], signing_key_env: K}", []string{"repositories[0].apt.architectures"}},
		{"all architecture", "    apt: {distributions: [s], architectures: [all], signing_key_env: K}", []string{"repositories[0].apt.architectures[0]"}},
		{"contents and valid_until", "    apt: {distributions: [s], signing_key_env: K, contents: true, valid_until: 7d}", nil},
		{"valid_until at the bounds", "    apt: {distributions: [s], signing_key_env: K, valid_until: 1h}", nil},
		{"valid_until too short", "    apt: {distributions: [s], signing_key_env: K, valid_until: 59m}", []string{"repositories[0].apt.valid_until"}},
		{"valid_until too long", "    apt: {distributions: [s], signing_key_env: K, valid_until: 367d}", []string{"repositories[0].apt.valid_until"}},
		{"valid_until zero", "    apt: {distributions: [s], signing_key_env: K, valid_until: 0}", nil},
		// A hosted publish supplies no publish time.
		{"min-age rule", "    apt: {distributions: [s], signing_key_env: K}\n    policy: [age]\npolicy:\n  rules: [{name: age, type: min-age, min_age: 72h}]",
			[]string{"repositories[0].policy[0]"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(hosted + tt.extra + "\n"))
			if got := fieldPaths(err); !slices.Equal(got, tt.paths) {
				t.Errorf("errors at %v, want %v (%v)", got, tt.paths, err)
			}
		})
	}
}

// HostedComponents is the one place the component default lives, and a
// proxy, which serves its upstream's components, may not set them.
func TestAptHostedComponents(t *testing.T) {
	for _, tt := range []struct {
		a    AptSettings
		want []string
	}{
		{AptSettings{}, []string{DefaultAptComponent}},
		{AptSettings{Component: "tools"}, []string{"tools"}},
		{AptSettings{Components: []string{"main", "contrib"}}, []string{"main", "contrib"}},
	} {
		if got := tt.a.HostedComponents(); !slices.Equal(got, tt.want) {
			t.Errorf("HostedComponents(%+v) = %v, want %v", tt.a, got, tt.want)
		}
	}
	a := AptSettings{Components: []string{"main"}}
	if c := a.clone(); &c.Components[0] == &a.Components[0] {
		t.Error("clone shares Components")
	}
	_, err := Parse(strings.NewReader(aptRepo + "    apt: {distributions: [bookworm], components: [main]}\n"))
	if got := fieldPaths(err); !slices.Contains(got, "repositories[0].apt.components") {
		t.Errorf("components on a proxy: errors at %v (%v)", got, err)
	}
}

func TestValidAptSegment(t *testing.T) {
	for s, want := range map[string]bool{
		"main": true, "binary-amd64": true, "Packages.xz": true, "hello_2.10-3+b1~bpo_amd64.deb": true,
		"": false, ".": false, "..": false, ".hidden": false, "a b": false, "a/b": false, "a%2f": false, "ä": false,
	} {
		if got := ValidAptSegment(s); got != want {
			t.Errorf("ValidAptSegment(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestAptRuntime(t *testing.T) {
	cfg := mustParse(t, minimal)
	key := armoredKey(t)
	up := defaultUpstream()
	up.URL = "https://deb.debian.org/debian"
	r := Repository{Name: "debian", Format: FormatApt, Type: TypeProxy, Upstream: up,
		Apt: &AptSettings{Keys: []string{key}, Distributions: []string{"bookworm"}, CheckValidUntil: true}}
	eff, err := cfg.MergeRuntimeRepository(r)
	if err != nil {
		t.Fatalf("runtime apt repository with inline keys: %v", err)
	}
	clone := eff.Clone()
	clone.Apt.Distributions[0] = "changed"
	if eff.Apt.Distributions[0] != "bookworm" {
		t.Error("Clone shares the apt distributions")
	}
	b, err := MarshalRepositoryJSON(eff)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseRepositoryJSON(b)
	if err != nil {
		t.Fatalf("ParseRepositoryJSON(%s): %v", b, err)
	}
	if back.Apt == nil || back.Apt.Keys[0] != key || back.Apt.Distributions[0] != "bookworm" {
		t.Errorf("JSON round trip lost the apt block: %+v", back.Apt)
	}

	r.Apt = &AptSettings{KeyringFiles: []string{"/etc/passwd"}, Distributions: []string{"bookworm"}}
	_, err = cfg.MergeRuntimeRepository(r)
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Path != "apt.keyring_files" {
		t.Errorf("runtime keyring_files: %v, want a FieldError at apt.keyring_files", err)
	}

	hosted := Repository{Name: "debs", Format: FormatApt, Type: TypeHosted,
		Apt: &AptSettings{Distributions: []string{"stable"}, Architectures: []string{"amd64"}, SigningKeyEnv: "HOME"}}
	_, err = cfg.MergeRuntimeRepository(hosted)
	if !errors.As(err, &fe) || fe.Path != "apt.signing_key_env" {
		t.Errorf("runtime signing_key_env: %v, want a FieldError at apt.signing_key_env", err)
	}
}

// An apt group (ADR 0059) names the distributions it serves and the key it
// signs its merged indexes with, and refuses what is a proxy's or a
// hosted repository's.
func TestAptGroupValidation(t *testing.T) {
	const members = `  - {name: debs, format: apt, type: hosted, apt: {signing_key_env: K, distributions: [stable]}}
  - {name: debian, format: apt, type: proxy, upstream: {url: "https://deb.debian.org/debian"}, apt: {keyring_files: [/k.gpg], distributions: [stable]}}
  - {name: flat, format: apt, type: proxy, upstream: {url: "https://deb.example.com/repo"}, apt: {keyring_files: [/k.gpg], flat: ["."]}}
  - {name: other, format: rpm, type: hosted, rpm: {signing_key_env: K}}
`
	head, _, _ := strings.Cut(aptRepo, "  - name: debian")
	group := func(g string) string { return head + "  - " + g + "\n" + members }
	tests := []struct {
		name  string
		group string
		paths []string
	}{
		{"valid", `{name: all, format: apt, type: group, group: {members: [debs, debian]}, apt: {signing_key_env: GK, distributions: [stable, testing]}}`, nil},
		{"valid with exclusive", `{name: all, format: apt, type: group, group: {members: [debs, debian], exclusive: ["acme-*"]}, apt: {signing_key_env: GK, distributions: [stable]}}`, nil},
		{"no apt block", `{name: all, format: apt, type: group, group: {members: [debs, debian]}}`,
			[]string{"repositories[0].apt.signing_key_env", "repositories[0].apt.distributions"}},
		{"no key", `{name: all, format: apt, type: group, group: {members: [debs]}, apt: {distributions: [stable]}}`, []string{"repositories[0].apt.signing_key_env"}},
		{"bad env name", `{name: all, format: apt, type: group, group: {members: [debs]}, apt: {signing_key_env: "a b", distributions: [stable]}}`,
			[]string{"repositories[0].apt.signing_key_env"}},
		{"no distribution", `{name: all, format: apt, type: group, group: {members: [debs]}, apt: {signing_key_env: GK}}`, []string{"repositories[0].apt.distributions"}},
		{"bad and repeated distributions", `{name: all, format: apt, type: group, group: {members: [debs]}, apt: {signing_key_env: GK, distributions: ["a/b", s, s]}}`,
			[]string{"repositories[0].apt.distributions[0]", "repositories[0].apt.distributions[2]"}},
		{"component", `{name: all, format: apt, type: group, group: {members: [debs]}, apt: {signing_key_env: GK, distributions: [s], component: c}}`,
			[]string{"repositories[0].apt.component"}},
		{"flat", `{name: all, format: apt, type: group, group: {members: [debs]}, apt: {signing_key_env: GK, distributions: [s], flat: ["."]}}`,
			[]string{"repositories[0].apt.flat"}},
		{"flat member", `{name: all, format: apt, type: group, group: {members: [debs, flat]}, apt: {signing_key_env: GK, distributions: [s]}}`, nil},
		{"rpm member", `{name: all, format: apt, type: group, group: {members: [other]}, apt: {signing_key_env: GK, distributions: [s]}}`,
			[]string{"repositories[0].group.members[0]"}},
		{"capital exclusive", `{name: all, format: apt, type: group, group: {members: [debs], exclusive: ["Acme"]}, apt: {signing_key_env: GK, distributions: [s]}}`,
			[]string{"repositories[0].group.exclusive[0]"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(group(tt.group)))
			if got := fieldPaths(err); !slices.Equal(got, tt.paths) {
				t.Errorf("errors at %v, want %v (%v)", got, tt.paths, err)
			}
		})
	}
}
