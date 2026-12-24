package config

import (
	"errors"
	"strings"
	"testing"
)

const rpmRepo = `
version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - name: fedora
    format: rpm
    type: proxy
    upstream: {url: "https://dl.fedoraproject.org/pub/fedora/linux/updates/40/Everything/x86_64"}
`

func TestRPMDefaults(t *testing.T) {
	cfg := mustParse(t, rpmRepo+"    rpm: {verify_repomd: false}\n")
	s := cfg.Repositories[0].RPM
	if s == nil || !s.FilterMetadata || s.VerifyRepomd || len(s.Keys) != 0 {
		t.Errorf("opted-out rpm block = %+v, want filter_metadata on and no verification", s)
	}
	cfg = mustParse(t, rpmRepo+"    rpm: {keyring_files: [/etc/pki/rpm-gpg/key]}\n")
	if s := cfg.Repositories[0].RPM; !s.FilterMetadata || !s.VerifyRepomd || s.KeyringFiles[0] != "/etc/pki/rpm-gpg/key" {
		t.Errorf("partial rpm block = %+v, want filter_metadata and verify_repomd kept on", s)
	}
	cfg = mustParse(t, rpmRepo+"    rpm:\n      filter_metadata: false\n      keys:\n      - |\n"+indent(armoredKey(t), 8))
	if s := cfg.Repositories[0].RPM; s.FilterMetadata || len(s.Keys) != 1 {
		t.Errorf("rpm block = %+v, want filter_metadata off and one key", s)
	}
	if !IsReservedRuleName(RuleRPMChecksum) {
		t.Error("rpm-checksum is not reserved")
	}
}

func TestRPMValidation(t *testing.T) {
	for name, tc := range map[string]struct{ extra, want string }{
		"relative keyring":  {"    rpm: {keyring_files: [key.gpg]}\n", "keyring_files[0]"},
		"duplicate keyring": {"    rpm: {keyring_files: [/k, /k]}\n", "listed twice"},
		"bad key":           {"    rpm: {keys: [junk]}\n", "not an armored OpenPGP public key"},
		"expired key":       {"    rpm:\n      keys:\n        - |\n" + indent(expiredKey(t), 10), "rpm.keys"},
		"unknown field":     {"    rpm: {signed: true}\n", "signed"},
		"omitted keyring":   {"", "verify_repomd: false explicitly"},
		"empty block":       {"    rpm: {filter_metadata: false}\n", "keyring_files or keys is required"},
		"opt-out with keys": {"    rpm: {verify_repomd: false, keyring_files: [/k]}\n", "remove them or verify"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(rpmRepo + tc.extra))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want one mentioning %q", err, tc.want)
			}
		})
	}
	plain := strings.Replace(rpmRepo, "https://", "http://", 1) + "    rpm: {verify_repomd: false}\n"
	if _, err := Parse(strings.NewReader(plain)); err == nil || !strings.Contains(err.Error(), "must be https") {
		t.Errorf("unverified http upstream: %v", err)
	}
	if _, err := Parse(strings.NewReader(strings.Replace(plain, "verify_repomd: false", "keyring_files: [/k]", 1))); err != nil {
		t.Errorf("verified http upstream: %v", err)
	}
	hosted := strings.Replace(rpmRepo, "type: proxy\n    upstream: {url: \"https://dl.fedoraproject.org/pub/fedora/linux/updates/40/Everything/x86_64\"}", "type: hosted", 1)
	for name, tc := range map[string]struct{ extra, want string }{
		"no signing key": {"", "rpm.signing_key_env: required"},
		"bad env name":   {"    rpm: {signing_key_env: 'not a name'}\n", "not an environment variable name"},
		"keys on hosted": {"    rpm: {signing_key_env: K, keyring_files: [/k]}\n", "a hosted repository signs with signing_key_env"},
	} {
		src := hosted + tc.extra
		if _, err := Parse(strings.NewReader(src)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want one mentioning %q", name, err, tc.want)
		}
	}
	if cfg, err := Parse(strings.NewReader(hosted + "    rpm: {signing_key_env: STOWHOUSE_RPM_KEY}\n")); err != nil {
		t.Errorf("hosted rpm: %v", err)
	} else if s := cfg.Repositories[0].RPM; s.SigningKeyEnv != "STOWHOUSE_RPM_KEY" {
		t.Errorf("hosted rpm block = %+v", s)
	}
	if _, err := Parse(strings.NewReader(rpmRepo + "    rpm: {verify_repomd: false, signing_key_env: K}\n")); err == nil ||
		!strings.Contains(err.Error(), "set only when type is hosted") {
		t.Errorf("signing_key_env on a proxy: %v", err)
	}
	misplaced := strings.Replace(aptRepo, "type: proxy", "type: proxy\n    rpm: {}", 1)
	if _, err := Parse(strings.NewReader(misplaced)); err == nil || !strings.Contains(err.Error(), "set only when format is rpm") {
		t.Errorf("rpm block on an apt repository: %v", err)
	}
	osv := `
policy:
  rules:
    - {name: mal, type: osv-malicious}
    - {name: age, type: min-age, min_age: 72h}
osv: {enabled: true}
` + strings.TrimPrefix(rpmRepo, "\nversion: 1\n") + "    rpm: {keyring_files: [/k]}\n    policy: [mal]\n"
	if _, err := Parse(strings.NewReader("version: 1\n" + osv)); err == nil || !strings.Contains(err.Error(), "no data for rpm repositories") {
		t.Errorf("osv-malicious on rpm: %v", err)
	}
	if _, err := Parse(strings.NewReader("version: 1\n" + strings.Replace(osv, "policy: [mal]", "policy: [age]", 1))); err != nil {
		t.Errorf("min-age on rpm: %v", err)
	}
}

func TestRPMRuntime(t *testing.T) {
	cfg := mustParse(t, minimal)
	key := armoredKey(t)
	up := defaultUpstream()
	up.URL = "https://dl.fedoraproject.org/pub/fedora/linux/updates/40/Everything/x86_64"
	r := Repository{Name: "fedora", Format: FormatRPM, Type: TypeProxy, Upstream: up, RPM: &RPMSettings{Keys: []string{key}, FilterMetadata: true, VerifyRepomd: true}}
	eff, err := cfg.MergeRuntimeRepository(r)
	if err != nil {
		t.Fatalf("runtime rpm repository with inline keys: %v", err)
	}
	clone := eff.Clone()
	clone.RPM.Keys[0] = "changed"
	if eff.RPM.Keys[0] != key {
		t.Error("Clone shares the rpm keys")
	}
	b, err := MarshalRepositoryJSON(eff)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseRepositoryJSON(b)
	if err != nil {
		t.Fatalf("ParseRepositoryJSON(%s): %v", b, err)
	}
	if back.RPM == nil || back.RPM.Keys[0] != key || !back.RPM.FilterMetadata {
		t.Errorf("JSON round trip lost the rpm block: %+v", back.RPM)
	}
	r.RPM = &RPMSettings{KeyringFiles: []string{"/etc/passwd"}, VerifyRepomd: true}
	_, err = cfg.MergeRuntimeRepository(r)
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Path != "rpm.keyring_files" {
		t.Errorf("runtime keyring_files: %v, want a FieldError at rpm.keyring_files", err)
	}
	r = Repository{Name: "rpms", Format: FormatRPM, Type: TypeHosted, RPM: &RPMSettings{SigningKeyEnv: "HOME"}}
	if _, err = cfg.MergeRuntimeRepository(r); !errors.As(err, &fe) || fe.Path != "rpm.signing_key_env" {
		t.Errorf("runtime signing_key_env: %v, want a FieldError at rpm.signing_key_env", err)
	}
}

func TestRPMPaths(t *testing.T) {
	block := "    rpm:\n      verify_repomd: false\n      allow_sha1: true\n      paths: ['$releasever/BaseOS/$basearch/os', 9/AppStream/x86_64/os]\n"
	cfg := mustParse(t, rpmRepo+block)
	s := cfg.Repositories[0].RPM
	if len(s.Paths) != 2 || s.Paths[0] != "$releasever/BaseOS/$basearch/os" || !s.AllowSHA1 {
		t.Errorf("rpm block = %+v, want two paths and allow_sha1", s)
	}
	if d := DefaultRPM(); d.AllowSHA1 || len(d.Paths) != 0 {
		t.Errorf("defaults = %+v, want no paths and SHA-1 refused", d)
	}
	clone := cfg.Repositories[0].Clone()
	clone.RPM.Paths[0] = "changed"
	if s.Paths[0] == "changed" {
		t.Error("Clone shares the rpm paths")
	}
	b, err := MarshalRepositoryJSON(cfg.Repositories[0])
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseRepositoryJSON(b)
	if err != nil || back.RPM == nil || len(back.RPM.Paths) != 2 || !back.RPM.AllowSHA1 {
		t.Errorf("JSON round trip of %s: %+v, %v", b, back.RPM, err)
	}
	many := make([]string, MaxRPMPaths+1)
	for i := range many {
		many[i] = "p" + strings.Repeat("x", i)
	}
	for name, tc := range map[string]struct{ paths, want string }{
		"leading slash":    {"[/9/os]", "must be relative"},
		"trailing slash":   {"[9/os/]", "must be relative"},
		"empty":            {"['']", "relative path of 1 to"},
		"dot segment":      {"[9/../os]", "may not start with a dot"},
		"repodata":         {"[9/os/repodata]", "names the directory holding repodata/"},
		"unknown variable": {"['$arch/os']", "may hold only letters"},
		"braces":           {"['${basearch}/os']", "may hold only letters"},
		"space":            {"['9/my os']", "may hold only letters"},
		"twice":            {"[9/os, 9/os]", "listed twice"},
		"too many":         {"[" + strings.Join(many, ", ") + "]", "at most 64"},
	} {
		_, err := Parse(strings.NewReader(rpmRepo + "    rpm: {verify_repomd: false, paths: " + tc.paths + "}\n"))
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "rpm.paths") {
			t.Errorf("%s: %v, want an rpm.paths error mentioning %q", name, err, tc.want)
		}
	}
	hosted := strings.Replace(rpmRepo, "type: proxy\n    upstream: {url: \"https://dl.fedoraproject.org/pub/fedora/linux/updates/40/Everything/x86_64\"}", "type: hosted", 1)
	for extra, want := range map[string]string{"paths: [9/os]": "rpm.paths: set only when type is proxy", "allow_sha1: true": "rpm.allow_sha1: set only when type is proxy"} {
		if _, err := Parse(strings.NewReader(hosted + "    rpm: {signing_key_env: K, " + extra + "}\n")); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("hosted with %s: %v, want %q", extra, err, want)
		}
	}
}

func TestRPMPathMatch(t *testing.T) {
	for _, tc := range []struct {
		path, request string
		want          bool
	}{
		{"9/BaseOS/x86_64/os", "9/BaseOS/x86_64/os/repodata/repomd.xml", true},
		{"9/BaseOS/x86_64/os", "9/BaseOS/aarch64/os/repodata/repomd.xml", false},
		{"9/BaseOS/x86_64/os", "9/BaseOS/x86_64", false},
		{"$releasever/$basearch", "9.4/x86_64/repodata/repomd.xml", true},
		{"$releasever/$basearch", "rawhide/ppc64le/x", true},
		{"$releasever/$basearch", "9-stream/x86_64/x", false},
		{"$releasever/$basearch", "9/x86-64/x", false},
		{"$releasever/$basearch", "9/repodata/repomd.xml", false},
		{"$releasever/$basearch", "9/" + strings.Repeat("a", 17) + "/x", false},
		{"EL-$releasever-$basearch", "EL-9-x86_64/repodata/repomd.xml", true},
		{"EL-$releasever-$basearch", "EL-9-/repodata/repomd.xml", false},
		{"el$releasever", "el9/x", true},
		{"el$releasever", "fc9/x", false},
		{"a.b+c", "a.b+c/x", true},
		{"a.b+c", "aXb+c/x", false},
	} {
		p, err := ParseRPMPath(tc.path)
		if err != nil {
			t.Fatalf("ParseRPMPath(%q): %v", tc.path, err)
		}
		if got := p.Match(strings.Split(tc.request, "/")); got != tc.want {
			t.Errorf("%q matches %q = %v, want %v", tc.path, tc.request, got, tc.want)
		}
	}
	if p, _ := ParseRPMPath("a/$basearch/c"); p.Len() != 3 {
		t.Errorf("Len = %d, want 3", p.Len())
	}
}

// An rpm group (ADR 0059) signs the repomd.xml it merges and refuses a
// proxy's settings.
func TestRPMGroupValidation(t *testing.T) {
	head, _, _ := strings.Cut(rpmRepo, "  - name: fedora")
	const members = `  - {name: rpms, format: rpm, type: hosted, rpm: {signing_key_env: K}}
  - {name: fedora, format: rpm, type: proxy, upstream: {url: "https://dl.fedoraproject.org/pub/fedora/linux/updates/40/Everything/x86_64"}, rpm: {verify_repomd: false}}
  - {name: multi, format: rpm, type: proxy, upstream: {url: "https://mirror.example.com/pub"}, rpm: {verify_repomd: false, paths: ["9/BaseOS/x86_64/os"]}}
  - {name: vars, format: rpm, type: proxy, upstream: {url: "https://mirror.example.com/pub"}, rpm: {verify_repomd: false, paths: ["9/BaseOS/x86_64/os", "9/AppStream/$basearch/os"]}}
  - {name: debs, format: apt, type: hosted, apt: {signing_key_env: K, distributions: [stable]}}
`
	base := head + members
	for name, tc := range map[string]struct{ group, want string }{
		"valid":        {`{name: all, format: rpm, type: group, group: {members: [rpms, fedora]}, rpm: {signing_key_env: GK}}`, ""},
		"no rpm block": {`{name: all, format: rpm, type: group, group: {members: [rpms]}}`, "rpm.signing_key_env: required"},
		"bad env":      {`{name: all, format: rpm, type: group, group: {members: [rpms]}, rpm: {signing_key_env: "a b"}}`, "not an environment variable name"},
		"keys":         {`{name: all, format: rpm, type: group, group: {members: [rpms]}, rpm: {signing_key_env: GK, keys: [x]}}`, "a group signs the repomd.xml it merges"},
		"paths":        {`{name: all, format: rpm, type: group, group: {members: [rpms]}, rpm: {signing_key_env: GK, paths: [a]}}`, "rpm.paths: set only when type is proxy"},
		"paths member": {`{name: all, format: rpm, type: group, group: {members: [rpms, multi]}, rpm: {signing_key_env: GK}}`, ""},
		"releasever":   {`{name: all, format: rpm, type: group, group: {members: [rpms, vars]}, rpm: {signing_key_env: GK}}`, "members[1]: \"vars\" uses $releasever or $basearch in rpm.paths"},
		"apt member":   {`{name: all, format: rpm, type: group, group: {members: [debs]}, rpm: {signing_key_env: GK}}`, "members of a rpm group must be rpm"},
	} {
		_, err := Parse(strings.NewReader(base + "  - " + tc.group + "\n"))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: %v, want one mentioning %q", name, err, tc.want)
		}
	}
}
