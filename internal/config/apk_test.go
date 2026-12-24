package config

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"testing"
)

const apkBase = `version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
osv: {enabled: true, vulnerabilities: true}
auth: {anonymous_read: true}
runtime_repositories: {enabled: true}
signing_keys:
  - {name: alpine, key_envs: [K1, K2], repositories: ["*"]}
policy:
  rules:
    - {name: mal, type: osv-malicious}
    - {name: age, type: min-age, min_age: 72h}
    - {name: dc, type: dependency-confusion, dependency_confusion: {hosted_claims: true}}
    - {name: lic, type: licence, licence: {deny: [GPL-3.0-only]}}
    - name: lists
      type: package-list
      package_list: {deny: [{ecosystem: apk, packages: ["busybox*"], versions: ["<1.36.1-r2"], reason: old}]}
repositories:
`

func rsaPublicKey(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestAPKRepositories(t *testing.T) {
	c, err := Parse(strings.NewReader(apkBase + `
  - {name: up, format: apk, type: proxy, upstream: {url: "https://dl-cdn.alpinelinux.org/alpine", exclude: ["old-*"]}, apk: {key_files: [/etc/apk/keys/a.rsa.pub], signing_key: alpine}, policy: [age, dc, lic, lists]}
  - {name: raw, format: apk, type: proxy, upstream: {url: "https://dl-cdn.alpinelinux.org/alpine"}, apk: {key_files: [/k], filter_index: false}}
  - {name: int, format: apk, type: hosted, apk: {signing_key_env: K1}, policy: [age, lists]}
  - {name: all, format: apk, type: group, apk: {signing_key_envs: [K1, K2]}, group: {members: [int, up], writable_member: int, exclusive: ["corp-*"]}}
`))
	if err != nil {
		t.Fatal(err)
	}
	if s := c.Repositories[0].APK; !s.FilterIndex || c.Repositories[1].APK.FilterIndex {
		t.Errorf("filter_index: %+v", s)
	}
	for i, want := range [][]string{{"K1", "K2"}, nil, {"K1"}, {"K1", "K2"}} {
		if got := c.SigningKeys.EnvsFor(c.Repositories[i]); !slices.Equal(got, want) {
			t.Errorf("%s signs with %v, want %v", c.Repositories[i].Name, got, want)
		}
	}
	proxy := func(rest string) string {
		return `  - {name: up, format: apk, type: proxy, upstream: {url: "https://a.example/alpine"}, ` + rest + "}\n"
	}
	hosted := func(rest string) string { return "  - {name: int, format: apk, type: hosted, " + rest + "}\n" }
	const ok = "apk: {key_files: [/k], signing_key: alpine}"
	for repo, want := range map[string]string{
		proxy("apk: {signing_key: alpine}"): "key_files or keys is required",
		proxy("policy: []"):                 "key_files or keys is required",
		proxy("apk: {key_files: [/k]}"):     "signing_key_env: required",
		proxy("apk: {key_files: [/k], filter_index: false, signing_key: alpine}"):                  "signing_key: set only when filter_index is true",
		proxy("apk: {key_files: [k], signing_key: alpine}"):                                        "key_files[0]",
		proxy("apk: {key_files: [/k, /k], signing_key: alpine}"):                                   "listed twice",
		proxy("apk: {keys: [junk], signing_key: alpine}"):                                          "keys[0]",
		proxy("apk: {key_files: [/k], signing_key: nope}"):                                         "no key named",
		proxy("apk: {key_files: [/k], signed: false}"):                                             "signed",
		proxy(ok + ", policy: [mal]"):                                                              "no data for apk repositories",
		hosted("policy: []"):                                                                       "RSA private key in PEM",
		hosted("apk: {signing_key: alpine, key_files: [/k]}"):                                      "verify a proxy's upstream",
		hosted("apk: {signing_key: alpine}, quota: {namespaces: {corp: 1000}}"):                    "names have no namespace",
		"  - {name: d, format: rpm, type: hosted, rpm: {signing_key: alpine}, apk: {}}\n":          "set only when format is apk",
		"  - {name: g, format: apk, type: group, group: {members: [g2]}, apk: {signing_key: x}}\n": "no repository named",
		hosted("apk: {signing_key: alpine}") + "  - {name: g, format: apk, type: group, group: {members: [int], exclusive: [\"so:x\"]}, apk: {signing_key: alpine}}\n": "can never match a apk package",
	} {
		if _, err := Parse(strings.NewReader(apkBase + repo)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", repo, err, want)
		}
	}
	for old, bad := range map[string][2]string{
		`"busybox*"`:     {`"main/busybox"`, "names have no '/'"},
		`"<1.36.1-r2"`:   {`"<1.36.1-r2.x86_64"`, "names an architecture"},
		`["busybox*"]`:   {`["busybox=1.36"]`, "a version goes in versions"},
		`["<1.36.1-r2`:   {`["<1.36.1-2`, "not an apk version"},
		`"busybox*"], v`: {`"cmd:sh"], v`, "can never match a"},
	} {
		src := strings.Replace(apkBase, old, bad[0], 1) + hosted("apk: {signing_key: alpine}, policy: [lists]")
		if _, err := Parse(strings.NewReader(src)); err == nil || !strings.Contains(err.Error(), bad[1]) {
			t.Errorf("%s: %v, want %q", bad[0], err, bad[1])
		}
	}
}

// TestAPKRuntime: a repository created at runtime names neither files nor
// variables of the server, and is read back from storage as it was.
func TestAPKRuntime(t *testing.T) {
	cfg := mustParse(t, strings.Replace(apkBase, "repositories:\n", "repositories: []\n", 1))
	key := rsaPublicKey(t)
	up := defaultUpstream()
	up.URL = "https://dl-cdn.alpinelinux.org/alpine"
	repo := func(s APKSettings) Repository {
		return Repository{Name: "alpine", Format: FormatAPK, Type: TypeProxy, Upstream: up, APK: &s}
	}
	r, err := cfg.MergeRuntimeRepository(repo(APKSettings{Keys: []string{key}, FilterIndex: true, SigningKeyEnvs: []string{}, SigningKey: "alpine"}))
	if err != nil {
		t.Fatal(err)
	}
	clone := r.Clone()
	clone.APK.Keys[0] = "changed"
	if r.APK.Keys[0] != key {
		t.Error("Clone shares the keys")
	}
	b, err := MarshalRepositoryJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseRepositoryJSON(b)
	if err != nil || back.APK == nil || back.APK.Keys[0] != key || !back.APK.FilterIndex || back.SigningKeyName() != "alpine" || back.SigningKeyField() != "apk.signing_key" {
		t.Errorf("read back as %+v, %v", back.APK, err)
	}
	for path, s := range map[string]APKSettings{
		"apk.key_files":        {KeyFiles: []string{"/etc/passwd"}, FilterIndex: true, SigningKey: "alpine"},
		"apk.signing_key_env":  {Keys: []string{key}, FilterIndex: true, SigningKeyEnv: "HOME"},
		"apk.signing_key_envs": {Keys: []string{key}, FilterIndex: true, SigningKeyEnvs: []string{"HOME"}},
	} {
		_, err := cfg.MergeRuntimeRepository(repo(s))
		var fe *FieldError
		if !errors.As(err, &fe) || fe.Path != path {
			t.Errorf("%v, want a FieldError at %s", err, path)
		}
	}
}
