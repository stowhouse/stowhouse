package config

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestReservedSecretEnvRefused: a variable the file reads a secret from can
// be neither an upstream credential of runtime repositories, whose admins
// choose the upstream, nor the secret the sign-in proxy knows.
func TestReservedSecretEnvRefused(t *testing.T) {
	const signIn = proxyMinimal + "    secret_env: SECRET\n"
	for name, tt := range map[string]struct{ yaml, what string }{
		"audit chain":      {"audit: {chain: {enabled: true, signing_key_envs: [OTHER, SECRET]}}\n", "audit.chain.signing_key_envs"},
		"runtime webhooks": {"webhooks: {runtime: {enabled: true, key_envs: [OTHER, SECRET]}}\n", "webhooks.runtime.key_envs"},
		"SMTP":             {"notifications: {smtp: {host: mail.example.com, username: u, password_env: SECRET, from: a@example.com}}\n", "notifications.smtp.password_env"},
		"apk":              {"  - {name: r, format: apk, type: hosted, apk: {signing_key_env: SECRET}}\n", "apk.signing_key_env"},
		"apk, two keys":    {"  - {name: r, format: apk, type: hosted, apk: {signing_key_envs: [OTHER, SECRET]}}\n", "apk.signing_key_envs"},
		"hex":              {"  - {name: r, format: hex, type: hosted, hex: {signing_key_env: SECRET}}\n", "hex.signing_key_env"},
	} {
		t.Run(name, func(t *testing.T) {
			// Valid by itself, so that the refusals below are of the reuse.
			mustParse(t, minimal+tt.yaml)
			for path, reuse := range map[string]string{
				"runtime_repositories.credential_env[0]": "runtime_repositories: {enabled: true, credential_env: [SECRET]}\n",
				"ui.proxy_sign_in.secret_env":            signIn,
			} {
				_, err := Parse(strings.NewReader(minimal + tt.yaml + reuse))
				if got := fieldPaths(err); !slices.Equal(got, []string{path}) || !strings.Contains(err.Error(), "("+tt.what+")") {
					t.Errorf("%s: error %v, want one naming %s", path, err, tt.what)
				}
			}
		})
	}
}

// upstreamCredentialEnv are the settings that name a variable and that
// reservedSecretEnv leaves out. Everything else that ends in _env or _envs
// has to be reserved: add a setting here only if an admin of runtime
// repositories may send its value to an upstream of their choosing.
var upstreamCredentialEnv = map[string]bool{
	// The credentials of a file repository's upstream: runtime repositories
	// may share them when the operator lists them.
	"repositories[].upstream.credentials.username_env": true,
	"repositories[].upstream.credentials.password_env": true,
	"repositories[].upstream.credentials.token_env":    true,
	// The list of what runtime repositories may use, which is what the
	// reserved names are checked against.
	"runtime_repositories.credential_env": true,
}

// TestReservedSecretEnvIsComplete sets every setting that names an
// environment variable, so that a new one cannot be forgotten in
// reservedSecretEnv: it fails until the setting is reserved or listed above.
func TestReservedSecretEnvIsComplete(t *testing.T) {
	var c Config
	paths := fillEnvFields(t, reflect.ValueOf(&c).Elem())
	// A rule's parameters are behind an interface, so the walk of Config
	// does not see them.
	for _, rt := range ruleTypes.list {
		if rt.NewParams != nil {
			for _, p := range fillEnvFields(t, reflect.ValueOf(rt.NewParams())) {
				paths = append(paths, "policy.rules[]."+rt.Block+"."+p)
			}
		}
	}
	// Two settings are read only under a condition: the bootstrap value
	// with local users, the ECR keys with the source that takes them from
	// the environment.
	c.UI.LocalUsers.Enabled = true
	c.Repositories[0].Upstream.Credentials.AWSECR.Source = S3CredentialsEnv

	reserved := c.reservedSecretEnv()
	for _, p := range paths {
		switch _, ok := reserved[p]; {
		case !ok && !upstreamCredentialEnv[p]:
			t.Errorf("%s is not in reservedSecretEnv: an admin could have its secret sent to an upstream", p)
		case ok && upstreamCredentialEnv[p]:
			t.Errorf("%s is reserved, and runtime repositories may use it", p)
		}
	}
	for p := range upstreamCredentialEnv {
		if !slices.Contains(paths, p) {
			t.Errorf("%s is excepted, and no such setting exists", p)
		}
	}
}

// TestFillEnvFields: the walk above reaches a setting wherever it is.
func TestFillEnvFields(t *testing.T) {
	type leaf struct {
		KeyEnv  string   `yaml:"key_env,omitempty"`
		KeyEnvs []string `yaml:"key_envs"`
		Name    string   `yaml:"name"`
	}
	type Inline struct {
		InEnv string `yaml:"in_env"`
	}
	type tree struct {
		Struct leaf             `yaml:"struct"`
		Ptr    *leaf            `yaml:"ptr"`
		Slice  []leaf           `yaml:"slice"`
		Ptrs   []*leaf          `yaml:"ptrs"`
		Map    map[string]leaf  `yaml:"map"`
		PtrMap map[string]*leaf `yaml:"ptr_map"`
		Inline `yaml:",inline"`
		Hidden leaf  `yaml:"-"`
		Self   *tree `yaml:"self"`
	}
	var v tree
	got := fillEnvFields(t, reflect.ValueOf(&v).Elem())
	want := []string{"in_env"}
	for _, p := range []string{"struct", "ptr", "slice[]", "ptrs[]", "map{}", "ptr_map{}"} {
		want = append(want, p+".key_env", p+".key_envs")
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("paths = %q, want %q", got, want)
	}
	for p, l := range map[string]leaf{"struct": v.Struct, "ptr": *v.Ptr, "slice[]": v.Slice[0], "ptrs[]": *v.Ptrs[0],
		"map{}": slices.Collect(maps.Values(v.Map))[0], "ptr_map{}": *slices.Collect(maps.Values(v.PtrMap))[0]} {
		if l.KeyEnv != p+".key_env" || !slices.Equal(l.KeyEnvs, []string{p + ".key_envs"}) || l.Name != "" {
			t.Errorf("%s = %+v", p, l)
		}
	}
}

// fillEnvFields sets every field below v whose YAML key ends in _env or
// _envs to its own path, and returns the paths. On the way it allocates
// pointers and gives slices ("[]") and maps ("{}") one element.
func fillEnvFields(t *testing.T, v reflect.Value) []string {
	t.Helper()
	var paths []string
	var open []reflect.Type // The structs being walked: a type inside itself ends the walk.
	var walk func(v reflect.Value, path string)
	walk = func(v reflect.Value, path string) {
		switch v.Kind() {
		case reflect.Pointer:
			if slices.Contains(open, v.Type().Elem()) {
				return
			}
			if v.IsNil() {
				v.Set(reflect.New(v.Type().Elem()))
			}
			walk(v.Elem(), path)
		case reflect.Slice:
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
			walk(v.Index(0), path+"[]")
		case reflect.Map:
			elem := reflect.New(v.Type().Elem()).Elem()
			walk(elem, path+"{}")
			v.Set(reflect.MakeMap(v.Type()))
			v.SetMapIndex(reflect.Zero(v.Type().Key()), elem)
		case reflect.Struct:
			if slices.Contains(open, v.Type()) {
				return
			}
			open = append(open, v.Type())
			defer func() { open = open[:len(open)-1] }()
			for i := range v.NumField() {
				f := v.Type().Field(i)
				key, opts, _ := strings.Cut(f.Tag.Get("yaml"), ",")
				if !f.IsExported() || key == "-" {
					continue // Not a setting.
				}
				at := path
				if !strings.Contains(opts, "inline") {
					at = strings.TrimPrefix(path+"."+key, ".")
				}
				if !strings.HasSuffix(key, "_env") && !strings.HasSuffix(key, "_envs") {
					walk(v.Field(i), at)
					continue
				}
				switch p := v.Field(i).Addr().Interface().(type) {
				case *string:
					*p = at
				case *[]string:
					*p = []string{at}
				default:
					t.Fatalf("%s is a %s, which this test cannot set", at, f.Type)
				}
				paths = append(paths, at)
			}
		}
	}
	walk(v, "")
	return paths
}
