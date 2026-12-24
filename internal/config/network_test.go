package config

import (
	"slices"
	"strings"
	"testing"
)

func TestUpstreamNetwork(t *testing.T) {
	u := mustParse(t, credRepo(`{url: "https://npm.corp.example", offline: true, proxy_url: "http://proxy.corp.example:3128",
      proxy_username_env: PU, proxy_password_env: PP, ca_file: /etc/ca.pem, client_cert_file: /etc/c.pem, client_key_file: /etc/k.pem}`)).Repositories[0].Upstream
	if !u.Offline || u.ProxyURL != "http://proxy.corp.example:3128" || u.ProxyUsernameEnv != "PU" || u.ProxyPasswordEnv != "PP" ||
		u.CAFile != "/etc/ca.pem" || u.ClientCertFile != "/etc/c.pem" || u.ClientKeyFile != "/etc/k.pem" {
		t.Errorf("upstream = %+v", u)
	}
	mustParse(t, credRepo(`{url: "http://mirror.corp.example", proxy_url: "https://proxy.corp.example/", ca_file: /etc/ca.pem}`))
}

func TestUpstreamNetworkErrors(t *testing.T) {
	const p = "repositories[0].upstream."
	for _, tc := range []struct {
		up    string
		paths []string
		msg   string
	}{
		{`proxy_url: "socks5://p.example:1080"`, []string{p + "proxy_url"}, "http"},
		{`proxy_url: "p.example:3128"`, []string{p + "proxy_url"}, "http"},
		{`proxy_url: "http://:3128"`, []string{p + "proxy_url"}, "host"},
		{`proxy_url: "http://p.example/path"`, []string{p + "proxy_url"}, "path"},
		{`proxy_url: "http://u:hunter2@p.example"`, []string{p + "proxy_url"}, "proxy_username_env"},
		{`proxy_url: "u:hunter2@p.example"`, []string{p + "proxy_url"}, "proxy_username_env"},
		{`proxy_url: "http://p.example", proxy_username_env: U`, []string{p + "proxy_password_env"}, "required with proxy_username_env"},
		{`proxy_url: "http://p.example", proxy_username_env: U, proxy_password_env: U`, []string{p + "proxy_password_env"}, "their own variables"},
		{`proxy_url: "http://p.example", proxy_username_env: "1U", proxy_password_env: P`, []string{p + "proxy_username_env"}, "not an environment variable name"},
		{`proxy_username_env: U, proxy_password_env: P`, []string{p + "proxy_url"}, "required with"},
		{`ca_file: ca.pem`, []string{p + "ca_file"}, "absolute path"},
		{`client_cert_file: /c.pem`, []string{p + "client_key_file"}, "required with client_cert_file"},
		{`client_key_file: /k.pem`, []string{p + "client_cert_file"}, "required with client_key_file"},
	} {
		_, err := Parse(strings.NewReader(credRepo(`{url: "https://r.example", ` + tc.up + `}`)))
		if err == nil {
			t.Errorf("%s: accepted", tc.up)
			continue
		}
		if got := fieldPaths(err); !slices.Equal(got, tc.paths) || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s: paths %v, err %v; want %v containing %q", tc.up, got, err, tc.paths, tc.msg)
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: the error shows the password: %v", tc.up, err)
		}
	}
	_, err := Parse(strings.NewReader(credRepo(`{url: "http://r.example", client_cert_file: /c.pem, client_key_file: /k.pem}`)))
	if err == nil || !strings.Contains(err.Error(), "only over https") {
		t.Errorf("client certificate over http: err = %v", err)
	}
}

// TestUpstreamNetworkRuntime: a runtime repository may be taken offline and
// may set nothing else of ADR 0076, and the proxy's variables cannot be
// lent to runtime repositories as upstream credentials.
func TestUpstreamNetworkRuntime(t *testing.T) {
	cfg := mustParse(t, runtimeBase)
	merge := func(set func(*Upstream)) (Repository, error) {
		u := up("https://r.example.com")
		set(&u)
		return cfg.MergeRuntimeRepository(Repository{Name: "npm2", Format: FormatNPM, Type: TypeProxy, Upstream: u})
	}
	if r, err := merge(func(u *Upstream) { u.Offline = true }); err != nil || !r.Upstream.Offline {
		t.Errorf("offline: %+v, %v", r.Upstream, err)
	}
	for field, set := range map[string]func(*Upstream){
		"proxy_url":          func(u *Upstream) { u.ProxyURL = "http://127.0.0.1:3128" },
		"proxy_username_env": func(u *Upstream) { u.ProxyUsernameEnv = "HOME" },
		"proxy_password_env": func(u *Upstream) { u.ProxyPasswordEnv = "HOME" },
		"ca_file":            func(u *Upstream) { u.CAFile = "/etc/passwd" },
		"client_cert_file":   func(u *Upstream) { u.ClientCertFile = "/etc/passwd" },
		"client_key_file":    func(u *Upstream) { u.ClientKeyFile = "/etc/passwd" },
	} {
		_, err := merge(set)
		if got := fieldPaths(err); !slices.Equal(got, []string{"upstream." + field}) || !strings.Contains(err.Error(), "only repositories in the configuration file") {
			t.Errorf("%s: paths %v, err %v", field, got, err)
		}
	}
	_, err := Parse(strings.NewReader(credRepo(`{url: "https://r.example", proxy_url: "http://p.example", proxy_username_env: PU, proxy_password_env: PP}`) +
		"\nruntime_repositories: {enabled: true, credential_env: [PU, PP]}\n"))
	if got := fieldPaths(err); !slices.Equal(got, []string{"runtime_repositories.credential_env[0]", "runtime_repositories.credential_env[1]"}) {
		t.Errorf("proxy variables in credential_env: paths %v, err %v", got, err)
	}
}
