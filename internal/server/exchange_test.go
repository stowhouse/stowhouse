package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestServeTokenExchange boots a node with workload identity and token
// exchange, trades a GitHub-shaped token for a stowhouse one at the
// endpoint and reads a repository with it; a platform token a repository
// would refuse gets nothing, and neither token reaches a log.
func TestServeTokenExchange(t *testing.T) {
	p := testutil.NewOIDCProvider(t, "unused", false)
	key := filepath.Join(t.TempDir(), "exchange.key")
	if err := os.WriteFile(key, []byte(strings.Repeat("k3y", 16)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := newWorld(t)
	r := start(t, fakeOptions(w.configWith(t, "public", federationAuth(p)+"  token_exchange: {key_file: \""+key+"\", token_lifetime: 5m}\n"), newFakeStore()))
	r.waitReady(t)
	main := p.MintWorkloadToken("stowhouse", testutil.GitHubClaims("acme/app", "refs/heads/main"))

	code, body := r.send(t, http.MethodPost, auth.ExchangePath, "", bearer(main)...)
	if code != http.StatusOK {
		t.Fatalf("exchange: %d %s", code, body)
	}
	var out struct {
		Token     string `json:"token"`
		Principal string `json:"principal"`
		ExpiresIn int    `json:"expires_in"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.Token, auth.ExchangeTokenPrefix) || out.Principal != "oidc:acme-release:repo:acme/app:ref:refs/heads/main" ||
		out.ExpiresIn < 290 || out.ExpiresIn > 300 {
		t.Fatalf("reply: principal %q, expires_in %d", out.Principal, out.ExpiresIn)
	}
	if code, body := r.get(t, "/repository/npm/is-number", bearer(out.Token)...); code != http.StatusOK {
		t.Errorf("read with the exchanged token: %d %.200s", code, body)
	}
	if code, _ := r.get(t, "/repository/npm/is-number", bearer(out.Token+"A")...); code != http.StatusUnauthorized {
		t.Errorf("read with a forged token: %d", code)
	}
	for name, tc := range map[string]struct {
		hdr  []string
		want int
	}{
		"wrong audience": {bearer(p.MintWorkloadToken("other", testutil.GitHubClaims("acme/app", "refs/heads/main"))), 401},
		"feature branch": {bearer(p.MintWorkloadToken("stowhouse", testutil.GitHubClaims("acme/app", "refs/heads/feature"))), 403},
		"no credentials": {nil, 401},
		"exchanged":      {bearer(out.Token), 400},
	} {
		if code, body := r.send(t, http.MethodPost, auth.ExchangePath, "", tc.hdr...); code != tc.want || strings.Contains(body, auth.ExchangeTokenPrefix) {
			t.Errorf("%s: %d %s, want %d", name, code, body, tc.want)
		}
	}
	if err := r.stop(t); err != nil {
		t.Fatal(err)
	}
	logs := r.logs.String()
	if !strings.Contains(logs, "workload token exchanged") {
		t.Errorf("exchange not logged:\n%s", logs)
	}
	for _, o := range []string{logs, r.audit.String()} {
		for _, tok := range []string{main, strings.Split(main, ".")[2], out.Token, out.Token[strings.LastIndexByte(out.Token, '.')+1:]} {
			if strings.Contains(o, tok) {
				t.Error("a token reached the logs")
			}
		}
	}
}

// TestServeTokenExchangeOff: without a key file there is no endpoint.
func TestServeTokenExchangeOff(t *testing.T) {
	p := testutil.NewOIDCProvider(t, "unused", false)
	w := newWorld(t)
	r := start(t, fakeOptions(w.configWith(t, "public", federationAuth(p)), newFakeStore()))
	r.waitReady(t)
	main := p.MintWorkloadToken("stowhouse", testutil.GitHubClaims("acme/app", "refs/heads/main"))
	if code, body := r.send(t, http.MethodPost, auth.ExchangePath, "", bearer(main)...); code != http.StatusNotFound || strings.Contains(body, auth.ExchangeTokenPrefix) {
		t.Errorf("exchange without a key: %d %s", code, body)
	}
}
