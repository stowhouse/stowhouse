package config

import (
	"strings"
	"testing"
)

// TestHexRepository: a hex repository names the key it signs with, and a
// proxy of an upstream other than hex.pm the keys it verifies with.
func TestHexRepository(t *testing.T) {
	const key = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApqREcFDt5vV21JVe2QNB\nEdvzk6w36aNFhVGWN5toNJRjRJ6m4hIuG4KaXtDWVLjnvct6MYMfqhC79HAGwyF+\nIqR6Q6a5bbFSsImgBJwz1oadoVKD6ZNetAuCIK84cjMrEFRkELtEIPNHblCzUkkM\n3rS9+DPlnfG8hBvGi6tvQIuZmXGCxF/73hU0/MyGhbmEjIKRtG6b0sJYKelRLTPW\nXgK7s5pESgiwf2YC/2MGDXjAJfpfCd0RpLdvd4eRiXtVlE9qO9bND94E7PgQ/xqZ\nJ1i2xWFndWa6nfFnRxZmCStCOZWYYPlaxr+FZceFbpMwzTNs4g3d4tLNUcbKAIH4\n0wIDAQAB\n-----END PUBLIC KEY-----\n"
	if key != HexPMPublicKey {
		t.Fatal("the built-in key of hex.pm changed")
	}
	for _, tt := range []struct{ name, repo, want string }{
		{"hex.pm by default", `{name: h, format: hex, type: proxy, hex: {signing_key_env: HEX_KEY}}`, ""},
		{"hosted", `{name: h, format: hex, type: hosted, hex: {signing_key_env: HEX_KEY}}`, ""},
		{"another upstream with its key", `{name: h, format: hex, type: proxy, upstream: {url: "https://hex.corp.example"}, hex: {signing_key_env: HEX_KEY, keys: ["` + strings.ReplaceAll(key, "\n", `\n`) + `"]}}`, ""},
		{"no block", `{name: h, format: hex, type: proxy}`, "hex.signing_key_env: required"},
		{"no signing key", `{name: h, format: hex, type: hosted, hex: {}}`, "hex.signing_key_env: required"},
		{"both signing keys", `{name: h, format: hex, type: hosted, hex: {signing_key_env: HEX_KEY, signing_key: k}}`, "set one of signing_key_env and signing_key"},
		{"a key of signing_keys that is none", `{name: h, format: hex, type: hosted, hex: {signing_key: k}}`, `signing_keys has no key named "k"`},
		{"not a variable", `{name: h, format: hex, type: hosted, hex: {signing_key_env: "a b"}}`, "is not an environment variable name"},
		{"another upstream without a key", `{name: h, format: hex, type: proxy, upstream: {url: "https://hex.corp.example"}, hex: {signing_key_env: HEX_KEY}}`, "key_files or keys is required"},
		{"keys on a hosted repository", `{name: h, format: hex, type: hosted, hex: {signing_key_env: HEX_KEY, keys: ["x"]}}`, "verify a proxy's upstream"},
		{"a key that is none", `{name: h, format: hex, type: proxy, hex: {signing_key_env: HEX_KEY, keys: ["not pem"]}}`, "hex.keys[0]"},
		{"a relative key file", `{name: h, format: hex, type: proxy, hex: {signing_key_env: HEX_KEY, key_files: [keys/hex.pem]}}`, "must be an absolute path"},
		{"an unknown field", `{name: h, format: hex, type: proxy, hex: {signing_key_env: HEX_KEY, verify: false}}`, "verify"},
		{"the block on another format", `{name: h, format: npm, type: proxy, hex: {signing_key_env: HEX_KEY}}`, "set only when format is hex"},
	} {
		_, err := Parse(strings.NewReader(minimal + "  - " + tt.repo + "\n"))
		switch {
		case tt.want == "" && err != nil:
			t.Errorf("%s: %v", tt.name, err)
		case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
			t.Errorf("%s: error %v, want one containing %q", tt.name, err, tt.want)
		}
	}
	c := mustParse(t, minimal+"  - {name: h, format: hex, type: proxy, hex: {signing_key_env: HEX_KEY}}\n")
	if got := c.Repositories[1].Upstream.URL; got != DefaultHexURL {
		t.Errorf("default upstream %q", got)
	}
	if got := c.Repositories[1].OSVEcosystem(); got != "Hex" {
		t.Errorf("OSV ecosystem %q", got)
	}
}
