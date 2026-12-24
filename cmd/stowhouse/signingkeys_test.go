package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestCheckConfigSigningKeys checks check-config says which signing keys
// are set and usable (ADR 0111), and prints none.
func TestCheckConfigSigningKeys(t *testing.T) {
	key := testutil.NewPGPKey(t)
	t.Setenv("STOWHOUSE_TEST_CMD_KEY", string(key.SecretKey(t)))
	t.Setenv("STOWHOUSE_TEST_CMD_RSA", fakeupstream.NewAPKKey(t, 1).PrivateKey(t))
	file := filepath.Join(t.TempDir(), "stowhouse.yaml")
	if err := os.WriteFile(file, []byte(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
auth: {anonymous_read: true}
signing_keys:
  - {name: packages, key_envs: [STOWHOUSE_TEST_CMD_KEY], repositories: ["*"]}
  - {name: alpine, key_envs: [STOWHOUSE_TEST_CMD_RSA], repositories: ["*"]}
  - {name: gone, key_envs: [STOWHOUSE_TEST_CMD_GONE], repositories: ["*"]}
repositories:
  - {name: rpms, format: rpm, type: hosted, rpm: {signing_key_envs: [STOWHOUSE_TEST_CMD_KEY, STOWHOUSE_TEST_CMD_NEXT]}}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"check-config", "-config", file}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	for _, want := range []string{
		"# signing key packages: environment variable STOWHOUSE_TEST_CMD_KEY is set\n",
		"# repository rpms signing key: environment variable STOWHOUSE_TEST_CMD_NEXT is unset\n",
		"# signing key packages signs with ",
		"# signing key alpine signs with ", " (RSA, for apk repositories)\n",
		`# signing key gone cannot be used: pgp: unusable signing key: the environment variable "STOWHOUSE_TEST_CMD_GONE" holds no signing key`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String()+errOut.String(), "PRIVATE KEY") {
		t.Error("check-config prints a key")
	}
}
