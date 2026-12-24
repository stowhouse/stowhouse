package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCheckConfigUpstreamCredentials checks check-config says what the
// credentials directory holds and what it lacks, never a secret, and that
// none of it makes the file invalid (ADR 0088).
func TestCheckConfigUpstreamCredentials(t *testing.T) {
	const secret = "dir-s3cret-value"
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "corp.yaml"), "hosts: [npm.corp.example]\ntoken: "+secret+"\n")
	writeFile(t, filepath.Join(dir, "broken.yaml"), secret)
	example, err := os.ReadFile(filepath.Join("..", "..", "examples", "stowhouse.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	check := func(dir string) string {
		t.Helper()
		src := strings.Replace(string(example), `      url: "https://registry.npmjs.org"`+"\n", `      url: "https://registry.npmjs.org"`+"\n      credentials: {name: corp}\n", 1)
		src += "\nupstream_credentials: {dir: " + dir + "}\n"
		file := filepath.Join(t.TempDir(), "c.yaml")
		writeFile(t, file, src)
		var out, errOut bytes.Buffer
		if code := run([]string{"check-config", "-config", file}, strings.NewReader(""), &out, &errOut); code != 0 {
			t.Fatalf("exit %d: %s", code, errOut.String())
		}
		if strings.Contains(out.String()+errOut.String(), secret) {
			t.Error("the output holds a secret")
		}
		return out.String()
	}
	out := check(dir)
	for _, want := range []string{
		"# upstream credential corp is usable (bearer) for npm.corp.example\n", "# upstream credential broken cannot be used: ",
		"does not reach its upstream: ", `may not be sent to https://registry.npmjs.org`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%.1500s", want, out)
		}
	}
	if out := check(filepath.Join(dir, "none")); !strings.Contains(out, "the server does not start without it") {
		t.Errorf("a missing directory is not reported:\n%.800s", out)
	}
}
