//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// firstSeenAge is the min-age of TestGoFirstSeenAcrossReplicas: long
// enough that half of it outlasts the requests made in between, short
// enough to wait out.
const firstSeenAge = 20 * time.Second

// firstSeenConfig is a replica with a go proxy of %[1]q (checksum database
// %[2]s at %[3]q, key %[4]q) and an apt proxy of %[5]q (keyring %[6]q),
// both behind a min-age of firstSeenAge, open to anonymous reads. Loopback
// is a trusted proxy, for the go command's TLS front. The doubled verbs
// are uiNodes'.
const firstSeenConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, trusted_proxies: ["127.0.0.1/32"]}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: go
    format: go
    type: proxy
    upstream: {url: %[1]q, timeout: 120s}
    policy: [min-age]
    go:
      sumdb: {name: %[2]s, url: %[3]q, public_key: %[4]q}
  - name: debian
    format: apt
    type: proxy
    upstream: {url: %[5]q}
    policy: [min-age]
    apt: {keyring_files: [%[6]q], distributions: [bookworm], architectures: [amd64]}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: %[7]s, on_error: fail-closed}
osv: {enabled: false}
audit: {output: %%[2]q}
auth: {anonymous_read: true}
`

// TestGoFirstSeenAcrossReplicas is the exit test of #149 (ADR 0011 and
// ADR 0037 as amended): min-age counts from the first time stowhouse saw
// a version, kept in the shared metadata store, so neither a backdated
// commit time nor a missing publish time lets a version through, and no
// replica restarts the clock. A real go command is refused a module whose
// commit is dated two years back through one replica; halfway through the
// age the other replica refuses it too; once the age has passed since the
// first replica saw it, the other replica serves it, though that replica
// first saw it less than the age ago. An apt .deb, which has no publish
// time at all, goes the same way over HTTP.
func TestGoFirstSeenAcrossReplicas(t *testing.T) {
	t.Parallel()
	goBin := testutil.LookClient(t, "go")

	const mod, ver = "example.com/e2e/backdated", "v1.0.0"
	goUp := fakeupstream.NewGo(t)
	goUp.Add(t, mod, ver, map[string]string{
		"go.mod":       "module " + mod + "\n\ngo 1.22\n",
		"backdated.go": "package backdated\n",
	}, time.Now().AddDate(-2, 0, 0))

	apt := fakeupstream.NewApt(t, fakeupstream.AptOptions{ValidFor: 24 * time.Hour})
	apt.Add(t, "bookworm", "main", "hello", "2.10-3", "amd64", nil)
	apt.Publish(t)
	keyring := filepath.Join(t.TempDir(), "archive.gpg")
	if err := os.WriteFile(keyring, apt.Key.PublicKey(t), 0o600); err != nil {
		t.Fatal(err)
	}
	deb := "/repository/debian/" + fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")

	cfg := fmt.Sprintf(firstSeenConfig, goUp.URL, goUp.SumDBName, goUp.SumDBURL, goUp.SumDBKey, apt.URL, keyring, firstSeenAge)
	a, b := uiNodes(t, func(string) string { return cfg })
	goA := newGoEnv(t, goBin, tlsFront(t, a.url), goUp.SumDBKey, "")
	goB := newGoEnv(t, goBin, tlsFront(t, b.url), goUp.SumDBKey, "")
	download := func(g *goEnv) (string, error) {
		return g.run(t, t.TempDir(), "mod", "download", mod+"@"+ver)
	}

	start := time.Now()
	if out, err := download(goA); err == nil {
		t.Fatalf("go downloaded a backdated version stowhouse first saw just now\n%s", out)
	}
	a.requireRefusal(t, "go:"+mod+"@"+ver, "min-age", "upstream, first seen")
	httpGet(t, a.url+deb, http.StatusForbidden)
	a.requireRefusal(t, "apt:hello@2.10-3", "min-age", "first seen")
	// Both versions were first seen by now.
	seen := time.Now()

	// Halfway through the age, or once more time has passed since seen than
	// the end of the test waits beyond the age: on a slow machine the first
	// replica's part alone can take half the age.
	sleepUntil(t, start.Add(firstSeenAge/2))
	sleepUntil(t, seen.Add(3*time.Second))
	bFirst := time.Now()
	if out, err := download(goB); err == nil {
		t.Fatalf("the other replica served the version halfway through the age\n%s", out)
	}
	httpGet(t, b.url+deb, http.StatusForbidden)

	sleepUntil(t, seen.Add(firstSeenAge+time.Second))
	if since := time.Since(bFirst); since >= firstSeenAge {
		t.Fatalf("the second replica first asked %v ago, not under the age %v: the test cannot tell a shared clock from its own", since, firstSeenAge)
	}
	if out, err := download(goB); err != nil {
		t.Fatalf("the other replica refused the version after the age had passed since the first saw it: %v\n%s", err, out)
	}
	httpGet(t, b.url+deb, http.StatusOK)
}
