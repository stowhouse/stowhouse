// Package testutil holds helpers shared by tests in several packages. It is
// imported only from _test.go files.
//
// The real-client tests (ADR 0005) run the package managers users run (npm,
// uv, pip) against a stowhouse test server. A developer machine may lack
// some of them, so a missing client skips its test locally; CI sets
// STOWHOUSE_REQUIRE_CLIENTS=1, which turns a missing client into a failure
// so the tests cannot silently stop running there.
package testutil

import (
	"os"
	"os/exec"
	"testing"
)

// RequireClientsEnv names the environment variable that, set to "1", makes
// LookClient fail instead of skip.
const RequireClientsEnv = "STOWHOUSE_REQUIRE_CLIENTS"

// LookClient returns the path of the executable name on PATH. When it is
// absent, the test is skipped, or failed if RequireClientsEnv is "1".
func LookClient(t testing.TB, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		if os.Getenv(RequireClientsEnv) == "1" {
			t.Fatalf("%s is not on PATH and %s=1", name, RequireClientsEnv)
		}
		t.Skipf("%s is not on PATH", name)
	}
	return p
}

// LoaderEnv returns the dynamic-loader variables set in the test's own
// environment, as KEY=value entries, for clients the tests run with an
// otherwise minimal environment. actions/setup-python on a self-hosted runner
// installs a CPython that finds libpython only through LD_LIBRARY_PATH, so
// dropping it makes python, pip and uv fail to start.
func LoaderEnv() []string {
	var env []string
	for _, k := range []string{"LD_LIBRARY_PATH"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}
