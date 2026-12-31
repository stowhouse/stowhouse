//go:build e2e

package e2e

import (
	"net/http"
	"testing"
)

// TestProxyEnvironmentIsPinned checks that a test which sets HTTPS_PROXY for
// its nodes does not change where this process sends its own requests. Go
// reads the proxy variables once, at the first request, so whichever test
// made that request decided for all that ran after it.
func TestProxyEnvironmentIsPinned(t *testing.T) {
	const dead = "127.0.0.1:1"
	for _, k := range []string{"HTTPS_PROXY", "https_proxy"} {
		t.Setenv(k, "http://"+dead)
	}
	for _, k := range []string{"NO_PROXY", "no_proxy"} {
		t.Setenv(k, "")
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://registry.npmjs.org/", nil)
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := http.ProxyFromEnvironment(req)
	if err != nil {
		t.Fatal(err)
	}
	if proxy != nil && proxy.Host == dead {
		t.Errorf("the test process sends its requests to %s, the proxy this test set for its nodes", proxy)
	}
}
