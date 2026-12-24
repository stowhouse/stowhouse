package upstream

import (
	"net/http"
	"testing"
)

func TestTransportPoolsIdleConnections(t *testing.T) {
	tr := Transport()
	if tr == nil {
		t.Fatal("Transport() is nil with the standard http.DefaultTransport")
	}
	if tr.MaxIdleConnsPerHost != IdleConnsPerHost {
		t.Errorf("MaxIdleConnsPerHost %d, want %d", tr.MaxIdleConnsPerHost, IdleConnsPerHost)
	}
	if tr == http.DefaultTransport {
		t.Error("Transport() returned http.DefaultTransport itself, not a clone")
	}
	c := defaultHTTPClient()
	if got, ok := c.Transport.(*http.Transport); !ok || got.MaxIdleConnsPerHost != IdleConnsPerHost {
		t.Errorf("defaultHTTPClient transport %#v", c.Transport)
	}
}
