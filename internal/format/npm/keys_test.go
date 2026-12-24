package npm

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

const keysDoc = `{"keys":[{"expires":null,"keyid":"SHA256:abc","keytype":"ecdsa-sha2-nistp256","scheme":"ecdsa-sha2-nistp256","key":"MFkw"}]}`

// TestProxyKeys serves upstream's signing keys with each key as upstream
// wrote it, and refuses a document that is not a list of keys.
func TestProxyKeys(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.reg.set("/-/npm/v1/keys", []byte(keysDoc))

	resp, body := e.get(t, "/-/npm/v1/keys", nil)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("keys = %d %q: %s", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	var got, want map[string][]map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("served %s: %v", body, err)
	}
	if err := json.Unmarshal([]byte(keysDoc), &want); err != nil {
		t.Fatal(err)
	}
	if len(got["keys"]) != 1 || got["keys"][0]["keyid"] != want["keys"][0]["keyid"] || got["keys"][0]["key"] != "MFkw" {
		t.Errorf("served %s, want %s", body, keysDoc)
	}

	for name, doc := range map[string]string{"not json": "<html>", "no keys member": `{"other":1}`} {
		e2 := newEnv(t, envOptions{})
		e2.reg.set("/-/npm/v1/keys", []byte(doc))
		if resp, body := e2.get(t, "/-/npm/v1/keys", nil); resp.StatusCode != http.StatusBadGateway {
			t.Errorf("%s: keys = %d, want 502: %s", name, resp.StatusCode, body)
		}
	}

	e3 := newEnv(t, envOptions{})
	e3.reg.setStatus(http.StatusInternalServerError)
	if resp, body := e3.get(t, "/-/npm/v1/keys", nil); resp.StatusCode < 500 {
		t.Errorf("upstream failure: keys = %d: %s", resp.StatusCode, body)
	}
}

// TestHostedAndGroupKeys checks a hosted repository has no keys (404), and
// a group asks its proxies after its hosted members, so npm audit
// signatures works against the group.
func TestHostedAndGroupKeys(t *testing.T) {
	e := newGroupEnv(t)
	e.proxy.reg.set("/-/npm/v1/keys", []byte(keysDoc))

	if rec := e.do(http.MethodGet, "internal", "/-/npm/v1/keys", tokPublisher, nil); rec.Code != http.StatusNotFound {
		t.Errorf("hosted keys = %d, want 404: %s", rec.Code, rec.Body.String())
	}
	rec := e.do(http.MethodGet, "all", "/-/npm/v1/keys", tokGroupReader, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"keyid":"SHA256:abc"`) {
		t.Errorf("group keys = %d: %s", rec.Code, rec.Body.String())
	}
}
