package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestOCIRuntimeRepositories creates, edits and exports runtime oci
// repositories through the API: a proxy, a hosted repository and a group
// of both, which is served under /v2/ at once.
func TestOCIRuntimeRepositories(t *testing.T) {
	e := newEnv(t, true)
	h := admin()
	proxy := map[string]any{"name": "hub", "format": "oci", "type": "proxy",
		"upstream": map[string]any{"url": publicUpstream}, "oci": map[string]any{"index_upstream_sboms": true}}
	expect(t, "create oci proxy", e.do(t, http.MethodPost, "/api/v1/repositories", h, proxy), http.StatusCreated, "")
	hosted := map[string]any{"name": "images", "format": "oci", "type": "hosted", "oci": map[string]any{"immutable_tags": []string{"v*"}}}
	r := e.do(t, http.MethodPost, "/api/v1/repositories", h, hosted)
	expect(t, "create oci hosted", r, http.StatusCreated, "")
	hostedTag := r.Header.Get("ETag")
	group := map[string]any{"name": "all", "format": "oci", "type": "group",
		"group": map[string]any{"members": []string{"images", "hub"}, "writable_member": "images", "exclusive": []string{"acme/**"}}}
	r = e.do(t, http.MethodPost, "/api/v1/repositories", h, group)
	expect(t, "create oci group", r, http.StatusCreated, "")
	tag := r.Header.Get("ETag")

	bad := map[string]any{"name": "mixed", "format": "oci", "type": "group", "group": map[string]any{"members": []string{"npm"}}}
	expect(t, "oci group with an npm member", e.do(t, http.MethodPost, "/api/v1/repositories", h, bad), http.StatusBadRequest, "group.members[0]")
	bad = map[string]any{"name": "caps", "format": "oci", "type": "group", "group": map[string]any{"members": []string{"images"}, "exclusive": []string{"Acme/*"}}}
	expect(t, "oci group with a capital pattern", e.do(t, http.MethodPost, "/api/v1/repositories", h, bad), http.StatusBadRequest, "group.exclusive[0]")
	bad = map[string]any{"name": "pw", "format": "oci", "type": "group", "group": map[string]any{"members": []string{"hub"}, "writable_member": "hub"}}
	expect(t, "oci group writing to a proxy", e.do(t, http.MethodPost, "/api/v1/repositories", h, bad), http.StatusBadRequest, "group.writable_member")

	bad = map[string]any{"name": "far", "format": "oci", "type": "hosted", "oci": map[string]any{"redirect_downloads": true}}
	expect(t, "redirects without signed URLs", e.do(t, http.MethodPost, "/api/v1/repositories", h, bad), http.StatusBadRequest, "oci.redirect_downloads")

	bad = map[string]any{"name": "own", "format": "oci", "type": "hosted", "oci": map[string]any{"index_upstream_sboms": true}}
	expect(t, "SBOMs of an upstream on a hosted repository", e.do(t, http.MethodPost, "/api/v1/repositories", h, bad), http.StatusBadRequest, "oci.index_upstream_sboms")

	// The group is served under /v2/ at once: an unknown image is the
	// spec's 404, not "repository name not known".
	r = e.do(t, http.MethodGet, "/v2/all/acme/app/tags/list", h, nil)
	if r.StatusCode != http.StatusNotFound || !strings.Contains(body(r), "all/acme/app") {
		t.Errorf("tags through the runtime group = %d %s", r.StatusCode, body(r))
	}

	// An edit reorders the members.
	group["group"] = map[string]any{"members": []string{"hub", "images"}, "writable_member": "images"}
	r = e.do(t, http.MethodPut, "/api/v1/repositories/all", with(h, "If-Match", tag), group)
	expect(t, "update oci group", r, http.StatusOK, "")
	expect(t, "delete a member in use", e.do(t, http.MethodDelete, "/api/v1/repositories/images", with(h, "If-Match", hostedTag), nil), http.StatusConflict, "")

	// Export round-trips through the file's parser and validation.
	r = e.do(t, http.MethodGet, "/api/v1/export/repositories", h, nil)
	expect(t, "export", r, http.StatusOK, "")
	cfg, err := config.Parse(strings.NewReader(strings.Replace(baseConfig(t, e.url, e.idp.URL, true),
		"runtime_repositories: {enabled: true, poll_interval: 1h}\n", "", 1) + body(r)))
	if err != nil {
		t.Fatalf("exported YAML does not load: %v\n%s", err, body(r))
	}
	all, ok := cfg.Repository("all")
	if !ok || all.Format != config.FormatOCI || all.Type != config.TypeGroup || all.Group.Members[0] != "hub" || all.Group.WritableMember != "images" {
		t.Errorf("exported group = %+v", all)
	}
	if hub, _ := cfg.Repository("hub"); hub.Type != config.TypeProxy || hub.Format != config.FormatOCI || hub.OCI == nil || !hub.OCI.IndexUpstreamSBOMs {
		t.Errorf("exported proxy = %+v", hub)
	}
	if img, _ := cfg.Repository("images"); img.OCI == nil || img.OCI.ImmutableTags[0] != "v*" {
		t.Errorf("exported hosted lost its oci block: %+v", img)
	}
}
