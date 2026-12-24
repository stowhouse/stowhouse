package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestGenericProxyInGroup: a generic group of a hosted repository and a
// proxy never takes from upstream a path that is or was published
// internally, or that the group keeps exclusive; every other file comes
// from the proxy (ADR 0066).
func TestGenericProxyInGroup(t *testing.T) {
	files := fakeupstream.NewFiles(t)
	for _, p := range []string{"acme/app.tgz", "acme/other.tgz", "secret/x.tgz", "pub/tool.tgz"} {
		files.Set(p, "public "+p)
	}
	files.Redirect("pub/away.tgz", "https://elsewhere.example/x")
	w := newWorld(t)
	cfg := w.configWith(t, "public", closedWriterAuth())
	h := config.DefaultHosted()
	up := config.DefaultUpstream()
	up.URL, up.ArtifactHosts = files.URL, []string{}
	cfg.Repositories = append(cfg.Repositories,
		config.Repository{Name: "raw", Format: config.FormatGeneric, Type: config.TypeProxy, Upstream: up}.WithDefaults(),
		config.Repository{Name: "files", Format: config.FormatGeneric, Type: config.TypeHosted, Hosted: &h}.WithDefaults(),
		config.Repository{Name: "all", Format: config.FormatGeneric, Type: config.TypeGroup,
			// The proxy is listed first: hosted members are asked first anyway.
			Group: &config.Group{Members: []string{"raw", "files"}, WritableMember: "files", Exclusive: []string{"secret/**"}}})
	cfg.Auth.Tokens[0].Scopes = append(cfg.Auth.Tokens[0].Scopes, "delete")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)
	get := func(path string, want int, body string) {
		t.Helper()
		code, got := r.send(t, http.MethodGet, "/repository/all/"+path, "", bearer(tokenWriter)...)
		if code != want || body != "" && got != body {
			t.Errorf("GET %s = %d %.200q, want %d %q", path, code, got, want, body)
		}
	}
	if code, body := r.send(t, http.MethodPut, "/repository/all/acme/app.tgz", "internal", bearer(tokenWriter)...); code != http.StatusCreated {
		t.Fatalf("PUT = %d %s", code, body)
	}
	get("acme/app.tgz", http.StatusOK, "internal")
	get("pub/tool.tgz", http.StatusOK, "public pub/tool.tgz")
	get("acme/other.tgz", http.StatusOK, "public acme/other.tgz")
	get("pub/none.tgz", http.StatusNotFound, "")
	get("pub/away.tgz", http.StatusBadGateway, "")
	get("secret/x.tgz", http.StatusNotFound, "")
	get("pub/tool.tgz?x=1", http.StatusBadRequest, "")

	// Whole folders: a listing of the hosted member's files, and no archive,
	// which would lack the proxy's.
	if code, body := r.send(t, http.MethodGet, "/repository/all/?recursive=1", "", bearer(tokenWriter)...); code != http.StatusOK || !strings.Contains(body, `"acme/app.tgz"`) || strings.Contains(body, "pub/tool.tgz") {
		t.Errorf("recursive listing = %d %s", code, body)
	}
	get("pub/?recursive=1", http.StatusNotFound, "")
	get("acme/?archive=zip", http.StatusBadRequest, "")

	// The listing has the hosted member's files only.
	if code, body := r.send(t, http.MethodGet, "/repository/all/", "", bearer(tokenWriter)...); code != http.StatusOK || !strings.Contains(body, `"acme/"`) || strings.Contains(body, `"pub/"`) {
		t.Errorf("listing = %d %s", code, body)
	}

	// Deleted, the path stays internal.
	if code, body := r.send(t, http.MethodDelete, "/repository/all/acme/app.tgz", "", bearer(tokenWriter)...); code != http.StatusNoContent {
		t.Fatalf("DELETE = %d %s", code, body)
	}
	get("acme/app.tgz", http.StatusNotFound, "")
	for _, req := range files.Requests() {
		if req == "/acme/app.tgz" || strings.HasPrefix(req, "/secret/") {
			t.Errorf("an internal path was asked of upstream: %s", req)
		}
	}
	if code, _ := r.get(t, "/repository/raw/pub/tool.tgz"); code != http.StatusUnauthorized {
		t.Errorf("anonymous read of the closed proxy = %d", code)
	}
}
