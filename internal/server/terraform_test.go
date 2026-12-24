package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestTerraformDiscovery: the host's discovery document leads to
// server.terraform_repository, for who may read it, and says nothing to
// anybody else.
func TestTerraformDiscovery(t *testing.T) {
	const path = "/.well-known/terraform.json"
	h := config.DefaultHosted()
	yes, no := true, false
	for name, tc := range map[string]struct {
		setting string
		repo    config.Repository
		anon    int
		reader  int
	}{
		"unset":  {"", config.Repository{Name: "tf", Format: config.FormatTerraform, AnonymousRead: &yes}, 404, 404},
		"closed": {"tf", config.Repository{Name: "tf", Format: config.FormatTerraform, AnonymousRead: &no}, 401, 200},
		"open":   {"tf", config.Repository{Name: "tf", Format: config.FormatTerraform, AnonymousRead: &yes}, 200, 200},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			cfg := w.configWith(t, "public", closedWriterAuth())
			tc.repo.Type, tc.repo.Hosted = config.TypeHosted, &h
			cfg.Repositories = append(cfg.Repositories, tc.repo)
			cfg.Server.TerraformRepository = tc.setting
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			r := start(t, fakeOptions(cfg, newFakeStore()))
			r.waitReady(t)
			resp, body := r.do(t, http.MethodGet, path)
			if resp.StatusCode != tc.anon || tc.anon != 200 && strings.Contains(body, "tf") {
				t.Errorf("anonymous = %d %s, want %d", resp.StatusCode, body, tc.anon)
			}
			resp, body = r.do(t, http.MethodGet, path, bearer(tokenWriter)...)
			if resp.StatusCode != tc.reader || tc.reader == 200 && !strings.Contains(body, `"modules.v1":"`+r.url+`/repository/tf/v1/modules/"`) {
				t.Errorf("with a token = %d %s, want %d", resp.StatusCode, body, tc.reader)
			}
		})
	}
}
