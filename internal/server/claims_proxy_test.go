package server

import (
	"net/http"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestOCIClaimReloadsWarmProxy runs a node with a hosted oci repository,
// an oci proxy whose dependency-confusion rule reads the hosted claims,
// and a group of both, and pushes through its HTTP surface while the
// proxy's claim cache is warm: the first request of a push that claims
// an image name makes the proxy refuse the public image of that name on
// its very next request, not once the cache's 30 seconds have passed
// (ADR 0041, as amended). That holds for a name another replica
// released, which this replica had claimed before, and for a monolithic
// upload, which opens no session.
func TestOCIClaimReloadsWarmProxy(t *testing.T) {
	reg := fakeupstream.NewOCI(t)
	for _, name := range []string{"acme/app", "acme/tool", "public/base", "library/acme"} {
		reg.AddImage(t, name, "1", "linux/amd64")
	}
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", writerAuth())
	cfg.Policy.Rules = append(cfg.Policy.Rules, config.Rule{Name: "confusion", Type: config.RuleDependencyConfusion, OnError: config.FailClosed,
		Params: &config.DependencyConfusion{HostedClaims: true, SimilarToInternal: config.SimilarOff}})
	up := config.DefaultUpstream()
	up.URL, up.ArtifactHosts = reg.URL, []string{}
	cfg.Repositories = append(cfg.Repositories, imagesRepo("images"),
		config.Repository{Name: "hub", Format: config.FormatOCI, Type: config.TypeProxy, Upstream: up, Policy: []string{"confusion"}},
		config.Repository{Name: "all", Format: config.FormatOCI, Type: config.TypeGroup,
			Group: &config.Group{Members: []string{"images", "hub"}, WritableMember: "images"}})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	ctx := t.Context()

	pull := func(repo, name string) int {
		t.Helper()
		resp, _ := r.do(t, http.MethodGet, "/v2/"+repo+"/"+name+"/manifests/1")
		return resp.StatusCode
	}
	post := func(path, body string) response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tokenWriter)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return response{StatusCode: res.StatusCode, Header: res.Header}
	}
	// warm loads the proxy's claim set and checks it still serves every
	// public image named.
	warm := func(what string, names ...string) {
		t.Helper()
		for _, name := range names {
			if code := pull("hub", name); code != http.StatusOK {
				t.Fatalf("%s: the proxy answers %d for the unclaimed %s, want 200\nlogs: %s", what, code, name, r.logs.String())
			}
		}
	}
	refused := func(what, name string) {
		t.Helper()
		resp, body := r.do(t, http.MethodGet, "/v2/hub/"+name+"/manifests/1")
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "claimed by hosted repository images") {
			t.Errorf("%s: the proxy answers %d %s for %s, want 403 naming the claim", what, resp.StatusCode, body, name)
		}
		if code := pull("all", name); code == http.StatusOK {
			t.Errorf("%s: the group served the public image of %s", what, name)
		}
	}

	// A push that opens a session.
	warm("before any push", "acme/app", "acme/tool", "public/base")
	gen := r.srv.claimGen.Load()
	res := post("/v2/images/acme/app/blobs/uploads/", "")
	session := path.Base(res.Header.Get("Location"))
	if res.StatusCode != http.StatusAccepted || session == "" {
		t.Fatalf("open an upload = %d %v", res.StatusCode, res.Header)
	}
	refused("an open upload session", "acme/app")
	warm("after the push of another name", "acme/tool", "public/base")
	// The rest of the push, under the claimed name, reloads nothing.
	gen = r.srv.claimGen.Load() - gen
	layer := "a layer"
	if res := post("/v2/images/acme/app/blobs/uploads/?digest="+blob.Sum([]byte(layer)).String(), layer); res.StatusCode != http.StatusCreated {
		t.Fatalf("upload a layer = %d", res.StatusCode)
	}
	if got := r.srv.claimGen.Load(); gen != 1 || got != 1 {
		t.Errorf("the claim generation moved %d times for the first request of a push and stands at %d after its second, want 1 and 1", gen, got)
	}

	// Another replica deletes the image and releases the name: it writes
	// to the shared store, and this replica is not told.
	if err := store.DeleteOCIUpload(ctx, session, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteOCIBlobLink(ctx, "images", "acme/app", blob.Sum([]byte(layer))); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DeleteHostedClaim(ctx, "images", "acme/app"); err != nil {
		t.Fatal(err)
	}
	// This replica's proxy reloads the claims for another reason (a push
	// of another name) and serves the released name again.
	if res := post("/v2/images/acme/tool/blobs/uploads/", ""); res.StatusCode != http.StatusAccepted {
		t.Fatalf("open an upload = %d", res.StatusCode)
	}
	refused("a second name", "acme/tool")
	warm("after the release on another replica", "acme/app", "public/base")

	// The name is pushed here again, monolithically: this replica claimed
	// it before, and must still reload its proxy's claims.
	if res := post("/v2/images/acme/app/blobs/uploads/?digest="+blob.Sum([]byte(layer)).String(), layer); res.StatusCode != http.StatusCreated {
		t.Fatalf("monolithic upload = %d", res.StatusCode)
	}
	refused("a name released on another replica and pushed again", "acme/app")

	// The proxy is not Docker Hub's: a claimed one-component name leaves
	// the unrelated library/<name> of its registry alone.
	if res := post("/v2/images/acme/blobs/uploads/", ""); res.StatusCode != http.StatusAccepted {
		t.Fatalf("open an upload = %d", res.StatusCode)
	}
	warm("with the one-component name acme claimed", "library/acme", "public/base")
}
