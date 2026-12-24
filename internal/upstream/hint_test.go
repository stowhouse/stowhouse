package upstream

import (
	"context"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestScopeHint checks that a request naming its bearer scope in advance
// carries a token known for it, in a directory that has not met a 401:
// an image's blobs after its manifests.
func TestScopeHint(t *testing.T) {
	f := newAuthFixture(t, nil, nil)
	const scope = "repository:acme/app:pull"
	f.reg.oneScope = scope
	ctx := context.Background()
	doc, err := f.client.Document(ctx, DocumentRequest{Key: "m", URL: "/v2/acme/app/manifests/1.0", Scope: scope})
	if err != nil {
		t.Fatal(err)
	}
	_ = doc.Body.Close()
	if n := len(f.mux.requests("registry.example")); n != 3 {
		t.Fatalf("requests for the first manifest = %d, want 3 (401, token, retry)", n)
	}

	// Another directory, with the hint: the token goes up front.
	d := blob.Sum([]byte("ok"))
	art, err := f.client.Artifact(ctx, ArtifactRequest{
		Key:    meta.ArtifactKey{Coordinates: coord.Coordinates{Ecosystem: "oci", Name: "acme/app", Version: d.String()}, Filename: "blob"},
		URL:    "/v2/acme/app/blobs/" + d.String(),
		Expect: d,
		Scope:  scope,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = art.Body.Close()
	reqs := f.mux.requests("registry.example")
	if len(reqs) != 4 || reqs[3].auth != "Bearer tok-1" {
		t.Fatalf("blob with a scope hint: requests %+v, want one more carrying the token", reqs)
	}

	// Without the hint, a new directory meets its 401 first (the cached
	// token then answers it without a token request).
	doc, err = f.client.Document(ctx, DocumentRequest{Key: "t", URL: "/v2/acme/app/tags/list"})
	if err != nil {
		t.Fatal(err)
	}
	_ = doc.Body.Close()
	if n := len(f.mux.requests("registry.example")); n != 6 || f.reg.tokens() != 1 {
		t.Errorf("tags without a hint: %d requests, %d tokens; want 6 and 1", n, f.reg.tokens())
	}

	// A hint no token is known for changes nothing.
	doc, err = f.client.Document(ctx, DocumentRequest{Key: "o", URL: "/v2/acme/app/referrers/x", Scope: "repository:other:pull"})
	if err != nil {
		t.Fatal(err)
	}
	_ = doc.Body.Close()
	if n := len(f.mux.requests("registry.example")); n != 8 {
		t.Errorf("unknown hint: %d requests, want 8", n)
	}
}
