package ui_test

import (
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestHostedClaimsOfImages checks the Claims tab and the release of a
// claim for an oci repository: they speak of image names, of pushes and
// of what holds an image name (manifests, blobs, uploads), not of
// packages and versions, and an image name links no package page.
func TestHostedClaimsOfImages(t *testing.T) {
	e, _ := hpEnv(t)
	createHosted(t, e, "images", config.FormatOCI, nil)
	createHosted(t, e, "empty-images", config.FormatOCI, nil)
	admin, csrf := e.signIn(t, "alice", "admins")
	ctx := t.Context()
	now := time.Now()
	d := blob.Sum([]byte("layer"))
	if err := e.store.LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: "images", Name: "acme/app", Digest: d, CreatedAt: now, CreatedBy: "ci",
		Pin: testutil.PinBlob(t, e.store, d)}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.ClaimOCIName(ctx, meta.HostedClaim{Repo: "images", Name: "gone", ClaimedAt: now, ClaimedBy: "ci"}); err != nil {
		t.Fatal(err)
	}

	r := e.get(t, "/ui/hosted/images/claims", admin)
	expect(t, "claims of images", r, http.StatusOK, "An image name is claimed by the first push under it", `<th scope="col">Image</th>`,
		`<th scope="row" class="pkg">acme/app</th>`, `<a href="/ui/hosted/images/claims/acme%2Fapp/release">Release claim</a>`,
		"the image names it has claimed")
	hpAbsent(t, "claims of images", r, "A name is claimed when it is first published", `<th scope="col">Package</th>`, "/ui/hosted/images/packages/")
	expect(t, "no claims of images", e.get(t, "/ui/hosted/empty-images/claims", admin), http.StatusOK,
		"No image names claimed yet. The first push of an image claims its name.")
	// The other formats keep their wording.
	r = e.get(t, "/ui/hosted/npm-int/claims", admin)
	expect(t, "claims of packages", r, http.StatusOK, "A name is claimed when it is first published here", `<th scope="col">Package</th>`,
		`href="/ui/hosted/npm-int/packages/plain">plain</a>`, "the package names it has claimed")

	r = e.get(t, "/ui/hosted/images/claims/acme%2Fapp/release", admin)
	expect(t, "release confirm", r, http.StatusOK, "Release the claim of acme/app?", "claimed this image name when the first push under it started",
		"Only a name with no manifest, no blob and no upload in progress can be released.", `action="/ui/hosted/images/claims/acme%2Fapp/release"`)
	hpAbsent(t, "release confirm", r, "public package")
	r = e.post(t, "/ui/hosted/images/claims/acme%2Fapp/release", url.Values{"csrf": {csrf}}, admin)
	expect(t, "claim in use", r, http.StatusConflict, "Not released", "The image name acme/app still has manifests, blobs or uploads in progress in images",
		`href="/ui/hosted/images/claims"`)
	hpAbsent(t, "claim in use", r, "versions or files", "/ui/hosted/images/packages/")
	hpRedirect(t, "release", e.post(t, "/ui/hosted/images/claims/gone/release", url.Values{"csrf": {csrf}}, admin), "/ui/hosted/images/claims?done=claim-released")
	if _, err := e.store.GetHostedClaim(ctx, "images", "gone"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the bare image name was not released: %v", err)
	}
}
