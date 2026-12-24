package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

func ociUpload(id string) OCIUpload {
	return OCIUpload{ID: id, Repo: "oci", Name: "app", CreatedBy: "ci", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}
}

func testOCIUploads(t *testing.T, s Store) {
	ctx := context.Background()
	now := t0.Add(time.Minute)
	if _, err := s.GetOCIUpload(ctx, "u1", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing upload: %v", err)
	}
	if err := s.CreateOCIUpload(ctx, ociUpload("u1"), 0); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateOCIUpload(ctx, ociUpload("u1"), 0); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate id: %v", err)
	}
	u, err := s.GetOCIUpload(ctx, "u1", now)
	want := ociUpload("u1")
	want.CreatedAt, want.ExpiresAt = us(want.CreatedAt), us(want.ExpiresAt)
	if err != nil || u.ID != "u1" || u.Repo != "oci" || u.Name != "app" || u.Size != 0 || len(u.Chunks) != 0 ||
		u.CreatedBy != "ci" || !u.CreatedAt.Equal(want.CreatedAt) || !u.ExpiresAt.Equal(want.ExpiresAt) {
		t.Fatalf("upload = %+v, %v", u, err)
	}

	c1, c2 := blob.Sum([]byte("chunk one")), blob.Sum([]byte("chunk two"))
	later := t0.Add(2 * time.Hour)
	u, err = s.AppendOCIUpload(ctx, OCIUploadAppend{ID: "u1", Offset: 0, Chunk: c1, Size: 9, ExpiresAt: later, Now: now})
	if err != nil || u.Size != 9 || !slices.Equal(u.Chunks, []blob.Digest{c1}) || !u.ExpiresAt.Equal(us(later)) {
		t.Fatalf("append = %+v, %v", u, err)
	}
	// A chunk at the wrong offset (again, or past the end) is refused with
	// the session's size.
	for _, off := range []int64{0, 10} {
		_, err = s.AppendOCIUpload(ctx, OCIUploadAppend{ID: "u1", Offset: off, Chunk: c2, Size: 9, ExpiresAt: later, Now: now})
		var oe *OCIUploadOffsetError
		if !errors.As(err, &oe) || oe.Size != 9 || oe.ID != "u1" || !errors.Is(err, ErrConflict) || oe.Error() == "" {
			t.Fatalf("append at %d = %v", off, err)
		}
	}
	u, err = s.AppendOCIUpload(ctx, OCIUploadAppend{ID: "u1", Offset: 9, Chunk: c2, Size: 9, ExpiresAt: later, Now: now})
	if err != nil || u.Size != 18 || !slices.Equal(u.Chunks, []blob.Digest{c1, c2}) {
		t.Fatalf("second append = %+v, %v", u, err)
	}
	// The same chunk twice is two chunks.
	u, err = s.AppendOCIUpload(ctx, OCIUploadAppend{ID: "u1", Offset: 18, Chunk: c2, Size: 9, ExpiresAt: later, Now: now})
	if err != nil || !slices.Equal(u.Chunks, []blob.Digest{c1, c2, c2}) {
		t.Fatalf("repeated chunk = %+v, %v", u, err)
	}
	if ok, err := s.DigestReferenced(ctx, c2); err != nil || !ok {
		t.Errorf("DigestReferenced(chunk) = %v, %v", ok, err)
	}
	if _, err := s.AppendOCIUpload(ctx, OCIUploadAppend{ID: "nope", Offset: 0, Chunk: c1, Size: 1, ExpiresAt: later, Now: now}); !errors.Is(err, ErrNotFound) {
		t.Errorf("append to an unknown session: %v", err)
	}

	// A claim holds the session for one final PUT: a second claim, an
	// append and a cancel are refused until it is released or lapses, and
	// the session (with its chunks) stays stored meanwhile.
	claim := OCIUploadClaim{ID: "u1", Token: "tok-a", Until: now.Add(time.Minute), Now: now}
	u, err = s.ClaimOCIUpload(ctx, claim)
	if err != nil || u.Size != 27 || len(u.Chunks) != 3 || !u.ClaimedUntil.Equal(us(claim.Until)) {
		t.Fatalf("claim = %+v, %v", u, err)
	}
	if _, err := s.ClaimOCIUpload(ctx, OCIUploadClaim{ID: "u1", Token: "tok-b", Until: now.Add(time.Minute), Now: now}); !errors.Is(err, ErrOCIUploadClaimed) || !errors.Is(err, ErrConflict) {
		t.Errorf("second claim: %v", err)
	}
	if _, err := s.AppendOCIUpload(ctx, OCIUploadAppend{ID: "u1", Offset: 27, Chunk: c1, Size: 9, ExpiresAt: later, Now: now}); !errors.Is(err, ErrOCIUploadClaimed) {
		t.Errorf("append to a claimed session: %v", err)
	}
	if err := s.DeleteOCIUpload(ctx, "u1", "", now); !errors.Is(err, ErrOCIUploadClaimed) {
		t.Errorf("cancel of a claimed session: %v", err)
	}
	if u, err := s.GetOCIUpload(ctx, "u1", now); err != nil || !u.ClaimedUntil.Equal(us(claim.Until)) {
		t.Errorf("get of a claimed session = %+v, %v", u, err)
	}
	if ok, err := s.DigestReferenced(ctx, c1); err != nil || !ok {
		t.Errorf("DigestReferenced(chunk of a claimed session) = %v, %v", ok, err)
	}
	// Another token neither releases nor deletes it; its own releases it.
	if err := s.ReleaseOCIUpload(ctx, "u1", "tok-b"); err != nil {
		t.Errorf("release by another token: %v", err)
	}
	if err := s.DeleteOCIUpload(ctx, "u1", "tok-b", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete by another token: %v", err)
	}
	if _, err := s.ClaimOCIUpload(ctx, OCIUploadClaim{ID: "u1", Token: "tok-b", Until: now.Add(time.Minute), Now: now}); !errors.Is(err, ErrOCIUploadClaimed) {
		t.Errorf("claim after a foreign release: %v", err)
	}
	if err := s.ReleaseOCIUpload(ctx, "u1", "tok-a"); err != nil {
		t.Fatal(err)
	}
	if u, err := s.GetOCIUpload(ctx, "u1", now); err != nil || !u.ClaimedUntil.IsZero() {
		t.Errorf("released session = %+v, %v", u, err)
	}
	// A claim that lapsed is taken over; the lapsed token can no longer
	// delete the session.
	if _, err := s.ClaimOCIUpload(ctx, OCIUploadClaim{ID: "u1", Token: "tok-a", Until: now.Add(time.Second), Now: now}); err != nil {
		t.Fatal(err)
	}
	after := now.Add(2 * time.Second)
	if _, err := s.ClaimOCIUpload(ctx, OCIUploadClaim{ID: "u1", Token: "tok-c", Until: after.Add(time.Minute), Now: after}); err != nil {
		t.Fatalf("claim over a lapsed one: %v", err)
	}
	if err := s.DeleteOCIUpload(ctx, "u1", "tok-a", after); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete by a lapsed token: %v", err)
	}
	if err := s.DeleteOCIUpload(ctx, "u1", "tok-c", after); err != nil {
		t.Fatalf("delete by the claim: %v", err)
	}
	if _, err := s.GetOCIUpload(ctx, "u1", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("get after delete: %v", err)
	}
	if err := s.DeleteOCIUpload(ctx, "u1", "", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	if _, err := s.ClaimOCIUpload(ctx, OCIUploadClaim{ID: "u1", Token: "tok-d", Until: after.Add(time.Minute), Now: after}); !errors.Is(err, ErrNotFound) {
		t.Errorf("claim of a deleted session: %v", err)
	}

	// A claim moves the expiry of a session that would expire under it,
	// so the sweep cannot remove a session while its blob is assembled.
	short := ociUpload("short")
	short.ExpiresAt = now.Add(time.Second)
	if err := s.CreateOCIUpload(ctx, short, 0); err != nil {
		t.Fatal(err)
	}
	if u, err := s.ClaimOCIUpload(ctx, OCIUploadClaim{ID: "short", Token: "t", Until: now.Add(time.Hour), Now: now}); err != nil || !u.ExpiresAt.Equal(us(now.Add(time.Hour))) {
		t.Fatalf("claim of a short session = %+v, %v", u, err)
	}
	if n, err := s.DeleteExpiredOCIUploads(ctx, now.Add(time.Minute)); err != nil || n != 0 {
		t.Errorf("sweep under a claim = %d, %v", n, err)
	}
	if err := s.DeleteOCIUpload(ctx, "short", "", now.Add(2*time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Errorf("cancel of an expired session: %v", err)
	}
	if err := s.DeleteOCIUpload(ctx, "short", "t", now); err != nil {
		t.Errorf("delete by claim: %v", err)
	}
	if err := s.DeleteOCIUpload(ctx, "nope", "", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("cancel of an unknown session: %v", err)
	}

	// A cancel deletes an unclaimed session.
	if err := s.CreateOCIUpload(ctx, ociUpload("cancel"), 0); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteOCIUpload(ctx, "cancel", "", now); err != nil {
		t.Errorf("cancel: %v", err)
	}

	// An expired session is unknown to every read and write, and the sweep
	// deletes it.
	for _, id := range []string{"old", "older", "fresh"} {
		u := ociUpload(id)
		if id != "fresh" {
			u.ExpiresAt = t0
		}
		if err := s.CreateOCIUpload(ctx, u, 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.GetOCIUpload(ctx, "old", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("get expired: %v", err)
	}
	if _, err := s.AppendOCIUpload(ctx, OCIUploadAppend{ID: "old", Offset: 0, Chunk: c1, Size: 1, ExpiresAt: later, Now: now}); !errors.Is(err, ErrNotFound) {
		t.Errorf("append to expired: %v", err)
	}
	if _, err := s.ClaimOCIUpload(ctx, OCIUploadClaim{ID: "older", Token: "t", Until: later, Now: now}); !errors.Is(err, ErrNotFound) {
		t.Errorf("claim expired: %v", err)
	}
	if n, err := s.DeleteExpiredOCIUploads(ctx, now); err != nil || n != 2 {
		t.Errorf("sweep = %d, %v; want 2 (old, older)", n, err)
	}
	if _, err := s.GetOCIUpload(ctx, "fresh", now); err != nil {
		t.Errorf("the sweep removed a live session: %v", err)
	}

	// Unstorable ids are unknown.
	if _, err := s.GetOCIUpload(ctx, "a\x00b", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("unstorable get: %v", err)
	}
	if _, err := s.ClaimOCIUpload(ctx, OCIUploadClaim{ID: "\xff", Token: "t", Until: later, Now: now}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unstorable claim: %v", err)
	}
	if err := s.DeleteOCIUpload(ctx, "\xff", "", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("unstorable delete: %v", err)
	}
	if err := s.ReleaseOCIUpload(ctx, "\xff", "t"); err != nil {
		t.Errorf("unstorable release: %v", err)
	}

	// The cap on open sessions counts the principal's live ones.
	for i := range 3 {
		u := ociUpload(fmt.Sprint("cap", i))
		u.CreatedBy = "capped"
		if i == 0 {
			u.ExpiresAt = t0 // expired: not counted
		}
		if err := s.CreateOCIUpload(ctx, u, 2); err != nil {
			t.Fatalf("session %d under the cap: %v", i, err)
		}
	}
	over := ociUpload("cap3")
	over.CreatedBy = "capped"
	if err := s.CreateOCIUpload(ctx, over, 2); !errors.Is(err, ErrOCIUploadLimit) || !errors.Is(err, ErrConflict) {
		t.Errorf("session over the cap: %v", err)
	}
	over.CreatedBy = "someone else"
	if err := s.CreateOCIUpload(ctx, over, 2); err != nil {
		t.Errorf("another principal's session: %v", err)
	}
	if _, err := s.AppendOCIUpload(ctx, OCIUploadAppend{ID: "\xff", Chunk: c1, Size: 1, ExpiresAt: later, Now: now}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unstorable append: %v", err)
	}
}

func testOCIUploadValidation(t *testing.T, s Store) {
	ctx := context.Background()
	for name, mut := range map[string]func(u *OCIUpload){
		"no id":         func(u *OCIUpload) { u.ID = "" },
		"no repo":       func(u *OCIUpload) { u.Repo = "" },
		"no creator":    func(u *OCIUpload) { u.CreatedBy = "" },
		"negative size": func(u *OCIUpload) { u.Size = -1 },
		"no expiry":     func(u *OCIUpload) { u.ExpiresAt = time.Time{} },
		"zero chunk":    func(u *OCIUpload) { u.Chunks = []blob.Digest{{}} },
		"unstorable":    func(u *OCIUpload) { u.Name = "\xff" },
	} {
		u := ociUpload("v")
		mut(&u)
		if err := s.CreateOCIUpload(ctx, u, 0); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	c := blob.Sum([]byte("c"))
	for name, a := range map[string]OCIUploadAppend{
		"no id":           {Chunk: c, Size: 1, ExpiresAt: t0, Now: t0},
		"negative offset": {ID: "v", Offset: -1, Chunk: c, Size: 1, ExpiresAt: t0, Now: t0},
		"negative size":   {ID: "v", Chunk: c, Size: -1, ExpiresAt: t0, Now: t0},
		"zero chunk":      {ID: "v", Size: 1, ExpiresAt: t0, Now: t0},
		"no now":          {ID: "v", Chunk: c, Size: 1, ExpiresAt: t0},
	} {
		if _, err := s.AppendOCIUpload(ctx, a); !errors.Is(err, ErrInvalid) {
			t.Errorf("append %s: %v, want ErrInvalid", name, err)
		}
	}
	for name, c := range map[string]OCIUploadClaim{
		"no id":          {Token: "t", Until: t0.Add(time.Minute), Now: t0},
		"no token":       {ID: "v", Until: t0.Add(time.Minute), Now: t0},
		"no now":         {ID: "v", Token: "t", Until: t0.Add(time.Minute)},
		"ends before":    {ID: "v", Token: "t", Until: t0, Now: t0},
		"unstorable tok": {ID: "v", Token: "\xff", Until: t0.Add(time.Minute), Now: t0},
	} {
		if _, err := s.ClaimOCIUpload(ctx, c); !errors.Is(err, ErrInvalid) {
			t.Errorf("claim %s: %v, want ErrInvalid", name, err)
		}
	}
}

// testOCIUploadConcurrent races appends at one offset and takes of one
// session: exactly one of each wins, as two replicas continuing or
// finishing one upload need.
func testOCIUploadConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	const n = 8
	if err := s.CreateOCIUpload(ctx, ociUpload("race"), 0); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Go(func() {
			_, err := s.AppendOCIUpload(ctx, OCIUploadAppend{ID: "race", Offset: 0, Chunk: blob.Sum([]byte(fmt.Sprint(i))), Size: 4,
				ExpiresAt: t0.Add(time.Hour), Now: t0})
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	ok := 0
	for err := range errs {
		var oe *OCIUploadOffsetError
		switch {
		case err == nil:
			ok++
		case !errors.As(err, &oe) || oe.Size != 4:
			t.Errorf("racing append: %v", err)
		}
	}
	if ok != 1 {
		t.Errorf("%d appends at offset 0 succeeded, want 1", ok)
	}

	taken := make(chan error, n)
	for i := range n {
		wg.Go(func() {
			u, err := s.ClaimOCIUpload(ctx, OCIUploadClaim{ID: "race", Token: fmt.Sprint("t", i), Until: t0.Add(time.Minute), Now: t0})
			if err == nil && (u.Size != 4 || len(u.Chunks) != 1) {
				t.Errorf("claimed session = %+v", u)
			}
			taken <- err
		})
	}
	wg.Wait()
	close(taken)
	ok = 0
	for err := range taken {
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, ErrOCIUploadClaimed):
			t.Errorf("racing claim: %v", err)
		}
	}
	if ok != 1 {
		t.Errorf("%d claims succeeded, want 1", ok)
	}
}

func testOCIDelete(t *testing.T, s Store) {
	ctx := context.Background()
	const repo, name = "oci", "app"
	cfg := ociLink(t, s, repo, name, "config")
	layer := ociLink(t, s, repo, name, "layer")
	img := ociManifest(name, "image")
	refs := []OCIRef{{OCIRefBlob, cfg}, {OCIRefBlob, layer}}
	for _, tag := range []string{"latest", "v1", "a"} {
		if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Refs: refs, Tag: tag, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	idx := ociManifest(name, "index")
	idx.MediaType = "application/vnd.oci.image.index.v1+json"
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: idx, Refs: []OCIRef{{OCIRefManifest, img.Digest}}, Tag: "multi", Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}

	// Referenced content cannot be deleted.
	_, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: repo, Name: name, Digest: img.Digest})
	var re *OCIReferencedError
	if !errors.As(err, &re) || re.By != idx.Digest || re.Digest != img.Digest || !errors.Is(err, ErrOCIReferenced) || !errors.Is(err, ErrConflict) || re.Error() == "" {
		t.Fatalf("delete of an index's child = %v", err)
	}
	err = s.DeleteOCIBlobLink(ctx, repo, name, layer)
	if !errors.As(err, &re) || re.By != img.Digest || re.Digest != layer {
		t.Fatalf("delete of a referenced layer = %v", err)
	}

	// An immutable tag pointing at the manifest refuses its delete, and
	// leaves every tag.
	_, err = s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: repo, Name: name, Digest: idx.Digest, Immutable: []string{"m*"}})
	var ie *OCITagImmutableError
	if !errors.As(err, &ie) || ie.Tag != "multi" || !errors.Is(err, ErrConflict) || ie.Error() == "" {
		t.Fatalf("delete under an immutable tag = %v", err)
	}
	if d, err := s.GetOCITag(ctx, repo, name, "multi"); err != nil || d != idx.Digest {
		t.Fatalf("tag after a refused delete = %s, %v", d, err)
	}

	// Deleting the index frees the image; deleting the image removes its
	// tags and references, so its blobs can go.
	if tags, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: repo, Name: name, Digest: idx.Digest, Immutable: []string{"v*"}}); err != nil || !slices.Equal(tags, []string{"multi"}) {
		t.Fatalf("delete index = %v, %v", tags, err)
	}
	tags, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: repo, Name: name, Digest: img.Digest})
	if err != nil || !slices.Equal(tags, []string{"a", "latest", "v1"}) {
		t.Fatalf("delete image = %v, %v", tags, err)
	}
	if _, err := s.GetOCIManifest(ctx, repo, name, img.Digest); !errors.Is(err, ErrNotFound) {
		t.Errorf("manifest after delete: %v", err)
	}
	if got, err := s.ListOCITags(ctx, OCITagFilter{Repo: repo, Name: name}); err != nil || len(got) != 0 {
		t.Errorf("tags after delete = %v, %v", got, err)
	}
	if _, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: repo, Name: name, Digest: img.Digest}); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	if err := s.DeleteOCIBlobLink(ctx, repo, name, layer); err != nil {
		t.Fatalf("delete freed layer: %v", err)
	}
	if _, err := s.GetOCIBlobLink(ctx, repo, name, layer); !errors.Is(err, ErrNotFound) {
		t.Errorf("link after delete: %v", err)
	}
	if err := s.DeleteOCIBlobLink(ctx, repo, name, layer); !errors.Is(err, ErrNotFound) {
		t.Errorf("second link delete: %v", err)
	}
	// The same manifest can be pushed again once its blobs are back.
	ociLink(t, s, repo, name, "layer")
	if res, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Refs: refs, Actor: "ci", Time: t0}); err != nil || !res.Created {
		t.Fatalf("push after delete = %+v, %v", res, err)
	}

	// Tags delete on their own.
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Refs: refs, Tag: "t", Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if d, err := s.DeleteOCITag(ctx, repo, name, "t"); err != nil || d != img.Digest {
		t.Fatalf("delete tag = %s, %v", d, err)
	}
	if _, err := s.DeleteOCITag(ctx, repo, name, "t"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second tag delete: %v", err)
	}
	if _, err := s.GetOCIManifest(ctx, repo, name, img.Digest); err != nil {
		t.Errorf("deleting a tag removed its manifest: %v", err)
	}

	// Deletes are per image, and unstorable or zero keys find nothing.
	if _, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: repo, Name: "other", Digest: img.Digest}); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete under another image: %v", err)
	}
	if err := s.DeleteOCIBlobLink(ctx, "other", name, cfg); !errors.Is(err, ErrNotFound) {
		t.Errorf("link delete under another repo: %v", err)
	}
	if _, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: repo, Name: "\xff", Digest: img.Digest}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unstorable manifest delete: %v", err)
	}
	if _, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: repo, Name: name}); !errors.Is(err, ErrNotFound) {
		t.Errorf("zero digest delete: %v", err)
	}
	if _, err := s.DeleteOCITag(ctx, repo, name, "\x00"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unstorable tag delete: %v", err)
	}
	if err := s.DeleteOCIBlobLink(ctx, repo, name, blob.Digest{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("zero link delete: %v", err)
	}
}

// testOCIDeleteConcurrent races deletes of an image manifest against puts
// of an index referencing it and of a tag on it: whatever the order, no
// committed index references a deleted manifest and no tag points at one.
func testOCIDeleteConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	const repo, name, rounds = "oci", "race", 20
	for i := range rounds {
		img := ociManifest(name, fmt.Sprint("image ", i))
		if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
		idx := ociManifest(name, fmt.Sprint("index ", i))
		var wg sync.WaitGroup
		var delErr, idxErr, tagErr error
		wg.Go(func() {
			_, delErr = s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: repo, Name: name, Digest: img.Digest})
		})
		wg.Go(func() {
			_, idxErr = s.PutOCIManifest(ctx, OCIManifestPut{Manifest: idx, Refs: []OCIRef{{OCIRefManifest, img.Digest}}, Actor: "ci", Time: t0})
		})
		wg.Go(func() {
			_, tagErr = s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Tag: fmt.Sprint("t", i), Actor: "ci", Time: t0})
		})
		wg.Wait()
		switch {
		case delErr != nil && !errors.Is(delErr, ErrOCIReferenced):
			t.Fatalf("round %d: delete: %v", i, delErr)
		case idxErr != nil && !errors.Is(idxErr, ErrOCIRefUnknown):
			t.Fatalf("round %d: index put: %v", i, idxErr)
		case tagErr != nil && !errors.Is(tagErr, ErrConflict):
			// The tag put may also store the manifest again after the
			// delete; that is a new manifest, not a dangling tag.
			t.Fatalf("round %d: tag put: %v", i, tagErr)
		}
		_, imgErr := s.GetOCIManifest(ctx, repo, name, img.Digest)
		if !errors.Is(imgErr, ErrNotFound) {
			continue
		}
		if _, err := s.GetOCIManifest(ctx, repo, name, idx.Digest); !errors.Is(err, ErrNotFound) {
			t.Fatalf("round %d: an index committed referencing a deleted manifest (%v)", i, err)
		}
		if d, err := s.GetOCITag(ctx, repo, name, fmt.Sprint("t", i)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("round %d: tag points at a deleted manifest (%s, %v)", i, d, err)
		}
	}
}

// testOCIIndexes: the indexes listing a manifest, by digest, limited, of
// the one image only, and gone with the index.
func testOCIIndexes(t *testing.T, s Store) {
	ctx := context.Background()
	const repo, name = "oci", "multi"
	img := ociManifest(name, "platform image")
	if got, err := s.ListOCIIndexes(ctx, repo, name, img.Digest, 0); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("no indexes = %v, %v", got, err)
	}
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	var want []blob.Digest
	for i := range 3 {
		idx := ociManifest(name, fmt.Sprint("index ", i))
		idx.MediaType = "application/vnd.oci.image.index.v1+json"
		if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: idx, Refs: []OCIRef{{OCIRefManifest, img.Digest}}, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
		want = append(want, idx.Digest)
	}
	// Not an index of it: an index of another manifest, a subject, an
	// index of another image.
	other := ociManifest(name, "other image")
	referrer := ociManifest(name, "referrer")
	referrer.Subject = img.Digest
	for _, m := range []OCIManifest{other, referrer, ociManifest("elsewhere", "platform image")} {
		if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: m, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	otherIdx := ociManifest(name, "index of other")
	otherIdx.MediaType = "application/vnd.oci.image.index.v1+json"
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: otherIdx, Refs: []OCIRef{{OCIRefManifest, other.Digest}}, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(want, func(a, b blob.Digest) int { return slices.Compare(a[:], b[:]) })
	if got, err := s.ListOCIIndexes(ctx, repo, name, img.Digest, 0); err != nil || !slices.Equal(got, want) {
		t.Fatalf("indexes = %v, %v; want %v", got, err, want)
	}
	if got, err := s.ListOCIIndexes(ctx, repo, name, img.Digest, 2); err != nil || !slices.Equal(got, want[:2]) {
		t.Errorf("limited = %v, %v", got, err)
	}
	for what, got := range map[string]func() ([]blob.Digest, error){
		"other image":      func() ([]blob.Digest, error) { return s.ListOCIIndexes(ctx, repo, "elsewhere", img.Digest, 0) },
		"other repository": func() ([]blob.Digest, error) { return s.ListOCIIndexes(ctx, "other", name, img.Digest, 0) },
		"zero digest":      func() ([]blob.Digest, error) { return s.ListOCIIndexes(ctx, repo, name, blob.Digest{}, 0) },
		"unstorable name":  func() ([]blob.Digest, error) { return s.ListOCIIndexes(ctx, repo, "\x00", img.Digest, 0) },
	} {
		if ds, err := got(); err != nil || len(ds) != 0 {
			t.Errorf("%s: %v, %v", what, ds, err)
		}
	}
	if _, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: repo, Name: name, Digest: want[0]}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ListOCIIndexes(ctx, repo, name, img.Digest, 0); err != nil || !slices.Equal(got, want[1:]) {
		t.Errorf("after deleting an index = %v, %v", got, err)
	}
}

func testOCIReferrers(t *testing.T, s Store) {
	ctx := context.Background()
	const repo, name = "oci", "app"
	subject := blob.Sum([]byte("subject, never pushed"))
	if got, err := s.ListOCIReferrers(ctx, OCIReferrerFilter{Repo: repo, Name: name, Subject: subject}); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("no referrers = %v, %v", got, err)
	}
	var want []OCIManifest
	for i, at := range []string{"application/vnd.example.sig", "application/vnd.example.sbom", "application/vnd.example.sig"} {
		m := ociManifest(name, fmt.Sprint("referrer ", i))
		m.ArtifactType, m.Subject, m.Annotations = at, subject, fmt.Sprintf(`{"n":"%d"}`, i)
		if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: m, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
		m.CreatedAt, m.CreatedBy = us(t0), "ci"
		want = append(want, m)
	}
	// Not a referrer: another subject, another image, no subject.
	other := ociManifest(name, "other subject")
	other.Subject = blob.Sum([]byte("x"))
	elsewhere := ociManifest("elsewhere", "elsewhere")
	elsewhere.Subject = subject
	for _, m := range []OCIManifest{other, elsewhere, ociManifest(name, "plain")} {
		if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: m, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	slices.SortFunc(want, func(a, b OCIManifest) int { return slices.Compare(a.Digest[:], b.Digest[:]) })
	got, err := s.ListOCIReferrers(ctx, OCIReferrerFilter{Repo: repo, Name: name, Subject: subject})
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("referrers = %+v, %v\nwant %+v", got, err, want)
	}
	got, err = s.ListOCIReferrers(ctx, OCIReferrerFilter{Repo: repo, Name: name, Subject: subject, ArtifactType: "application/vnd.example.sig"})
	if err != nil || len(got) != 2 || got[0].ArtifactType != "application/vnd.example.sig" || got[1].ArtifactType != "application/vnd.example.sig" {
		t.Fatalf("filtered referrers = %+v, %v", got, err)
	}
	if got, err := s.ListOCIReferrers(ctx, OCIReferrerFilter{Repo: repo, Name: name, Subject: subject, Limit: 1}); err != nil || len(got) != 1 || got[0] != want[0] {
		t.Errorf("limited referrers = %+v, %v", got, err)
	}
	// Pages: each starts after the last digest of the one before.
	var paged []OCIManifest
	for f := (OCIReferrerFilter{Repo: repo, Name: name, Subject: subject, Limit: 2}); ; {
		got, err := s.ListOCIReferrers(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		paged = append(paged, got...)
		if len(got) < f.Limit {
			break
		}
		f.After = got[len(got)-1].Digest
	}
	if !slices.Equal(paged, want) {
		t.Errorf("paged referrers = %+v\nwant %+v", paged, want)
	}
	for name, f := range map[string]OCIReferrerFilter{
		"no subject":        {Repo: repo, Name: name},
		"no name":           {Repo: repo, Subject: subject},
		"unstorable type":   {Repo: repo, Name: name, Subject: subject, ArtifactType: "\xff"},
		"unstorable name":   {Repo: repo, Name: "\x00", Subject: subject},
		"other repository":  {Repo: "other", Name: name, Subject: subject},
		"unmatched filter":  {Repo: repo, Name: name, Subject: subject, ArtifactType: "application/none"},
		"subject elsewhere": {Repo: repo, Name: "nothing", Subject: subject},
	} {
		if got, err := s.ListOCIReferrers(ctx, f); err != nil || len(got) != 0 {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
	// A referrer outlives its subject's deletion, and its own deletion
	// removes it from the list.
	if _, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: repo, Name: name, Digest: want[0].Digest}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ListOCIReferrers(ctx, OCIReferrerFilter{Repo: repo, Name: name, Subject: subject}); err != nil || len(got) != 2 {
		t.Errorf("referrers after a delete = %+v, %v", got, err)
	}
}
