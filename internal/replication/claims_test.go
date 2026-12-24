package replication

import (
	"context"
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// countingSnap counts the claim lookups of a snapshot and, for the names
// in unclaimed, answers that there is none.
type countingSnap struct {
	meta.FeedSnapshot
	lookups   int
	unclaimed map[string]bool
}

func (c *countingSnap) HostedClaim(ctx context.Context, repo, name string) (meta.HostedClaim, bool, error) {
	c.lookups++
	if c.unclaimed[name] {
		return meta.HostedClaim{}, false, nil
	}
	return c.FeedSnapshot.HostedClaim(ctx, repo, name)
}

// TestFeedClaimsBeforeOCIContent: an oci blob link, manifest or tag is
// preceded in its page by the claim of its image name (ADR 0045, as
// amended), wherever the claim's own change sorts. The claims migration
// 0027 backfilled sort after the content already in the feed, and so
// does the claim of a name first written by a replica of the release
// before claims; a target that met the content first claimed the name
// itself, for the content's writer and time.
func TestFeedClaimsBeforeOCIContent(t *testing.T) {
	s := newSource(t)
	cfg := s.link("app", "config")
	child := s.manifest("app", "child manifest", "", meta.OCIRef{Kind: meta.OCIRefBlob, Digest: cfg})
	s.manifest("app", "index manifest", "v1", meta.OCIRef{Kind: meta.OCIRefManifest, Digest: child})
	other := s.link("other", "config")
	s.manifest("other", "other manifest", "", meta.OCIRef{Kind: meta.OCIRefBlob, Digest: other})
	claim, err := s.store.GetHostedClaim(t.Context(), "oci", "app")
	if err != nil {
		t.Fatal(err)
	}
	render := func(snap meta.FeedSnapshot, h meta.FeedHead, cs []meta.Change) []record.Line {
		t.Helper()
		p, err := Render(t.Context(), snap, "", h, 0, cs, maxPageBytes)
		if err != nil {
			t.Fatal(err)
		}
		return lines(t, p.Body)
	}
	err = s.store.ReplicationFeed(t.Context(), "oci", 0, meta.MaxFeedPage, func(h meta.FeedHead, cs []meta.Change, snap meta.FeedSnapshot) error {
		// The feed as migration 0027 left it: every claim's change after
		// the content's.
		slices.SortStableFunc(cs, func(a, b meta.Change) int {
			return boolInt(a.Kind == meta.ChangeHostedName) - boolInt(b.Kind == meta.ChangeHostedName)
		})
		if cs[0].Kind == meta.ChangeHostedName || cs[len(cs)-1].Kind != meta.ChangeHostedName {
			t.Fatalf("changes %v", cs)
		}
		count := &countingSnap{FeedSnapshot: snap}
		page := render(count, h, cs)
		got := names(page)
		claimed := map[string]bool{}
		for _, l := range page {
			name := l.Rec.Key()[1]
			if l.Kind == record.KindHostedName {
				claimed[name] = true
			} else if !claimed[name] {
				t.Errorf("%s %q precedes the claim of %s: %q", l.Kind, l.Rec.Key(), name, got)
			}
		}
		if !claimed["app"] || !claimed["other"] {
			t.Errorf("page %q lacks a claim", got)
		}
		seen := map[string]bool{}
		for _, g := range got {
			if seen[g] {
				t.Errorf("%s written twice in one page: %q", g, got)
			}
			seen[g] = true
		}
		// One lookup per name, however many records it has: the changes
		// of the claims themselves, written already, cost none.
		if count.lookups != 2 {
			t.Errorf("%d claim lookups for two image names, want 2", count.lookups)
		}
		// Every kind of content alone carries the claim, as the source
		// holds it.
		for _, kind := range []string{meta.ChangeOCIBlobLink, meta.ChangeOCIManifest, meta.ChangeOCITag} {
			var one []meta.Change
			for _, c := range cs {
				if c.Kind == kind && c.Key[1] == "app" {
					one = append(one, c)
					break
				}
			}
			ls := render(snap, h, one)
			if len(ls) == 0 || ls[0].Kind != record.KindHostedName {
				t.Fatalf("a page of one %s starts with %q", kind, names(ls))
			}
			if got := ls[0].Rec.(*record.HostedName).Meta(); got != claim {
				t.Errorf("a page of one %s carries the claim %+v, want %+v", kind, got, claim)
			}
		}
		// A name the source holds no claim of (written by a replica of
		// the release before claims) is sent as it is, looked up once.
		count = &countingSnap{FeedSnapshot: snap, unclaimed: map[string]bool{"app": true}}
		got = names(render(count, h, cs[:len(cs)-2]))
		if slices.Contains(got, "put hosted_name oci|app") || !slices.Contains(got, "put oci_blob_link oci|app|"+cfg.String()) ||
			!slices.Contains(got, "put hosted_name oci|other") || !slices.Contains(got, "put oci_blob_link oci|other|"+other.String()) {
			t.Errorf("page with an unclaimed name %q", got)
		}
		if count.lookups != 2 {
			t.Errorf("%d claim lookups with an unclaimed name, want 2", count.lookups)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
