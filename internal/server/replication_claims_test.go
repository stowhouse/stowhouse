package server

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// replacedClaims counts the claims a store replaced.
type replacedClaims struct {
	meta.Store
	n atomic.Int64
}

func (s *replacedClaims) ReplaceHostedClaim(ctx context.Context, c meta.HostedClaim) (created, replaced bool, err error) {
	created, replaced, err = s.Store.ReplaceHostedClaim(ctx, c)
	if replaced {
		s.n.Add(1)
	}
	return created, replaced, err
}

// TestReplicationOCIClaimBeforeContent runs a source and a target whose
// pages hold one change each. On the source the claim of an image name
// changed after its content (as the claims migration left every name
// that existed, and as a release that did not claim names yet leaves
// one), so the claim's change is the last of the feed. The target must
// hold the source's claim from the first page of the name's content,
// which carries it (ADR 0045, as amended), and so never has a claim of
// its own to replace; and it must still end with the source's when the
// claim's own change arrives.
func TestReplicationOCIClaimBeforeContent(t *testing.T) {
	srcStore := newFakeStore()
	src := start(t, fakeOptions(replicationConfig(t, "  - {name: images, format: oci, type: hosted}",
		`replication: {source: true}
auth:
  tokens:
    - {name: replica, sha256: `+auth.Hash(tokenReplica)+`, repositories: [images], scopes: [replicate]}
`), srcStore))
	src.waitReady(t)
	ctx := t.Context()
	pushed := time.Now().Add(-time.Hour).UTC().Truncate(time.Microsecond)
	var links []blob.Digest
	for _, layer := range []string{"config", "layer one", "layer two"} {
		info, err := src.srv.blobs.Put(ctx, strings.NewReader(layer), blob.Digest{})
		if err != nil {
			t.Fatal(err)
		}
		if err := srcStore.LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: "images", Name: "acme/app", Digest: info.Digest, CreatedAt: pushed,
			CreatedBy: "ci", Size: info.Size, Pin: info.Pin}); err != nil {
			t.Fatal(err)
		}
		links = append(links, info.Digest)
	}
	if _, err := srcStore.EnableReplicationSource(ctx); err != nil {
		t.Fatal(err)
	}
	// The feed records the content and the claim made from it; then the
	// claim changes, to what the first push of the name had made it.
	if err := srcStore.ReplicationFeed(ctx, "images", 0, 10, func(meta.FeedHead, []meta.Change, meta.FeedSnapshot) error { return nil }); err != nil {
		t.Fatal(err)
	}
	want := meta.HostedClaim{Repo: "images", Name: "acme/app", ClaimedAt: pushed.Add(-24 * time.Hour), ClaimedBy: "first-pusher"}
	if _, replaced, err := srcStore.ReplaceHostedClaim(ctx, want); err != nil || !replaced {
		t.Fatalf("the source's claim: replaced %v, %v", replaced, err)
	}
	var last meta.Change
	err := srcStore.ReplicationFeed(ctx, "images", 0, 10, func(_ meta.FeedHead, cs []meta.Change, _ meta.FeedSnapshot) error {
		last = cs[len(cs)-1]
		return nil
	})
	if err != nil || last.Kind != meta.ChangeHostedName {
		t.Fatalf("the last change of the source's feed is %+v, %v; want the claim's", last, err)
	}

	t.Setenv("STOWHOUSE_TEST_REPLICA_TOKEN", tokenReplica)
	tgtStore := newFakeStore()
	watch := &replacedClaims{Store: tgtStore}
	o := fakeOptions(replicationConfig(t, `  - name: mirror
    format: oci
    type: hosted
    replication: {source_url: "`+src.url+`", source_repo: images, token_env: STOWHOUSE_TEST_REPLICA_TOKEN, interval: 20ms, page_size: 1}`,
		"auth: {anonymous_read: true}\n"), tgtStore)
	o.OpenMeta = func(context.Context, config.Metadata) (meta.Store, error) { return watch, nil }
	tgt := start(t, o)
	tgt.waitReady(t)
	deadline := time.Now().Add(10 * time.Second)
	for {
		st, err := tgtStore.GetReplicationState(ctx, "mirror")
		if err == nil && st.Cursor >= last.Seq {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the target did not reach the source's head: %+v, %v\nlogs: %s", st, err, tgt.logs.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, d := range links {
		if _, err := tgtStore.GetOCIBlobLink(ctx, "mirror", "acme/app", d); err != nil {
			t.Errorf("link %s not replicated: %v", d, err)
		}
	}
	got, err := tgtStore.GetHostedClaim(ctx, "mirror", "acme/app")
	if err != nil || got.ClaimedBy != want.ClaimedBy || !got.ClaimedAt.Equal(want.ClaimedAt) {
		t.Errorf("the target's claim = %+v, %v; want the source's %+v", got, err, want)
	}
	if n := watch.n.Load(); n != 0 {
		t.Errorf("the target replaced %d claims: it claimed the name from content before the source's claim reached it", n)
	}
}
