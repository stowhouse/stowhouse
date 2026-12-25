package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// The replication conformance suite (ADR 0045): the change feed records
// the latest change of every key every write path touches, in sequence
// order, and a snapshot decides put or delete; on Postgres
// (TestPostgresReplication, its triggers) and the in-memory store
// (TestInMemoryReplication, which derives the rows).

// ReplicationConformance exposes the suite to testutil's store.
var ReplicationConformance = map[string]func(t *testing.T, s Store){
	"FeedWritePaths":   asSource(testReplicationFeedWritePaths),
	"FeedDeleteWins":   asSource(testReplicationFeedDeleteWins),
	"FeedOCI":          asSource(testReplicationFeedOCI),
	"FeedReleaseOrder": asSource(testReplicationFeedReleaseOrder),
	"FeedFacts":        asSource(testReplicationFeedFacts),
	"FeedPromotions":   asSource(testReplicationFeedPromotions),
	"AccessReport":     testReplicationAccessReport,
	"FeedRetention":    asSource(testReplicationFeedRetention),
	"FeedPaging":       asSource(testReplicationFeedPaging),
	"RepoHoldsBlob":    testRepoHoldsBlob,
	"State":            testReplicationState,
	"Refusals":         testReplicationRefusals,
	"SeqConcurrent":    asSource(testReplicationSeqConcurrent),
	"SourceGate":       testReplicationSourceGate,
	"TombstonePrune":   asSource(testReplicationTombstonePrune),
	"PruneResume":      asSource(testReplicationPruneResume),
	"ExportAfterPrune": asSource(testReplicationExportAfterPrune),
	"Heads":            testReplicationHeads,
	"Lag":              testReplicationLag,
}

// asSource runs fn on s once it is a replication source.
func asSource(fn func(t *testing.T, s Store)) func(t *testing.T, s Store) {
	return func(t *testing.T, s Store) {
		t.Helper()
		if ok, err := s.EnableReplicationSource(context.Background()); err != nil || !ok {
			t.Fatalf("EnableReplicationSource = %t, %v", ok, err)
		}
		fn(t, s)
	}
}

// testReplicationSourceGate checks that the feed is refused until the
// installation is enabled as a source, that enabling records the content
// written before (the backfill), and that enabling again is a no-op.
func testReplicationSourceGate(t *testing.T, s Store) {
	ctx := context.Background()
	replPublish(t, s, "npm", "early", "1.0.0", map[string]string{"latest": "1.0.0"})
	err := s.ReplicationFeed(ctx, "npm", 0, 10, func(FeedHead, []Change, FeedSnapshot) error { return nil })
	if !errors.Is(err, ErrReplicationDisabled) {
		t.Fatalf("feed before enabling = %v", err)
	}
	var info ExportInfo
	if err := s.ExportSnapshot(ctx, func(snap ExportSnapshot) (err error) { info, err = snap.Info(ctx); return err }); err != nil || info.ChangesSeq != 0 {
		t.Fatalf("ChangesSeq before enabling = %d, %v", info.ChangesSeq, err)
	}
	for range 2 {
		if ok, err := s.EnableReplicationSource(ctx); err != nil || !ok {
			t.Fatalf("EnableReplicationSource = %t, %v", ok, err)
		}
	}
	p := readFeed(t, s, "npm", 0, 100)
	if got := p.keys(); !sameSet(got, []string{"hosted_name npm|early", "hosted_version npm|early|1.0.0", "hosted_dist_tag npm|early|latest"}) {
		t.Fatalf("backfill = %q", got)
	}
	replPublish(t, s, "npm", "late", "1.0.0", nil)
	if p := readFeed(t, s, "npm", p.head.Head, 100); !sameSet(p.keys(), []string{"hosted_name npm|late", "hosted_version npm|late|1.0.0"}) {
		t.Fatalf("after enabling = %q", p.keys())
	}
}

func TestPostgresReplication(t *testing.T) {
	testDSN(t)
	for name, fn := range ReplicationConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, autoPin(newTestPostgres(t))) })
	}
}

// TestPostgresBackfillBatches checks enabling backfills in batches: with
// a batch of two keys, every existing key (written while the triggers
// recorded nothing) is recorded once.
func TestPostgresBackfillBatches(t *testing.T) {
	testDSN(t)
	old := backfillBatch
	backfillBatch = 2
	t.Cleanup(func() { backfillBatch = old })
	s := autoPin(newTestPostgres(t))
	for _, n := range []string{"a", "b", "c"} {
		replPublish(t, s, "npm", n, "1.0.0", map[string]string{"latest": "1.0.0"})
	}
	ctx := context.Background()
	if ok, err := s.EnableReplicationSource(ctx); err != nil || !ok {
		t.Fatalf("EnableReplicationSource = %t, %v", ok, err)
	}
	p := readFeed(t, s, "npm", 0, 100)
	if len(p.changes) != 9 || slices.Contains(p.exists, false) {
		t.Fatalf("backfill %q exists %v", p.keys(), p.exists)
	}
}

// feedPage is a page read with ReplicationFeed: the head, the changes
// and, for each, whether its key's row exists in the snapshot.
type feedPage struct {
	head    FeedHead
	changes []Change
	exists  []bool
}

// keyOf names a change in tests: its kind and key.
func keyOf(c Change) string { return c.Kind + " " + strings.Join(c.Key, "|") }

func (p feedPage) keys() []string {
	out := make([]string, len(p.changes))
	for i, c := range p.changes {
		out[i] = keyOf(c)
	}
	return out
}

// seqOf returns the sequence number of the change named k, or 0.
func (p feedPage) seqOf(k string) int64 {
	for _, c := range p.changes {
		if keyOf(c) == k {
			return c.Seq
		}
	}
	return 0
}

// existsOf reports whether the change named k is a put.
func (p feedPage) existsOf(t *testing.T, k string) bool {
	t.Helper()
	for i, c := range p.changes {
		if keyOf(c) == k {
			return p.exists[i]
		}
	}
	t.Fatalf("no change %s in %q", k, p.keys())
	return false
}

// readFeed reads repo's feed after after and looks every change up.
func readFeed(t *testing.T, s Store, repo string, after int64, limit int) feedPage {
	t.Helper()
	ctx := context.Background()
	var p feedPage
	err := s.ReplicationFeed(ctx, repo, after, limit, func(h FeedHead, cs []Change, snap FeedSnapshot) error {
		p.head, p.changes = h, cs
		var direct []string
		for _, c := range cs {
			d, err := describe(ctx, snap, c)
			if err != nil {
				return err
			}
			direct = append(direct, d)
			p.exists = append(p.exists, d != "")
		}
		// A snapshot that prefetches answers the same from its batch.
		pf, ok := snap.(FeedPrefetcher)
		if !ok {
			return nil
		}
		if err := pf.Prefetch(ctx, cs); err != nil {
			return err
		}
		for i, c := range cs {
			d, err := describe(ctx, snap, c)
			if err != nil {
				return err
			}
			if d != direct[i] {
				return fmt.Errorf("prefetched %s %q:\n%s\nlooked up:\n%s", c.Kind, c.Key, d, direct[i])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ReplicationFeed(%s, %d): %v", repo, after, err)
	}
	for i := 1; i < len(p.changes); i++ {
		if p.changes[i].Seq <= p.changes[i-1].Seq {
			t.Fatalf("changes out of order: %+v", p.changes)
		}
	}
	return p
}

// describe returns c's row in snap, with a version's or manifest's facts,
// as text; "" for none.
func describe(ctx context.Context, snap FeedSnapshot, c Change) (string, error) {
	k := c.Key
	show := func(ok bool, err error, v ...any) (string, error) {
		if !ok || err != nil {
			return "", err
		}
		return fmt.Sprintf("%+v", v), nil
	}
	facts := func(oci bool, name, version string) string {
		atts, sboms, err := snap.Facts(ctx, oci, name, version)
		return fmt.Sprintf("%+v %+v %v", atts, sboms, err)
	}
	switch c.Kind {
	case ChangeHostedName:
		v, ok, err := snap.HostedClaim(ctx, k[0], k[1])
		return show(ok, err, v)
	case ChangeHostedVersion:
		v, files, ok, err := snap.HostedVersion(ctx, k[0], k[1], k[2])
		return show(ok, err, v, files, facts(false, k[1], k[2]))
	case ChangeHostedFile:
		v, ok, err := snap.HostedFile(ctx, k[0], k[1])
		return show(ok, err, v)
	case ChangeHostedDistTag:
		v, ok, err := snap.HostedDistTag(ctx, k[0], k[1], k[2])
		return show(ok, err, v)
	case ChangeOCITag:
		v, ok, err := snap.OCITag(ctx, k[0], k[1], k[2])
		return show(ok, err, v)
	}
	d, err := blob.ParseDigest(k[2])
	if err != nil {
		return "", err
	}
	if c.Kind == ChangeOCIBlobLink {
		v, ok, err := snap.OCIBlobLink(ctx, k[0], k[1], d)
		return show(ok, err, v)
	}
	v, refs, ok, err := snap.OCIManifest(ctx, k[0], k[1], d)
	return show(ok, err, v, refs, facts(true, k[1], k[2]))
}

func replPublish(t *testing.T, s Store, repo, name, version string, tags map[string]string) {
	t.Helper()
	_, err := s.PutHosted(context.Background(), HostedPublish{Repo: repo, Name: name,
		Version:  &HostedVersion{Version: version, Metadata: []byte(`{"v":1}`)},
		Files:    []HostedFile{hostedFile(name+"/-/"+name+"-"+version+".tgz", repo+name+version)},
		DistTags: tags, Claim: true, Actor: "ci", Time: t0})
	if err != nil {
		t.Fatalf("publish %s %s: %v", name, version, err)
	}
}

// testReplicationFeedWritePaths checks that a publish, a dist-tag move, a
// deprecation, a generic file and their deletes each record their keys,
// one row per key holding its latest change, and that the repository's
// changes are its own.
func testReplicationFeedWritePaths(t *testing.T, s Store) {
	ctx := context.Background()
	if p := readFeed(t, s, "npm", 0, 100); len(p.changes) != 0 || p.head.Head != 0 || p.head.InstallID == "" {
		t.Fatalf("empty feed = %+v", p)
	}
	replPublish(t, s, "npm", "lib", "1.0.0", map[string]string{"latest": "1.0.0"})
	replPublish(t, s, "other", "lib", "1.0.0", nil)
	p := readFeed(t, s, "npm", 0, 100)
	want := []string{"hosted_name npm|lib", "hosted_version npm|lib|1.0.0", "hosted_dist_tag npm|lib|latest"}
	if got := p.keys(); !sameSet(got, want) || p.head.Head != p.changes[len(p.changes)-1].Seq {
		t.Fatalf("after a publish: %q (head %d), want %q", got, p.head.Head, want)
	}
	for _, k := range want {
		if !p.existsOf(t, k) {
			t.Errorf("%s reads as a delete", k)
		}
	}
	cursor := p.head.Head

	// A dist-tag move and a deprecation: those keys, at later numbers.
	replPublish(t, s, "npm", "lib", "1.1.0", nil)
	if err := s.SetHostedDistTag(ctx, "npm", "lib", "latest", "1.1.0"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHostedDeprecated(ctx, "npm", "lib", "1.0.0", "old"); err != nil {
		t.Fatal(err)
	}
	p = readFeed(t, s, "npm", cursor, 100)
	if got := p.keys(); !slices.Contains(got, "hosted_dist_tag npm|lib|latest") || !slices.Contains(got, "hosted_version npm|lib|1.0.0") ||
		!slices.Contains(got, "hosted_version npm|lib|1.1.0") {
		t.Fatalf("after a tag move and a deprecation: %q", got)
	}
	all := readFeed(t, s, "npm", 0, 100)
	if n := len(all.changes); n != 4 {
		t.Fatalf("one row per key: %q", all.keys())
	}

	// A generic file, then deletes.
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: "a/b.bin", Files: []HostedFile{hostedFile("a/b.bin", "bin")},
		Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	// A reader sees the file before it is deleted (the in-memory store
	// records only what changed between two reads).
	if p := readFeed(t, s, "npm", 0, 100); !p.existsOf(t, "hosted_file npm|a/b.bin") {
		t.Fatalf("generic file: %q", p.keys())
	}
	if err := s.DeleteHostedDistTag(ctx, "npm", "lib", "latest"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedVersion(ctx, "npm", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedFile(ctx, "npm", "a/b.bin"); err != nil {
		t.Fatal(err)
	}
	p = readFeed(t, s, "npm", 0, 100)
	for k, exists := range map[string]bool{
		"hosted_dist_tag npm|lib|latest": false, "hosted_version npm|lib|1.0.0": false, "hosted_file npm|a/b.bin": false,
		"hosted_version npm|lib|1.1.0": true, "hosted_name npm|lib": true,
	} {
		if p.existsOf(t, k) != exists {
			t.Errorf("%s exists = %t, want %t", k, !exists, exists)
		}
	}
	// The claim's release is a change too.
	if _, err := s.DeleteHostedPackage(ctx, "npm", "lib"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedClaim(ctx, "npm", "lib"); err != nil {
		t.Fatal(err)
	}
	if p := readFeed(t, s, "npm", 0, 100); p.existsOf(t, "hosted_name npm|lib") || p.existsOf(t, "hosted_version npm|lib|1.1.0") {
		t.Errorf("released claim or deleted package still exists: %q %v", p.keys(), p.exists)
	}
}

// sameSet reports whether a and b hold the same strings.
func sameSet(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// testReplicationFeedDeleteWins checks that a key deleted after a reader's
// cursor reads as a delete at a number above it, and a key published
// again after its delete reads as a put again: the latest change wins.
func testReplicationFeedDeleteWins(t *testing.T, s Store) {
	ctx := context.Background()
	replPublish(t, s, "npm", "gone", "1.0.0", nil)
	first := readFeed(t, s, "npm", 0, 100)
	before := first.seqOf("hosted_version npm|gone|1.0.0")
	if _, err := s.DeleteHostedVersion(ctx, "npm", "gone", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	p := readFeed(t, s, "npm", first.head.Head, 100)
	if after := p.seqOf("hosted_version npm|gone|1.0.0"); after <= before || p.existsOf(t, "hosted_version npm|gone|1.0.0") {
		t.Fatalf("delete: seq %d after %d, page %q %v", after, before, p.keys(), p.exists)
	}
	// From the start, the version appears once, as a delete.
	if p := readFeed(t, s, "npm", 0, 100); p.existsOf(t, "hosted_version npm|gone|1.0.0") || len(p.changes) != 2 {
		t.Fatalf("from the start: %q %v", p.keys(), p.exists)
	}
	replPublish(t, s, "npm", "gone", "1.0.0", nil)
	if p := readFeed(t, s, "npm", 0, 100); !p.existsOf(t, "hosted_version npm|gone|1.0.0") {
		t.Fatalf("republished: %q %v", p.keys(), p.exists)
	}
}

// testReplicationFeedOCI checks the OCI write paths: blob links, a
// manifest with its references, a tag, and their deletes.
func testReplicationFeedOCI(t *testing.T, s Store) {
	ctx := context.Background()
	const repo, name = "oci", "app"
	cfg := ociLink(t, s, repo, name, "config")
	layer := ociLink(t, s, repo, name, "layer")
	img := ociManifest(name, "manifest one")
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Refs: []OCIRef{{OCIRefBlob, cfg}, {OCIRefBlob, layer}},
		Tag: "v1", Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	p := readFeed(t, s, repo, 0, 100)
	mk := "oci_manifest oci|app|" + img.Digest.String()
	// The first write of the name claimed it (ADR 0041, as amended).
	want := []string{"hosted_name oci|app", "oci_blob_link oci|app|" + cfg.String(), "oci_blob_link oci|app|" + layer.String(), mk, "oci_tag oci|app|v1"}
	if got := p.keys(); !sameSet(got, want) {
		t.Fatalf("after a push: %q, want %q", got, want)
	}
	err := s.ReplicationFeed(ctx, repo, 0, 100, func(_ FeedHead, _ []Change, snap FeedSnapshot) error {
		m, refs, ok, err := snap.OCIManifest(ctx, repo, name, img.Digest)
		if err != nil || !ok || m.Digest != img.Digest || len(refs) != 2 {
			t.Errorf("OCIManifest = %+v %+v %t %v", m, refs, ok, err)
		}
		tag, ok, err := snap.OCITag(ctx, repo, name, "v1")
		if err != nil || !ok || tag.Digest != img.Digest {
			t.Errorf("OCITag = %+v %t %v", tag, ok, err)
		}
		l, ok, err := snap.OCIBlobLink(ctx, repo, name, layer)
		if err != nil || !ok || l.Digest != layer {
			t.Errorf("OCIBlobLink = %+v %t %v", l, ok, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteOCITag(ctx, repo, name, "v1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: repo, Name: name, Digest: img.Digest}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteOCIBlobLink(ctx, repo, name, layer); err != nil {
		t.Fatal(err)
	}
	p = readFeed(t, s, repo, 0, 100)
	if p.existsOf(t, mk) || p.existsOf(t, "oci_tag oci|app|v1") || p.existsOf(t, "oci_blob_link oci|app|"+layer.String()) ||
		!p.existsOf(t, "oci_blob_link oci|app|"+cfg.String()) {
		t.Fatalf("after deletes: %q %v", p.keys(), p.exists)
	}
	// Pruning takes the three tombstones (a tag, a manifest and a blob
	// link, the last two found by digest) and keeps what is live: the
	// link, and the claim on the name it still holds.
	if n, err := s.PruneTombstones(ctx, time.Now().Add(time.Hour), 100); n != 3 || err != nil {
		t.Fatalf("PruneTombstones = %d, %v, want 3", n, err)
	}
	if p = readFeed(t, s, repo, 0, 100); !sameSet(p.keys(), []string{"hosted_name oci|app", "oci_blob_link oci|app|" + cfg.String()}) || p.head.Horizon == 0 {
		t.Fatalf("after pruning: %q, horizon %d", p.keys(), p.head.Horizon)
	}
}

// testReplicationFeedReleaseOrder checks that a released claim's delete
// follows, in the feed, the deletes of what was under its name, when a
// reader saw none of them in between: a target applies deletes in feed
// order and keeps a claim whose name still has content, so the other
// order would leave the released name claimed there.
func testReplicationFeedReleaseOrder(t *testing.T, s Store) {
	ctx := context.Background()
	const repo, name = "oci", "app"
	cfg := ociLink(t, s, repo, name, "config")
	layer := ociLink(t, s, repo, name, "layer")
	replPublish(t, s, "npm", "lib", "1.0.0", nil)
	readFeed(t, s, repo, 0, 100)
	readFeed(t, s, "npm", 0, 100)
	for _, d := range []blob.Digest{cfg, layer} {
		if err := s.DeleteOCIBlobLink(ctx, repo, name, d); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DeleteHostedClaim(ctx, repo, name); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedVersion(ctx, "npm", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedClaim(ctx, "npm", "lib"); err != nil {
		t.Fatal(err)
	}
	p := readFeed(t, s, repo, 0, 100)
	claim := p.seqOf("hosted_name oci|app")
	for _, d := range []blob.Digest{cfg, layer} {
		k := "oci_blob_link oci|app|" + d.String()
		if p.existsOf(t, k) || p.existsOf(t, "hosted_name oci|app") || p.seqOf(k) >= claim {
			t.Errorf("%s at %d, the claim's delete at %d: want the link's delete first (%q)", k, p.seqOf(k), claim, p.keys())
		}
	}
	p = readFeed(t, s, "npm", 0, 100)
	if v, c := p.seqOf("hosted_version npm|lib|1.0.0"), p.seqOf("hosted_name npm|lib"); p.existsOf(t, "hosted_name npm|lib") || v == 0 || v >= c {
		t.Errorf("version delete at %d, claim delete at %d: want the version's first (%q)", v, c, p.keys())
	}
}

// testReplicationFeedFacts checks that an attestation or SBOM stored
// after its version records a change of that version, in the right
// ecosystem only, and that Facts returns them.
func testReplicationFeedFacts(t *testing.T, s Store) {
	ctx := context.Background()
	replPublish(t, s, "npm", "lib", "1.0.0", nil)
	img := ociManifest("app", "manifest facts")
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	vk, mk := "hosted_version npm|lib|1.0.0", "oci_manifest oci|app|"+img.Digest.String()
	before := readFeed(t, s, "npm", 0, 100).seqOf(vk)
	beforeM := readFeed(t, s, "oci", 0, 100).seqOf(mk)
	if _, err := s.PutAttestation(ctx, testAttestation(t, "npm:lib@1.0.0", "sha512:"+strings.Repeat("ab", 64), "bundle")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PutSBOM(ctx, testSBOM(t, "oci:app@"+img.Digest.String(), "manifest facts", "doc"), sbomComponents); err != nil {
		t.Fatal(err)
	}
	if after := readFeed(t, s, "npm", 0, 100).seqOf(vk); after <= before {
		t.Errorf("attestation did not re-send the version: %d, %d", before, after)
	}
	if after := readFeed(t, s, "oci", 0, 100).seqOf(mk); after <= beforeM {
		t.Errorf("SBOM did not re-send the manifest: %d, %d", beforeM, after)
	}
	err := s.ReplicationFeed(ctx, "npm", 0, 100, func(_ FeedHead, _ []Change, snap FeedSnapshot) error {
		atts, sboms, err := snap.Facts(ctx, false, "lib", "1.0.0")
		if err != nil || len(atts) != 1 || atts[0].ID != 0 || len(sboms) != 0 {
			t.Errorf("hosted facts = %+v %+v %v", atts, sboms, err)
		}
		atts, sboms, err = snap.Facts(ctx, true, "app", img.Digest.String())
		if err != nil || len(atts) != 0 || len(sboms) != 1 || len(sboms[0].Components) != len(sbomComponents) {
			t.Errorf("oci facts = %+v %+v %v", atts, sboms, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// testReplicationFeedRetention checks that retention's conditional
// delete records the deleted version.
func testReplicationFeedRetention(t *testing.T, s Store) {
	ctx := context.Background()
	replPublish(t, s, "npm", "lib", "1.0.0", nil)
	v, err := s.GetHostedVersion(ctx, "npm", "lib", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: "lib", Version: &HostedVersion{Version: "2.0.0"},
		Files: []HostedFile{hostedFile("lib/-/lib-2.0.0.tgz", "two")}, Actor: "ci", Time: t0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	cursor := readFeed(t, s, "npm", 0, 100).head.Head
	if _, err := s.DeleteHostedVersionIf(ctx, HostedVersionCond{Repo: "npm", Name: "lib", Version: "1.0.0", CreatedAt: v.CreatedAt,
		AgeBefore: time.Now().Add(24 * time.Hour), KeepNewer: 1}); err != nil {
		t.Fatal(err)
	}
	p := readFeed(t, s, "npm", cursor, 100)
	if p.existsOf(t, "hosted_version npm|lib|1.0.0") {
		t.Fatalf("retention delete: %q %v", p.keys(), p.exists)
	}
}

// testReplicationFeedPaging checks after, limit, the head, ChangesSeq in
// an export snapshot, and the argument checks.
func testReplicationFeedPaging(t *testing.T, s Store) {
	ctx := context.Background()
	for _, n := range []string{"a", "b", "c"} {
		replPublish(t, s, "npm", n, "1.0.0", nil)
	}
	all := readFeed(t, s, "npm", 0, 100)
	if len(all.changes) != 6 {
		t.Fatalf("changes = %q", all.keys())
	}
	first := readFeed(t, s, "npm", 0, 4)
	rest := readFeed(t, s, "npm", first.changes[3].Seq, 4)
	if len(first.changes) != 4 || len(rest.changes) != 2 || first.head != all.head ||
		!slices.Equal(append(first.keys(), rest.keys()...), all.keys()) {
		t.Fatalf("pages %q + %q, want %q", first.keys(), rest.keys(), all.keys())
	}
	if p := readFeed(t, s, "npm", all.head.Head, 4); len(p.changes) != 0 || p.head.Head != all.head.Head {
		t.Fatalf("past the head: %+v", p)
	}
	var info ExportInfo
	if err := s.ExportSnapshot(ctx, func(snap ExportSnapshot) (err error) { info, err = snap.Info(ctx); return err }); err != nil {
		t.Fatal(err)
	}
	if info.ChangesSeq < all.head.Head {
		t.Errorf("export ChangesSeq %d < head %d", info.ChangesSeq, all.head.Head)
	}
	for _, tc := range []struct {
		repo  string
		after int64
		limit int
	}{{"", 0, 1}, {"npm", -1, 1}, {"npm", 0, 0}, {"npm", 0, MaxFeedPage + 1}} {
		err := s.ReplicationFeed(ctx, tc.repo, tc.after, tc.limit, func(FeedHead, []Change, FeedSnapshot) error { return nil })
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("ReplicationFeed(%q, %d, %d) = %v, want ErrInvalid", tc.repo, tc.after, tc.limit, err)
		}
	}
	boom := errors.New("boom")
	if err := s.ReplicationFeed(ctx, "npm", 0, 1, func(FeedHead, []Change, FeedSnapshot) error { return boom }); !errors.Is(err, boom) {
		t.Errorf("fn's error = %v", err)
	}
}

// testReplicationSeqConcurrent publishes from many goroutines while a
// reader follows its cursor, and checks the reader sees every change:
// sequence numbers are taken in commit order, so none commits below a
// cursor already passed.
func testReplicationSeqConcurrent(t *testing.T, s Store) {
	const n = 20
	ctx := context.Background()
	seen := map[string]bool{}
	var cursor int64
	var readErr error
	read := func() int {
		got := 0
		readErr = s.ReplicationFeed(ctx, "npm", cursor, MaxFeedPage, func(_ FeedHead, cs []Change, _ FeedSnapshot) error {
			for _, c := range cs {
				seen[keyOf(c)] = true
				cursor = c.Seq
			}
			got = len(cs)
			return nil
		})
		return got
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				for read() > 0 {
					if readErr != nil {
						return
					}
				}
				return
			default:
				if read(); readErr != nil {
					return
				}
			}
		}
	}()
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Go(func() {
			name := fmt.Sprintf("p%02d", i)
			_, err := s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: name, Version: &HostedVersion{Version: "1.0.0"},
				Files: []HostedFile{hostedFile(name+"/-/"+name+"-1.0.0.tgz", name)}, Claim: true, Actor: "ci", Time: t0})
			errs <- err
		})
	}
	wg.Wait()
	close(stop)
	<-done
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if readErr != nil {
		t.Fatal(readErr)
	}
	for i := range n {
		name := fmt.Sprintf("p%02d", i)
		for _, k := range []string{"hosted_name npm|" + name, "hosted_version npm|" + name + "|1.0.0"} {
			if !seen[k] {
				t.Errorf("a reader following its cursor missed %s", k)
			}
		}
	}
}

// testRepoHoldsBlob checks each column that makes a repository hold a
// blob, and that another repository's blob is not held.
func testRepoHoldsBlob(t *testing.T, s Store) {
	ctx := context.Background()
	replPublish(t, s, "npm", "lib", "1.0.0", nil)
	cfg := ociLink(t, s, "oci", "app", "config")
	img := ociManifest("app", "manifest holds")
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Refs: []OCIRef{{OCIRefBlob, cfg}}, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	att := testAttestation(t, "npm:lib@1.0.0", "sha512:"+strings.Repeat("ab", 64), "att bundle")
	if _, err := s.PutAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}
	sb := testSBOM(t, "oci:app@"+img.Digest.String(), "manifest holds", "sbom doc")
	if _, _, err := s.PutSBOM(ctx, sb, sbomComponents); err != nil {
		t.Fatal(err)
	}
	orphan := testAttestation(t, "npm:other@1.0.0", "sha512:"+strings.Repeat("ab", 64), "orphan bundle")
	if _, err := s.PutAttestation(ctx, orphan); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		repo string
		d    blob.Digest
		want bool
	}{
		{"npm", blob.Sum([]byte("npmlib1.0.0")), true},
		{"oci", blob.Sum([]byte("npmlib1.0.0")), false},
		{"oci", img.Digest, true},
		{"oci", cfg, true},
		{"npm", cfg, false},
		{"npm", att.BundleDigest, true},
		{"oci", att.BundleDigest, false},
		{"oci", sb.DocumentDigest, true},
		{"npm", sb.DocumentDigest, false},
		{"npm", orphan.BundleDigest, false},
		{"npm", blob.Sum([]byte("nothing")), false},
		{"npm", blob.Digest{}, false},
	} {
		if got, err := s.RepoHoldsBlob(ctx, tc.repo, tc.d); err != nil || got != tc.want {
			t.Errorf("RepoHoldsBlob(%s, %s) = %t, %v; want %t", tc.repo, tc.d, got, err, tc.want)
		}
	}
}

// testReplicationState checks the state's round trip and validation.
func testReplicationState(t *testing.T, s Store) {
	ctx := context.Background()
	if _, err := s.GetReplicationState(ctx, "mirror"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no state = %v", err)
	}
	st := ReplicationState{Repo: "mirror", SourceURL: "https://src.example", SourceRepo: "npm", SourceInstallID: "inst",
		Cursor: 42, BootstrapHorizon: 7, UpdatedAt: t0}
	if err := s.PutReplicationState(ctx, st); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetReplicationState(ctx, "mirror")
	if err != nil || got.Cursor != 42 || got.BootstrapHorizon != 7 || !got.LastSuccess.IsZero() || !got.UpdatedAt.Equal(us(t0)) || got.SourceInstallID != "inst" {
		t.Fatalf("state = %+v, %v", got, err)
	}
	st.Cursor, st.LastSuccess, st.LastError = 50, t0.Add(time.Minute), "boom"
	if err := s.PutReplicationState(ctx, st); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetReplicationState(ctx, "mirror"); err != nil || got.Cursor != 50 || !got.LastSuccess.Equal(us(t0.Add(time.Minute))) || got.LastError != "boom" {
		t.Fatalf("updated state = %+v, %v", got, err)
	}
	for _, bad := range []ReplicationState{
		{SourceURL: "u", SourceRepo: "r", SourceInstallID: "i", UpdatedAt: t0},
		{Repo: "m", SourceURL: "u", SourceRepo: "r", SourceInstallID: "i", Cursor: -1, UpdatedAt: t0},
		{Repo: "m", SourceURL: "u", SourceRepo: "r", SourceInstallID: "i"},
		{Repo: "m", SourceURL: "u", SourceRepo: "r", SourceInstallID: "i", UpdatedAt: t0, LastError: "a\x00b"},
	} {
		if err := s.PutReplicationState(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("PutReplicationState(%+v) = %v, want ErrInvalid", bad, err)
		}
	}
	if LockReplication("npm") != "replication:npm" {
		t.Error("LockReplication")
	}
	// A state that names no installation is the record of a refused
	// first pull: it has an error and nothing applied.
	refused := ReplicationState{Repo: "seeded", SourceURL: "https://src.example", SourceRepo: "npm", LastError: "holds content", UpdatedAt: t0}
	if err := s.PutReplicationState(ctx, refused); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetReplicationState(ctx, "seeded"); err != nil || got.Started() || got.LastError != "holds content" || !st.Started() {
		t.Fatalf("a refused first pull's state = %+v, %v", got, err)
	}
	for _, bad := range []ReplicationState{
		{Repo: "m", SourceURL: "u", SourceRepo: "r", Cursor: 1, UpdatedAt: t0},
		{Repo: "m", SourceURL: "u", SourceRepo: "r", BootstrapHorizon: 1, UpdatedAt: t0},
		{Repo: "m", SourceURL: "u", SourceRepo: "r", LastSuccess: t0, UpdatedAt: t0},
	} {
		if err := s.PutReplicationState(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("PutReplicationState(%+v) = %v, want ErrInvalid", bad, err)
		}
	}
}

// testReplicationRefusals checks a target's refusals are written with its
// state, replaced whole, read back in order, and validated.
func testReplicationRefusals(t *testing.T, s Store) {
	ctx := context.Background()
	if got, err := s.GetReplicationRefusals(ctx, "mirror"); err != nil || len(got) != 0 {
		t.Fatalf("no refusals = %v, %v", got, err)
	}
	st := ReplicationState{Repo: "mirror", SourceURL: "https://src.example", SourceRepo: "npm", SourceInstallID: "inst",
		Cursor: 7, UpdatedAt: t0}
	refusal := func(name string) ReplicationRefusal {
		return ReplicationRefusal{Kind: "hosted_version", Key: []string{"mirror", name, "1.0.0"}, Seq: 7,
			Line: []byte(`{"kind":"hosted_version"}`), Reason: "min-age", FirstRefusedAt: t0}
	}
	if err := s.PutReplicationProgress(ctx, st, []ReplicationRefusal{refusal("b"), refusal("a")}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetReplicationRefusals(ctx, "mirror")
	if err != nil || len(got) != 2 || got[0].Key[1] != "b" || got[1].Key[1] != "a" || got[0].Seq != 7 ||
		string(got[0].Line) != `{"kind":"hosted_version"}` || !got[0].FirstRefusedAt.Equal(us(t0)) || got[0].Reason != "min-age" {
		t.Fatalf("refusals = %+v, %v", got, err)
	}
	if st2, err := s.GetReplicationState(ctx, "mirror"); err != nil || st2.Cursor != 7 {
		t.Fatalf("state = %+v, %v", st2, err)
	}
	if !got[0].ParkedAt.IsZero() || !got[0].ParkedUntil.IsZero() {
		t.Fatalf("a refusal that is not parked reads as parked: %+v", got[0])
	}
	st.Cursor = 9
	parked := refusal("c")
	parked.ParkedAt, parked.ParkedUntil = t0.Add(time.Minute), t0.Add(3*time.Minute)
	if err := s.PutReplicationProgress(ctx, st, []ReplicationRefusal{parked}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetReplicationRefusals(ctx, "mirror"); err != nil || len(got) != 1 || got[0].Key[1] != "c" ||
		!got[0].ParkedAt.Equal(us(t0.Add(time.Minute))) || !got[0].ParkedUntil.Equal(us(t0.Add(3*time.Minute))) {
		t.Fatalf("replaced refusals = %+v, %v", got, err)
	}
	// Putting the state alone keeps them.
	if err := s.PutReplicationState(ctx, st); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetReplicationRefusals(ctx, "mirror"); err != nil || len(got) != 1 {
		t.Fatalf("refusals after a state put = %+v, %v", got, err)
	}
	if err := s.PutReplicationProgress(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetReplicationRefusals(ctx, "mirror"); err != nil || len(got) != 0 {
		t.Fatalf("cleared refusals = %+v, %v", got, err)
	}
	many := make([]ReplicationRefusal, MaxReplicationRefusals+1)
	for i := range many {
		many[i] = refusal(fmt.Sprintf("n%d", i))
	}
	noTime := refusal("x")
	noTime.FirstRefusedAt = time.Time{}
	halfParked, backwards := refusal("x"), refusal("x")
	halfParked.ParkedUntil = t0
	backwards.ParkedAt, backwards.ParkedUntil = t0.Add(time.Minute), t0
	for name, bad := range map[string][]ReplicationRefusal{
		"half parked":      {halfParked},
		"parked backwards": {backwards},
		"too many":         many,
		"twice":            {refusal("a"), refusal("a")},
		"no line":          {{Kind: "hosted_version", Key: []string{"mirror"}, FirstRefusedAt: t0}},
		"negative":         {{Kind: "k", Key: []string{"mirror"}, Line: []byte("x"), Seq: -1, FirstRefusedAt: t0}},
		"no time":          {noTime},
		"nul":              {{Kind: "k", Key: []string{"mirror"}, Line: []byte("x"), Reason: "a\x00b", FirstRefusedAt: t0}},
	} {
		if err := s.PutReplicationProgress(ctx, st, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: PutReplicationProgress = %v, want ErrInvalid", name, err)
		}
	}
	if err := s.PutReplicationProgress(ctx, ReplicationState{Repo: "m"}, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad state accepted: %v", err)
	}
}

// testReplicationExportAfterPrune checks an export's ChangesSeq, the
// cursor a bundle seeds a target with, is never below a horizon (ADR
// 0045 section 4): when the pruned tombstones held the highest sequence
// numbers the surviving changes are all below the horizon, and when
// nothing survives there is no change to take the number from. A lower
// cursor would be refused with reseed_required on the target's first
// round.
func testReplicationExportAfterPrune(t *testing.T, s Store) {
	ctx := context.Background()
	exported := func() int64 {
		t.Helper()
		var info ExportInfo
		if err := s.ExportSnapshot(ctx, func(snap ExportSnapshot) (err error) { info, err = snap.Info(ctx); return err }); err != nil {
			t.Fatal(err)
		}
		return info.ChangesSeq
	}
	future := time.Now().Add(time.Hour)
	replPublish(t, s, "npm", "kept", "1.0.0", nil)
	replPublish(t, s, "npm", "gone", "1.0.0", map[string]string{"latest": "1.0.0"})
	// The in-memory store derives its changes when the feed is read.
	readFeed(t, s, "npm", 0, 100)
	if _, err := s.DeleteHostedPackage(ctx, "npm", "gone"); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneTombstones(ctx, future, 100); n == 0 || err != nil {
		t.Fatalf("PruneTombstones = %d, %v", n, err)
	}
	p := readFeed(t, s, "npm", 0, 100)
	if len(p.changes) == 0 || p.head.Horizon == 0 {
		t.Fatalf("after pruning one package: %q, horizon %d", p.keys(), p.head.Horizon)
	}
	for _, c := range p.changes {
		if c.Seq >= p.head.Horizon {
			t.Fatalf("change %s has sequence number %d, not below the horizon %d: the pruned tombstones were not the highest", keyOf(c), c.Seq, p.head.Horizon)
		}
	}
	if got := exported(); got < p.head.Horizon {
		t.Errorf("export ChangesSeq %d is below the horizon %d", got, p.head.Horizon)
	}
	// Nothing survives: the names go with their claims.
	if _, err := s.DeleteHostedPackage(ctx, "npm", "kept"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"gone", "kept"} {
		if _, err := s.DeleteHostedClaim(ctx, "npm", name); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.PruneTombstones(ctx, future, 100); n == 0 || err != nil {
		t.Fatalf("PruneTombstones of the rest = %d, %v", n, err)
	}
	empty := readFeed(t, s, "npm", 0, 100)
	if len(empty.changes) != 0 || empty.head.Horizon <= p.head.Horizon {
		t.Fatalf("after pruning everything: %q, horizon %d (was %d)", empty.keys(), empty.head.Horizon, p.head.Horizon)
	}
	if got := exported(); got < empty.head.Horizon {
		t.Errorf("export ChangesSeq %d is below the horizon %d with no change left", got, empty.head.Horizon)
	}
}

// testReplicationTombstonePrune checks PruneTombstones (ADR 0045 section
// 4): it removes the changes of deleted keys older than the given time
// and no put, raises the repository's horizon to the highest sequence
// number it removed, leaves other repositories' horizons alone, and a
// key deleted or published again afterwards is recorded afresh.
func testReplicationTombstonePrune(t *testing.T, s Store) {
	ctx := context.Background()
	replPublish(t, s, "npm", "gone", "1.0.0", map[string]string{"latest": "1.0.0"})
	replPublish(t, s, "npm", "kept", "1.0.0", nil)
	replPublish(t, s, "other", "lib", "1.0.0", nil)
	// The in-memory store derives its changes when the feed is read.
	readFeed(t, s, "npm", 0, 100)
	if _, err := s.DeleteHostedVersion(ctx, "npm", "gone", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	before := readFeed(t, s, "npm", 0, 100)
	var tombstones int
	var highest int64
	for i, c := range before.changes {
		if !before.exists[i] {
			tombstones++
			highest = max(highest, c.Seq)
		}
	}
	if tombstones == 0 || before.existsOf(t, "hosted_version npm|gone|1.0.0") || before.head.Horizon != 0 {
		t.Fatalf("before pruning: %q %v, horizon %d", before.keys(), before.exists, before.head.Horizon)
	}
	// Nothing is old enough yet.
	if n, err := s.PruneTombstones(ctx, time.Now().Add(-time.Hour), 100); n != 0 || err != nil {
		t.Fatalf("PruneTombstones before any change = %d, %v", n, err)
	}
	if h, err := s.ReplicationHorizon(ctx, "npm"); err != nil || h != (RepoHorizon{}) {
		t.Fatalf("ReplicationHorizon before any removal = %+v, %v", h, err)
	}
	started, err := s.GCClock(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// One at a time, lowest sequence number first: the horizon follows.
	future := time.Now().Add(time.Hour)
	if n, err := s.PruneTombstones(ctx, future, 1); n != 1 || err != nil {
		t.Fatalf("PruneTombstones limit 1 = %d, %v", n, err)
	}
	if h := readFeed(t, s, "npm", 0, 100).head.Horizon; h <= 0 || (tombstones > 1 && h >= highest) {
		t.Fatalf("horizon after one of %d tombstones = %d, highest %d", tombstones, h, highest)
	}
	if n, err := s.PruneTombstones(ctx, future, 100); n != tombstones-1 || err != nil {
		t.Fatalf("PruneTombstones = %d, %v, want %d", n, err, tombstones-1)
	}
	after := readFeed(t, s, "npm", 0, 100)
	if slices.Contains(after.exists, false) || len(after.changes) != len(before.changes)-tombstones ||
		!after.existsOf(t, "hosted_version npm|kept|1.0.0") {
		t.Fatalf("after pruning: %q %v", after.keys(), after.exists)
	}
	if after.head.Horizon != highest || after.head.Head < highest {
		t.Fatalf("horizon %d head %d, want horizon %d and a head not below it", after.head.Horizon, after.head.Head, highest)
	}
	if o := readFeed(t, s, "other", 0, 100); o.head.Horizon != 0 || len(o.changes) == 0 {
		t.Fatalf("another repository: horizon %d, %q", o.head.Horizon, o.keys())
	}
	if n, err := s.PruneTombstones(ctx, future, 100); n != 0 || err != nil {
		t.Fatalf("PruneTombstones again = %d, %v", n, err)
	}
	ended, err := s.GCClock(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The horizon is readable without a feed read, per repository.
	if h, err := s.ReplicationHorizon(ctx, "npm"); err != nil || h.Horizon != highest || h.PrunedAt.Before(started.Truncate(time.Microsecond)) || h.PrunedAt.After(ended) {
		t.Fatalf("ReplicationHorizon = %+v, %v, want %d pruned between %v and %v", h, err, highest, started, ended)
	}
	if h, err := s.ReplicationHorizon(ctx, "other"); err != nil || h != (RepoHorizon{}) {
		t.Fatalf("ReplicationHorizon of an unpruned repository = %+v, %v", h, err)
	}
	// Which sessions are connected is the database's to say (other
	// tests connect theirs); the call itself must work on every store.
	if _, err := s.PreHorizonSessions(ctx); err != nil {
		t.Fatalf("PreHorizonSessions: %v", err)
	}
	// Published again the key is a put above the horizon; deleted again,
	// a new tombstone.
	replPublish(t, s, "npm", "gone", "1.0.0", nil)
	p := readFeed(t, s, "npm", highest, 100)
	if !p.existsOf(t, "hosted_version npm|gone|1.0.0") || p.seqOf("hosted_version npm|gone|1.0.0") <= highest {
		t.Fatalf("republished: %q %v", p.keys(), p.exists)
	}
	if n, err := s.PruneTombstones(ctx, future, 100); n != 0 || err != nil {
		t.Fatalf("PruneTombstones of puts = %d, %v", n, err)
	}
	if _, err := s.DeleteHostedVersion(ctx, "npm", "gone", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if p := readFeed(t, s, "npm", highest, 100); p.existsOf(t, "hosted_version npm|gone|1.0.0") {
		t.Fatalf("deleted again: %q %v", p.keys(), p.exists)
	}
	for _, tc := range []struct {
		before time.Time
		limit  int
	}{{time.Time{}, 1}, {future, 0}, {future, MaxTombstonePrune + 1}} {
		if _, err := s.PruneTombstones(ctx, tc.before, tc.limit); !errors.Is(err, ErrInvalid) {
			t.Errorf("PruneTombstones(%v, %d) = %v, want ErrInvalid", tc.before, tc.limit, err)
		}
	}
}

// testReplicationFeedPromotions checks the promotions log travels with
// the versions and manifests it names (ADR 0045 section 3 as amended): a
// promotion re-sends the version on both sides of a copy, a log row a
// bundle import wrote re-sends its version, the snapshot returns the
// rows from or to the repository with their IDs and origins, and the
// source side of a move, whose version is gone, is a delete.
func testReplicationFeedPromotions(t *testing.T, s Store) {
	ctx := context.Background()
	src := publishForPromotion(t, s, "staging", "lib", "1.0.0", "ci", t0, "lib/-/lib-1.0.0.tgz", "tarball")
	vk := "hosted_version staging|lib|1.0.0"
	before := readFeed(t, s, "staging", 0, 100).seqOf(vk)
	res, err := s.PromoteHosted(ctx, promotion(s, "staging", "prod", "lib", "1.0.0", src))
	if err != nil {
		t.Fatal(err)
	}
	copied := readFeed(t, s, "staging", 0, 100).seqOf(vk)
	if copied <= before {
		t.Errorf("a copy did not re-send its source version: %d, %d", before, copied)
	}
	if p := readFeed(t, s, "prod", 0, 100); p.seqOf("hosted_version prod|lib|1.0.0") == 0 {
		t.Errorf("the promoted version is not in the target's feed: %q", p.keys())
	}
	promotions := func(repo string, oci bool, name, version string) []Promotion {
		t.Helper()
		var out []Promotion
		err := s.ReplicationFeed(ctx, repo, 0, 100, func(_ FeedHead, cs []Change, snap FeedSnapshot) error {
			direct, err := snap.Promotions(ctx, repo, oci, name, version)
			if err != nil {
				return err
			}
			out = direct
			if pf, ok := snap.(FeedPrefetcher); ok {
				if err := pf.Prefetch(ctx, cs); err != nil {
					return err
				}
				fetched, err := snap.Promotions(ctx, repo, oci, name, version)
				if err != nil {
					return err
				}
				if fmt.Sprintf("%+v", fetched) != fmt.Sprintf("%+v", direct) {
					return fmt.Errorf("prefetched promotions %+v, looked up %+v", fetched, direct)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, repo := range []string{"staging", "prod"} {
		ps := promotions(repo, false, "lib", "1.0.0")
		if len(ps) != 1 || ps[0].ID != res.Promotion.ID || ps[0].From != "staging" || ps[0].To != "prod" || ps[0].Origin != "" ||
			ps[0].Actor != "promoter" || len(ps[0].Files) != 1 {
			t.Errorf("promotions of %s = %+v", repo, ps)
		}
	}
	if ps := promotions("staging", false, "lib", "2.0.0"); len(ps) != 0 {
		t.Errorf("promotions of another version = %+v", ps)
	}
	if ps := promotions("other", false, "lib", "1.0.0"); len(ps) != 0 {
		t.Errorf("promotions of another repository = %+v", ps)
	}

	// A row an import wrote re-sends the version it names, with its origin.
	imported := Promotion{Origin: "elsewhere/7", From: "dev", To: "staging", Name: "lib", Version: "1.0.0",
		Files: []PromotedFile{{Path: src[0].Path, Digest: src[0].Digest, Size: src[0].Size}}, Actor: "import", Time: t0}
	if ok, err := s.ImportPromotion(ctx, imported); err != nil || !ok {
		t.Fatalf("ImportPromotion = %t, %v", ok, err)
	}
	if after := readFeed(t, s, "staging", 0, 100).seqOf(vk); after <= copied {
		t.Errorf("an imported log row did not re-send its version: %d, %d", copied, after)
	}
	if ps := promotions("staging", false, "lib", "1.0.0"); len(ps) != 2 || ps[0].ID >= ps[1].ID || ps[1].Origin != "elsewhere/7" {
		t.Errorf("promotions after the import = %+v", ps)
	}
	if ps := promotions("prod", false, "lib", "1.0.0"); len(ps) != 1 {
		t.Errorf("the imported row reached a repository it does not name: %+v", ps)
	}

	// A move: the source's version is a delete, the target's a put.
	moved := publishForPromotion(t, s, "staging", "gone", "1.0.0", "ci", t0, "gone/-/gone-1.0.0.tgz", "moved tarball")
	if p := readFeed(t, s, "staging", 0, 100); !p.existsOf(t, "hosted_version staging|gone|1.0.0") {
		t.Fatal("the version to move is not in its source's feed")
	}
	mv := promotion(s, "staging", "prod", "gone", "1.0.0", moved)
	mv.Move = true
	if _, err := s.PromoteHosted(ctx, mv); err != nil {
		t.Fatal(err)
	}
	if p := readFeed(t, s, "staging", 0, 100); p.existsOf(t, "hosted_version staging|gone|1.0.0") {
		t.Error("the moved version still exists in its source's feed")
	}
	if ps := promotions("prod", false, "gone", "1.0.0"); len(ps) != 1 || !ps[0].Move {
		t.Errorf("promotions of the moved version = %+v", ps)
	}

	// OCI: the row travels with every manifest it lists, in both
	// repositories.
	img := pushOCIImageNamed(t, s, "app", "promoted")
	mk := "oci_manifest staging|app|" + img.platform.Digest.String()
	beforeM := readFeed(t, s, "staging", 0, 100).seqOf(mk)
	if _, err := s.PromoteOCI(ctx, img.promotion(t, s)); err != nil {
		t.Fatal(err)
	}
	if after := readFeed(t, s, "staging", 0, 100).seqOf(mk); after <= beforeM {
		t.Errorf("an image promotion did not re-send its source manifest: %d, %d", beforeM, after)
	}
	for _, repo := range []string{"staging", "prod"} {
		for _, m := range []OCIManifest{img.index, img.platform} {
			if ps := promotions(repo, true, "app", m.Digest.String()); len(ps) != 1 || ps[0].Version != "1.0" || ps[0].To != "prod" {
				t.Errorf("promotions of %s manifest %s = %+v", repo, m.Digest, ps)
			}
		}
	}
	if ps := promotions("staging", true, "app", img.cfg.String()); len(ps) != 0 {
		t.Errorf("a blob of the image has promotions: %+v", ps)
	}
}

// testReplicationAccessReport checks what a target reports to its source
// and what the source records of it (ADR 0045 section 5 as amended):
// downloads in time order from a cursor, never the import's own mark; a
// reported-up-to time that only moves forward and survives the state's
// writes; and touches written only for units the repository holds.
func testReplicationAccessReport(t *testing.T, s Store) {
	ctx := context.Background()
	if at, err := s.ReplicationAccessReported(ctx, "mirror"); err != nil || !at.IsZero() {
		t.Fatalf("reported without state = %s, %v", at, err)
	}
	if err := s.SetReplicationAccessReported(ctx, "mirror", t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("set without state = %v", err)
	}
	st := ReplicationState{Repo: "mirror", SourceURL: "https://src.example", SourceRepo: "npm", SourceInstallID: "inst", UpdatedAt: t0}
	if err := s.PutReplicationState(ctx, st); err != nil {
		t.Fatal(err)
	}
	if at, err := s.ReplicationAccessReported(ctx, "mirror"); err != nil || !at.IsZero() {
		t.Fatalf("reported at first = %s, %v", at, err)
	}
	for _, at := range []time.Time{t0.Add(2 * time.Hour), t0.Add(time.Hour)} {
		if err := s.SetReplicationAccessReported(ctx, "mirror", at); err != nil {
			t.Fatal(err)
		}
	}
	st.Cursor = 3
	if err := s.PutReplicationState(ctx, st); err != nil {
		t.Fatal(err)
	}
	if err := s.PutReplicationProgress(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	if at, err := s.ReplicationAccessReported(ctx, "mirror"); err != nil || !at.Equal(us(t0.Add(2*time.Hour))) {
		t.Fatalf("reported = %s, %v; want the later time, kept by the state's writes", at, err)
	}
	if err := s.SetReplicationAccessReported(ctx, "mirror", time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("set to no time = %v", err)
	}

	// The target's rows: two downloads, one unit only imported, one
	// imported and downloaded since, one of another repository.
	if err := s.MarkImported(ctx, []AccessTouch{{Repo: "mirror", Name: "imported", Version: "1.0.0", At: t0},
		{Repo: "mirror", Name: "used", Version: "1.0.0", At: t0}}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TouchAccess(ctx, []AccessTouch{
		{Repo: "mirror", Name: "b", Version: "1.0.0", At: t0.Add(time.Hour)},
		{Repo: "mirror", Name: "a", Version: "1.0.0", At: t0.Add(time.Hour)},
		{Repo: "mirror", Name: "used", Version: "1.0.0", At: t0.Add(3 * time.Hour)},
		{Repo: "other", Name: "x", Version: "1.0.0", At: t0.Add(time.Hour)},
	}, 0); err != nil {
		t.Fatal(err)
	}
	names := func(ts []AccessTouch) string {
		var out []string
		for _, a := range ts {
			if a.Repo != "mirror" {
				t.Errorf("touch of %q", a.Repo)
			}
			out = append(out, a.Name)
		}
		return strings.Join(out, " ")
	}
	all, err := s.ReplicationAccess(ctx, "mirror", AccessTouch{}, 10)
	if err != nil || names(all) != "a b used" || !all[2].At.Equal(us(t0.Add(3*time.Hour))) {
		t.Fatalf("access = %+v, %v", all, err)
	}
	if page, err := s.ReplicationAccess(ctx, "mirror", AccessTouch{}, 1); err != nil || names(page) != "a" {
		t.Fatalf("first page = %+v, %v", page, err)
	}
	if rest, err := s.ReplicationAccess(ctx, "mirror", all[0], 10); err != nil || names(rest) != "b used" {
		t.Fatalf("after the first = %+v, %v", rest, err)
	}
	if rest, err := s.ReplicationAccess(ctx, "mirror", AccessTouch{At: t0.Add(time.Hour)}, 10); err != nil || names(rest) != "a b used" {
		t.Fatalf("from a time alone = %+v, %v", rest, err)
	}
	if rest, err := s.ReplicationAccess(ctx, "mirror", all[2], 10); err != nil || len(rest) != 0 {
		t.Fatalf("after the last = %+v, %v", rest, err)
	}
	for _, limit := range []int{0, MaxAccessReport + 1} {
		if _, err := s.ReplicationAccess(ctx, "mirror", AccessTouch{}, limit); !errors.Is(err, ErrInvalid) {
			t.Errorf("limit %d = %v", limit, err)
		}
	}

	// The source's side: only what the repository holds is touched.
	replPublish(t, s, "npm", "lib", "1.0.0", nil)
	img := ociManifest("app", "accessed")
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	at := t0.Add(5 * time.Hour)
	n, err := s.TouchHeldAccess(ctx, "npm", []AccessTouch{
		{Repo: "npm", Name: "lib", Version: "1.0.0", At: at},
		{Repo: "npm", Name: "lib", Version: "9.9.9", At: at},
		{Repo: "npm", Name: "ghost", Version: "1.0.0", At: at},
		{Repo: "oci", Name: "app", Version: img.Digest.String(), At: at},
	}, time.Hour)
	if err != nil || n != 1 {
		t.Fatalf("TouchHeldAccess = %d, %v", n, err)
	}
	if got, err := s.GetAccess(ctx, "npm", "lib", "1.0.0"); err != nil || !got.Equal(us(at)) {
		t.Errorf("access of the held version = %s, %v", got, err)
	}
	for _, v := range [][2]string{{"lib", "9.9.9"}, {"ghost", "1.0.0"}} {
		if _, err := s.GetAccess(ctx, "npm", v[0], v[1]); !errors.Is(err, ErrNotFound) {
			t.Errorf("access of %v, which the repository does not hold = %v", v, err)
		}
	}
	if _, err := s.GetAccess(ctx, "oci", "app", img.Digest.String()); !errors.Is(err, ErrNotFound) {
		t.Errorf("a touch of another repository was written: %v", err)
	}
	if n, err := s.TouchHeldAccess(ctx, "oci", []AccessTouch{{Repo: "oci", Name: "app", Version: img.Digest.String(), At: at},
		{Repo: "oci", Name: "app", Version: "latest", At: at}}, time.Hour); err != nil || n != 1 {
		t.Fatalf("TouchHeldAccess of a manifest = %d, %v", n, err)
	}
	// Within the resolution, and older, nothing is written.
	if n, err := s.TouchHeldAccess(ctx, "npm", []AccessTouch{{Repo: "npm", Name: "lib", Version: "1.0.0", At: at.Add(time.Minute)}},
		time.Hour); err != nil || n != 0 {
		t.Errorf("a touch within the resolution wrote %d rows, %v", n, err)
	}
}

// testReplicationPruneResume checks PruneTombstonesAfter and the shared
// schedule (ADR 0045, amendment "pruning without a rescan"): a run
// carries on from the position it reached and never reads below it, stops
// before a change that is too young, reports a limit that cut it short,
// and the schedule is stored once for all replicas.
func testReplicationPruneResume(t *testing.T, s Store) {
	ctx := context.Background()
	if sc, err := s.PruneSchedule(ctx); err != nil || sc != (PruneSchedule{}) {
		t.Fatalf("PruneSchedule before any run = %+v, %v", sc, err)
	}
	want := PruneSchedule{NextRun: time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond), Scanned: 42}
	if err := s.SetPruneSchedule(ctx, want); err != nil {
		t.Fatal(err)
	}
	want.NextRun = want.NextRun.Add(time.Minute)
	if err := s.SetPruneSchedule(ctx, want); err != nil {
		t.Fatal(err)
	}
	if sc, err := s.PruneSchedule(ctx); err != nil || !sc.NextRun.Equal(want.NextRun) || sc.Scanned != 42 {
		t.Fatalf("PruneSchedule = %+v, %v, want %+v", sc, err, want)
	}
	if err := s.SetPruneSchedule(ctx, PruneSchedule{Scanned: -1}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("SetPruneSchedule with a negative position = %v", err)
	}

	for _, n := range []string{"a", "b", "c"} {
		replPublish(t, s, "npm", n, "1.0.0", nil)
	}
	readFeed(t, s, "npm", 0, 100)
	for _, n := range []string{"a", "b"} {
		if _, err := s.DeleteHostedVersion(ctx, "npm", n, "1.0.0"); err != nil {
			t.Fatal(err)
		}
	}
	feed := readFeed(t, s, "npm", 0, 100)
	var tombs []int64
	for i, c := range feed.changes {
		if !feed.exists[i] {
			tombs = append(tombs, c.Seq)
		}
	}
	slices.Sort(tombs)
	if len(tombs) < 2 {
		t.Fatalf("tombstones %v in %q", tombs, feed.keys())
	}
	future := time.Now().Add(time.Hour)

	// Too young: nothing is examined, the position stays.
	if st, err := s.PruneTombstonesAfter(ctx, time.Now().Add(-time.Hour), 0, 100); err != nil || st != (TombstonePrune{Done: true}) {
		t.Fatalf("PruneTombstonesAfter of young changes = %+v, %v", st, err)
	}
	// Nothing at or below the position is read again.
	if st, err := s.PruneTombstonesAfter(ctx, future, tombs[len(tombs)-1], 100); err != nil || st.Pruned != 0 || !st.Done || st.Next < tombs[len(tombs)-1] {
		t.Fatalf("PruneTombstonesAfter above every tombstone = %+v, %v", st, err)
	}
	// A limit cuts a batch short: not done, and the next batch carries on.
	st, err := s.PruneTombstonesAfter(ctx, future, 0, 1)
	if err != nil || st.Pruned != 1 || st.Done || st.Next < tombs[0] || st.Next >= tombs[len(tombs)-1] {
		t.Fatalf("PruneTombstonesAfter limit 1 = %+v, %v, tombstones %v", st, err, tombs)
	}
	rest, err := s.PruneTombstonesAfter(ctx, future, st.Next, 1)
	if err != nil || rest.Pruned != len(tombs)-1 || !rest.Done && len(tombs) == 2 {
		t.Fatalf("PruneTombstonesAfter carrying on = %+v, %v", rest, err)
	}
	// A key deleted after the position was reached is above it.
	if _, err := s.DeleteHostedVersion(ctx, "npm", "c", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	readFeed(t, s, "npm", 0, 100)
	if st, err := s.PruneTombstonesAfter(ctx, future, rest.Next, 100); err != nil || st.Pruned == 0 || !st.Done {
		t.Fatalf("PruneTombstonesAfter of a later delete = %+v, %v", st, err)
	}
	if _, err := s.PruneTombstonesAfter(ctx, future, -1, 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("PruneTombstonesAfter from a negative position = %v", err)
	}
}

// testReplicationHeads checks the feed positions a source tells its
// targets of (ADR 0143): nothing while the feed is off, each repository's
// highest sequence number with its time once it is on, as the feed reports
// its head, and never below a pruned repository's horizon.
func testReplicationHeads(t *testing.T, s Store) {
	ctx := context.Background()
	replPublish(t, s, "npm", "early", "1.0.0", nil)
	heads, err := s.ReplicationHeads(ctx, []string{"npm", "empty"})
	if err != nil || len(heads) != 2 || heads["npm"] != (RepoHead{}) || heads["empty"] != (RepoHead{}) {
		t.Fatalf("heads before enabling = %+v, %v", heads, err)
	}
	if ok, err := s.EnableReplicationSource(ctx); err != nil || !ok {
		t.Fatalf("EnableReplicationSource = %t, %v", ok, err)
	}
	replPublish(t, s, "npm", "late", "1.0.0", nil)
	replPublish(t, s, "other", "x", "1.0.0", nil)
	heads, err = s.ReplicationHeads(ctx, []string{"npm", "other", "empty"})
	if err != nil {
		t.Fatal(err)
	}
	for _, repo := range []string{"npm", "other"} {
		p := readFeed(t, s, repo, 0, 100)
		if h := heads[repo]; h.Head != p.head.Head || h.Head == 0 || h.ChangedAt.IsZero() {
			t.Errorf("head of %s = %+v, the feed's is %d", repo, h, p.head.Head)
		}
	}
	if heads["npm"].Head == heads["other"].Head || heads["empty"] != (RepoHead{}) {
		t.Errorf("heads = %+v", heads)
	}
	if none, err := s.ReplicationHeads(ctx, nil); err != nil || len(none) != 0 {
		t.Errorf("heads of no repository = %+v, %v", none, err)
	}
	if _, err := s.ReplicationHeads(ctx, []string{""}); !errors.Is(err, ErrInvalid) {
		t.Errorf("heads of a nameless repository = %v", err)
	}
	if _, err := s.ReplicationHeads(ctx, make([]string, MaxReplicationHeads+1)); !errors.Is(err, ErrInvalid) {
		t.Errorf("heads of too many repositories = %v", err)
	}
}

// testReplicationLag checks the source head and the time a target last
// caught up are kept with its state, by both writes, and what Lag makes
// of them.
func testReplicationLag(t *testing.T, s Store) {
	ctx := context.Background()
	st := ReplicationState{Repo: "mirror", SourceURL: "https://src.example", SourceRepo: "npm", SourceInstallID: "inst",
		Cursor: 40, SourceHead: 50, UpdatedAt: t0}
	if err := s.PutReplicationState(ctx, st); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetReplicationState(ctx, "mirror")
	if err != nil || got.SourceHead != 50 || !got.CaughtUpAt.IsZero() {
		t.Fatalf("state = %+v, %v", got, err)
	}
	if since, behind, known := got.Lag(t0.Add(time.Hour)); known || behind != 10 || since != 0 {
		t.Errorf("lag of a target that never caught up = %s, %d, %t", since, behind, known)
	}
	st.Cursor, st.CaughtUpAt = 50, t0.Add(time.Minute)
	if err := s.PutReplicationProgress(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetReplicationState(ctx, "mirror")
	if err != nil || got.SourceHead != 50 || !got.CaughtUpAt.Equal(us(t0.Add(time.Minute))) {
		t.Fatalf("progress = %+v, %v", got, err)
	}
	if since, behind, known := got.Lag(us(t0.Add(3 * time.Minute))); !known || behind != 0 || since != 2*time.Minute {
		t.Errorf("lag = %s, %d, %t", since, behind, known)
	}
	// A clock that went back does not make the lag negative, nor a
	// cursor past a stale head the distance.
	got.Cursor = 60
	if since, behind, _ := got.Lag(t0); since != 0 || behind != 0 {
		t.Errorf("lag = %s, %d", since, behind)
	}
	for _, bad := range []ReplicationState{
		{Repo: "m", SourceURL: "u", SourceRepo: "r", SourceInstallID: "i", SourceHead: -1, UpdatedAt: t0},
		{Repo: "m", SourceURL: "u", SourceRepo: "r", SourceHead: 1, UpdatedAt: t0},
		{Repo: "m", SourceURL: "u", SourceRepo: "r", CaughtUpAt: t0, UpdatedAt: t0},
	} {
		if err := s.PutReplicationState(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("PutReplicationState(%+v) = %v, want ErrInvalid", bad, err)
		}
	}
}
