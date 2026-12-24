package meta

import (
	"context"
	"testing"
	"time"
)

// TestPostgresPromoteOCIWaitsForPush holds the lock a push of the image
// holds on its claim in the target (claimOCIName) and checks PromoteOCI
// waits for it: the check of what was judged runs only once every push in
// flight has committed, so it sees what they wrote, and the pushes that
// come later wait for the promotion.
func TestPostgresPromoteOCIWaitsForPush(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	img := pushOCIImage(t, s, "waits")
	// The image exists in prod, so its claim does.
	ociLink(t, s, "prod", img.name, "a layer of prod")
	tx, err := pg.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var one int
	if err := tx.QueryRow(ctx, `SELECT 1 FROM hosted_names WHERE repo = 'prod' AND name = $1 FOR SHARE`, img.name).Scan(&one); err != nil {
		t.Fatal(err)
	}
	p := img.promotion(t, s)
	p.Judged = OCITargetState{Referrers: []OCITargetList{{Of: img.index.Digest, Limit: 10}}}
	done := make(chan error, 1)
	go func() {
		_, err := s.PromoteOCI(ctx, p)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("PromoteOCI did not wait for a push of the image in flight: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("promote after the push committed = %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("PromoteOCI still waits after the push committed")
	}
}
