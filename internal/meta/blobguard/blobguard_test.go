package blobguard

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// fakeTx is a pgx.Tx that records the statements of a batch, in order, and answers the guard's
// proof query from proofs, keyed by the digest's first byte. Methods the
// guard never calls are left to the nil embedded interface (they panic).
type fakeTx struct {
	pgx.Tx
	stmts []string
	// proofs answers the proof: [deleting, ok].
	proofs map[byte][2]bool
	// failExec fails the Exec whose statement contains it.
	failExec string
	// failScan fails the proof's Scan.
	failScan bool
	// failClose is what closing the batch returns.
	failClose error
	// open is the last batch sent.
	open *fakeResults
}

func (f *fakeTx) Conn() *pgx.Conn { return nil }

func (f *fakeTx) Commit(context.Context) error   { return nil }
func (f *fakeTx) Rollback(context.Context) error { return nil }

func (f *fakeTx) SendBatch(_ context.Context, b *pgx.Batch) pgx.BatchResults {
	for _, q := range b.QueuedQueries {
		f.stmts = append(f.stmts, q.SQL)
	}
	f.open = &fakeResults{tx: f, queue: b.QueuedQueries}
	return f.open
}

// fakeResults answers a batch's statements one by one.
type fakeResults struct {
	pgx.BatchResults
	tx     *fakeTx
	queue  []*pgx.QueuedQuery
	closed bool
}

func (r *fakeResults) next() *pgx.QueuedQuery {
	q := r.queue[0]
	r.queue = r.queue[1:]
	return q
}

func (r *fakeResults) Exec() (pgconn.CommandTag, error) {
	if q := r.next(); r.tx.failExec != "" && strings.Contains(q.SQL, r.tx.failExec) {
		return pgconn.CommandTag{}, errors.New("exec failed")
	}
	return pgconn.NewCommandTag("OK"), nil
}

func (r *fakeResults) QueryRow() pgx.Row {
	d := r.next().Arguments[0].([]byte)
	return fakeRow{p: r.tx.proofs[d[0]], fail: r.tx.failScan}
}

func (r *fakeResults) Close() error {
	r.closed = true
	return r.tx.failClose
}

type fakeRow struct {
	p    [2]bool
	fail bool
}

func (r fakeRow) Scan(dest ...any) error {
	if r.fail {
		return errors.New("scan failed")
	}
	*dest[0].(*bool), *dest[1].(*bool) = r.p[0], r.p[1]
	return nil
}

func dg(b byte) blob.Digest { return blob.Digest{b, 1} }

var spec = Spec{LockKey: func(d blob.Digest) int64 { return int64(d[0]) }, RefExists: "(EXISTS (SELECT 1))"}

func present(bs ...byte) map[byte][2]bool {
	m := map[byte][2]bool{}
	for _, b := range bs {
		m[b] = [2]bool{false, true}
	}
	return m
}

func TestTokenBoundToTx(t *testing.T) {
	ctx := context.Background()
	ftx, fother := &fakeTx{proofs: present(1)}, &fakeTx{}
	tx, other := Track(ftx), Track(fother)
	tok, err := Guard(ctx, tx, spec, []Ref{{Digest: dg(1), Pin: 7}})
	if err != nil {
		t.Fatal(err)
	}
	if err := tok.Check(tx, dg(1)); err != nil {
		t.Fatalf("own tx: %v", err)
	}
	if err := tok.Check(other, dg(1)); !errors.Is(err, ErrToken) {
		t.Fatalf("other tx: %v", err)
	}
	var none *Token
	if err := none.Check(tx, dg(1)); !errors.Is(err, ErrToken) {
		t.Fatalf("nil token: %v", err)
	}
	if err := (&Token{}).Check(tx); !errors.Is(err, ErrToken) {
		t.Fatalf("zero token: %v", err)
	}
	// A token without refs covers nothing and sends nothing.
	empty, err := Guard(ctx, other, spec, nil)
	if err != nil || len(fother.stmts) != 0 {
		t.Fatalf("empty guard = %v, %q", err, fother.stmts)
	}
	if err := empty.Check(other); err != nil {
		t.Fatalf("empty token, no digests: %v", err)
	}
	if err := empty.Check(other, dg(1)); !errors.Is(err, ErrUnpinned) {
		t.Fatalf("empty token, a digest: %v", err)
	}
	// A token of an untracked transaction is refused: whether it has
	// ended cannot be known.
	raw := &fakeTx{proofs: present(1)}
	untracked, err := Guard(ctx, raw, spec, []Ref{{Digest: dg(1), Pin: 7}})
	if err != nil {
		t.Fatal(err)
	}
	if err := untracked.Check(raw, dg(1)); !errors.Is(err, ErrToken) || !strings.Contains(err.Error(), "Track") {
		t.Fatalf("untracked tx: %v", err)
	}
}

// TestTokenEndedByTrackedTx checks the token observes its tracked
// transaction's end itself, on commit and on rollback, without reading the
// connection (which may be back in the pool and in another transaction).
func TestTokenEndedByTrackedTx(t *testing.T) {
	ctx := context.Background()
	for _, end := range []string{"commit", "rollback"} {
		tx := Track(&fakeTx{proofs: present(1)})
		tok, err := Guard(ctx, tx, spec, []Ref{{Digest: dg(1), Pin: 7}})
		if err != nil {
			t.Fatal(err)
		}
		if err := tok.Check(tx, dg(1)); err != nil {
			t.Fatalf("open: %v", err)
		}
		if end == "commit" {
			_ = tx.Commit(ctx)
		} else {
			_ = tx.Rollback(ctx)
		}
		if !tx.Ended() {
			t.Fatalf("%s did not end the transaction", end)
		}
		if err := tok.Check(tx, dg(1)); !errors.Is(err, ErrToken) || !strings.Contains(err.Error(), "ended") {
			t.Errorf("after %s: %v", end, err)
		}
	}
}

func TestTokenRejectsUncoveredDigest(t *testing.T) {
	tx := Track(&fakeTx{proofs: present(1, 2)})
	tok, err := Guard(context.Background(), tx, spec, []Ref{{Digest: dg(1), Pin: 1}, {Digest: dg(2)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := tok.Check(tx, dg(1), dg(2)); err != nil {
		t.Fatalf("covered: %v", err)
	}
	if err := tok.Check(tx, dg(1), dg(3)); !errors.Is(err, ErrUnpinned) || !strings.Contains(err.Error(), dg(3).String()) {
		t.Fatalf("uncovered: %v", err)
	}
}

// TestGuardStatementOrder checks TX-1 for the guard: every lock, sorted,
// before any read, then per digest the proof and the candidate drop, then
// the trigger's setting with every digest.
func TestGuardStatementOrder(t *testing.T) {
	tx := &fakeTx{proofs: present(1, 2)}
	refs := []Ref{{Digest: dg(2)}, {Digest: dg(1)}, {Digest: dg(2), Pin: 9}, {Digest: dg(1)}}
	if _, err := Guard(context.Background(), tx, spec, refs); err != nil {
		t.Fatal(err)
	}
	want := []string{"pg_advisory_xact_lock_shared", "pg_advisory_xact_lock_shared",
		"(EXISTS (SELECT 1))", "DELETE FROM gc_candidates", "gc_pins", "DELETE FROM gc_candidates", "set_config"}
	if len(tx.stmts) != len(want) {
		t.Fatalf("statements = %q", tx.stmts)
	}
	for i, w := range want {
		if !strings.Contains(tx.stmts[i], w) {
			t.Errorf("statement %d = %q, want %q", i, tx.stmts[i], w)
		}
	}
	// dg(1) sorts first and has no pin, so its proof is the existing
	// reference (spec.RefExists); dg(2) kept its pinned ref (gc_pins).
}

func TestNormalizePrefersPin(t *testing.T) {
	got := normalize([]Ref{{Digest: dg(2)}, {Digest: dg(1), Pin: 0}, {Digest: dg(2), Pin: 5}, {Digest: dg(1), Pin: 3}})
	if len(got) != 2 || got[0] != (Ref{dg(1), 3}) || got[1] != (Ref{dg(2), 5}) {
		t.Fatalf("normalize = %v", got)
	}
}

func TestGuardRefusals(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		tx   *fakeTx
		refs []Ref
		want error
		text string
	}{
		{"zero digest", &fakeTx{}, []Ref{{}}, ErrUnpinned, "zero digest"},
		{"deleting", &fakeTx{proofs: map[byte][2]bool{1: {true, true}}}, []Ref{{Digest: dg(1), Pin: 1}}, ErrUnpinned, "being deleted"},
		{"foreign or expired pin", &fakeTx{proofs: map[byte][2]bool{1: {false, false}}}, []Ref{{Digest: dg(1), Pin: 4}}, ErrUnpinned, "pin 4"},
		{"no reference", &fakeTx{proofs: map[byte][2]bool{1: {false, false}}}, []Ref{{Digest: dg(1)}}, ErrUnpinned, "nothing references"},
		{"lock fails", &fakeTx{failExec: "pg_advisory_xact_lock_shared"}, []Ref{{Digest: dg(1)}}, nil, "lock"},
		{"proof fails", &fakeTx{failScan: true}, []Ref{{Digest: dg(1)}}, nil, "scan failed"},
		{"candidate drop fails", &fakeTx{proofs: present(1), failExec: "DELETE FROM gc_candidates"}, []Ref{{Digest: dg(1)}}, nil, "candidate"},
		{"setting fails", &fakeTx{proofs: present(1), failExec: "set_config"}, []Ref{{Digest: dg(1)}}, nil, "setting"},
		{"batch fails to close", &fakeTx{proofs: present(1), failClose: errors.New("close failed")}, []Ref{{Digest: dg(1)}}, nil, "close failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tok, err := Guard(ctx, tc.tx, spec, tc.refs)
			if err == nil || tok != nil || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("Guard = %v, %v", tok, err)
			}
			if tc.tx.open != nil && !tc.tx.open.closed {
				t.Fatal("Guard left its batch open: the transaction cannot be rolled back")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if tc.want == nil && errors.Is(err, ErrUnpinned) {
				t.Fatalf("a database failure is not ErrUnpinned: %v", err)
			}
		})
	}
}
