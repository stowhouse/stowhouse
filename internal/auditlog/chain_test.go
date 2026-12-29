package auditlog

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// chainTamper changes the stored log behind the store's back, as somebody
// with access to the database could.
type chainTamper interface {
	// changeRow changes what the audit row id says.
	changeRow(id int64)
	// deleteRow deletes the audit row id, and its link too when asked.
	deleteRow(id int64, link bool)
	// swapRows makes the rows a and b trade their places in the chain.
	swapRows(a, b int64)
	// cut deletes the links after seq with their rows, and the checkpoints
	// after it when asked.
	cut(seq int64, checkpoints bool)
	// rewind sets the recorded head.
	rewind(seq int64, hash string)
	// relink stores another hash for the link seq.
	relink(seq int64, hash string)
}

type chainPG struct {
	t    *testing.T
	conn *pgx.Conn
}

func (c chainPG) exec(sql string, args ...any) {
	c.t.Helper()
	if _, err := c.conn.Exec(context.Background(), sql, args...); err != nil {
		c.t.Fatal(err)
	}
}

func (c chainPG) changeRow(id int64) {
	c.exec(`UPDATE audit_log SET principal = 'somebody-else' WHERE id = $1`, id)
}

func (c chainPG) deleteRow(id int64, link bool) {
	c.exec(`DELETE FROM audit_log WHERE id = $1`, id)
	if link {
		c.exec(`DELETE FROM audit_chain WHERE audit_id = $1`, id)
	}
}

func (c chainPG) swapRows(a, b int64) {
	c.exec(`UPDATE audit_chain SET audit_id = -audit_id WHERE audit_id IN ($1, $2)`, a, b)
	c.exec(`UPDATE audit_chain SET audit_id = CASE audit_id WHEN -$1::bigint THEN $2::bigint ELSE $1::bigint END WHERE audit_id < 0`, a, b)
}

func (c chainPG) cut(seq int64, checkpoints bool) {
	c.exec(`DELETE FROM audit_log WHERE id IN (SELECT audit_id FROM audit_chain WHERE seq > $1)`, seq)
	c.exec(`DELETE FROM audit_chain WHERE seq > $1`, seq)
	if checkpoints {
		c.exec(`DELETE FROM audit_chain_checkpoints WHERE seq > $1`, seq)
	}
}

func (c chainPG) rewind(seq int64, hash string) {
	c.exec(`UPDATE audit_chain_state SET head_seq = $1, head_hash = decode($2, 'hex')`, seq, hash)
}

func (c chainPG) relink(seq int64, hash string) {
	c.exec(`UPDATE audit_chain SET hash = decode($2, 'hex') WHERE seq = $1`, seq, hash)
}

type chainMem struct{ s *testutil.Store }

func (c chainMem) changeRow(id int64) {
	c.s.EditAudit(func(es []meta.AuditEvent) []meta.AuditEvent {
		for i := range es {
			if es[i].ID == id {
				es[i].Principal = "somebody-else"
			}
		}
		return es
	})
}

func (c chainMem) deleteRow(id int64, link bool) {
	c.s.EditAudit(func(es []meta.AuditEvent) []meta.AuditEvent {
		return slices.DeleteFunc(es, func(e meta.AuditEvent) bool { return e.ID == id })
	})
	if link {
		c.s.EditAuditChain(func(ls []meta.AuditChainEntry, cps []meta.AuditCheckpoint) ([]meta.AuditChainEntry, []meta.AuditCheckpoint) {
			return slices.DeleteFunc(ls, func(l meta.AuditChainEntry) bool { return l.AuditID == id }), cps
		})
	}
}

func (c chainMem) swapRows(a, b int64) {
	c.s.EditAuditChain(func(ls []meta.AuditChainEntry, cps []meta.AuditCheckpoint) ([]meta.AuditChainEntry, []meta.AuditCheckpoint) {
		for i := range ls {
			switch ls[i].AuditID {
			case a:
				ls[i].AuditID = b
			case b:
				ls[i].AuditID = a
			}
		}
		return ls, cps
	})
}

func (c chainMem) cut(seq int64, checkpoints bool) {
	gone := map[int64]bool{}
	c.s.EditAuditChain(func(ls []meta.AuditChainEntry, cps []meta.AuditCheckpoint) ([]meta.AuditChainEntry, []meta.AuditCheckpoint) {
		for _, l := range ls {
			gone[l.AuditID] = l.Seq > seq
		}
		if checkpoints {
			cps = slices.DeleteFunc(cps, func(cp meta.AuditCheckpoint) bool { return cp.Seq > seq })
		}
		return slices.DeleteFunc(ls, func(l meta.AuditChainEntry) bool { return l.Seq > seq }), cps
	})
	c.s.EditAudit(func(es []meta.AuditEvent) []meta.AuditEvent {
		return slices.DeleteFunc(es, func(e meta.AuditEvent) bool { return gone[e.ID] })
	})
}

func (c chainMem) rewind(seq int64, hash string) { c.s.RewindAuditChain(seq, hash) }

func (c chainMem) relink(seq int64, hash string) {
	c.s.EditAuditChain(func(ls []meta.AuditChainEntry, cps []meta.AuditCheckpoint) ([]meta.AuditChainEntry, []meta.AuditCheckpoint) {
		for i := range ls {
			if ls[i].Seq == seq {
				ls[i].Hash = hash
			}
		}
		return ls, cps
	})
}

// chainStore is a store of one of the two kinds with a chain to break.
type chainStore struct {
	meta.AuditChain
	tamper chainTamper
}

// chainOpenPostgres returns a Postgres store in a schema of the test's own,
// and a connection to that schema.
func chainOpenPostgres(t *testing.T) (*meta.Postgres, chainPG) {
	t.Helper()
	dsn := os.Getenv("STOWHOUSE_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("STOWHOUSE_TEST_POSTGRES_DSN is unset")
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "auditchain_" + hex.EncodeToString(b)
	ctx := context.Background()
	s, err := meta.OpenPostgres(ctx, dsn, config.PostgresMetadata{Schema: schema, MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = s.Close()
		if _, err := conn.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		_ = conn.Close(ctx)
	})
	if _, err := conn.Exec(ctx, "SET search_path TO "+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	return s, chainPG{t, conn}
}

// chainStores runs f on a memory store and, when one is configured, on
// Postgres.
func chainStores(t *testing.T, f func(t *testing.T, s chainStore)) {
	t.Run("memory", func(t *testing.T) {
		s := testutil.NewStore()
		f(t, chainStore{s, chainMem{s}})
	})
	t.Run("postgres", func(t *testing.T) {
		s, pg := chainOpenPostgres(t)
		f(t, chainStore{s, pg})
	})
}

func chainKey(t *testing.T) (ed25519.PrivateKey, []ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, []ed25519.PublicKey{pub}
}

func chainSealer(t *testing.T, s meta.AuditChain, key ed25519.PrivateKey, batch int) *Sealer {
	t.Helper()
	sl, err := NewSealer(SealerOptions{Store: s, Signer: key, Interval: time.Hour, Batch: batch, Settle: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetAuditChainActive(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	return sl
}

func chainSeal(t *testing.T, sl *Sealer) int {
	t.Helper()
	n, err := sl.SealOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// chainBuild writes 15 events and chains them, with a checkpoint at the
// links 10 and 15.
func chainBuild(t *testing.T, s meta.AuditChain) (keys []ed25519.PublicKey, ids []int64) {
	t.Helper()
	key, keys := chainKey(t)
	sl := chainSealer(t, s, key, 3)
	ids = appendN(t, s, 10)
	if n := chainSeal(t, sl); n != 10 { // The first run also signs: there is no checkpoint yet.
		t.Fatalf("sealed %d rows, want 10", n)
	}
	ids = append(ids, appendN(t, s, 5)...)
	if n := chainSeal(t, sl); n != 5 {
		t.Fatalf("sealed %d rows, want 5", n)
	}
	if cp, err := sl.Checkpoint(context.Background()); err != nil || cp.Seq != 15 {
		t.Fatalf("checkpoint = %+v, %v", cp, err)
	}
	return keys, ids
}

func chainVerify(t *testing.T, o VerifyOptions) Report {
	t.Helper()
	o.Batch = 4
	rep, err := Verify(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestChainVerifies(t *testing.T) {
	chainStores(t, func(t *testing.T, s chainStore) {
		keys, _ := chainBuild(t, s)
		rep := chainVerify(t, VerifyOptions{Store: s, Keys: keys})
		if !rep.OK || rep.Break != nil || rep.Verified != 15 || rep.Checkpoints != 2 || rep.HeadSeq != 15 || rep.Waiting != 0 || rep.Unchained != 0 || len(rep.Warnings) != 0 {
			t.Fatalf("report = %+v (break %+v)", rep, rep.Break)
		}
		// A row written since waits, and does not break anything.
		appendN(t, s, 2)
		if rep := chainVerify(t, VerifyOptions{Store: s, Keys: keys}); !rep.OK || rep.Waiting != 2 {
			t.Errorf("with two rows waiting: %+v", rep)
		}
		// The hash is what the documentation says: SHA-256 of the previous
		// hash's bytes and the row as JSON.
		es, err := s.AuditChainEntries(context.Background(), 0, 2)
		if err != nil || len(es) != 2 {
			t.Fatal(err)
		}
		first, err := meta.AuditChainHash(meta.AuditChainGenesis, 1, *es[0].Event)
		if err != nil || first != es[0].Hash {
			t.Errorf("the first link's hash = %s, want %s (%v)", es[0].Hash, first, err)
		}
		// Somebody without the key cannot be believed.
		_, other := chainKey(t)
		if rep := chainVerify(t, VerifyOptions{Store: s, Keys: other}); rep.OK || rep.Break.Kind != BreakCheckpoint || rep.Break.Seq != 10 {
			t.Errorf("with another key: %+v", rep.Break)
		}
		if rep := chainVerify(t, VerifyOptions{Store: s}); rep.OK {
			t.Error("verified without any key")
		}
	})
}

// TestChainFindsTampering changes the stored log in the ways somebody who
// wants to hide something would, and checks the first broken link.
func TestChainFindsTampering(t *testing.T) {
	type breakAt struct {
		kind string
		seq  int64
	}
	cases := []struct {
		name   string
		tamper func(t *testing.T, s chainStore, ids []int64)
		expect map[int64]string
		want   breakAt
	}{
		{"a changed row", func(_ *testing.T, s chainStore, ids []int64) { s.tamper.changeRow(ids[6]) }, nil, breakAt{BreakHash, 7}},
		{"a deleted row", func(_ *testing.T, s chainStore, ids []int64) { s.tamper.deleteRow(ids[3], false) }, nil, breakAt{BreakMissingRow, 4}},
		{"a deleted row and link", func(_ *testing.T, s chainStore, ids []int64) { s.tamper.deleteRow(ids[3], true) }, nil, breakAt{BreakGap, 4}},
		{"the first row deleted", func(_ *testing.T, s chainStore, ids []int64) { s.tamper.deleteRow(ids[0], true) }, nil, breakAt{BreakGap, 1}},
		{"reordered rows", func(_ *testing.T, s chainStore, ids []int64) { s.tamper.swapRows(ids[4], ids[8]) }, nil, breakAt{BreakHash, 5}},
		{"a cut tail", func(_ *testing.T, s chainStore, _ []int64) { s.tamper.cut(12, false) }, nil, breakAt{BreakTruncated, 13}},
		{"a cut tail and a head set back", func(_ *testing.T, s chainStore, _ []int64) {
			es, _ := s.AuditChainEntries(context.Background(), 11, 1)
			s.tamper.cut(12, false)
			s.tamper.rewind(12, es[0].Hash)
		}, nil, breakAt{BreakTruncated, 13}},
		{"a changed row with its hashes written again", func(t *testing.T, s chainStore, ids []int64) {
			// Everything after the row is rehashed, which needs no key; the
			// next checkpoint was signed for another hash.
			s.tamper.changeRow(ids[6])
			es, err := s.AuditChainEntries(context.Background(), 0, 100)
			if err != nil {
				t.Fatal(err)
			}
			prev := meta.AuditChainGenesis
			for _, e := range es {
				if prev, err = meta.AuditChainHash(prev, e.Seq, *e.Event); err != nil {
					t.Fatal(err)
				}
				s.tamper.relink(e.Seq, prev)
			}
			s.tamper.rewind(15, prev)
		}, nil, breakAt{BreakCheckpoint, 10}},
		{"a hash that is not the one kept elsewhere", func(*testing.T, chainStore, []int64) {},
			map[int64]string{12: strings.Repeat("ab", 32)}, breakAt{BreakExpected, 12}},
	}
	chainStores(t, func(t *testing.T, _ chainStore) {
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				var s chainStore
				if strings.Contains(t.Name(), "postgres") {
					pg, raw := chainOpenPostgres(t)
					s = chainStore{pg, raw}
				} else {
					m := testutil.NewStore()
					s = chainStore{m, chainMem{m}}
				}
				keys, ids := chainBuild(t, s)
				c.tamper(t, s, ids)
				rep := chainVerify(t, VerifyOptions{Store: s, Keys: keys, Expect: c.expect})
				if rep.OK || rep.Break == nil {
					t.Fatalf("the chain verified: %+v", rep)
				}
				if got := (breakAt{rep.Break.Kind, rep.Break.Seq}); got != c.want {
					t.Errorf("break = %+v (%s), want %+v", got, rep.Break.Detail, c.want)
				}
			})
		}
	})
}

// TestChainCutBehindEveryCheckpoint: a tail cut together with its
// checkpoints and the head leaves a chain that holds, which is why the
// checkpoints are also audit events a receiver keeps. The hash kept there
// finds the cut.
func TestChainCutBehindEveryCheckpoint(t *testing.T) {
	chainStores(t, func(t *testing.T, s chainStore) {
		keys, _ := chainBuild(t, s)
		cps, err := s.AuditCheckpoints(context.Background(), 15, 1)
		if err != nil || len(cps) != 1 {
			t.Fatal(err)
		}
		es, _ := s.AuditChainEntries(context.Background(), 9, 1)
		s.tamper.cut(10, true)
		s.tamper.rewind(10, es[0].Hash)
		if rep := chainVerify(t, VerifyOptions{Store: s, Keys: keys}); !rep.OK {
			t.Fatalf("a chain cut at a checkpoint does not hold by itself: %+v", rep.Break)
		}
		rep := chainVerify(t, VerifyOptions{Store: s, Keys: keys, Expect: map[int64]string{15: cps[0].Hash}})
		if rep.OK || rep.Break.Kind != BreakExpected || rep.Break.Seq != 15 {
			t.Errorf("with the hash kept elsewhere: %+v", rep.Break)
		}
	})
}

// TestChainSealers: several replicas write and several seal at once. Every
// row gets exactly one link and the chain holds.
func TestChainSealers(t *testing.T) {
	s, _ := chainOpenPostgres(t)
	ctx := context.Background()
	key, keys := chainKey(t)
	const writers, batches, size = 6, 25, 40
	var wg sync.WaitGroup
	done := make(chan struct{})
	for range 3 {
		sl := chainSealer(t, s, key, 50)
		wg.Go(func() {
			for {
				// Without the advisory lock, as if two replicas believed
				// they held it: the state's row lock must be enough.
				if _, err := s.SealAudit(ctx, 0, 50); err != nil {
					t.Error(err)
					return
				}
				if _, err := sl.SealOnce(ctx); err != nil {
					t.Error(err)
					return
				}
				select {
				case <-done:
					return
				default:
				}
			}
		})
	}
	var ww sync.WaitGroup
	start := time.Now()
	for w := range writers {
		ww.Go(func() {
			for b := range batches {
				es := make([]meta.AuditEvent, size)
				for i := range es {
					es[i] = event(time.Now(), meta.ActionServe, fmt.Sprint("w", w), fmt.Sprint(b, ".", i), "")
				}
				if err := s.AppendAuditBatch(ctx, es); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	ww.Wait()
	wrote := time.Since(start)
	close(done)
	wg.Wait()
	sl := chainSealer(t, s, key, 500)
	chainSeal(t, sl)
	rep := chainVerify(t, VerifyOptions{Store: s, Keys: keys})
	if !rep.OK || rep.Verified != writers*batches*size || rep.Waiting != 0 || rep.Unchained != 0 {
		t.Fatalf("report = %+v (break %+v)", rep, rep.Break)
	}
	t.Logf("%d rows written by %d writers in %s beside three sealers", rep.Verified, writers, wrote.Round(time.Millisecond))
}

// TestChainRetention: retention deletes only behind a checkpoint that is
// itself older than the cutoff, and the chain holds from there.
func TestChainRetention(t *testing.T) {
	ctx := context.Background()
	s, raw := chainOpenPostgres(t)
	rec, _ := newRecorder(t, s)
	key, keys := chainKey(t)
	sl := chainSealer(t, s, key, 100)
	old := time.Now().Add(-40 * day)
	es := make([]meta.AuditEvent, 20)
	for i := range es {
		es[i] = event(old, meta.ActionServe, "a", fmt.Sprint(i), "")
	}
	es[19] = event(old, meta.ActionDecision, "kept", "1", "deny") // The latest decision on its version: kept, stripped.
	appendEvents(t, s, es...)
	// The interval is an hour: SealOnce signs one checkpoint, at the
	// first run. It is made old by hand, as if signed 31 days ago.
	if _, err := s.SealAudit(ctx, 0, 100); err != nil {
		t.Fatal(err)
	}
	st, err := s.AuditChainState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cp := meta.AuditCheckpoint{Seq: st.HeadSeq, Hash: st.HeadHash, MaxID: st.HeadMaxID, Time: time.Now().Add(-31 * day).UTC().Truncate(time.Microsecond)}
	pub, _ := key.Public().(ed25519.PublicKey)
	cp.KeyID = bundle.KeyID(pub)
	cp.Signature = ed25519.Sign(key, cp.SigningInput())
	if err := s.PutAuditCheckpoint(ctx, cp); err != nil {
		t.Fatal(err)
	}
	// Ten more rows as old as the first, written after that checkpoint,
	// and five young ones; the next checkpoint is from now.
	more := make([]meta.AuditEvent, 15)
	for i := range more {
		at := old
		if i >= 10 {
			at = time.Now()
		}
		more[i] = event(at, meta.ActionServe, "b", fmt.Sprint(i), "")
	}
	appendEvents(t, s, more...)
	chainSeal(t, sl)
	if _, err := sl.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}

	// Without the chain's say nothing that has a link goes.
	p := newPruner(t, PrunerOptions{Store: s, Audit: rec})
	if res, _, err := p.PruneOnce(ctx); err != nil || res.Deleted != 0 {
		t.Fatalf("retention without the anchor deleted %d rows, %v", res.Deleted, err)
	}
	p = newPruner(t, PrunerOptions{Store: s, Chain: s, Audit: rec})
	res, _, err := p.PruneOnce(ctx)
	if err != nil || res.Deleted != 19 || res.Kept != 1 {
		t.Fatalf("retention = %+v, %v; want 19 deleted and 1 kept", res, err)
	}
	if err := rec.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	chainSeal(t, sl)
	rep := chainVerify(t, VerifyOptions{Store: s, Keys: keys, Keep: 30 * day})
	// The 15 rows after the anchor and the two records of the run.
	if !rep.OK || rep.AnchorSeq != 20 || rep.Verified != 17 || len(rep.Warnings) != 0 || rep.Unchained != 0 {
		t.Fatalf("after retention: %+v (break %+v)", rep, rep.Break)
	}
	// The old rows after the anchor are still there, and still guarded.
	left := listAll(t, s, meta.AuditFilter{Name: "b"})
	if len(left) != 15 {
		t.Fatalf("%d rows written after the anchor are left, want 15", len(left))
	}
	if kept := listAll(t, s, meta.AuditFilter{Name: "kept"}); len(kept) != 1 || kept[0].Principal != "" {
		t.Errorf("the kept decision = %+v, want one without who asked", kept)
	}
	// A retention that is longer now makes the anchor look early.
	if rep := chainVerify(t, VerifyOptions{Store: s, Keys: keys, Keep: 90 * day}); !rep.OK || len(rep.Warnings) != 1 {
		t.Errorf("with a longer retention: %+v", rep)
	}
	raw.changeRow(left[2].ID)
	if rep := chainVerify(t, VerifyOptions{Store: s, Keys: keys}); rep.OK || rep.Break.Kind != BreakHash || rep.Break.Seq != 23 {
		t.Errorf("a changed row after the anchor: %+v", rep.Break)
	}
	// An anchor without its checkpoint proves nothing.
	raw.exec(`DELETE FROM audit_chain_checkpoints WHERE seq = 20`)
	if rep := chainVerify(t, VerifyOptions{Store: s, Keys: keys}); rep.OK || rep.Break.Kind != BreakAnchor {
		t.Errorf("without the anchor's checkpoint: %+v", rep.Break)
	}
}

// TestChainAnchorInMemory moves the anchor of a memory store.
func TestChainAnchorInMemory(t *testing.T) {
	s := testutil.NewStore()
	keys, _ := chainBuild(t, s)
	st, err := s.AdvanceAuditAnchor(context.Background(), time.Now().Add(time.Hour))
	if err != nil || st.AnchorSeq != 15 {
		t.Fatalf("anchor = %+v, %v", st, err)
	}
	appendN(t, s, 3)
	if _, err := s.SealAudit(context.Background(), 0, 10); err != nil {
		t.Fatal(err)
	}
	rep := chainVerify(t, VerifyOptions{Store: s, Keys: keys, Keep: time.Minute})
	if !rep.OK || rep.AnchorSeq != 15 || rep.Verified != 3 || len(rep.Warnings) != 1 {
		t.Errorf("report = %+v (break %+v)", rep, rep.Break)
	}
}

// TestChainExpectAtAnchor: a hash kept elsewhere for the anchor's link is
// compared with the anchor's checkpoint, whether or not links follow it.
func TestChainExpectAtAnchor(t *testing.T) {
	for _, later := range []int{0, 3} {
		t.Run(fmt.Sprintf("%d later links", later), func(t *testing.T) {
			s := testutil.NewStore()
			keys, _ := chainBuild(t, s)
			st, err := s.AdvanceAuditAnchor(context.Background(), time.Now().Add(time.Hour))
			if err != nil || st.AnchorSeq != 15 {
				t.Fatalf("anchor = %+v, %v", st, err)
			}
			cps, err := s.AuditCheckpoints(context.Background(), 15, 1)
			if err != nil || len(cps) != 1 {
				t.Fatalf("checkpoints = %+v, %v", cps, err)
			}
			if later > 0 {
				appendN(t, s, later)
				if _, err := s.SealAudit(context.Background(), 0, 10); err != nil {
					t.Fatal(err)
				}
			}
			for _, h := range []string{cps[0].Hash, strings.ToUpper(cps[0].Hash)} {
				rep := chainVerify(t, VerifyOptions{Store: s, Keys: keys, Expect: map[int64]string{15: h}})
				if !rep.OK || rep.Verified != int64(later) {
					t.Errorf("with the anchor's hash %s: %+v (break %+v)", h, rep, rep.Break)
				}
			}
			rep := chainVerify(t, VerifyOptions{Store: s, Keys: keys, Expect: map[int64]string{15: strings.Repeat("ab", 32)}})
			if rep.OK || rep.Break == nil || rep.Break.Kind != BreakExpected || rep.Break.Seq != 15 {
				t.Errorf("with another hash: %+v (break %+v), want %s at 15", rep, rep.Break, BreakExpected)
			}
		})
	}
}

// TestChainCheckpointEvent: a checkpoint is also an audit event, which is
// chained and forwarded like any other.
func TestChainCheckpointEvent(t *testing.T) {
	ctx := context.Background()
	s := testutil.NewStore()
	rec, lines := newRecorder(t, s)
	key, keys := chainKey(t)
	reg := metrics.NewRegistry()
	sl, err := NewSealer(SealerOptions{Store: s, Signer: key, Interval: time.Hour, Audit: rec, Metrics: NewMetrics(reg)})
	if err != nil {
		t.Fatal(err)
	}
	appendN(t, s, 4)
	chainSeal(t, sl)
	if err := rec.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	got := listAll(t, s, meta.AuditFilter{Action: meta.ActionAuditCheckpoint})
	cps, _ := s.AuditCheckpoints(ctx, 0, 10)
	if len(got) != 1 || len(cps) != 1 || got[0].Reason != CheckpointLine(cps[0]) || !strings.Contains(lines.String(), "audit_checkpoint") {
		t.Fatalf("checkpoint events = %+v, checkpoints = %+v", got, cps)
	}
	// Within the interval no second checkpoint is signed.
	if n := chainSeal(t, sl); n != 1 {
		t.Errorf("sealed %d rows, want the checkpoint's event", n)
	}
	if cps, _ := s.AuditCheckpoints(ctx, 0, 10); len(cps) != 1 {
		t.Errorf("checkpoints = %d, want 1", len(cps))
	}
	if rep := chainVerify(t, VerifyOptions{Store: s, Keys: keys}); !rep.OK || rep.Verified != 5 {
		t.Errorf("report = %+v", rep)
	}
	m := scrape(reg)
	for _, want := range []string{"stowhouse_audit_chain_sealed_total 5", "stowhouse_audit_chain_checkpoints_total 1", "stowhouse_audit_chain_head_seq 5"} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics lack %q", want)
		}
	}
}

// chainSender keeps the lines a sink would get.
type chainSender struct {
	mu  sync.Mutex
	got []forwarded
}

func (c *chainSender) send(_ context.Context, events []meta.AuditEvent) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range events {
		c.got = append(c.got, toForwarded(e))
	}
	return len(events), nil
}

// TestChainForward: with the chain on, an event is forwarded with its link
// and not before it has one.
func TestChainForward(t *testing.T) {
	ctx := t.Context()
	s, _ := chainOpenPostgres(t)
	key, _ := chainKey(t)
	sl := chainSealer(t, s, key, 100)
	cs := &chainSender{}
	f, err := NewForwarder(ForwarderOptions{Store: s, Chain: s, Sinks: []config.AuditSink{sinkConfig("https://siem.example")},
		Poll: 10 * time.Millisecond, Settle: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	f.sinks[0].s = cs
	if err := f.drain(ctx, f.sinks[0]); err != nil {
		t.Fatal(err)
	}
	ids := appendN(t, s, 3)
	if _, err := s.SealAudit(ctx, 0, 2); err != nil { // Two of the three have a link.
		t.Fatal(err)
	}
	settleAll(t, f)
	if err := f.drain(ctx, f.sinks[0]); err != nil || len(cs.got) != 2 {
		t.Fatalf("forwarded %d events, %v; want the 2 that have a link", len(cs.got), err)
	}
	chainSeal(t, sl)
	if err := f.drain(ctx, f.sinks[0]); err != nil || len(cs.got) != 3 {
		t.Fatalf("forwarded %d events, %v; want 3", len(cs.got), err)
	}
	links, _, err := s.AuditChainLinks(ctx, ids)
	if err != nil {
		t.Fatal(err)
	}
	for i, g := range cs.got {
		if g.ID != ids[i] || g.ChainSeq != int64(i+1) || g.ChainHash != links[g.ID].Hash || len(g.ChainHash) != 64 {
			t.Errorf("line %d = %+v", i, g)
		}
	}
	b, _ := json.Marshal(cs.got[0])
	if !strings.Contains(string(b), `"chain_seq":1`) || !strings.Contains(string(b), `"chain_hash":"`) {
		t.Errorf("line = %s", b)
	}
}
