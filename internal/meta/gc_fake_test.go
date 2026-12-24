package meta

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta/blobguard"
)

// Tests of the Postgres GC code against the scripted fake server: the
// statements it sends, in order, and what it makes of the answers. The
// real database's behaviour is TestPostgresGC's.

const oidTimestamptz = 1184

// sent returns the queries the fake received, in order, without the
// pool's own (pings and session checks).
func (f *fakePG) sent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, q := range f.queries {
		if q == "" || strings.HasPrefix(q, "--") || q == "show transaction_read_only" {
			continue
		}
		out = append(out, q)
	}
	return out
}

func boolReply(vals ...bool) pgReply {
	r := pgReply{tag: "SELECT 1"}
	var row []string
	for i, v := range vals {
		r.cols = append(r.cols, "b"+string(rune('a'+i)))
		r.oids = append(r.oids, oidBool)
		row = append(row, map[bool]string{true: "t", false: "f"}[v])
	}
	r.rows = [][]string{row}
	return r
}

// arrayLen counts the elements of the first '{...}' array literal in q.
func arrayLen(q string) int {
	i, j := strings.Index(q, "'{"), strings.Index(q, "}'")
	if i < 0 || j < i {
		return -1
	}
	body := q[i+2 : j]
	if body == "" {
		return 0
	}
	return strings.Count(body, ",") + 1
}

// TestMarkLockBatchBounded checks that M locks at most maxGCMarkLocks
// digests in one transaction (markLockBatch, ADR 0038), each batch its own
// transaction, and inserts only what it locked.
func TestMarkLockBatchBounded(t *testing.T) {
	f := newFakePG(t)
	s := f.store()
	f.answer = func(q string, _ int) (pgReply, bool) {
		switch {
		case strings.HasPrefix(q, "SELECT k FROM unnest("):
			// Grant every lock but the batch's first: echo the keys.
			body := q[strings.Index(q, "'{")+2 : strings.Index(q, "}'")]
			r := pgReply{cols: []string{"k"}, oids: []uint32{oidInt8}}
			for i, k := range strings.Split(body, ",") {
				if i > 0 {
					r.rows = append(r.rows, []string{k})
				}
			}
			r.tag = "SELECT"
			return r, true
		case strings.HasPrefix(q, "INSERT INTO gc_candidates"):
			return pgReply{tag: "INSERT 0 " + strconv.Itoa(arrayLen(q))}, true
		}
		return pgReply{}, false
	}
	var marks []GCMark
	for i := range 2*maxGCMarkLocks + 50 {
		marks = append(marks, GCMark{Digest: blob.Sum([]byte{byte(i), byte(i >> 8)}), Size: 1, MTime: t0})
	}
	marks = append(marks, marks[0], marks[len(marks)-1]) // a repeat within the last batch: one lock
	n, err := s.MarkBlobs(context.Background(), marks)
	if err != nil {
		t.Fatal(err)
	}
	var locks, begins []int
	for i, q := range f.sent() {
		switch {
		case strings.HasPrefix(q, "SELECT k FROM unnest("):
			locks = append(locks, arrayLen(q))
		case q == "begin":
			begins = append(begins, i)
		}
	}
	if len(locks) != 3 || len(begins) != 3 {
		t.Fatalf("lock statements %v in %d transactions, want 3 batches", locks, len(begins))
	}
	total := 0
	for _, l := range locks {
		if l < 1 || l > maxGCMarkLocks {
			t.Errorf("a transaction locks %d digests, more than %d", l, maxGCMarkLocks)
		}
		total += l
	}
	// One lock per distinct digest of each batch: marks[0] again in the
	// last batch is locked there again; its last digest twice, once.
	if total != 2*maxGCMarkLocks+51 {
		t.Errorf("locked %d keys in all, want %d", total, 2*maxGCMarkLocks+51)
	}
	// Each batch's first key was refused, so its digests were not offered.
	if n < len(marks)-5 || n > len(marks)-3 {
		t.Errorf("marked %d of %d with each batch's first lock refused", n, len(marks))
	}
	// Invalid marks are refused before anything is sent.
	for _, bad := range [][]GCMark{{{}}, {{Digest: blob.Sum([]byte("x")), Size: -1}}} {
		if _, err := s.MarkBlobs(context.Background(), bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("MarkBlobs(%v) = %v", bad, err)
		}
	}
}

// TestSweepRemoteApplyWhenSyncStandbys checks P-7: with synchronous
// standbys configured, A's transaction sets synchronous_commit to
// remote_apply, before anything else in it; without, it does not. CI's
// database has no standbys, so the fake stands in for the setting.
func TestSweepRemoteApplyWhenSyncStandbys(t *testing.T) {
	for _, names := range []string{"", "FIRST 1 (standby1)"} {
		f := newFakePG(t)
		s := f.store()
		f.answer = func(q string, _ int) (pgReply, bool) {
			switch {
			case strings.HasPrefix(q, "SELECT current_setting('synchronous_standby_names')"):
				return pgReply{cols: []string{"s"}, oids: []uint32{oidText}, rows: [][]string{{names}}, tag: "SELECT 1"}, true
			case strings.HasPrefix(q, "SET LOCAL synchronous_commit"):
				return pgReply{tag: "SET"}, true
			case strings.HasPrefix(q, "SELECT pg_try_advisory_xact_lock("):
				return boolReply(false), true
			}
			return pgReply{}, false
		}
		c := GCCandidate{Digest: blob.Sum([]byte("d")), State: GCMarked, MarkedAt: t0}
		dec, err := s.DecideBlobDelete(context.Background(), c, 1, time.Hour, time.Hour)
		if err != nil || dec.Proceed || dec.Reason != GCSkipBusy {
			t.Fatalf("standbys %q: decision = %+v, %v", names, dec, err)
		}
		q := f.sent()
		begin := slices.Index(q, "begin")
		if begin < 0 || begin+1 >= len(q) {
			t.Fatalf("statements = %q", q)
		}
		set := slices.Index(q, "SET LOCAL synchronous_commit = remote_apply")
		switch {
		case names == "" && set >= 0:
			t.Errorf("remote_apply without standbys: %q", q)
		case names != "" && set != begin+1:
			t.Errorf("remote_apply is not A's first statement: %q", q)
		}
		if !strings.HasPrefix(q[len(q)-2], "SELECT pg_try_advisory_xact_lock(") || q[len(q)-1] != "commit" {
			t.Errorf("a busy digest is not skipped right after its try-lock: %q", q)
		}
	}
}

// TestDecideBlobDeleteOnFake walks A's branches on the fake: what each
// answer of the recheck makes of the candidate, and the statements of a
// decision to delete.
func TestDecideBlobDeleteOnFake(t *testing.T) {
	ctx := context.Background()
	marked := GCCandidate{Digest: blob.Sum([]byte("d")), State: GCMarked, MarkedAt: t0}
	deleting := GCCandidate{Digest: blob.Sum([]byte("d")), State: GCDeleting, RunID: 1, Deadline: t0}
	for _, tc := range []struct {
		name  string
		c     GCCandidate
		check [4]bool // matches, eligible, referenced, pinned
		want  string
		drop  bool
	}{
		{"changed", marked, [4]bool{false, false, false, false}, GCSkipChanged, false},
		{"referenced", marked, [4]bool{true, true, true, false}, GCSkipReferenced, true},
		{"pinned", marked, [4]bool{true, true, false, true}, GCSkipPinned, true},
		{"live deleting before its deadline", deleting, [4]bool{true, false, true, false}, GCSkipDeadline, false},
		{"young", marked, [4]bool{true, false, false, false}, GCSkipNotYet, false},
		{"deleting before its deadline", deleting, [4]bool{true, false, false, false}, GCSkipDeadline, false},
		{"proceed", marked, [4]bool{true, true, false, false}, "", false},
		{"takeover of an expired delete", deleting, [4]bool{true, true, false, false}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakePG(t)
			s := f.store()
			f.answer = func(q string, _ int) (pgReply, bool) {
				switch {
				case strings.HasPrefix(q, "SELECT current_setting("):
					return pgReply{cols: []string{"s"}, oids: []uint32{oidText}, rows: [][]string{{""}}, tag: "SELECT 1"}, true
				case strings.HasPrefix(q, "SELECT pg_try_advisory_xact_lock("):
					return boolReply(true), true
				case strings.HasPrefix(q, "SELECT\n"):
					return boolReply(tc.check[0], tc.check[1], tc.check[2], tc.check[3]), true
				case strings.HasPrefix(q, "DELETE FROM gc_candidates"):
					return pgReply{tag: "DELETE 1"}, true
				case strings.HasPrefix(q, "INSERT INTO gc_deleted"):
					return pgReply{tag: "INSERT 0 1"}, true
				case strings.HasPrefix(q, "UPDATE gc_candidates"):
					return pgReply{cols: []string{"deadline"}, oids: []uint32{oidTimestamptz},
						rows: [][]string{{"2026-11-27 11:00:00+00"}}, tag: "UPDATE 1"}, true
				}
				return pgReply{}, false
			}
			dec, err := s.DecideBlobDelete(ctx, tc.c, 7, time.Hour, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			q := f.sent()
			if tc.want != "" {
				if dec.Proceed || dec.Reason != tc.want {
					t.Fatalf("decision = %+v, want %s", dec, tc.want)
				}
				if dropped := slices.ContainsFunc(q, func(x string) bool { return strings.HasPrefix(x, "DELETE FROM gc_candidates") }); dropped != tc.drop {
					t.Errorf("dropped = %t: %q", dropped, q)
				}
				return
			}
			if !dec.Proceed || !dec.Deadline.Equal(time.Date(2026, 11, 27, 11, 0, 0, 0, time.UTC)) {
				t.Fatalf("decision = %+v", dec)
			}
			// P-10: the attempt is recorded before the state moves, and
			// the conditional UPDATE is the last statement before COMMIT.
			ins := slices.IndexFunc(q, func(x string) bool { return strings.HasPrefix(x, "INSERT INTO gc_deleted") })
			upd := slices.IndexFunc(q, func(x string) bool { return strings.HasPrefix(x, "UPDATE gc_candidates") })
			if ins < 0 || upd != ins+1 || q[upd+1] != "commit" {
				t.Errorf("statements = %q", q)
			}
			cond := "state = 'marked' AND marked_at"
			if tc.c.State == GCDeleting {
				cond = "state = 'deleting' AND deadline"
			}
			if !strings.Contains(q[upd], cond) {
				t.Errorf("the UPDATE is not conditional on the state read: %q", q[upd])
			}
		})
	}
	s := newFakePG(t).store()
	for _, tc := range []struct {
		c          GCCandidate
		run        int64
		fence      time.Duration
		invalidMsg string
	}{
		{GCCandidate{State: GCMarked}, 1, time.Hour, "zero digest"},
		{GCCandidate{Digest: marked.Digest, State: "gone"}, 1, time.Hour, "state"},
		{marked, 0, time.Hour, "positive"},
		{marked, 1, 0, "positive"},
	} {
		if _, err := s.DecideBlobDelete(ctx, tc.c, tc.run, time.Hour, tc.fence); !errors.Is(err, ErrInvalid) {
			t.Errorf("DecideBlobDelete(%+v, %d, %s) = %v", tc.c, tc.run, tc.fence, err)
		}
	}
}

// TestPinBlobOnFake walks TP's branches on the fake: a plain pin, a
// takeover of an expired delete, a retry when the takeover loses, and the
// statements' order (the lock first).
func TestPinBlobOnFake(t *testing.T) {
	ctx := context.Background()
	d := blob.Sum([]byte("d"))
	for _, tc := range []struct {
		name      string
		state     string
		deadline  string
		deleted   bool
		lose      bool // the takeover's DELETE affects no row the first time
		wantForce bool
		takeover  bool
	}{
		{"fresh", "marked", "2026-11-27 10:00:00+00", false, false, false, false},
		{"deleted before", "marked", "2026-11-27 10:00:00+00", true, false, true, false},
		{"expired delete", "deleting", "2026-11-27 09:00:00+00", false, false, true, true},
		{"takeover lost, retried", "deleting", "2026-11-27 09:00:00+00", false, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakePG(t)
			s := f.store()
			f.answer = func(q string, n int) (pgReply, bool) {
				switch {
				case strings.HasPrefix(q, "SELECT pg_advisory_xact_lock_shared("):
					return pgReply{cols: []string{"l"}, oids: []uint32{oidText}, rows: [][]string{{""}}, tag: "SELECT 1"}, true
				case strings.HasPrefix(q, "SELECT c.state"):
					return pgReply{cols: []string{"state", "deadline", "now", "deleted"},
						oids: []uint32{oidText, oidTimestamptz, oidTimestamptz, oidBool},
						rows: [][]string{{tc.state, tc.deadline, "2026-11-27 10:00:00+00", map[bool]string{true: "t", false: "f"}[tc.deleted]}},
						tag:  "SELECT 1"}, true
				case strings.HasPrefix(q, "DELETE FROM gc_candidates WHERE digest = '\\x") && strings.Contains(q, "deleting"):
					if tc.lose && n == 1 {
						return pgReply{tag: "DELETE 0"}, true
					}
					return pgReply{tag: "DELETE 1"}, true
				case strings.HasPrefix(q, "DELETE FROM gc_candidates"):
					return pgReply{tag: "DELETE 1"}, true
				case strings.HasPrefix(q, "INSERT INTO gc_takeovers"):
					return pgReply{tag: "INSERT 0 1"}, true
				case strings.HasPrefix(q, "INSERT INTO gc_pins"):
					return int8Reply("42"), true
				}
				return pgReply{}, false
			}
			pin, force, err := s.PinBlob(ctx, d, time.Hour)
			if err != nil || pin != 42 || force != tc.wantForce {
				t.Fatalf("PinBlob = %d, %t, %v", pin, force, err)
			}
			q := f.sent()
			for i, x := range q {
				if x == "begin" && !strings.HasPrefix(q[i+1], "SELECT pg_advisory_xact_lock_shared(") {
					t.Errorf("TP's first statement is not its lock: %q", q[i+1])
				}
			}
			took := slices.ContainsFunc(q, func(x string) bool { return strings.HasPrefix(x, "INSERT INTO gc_takeovers") })
			if took != tc.takeover {
				t.Errorf("takeover recorded = %t: %q", took, q)
			}
		})
	}
	s := newFakePG(t).store()
	if _, _, err := s.PinBlob(ctx, blob.Digest{}, time.Hour); !errors.Is(err, ErrInvalid) {
		t.Errorf("zero digest: %v", err)
	}
	if _, _, err := s.PinBlob(ctx, d, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("zero ttl: %v", err)
	}
}

// TestTokenRejectsEndedTx checks G-6's last clause: a token of a
// transaction that committed or rolled back is refused, without sending a
// statement.
func TestTokenRejectsEndedTx(t *testing.T) {
	ctx := context.Background()
	f := newFakePG(t)
	s := f.store()
	for _, end := range []string{"commit", "rollback"} {
		raw, err := s.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		tx := blobguard.Track(raw)
		tok, err := blobguard.Guard(ctx, tx, s.guardSpec(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := tok.Check(tx); err != nil {
			t.Fatalf("open transaction: %v", err)
		}
		if end == "commit" {
			err = tx.Commit(ctx)
		} else {
			err = tx.Rollback(ctx)
		}
		if err != nil {
			t.Fatal(err)
		}
		before := len(f.sent())
		if err := tok.Check(tx); !errors.Is(err, blobguard.ErrToken) {
			t.Errorf("after %s: %v", end, err)
		}
		if len(f.sent()) != before {
			t.Errorf("Check sent a statement")
		}
	}
}

// TestHelpersRefuseWithoutToken checks G-5/G-6 at run time: every helper
// that writes a registered column refuses a missing token, or one that
// does not cover its digest, before sending anything.
func TestHelpersRefuseWithoutToken(t *testing.T) {
	ctx := context.Background()
	f := newFakePG(t)
	s := f.store()
	raw, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tx := blobguard.Track(raw)
	defer func() { _ = tx.Rollback(ctx) }()
	empty, err := blobguard.Guard(ctx, tx, s.guardSpec(), nil)
	if err != nil {
		t.Fatal(err)
	}
	d := blob.Sum([]byte("d"))
	calls := map[string]func(tok *blobguard.Token) error{
		"upsertDocument": func(tok *blobguard.Token) error {
			return upsertDocument(ctx, tx, tok, Document{Repo: "npm", Key: "/a", Digest: d})
		},
		"upsertArtifact": func(tok *blobguard.Token) error { return upsertArtifact(ctx, tx, tok, Artifact{Digest: d}) },
		"insertHostedFile": func(tok *blobguard.Token) error {
			_, err := insertHostedFile(ctx, tx, tok, HostedPublish{}, HostedFile{Digest: d})
			return err
		},
		"replaceHostedFile": func(tok *blobguard.Token) error {
			return replaceHostedFile(ctx, tx, tok, HostedPublish{}, HostedFile{Digest: d})
		},
		"insertOCIManifest": func(tok *blobguard.Token) error {
			_, err := insertOCIManifest(ctx, tx, tok, OCIManifest{Digest: d})
			return err
		},
		"insertOCIBlobLink": func(tok *blobguard.Token) error { return insertOCIBlobLink(ctx, tx, tok, OCIBlobLink{Digest: d}) },
		"insertOCIUpload": func(tok *blobguard.Token) error {
			_, err := insertOCIUpload(ctx, tx, tok, OCIUpload{Chunks: []blob.Digest{d}}, 0)
			return err
		},
		"appendOCIUploadChunk": func(tok *blobguard.Token) error {
			_, err := appendOCIUploadChunk(ctx, tx, tok, OCIUploadAppend{Chunk: d})
			return err
		},
		"upsertAttestation": func(tok *blobguard.Token) error {
			_, err := upsertAttestation(ctx, tx, tok, Attestation{BundleDigest: d}, nil)
			return err
		},
	}
	before := len(f.sent())
	for name, call := range calls {
		if err := call(nil); !errors.Is(err, blobguard.ErrToken) {
			t.Errorf("%s without a token: %v", name, err)
		}
		if err := call(empty); !errors.Is(err, ErrBlobUnpinned) {
			t.Errorf("%s with a token not covering the digest: %v", name, err)
		}
	}
	if n := len(f.sent()); n != before {
		t.Errorf("refused helpers sent %d statements", n-before)
	}
}

// TestPinBlobsOnFake checks that PinBlobs runs TP for every digest in one
// transaction, in ascending digest order, and returns each digest's pin
// at its own index; a deletion in progress makes the whole batch wait.
func TestPinBlobsOnFake(t *testing.T) {
	ctx := context.Background()
	a, b := blob.Sum([]byte("a")), blob.Sum([]byte("b"))
	if slices.Compare(a[:], b[:]) < 0 {
		a, b = b, a // a sorts after b, so the batch is in descending order
	}
	f := newFakePG(t)
	s := f.store()
	var mu sync.Mutex
	nextPin, deleting := 0, true
	waited := false
	s.pinWait = func() { waited = true }
	f.answer = func(q string, _ int) (pgReply, bool) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasPrefix(q, "SELECT pg_advisory_xact_lock_shared("):
			return pgReply{cols: []string{"l"}, oids: []uint32{oidText}, rows: [][]string{{""}}, tag: "SELECT 1"}, true
		case strings.HasPrefix(q, "SELECT c.state"):
			state := ""
			if deleting && strings.Contains(q, hex.EncodeToString(a[:])) {
				state, deleting = "deleting", false
			}
			row := []string{pgNull, pgNull, "2026-11-27 10:00:00+00", "f"}
			if state != "" {
				row[0], row[1] = state, "2026-11-27 11:00:00+00"
			}
			return pgReply{cols: []string{"state", "deadline", "now", "deleted"},
				oids: []uint32{oidText, oidTimestamptz, oidTimestamptz, oidBool}, rows: [][]string{row}, tag: "SELECT 1"}, true
		case strings.HasPrefix(q, "DELETE FROM gc_candidates"):
			return pgReply{tag: "DELETE 0"}, true
		case strings.HasPrefix(q, "INSERT INTO gc_pins"):
			nextPin++
			if !strings.Contains(q, hex.EncodeToString(b[:])) && nextPin == 1 {
				t.Errorf("first pin is not of the lower digest: %q", q)
			}
			return int8Reply(strconv.Itoa(nextPin)), true
		}
		return pgReply{}, false
	}
	pins, force, err := s.PinBlobs(ctx, []blob.Digest{a, b}, time.Hour)
	// b is pinned (id 1) in the transaction that waits and rolls back,
	// then b and a get ids 2 and 3.
	if err != nil || !slices.Equal(pins, []blob.PinID{3, 2}) || !slices.Equal(force, []bool{false, false}) {
		t.Fatalf("PinBlobs = %v, %v, %v", pins, force, err)
	}
	if !waited {
		t.Error("a digest being deleted did not make the batch wait")
	}
	begins, locks := 0, 0
	for _, q := range f.sent() {
		switch {
		case q == "begin":
			begins, locks = begins+1, 0
		case strings.HasPrefix(q, "SELECT pg_advisory_xact_lock_shared("):
			locks++
		case strings.HasPrefix(q, "SELECT c.state") && locks != 2:
			t.Errorf("TX-1: state read after %d of the batch's 2 locks", locks)
		}
	}
	if begins != 2 {
		t.Errorf("%d transactions, want 2 (one waited out, one pinning both)", begins)
	}
	if p, fo, err := s.PinBlobs(ctx, nil, time.Hour); err != nil || p != nil || fo != nil {
		t.Errorf("empty batch: %v %v %v", p, fo, err)
	}
	for name, ds := range map[string][]blob.Digest{"twice": {a, a}, "zero": {{}}, "too many": make([]blob.Digest, MaxPinBatch+1)} {
		if _, _, err := s.PinBlobs(ctx, ds, time.Hour); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	mu.Lock()
	deleting = true
	mu.Unlock()
	if _, _, err := s.PinBlobs(cctx, []blob.Digest{a}, time.Hour); err == nil {
		t.Error("canceled batch pinned")
	}
}
