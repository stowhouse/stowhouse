package auditlog

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	// sealPoll is the time between looks for audit rows without a link.
	sealPoll = 2 * time.Second
	// sealBatch is how many rows one transaction chains.
	sealBatch = 2000
	// verifyBatch is how many links Verify reads at a time.
	verifyBatch = 2000
)

// SealerOptions configure a Sealer.
type SealerOptions struct {
	// Store and Signer are required. Signer signs the checkpoints.
	Store  meta.AuditChain
	Signer ed25519.PrivateKey
	// Audit, when set, gets an event for every checkpoint, which is then
	// chained and forwarded like any other.
	Audit *audit.Recorder
	// Interval is the time between checkpoints (audit.chain.checkpoint_interval).
	Interval time.Duration
	Metrics  *Metrics
	Logger   *slog.Logger

	// Poll, Settle and Batch replace sealPoll, forwardSettle and sealBatch.
	Poll, Settle time.Duration
	Batch        int
}

// Sealer extends the audit log's hash chain (ADR 0146). Every replica runs
// one; the one that holds the lock works.
type Sealer struct {
	o SealerOptions
	// mark is the newest audit ID seen at marked, and settled the one
	// before, old enough that no insert with a smaller ID still runs.
	mark, settled int64
	marked        time.Time
}

// NewSealer returns a Sealer.
func NewSealer(o SealerOptions) (*Sealer, error) {
	if o.Store == nil || len(o.Signer) != ed25519.PrivateKeySize || o.Interval <= 0 {
		return nil, errors.New("auditlog: SealerOptions need Store, Signer and Interval")
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Poll <= 0 {
		o.Poll = sealPoll
	}
	if o.Settle <= 0 {
		o.Settle = forwardSettle
	}
	if o.Batch <= 0 {
		o.Batch = sealBatch
	}
	return &Sealer{o: o}, nil
}

// Run seals until ctx is done.
func (s *Sealer) Run(ctx context.Context) {
	if err := s.o.Store.SetAuditChainActive(ctx, true); err != nil && ctx.Err() == nil {
		s.o.Logger.Warn("audit chain", "err", err)
	}
	every(ctx, s.o.Poll, func() {
		if _, err := s.SealOnce(ctx); err != nil && ctx.Err() == nil {
			s.o.Metrics.chainError()
			s.o.Logger.Warn("audit chain: sealing failed; it runs again", "err", err)
		}
	})
}

// SealOnce chains every audit row that has no link and signs a checkpoint
// when one is due. It returns how many rows it chained; none when another
// replica holds the lock.
func (s *Sealer) SealOnce(ctx context.Context) (int, error) {
	ctx, unlock, ok, err := meta.TryLockContext(ctx, s.o.Store, meta.LockAuditChain)
	if err != nil || !ok {
		// Another replica seals: what this one saw of the IDs is stale
		// when it takes over.
		s.marked = time.Time{}
		return 0, err
	}
	defer unlock()
	if err := s.settle(ctx, time.Now()); err != nil {
		return 0, err
	}
	total := 0
	for ctx.Err() == nil {
		n, err := s.o.Store.SealAudit(ctx, s.settled, s.o.Batch)
		if err != nil {
			return total, err
		}
		total += n
		s.o.Metrics.seal(n)
		if n < s.o.Batch {
			break
		}
	}
	st, err := s.o.Store.AuditChainState(ctx)
	if err != nil {
		return total, err
	}
	s.o.Metrics.chainHead(st.HeadSeq)
	if st.HeadSeq > st.CheckpointSeq && (st.CheckpointAt.IsZero() || st.Now.Sub(st.CheckpointAt) >= s.o.Interval) {
		if _, err := s.checkpoint(ctx, st); err != nil {
			return total, err
		}
	}
	return total, nil
}

// settle keeps settled an ID that was the newest at least Settle ago.
func (s *Sealer) settle(ctx context.Context, now time.Time) error {
	if !s.marked.IsZero() && now.Sub(s.marked) < s.o.Settle {
		return nil
	}
	last, err := s.o.Store.ListAudit(ctx, meta.AuditFilter{Newest: true, Limit: 1})
	if err != nil {
		return err
	}
	if s.marked.IsZero() {
		s.settled = 0
	} else {
		s.settled = s.mark
	}
	s.mark, s.marked = 0, now
	if len(last) > 0 {
		s.mark = last[0].ID
	}
	return nil
}

// Checkpoint signs the chain's head now, whatever the interval says.
func (s *Sealer) Checkpoint(ctx context.Context) (meta.AuditCheckpoint, error) {
	st, err := s.o.Store.AuditChainState(ctx)
	if err != nil {
		return meta.AuditCheckpoint{}, err
	}
	if st.HeadSeq == 0 {
		return meta.AuditCheckpoint{}, errors.New("auditlog: the chain is empty")
	}
	return s.checkpoint(ctx, st)
}

func (s *Sealer) checkpoint(ctx context.Context, st meta.AuditChainState) (meta.AuditCheckpoint, error) {
	pub, _ := s.o.Signer.Public().(ed25519.PublicKey)
	cp := meta.AuditCheckpoint{Seq: st.HeadSeq, Hash: st.HeadHash, MaxID: st.HeadMaxID, Time: st.Now.UTC().Truncate(time.Microsecond), KeyID: bundle.KeyID(pub)}
	cp.Signature = ed25519.Sign(s.o.Signer, cp.SigningInput())
	if err := s.o.Store.PutAuditCheckpoint(ctx, cp); err != nil {
		return cp, fmt.Errorf("auditlog: checkpoint: %w", err)
	}
	s.o.Metrics.checkpoint()
	if s.o.Audit != nil {
		err := s.o.Audit.Activity(context.WithoutCancel(ctx), audit.Request{Principal: meta.AuditPrincipalSystem}, audit.Activity{
			Action: meta.ActionAuditCheckpoint, Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemAudit, Name: "chain"},
			Reason: CheckpointLine(cp)})
		if err != nil {
			return cp, fmt.Errorf("auditlog: record the checkpoint: %w", err)
		}
	}
	return cp, nil
}

// CheckpointLine is a checkpoint as one line, as the audit event of a
// checkpoint has it for its reason.
func CheckpointLine(cp meta.AuditCheckpoint) string {
	return fmt.Sprintf("seq=%d hash=%s max_id=%d time=%s key=%s sig=%s", cp.Seq, cp.Hash, cp.MaxID,
		cp.Time.UTC().Format("2006-01-02T15:04:05.000000Z"), cp.KeyID, base64.StdEncoding.EncodeToString(cp.Signature))
}

// Kinds of Break.
const (
	// BreakAnchor: the checkpoint the chain starts at is missing or is not
	// signed by a trusted key.
	BreakAnchor = "anchor"
	// BreakGap: a link is missing: its row was removed with it, or the
	// chain was cut.
	BreakGap = "gap"
	// BreakMissingRow: a link's audit row is gone.
	BreakMissingRow = "missing_row"
	// BreakHash: a row does not hash to its link: it was changed, or links
	// were swapped or rewritten.
	BreakHash = "hash"
	// BreakCheckpoint: a checkpoint is not signed by a trusted key or does
	// not say what the chain says.
	BreakCheckpoint = "checkpoint"
	// BreakTruncated: the chain ends before its recorded head or before a
	// checkpoint.
	BreakTruncated = "truncated"
	// BreakExpected: the chain does not have the hash the caller expects
	// at a place.
	BreakExpected = "expected"
)

// Break is the first place where the chain does not hold.
type Break struct {
	Kind string `json:"kind"`
	// Seq is the link, and AuditID its audit row when one is known.
	Seq     int64  `json:"seq"`
	AuditID int64  `json:"audit_id,omitempty"`
	Detail  string `json:"detail"`
}

// Report is what Verify found.
type Report struct {
	// OK is whether every link from the anchor to the head holds.
	OK bool `json:"ok"`
	// Active is whether rows are being chained now.
	Active bool `json:"active"`
	// AnchorSeq is the checkpoint the walk started from, 0 for the very
	// first link, and AnchorTime when it was signed.
	AnchorSeq  int64      `json:"anchor_seq"`
	AnchorTime *time.Time `json:"anchor_time,omitempty"`
	HeadSeq    int64      `json:"head_seq"`
	HeadHash   string     `json:"head_hash"`
	// Verified is how many links were checked and Checkpoints how many
	// signatures.
	Verified    int64 `json:"verified"`
	Checkpoints int   `json:"checkpoints"`
	// Waiting is how many rows the sealer has not reached yet, and
	// Unchained how many it passed that have no link: rows that became
	// visible long after they were written, or that were put in with an
	// old ID.
	Waiting   int64    `json:"waiting"`
	Unchained int64    `json:"unchained"`
	Break     *Break   `json:"break,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
}

// VerifyOptions configure Verify.
type VerifyOptions struct {
	Store meta.AuditChain
	// Keys are the public keys a checkpoint may be signed by.
	Keys []ed25519.PublicKey
	// Keep is audit.retention, 0 for none: an anchor newer than it allows
	// is reported.
	Keep time.Duration
	// Expect maps places in the chain to the hashes (hex) they must have,
	// from checkpoints kept elsewhere.
	Expect map[int64]string
	Batch  int
}

// Verify walks the chain from its anchor to its head and reports the first
// link that does not hold. It only reads, and may run beside the sealer:
// links made after it started are not looked at.
func Verify(ctx context.Context, o VerifyOptions) (Report, error) {
	if o.Batch <= 0 {
		o.Batch = verifyBatch
	}
	st, err := o.Store.AuditChainState(ctx)
	if err != nil {
		return Report{}, err
	}
	rep := Report{Active: st.Active, AnchorSeq: st.AnchorSeq, HeadSeq: st.HeadSeq, HeadHash: st.HeadHash}
	brk := func(kind string, seq, id int64, format string, args ...any) (Report, error) {
		rep.Break = &Break{Kind: kind, Seq: seq, AuditID: id, Detail: fmt.Sprintf(format, args...)}
		return rep, nil
	}

	cps := map[int64]meta.AuditCheckpoint{}
	var lastCP int64
	for from := max(st.AnchorSeq, 1); ; {
		page, err := o.Store.AuditCheckpoints(ctx, from, o.Batch)
		if err != nil {
			return rep, err
		}
		for _, cp := range page {
			cps[cp.Seq] = cp
			lastCP = max(lastCP, cp.Seq)
			from = cp.Seq + 1
		}
		if len(page) < o.Batch {
			break
		}
	}

	prev := meta.AuditChainGenesis
	if st.AnchorSeq > 0 {
		cp, ok := cps[st.AnchorSeq]
		if !ok {
			return brk(BreakAnchor, st.AnchorSeq, 0, "the checkpoint the chain starts at is gone")
		}
		if err := checkSignature(cp, o.Keys); err != nil {
			return brk(BreakAnchor, st.AnchorSeq, 0, "the checkpoint the chain starts at: %v", err)
		}
		rep.Checkpoints++
		t := cp.Time
		rep.AnchorTime = &t
		prev = cp.Hash
		// The walk starts after the anchor, so nothing below compares it.
		if h, ok := o.Expect[st.AnchorSeq]; ok && !strings.EqualFold(h, cp.Hash) {
			return brk(BreakExpected, st.AnchorSeq, 0, "expected the hash %s at the anchor, the checkpoint says %s", h, cp.Hash)
		}
		switch {
		case o.Keep == 0:
			rep.Warnings = append(rep.Warnings, "rows before the anchor were deleted, though audit.retention is off now")
		case cp.Time.After(st.Now.Add(-o.Keep)):
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("the anchor was signed at %s, which is newer than audit.retention (%s) lets retention delete: rows may have been removed early, unless the retention was shorter before",
				cp.Time.Format(time.RFC3339), o.Keep))
		}
	}

	seq := st.AnchorSeq
	for seq < st.HeadSeq && ctx.Err() == nil {
		entries, err := o.Store.AuditChainEntries(ctx, seq, o.Batch)
		if err != nil {
			return rep, err
		}
		if len(entries) == 0 {
			break
		}
		for _, e := range entries {
			if seq == st.HeadSeq {
				break
			}
			if e.Seq != seq+1 {
				return brk(BreakGap, seq+1, 0, "the link %d is missing; the next one is %d", seq+1, e.Seq)
			}
			if e.Event == nil {
				return brk(BreakMissingRow, e.Seq, e.AuditID, "the audit row %d of the link is gone", e.AuditID)
			}
			want, err := meta.AuditChainHash(prev, e.Seq, *e.Event)
			if err != nil {
				return brk(BreakHash, e.Seq, e.AuditID, "the link before has no usable hash")
			}
			if want != e.Hash {
				return brk(BreakHash, e.Seq, e.AuditID, "the audit row %d and the link before it hash to %s, the link says %s", e.AuditID, want, e.Hash)
			}
			if cp, ok := cps[e.Seq]; ok && e.Seq != st.AnchorSeq {
				if err := checkSignature(cp, o.Keys); err != nil {
					return brk(BreakCheckpoint, e.Seq, e.AuditID, "%v", err)
				}
				if cp.Hash != e.Hash {
					return brk(BreakCheckpoint, e.Seq, e.AuditID, "the checkpoint was signed for the hash %s, the link says %s", cp.Hash, e.Hash)
				}
				rep.Checkpoints++
			}
			if h, ok := o.Expect[e.Seq]; ok && !strings.EqualFold(h, e.Hash) {
				return brk(BreakExpected, e.Seq, e.AuditID, "expected the hash %s, the link says %s", h, e.Hash)
			}
			prev, seq = e.Hash, e.Seq
			rep.Verified++
		}
	}
	if err := ctx.Err(); err != nil {
		return rep, context.Cause(ctx)
	}
	if seq < st.HeadSeq {
		return brk(BreakTruncated, seq+1, 0, "the chain ends at %d, its head was recorded at %d", seq, st.HeadSeq)
	}
	if prev != st.HeadHash {
		return brk(BreakTruncated, seq, 0, "the last link's hash is %s, the recorded head's is %s", prev, st.HeadHash)
	}
	// The sealer may have gone on meanwhile; a checkpoint past where it is
	// now was signed for links that are gone.
	now, err := o.Store.AuditChainState(ctx)
	if err != nil {
		return rep, err
	}
	if lastCP > now.HeadSeq {
		return brk(BreakTruncated, now.HeadSeq+1, 0, "a checkpoint was signed for the link %d, the chain ends at %d", lastCP, now.HeadSeq)
	}
	for at := range o.Expect {
		if at > st.HeadSeq {
			return brk(BreakExpected, at, 0, "expected a link %d, the chain ends at %d", at, st.HeadSeq)
		}
		if at <= st.AnchorSeq && at != st.AnchorSeq {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("the expected link %d is before the anchor and was not checked", at))
		}
	}

	if _, rep.Unchained, err = o.Store.AuditUnchained(ctx, st.AnchorID, st.LowID); err != nil {
		return rep, err
	}
	last, err := o.Store.ListAudit(ctx, meta.AuditFilter{Newest: true, Limit: 1})
	if err != nil {
		return rep, err
	}
	if len(last) > 0 && last[0].ID > st.LowID {
		if _, rep.Waiting, err = o.Store.AuditUnchained(ctx, max(st.LowID, st.AnchorID), last[0].ID); err != nil {
			return rep, err
		}
	}
	if rep.Unchained > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d audit rows behind the sealer have no link: they became visible long after they were written, or were put in with an old ID", rep.Unchained))
	}
	if !st.Active && rep.Waiting > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("the chain is off: %d newer audit rows are not chained", rep.Waiting))
	}
	rep.OK = true
	return rep, nil
}

// checkSignature reports whether one of keys signed cp.
func checkSignature(cp meta.AuditCheckpoint, keys []ed25519.PublicKey) error {
	for _, k := range keys {
		if bundle.KeyID(k) == cp.KeyID {
			if ed25519.Verify(k, cp.SigningInput(), cp.Signature) {
				return nil
			}
			return fmt.Errorf("the signature of the checkpoint %d does not verify with the key %s", cp.Seq, cp.KeyID)
		}
	}
	return fmt.Errorf("the checkpoint %d is signed by the key %s, which is not trusted", cp.Seq, cp.KeyID)
}

// ChainKeys returns the key that signs checkpoints and the keys they
// verify with, from audit.chain. Without signing keys the first is nil.
func ChainKeys(signingEnvs, trustedFiles []string, getenv func(string) string, readFile func(string) ([]byte, error)) (ed25519.PrivateKey, []ed25519.PublicKey, error) {
	priv, err := bundle.PrivateKeysFromEnv(signingEnvs, getenv)
	if err != nil {
		return nil, nil, fmt.Errorf("audit.chain.signing_key_envs: %w", err)
	}
	var signer ed25519.PrivateKey
	var pubs []ed25519.PublicKey
	for i, k := range priv {
		if i == 0 {
			signer = k
		}
		pub, _ := k.Public().(ed25519.PublicKey)
		pubs = append(pubs, pub)
	}
	for _, f := range trustedFiles {
		b, err := readFile(f)
		if err != nil {
			return nil, nil, fmt.Errorf("audit.chain.trusted_keys: %w", err)
		}
		pub, err := bundle.ParsePublicKey(b)
		if err != nil {
			return nil, nil, fmt.Errorf("audit.chain.trusted_keys: %s: %w", f, err)
		}
		pubs = append(pubs, pub)
	}
	return signer, pubs, nil
}
