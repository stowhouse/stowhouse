package meta

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"time"
)

const (
	// ActionAuditCheckpoint records a signed checkpoint of the audit log's
	// hash chain (ADR 0146). Its Coordinates are {audit, chain}, Principal
	// is AuditPrincipalSystem and Reason is the checkpoint: seq, hash, time,
	// key and signature. The event is itself chained and forwarded, so a
	// receiver keeps what the database cannot be made to forget.
	ActionAuditCheckpoint = "audit_checkpoint"

	// LockAuditChain is held by the replica that seals the audit log.
	LockAuditChain = "audit-chain"

	// AuditChainHashSize is the size of a link's hash, in bytes.
	AuditChainHashSize = sha256.Size
)

// AuditChainGenesis is the hash before the first link, in hex.
var AuditChainGenesis = hex.EncodeToString(make([]byte, AuditChainHashSize))

// AuditChainState is where the audit log's hash chain stands.
type AuditChainState struct {
	// Active is whether rows are being chained.
	Active bool
	// LowID: every audit row with an ID up to it that was visible when the
	// sealer passed has a link.
	LowID int64
	// HeadSeq and HeadHash (hex) are the last link, HeadMaxID the largest
	// audit ID that has one. HeadSeq 0 is an empty chain.
	HeadSeq   int64
	HeadHash  string
	HeadMaxID int64
	// AnchorSeq is the checkpoint the chain starts at, 0 for the genesis;
	// rows with an ID up to AnchorID may have lost their link to retention.
	AnchorSeq, AnchorID int64
	// CheckpointSeq and CheckpointAt are the newest checkpoint, zero for
	// none.
	CheckpointSeq int64
	CheckpointAt  time.Time
	// Now is the store's time.
	Now time.Time
}

// AuditChainEntry is one link: Seq, the audit row it is about and Hash (hex).
// Event is nil when the row is gone.
type AuditChainEntry struct {
	Seq     int64
	AuditID int64
	Hash    string
	Event   *AuditEvent
}

// AuditChainLink is the place of an audit row in the chain.
type AuditChainLink struct {
	Seq  int64
	Hash string
}

// AuditCheckpoint is a signed statement that the link Seq had Hash at Time.
type AuditCheckpoint struct {
	Seq   int64
	Hash  string // hex
	MaxID int64
	// Time is the store's time when the checkpoint was made: every row up
	// to Seq was written before it.
	Time      time.Time
	KeyID     string
	Signature []byte
}

// SigningInput is what a checkpoint's signature is over.
func (c AuditCheckpoint) SigningInput() []byte {
	return []byte("stowhouse audit checkpoint v1\n" + strconv.FormatInt(c.Seq, 10) + "\n" + c.Hash + "\n" +
		strconv.FormatInt(c.MaxID, 10) + "\n" + auditChainTime(c.Time) + "\n")
}

// Validate reports whether a store takes the checkpoint.
func (c AuditCheckpoint) Validate() error {
	if c.Seq <= 0 || len(c.Hash) != 2*AuditChainHashSize || c.Time.IsZero() || c.KeyID == "" || !storable(c.KeyID) || len(c.Signature) == 0 {
		return invalid("audit checkpoint %d: seq, hash, time, key and signature are required", c.Seq)
	}
	if _, err := hex.DecodeString(c.Hash); err != nil {
		return invalid("audit checkpoint %d: the hash is not hex", c.Seq)
	}
	return nil
}

// AuditChain is the audit log's hash chain (ADR 0146): a single chain that
// one replica at a time extends over rows every replica has written.
type AuditChain interface {
	AuditLog
	Locker
	// SetAuditChainActive records whether rows are being chained, which
	// decides what retention may delete.
	SetAuditChainActive(ctx context.Context, active bool) error
	// AuditChainState returns where the chain stands.
	AuditChainState(ctx context.Context) (AuditChainState, error)
	// SealAudit gives up to limit audit rows that have no link one, in the
	// order of their IDs, and returns how many. settledID is an ID no
	// insert that started before it is still running at: the store
	// remembers that rows up to it need no second look. All or nothing.
	SealAudit(ctx context.Context, settledID int64, limit int) (int, error)
	// AuditChainEntries returns up to limit links after afterSeq, in order.
	AuditChainEntries(ctx context.Context, afterSeq int64, limit int) ([]AuditChainEntry, error)
	// AuditChainLinks returns the links of the audit rows ids that have
	// one, and the state's LowID.
	AuditChainLinks(ctx context.Context, ids []int64) (map[int64]AuditChainLink, int64, error)
	// AuditUnchained counts the audit rows with an ID after afterID and up
	// to throughID that have no link, and returns the first.
	AuditUnchained(ctx context.Context, afterID, throughID int64) (first, n int64, err error)
	// PutAuditCheckpoint stores a checkpoint of the chain's head. It
	// returns ErrConflict when the head is not the checkpoint's any more.
	PutAuditCheckpoint(ctx context.Context, c AuditCheckpoint) error
	// AuditCheckpoints returns up to limit checkpoints at or after fromSeq,
	// in order.
	AuditCheckpoints(ctx context.Context, fromSeq int64, limit int) ([]AuditCheckpoint, error)
	// AdvanceAuditAnchor moves the anchor to the newest checkpoint made
	// before cutoff and deletes the links up to it and the checkpoints
	// before it, so that retention may delete their rows. It does nothing
	// while the chain is not active.
	AdvanceAuditAnchor(ctx context.Context, cutoff time.Time) (AuditChainState, error)
}

func auditChainTime(t time.Time) string {
	return toDB(t).UTC().Format("2006-01-02T15:04:05.000000Z")
}

// chained is what a link's hash covers of an audit row, in this order.
type chained struct {
	Seq       int64  `json:"seq"`
	ID        int64  `json:"id"`
	Time      string `json:"time"`
	Repo      string `json:"repo"`
	Action    string `json:"action"`
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Decision  string `json:"decision"`
	Rule      string `json:"rule"`
	Reason    string `json:"reason"`
	DryRun    bool   `json:"dry_run"`
	ClientIP  string `json:"client_ip"`
	Principal string `json:"principal"`
	Owner     int64  `json:"owner"`
	Asked     string `json:"asked"`
	AgentRun  int64  `json:"agent_run"`
	AgentName string `json:"agent_name"`
	RunID     string `json:"run_id"`
}

// AuditChainHash returns the hash (hex) of the link seq for the audit row e
// after the link with the hash prev (hex): the SHA-256 of prev's 32 bytes
// followed by the row as one line of JSON, with the fields of the type
// chained in its order, the time in UTC with six decimals, and no escaping
// of <, > and &.
func AuditChainHash(prev string, seq int64, e AuditEvent) (string, error) {
	p, err := hex.DecodeString(prev)
	if err != nil || len(p) != AuditChainHashSize {
		return "", fmt.Errorf("meta: audit chain: the previous hash is not %d bytes of hex", AuditChainHashSize)
	}
	c := e.Coordinates
	var b bytes.Buffer
	b.Write(p)
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(chained{Seq: seq, ID: e.ID, Time: auditChainTime(e.Time), Repo: e.Repo, Action: e.Action,
		Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version, Decision: e.Decision, Rule: e.Rule, Reason: e.Reason,
		DryRun: e.DryRun, ClientIP: e.ClientIP, Principal: e.Principal, Owner: e.OwnerUserID, Asked: e.Asked,
		AgentRun: e.AgentRun, AgentName: e.AgentName, RunID: e.RunID}); err != nil {
		return "", fmt.Errorf("meta: audit chain: %w", err)
	}
	sum := sha256.Sum256(bytes.TrimSuffix(b.Bytes(), []byte("\n")))
	return hex.EncodeToString(sum[:]), nil
}
