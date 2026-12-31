package format

import (
	"crypto/sha256"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/policy"
)

// Bounds of an AuditMemory.
const (
	// AuditMemoryTTL is how long a refusal found while filtering is not
	// audited again.
	AuditMemoryTTL = 24 * time.Hour
	// MaxAuditMemory bounds the refusals remembered: 16 bytes of key and
	// a time each, some tens of MiB at most.
	MaxAuditMemory = 1 << 19
)

// AuditMemory remembers which refusals the handler audited while
// filtering metadata, so an evaluation repeated every few minutes audits
// a version's refusal once per AuditMemoryTTL rather than every time. A
// refusal is the version, its verdict, the rule that decided it (or the
// dry-run rules that would have) and the rule set: a different outcome,
// or any change of the rules, is audited at once. It is per replica and
// in memory, so a restarted replica audits each standing refusal once
// more. Refusals of a download are not passed through it: each refused
// request for a file is audited.
type AuditMemory struct {
	mu sync.Mutex
	m  map[[16]byte]int64 // by key: the unix time the memory of it ends
}

// First reports whether res was not audited under ruleSet within
// AuditMemoryTTL before now, and remembers it.
func (a *AuditMemory) First(res policy.Result, ruleSet string, now time.Time) bool {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		res.Coordinates.String(), string(res.Verdict), res.Rule, strings.Join(res.DryRunFindings, ","), ruleSet,
	}, "\x00")))
	key := [16]byte(sum[:16])
	a.mu.Lock()
	defer a.mu.Unlock()
	if until, ok := a.m[key]; ok && now.Unix() < until {
		return false
	}
	if len(a.m) >= MaxAuditMemory {
		for k, until := range a.m {
			if now.Unix() >= until {
				delete(a.m, k)
			}
		}
		if len(a.m) >= MaxAuditMemory {
			// Nothing has expired: forget everything rather than grow.
			// The cost is one more audit event per standing refusal.
			a.m = nil
		}
	}
	if a.m == nil {
		a.m = map[[16]byte]int64{}
	}
	a.m[key] = now.Add(AuditMemoryTTL).Unix()
	return true
}
