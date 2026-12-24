package meta

import (
	"context"
	"time"
)

// Decisions about a held name (HeldName.Decision).
const (
	// HeldPending is a held name no admin has decided about.
	HeldPending = ""
	// HeldApproved is a held name an admin approved: the rule that held it
	// allows it.
	HeldApproved = "approved"
	// HeldRefused is a held name an admin refused: the rule that held it
	// denies it.
	HeldRefused = "refused"
)

// HeldName is one entry of the approval queue of names a
// dependency-confusion rule held as possible typosquats (ADR 0032, as
// amended). Rule, Ecosystem and Name identify it; Name is normalized as
// the rule normalizes it.
type HeldName struct {
	ID        int64
	Rule      string
	Ecosystem string
	Name      string
	// Repo is the proxy repository that last held the name.
	Repo string
	// SimilarTo is the internal name it resembles, Reason the rule's
	// reason, both as of the last hold.
	SimilarTo   string
	Reason      string
	FirstHeldAt time.Time
	LastHeldAt  time.Time
	// Decision is HeldPending, HeldApproved or HeldRefused; DecidedBy,
	// DecidedAt and Note describe the last decision (zero while pending).
	Decision  string
	DecidedBy string
	DecidedAt time.Time
	Note      string
	// Version is the held name generation of the last decision, or 0.
	Version int64
}

// HeldNameRecord is a hold to record (HeldNames.RecordHeldName).
type HeldNameRecord struct {
	Rule, Ecosystem, Name string
	Repo, SimilarTo       string
	Reason                string
	Time                  time.Time
}

// HeldNameDecision is an admin's decision about the held name ID.
type HeldNameDecision struct {
	ID int64
	// Decision is HeldApproved or HeldRefused.
	Decision string
	Actor    string
	Note     string
	Time     time.Time
}

// HeldNameFilter selects held names. Zero fields do not filter, except
// Decision: HeldPending selects the pending names unless All is set.
type HeldNameFilter struct {
	// Decision selects names with this decision.
	Decision string
	// All selects every decision.
	All bool
	// Rule selects the names one rule held.
	Rule string
	// BeforeID returns only names with a smaller ID: the cursor of a
	// newest-first page.
	BeforeID int64
	// Oldest orders the names by ascending ID, the one held first first,
	// and AfterID returns only names with a larger ID: the cursor of a page
	// in that order.
	Oldest  bool
	AfterID int64
	// Limit bounds the page; not positive means DefaultHeldNameLimit.
	Limit int
}

// DefaultHeldNameLimit is the page size of ListHeldNames without a limit.
const DefaultHeldNameLimit = 100

// HeldNames is the approval queue of held names.
type HeldNames interface {
	// RecordHeldName inserts the name, or moves an existing row's
	// LastHeldAt, Repo, SimilarTo and Reason. It never changes a decision
	// or the generation. An invalid record fails with ErrInvalid.
	RecordHeldName(ctx context.Context, r HeldNameRecord) error
	// ListHeldNames returns the names f selects, newest (largest ID)
	// first, or oldest first with f.Oldest. A filter value that is not storable matches nothing.
	ListHeldNames(ctx context.Context, f HeldNameFilter) ([]HeldName, error)
	// GetHeldName returns the name, or an error wrapping ErrNotFound.
	GetHeldName(ctx context.Context, id int64) (HeldName, error)
	// DecideHeldName stores d and returns the name with changed true,
	// moving the generation and setting Version to it. When the stored
	// decision and note already equal d's it writes nothing and returns
	// the name with changed false. A missing name fails with ErrNotFound,
	// an invalid decision with ErrInvalid.
	DecideHeldName(ctx context.Context, d HeldNameDecision) (h HeldName, changed bool, err error)
	// ListHeldNameDecisions returns every decided name, and the generation
	// they are current as of, read in one snapshot.
	ListHeldNameDecisions(ctx context.Context) ([]HeldName, int64, error)
	// HeldNameGeneration returns the generation: 0 before any decision,
	// then one more after each decision that changed something.
	HeldNameGeneration(ctx context.Context) (int64, error)
}

func (r HeldNameRecord) validate() error {
	if r.Rule == "" || r.Ecosystem == "" || r.Name == "" || r.Repo == "" || r.Time.IsZero() {
		return invalid("held name %q: rule, ecosystem, name, repository and time are required", r.Name)
	}
	return checkStorable("held name", "rule", r.Rule, "ecosystem", r.Ecosystem, "name", r.Name,
		"repo", r.Repo, "similar_to", r.SimilarTo, "reason", r.Reason)
}

func (d HeldNameDecision) validate() error {
	switch {
	case d.Decision != HeldApproved && d.Decision != HeldRefused:
		return invalid("held name %d: decision %q is neither %s nor %s", d.ID, d.Decision, HeldApproved, HeldRefused)
	case d.Actor == "" || d.Time.IsZero():
		return invalid("held name %d: actor and time are required", d.ID)
	}
	return checkStorable("held name decision", "actor", d.Actor, "note", d.Note)
}

// ValidateHeldNameRecord reports whether r is a valid hold to record, as
// every HeldNames implementation checks it.
func ValidateHeldNameRecord(r HeldNameRecord) error { return r.validate() }

// ValidateHeldNameDecision reports whether d is a valid decision, as every
// HeldNames implementation checks it.
func ValidateHeldNameDecision(d HeldNameDecision) error { return d.validate() }
