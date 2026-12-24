package policy

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// Rule types are registered rather than switched on (ADR 0024): a rule
// type is a RegisterRule call next to its implementation, and a matching
// config.RegisterRuleType for its configuration. New builds each
// configured rule through the registry.

// Rule is one configured rule's implementation.
type Rule interface {
	// Evaluate decides for in.Coordinates at in.Stage. An error means the
	// rule could not decide; the rule's on_error then decides.
	Evaluate(ctx context.Context, in *Input) (Outcome, error)
	// StateToken identifies the external data the rule's answer for c
	// depends on (a feed's version, a trusted root, a scan ID), or "" if
	// it depends on nothing but c, the version facts, the rule's
	// configuration and the clock. It is folded into the decision cache
	// key, so a new token misses every decision the old one made.
	StateToken(ctx context.Context, c coord.Coordinates) (string, error)
}

// ContentRule is implemented by a rule that judges an artifact by its
// bytes, and not only by its digest or its version: a signature rule that
// checks a detached OpenPGP signature. See Engine.NeedsContent.
type ContentRule interface {
	// NeedsContent reports whether the rule reads the content of the
	// artifacts of ecosystem.
	NeedsContent(ecosystem string) bool
}

// Outcome is what a rule concluded.
type Outcome struct {
	Verdict Verdict
	// Reason explains the verdict to a person.
	Reason string
	// ValidUntil is when the verdict would change on its own (a min-age
	// refusal becoming an allow), or zero if it would not. It bounds the
	// cached decision's expiry.
	ValidUntil time.Time
	// Waivers are the IDs of the waivers without which the rule would have
	// refused more, or anything.
	Waivers []string
	// Advisories are the advisories a rule that is Waivable refuses for, the
	// first two at most: with one, a waiver of it is an answer.
	Advisories []RefusedAdvisory
}

// RefusedAdvisory is an advisory a rule refuses a version for.
type RefusedAdvisory struct {
	// ID is the advisory's identifier.
	ID string
	// KnownExploited is whether the rule refuses because KEV lists it, so
	// that only a waiver that accepts known exploitation holds.
	KnownExploited bool
}

// RuleDeps is what the Engine hands a rule constructor.
type RuleDeps struct {
	// Repo is Options.Repo, the repository the rule judges for.
	Repo string
	// Store is Options.Store.
	Store Store
	// Facts is Options.Facts; nil when the server stores no facts.
	Facts Facts
	// Now is the Engine's clock.
	Now func() time.Time
	// feeds is the Engine's OSV feed state cache, shared by its
	// osv-malicious rules.
	feeds *feedCache
	// advisories is the Engine's cache of OSV vulnerability records, shared
	// by its osv-vulnerability rules; nil when Options.Store has none.
	advisories *advisoryCache
	// Exploits reads the exploit feeds, for rules that judge
	// vulnerabilities; nil when Options.Store has none.
	Exploits *ExploitSource
	// claims is the Engine's hosted claims cache, shared by its
	// dependency-confusion rules; nil when Options.Claims is nil.
	claims *claimCache
	// reviews is Options.Reviews, the approval queue of held names.
	reviews ReviewSource
	// sboms is Options.SBOMs, for licence rules.
	sboms SBOMLicences
	// DockerHub is Options.DockerHub.
	DockerHub bool
}

// RuleType describes one rule type to the Engine.
type RuleType struct {
	// New builds the rule for cfg, a rule of this type that passed
	// config.Validate. Required.
	New func(cfg config.Rule, deps RuleDeps) (Rule, error)
	// Stages are the stages at which the rule is evaluated. At any other
	// stage it is skipped: it neither runs nor appears in Result.Rules.
	// Empty means every stage.
	Stages []Stage
	// StageInvariant declares that the rule answers the same at
	// StageMetadata and StageArtifact. When every rule of a repository
	// declares it, a decision cached by a metadata listing serves the
	// download that follows; otherwise the stage is part of the cache key.
	// A type that applies at only one of those two stages cannot declare
	// it: RegisterRule panics.
	StageInvariant bool
	// Uploads makes EvaluateUpload apply the rule to an artifact file,
	// with the file's upload time as the publish time.
	Uploads bool
	// NeedsFacts declares that the rule reads stored facts
	// (Input.StoredFacts). New refuses such a rule when Options.Facts is
	// nil, so a server without the facts fails at startup, naming the
	// rule, instead of failing every request through on_error.
	NeedsFacts bool
	// NameApprovable declares that the rule judges time or trust rather
	// than the artifact itself (min-age), so an Approval of a package name
	// pattern may bypass it. Any other rule yields only to an approval
	// that names the exact version.
	NameApprovable bool
	// Waivable declares that the rule judges advisories one by one and
	// leaves out those Input.Waivers names, so that a waiver is part of
	// the key its decisions are cached under (ADR 0101).
	Waivable bool
}

var registry struct {
	mu    sync.RWMutex
	types map[string]RuleType
}

// RegisterRule makes the rule type name available to New. It is meant to
// be called from an init function and panics on an empty or duplicate
// name, a missing constructor, or StageInvariant on a type that applies at
// only one of StageMetadata and StageArtifact (its decisions there could
// not be shared).
func RegisterRule(name string, t RuleType) {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	switch {
	case name == "":
		panic("policy: RegisterRule: empty name")
	case t.New == nil:
		panic(fmt.Sprintf("policy: RegisterRule(%q): no constructor", name))
	case t.StageInvariant && t.appliesAt(StageMetadata) != t.appliesAt(StageArtifact):
		panic(fmt.Sprintf("policy: RegisterRule(%q): StageInvariant, but applies at only one of the metadata and artifact stages", name))
	}
	if _, dup := registry.types[name]; dup {
		panic(fmt.Sprintf("policy: RegisterRule(%q): already registered", name))
	}
	if registry.types == nil {
		registry.types = map[string]RuleType{}
	}
	registry.types[name] = t
}

// RuleTypeNames returns the registered rule types' names, sorted. Every
// name config.RuleTypes lists must be here too, or a rule that validates
// cannot be built.
func RuleTypeNames() []string {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	names := make([]string, 0, len(registry.types))
	for n := range registry.types {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

func lookupRule(name string) (RuleType, bool) {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	t, ok := registry.types[name]
	return t, ok
}

// Waivable reports whether the rule type name is RuleType.Waivable.
func Waivable(name string) bool {
	t, ok := lookupRule(name)
	return ok && t.Waivable
}

// appliesAt reports whether a rule of type t is evaluated at stage s.
func (t RuleType) appliesAt(s Stage) bool {
	return len(t.Stages) == 0 || slices.Contains(t.Stages, s)
}

// The built-in rule types. None judges a publish: a version's age and its
// OSV advisories are about the upstream registry's copy, and a hosted
// repository's reads still apply them (ADR 0018).
func init() {
	notAtPublish := []Stage{StageMetadata, StageArtifact, StagePromote}
	RegisterRule(config.RuleMinAge, RuleType{
		New: func(cfg config.Rule, deps RuleDeps) (Rule, error) {
			if cfg.MinAge <= 0 {
				return nil, fmt.Errorf("min_age must be positive")
			}
			return minAge{min: cfg.MinAge.Std(), repo: deps.Repo, seen: deps.Store}, nil
		},
		Stages:         notAtPublish,
		StageInvariant: true,
		Uploads:        true,
		NameApprovable: true,
	})
	RegisterRule(config.RuleOSVMalicious, RuleType{
		New: func(_ config.Rule, d RuleDeps) (Rule, error) {
			return &osvMalicious{store: d.Store, feeds: d.feeds}, nil
		},
		Stages:         notAtPublish,
		StageInvariant: true,
	})
	RegisterRule(config.RuleOSVVulnerability, RuleType{
		New:            newOSVVulnerability,
		Stages:         notAtPublish,
		StageInvariant: true,
		Waivable:       true,
	})
}
