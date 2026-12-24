package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/version"
)

// AllRepos is the Approval.Repo that covers every repository.
const AllRepos = "*"

// Approval lets named packages past named rules (ADR 0024, as amended):
// the one way a version a rule refuses is served without dry-run.
type Approval struct {
	// ID names the approval in decision reasons and the audit log.
	// Required, and unique within a source.
	ID string
	// Repo is the repository the approval applies to, or AllRepos.
	Repo string
	// Ecosystem limits the approval to one ecosystem; "" means any.
	Ecosystem string
	// Package is a package name pattern (config.MatchPathPattern syntax,
	// as a licence rule's exceptions).
	Package string
	// Versions are the exact versions approved. Empty makes this a name
	// approval: it covers every version of the matching packages, and
	// bypasses only the rules whose type is RuleType.NameApprovable. A
	// version is compared as its ecosystem spells it (namesVersion). A
	// Maven SNAPSHOT version names whatever builds are published under it,
	// so for a timestamped build (ADR 0078) it covers no more than a name
	// approval does; the build's own version names the build. A Conan
	// version is likewise one of recipe revisions (ADR 0110).
	Versions []string
	// Rules are the names of the rules the approval bypasses; none on a
	// waiver.
	Rules []string
	// Advisory makes the approval a waiver (ADR 0101): it bypasses no rule,
	// but the rules that judge vulnerabilities (RuleType.Waivable) leave
	// the findings of this advisory out, by ID or alias in any case.
	// Without Versions it covers every version of the matching packages:
	// what it lets through is bounded by the advisory.
	Advisory string
	// KnownExploited is whether the waiver still holds for a rule with a
	// condition on known exploitation once the advisory meets that.
	KnownExploited bool
	// Reason says why, for the decision reason and the audit log.
	Reason string
	// Expires is when the approval stops applying.
	Expires time.Time
}

// Validate reports what is missing or malformed in a.
func (a Approval) Validate() error {
	switch {
	case a.ID == "":
		return fmt.Errorf("approval: id is required")
	case a.Repo == "":
		return fmt.Errorf("approval %s: repository is required (%q for all)", a.ID, AllRepos)
	case a.Package == "":
		return fmt.Errorf("approval %s: package pattern is required", a.ID)
	case len(a.Rules) == 0 && a.Advisory == "":
		return fmt.Errorf("approval %s: at least one rule is required", a.ID)
	case len(a.Rules) > 0 && a.Advisory != "":
		return fmt.Errorf("approval %s: a waiver of an advisory names no rules", a.ID)
	case a.KnownExploited && a.Advisory == "":
		return fmt.Errorf("approval %s: known exploitation is accepted only for an advisory", a.ID)
	case strings.TrimSpace(a.Reason) == "":
		return fmt.Errorf("approval %s: reason is required", a.ID)
	case strings.ContainsRune(a.Reason, 0) || strings.ContainsRune(a.ID, 0):
		// The metadata store refuses NUL in a decision or audit reason.
		return fmt.Errorf("approval %q: id and reason must not contain NUL", a.ID)
	case a.Expires.IsZero():
		return fmt.Errorf("approval %s: expiry is required", a.ID)
	}
	if err := config.ValidatePathPattern(a.Package); err != nil {
		return fmt.Errorf("approval %s: package: %w", a.ID, err)
	}
	if slices.Contains(a.Versions, "") || slices.Contains(a.Rules, "") {
		return fmt.Errorf("approval %s: empty version or rule name", a.ID)
	}
	return nil
}

// ApprovalSource is the current set of approvals, from the configuration
// and the runtime store. Approvals is called for every evaluation, before
// the decision cache is read, so it must answer from memory. An engine
// ignores an approval that fails Validate.
type ApprovalSource interface {
	Approvals() []Approval
}

// StaticApprovals is an ApprovalSource that never changes (the approvals
// of the YAML configuration).
type StaticApprovals []Approval

// Approvals implements ApprovalSource.
func (s StaticApprovals) Approvals() []Approval { return s }

// covers reports whether a applies to the version c in repo at now. exact
// reports that a names c's version.
func (a Approval) covers(repo string, c coord.Coordinates, now time.Time) (ok, exact bool) {
	if a.Repo != AllRepos && a.Repo != repo {
		return false, false
	}
	if a.Ecosystem != "" && a.Ecosystem != c.Ecosystem {
		return false, false
	}
	if !a.Expires.After(now) || a.Validate() != nil {
		return false, false
	}
	pattern := a.Package
	if c.Ecosystem == config.FormatNuGet {
		// Coordinates have the id in lowercase; people write it as its
		// author does, and case never tells two NuGet packages apart.
		pattern = strings.ToLower(pattern)
	}
	if !config.MatchPathPattern(pattern, c.Name) {
		return false, false
	}
	exact = a.namesVersion(c)
	if s := snapshotOf(c); s != "" && slices.Contains(a.Versions, s) {
		return true, exact
	}
	return len(a.Versions) == 0 || exact, exact
}

// namesVersion reports whether a lists c's version. Versions are compared as
// written, except where an ecosystem has several spellings of one release:
// for PyPI, "1.0.post1", "1.0-1" and "1.0.0.post1" are the same release to
// pip and to the index (PEP 440 normalisation, version.PEP440Release, which
// a hosted PyPI repository keys a release by), so an approval of one covers
// the others; and for NuGet, "1.0", "1.0.0.0" and "1.0.0+build" are one
// version (version.NuGet). No other ecosystem is normalised: Maven's "1.0"
// and "1.0.0" order equal but are different artifacts, and npm, Cargo and Go
// registries serve only canonical versions. A version that does not parse
// matches only as written, so normalising never widens an approval to
// another release.
func (a Approval) namesVersion(c coord.Coordinates) bool {
	if slices.Contains(a.Versions, c.Version) {
		return true
	}
	if c.Ecosystem == config.FormatNuGet {
		return slices.ContainsFunc(a.Versions, func(v string) bool {
			n, err := version.CompareNuGet(v, c.Version)
			return err == nil && n == 0
		})
	}
	if c.Ecosystem != config.FormatPyPI || len(a.Versions) == 0 {
		return false
	}
	want, ok := version.PEP440Release(c.Version)
	if !ok {
		return false
	}
	for _, v := range a.Versions {
		if got, ok := version.PEP440Release(v); ok && got == want {
			return true
		}
	}
	return false
}

// approvalsFor returns the approvals that could change the engine's answer
// for c at now: live, covering c, and naming a rule of this engine that
// they may bypass. They are in source order.
func (e *Engine) approvalsFor(c coord.Coordinates, now time.Time) []Approval {
	if e.approvals == nil {
		return nil
	}
	return e.approvalsAmong(e.approvals.Approvals(), c, now)
}

// approvalsAmong is approvalsFor over all, one reading of the source.
func (e *Engine) approvalsAmong(all []Approval, c coord.Coordinates, now time.Time) []Approval {
	var out []Approval
	for _, a := range all {
		ok, exact := a.covers(e.repo, c, now)
		if !ok {
			continue
		}
		if e.heeds(a, exact) {
			out = append(out, a)
		}
	}
	return out
}

// heeds reports whether a, whose scope covers a version the engine judges,
// can change what one of its rules makes of it; exact is whether a names
// the version. A waiver counts for a dry-run rule too: it changes what the
// rule finds, not whether the finding refuses.
func (e *Engine) heeds(a Approval, exact bool) bool {
	return slices.ContainsFunc(e.rules, func(r boundRule) bool {
		if a.Advisory != "" {
			return r.typ.Waivable
		}
		return !r.cfg.DryRun && slices.Contains(a.Rules, r.cfg.Name) && (exact || r.typ.NameApprovable)
	})
}

// approvalFor returns the first of as that bypasses the rule r for c.
func approvalFor(as []Approval, r boundRule, c coord.Coordinates) (Approval, bool) {
	for _, a := range as {
		if slices.Contains(a.Rules, r.cfg.Name) && (r.typ.NameApprovable || a.namesVersion(c)) {
			return a, true
		}
	}
	return Approval{}, false
}

// approvalToken identifies as for the decision cache key: adding, changing,
// revoking or expiring an approval that covers a version changes the token,
// so the decisions cached for that version, and only those, are missed.
func approvalToken(as []Approval) string {
	h := sha256.New()
	for _, a := range as {
		fmt.Fprintf(h, "%q %q %q %q %q %q %q %d\n", a.ID, a.Repo, a.Ecosystem, a.Package, a.Versions, a.Rules, a.Reason, a.Expires.UnixMicro())
		if a.Advisory != "" {
			fmt.Fprintf(h, "waives %q %t\n", a.Advisory, a.KnownExploited)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ApprovalState identifies the live approvals that could change the
// engine's answer for some version of the package name in ecosystem, or
// for any package of the ecosystem when name is "". It is "" when there
// are none, and changes when such an approval is added, changed, revoked
// or expires.
//
// A format handler that caches something rendered from many decisions (a
// filtered version listing) makes it part of that cache's key beside
// RuleSetHash, so the rendering follows an approval as the decisions
// under it do (ADR 0052 decision 5).
func (e *Engine) ApprovalState(ecosystem, name string) string {
	if e.approvals == nil {
		return ""
	}
	now := e.now()
	var live []Approval
	for _, a := range e.approvals.Approvals() {
		if (a.Repo != AllRepos && a.Repo != e.repo) || (a.Ecosystem != "" && a.Ecosystem != ecosystem) ||
			!a.Expires.After(now) || a.Validate() != nil || (name != "" && !config.MatchPathPattern(a.Package, name)) {
			continue
		}
		if e.heeds(a, len(a.Versions) > 0) {
			live = append(live, a)
		}
	}
	if len(live) == 0 {
		return ""
	}
	return approvalToken(live)
}
