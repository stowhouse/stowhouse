package policy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// The dependency-confusion rule (ADR 0032) keeps a public proxy from
// serving a package under an internal name: a name matching the rule's
// internal_names patterns, a name a hosted repository of the same format
// has claimed (hosted_claims), and, unless similar_to_internal is off, a
// name one edit away from an internal one (a typosquat), which it holds
// or denies.

// ClaimSource lists the names the hosted repositories of an ecosystem have
// claimed, for the dependency-confusion rule's hosted_claims. The server's
// implementation asks the metadata store for the claims of the hosted
// repositories of that format it serves now. Implementations must be safe
// for concurrent use.
type ClaimSource interface {
	// HostedClaims returns the claims of every hosted repository whose
	// format is ecosystem (a coordinates ecosystem), in any order.
	HostedClaims(ctx context.Context, ecosystem string) ([]meta.HostedClaim, error)
	// ClaimGeneration changes whenever this process writes or releases a
	// claim. A cached claim set loaded under another generation is not
	// reused, so a name this replica has just claimed is refused by its
	// proxies at once; other replicas see it within DefaultClaimSetTTL.
	ClaimGeneration() uint64
}

// ClaimPrivacy is implemented by a ClaimSource that keeps some claims from
// the readers of some proxies: a refusal is shown to whoever asked for the
// package, and a proxy open to anonymous reads must not tell them what a
// closed hosted repository holds (ADR 0070). It answers from memory.
type ClaimPrivacy interface {
	// ClaimHidden reports whether a refusal by the proxy reader must not
	// name the hosted repository repo or a package name it claims.
	ClaimHidden(reader, repo string) bool
}

// ReviewSource is the approval queue of held names (ADR 0032, as
// amended): where a rule that holds a possible typosquat puts it for an
// admin, and what the admins decided. Implementations must be safe for
// concurrent use and answer from memory: they are called on every
// evaluation of a similar name.
type ReviewSource interface {
	// Review returns the decision about name (normalized) in ecosystem,
	// held by the rule named rule; the zero Review while pending.
	Review(rule, ecosystem, name string) Review
	// Held records that the rule held a name. It must not block.
	Held(r meta.HeldNameRecord)
}

// Review is an admin's decision about a held name.
type Review struct {
	// Decision is meta.HeldPending, meta.HeldApproved or meta.HeldRefused.
	Decision string
	// By is the admin who decided.
	By string
}

// ErrNoClaims is wrapped by the error New returns for a hosted_claims rule
// when Options.Claims is nil.
var ErrNoClaims = errors.New("policy: no hosted claims source")

const (
	// DefaultClaimSetTTL is how long an engine reuses the claimed names it
	// loaded for an ecosystem, unless the source's ClaimGeneration moves.
	// It bounds how long after another replica claims a new name a proxy
	// may still serve the public package of that name, and how often each
	// engine with a hosted_claims rule queries the claims.
	DefaultClaimSetTTL = 30 * time.Second
	// claimErrorTTL is how long a failed load is answered from the cache,
	// so a sick database gets one query per ecosystem per engine in that
	// time rather than one per evaluation.
	claimErrorTTL = 2 * time.Second
	// claimLoadTimeout bounds one load, which runs detached from the
	// evaluation that started it (its waiters may be other requests).
	claimLoadTimeout = 30 * time.Second
)

func init() {
	RegisterRule(config.RuleDependencyConfusion, RuleType{
		New:            newDepConf,
		Stages:         []Stage{StageMetadata, StageArtifact},
		StageInvariant: true,
	})
}

// depConf is a dependency-confusion rule.
type depConf struct {
	patterns []string
	// literal indexes the internal_names entries without wildcards, for
	// similarity.
	literal *nameIndex
	// claims is the engine's claim cache, or nil when hosted_claims is
	// off.
	claims  *claimCache
	similar string
	allow   []string
	// name and repo identify the rule and its repository in the queue;
	// reviews is the queue, or nil when the rule does not hold names or
	// the engine has none.
	name, repo string
	reviews    ReviewSource
	// dockerHub is RuleDeps.DockerHub: the rule also judges an oci name
	// "library/<name>" as "<name>" (ociOfficialAlias).
	dockerHub bool
}

func newDepConf(cfg config.Rule, d RuleDeps) (Rule, error) {
	p, _ := cfg.Params.(*config.DependencyConfusion)
	if p == nil {
		return nil, fmt.Errorf("the %s parameter block is required", config.RuleDependencyConfusion)
	}
	r := &depConf{patterns: p.InternalNames, literal: newNameIndex(), similar: p.Similar(), allow: p.AllowSimilar, name: cfg.Name, repo: d.Repo,
		dockerHub: d.DockerHub}
	if r.similar == config.SimilarHold {
		r.reviews = d.reviews
	}
	for _, n := range p.InternalNames {
		if config.IsLiteralName(n) {
			r.literal.add(n)
		}
	}
	if p.HostedClaims {
		if d.claims == nil {
			return nil, fmt.Errorf("hosted_claims: %w", ErrNoClaims)
		}
		r.claims = d.claims
	}
	return r, nil
}

// depConfMatch is what the rule found about one name.
type depConfMatch struct {
	outcome Outcome
	// token identifies the claim- and review-dependent part of the
	// finding, for StateToken.
	token string
	// name is the normalized name and similarTo the internal name it
	// resembles, when it resembles one.
	name, similarTo string
}

func (r *depConf) Evaluate(ctx context.Context, in *Input) (Outcome, error) {
	m, err := r.match(ctx, in.Coordinates)
	if err == nil && m.outcome.Verdict == Hold && r.reviews != nil && !inquiry.Active(ctx) {
		r.reviews.Held(meta.HeldNameRecord{Rule: r.name, Ecosystem: in.Coordinates.Ecosystem, Name: m.name, Repo: r.repo,
			SimilarTo: m.similarTo, Reason: m.outcome.Reason, Time: in.Now})
	}
	return m.outcome, err
}

// StateToken is "" for a rule that reads neither the claims nor the
// review decisions: its answer depends on the name and its configuration
// only. Otherwise it names what the claims and decisions say about this
// name (claimed, similar to which internal name and what was decided, or
// neither), so a new claim or decision misses exactly the cached
// decisions it changes.
func (r *depConf) StateToken(ctx context.Context, c coord.Coordinates) (string, error) {
	if r.claims == nil && r.reviews == nil {
		return "", nil
	}
	m, err := r.match(ctx, c)
	if err != nil {
		return "", err
	}
	return m.token, nil
}

func (r *depConf) match(ctx context.Context, c coord.Coordinates) (depConfMatch, error) {
	eco := c.Ecosystem
	n := normalizeName(eco, c.Name)
	// alias is the other name of the same image on Docker Hub, or "".
	// Everything the rule asks of n it asks of alias too: the patterns,
	// the claims, the names n may resemble and allow_similar.
	alias := r.alias(eco, n)
	for _, pat := range r.patterns {
		if matchName(eco, pat, n) || alias != "" && matchName(eco, pat, alias) {
			return depConfMatch{outcome: Outcome{Verdict: Deny, Reason: fmt.Sprintf(
				"%s matches internal name pattern %q: a public package under an internal name is refused (dependency confusion)", r.quote(n, alias), pat)},
				token: "pattern"}, nil
		}
	}
	var claims *claimSet
	if r.claims != nil {
		var err error
		if claims, err = r.claims.get(ctx, eco); err != nil {
			return depConfMatch{}, err
		}
		repos := claims.repos[n]
		if len(repos) == 0 && alias != "" {
			repos = claims.repos[alias]
		}
		if len(repos) > 0 {
			by, state := "a hosted repository", "claimed;hidden"
			if shown := r.shown(repos); len(shown) > 0 {
				by = "hosted " + plural(len(shown), "repository", "repositories") + " " + strings.Join(shown, ", ")
				state = "claimed"
				if len(shown) < len(repos) {
					state += ";by=" + strings.Join(shown, ",")
				}
			}
			return depConfMatch{outcome: Outcome{Verdict: Deny, Reason: fmt.Sprintf(
				"%s is claimed by %s: a public package under an internal name is refused (dependency confusion)", quoteName(n), by)},
				token: state}, nil
		}
	}
	if r.similar != config.SimilarOff && !r.allowed(eco, n) && (alias == "" || !r.allowed(eco, alias)) {
		// A proxy of Docker Hub judges <proxy>/alpinr as
		// "library/alpinr": compared as the name the client asked for,
		// it is one edit from an internal "alpine".
		similar := func(x *nameIndex) []string {
			near := x.similar(n)
			if len(near) == 0 && alias != "" {
				near = x.similar(alias)
			}
			return near
		}
		near := similar(r.literal)
		var like, hidden string
		if len(near) > 0 {
			like = fmt.Sprintf("internal name %q (listed in internal_names)", near[0])
		} else if claims != nil {
			if near = similar(claims.index); len(near) > 0 {
				repos := claims.repos[near[0]]
				switch shown := r.shown(repos); {
				case len(shown) == 0:
					like, hidden = "an internal name (claimed by a hosted repository)", ";hidden"
				default:
					like = fmt.Sprintf("internal name %q (claimed by hosted %s)", near[0], strings.Join(shown, ", "))
					if len(shown) < len(repos) {
						hidden = ";by=" + strings.Join(shown, ",")
					}
				}
			}
		}
		if len(near) > 0 {
			v, what, st := Hold, "held until an operator approves it in the held names queue or lists it in allow_similar", "similar="+near[0]+hidden
			if r.similar == config.SimilarDeny {
				v, what = Deny, "refused"
			}
			if r.reviews != nil {
				switch rv := r.reviews.Review(r.name, eco, n); rv.Decision {
				case meta.HeldApproved:
					v, what, st = Allow, "approved by "+rv.By+inHeldQueue, st+";approved"
				case meta.HeldRefused:
					v, what, st = Deny, "refused by "+rv.By+inHeldQueue, st+";refused"
				}
			}
			return depConfMatch{outcome: Outcome{Verdict: v, Reason: fmt.Sprintf(
				"%s is one edit from %s, a possible typosquat: %s", quoteName(n), like, what)},
				token: st, name: n, similarTo: near[0]}, nil
		}
	}
	reason := "not an internal name"
	if claims != nil {
		reason += fmt.Sprintf(", and no hosted %s repository claims it", eco)
	}
	return depConfMatch{outcome: Outcome{Verdict: Allow, Reason: reason}, token: "none"}, nil
}

// inHeldQueue ends the reason of a name an operator decided on.
const inHeldQueue = " in the held names queue"

// HeldName reports whether a refusal by a rule of type ruleType is one the
// held names queue (ADR 0032) decides: the name is held, or was refused
// there.
func HeldName(ruleType string, v Verdict, reason string) bool {
	return ruleType == config.RuleDependencyConfusion && (v == Hold || v == Deny && strings.HasSuffix(reason, inHeldQueue))
}

// shown is repos, which claim a name, without those a refusal by this
// rule's repository must not name (ClaimPrivacy).
func (r *depConf) shown(repos []string) []string {
	p, ok := r.claims.src.(ClaimPrivacy)
	if !ok {
		return repos
	}
	return slices.DeleteFunc(slices.Clone(repos), func(repo string) bool { return p.ClaimHidden(r.repo, repo) })
}

func (r *depConf) allowed(eco, n string) bool {
	for _, pat := range r.allow {
		if matchName(eco, pat, n) {
			return true
		}
	}
	return false
}

// alias is ociOfficialAlias of n on a proxy of Docker Hub, "" elsewhere.
func (r *depConf) alias(eco, n string) string {
	if !r.dockerHub {
		return ""
	}
	return ociOfficialAlias(eco, n)
}

// quote names n in a reason, with the name a client of a Docker Hub
// proxy asks for it by when the two differ.
func (r *depConf) quote(n, alias string) string {
	if alias == "" {
		return quoteName(n)
	}
	return fmt.Sprintf("name %q (%q on Docker Hub)", n, alias)
}

func quoteName(n string) string { return fmt.Sprintf("name %q", n) }

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// ociOfficialAlias returns the one-component image name a proxy of Docker
// Hub judges as n, or "": the proxy evaluates <proxy>/alpine as
// "library/alpine", the name Docker clients mean, while a hosted
// repository claims the image it serves as <hosted>/alpine under
// "alpine", and an operator lists it in internal_names as "alpine".
// Without the alias an internal one-component name would never match on
// the proxy most likely to hold a public image of that name. The two
// names are one image on Docker Hub only: on a proxy of another registry
// "library/<name>" is an ordinary two-component name, unrelated to
// <name>, and the rule does not use the alias there (depConf.alias).
func ociOfficialAlias(eco, n string) string {
	if eco != config.FormatOCI {
		return ""
	}
	rest, ok := strings.CutPrefix(n, "library/")
	if !ok || rest == "" || strings.Contains(rest, "/") {
		return ""
	}
	return rest
}

// claimSet is the claimed names of one ecosystem's hosted repositories,
// normalized, as loaded at one time.
type claimSet struct {
	// repos maps a normalized name to the repositories claiming it, in
	// byte order.
	repos map[string][]string
	index *nameIndex
}

func newClaimSet(eco string, claims []meta.HostedClaim) *claimSet {
	s := &claimSet{repos: map[string][]string{}, index: newNameIndex()}
	for _, c := range claims {
		n := normalizeName(eco, c.Name)
		if _, ok := s.repos[n]; !ok {
			s.index.add(n)
		}
		s.repos[n] = append(s.repos[n], c.Repo)
	}
	for n, rs := range s.repos {
		slices.Sort(rs)
		s.repos[n] = slices.Compact(rs)
	}
	return s
}
