package provenance

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// Signatures an ecosystem publishes beside its artifacts (ADR 0115): the
// detached OpenPGP signature of a Maven file (pgp.go) and the npm
// registry's signature of a version (npmregistry.go). Neither is a
// sigstore bundle, and neither is stored as an attestation. The format
// handler that has them hands them to the rules in the request's context,
// and a signature rule reads them through its pgp and npm_registry blocks.

// What a rule does with an artifact it cannot judge by such a signature.
const (
	// Refuse refuses it. The default.
	Refuse = "refuse"
	// Allow allows it.
	Allow = "allow"
)

// published is what a rule found out from the signature published beside
// an artifact.
type published struct {
	state publishedState
	// reason explains the state. For publishedFailed it is empty and err
	// is set.
	reason string
	err    error
	// volatile keeps a refusal out of the decision cache whatever
	// refusal_ttl says: the signature may arrive at any moment, or was
	// there and could not be read.
	volatile bool
}

type publishedState int

const (
	// publishedAccepted: a signature by a key the rule trusts.
	publishedAccepted publishedState = iota
	// publishedPassed: nothing for the rule to judge, or not yet.
	publishedPassed
	// publishedMissing: no signature, and the rule allows that.
	publishedMissing
	// publishedRefused: a signature that does not count, or none where
	// the rule asks for one.
	publishedRefused
	// publishedFailed: nobody could say whether there is one.
	publishedFailed
)

func accepted(format string, a ...any) published {
	return published{state: publishedAccepted, reason: fmt.Sprintf(format, a...)}
}

func passed(format string, a ...any) published {
	return published{state: publishedPassed, reason: fmt.Sprintf(format, a...)}
}

func refusedBy(format string, a ...any) published {
	return published{state: publishedRefused, reason: fmt.Sprintf(format, a...)}
}

// missing is the outcome for an artifact without a signature, by setting,
// Refuse (or "") or Allow.
func missing(setting, reason string) published {
	if setting == Allow {
		return published{state: publishedMissing, reason: reason}
	}
	return published{state: publishedRefused, reason: reason}
}

// readsPublished reports whether the rule judges artifacts of ecosystem by
// the signature published beside them.
func (r *rule) readsPublished(ecosystem string) bool {
	return r.readsPGP(ecosystem) || r.readsNPMRegistry(ecosystem)
}

// evaluatePublished is Evaluate, after the metadata stage, for an
// ecosystem whose published signatures the rule reads. Such a signature
// that is accepted allows. Any other finding is final for a rule that
// names no other signer; one that names identities, keys or a notation
// policy too goes on to the bundles, and allows on one that is accepted.
// An artifact without a signature is allowed, where the rule says so, only
// when there is no bundle either: a bundle that was refused refuses.
func (r *rule) evaluatePublished(ctx context.Context, in *policy.Input) (policy.Outcome, error) {
	info, err := in.VersionInfo(ctx)
	if err != nil {
		return policy.Outcome{}, fmt.Errorf("version facts: %w", err)
	}
	var p published
	if r.readsPGP(in.Coordinates.Ecosystem) {
		p = r.judgePGP(ctx, in, info)
	} else {
		p = r.judgeNPMRegistry(ctx, in, info)
	}
	allow := policy.Outcome{Verdict: policy.Allow, Reason: p.reason}
	if p.state == publishedAccepted || p.state == publishedPassed {
		return allow, nil
	}
	var out policy.Outcome
	none := true
	if r.namesBundleSigners() {
		if out, none, err = r.evaluateBundles(ctx, in); err == nil && out.Verdict == policy.Allow {
			return out, nil
		}
	}
	switch {
	case p.state == publishedRefused:
		reason := p.reason
		if out.Reason != "" {
			reason += "; " + out.Reason
		}
		return r.refused(in, info, p.volatile || err != nil, reason), nil
	case !none && err == nil:
		// Bundles were read and refused on their merits, which decides.
		if p.err != nil {
			out.Reason += fmt.Sprintf(" (and %v)", p.err)
			out.ValidUntil = in.Now
		}
		return out, nil
	case p.state == publishedFailed:
		return policy.Outcome{}, errors.Join(p.err, err)
	case err != nil:
		return policy.Outcome{}, err
	}
	return allow, nil // publishedMissing, and no bundle.
}

// namesBundleSigners reports whether the rule names a signer of sigstore
// bundles or Notary Project signatures.
func (r *rule) namesBundleSigners() bool {
	return len(r.signers.identities) > 0 || len(r.signers.keys) > 0 || r.signers.notation != nil
}

// publishedKey keys what a context carries for the artifact with digest of
// version c.
type publishedKey[T any] struct {
	c      coord.Coordinates
	digest string
}

func withPublished[T any](ctx context.Context, c coord.Coordinates, digest string, v T) context.Context {
	return context.WithValue(ctx, publishedKey[T]{c, digest}, v)
}

func publishedFor[T any](ctx context.Context, c coord.Coordinates, digest string) (T, bool) {
	v, ok := ctx.Value(publishedKey[T]{c, digest}).(T)
	return v, ok
}

// policyChoice reports a setting at path that is neither Refuse nor Allow.
func policyChoice(v, path string, add func(path, msg string)) {
	if v != "" && v != Refuse && v != Allow {
		add(path, fmt.Sprintf("must be %s or %s, got %q", Refuse, Allow, v))
	}
}

// oneLine is untrusted text fit for a reason: quoted and clipped.
func oneLine(s string) string { return fmt.Sprintf("%q", clip(strings.TrimSpace(s), 80)) }
