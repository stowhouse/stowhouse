package provenance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/notation"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/sigstore"
)

// ErrNoDigest is wrapped by a rule's error when the format handler gave no
// artifact digest at a stage that verifies (policy.VersionInfo.
// ArtifactDigest) and no attestation hint either: the rule cannot bind a
// bundle to bytes it does not know, so its on_error decides. With a hint
// (present or none) the missing digest is a refusal instead.
var ErrNoDigest = errors.New("provenance: artifact digest unknown")

// Bounds on how much of the per-bundle failures a refusal's reason quotes.
const (
	maxReasonBundles = 3
	maxBundleReason  = 240
)

// Both rule types read stored facts and answer differently per stage: a
// metadata listing judges only the hint, every other stage verifies.
func init() {
	policy.RegisterRule(RuleProvenance, policy.RuleType{New: newRule, NeedsFacts: true})
	policy.RegisterRule(RuleSignature, policy.RuleType{New: newRule, NeedsFacts: true})
}

// rule is a provenance or signature rule.
type rule struct {
	typ      string
	signers  signers
	policy   sigstore.Policy
	verifier *sigstore.Verifier
	// notation verifies Notary Project signatures against the rule's
	// notation trust policy; nil when it has none.
	notation *notation.Verifier
	// pgp and npm judge published signatures (published.go); nil when the
	// rule has no such block.
	pgp   *pgpTrust
	npm   *npmTrust
	roots sigstore.RootSource
	// predicates are the predicate types that count: for provenance the
	// configured or default list; for signature nil, any bundle at all.
	predicates []string
	sources    []string
	builders   []string
	// indexCovers counts a bundle of an OCI index for the manifests it
	// lists (index_covers_children).
	indexCovers bool
	// refusalTTL is how long a refused download is remembered
	// (refusal_ttl); zero for not at all.
	refusalTTL time.Duration
	// signingGrace is how long the principal that pushed an artifact may
	// read it without evidence (signing_grace); zero for not at all.
	signingGrace time.Duration
}

func newRule(cfg config.Rule, deps policy.RuleDeps) (policy.Rule, error) {
	ev, ok := deps.Facts.(Evidence)
	if !ok || ev.TrustedRoots() == nil {
		return nil, fmt.Errorf("type %s needs attestation evidence with a trusted root (provenance.Facts), which this server does not provide", cfg.Type)
	}
	r := &rule{typ: cfg.Type, roots: ev.TrustedRoots()}
	switch p := cfg.Params.(type) {
	case *Params:
		r.signers, r.sources, r.builders = p.signers(), p.SourceRepositories, p.BuilderIDs
		r.predicates, r.indexCovers = p.PredicateTypes, covers(p.IndexCoversChildren)
		r.refusalTTL, r.signingGrace = p.RefusalTTL.Std(), p.SigningGrace.Std()
		if len(r.predicates) == 0 {
			r.predicates = DefaultPredicateTypes()
		}
	case *SignatureParams:
		r.signers, r.sources, r.indexCovers = p.signers(), p.SourceRepositories, covers(p.IndexCoversChildren)
		r.refusalTTL, r.signingGrace = p.RefusalTTL.Std(), p.SigningGrace.Std()
	default:
		return nil, fmt.Errorf("type %s has no parameter block", cfg.Type)
	}
	pol, err := r.signers.policy()
	if err != nil {
		return nil, err
	}
	r.policy, r.verifier = pol, sigstore.NewVerifier(r.roots)
	if n := r.signers.notation; n != nil {
		if r.notation, err = notation.NewVerifier(n.policy(), notation.Options{}); err != nil {
			return nil, err
		}
	}
	if p := r.signers.pgp; p != nil {
		content, ok := deps.Facts.(ContentStore)
		if !ok {
			return nil, fmt.Errorf("type %s with a pgp block needs the artifacts' content (provenance.Facts), which this server does not provide", cfg.Type)
		}
		if r.pgp, err = newPGPTrust(p, content); err != nil {
			return nil, err
		}
	}
	if p := r.signers.npm; p != nil {
		if r.npm, err = newNPMTrust(p); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// StateToken implements policy.Rule: the trusted root's ID, so that a new
// root (a file, an upgrade, a TUF refresh) misses every cached decision
// the old one made.
func (r *rule) StateToken(context.Context, coord.Coordinates) (string, error) {
	return "trusted_root=" + r.roots.Current().ID, nil
}

// Evaluate implements policy.Rule.
//
// At the metadata stage it judges the hint the format handler read from the
// document: a version the document says has no attestation is refused,
// every other is allowed and verified when its bytes are asked for.
//
// At the artifact, publish and promote stages it needs the artifact digest
// and judges every bundle the evidence holds for it, allowing on the first
// one accepted. A refusal (no bundle, none accepted) is not cached, so a
// bundle stored later counts at the next request; an allow is cached until
// the decision cache expires or the trusted root changes. With a
// refusal_ttl, a download refused on the merits (every source read, no
// bundle or none accepted) is remembered that long instead; a publish, a
// promotion and a refusal that some unread evidence might have changed
// never are. A failure to
// read the evidence is an error for on_error only when nothing conclusive
// was read: a bundle that was read and accepted allows, and bundles that
// were all read and refused refuse, whatever a failing Source might have
// held.
//
// With a pgp or npm_registry block, an artifact of that ecosystem is judged
// by the signature published beside it too (evaluatePublished). Whether it
// lists attestations then says nothing at the metadata stage.
func (r *rule) Evaluate(ctx context.Context, in *policy.Input) (policy.Outcome, error) {
	if in.Stage == policy.StageMetadata {
		info, err := in.VersionInfo(ctx)
		if err != nil {
			return policy.Outcome{}, fmt.Errorf("version facts: %w", err)
		}
		hint := info.AttestationHint
		if hint == policy.AttestationNone && !r.readsPublished(in.Coordinates.Ecosystem) {
			return policy.Outcome{Verdict: policy.Deny, Reason: "the registry lists no attestation for this version"}, nil
		}
		if hint == "" {
			hint = policy.AttestationUnknown
		}
		return policy.Outcome{Verdict: policy.Allow, Reason: fmt.Sprintf("attestation %s in metadata; verified when downloaded", hint)}, nil
	}
	if ociPublish(in) {
		return policy.Outcome{Verdict: policy.Allow, Reason: ociPublishReason}, nil
	}
	if r.readsPublished(in.Coordinates.Ecosystem) {
		return r.evaluatePublished(ctx, in)
	}
	out, _, err := r.evaluateBundles(ctx, in)
	return out, err
}

// evaluateBundles judges the bundles the evidence holds for the artifact.
// none reports a refusal, or a failure, for want of any bundle: nothing was
// read, and nothing is known to exist.
func (r *rule) evaluateBundles(ctx context.Context, in *policy.Input) (out policy.Outcome, none bool, err error) {
	notCached := func(reason string) policy.Outcome {
		return policy.Outcome{Verdict: policy.Deny, Reason: reason, ValidUntil: in.Now}
	}
	if in.Coordinates.Version == "" {
		return notCached(in.Coordinates.String() + " has no version, so no attestation can be stored for it"), false, nil
	}
	info, err := in.VersionInfo(ctx)
	if err != nil {
		return policy.Outcome{}, true, fmt.Errorf("version facts: %w", err)
	}
	if info.ArtifactDigest == "" {
		// A registry that says whether it lists attestations but gives no
		// digest they could be bound to (an upstream that dropped
		// dist.integrity's SHA-512, with or without dist.attestations)
		// leaves nothing to verify: that is a refusal, not an error that
		// on_error: fail-open would turn into an allow. Only facts that
		// say nothing about attestations go to on_error.
		switch info.AttestationHint {
		case policy.AttestationPresent:
			return notCached(in.Coordinates.String() + " lists attestations but no digest to check them against"), false, nil
		case policy.AttestationNone:
			return notCached(in.Coordinates.String() + " lists no attestation and no digest to check one against"), true, nil
		}
		return policy.Outcome{}, true, fmt.Errorf("%w for %s", ErrNoDigest, in.Coordinates)
	}
	d, err := sigstore.ParseDigest(info.ArtifactDigest)
	if err != nil {
		return policy.Outcome{}, true, fmt.Errorf("artifact digest of %s: %w", in.Coordinates, err)
	}
	facts, ferr := in.StoredFacts(ctx, policy.FactAttestation, info.ArtifactDigest)
	// Evidence from a stale document is judged like fresh evidence, but a
	// refusal built on it is not remembered: upstream may have published
	// a bundle since, which the next attempt reads once upstream answers.
	stale := errors.Is(ferr, ErrEvidenceStale)
	if stale {
		ferr = nil
	}
	if ferr != nil && len(facts) == 0 {
		if errors.Is(ferr, ErrEvidenceUnreadable) {
			// The source knows there is evidence and could not read it:
			// a refusal, which on_error: fail-open must not turn into an
			// allow.
			return notCached(fmt.Sprintf("the %ss of %s could not be read: %v", r.wants(), shortDigest(d), ferr)), false, nil
		}
		return policy.Outcome{}, true, ferr
	}
	var refusals []string
	for _, f := range facts {
		target, via, why := r.target(f, info.ArtifactDigest, d)
		ok := why == ""
		if ok {
			ok, why = r.judgeFactOnce(ctx, f, target, info.ArtifactName)
		}
		if ok {
			return policy.Outcome{Verdict: policy.Allow, Reason: fmt.Sprintf("%s%s (%s)", why, via, sourceOf(f))}, false, nil
		}
		refusals = append(refusals, fmt.Sprintf("[%s] %s%s", sourceOf(f), clip(why, maxBundleReason), via))
	}
	switch {
	case ferr != nil:
		// Every bundle read was refused on its merits: that is a decision,
		// which on_error: fail-open must not turn into an allow. The
		// source that failed is named for the operator.
		return notCached(fmt.Sprintf("no %s of %s accepted: %s (and %v)", r.wants(), shortDigest(d), summary(refusals), ferr)), false, nil
	case len(facts) == 0:
		return r.refused(in, info, stale, fmt.Sprintf("no %s covers %s", r.wants(), shortDigest(d))), true, nil
	}
	return r.refused(in, info, stale, fmt.Sprintf("no %s of %s accepted: %s", r.wants(), shortDigest(d), summary(refusals))), false, nil
}

// graced reports whether a refusal on the merits is waived for this
// request by signing_grace, and until when: the principal asking stored
// the artifact itself (info.OwnPush, which only a hosted OCI repository
// sets) less than the grace ago, and is reading it. The window counts
// from the push that stored the artifact; a later push of the same bytes
// stores nothing and extends nothing. Evidence judged from a stale
// document is not waived (no hosted repository reads one).
func (r *rule) graced(in *policy.Input, info policy.VersionInfo, stale bool) (time.Time, bool) {
	if r.signingGrace <= 0 || in.Stage != policy.StageArtifact || stale || info.OwnPush.IsZero() {
		return time.Time{}, false
	}
	until := info.OwnPush.Add(r.signingGrace)
	// A push dated after now (another replica's clock) is not waived past
	// one grace from now either.
	return until, in.Now.Before(until) && !info.OwnPush.After(in.Now.Add(r.signingGrace))
}

// refused is a refusal on the merits: all the evidence was read and none
// of it satisfies the rule. A download's is remembered for refusal_ttl,
// so repeated downloads of a refused artifact do not read and verify its
// bundles each time (the engine keys the artifact stage's cache by the
// artifact digest, and never keeps a decision past its own TTL). A
// publish's or a promotion's is not: a bundle uploaded to let one through
// must count at the next attempt. Nor is one judged on stale evidence
// (ErrEvidenceStale), nor any refusal of an OCI manifest: its signatures
// and attestations are manifests a Source reads, so storing one forgets
// no decision (a cosign sign after a remembered refusal would wait out
// the TTL), and the OCI Sources do not yet say when they answered from a
// stale upstream document.
//
// With signing_grace the refusal is waived, as an allow that is never
// cached, for the principal that pushed the artifact while the grace
// lasts (graced): the decision cache is keyed by the artifact, not by who
// asks, so a remembered allow would answer every other principal too.
func (r *rule) refused(in *policy.Input, info policy.VersionInfo, stale bool, reason string) policy.Outcome {
	if end, ok := r.graced(in, info, stale); ok {
		return policy.Outcome{Verdict: policy.Allow, ValidUntil: in.Now, Reason: fmt.Sprintf(
			"signing grace: the principal that pushed it may read it until %s to sign it (signing_grace %s); %s",
			end.UTC().Format(time.RFC3339), r.signingGrace, reason)}
	}
	until := in.Now
	if in.Stage == policy.StageArtifact && !stale && in.Coordinates.Ecosystem != config.FormatOCI {
		until = until.Add(r.refusalTTL)
	}
	return policy.Outcome{Verdict: policy.Deny, Reason: reason, ValidUntil: until}
}

// target is the digest fact f must be verified against when the artifact
// judged has digest want (d parsed): d itself, or the digest of the OCI
// index f is about (f.Digest, set by a Source that found the index
// listing the artifact), with via naming it for the reason. why is not ""
// when f cannot count: an index's bundle under a rule whose
// index_covers_children is false, or a malformed digest.
func (r *rule) target(f policy.Fact, want string, d sigstore.Digest) (target sigstore.Digest, via, why string) {
	if f.Digest == "" || f.Digest == want {
		return d, "", ""
	}
	idx, err := sigstore.ParseDigest(f.Digest)
	if err != nil {
		return d, "", err.Error()
	}
	via = " of index " + shortDigest(idx) + ", which lists it"
	if !r.indexCovers {
		return idx, via, "a bundle of an index, which this rule does not count for the manifests it lists (index_covers_children: false)"
	}
	return idx, via, ""
}

// wants names what the rule asks for, in reasons.
func (r *rule) wants() string {
	if r.typ == RuleProvenance {
		return "provenance attestation"
	}
	return "signature"
}

// judgedKey keys one judge call in a memo (policy.WithMemo).
type judgedKey struct {
	source string
	rule   *rule
	bundle [sha256.Size]byte
	digest string
	name   string
}

// judged is what a memo keeps of one judge call.
type judged struct {
	ok  bool
	why string
}

// judgeFactOnce is judgeFact, computed once per bundle, digest and file name
// under ctx's memo: a promotion judges each file at the promote stage and
// again at the publish stage (ADR 0035), and the second evaluation takes
// the first one's verification instead of verifying the bundle again.
// Without a memo it is judge.
func (r *rule) judgeFactOnce(ctx context.Context, f policy.Fact, d sigstore.Digest, name string) (bool, string) {
	if !policy.Memoizing(ctx) {
		return r.judgeFact(ctx, f, d, name)
	}
	key := judgedKey{rule: r, source: f.Source, bundle: sha256.Sum256(f.Data), digest: d.Algorithm + ":" + hex.EncodeToString(d.Value), name: name}
	v := policy.Memoize(ctx, key, func() judged {
		ok, why := r.judgeFact(ctx, f, d, name)
		return judged{ok: ok, why: why}
	})
	return v.ok, v.why
}

// judge reports whether the bundle data satisfies the rule for the
// artifact with digest d and file name name ("" when unknown), and why or
// why not.
func (r *rule) judge(data []byte, d sigstore.Digest, name string) (bool, string) {
	if r.signers.requirement() == RequirePresent {
		return r.present(data, d, name)
	}
	res, err := r.verifier.Verify(data, d, r.policy)
	if err != nil {
		return false, err.Error()
	}
	if ok, why := boundToFile(res.Statement, d, name); !ok {
		return false, why
	}
	if ok, why := r.claims(res.Statement, res.Kind, res.Signer); !ok {
		return false, why
	}
	what := "signature"
	if res.Statement != nil {
		what = res.PredicateType() + " attestation"
	}
	return true, fmt.Sprintf("verified %s signed by %s under trusted root %s", what, signerOf(res.Signer), res.TrustedRootID)
}

// present is judge for require: present: the bundle parses, covers d and
// makes the claims the rule asks for, signature unchecked.
func (r *rule) present(data []byte, d sigstore.Digest, name string) (bool, string) {
	b, err := sigstore.ParseBundle(data)
	if err != nil {
		return false, err.Error()
	}
	if !b.Covers(d) {
		return false, "bundle does not cover " + shortDigest(d)
	}
	var st *sigstore.Statement
	if b.Kind == sigstore.KindDSSE {
		st, _ = b.Statement() // Covers has parsed it.
	}
	if ok, why := boundToFile(st, d, name); !ok {
		return false, why
	}
	signer, _ := b.Identity() // Unverified, as everything here.
	if ok, why := r.claims(st, b.Kind, signer); !ok {
		return false, why
	}
	return true, "bundle present, not verified (require: present)"
}

// boundToFile checks that a PyPI publish attestation's statement names
// the file being judged, name, beside its digest d (namesFile). Other
// statements, and bare signatures, are bound to the digest alone.
func boundToFile(st *sigstore.Statement, d sigstore.Digest, name string) (bool, string) {
	if st == nil || st.PredicateType != PredicatePyPIPublish || namesFile(st, d, name) {
		return true, ""
	}
	if name == "" {
		return false, "a PyPI publish attestation, but no file name to check its subject against"
	}
	return false, fmt.Sprintf("the attestation does not name %q with this digest", clip(name, maxBundleReason))
}

// claims checks what a bundle, signed by signer, says against the rule:
// for provenance, an attestation (not a bare signature) with an allowed
// predicate type and, when the rule names them, an allowed source
// repository and builder; for a signature, when the rule names source
// repositories, a certificate whose source repository is one of them.
//
// The source repository is statementBuildFacts': for a keyless signer the
// one its certificate certifies (Fulcio's Source Repository URI
// extension, from the CI's token), never the predicate's claim, which the
// signer wrote, and never the subject (the signing workflow: a reusable
// workflow of another repository when the run called one). A keyless
// signer whose certificate has no such extension (an email identity, a
// certificate from before Fulcio added it) cannot satisfy
// source_repositories. A key signer's is the predicate's: the rule trusts
// the key, and so what it signed.
func (r *rule) claims(st *sigstore.Statement, kind string, signer sigstore.Signer) (bool, string) {
	keyless := signer.Kind == sigstore.SignerCertificate
	if r.predicates == nil {
		if len(r.sources) == 0 || !keyless {
			return true, ""
		}
		return r.sourceAllowed(signerBuildFacts(signer).source, signer)
	}
	if st == nil {
		return false, "a " + strings.ReplaceAll(kind, "_", " ") + ", not a provenance attestation"
	}
	if !slices.Contains(r.predicates, st.PredicateType) {
		return false, fmt.Sprintf("predicate type %q is not one the rule allows", st.PredicateType)
	}
	facts := statementBuildFacts(st, signer)
	if len(r.sources) > 0 {
		if ok, why := r.sourceAllowed(facts.source, signer); !ok {
			return false, why
		}
	}
	if len(r.builders) > 0 {
		if keyless {
			return r.buildSignerAllowed(signer.BuildSigner, facts.builder)
		}
		if !slices.Contains(r.builders, facts.builder) {
			if facts.builder == "" {
				return false, "the provenance names no builder"
			}
			return false, fmt.Sprintf("builder %q is not one the rule allows", facts.builder)
		}
	}
	return true, ""
}

// buildSignerAllowed checks builder_ids for a keyless signer against its
// certificate's Build Signer URI (Fulcio OID 1.3.6.1.4.1.57264.1.9: the
// workflow that signed, which Fulcio certifies from the CI's token), never
// the predicate's builder.id, which the signer writes itself and any
// workflow could claim (SIG-6, ADR 0034 amendment). An entry matches the
// URI exactly, or without its "@ref" suffix, so that
// "https://github.com/acme/app/.github/workflows/release.yml" allows that
// workflow at any ref. claimed is the predicate's builder.id, named in the
// reason when it is an allowed value: a rule written before the amendment,
// or a signer claiming another's builder.
func (r *rule) buildSignerAllowed(uri, claimed string) (bool, string) {
	if uri == "" {
		return false, "the signing certificate names no build signer (no Fulcio Build Signer URI extension: " +
			"an email identity, or a certificate older than the extension), so it cannot satisfy builder_ids"
	}
	workflow, _, _ := strings.Cut(uri, "@")
	if slices.Contains(r.builders, uri) || slices.Contains(r.builders, workflow) {
		return true, ""
	}
	why := fmt.Sprintf("build signer %q (named by the signing certificate) is not one the rule allows", uri)
	if claimed != "" && slices.Contains(r.builders, claimed) {
		why += fmt.Sprintf("; builder_ids are matched against it, not the provenance's builder %q, which the signer writes itself", claimed)
	}
	return false, why
}

// sourceAllowed reports whether source, the source repository a bundle
// signed by signer establishes (statementBuildFacts), is one the rule
// allows.
func (r *rule) sourceAllowed(source string, signer sigstore.Signer) (bool, string) {
	if slices.ContainsFunc(r.sources, func(s string) bool { return sameRepo(source, s) }) {
		return true, ""
	}
	from := "the provenance"
	if signer.Kind == sigstore.SignerCertificate {
		from = "the signing certificate"
	}
	switch {
	case source != "":
		return false, fmt.Sprintf("source repository %q is not one the rule allows (named by %s)", source, from)
	case signer.Kind == sigstore.SignerCertificate:
		return false, "the signing certificate names no source repository (no Fulcio source repository extension: " +
			"an email identity, or a certificate older than the extension), so it cannot satisfy source_repositories"
	}
	return false, "the provenance names no source repository"
}

func signerOf(s sigstore.Signer) string {
	if s.Kind == sigstore.SignerKey {
		return "key " + s.KeyID
	}
	return "issuer " + s.Issuer + " subject " + s.Subject
}

func sourceOf(f policy.Fact) string {
	if f.Source == "" {
		return "unknown source"
	}
	return f.Source
}

// shortDigest is a digest abbreviated for a reason: its algorithm and
// first 16 hex digits.
func shortDigest(d sigstore.Digest) string {
	return d.String()[:len(d.Algorithm)+1+16] + "…"
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

// summary joins the first refusals and counts the rest.
func summary(refusals []string) string {
	if len(refusals) <= maxReasonBundles {
		return strings.Join(refusals, "; ")
	}
	return fmt.Sprintf("%s; and %d more", strings.Join(refusals[:maxReasonBundles], "; "), len(refusals)-maxReasonBundles)
}
