// Package provenance is the provenance and signature policy rule types
// (ADR 0034) and the attestation evidence they judge: the attestation
// bundles stowhouse stores for an artifact, any an ecosystem Source fetches
// for it, and the hosted attestation upload.
//
// A rule of either type names who may sign (OIDC identities, public keys)
// and, for provenance, which attestations count (predicate types, source
// repositories, builder IDs). "Verified" means a bundle that verifies
// against the node's sigstore trusted root, whose signer the rule names,
// whose predicate type it allows, and whose subject digest is the digest
// of the bytes stowhouse serves or stores. At the metadata stage only the
// cheap hint the format handler found in the document is used; the full
// check runs at the artifact, publish and promote stages.
//
// Both types are registered with the configuration and the policy engine
// from this package's init, so a binary that links it (the server does)
// accepts and builds them.
package provenance

import (
	"fmt"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/sigstore"
)

// Rule types.
const (
	// RuleProvenance allows a version only with a verified provenance
	// attestation (Params, the provenance: block).
	RuleProvenance = "provenance"
	// RuleSignature allows a version only with a verified signature or
	// attestation by a signer it names (SignatureParams, the signature:
	// block).
	RuleSignature = "signature"
)

// Require values: what a rule asks of an artifact's bundles.
const (
	// RequireVerified asks for a bundle that verifies. The default.
	RequireVerified = "verified"
	// RequirePresent asks only for a bundle that claims to cover the
	// artifact (and, for provenance, has an allowed predicate type),
	// without checking its signature or signer: for trialling a rule on
	// real traffic, together with dry_run, before enforcing it.
	RequirePresent = "present"
)

// Predicate types a provenance rule allows when it names none.
const (
	PredicateSLSAProvenanceV1  = "https://slsa.dev/provenance/v1"
	PredicateSLSAProvenanceV02 = "https://slsa.dev/provenance/v0.2"
	// PredicateNPMPublish is the npm registry's publish attestation, which
	// npm signs with its own key when it accepts a publish with
	// provenance.
	PredicateNPMPublish = "https://github.com/npm/attestation/tree/main/specs/publish/v0.1"
	// PredicatePyPIPublish is PyPI's publish attestation (PEP 740), which
	// a Trusted Publisher's workflow signs over a distribution file. It
	// says nothing of its own about the build: the source repository and
	// workflow a rule matches are those of the signing certificate.
	PredicatePyPIPublish = "https://docs.pypi.org/attestations/publish/v1"
)

// DefaultPredicateTypes are the predicate types of a provenance rule that
// names none.
func DefaultPredicateTypes() []string {
	return []string{PredicateSLSAProvenanceV1, PredicateSLSAProvenanceV02, PredicateNPMPublish, PredicatePyPIPublish}
}

// Identity is a keyless signer a rule accepts: the OIDC issuer and the
// certificate subject (a workflow URI, an email address), each exact or a
// regular expression that must match the whole value (sigstore.Identity).
type Identity struct {
	Issuer       string `yaml:"issuer,omitempty"`
	IssuerRegex  string `yaml:"issuer_regex,omitempty"`
	Subject      string `yaml:"subject,omitempty"`
	SubjectRegex string `yaml:"subject_regex,omitempty"`
}

func (i Identity) sigstore() sigstore.Identity {
	return sigstore.Identity{Issuer: i.Issuer, IssuerRegex: i.IssuerRegex, Subject: i.Subject, SubjectRegex: i.SubjectRegex}
}

// Params is the provenance: block of a RuleProvenance rule.
// Identities or Keys, or both, are required.
type Params struct {
	// Identities are the keyless signers the rule accepts.
	Identities []Identity `yaml:"identities,omitempty"`
	// Keys are the long-lived public keys the rule accepts (a cosign.pub),
	// each a PEM "PUBLIC KEY" block: ECDSA, Ed25519 or RSA of 2048 bits or
	// more.
	Keys []string `yaml:"keys,omitempty"`
	// Require is RequireVerified (the default) or RequirePresent.
	Require string `yaml:"require,omitempty"`
	// PredicateTypes are the in-toto predicate types that count as
	// provenance. Default: DefaultPredicateTypes.
	PredicateTypes []string `yaml:"predicate_types,omitempty"`
	// SourceRepositories, when not empty, are the only repositories the
	// provenance may name as the build's source
	// ("https://github.com/acme/app"; compared without a "git+" prefix, a
	// "@ref" or "#ref" suffix and a ".git" suffix). For a keyless signer
	// whose certificate carries Fulcio's Source Repository URI extension,
	// that extension is compared rather than the predicate's claim: Fulcio
	// certifies it from the CI's token, while the certificate's subject
	// names the signing workflow, which a reusable workflow makes another
	// repository's.
	SourceRepositories []string `yaml:"source_repositories,omitempty"`
	// BuilderIDs, when not empty, are the only builder IDs the provenance
	// may name, exactly.
	BuilderIDs []string `yaml:"builder_ids,omitempty"`
	// IndexCoversChildren says whether an attestation of an OCI index
	// counts for the platform manifests it lists (default true): see
	// SignatureParams.IndexCoversChildren.
	IndexCoversChildren *bool `yaml:"index_covers_children,omitempty"`
	// RefusalTTL, when positive, is how long a refused download is
	// remembered (at most MaxRefusalTTL), so that repeated downloads of
	// a refused artifact are answered from the decision cache instead of
	// being verified again. Zero, the default, caches no refusal. Only a
	// refusal on the merits at the artifact stage is remembered: no
	// bundle covers the bytes, or none of those read was accepted. A
	// bundle stored meanwhile counts at once (meta.Attestations forgets
	// the version's decisions); one only a Source reads, an upstream's,
	// counts when the remembered refusal expires. It does not apply to
	// OCI repositories, whose refusals are never remembered. Publishes
	// and promotions are always judged afresh.
	RefusalTTL config.Duration `yaml:"refusal_ttl,omitempty"`
	// SigningGrace, when positive, is how long after a push to a hosted
	// OCI repository the principal that pushed a manifest may still read
	// it, and list its referrers, although the rule finds no evidence
	// that satisfies it (at most MaxSigningGrace). cosign sign, cosign
	// attest and oras copy -r read a manifest back before they push its
	// signature, so without it they cannot sign in a repository that
	// enforces the rule. Zero, the default, gives no grace. Every other
	// principal is refused as before, and so is the pusher once the
	// window ends, when evidence could not be read, and by every other
	// rule. It applies to nothing but a hosted OCI repository: only there
	// is a push accepted before its evidence.
	SigningGrace config.Duration `yaml:"signing_grace,omitempty"`
}

// MaxSigningGrace bounds signing_grace: the window is one in which the
// pushing principal reads an image the rule would refuse, so it is no
// longer than a signing step of a build takes.
const MaxSigningGrace = time.Hour

// MaxRefusalTTL bounds refusal_ttl: a remembered refusal hides a bundle
// an upstream publishes after it, so it is kept short.
const MaxRefusalTTL = 5 * time.Minute

// SignatureParams is the signature: block of a RuleSignature rule. Its
// fields are Params' of the same names.
type SignatureParams struct {
	Identities []Identity `yaml:"identities,omitempty"`
	Keys       []string   `yaml:"keys,omitempty"`
	Require    string     `yaml:"require,omitempty"`
	// Notation, when set, makes the rule accept Notary Project signatures
	// (`notation sign`) that verify against its trust policy, beside the
	// sigstore signers Identities and Keys name or instead of them. Such
	// a signer is an X.509 certificate with no Fulcio extension: like a
	// key, it is accepted on its trusted identity alone, whatever
	// SourceRepositories says.
	Notation *NotationParams `yaml:"notation,omitempty"`
	// PGP, when set, makes the rule judge the files of a Maven repository
	// by the OpenPGP signature beside them.
	PGP *PGPParams `yaml:"pgp,omitempty"`
	// NPMRegistry, when set, makes the rule judge the versions of an npm
	// repository by the registry's signature of them.
	NPMRegistry *NPMRegistryParams `yaml:"npm_registry,omitempty"`
	// SourceRepositories, when not empty, are the only repositories a
	// keyless signer's run may have built: its certificate's Fulcio
	// Source Repository URI extension, compared as Params' are. A
	// certificate without it is refused; a key carries no source and is
	// accepted on the key alone.
	SourceRepositories []string `yaml:"source_repositories,omitempty"`
	// IndexCoversChildren says whether a signature of an OCI index counts
	// for the platform manifests it lists, judged when one is pulled by
	// digest (default true). cosign signs what it is given, so `cosign
	// sign` of a multi-platform tag signs the index alone; the index's
	// bytes name each child's digest, so its signature binds them too.
	// false asks for a signature of the manifest itself (`cosign sign
	// --recursive`).
	IndexCoversChildren *bool `yaml:"index_covers_children,omitempty"`
	// RefusalTTL is Params.RefusalTTL.
	RefusalTTL config.Duration `yaml:"refusal_ttl,omitempty"`
	// SigningGrace is Params.SigningGrace.
	SigningGrace config.Duration `yaml:"signing_grace,omitempty"`
}

// signers is who a rule accepts as a signer and what it requires of a
// bundle, the part both blocks share.
type signers struct {
	identities []Identity
	keys       []string
	require    string
	// notation is a signature rule's Notary Project trust policy, or nil.
	notation *NotationParams
	// pgp and npm are a signature rule's pgp and npm_registry blocks, or
	// nil.
	pgp *PGPParams
	npm *NPMRegistryParams
}

func (p *Params) signers() signers {
	return signers{identities: p.Identities, keys: p.Keys, require: p.Require}
}

func (p *SignatureParams) signers() signers {
	return signers{p.Identities, p.Keys, p.Require, p.Notation, p.PGP, p.NPMRegistry}
}

func init() {
	config.RegisterRuleType(config.RuleType{
		Name: RuleProvenance, Block: "provenance",
		NewParams: func() any { return &Params{} },
		Validate: func(r config.Rule, add func(path, msg string)) {
			p, _ := r.Params.(*Params)
			if p == nil {
				add("provenance", "required for type "+RuleProvenance+": identities or keys")
				return
			}
			p.signers().validate("provenance", add)
			stringList(p.PredicateTypes, "provenance.predicate_types", add)
			stringList(p.SourceRepositories, "provenance.source_repositories", add)
			stringList(p.BuilderIDs, "provenance.builder_ids", add)
			refusalTTL(p.RefusalTTL, "provenance.refusal_ttl", add)
			signingGrace(p.SigningGrace, "provenance.signing_grace", add)
		},
	})
	config.RegisterRuleType(config.RuleType{
		Name: RuleSignature, Block: "signature",
		NewParams: func() any { return &SignatureParams{} },
		Validate: func(r config.Rule, add func(path, msg string)) {
			p, _ := r.Params.(*SignatureParams)
			if p == nil {
				add("signature", "required for type "+RuleSignature+": identities, keys, notation, pgp or npm_registry")
				return
			}
			p.signers().validate("signature", add)
			stringList(p.SourceRepositories, "signature.source_repositories", add)
			refusalTTL(p.RefusalTTL, "signature.refusal_ttl", add)
			signingGrace(p.SigningGrace, "signature.signing_grace", add)
		},
	})
}

// validate reports the problems of s, the signers of a block at path.
func (s signers) validate(path string, add func(path, msg string)) {
	if len(s.identities) == 0 && len(s.keys) == 0 && s.notation == nil && s.pgp == nil && s.npm == nil {
		what := "identities or keys"
		if path == "signature" {
			what = "identities, keys, notation, pgp or npm_registry"
		}
		add(path, "needs "+what+": a rule that names no signer verifies nothing")
	}
	if s.notation != nil {
		for _, p := range s.notation.policy().Validate() {
			add(path+".notation."+p.Field, p.Msg)
		}
	}
	if s.pgp != nil {
		s.pgp.validate(path+".pgp", add)
	}
	if s.npm != nil {
		s.npm.validate(path+".npm_registry", add)
	}
	for i, id := range s.identities {
		if err := id.sigstore().Validate(); err != nil {
			add(fmt.Sprintf("%s.identities[%d]", path, i), err.Error())
		}
	}
	for i, k := range s.keys {
		if _, err := sigstore.ParsePublicKey([]byte(k)); err != nil {
			add(fmt.Sprintf("%s.keys[%d]", path, i), err.Error())
		}
	}
	switch s.require {
	case "", RequireVerified, RequirePresent:
	default:
		add(path+".require", fmt.Sprintf("must be %s or %s, got %q", RequireVerified, RequirePresent, s.require))
	}
}

// refusalTTL reports a refusal_ttl at path outside 0..MaxRefusalTTL.
func refusalTTL(d config.Duration, path string, add func(path, msg string)) {
	switch {
	case d < 0:
		add(path, "must not be negative")
	case d.Std() > MaxRefusalTTL:
		add(path, fmt.Sprintf("must be at most %s, got %s: a remembered refusal hides a bundle an upstream publishes after it", MaxRefusalTTL, d))
	}
}

// signingGrace reports a signing_grace at path outside 0..MaxSigningGrace.
func signingGrace(d config.Duration, path string, add func(path, msg string)) {
	switch {
	case d < 0:
		add(path, "must not be negative")
	case d.Std() > MaxSigningGrace:
		add(path, fmt.Sprintf("must be at most %s, got %s: for that long the principal that pushed an image reads it unsigned", MaxSigningGrace, d))
	}
}

// stringList reports empty and repeated entries of a list at path.
func stringList(list []string, path string, add func(path, msg string)) {
	for i, s := range list {
		switch j := slices.Index(list, s); {
		case s == "":
			add(fmt.Sprintf("%s[%d]", path, i), "must not be empty")
		case j < i:
			add(fmt.Sprintf("%s[%d]", path, i), fmt.Sprintf("%q is also [%d]", s, j))
		}
	}
}

// policy builds the sigstore policy s names. Validate has checked it.
func (s signers) policy() (sigstore.Policy, error) {
	var p sigstore.Policy
	for _, id := range s.identities {
		p.Identities = append(p.Identities, id.sigstore())
	}
	for i, k := range s.keys {
		pk, err := sigstore.ParsePublicKey([]byte(k))
		if err != nil {
			return sigstore.Policy{}, fmt.Errorf("keys[%d]: %w", i, err)
		}
		p.Keys = append(p.Keys, pk)
	}
	return p, nil
}

// covers returns an index_covers_children value, true when unset.
func covers(b *bool) bool { return b == nil || *b }

// requirement returns require, or RequireVerified when it is empty.
func (s signers) requirement() string {
	if s.require == "" {
		return RequireVerified
	}
	return s.require
}
