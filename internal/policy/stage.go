package policy

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/inquiry"
)

// Stage is the moment at which a version is judged (ADR 0024). A rule may
// answer differently per stage: expensive checks, such as verifying a
// signature, belong at the artifact, publish and promote stages, while the
// metadata stage, which judges every version a listing holds at once, uses
// only cheap hints, so a document with 500 versions never costs 500
// upstream fetches.
type Stage string

// Stages.
const (
	// StageMetadata judges the versions a metadata document lists
	// (EvaluateMany).
	StageMetadata Stage = "metadata"
	// StageArtifact judges a version whose bytes are about to be served
	// (Evaluate, EvaluateUpload).
	StageArtifact Stage = "artifact"
	// StagePublish judges a version a client is publishing to a hosted
	// repository, before it is stored (EvaluatePublish).
	StagePublish Stage = "publish"
	// StagePromote judges a version being promoted into a repository
	// (EvaluatePromote).
	StagePromote Stage = "promote"
)

// StageInvariantRule is implemented by a rule whose stage invariance is a
// matter of its configuration rather than of its type (a wasm rule's
// stage_invariant). A rule that reports true counts as
// RuleType.StageInvariant does, provided its type applies at both the
// metadata and the artifact stage; otherwise its decisions at those
// stages could not be shared, and the report is ignored.
type StageInvariantRule interface {
	StageInvariant() bool
}

// stageInvariant reports whether r answers the same at StageMetadata and
// StageArtifact: its type says so, or the rule itself does
// (StageInvariantRule) and its type applies at both.
func (r boundRule) stageInvariant() bool {
	if r.typ.StageInvariant {
		return true
	}
	s, ok := r.impl.(StageInvariantRule)
	return ok && s.StageInvariant() && r.typ.appliesAt(StageMetadata) && r.typ.appliesAt(StageArtifact)
}

// AttestationHint is what metadata says about a version's attestations,
// without fetching or verifying them: the cheap fact a metadata-stage rule
// may use.
type AttestationHint string

// Attestation hints. The zero value means AttestationUnknown.
const (
	AttestationUnknown AttestationHint = "unknown"
	AttestationNone    AttestationHint = "none"
	AttestationPresent AttestationHint = "present"
)

// FactKind names a kind of stored fact about an artifact.
type FactKind string

// Fact kinds.
const (
	FactAttestation FactKind = "attestation"
	FactSBOM        FactKind = "sbom"
	FactScan        FactKind = "scan"
)

// Fact is one stored fact about an artifact: an attestation bundle, an
// SBOM or a scan result, kept by the subsystem that owns that kind.
type Fact struct {
	Kind FactKind
	// Digest is the artifact digest the fact is about, as
	// "<algorithm>:<hex>".
	Digest string
	// Source says where the fact came from (an upload, an upstream, a
	// referrer).
	Source string
	// RecordedAt is when stowhouse stored the fact.
	RecordedAt time.Time
	// Data is the kind's document (a sigstore bundle, an SBOM, a scan
	// report), which the rule that asks interprets.
	Data []byte
}

// Facts gives rules the facts stowhouse stores about artifacts, looked up
// by coordinates and artifact digest. Implementations must be safe for
// concurrent use.
type Facts interface {
	// StoredFacts returns the facts of kind about the artifact with digest
	// of the version c, or none. digest may be "" to ask about every
	// artifact of c.
	StoredFacts(ctx context.Context, kind FactKind, c coord.Coordinates, digest string) ([]Fact, error)
}

// ErrNoFacts is wrapped by Input.StoredFacts when the Engine has no Facts
// (Options.Facts is nil); a rule that needs them fails, and its on_error
// decides.
var ErrNoFacts = errors.New("policy: no stored facts source")

// Input is what a rule judges: one version at one stage.
type Input struct {
	// Coordinates identify the version. At StagePublish the version may
	// be empty (a generic file has none).
	Coordinates coord.Coordinates
	// Now is the evaluation time.
	Now time.Time
	// Stage is the stage being evaluated.
	Stage Stage
	// File, when set, names the one artifact file being judged by its own
	// upload time (EvaluateUpload) rather than the version; VersionInfo
	// then holds that upload time as Published.
	File string

	facts  *versionFacts
	stored Facts
	// approvals are the approvals that cover Coordinates, read once by
	// the caller (Engine.approvalsFor); at a publish or a promotion the
	// waivers alone.
	approvals []Approval
	// engine is the Engine evaluating, which keys what a memo keeps
	// (WithMemo); nil for an Input a test builds.
	engine *Engine
}

// VersionInfo returns the version's facts from the caller's Provider,
// fetched at most once per evaluation and shared by its rules.
func (in *Input) VersionInfo(ctx context.Context) (VersionInfo, error) {
	return in.facts.get(ctx, in.Coordinates)
}

// Waivers returns the waivers that cover the version (ADR 0101), at every
// stage. A rule that heeds them must be registered RuleType.Waivable.
func (in *Input) Waivers() Waivers { return waiversAmong(in.approvals) }

// StoredFacts returns the stored facts of kind about the version's
// artifact with digest (see Facts), or an error wrapping ErrNoFacts when
// the Engine has no Facts. Under a memo (WithMemo) the facts are read
// once per engine, kind, coordinates and digest, and the answer, an error
// included, is given again to the evaluations that follow.
func (in *Input) StoredFacts(ctx context.Context, kind FactKind, digest string) ([]Fact, error) {
	if nilIfTypedNil(in.stored) == nil {
		return nil, ErrNoFacts
	}
	if in.engine == nil {
		return in.stored.StoredFacts(ctx, kind, in.Coordinates, digest)
	}
	v := Memoize(ctx, storedFactsKey{engine: in.engine, kind: kind, c: in.Coordinates.String(), digest: digest}, func() storedFactsValue {
		facts, err := in.stored.StoredFacts(ctx, kind, in.Coordinates, digest)
		return storedFactsValue{facts: facts, err: err}
	})
	return v.facts, v.err
}

// versionFacts fetches version facts from the Provider at most once.
type versionFacts struct {
	p Provider
	// seen is the version's first-seen time when the batch it is judged in
	// has read it already (EvaluateMany), or zero.
	seen time.Time
	// malicious shares what osv-malicious reads with the rest of the batch;
	// nil outside one.
	malicious *maliciousReads
	done      bool
	info      VersionInfo
	err       error
	// missing is what an inquiry's Provider call could not find out,
	// which every rule that reads the facts then lacks.
	missing []string
}

func (f *versionFacts) get(ctx context.Context, c coord.Coordinates) (VersionInfo, error) {
	q := inquiry.From(ctx)
	if !f.done {
		mark := q.Mark()
		defer func() { f.missing = q.Since(mark) }()
		f.done = true
		if f.p == nil {
			f.err = ErrNoProvider
		} else {
			f.info, f.err = f.p.VersionInfo(ctx, c)
		}
		return f.info, f.err
	}
	q.Again(f.missing)
	return f.info, f.err
}

// nilIfTypedNil returns nil for a Facts that is nil or holds a nil pointer,
// map, slice, func or channel, so that a typed nil passed as Options.Facts
// counts as no facts source rather than one that panics when asked.
func nilIfTypedNil(f Facts) Facts {
	if f == nil {
		return nil
	}
	switch v := reflect.ValueOf(f); v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface:
		if v.IsNil() {
			return nil
		}
	}
	return f
}
