package testutil

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// attestations is the in-memory meta.Attestations of Store, with the
// documented semantics (one row per coordinates, artifact digest and
// bundle digest; an update keeps ID, BundleSize and CreatedAt; at most
// meta.MaxAttestationsPerArtifact per version), held to them by meta's
// attestation conformance tests.
type attestations struct {
	mu     sync.Mutex
	nextID int64
	rows   []meta.Attestation
}

func cloneAttestation(a meta.Attestation) meta.Attestation {
	a.Result = slices.Clone(a.Result)
	return a
}

// compactJSON stores a result the way jsonb would: reformatted, equal as
// JSON. Validate has checked it is valid.
func compactJSON(b []byte) json.RawMessage {
	var out bytes.Buffer
	_ = json.Compact(&out, b)
	return out.Bytes()
}

// PutAttestation implements meta.Attestations.
func (s *Store) PutAttestation(_ context.Context, a meta.Attestation) (meta.Attestation, error) {
	if err := a.Validate(); err != nil {
		return meta.Attestation{}, err
	}
	release, err := s.guardRefs(meta.BlobRef{Digest: a.BundleDigest, Pin: a.Pin})
	if err != nil {
		return meta.Attestation{}, fmt.Errorf("attestation for %s: %w", a.Coordinates, err)
	}
	defer release()
	set := a.Metadata
	a.Pin, a.Metadata = 0, nil
	out, created, err := s.putAttestation(a)
	if err == nil && created {
		s.forgetAttestedDecisions(a.Coordinates)
	}
	if err == nil && set != nil {
		s.setHostedMetadata(set, a.Coordinates.Name, a.Coordinates.Version)
	}
	return out, err
}

// setHostedMetadata applies m to the metadata of the version m.Repo holds
// as name and version, as meta.MetadataSet says: only where absent, and
// only under an object.
func (s *Store) setHostedMetadata(m *meta.MetadataSet, name, version string) {
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	k := hostedKey(m.Repo, name, version)
	v, ok := h.versions[k]
	if !ok {
		return
	}
	if b, ok := setJSONIfAbsent(v.Metadata, m.Path, m.Value); ok {
		v.Metadata = b
		h.versions[k] = v
	}
}

// setJSONIfAbsent returns doc with value at path, reporting false (and
// changing nothing) when doc has a value there or path's parent is not an
// object.
func setJSONIfAbsent(doc []byte, path []string, value json.RawMessage) ([]byte, bool) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(doc, &obj); err != nil || obj == nil {
		return nil, false
	}
	key := path[0]
	cur, exists := obj[key]
	if len(path) == 1 {
		if exists {
			return nil, false
		}
		obj[key] = compactJSON(value)
	} else {
		if !exists {
			return nil, false
		}
		b, ok := setJSONIfAbsent(cur, path[1:], value)
		if !ok {
			return nil, false
		}
		obj[key] = b
	}
	b, err := json.Marshal(obj)
	return b, err == nil
}

// putAttestation is PutAttestation's row write, under s.attest.mu.
// forgetAttestedDecisions removes the cached decisions about the version
// an attestation filed under c describes, as the Postgres store does.
func (s *Store) forgetAttestedDecisions(c coord.Coordinates) {
	m := s.MemStore
	m.mu.Lock()
	defer m.mu.Unlock()
	versions := meta.AttestedDecisionVersions(c)
	for k, d := range m.decisions {
		dc := d.Coordinates
		if dc.Ecosystem == c.Ecosystem && dc.Name == c.Name && slices.Contains(versions, dc.Version) {
			delete(m.decisions, k)
		}
	}
}

// putAttestation stores or updates a; created reports a new row.
func (s *Store) putAttestation(a meta.Attestation) (out meta.Attestation, created bool, err error) {
	r := &s.attest
	r.mu.Lock()
	defer r.mu.Unlock()
	a.Result = compactJSON(a.Result)
	a.VerifiedAt = zeroOrDB(a.VerifiedAt)
	n := 0
	for i, x := range r.rows {
		if x.Coordinates != a.Coordinates || x.ArtifactDigest != a.ArtifactDigest {
			continue
		}
		if x.BundleDigest == a.BundleDigest {
			a.ID, a.CreatedAt, a.BundleSize = x.ID, x.CreatedAt, x.BundleSize
			r.rows[i] = cloneAttestation(a)
			return cloneAttestation(a), false, nil
		}
		n++
	}
	if n >= meta.MaxAttestationsPerArtifact {
		return meta.Attestation{}, false, fmt.Errorf("attestation for %s: artifact %s already has %d attestations: %w",
			a.Coordinates, a.ArtifactDigest, meta.MaxAttestationsPerArtifact, meta.ErrInvalid)
	}
	r.nextID++
	a.ID, a.CreatedAt = r.nextID, dbTime(a.CreatedAt)
	r.rows = append(r.rows, cloneAttestation(a))
	return cloneAttestation(a), true, nil
}

func (s *Store) listAttestations(match func(meta.Attestation) bool) []meta.Attestation {
	r := &s.attest
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []meta.Attestation{}
	for _, a := range r.rows { // Appended in ID order.
		if match(a) {
			out = append(out, cloneAttestation(a))
		}
	}
	return out
}

// ListAttestations implements meta.Attestations.
func (s *Store) ListAttestations(_ context.Context, c coord.Coordinates) ([]meta.Attestation, error) {
	return s.listAttestations(func(a meta.Attestation) bool { return a.Coordinates == c }), nil
}

// ListPackageAttestations implements meta.Attestations.
func (s *Store) ListPackageAttestations(_ context.Context, ecosystem, name string) ([]meta.Attestation, error) {
	rows := s.listAttestations(func(a meta.Attestation) bool {
		return a.Coordinates.Ecosystem == ecosystem && a.Coordinates.Name == name
	})
	for i, a := range rows {
		rows[i] = meta.Attestation{ID: a.ID, Coordinates: a.Coordinates, ArtifactDigest: a.ArtifactDigest, PredicateType: a.PredicateType}
	}
	return rows, nil
}

// ListAttestationsByDigest implements meta.Attestations.
func (s *Store) ListAttestationsByDigest(_ context.Context, artifactDigest string) ([]meta.Attestation, error) {
	return s.listAttestations(func(a meta.Attestation) bool { return a.ArtifactDigest == artifactDigest }), nil
}

// deleteOlder deletes the attestations of c created, and last verified,
// before before, and returns how many: the orphaned facts sweep.
func (a *attestations) deleteOlder(c coord.Coordinates, before time.Time) int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := len(a.rows)
	a.rows = slices.DeleteFunc(a.rows, func(r meta.Attestation) bool {
		return r.Coordinates == c && r.CreatedAt.Before(before) && (r.VerifiedAt.IsZero() || r.VerifiedAt.Before(before))
	})
	return int64(n - len(a.rows))
}
