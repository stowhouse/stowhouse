package testutil

import (
	"fmt"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// Snapshot describes everything s holds that serving a request can write
// (cached documents and the artifact index, decisions, first-seen times,
// path dates and attestations), for a test that a request
// wrote nothing. The audit log, which is written with a delay, is not in
// it. Two snapshots are equal when the content is. Without
// cache, cached documents and the artifact index are left out.
func (s *Store) Snapshot(cache bool) string {
	attestations := s.listAttestations(func(meta.Attestation) bool { return true })
	m := s.MemStore
	m.mu.Lock()
	defer m.mu.Unlock()
	d, a := m.docs, m.arts
	if !cache {
		d, a = map[string]meta.Document{}, map[string]meta.Artifact{}
	}
	// fmt prints a map in the order of its keys.
	return fmt.Sprintf("docs %v\narts %v\ndecisions %v\nfirst seen %v\npath dates %v\nattestations %v",
		d, a, m.decisions, m.firstSeen, m.pathDates, attestations)
}
