package vex

import (
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Match returns the statement of docs, newest document first (as
// meta.VEXDocuments.ListVEX has them), that counts for the finding f in the
// artifact, and its document; nil when none is about it. The newest document
// with one counts, and of its statements the last.
func Match(docs []meta.VEXDocument, artifact blob.Digest, f meta.ScanFinding) (*meta.VEXDocument, *meta.VEXStatement) {
	for i := range docs {
		d := &docs[i]
		if d.ArtifactDigest != artifact {
			continue
		}
		for k := len(d.Statements) - 1; k >= 0; k-- {
			if st := &d.Statements[k]; about(st, f) {
				return d, st
			}
		}
	}
	return nil, nil
}

// Clears reports whether st says that the vulnerability is no concern: the
// version is not affected, or fixed.
func Clears(st *meta.VEXStatement) bool {
	return st != nil && (st.Status == meta.VEXNotAffected || st.Status == meta.VEXFixed)
}

// about reports whether st is about f: it names f's advisory, by identifier
// or alias in any case, and f's component, or the version as a whole. A
// component named without a version is every version of it. A finding whose
// scanner gave no package URL is matched only by a statement about the whole.
func about(st *meta.VEXStatement, f meta.ScanFinding) bool {
	if !f.HasAdvisory(st.Vulnerability) && !slices.ContainsFunc(st.Aliases, f.HasAdvisory) {
		return false
	}
	if len(st.Components) == 0 {
		return true
	}
	if !strings.HasPrefix(f.PURL, "pkg:") {
		return false
	}
	p, err := meta.ParseComponentPURL(f.PURL)
	return err == nil && slices.ContainsFunc(st.Components, func(s string) bool {
		c, err := meta.ParseComponentPURL(s)
		return err == nil && c.Key == p.Key && (c.Version == "" || c.Version == p.Version)
	})
}
