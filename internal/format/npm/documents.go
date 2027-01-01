package npm

import (
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Sizes of what format.Deps.Documents keeps, for its accounting: the structs
// and map slots beside the strings they hold, rounded up.
const (
	summarySize      = 1 << 10
	versionSize      = 320
	versionFactsSize = 512
	stringSize       = 16
)

// summary returns what scan reads of doc's body, which the caller closes.
// It is shared and must not be changed.
func (h *Handler) summary(doc *upstream.Document) (*summary, error) {
	key := "npm-summary\x00" + doc.Digest.String()
	if v, ok := h.deps.Documents.Get(key); ok {
		return v.(*summary), nil
	}
	sum, err := scan(doc.Body)
	if err != nil {
		return nil, err
	}
	h.deps.Documents.Put(key, sum, sum.size())
	return sum, nil
}

// size is about how many bytes s takes in memory.
func (s *summary) size() int64 {
	n := summarySize + len(s.name) + len(s.modified) + s.unpublished.size()
	for _, v := range s.versions {
		// The name is held once more as the key of "time".
		n += versionSize + 2*len(v) + stringsSize(s.licences[v])
	}
	// "time" can list versions that "versions" does not.
	n += max(0, len(s.published)-len(s.versions)) * versionSize
	return int64(n)
}

// documentFacts returns what lookup reads of version in doc's body, which
// the caller closes. What it points to is shared and must not be changed.
// Only a version the document has is kept in docs, so that requests for
// made-up versions do not push others out.
func documentFacts(docs *format.DocumentCache, doc *upstream.Document, version string) (versionFacts, error) {
	key := "npm-version\x00" + doc.Digest.String() + "\x00" + version
	if v, ok := docs.Get(key); ok {
		return v.(versionFacts), nil
	}
	f, err := lookup(doc.Body, version)
	if err == nil && f.found {
		docs.Put(key, f, f.size())
	}
	return f, err
}

// size is about how many bytes f takes in memory.
func (f versionFacts) size() int64 {
	d := f.dist
	return int64(versionFactsSize + len(f.name) + stringsSize(f.licences) + f.unpublished.size() +
		len(d.Tarball) + len(d.Integrity) + len(d.Shasum) + cap(d.Attestations) + cap(d.Signatures))
}

func (u *unpublished) size() int {
	if u == nil {
		return 0
	}
	return len(u.Time) + stringsSize(u.Versions)
}

func stringsSize(ss []string) int {
	n := 0
	for _, s := range ss {
		n += stringSize + len(s)
	}
	return n
}
