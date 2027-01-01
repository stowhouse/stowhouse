package pypi

import (
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Sizes of what format.Deps.Documents keeps, for its accounting: the structs
// and map slots beside the strings they hold, rounded up.
const (
	summarySize   = 1 << 10
	releaseSize   = 256
	fileStampSize = 64
	stringSize    = 16
	hashSize      = 64
)

// summary returns what scan reads of project's page in doc's body, which the
// caller closes, without a target. It is shared and must not be changed.
func (h *Handler) summary(doc *upstream.Document, project string) (*summary, error) {
	key := "pypi-summary\x00" + doc.Digest.String() + "\x00" + project
	if v, ok := h.deps.Documents.Get(key); ok {
		return v.(*summary), nil
	}
	sum, err := scan(doc.Body, project, "")
	if err != nil {
		return nil, err
	}
	h.deps.Documents.Put(key, sum, sum.size())
	return sum, nil
}

// fileSummary returns what scan reads of file on project's page in doc's
// body, which the caller closes: the page's name, the target and the
// target's release, and nothing of the other versions. It is shared and must
// not be changed. Only a file the page lists is kept, so that requests for
// made-up names do not push others out.
func (h *Handler) fileSummary(doc *upstream.Document, project, file string) (*summary, error) {
	key := "pypi-file\x00" + doc.Digest.String() + "\x00" + project + "\x00" + file
	if v, ok := h.deps.Documents.Get(key); ok {
		return v.(*summary), nil
	}
	sum, err := scan(doc.Body, project, file)
	if err != nil {
		return nil, err
	}
	out := &summary{name: sum.name, target: sum.target, targetKey: sum.targetKey}
	if sum.target == nil || sum.targetKey == "" {
		return out, nil
	}
	out.releases = map[string]*release{sum.targetKey: sum.releases[sum.targetKey]}
	h.deps.Documents.Put(key, out, out.size())
	return out, nil
}

// size is about how many bytes s takes in memory.
func (s *summary) size() int64 {
	n := summarySize + len(s.name) + s.target.memory()
	if s.status != nil {
		n += len(s.status.Status) + len(s.status.Reason)
	}
	for _, v := range s.versions {
		n += stringSize + len(v)
	}
	for key, r := range s.releases {
		n += releaseSize + len(key)
		for _, f := range r.files {
			n += fileStampSize + len(f.name)
		}
	}
	return int64(n)
}

// memory is about how many bytes the strings and maps of f take.
func (f *fileEntry) memory() int {
	if f == nil {
		return 0
	}
	n := len(f.filename) + len(f.url) + len(f.yankedReason) + len(f.uploadTime) + len(f.provenance)
	if f.requiresPython != nil {
		n += len(*f.requiresPython)
	}
	for _, m := range []map[string]string{f.hashes, f.metadataHashes} {
		for k, v := range m {
			n += hashSize + len(k) + len(v)
		}
	}
	return n
}
