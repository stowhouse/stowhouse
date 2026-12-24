// Package bundle is the offline bundle of ADR 0039: one versioned, signed,
// streaming tar of NDJSON records (internal/bundle/record) and the
// content-addressed blobs they reference. It is how an air-gapped
// installation receives packages, images and the facts about them from a
// connected one.
//
// A bundle's entries, in this order and no others:
//
//	stowhouse-bundle                  the line "stowhouse-bundle 1\n"
//	records/<kind>/<part>.ndjson      record parts, kinds in record.Kinds order
//	blobs/sha256/<hex>                every referenced blob once, ascending
//	bundle.json                       the manifest
//	bundle.sig                        Ed25519 signatures over bundle.json
//
// The manifest comes last because a streaming writer learns the digests of
// its parts only after writing them; a reader verifies the whole file
// before trusting any of it. Export writes a bundle (export.go) and Verify
// checks one (verify.go). Import is M5-BUNDLE-2.
package bundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
)

// ErrInvalid is wrapped by every error for a bundle that breaks the format
// or fails verification.
var ErrInvalid = errors.New("invalid bundle")

// Format names and versions.
const (
	// FormatName is the manifest's format field and the first word of
	// the magic entry.
	FormatName = "stowhouse-bundle"
	// FormatVersion is the container layout version this build writes and
	// reads. It changes only when the layout changes incompatibly.
	FormatVersion = 1
)

// Entry names.
const (
	MagicEntry     = "stowhouse-bundle"
	ManifestEntry  = "bundle.json"
	SignatureEntry = "bundle.sig"
	recordsDir     = "records/"
	blobsDir       = "blobs/sha256/"
)

// Safety bounds under ADR 0008, not product limits.
const (
	// MaxPart is the largest record part: 64 MiB, or one line of up to
	// record.MaxLine bytes and its newline.
	MaxPart = record.MaxLine + 1
	// MaxManifest is the largest bundle.json.
	MaxManifest = 16 << 20
	// MaxSignatures is the largest bundle.sig.
	MaxSignatures = 256 << 10
	// maxParts bounds the part number, which has six digits.
	maxParts = 999999
)

// magic is the magic entry's content.
var magic = []byte(FormatName + " " + strconv.Itoa(FormatVersion) + "\n")

// PartPath is the entry name of a kind's n-th record part, from 1.
func PartPath(kind string, n int) string {
	return fmt.Sprintf("%s%s/%06d.ndjson", recordsDir, kind, n)
}

// BlobPath is the entry name of a blob.
func BlobPath(d blob.Digest) string { return blobsDir + d.Hex() }

// Manifest is bundle.json.
type Manifest struct {
	Format        string    `json:"format"`
	FormatVersion int       `json:"format_version"`
	BundleID      string    `json:"bundle_id"`
	CreatedAt     time.Time `json:"created_at"`
	Source        Source    `json:"source"`
	Selection     Selection `json:"selection"`
	Records       []Part    `json:"records"`
	Blobs         Blobs     `json:"blobs"`
	// Incremental is set on a bundle that carries only what changed since
	// an earlier one (ADR 0039, amendment of #167). Older builds refuse
	// such a manifest as having an unknown field, which is the point: they
	// would read it as a complete bundle.
	Incremental *Incremental `json:"incremental,omitempty"`
}

// Incremental describes a bundle that holds only the records that differ
// from those of the bundle named by Since, and not the blobs that bundle
// carried.
type Incremental struct {
	// Since is the bundle_id of the bundle this one builds on.
	Since string `json:"since"`
	// ExpectedBlobs are the blobs the carried records reference that the
	// bundle does not carry because Since did: ascending, distinct. The
	// target must hold each, which the import's preflight checks.
	ExpectedBlobs []blob.Digest `json:"expected_blobs"`
}

// Source describes the installation that wrote the bundle.
type Source struct {
	StowhouseVersion string `json:"stowhouse_version"`
	// InstallID is the source's gc_state.install_id.
	InstallID string `json:"install_id"`
	// SchemaMigration is informational: compatibility is decided by kind
	// versions, never by schema numbers.
	SchemaMigration int `json:"schema_migration"`
	// ChangesSeq is the highest replication change sequence in the
	// export's snapshot, once M5-REPL-1 adds the change feed; zero until
	// then.
	ChangesSeq int64 `json:"changes_seq,omitempty"`
}

// Selection is what the export was asked for.
type Selection struct {
	// Repos are the repositories named, sorted; empty means every
	// repository.
	Repos         []string `json:"repos"`
	IncludeConfig bool     `json:"include_config"`
	IncludeCache  bool     `json:"include_cache"`
	IncludeOSV    bool     `json:"include_osv"`
}

// Part describes one record part.
type Part struct {
	Kind   string `json:"kind"`
	V      int    `json:"v"`
	Path   string `json:"path"`
	Count  int64  `json:"count"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Blobs describes the blob entries.
type Blobs struct {
	Count int64 `json:"count"`
	Bytes int64 `json:"bytes"`
	// ListSHA256 is the SHA-256 of the lines "sha256:<hex> <size>\n" for
	// every blob entry in entry order: it binds the exact set of blobs to
	// the signature.
	ListSHA256 string `json:"list_sha256"`
}

// blobList hashes the blob list as Blobs.ListSHA256 defines it.
type blobList struct {
	h     hash.Hash
	count int64
	bytes int64
}

func newBlobList() *blobList { return &blobList{h: sha256.New()} }

func (l *blobList) add(d blob.Digest, size int64) {
	fmt.Fprintf(l.h, "%s %d\n", d, size)
	l.count++
	l.bytes += size
}

func (l *blobList) blobs() Blobs {
	return Blobs{Count: l.count, Bytes: l.bytes, ListSHA256: hex.EncodeToString(l.h.Sum(nil))}
}

// encodeManifest returns m's bytes as written: indented JSON with a
// trailing newline.
func encodeManifest(m Manifest) ([]byte, error) {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("bundle: manifest: %w", err)
	}
	return append(b, '\n'), nil
}

// ParseManifest decodes bundle.json strictly and checks its own
// invariants: the format and version, the id and time, and that every part
// names a known kind and version at its path. Whether the parts and blobs
// match the bundle's entries is Verify's job.
func ParseManifest(b []byte) (Manifest, error) {
	if len(b) > MaxManifest {
		return Manifest{}, fmt.Errorf("%w: manifest of %d bytes is over %d", ErrInvalid, len(b), MaxManifest)
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("%w: manifest: %w", ErrInvalid, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Manifest{}, fmt.Errorf("%w: manifest: trailing data", ErrInvalid)
	}
	// The signed bytes must be the one encoding of what they say: no
	// duplicate or case-folded keys, no other spacing or field order that
	// a different reader might resolve differently.
	if canon, err := encodeManifest(m); err != nil || !bytes.Equal(canon, b) {
		return Manifest{}, fmt.Errorf("%w: manifest is not in its canonical encoding", ErrInvalid)
	}
	switch {
	case m.Format != FormatName:
		return Manifest{}, fmt.Errorf("%w: manifest format %q is not %q", ErrInvalid, m.Format, FormatName)
	case m.FormatVersion != FormatVersion:
		return Manifest{}, fmt.Errorf("%w: manifest format version %d is not known to this build (it reads %d)", ErrInvalid, m.FormatVersion, FormatVersion)
	case m.BundleID == "" || m.CreatedAt.IsZero():
		return Manifest{}, fmt.Errorf("%w: manifest needs a bundle id and a creation time", ErrInvalid)
	case m.Blobs.Count < 0 || m.Blobs.Bytes < 0:
		return Manifest{}, fmt.Errorf("%w: manifest blob counts are negative", ErrInvalid)
	}
	if inc := m.Incremental; inc != nil {
		if inc.Since == "" || inc.ExpectedBlobs == nil {
			return Manifest{}, fmt.Errorf("%w: manifest's incremental section needs a base bundle id and a list of expected blobs", ErrInvalid)
		}
		for i := 1; i < len(inc.ExpectedBlobs); i++ {
			if bytes.Compare(inc.ExpectedBlobs[i-1][:], inc.ExpectedBlobs[i][:]) >= 0 {
				return Manifest{}, fmt.Errorf("%w: manifest's expected blobs are not ascending and distinct", ErrInvalid)
			}
		}
	}
	for _, p := range m.Records {
		k, _, ok := record.LookupKind(p.Kind)
		if !ok {
			return Manifest{}, fmt.Errorf("%w: manifest names unknown kind %q", ErrInvalid, p.Kind)
		}
		if p.V < 1 || p.V > k.V {
			return Manifest{}, fmt.Errorf("%w: manifest names kind %s version %d, which this build does not read (it reads up to %d)", ErrInvalid, p.Kind, p.V, k.V)
		}
		if p.Count < 0 || p.Size < 0 || !strings.HasPrefix(p.Path, recordsDir+p.Kind+"/") {
			return Manifest{}, fmt.Errorf("%w: manifest part %q of kind %s is malformed", ErrInvalid, p.Path, p.Kind)
		}
	}
	return m, nil
}
