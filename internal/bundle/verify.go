package bundle

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// VerifyOptions configures Verify.
type VerifyOptions struct {
	// TrustedKeys are the public keys a signature may verify under.
	TrustedKeys []ed25519.PublicKey
	// AllowUnsigned accepts a bundle that carries no signature at all. A
	// bundle whose signatures all fail is refused regardless.
	AllowUnsigned bool

	// limits replaces the default bounds in tests.
	limits *verifyLimits
	// Sigstore accepts keyless signatures: the trusted root they verify
	// against and the identities that may have signed. Nil accepts none.
	Sigstore *SigstoreTrust

	// onBlob, when set, is told the offset and size of each blob entry's
	// content in the input once the blob verified: import's offset index.
	onBlob func(d blob.Digest, offset, size int64) error
}

// Safety bounds (ADR 0008) on what Verify holds in memory before the
// signature is checked, so an unsigned or forged bundle cannot exhaust it.
// They are far above any real bundle and not product limits.
const (
	// MaxReferencedDigests bounds the distinct blob digests records
	// reference (about 100 bytes each).
	MaxReferencedDigests = 20_000_000
	// MaxOCIEntries bounds the OCI blob links and manifests whose presence
	// Verify tracks to check manifests and tags against them.
	MaxOCIEntries = 20_000_000
	// MaxRecordParts bounds the record parts of all kinds.
	MaxRecordParts = 1_000_000
)

type verifyLimits struct{ digests, oci, parts int }

// allowedPAX are the only PAX records a bundle entry may carry: the ones
// archive/tar writes for a long name, a large size or a precise time.
// Anything else (GNU.sparse.*, which expands a small entry into terabytes
// of zeros, or vendor records) is refused.
var allowedPAX = map[string]bool{"path": true, "size": true, "mtime": true}

// VerifyReport is what Verify found in a bundle it accepted.
type VerifyReport struct {
	Manifest Manifest
	// ManifestBytes and SignatureBytes are bundle.json and bundle.sig as
	// read, which an importer keeps.
	ManifestBytes  []byte
	SignatureBytes []byte
	// KeyID is the id of the trusted key whose signature verified, or ""
	// for an unsigned bundle AllowUnsigned accepted.
	KeyID    string
	Unsigned bool
	// Counts is the number of records of each kind.
	Counts map[string]int64
}

// Verify reads a whole bundle from r and checks everything a reader can
// check before trusting any of it (ADR 0039 sections 3 and 4): the entry
// layout and headers, every record part's lines (strictly decoded and
// validated, each kind in its order), every blob's content against its
// name, the manifest against the parts and blobs it describes, a
// signature over the manifest by a trusted key, and that every digest a
// record references is a blob entry and every blob entry is referenced.
// It returns an error wrapping ErrInvalid for a bundle it refuses.
//
// Memory holds one record part, one OCI image's manifest digests and the
// set of referenced digests.
func Verify(ctx context.Context, r io.Reader, opts VerifyOptions) (*VerifyReport, error) {
	limits := verifyLimits{digests: MaxReferencedDigests, oci: MaxOCIEntries, parts: MaxRecordParts}
	if opts.limits != nil {
		limits = *opts.limits
	}
	cr := &countingReader{r: r}
	v := &verifier{
		raw:     cr,
		pos:     cr,
		onBlob:  opts.onBlob,
		tr:      tar.NewReader(cr),
		refs:    map[blob.Digest]bool{},
		oci:     map[string]bool{},
		list:    newBlobList(),
		counts:  map[string]int64{},
		kindIdx: -1,
		limits:  limits,
	}
	if err := v.walk(ctx); err != nil {
		return nil, err
	}
	keyID, err := checkSignaturesWith(v.manifestBytes, v.sigs, opts.TrustedKeys, opts.Sigstore)
	unsigned := false
	switch {
	case errors.Is(err, ErrUnsigned) && opts.AllowUnsigned:
		unsigned = true
	case err != nil:
		return nil, err
	}
	return &VerifyReport{Manifest: v.manifest, ManifestBytes: v.manifestBytes, SignatureBytes: v.sigBytes,
		KeyID: keyID, Unsigned: unsigned, Counts: v.counts}, nil
}

// Verification stages: what the next entry may be.
const (
	stageMagic = iota
	stageRecords
	stageBlobs
	stageSignature
	stageEnd
)

type verifier struct {
	raw io.Reader
	tr  *tar.Reader
	// pos counts the bytes read from the input; onBlob is VerifyOptions'.
	pos    *countingReader
	onBlob func(d blob.Digest, offset, size int64) error
	// limits bounds what the verifier holds in memory.
	limits verifyLimits
	// oci holds the OCI blob links and manifests read, keyed by ociKey.
	oci   map[string]bool
	stage int
	mtime time.Time

	// The current kind: its index in record.Kinds, last part number, and
	// the key of its last record.
	kindIdx int
	partN   int
	lastKey []string
	parts   []Part
	counts  map[string]int64
	image   imageState
	osv     osvState

	refs     map[blob.Digest]bool // by referenced digest: whether it was seen as a blob
	lastBlob blob.Digest
	list     *blobList

	manifest      Manifest
	manifestBytes []byte
	sigBytes      []byte
	sigs          Signatures
}

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// walk reads every entry and checks the layout.
func (v *verifier) walk(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := v.tr.Next()
		if errors.Is(err, io.EOF) {
			if err := v.drainTrailer(ctx); err != nil {
				return err
			}
			break
		}
		if err != nil {
			return refuse("reading the tar: %v", err)
		}
		if err := v.checkHeader(hdr); err != nil {
			return err
		}
		if err := v.entry(ctx, hdr); err != nil {
			return err
		}
	}
	switch v.stage {
	case stageEnd:
	case stageSignature:
		return refuse("bundle ends after its manifest, without %s", SignatureEntry)
	default:
		return refuse("bundle ends before its manifest (an incomplete export?)")
	}
	return v.checkComplete()
}

// maxTrailer is the most zero padding accepted after the tar archive's
// end (tar's own blocking pads to at most 10 KiB; dd and tape add more).
const maxTrailer = 1 << 20

// drainTrailer refuses anything after the tar archive's end other than
// at most maxTrailer zero bytes: a second archive appended to a signed
// bundle must not ride along with it, and an endless zero stream must not
// keep the reader busy.
func (v *verifier) drainTrailer(ctx context.Context) error {
	buf := make([]byte, 32<<10)
	total := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := v.raw.Read(buf)
		if total += n; total > maxTrailer {
			return refuse("more than %d bytes of padding follow the end of the tar archive", maxTrailer)
		}
		for _, c := range buf[:n] {
			if c != 0 {
				return refuse("data follows the end of the tar archive")
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return refuse("reading after the tar archive: %v", err)
		}
	}
}

// checkHeader checks the fixed header fields every entry has.
func (v *verifier) checkHeader(h *tar.Header) error {
	for k := range h.PAXRecords {
		if !allowedPAX[k] {
			return refuse("entry %q carries the PAX record %q", h.Name, k)
		}
	}
	switch {
	case h.Format&tar.FormatGNU != 0:
		return refuse("entry %q is in GNU tar format (bundles are USTAR or PAX)", h.Name)
	case h.Typeflag != tar.TypeReg:
		return refuse("entry %q is of type %q, not a regular file", h.Name, h.Typeflag)
	case h.Mode != 0o644 || h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" || h.Linkname != "":
		return refuse("entry %q does not have mode 0644, owner 0:0 and no names", h.Name)
	case h.Size < 0:
		return refuse("entry %q has a negative size", h.Name)
	}
	if v.mtime.IsZero() {
		v.mtime = h.ModTime
	} else if !h.ModTime.Equal(v.mtime) {
		return refuse("entry %q has a different modification time from the first entry", h.Name)
	}
	return nil
}

// entry dispatches one entry by stage and name.
func (v *verifier) entry(ctx context.Context, h *tar.Header) error {
	switch {
	case v.stage == stageMagic:
		return v.magic(h)
	case v.stage == stageRecords && strings.HasPrefix(h.Name, recordsDir):
		return v.part(ctx, h)
	case (v.stage == stageRecords || v.stage == stageBlobs) && strings.HasPrefix(h.Name, blobsDir):
		if v.stage == stageRecords {
			if err := v.endKind(); err != nil {
				return err
			}
		}
		v.stage = stageBlobs
		return v.blob(ctx, h)
	case (v.stage == stageRecords || v.stage == stageBlobs) && h.Name == ManifestEntry:
		if v.stage == stageRecords {
			if err := v.endKind(); err != nil {
				return err
			}
		}
		v.stage = stageSignature
		return v.readManifest(h)
	case v.stage == stageSignature && h.Name == SignatureEntry:
		v.stage = stageEnd
		return v.readSignatures(h)
	default:
		return refuse("unexpected entry %q at this position", h.Name)
	}
}

// readAll reads an entry of at most limit bytes whole.
func (v *verifier) readAll(h *tar.Header, limit int64) ([]byte, error) {
	if h.Size > limit {
		return nil, refuse("entry %q of %d bytes is over its bound of %d", h.Name, h.Size, limit)
	}
	b, err := io.ReadAll(v.tr)
	if err != nil {
		return nil, refuse("reading %q: %v", h.Name, err)
	}
	return b, nil
}

func (v *verifier) magic(h *tar.Header) error {
	if h.Name != MagicEntry {
		return refuse("the first entry is %q, not %q: not a stowhouse bundle", h.Name, MagicEntry)
	}
	b, err := v.readAll(h, int64(len(magic)))
	if err != nil {
		return refuse("not a stowhouse bundle of format version %d", FormatVersion)
	}
	if !bytes.Equal(b, magic) {
		return refuse("magic entry %q is not %q: not a bundle of format version %d", b, magic, FormatVersion)
	}
	v.stage = stageRecords
	return nil
}

// parsePartPath splits "records/<kind>/<NNNNNN>.ndjson".
func parsePartPath(name string) (kind string, n int, ok bool) {
	rest, ok := strings.CutPrefix(name, recordsDir)
	if !ok {
		return "", 0, false
	}
	kind, file, ok := strings.Cut(rest, "/")
	if !ok {
		return "", 0, false
	}
	num, ok := strings.CutSuffix(file, ".ndjson")
	if !ok || len(num) != 6 {
		return "", 0, false
	}
	n, err := strconv.Atoi(num)
	if err != nil || n < 1 || PartPath(kind, n) != name {
		return "", 0, false
	}
	return kind, n, true
}

// part checks one record part.
func (v *verifier) part(ctx context.Context, h *tar.Header) error {
	kind, n, ok := parsePartPath(h.Name)
	if !ok {
		return refuse("record entry %q is not records/<kind>/<NNNNNN>.ndjson", h.Name)
	}
	k, idx, ok := record.LookupKind(kind)
	if !ok {
		return refuse("record entry %q names unknown kind %q", h.Name, kind)
	}
	switch {
	case idx == v.kindIdx && n == v.partN+1:
	case idx > v.kindIdx && n == 1:
		if err := v.endKind(); err != nil {
			return err
		}
		v.kindIdx, v.lastKey = idx, nil
	default:
		return refuse("record entry %q is out of order (kinds in dependency order, parts numbered from 000001)", h.Name)
	}
	v.partN = n
	b, err := v.readAll(h, MaxPart)
	if err != nil {
		return err
	}
	if len(b) == 0 || b[len(b)-1] != '\n' {
		return refuse("record part %q is empty or does not end with a newline", h.Name)
	}
	sum := sha256.Sum256(b)
	p := Part{Kind: kind, Path: h.Name, Size: int64(len(b)), SHA256: hex.EncodeToString(sum[:])}
	for line := range bytes.SplitSeq(b[:len(b)-1], []byte("\n")) {
		if err := ctx.Err(); err != nil {
			return err
		}
		p.Count++
		l, err := record.Decode(line, record.OpPut)
		if err != nil {
			return fmt.Errorf("%w: %q line %d: %w", ErrInvalid, h.Name, p.Count, err)
		}
		if l.Kind != kind {
			return refuse("%s line %d: a %s record in a %s part", h.Name, p.Count, l.Kind, kind)
		}
		if p.V == 0 {
			p.V = l.V
		} else if l.V != p.V {
			return refuse("%s line %d: kind version %d in a part of version %d", h.Name, p.Count, l.V, p.V)
		}
		if err := v.order(k, l.Rec); err != nil {
			return fmt.Errorf("%w: %s line %d: %w", ErrInvalid, h.Name, p.Count, err)
		}
		for _, d := range l.Rec.Digests() {
			if _, ok := v.refs[d]; !ok {
				if len(v.refs) >= v.limits.digests {
					return refuse("records reference more than %d blobs", v.limits.digests)
				}
				v.refs[d] = false
			}
		}
	}
	v.counts[kind] += p.Count
	if len(v.parts) >= v.limits.parts {
		return refuse("bundle has more than %d record parts", v.limits.parts)
	}
	v.parts = append(v.parts, p)
	return nil
}

// order checks that rec comes after the kind's previous record.
func (v *verifier) order(k record.Kind, rec record.Record) error {
	switch k.Name {
	case record.KindOCIBlobLink:
		l := rec.(*record.OCIBlobLink)
		if err := v.addOCI(ociKey("blob", l.Repo, l.Name, l.Digest)); err != nil {
			return err
		}
	case record.KindOCIManifest:
		m := rec.(*record.OCIManifest)
		if err := v.image.add(m); err != nil {
			return err
		}
		for _, r := range m.Refs {
			if r.Kind == meta.OCIRefBlob && !v.oci[ociKey("blob", m.Repo, m.Name, r.Digest)] {
				return fmt.Errorf("oci manifest %q %q %s lists blob %s, which no oci_blob_link of the image carries", m.Repo, m.Name, m.Digest, r.Digest)
			}
		}
		return v.addOCI(ociKey("manifest", m.Repo, m.Name, m.Digest))
	case record.KindOCITag:
		t := rec.(*record.OCITag)
		if !v.oci[ociKey("manifest", t.Repo, t.Name, t.Digest)] {
			return fmt.Errorf("oci tag %q %q %q names manifest %s, which the bundle does not carry for the image", t.Repo, t.Name, t.Tag, t.Digest)
		}
	case record.KindOSVFeed:
		if err := v.osv.add(rec.(*record.OSVFeed)); err != nil {
			return err
		}
	}
	key := rec.Key()
	if v.lastKey != nil && record.CompareKeys(v.lastKey, key) >= 0 {
		return fmt.Errorf("%s %q does not sort after %q", k.Name, key, v.lastKey)
	}
	v.lastKey = key
	return nil
}

// ociKey identifies an OCI blob link or manifest of one image.
func ociKey(kind, repo, name string, d blob.Digest) string {
	return kind + "\x00" + repo + "\x00" + name + "\x00" + string(d[:])
}

// addOCI records an OCI link or manifest, within the bound.
func (v *verifier) addOCI(key string) error {
	if len(v.oci) >= v.limits.oci {
		return refuse("bundle has more than %d OCI blob links and manifests", v.limits.oci)
	}
	v.oci[key] = true
	return nil
}

// endKind checks what a kind's last record leaves to check.
func (v *verifier) endKind() error {
	if v.kindIdx >= 0 && record.Kinds[v.kindIdx].Name == record.KindOSVFeed {
		return v.osv.end()
	}
	return nil
}

// imageState checks the children-first order of oci_manifest records:
// images in key order, and within an image each manifest after every
// manifest it lists.
type imageState struct {
	repo, name string
	started    bool
	seen       map[blob.Digest]bool
}

func (s *imageState) add(m *record.OCIManifest) error {
	if !s.started || m.Repo != s.repo || m.Name != s.name {
		if s.started && record.CompareKeys([]string{s.repo, s.name}, []string{m.Repo, m.Name}) >= 0 {
			return fmt.Errorf("oci image %q %q does not sort after %q %q", m.Repo, m.Name, s.repo, s.name)
		}
		s.repo, s.name, s.started, s.seen = m.Repo, m.Name, true, map[blob.Digest]bool{}
	}
	if s.seen[m.Digest] {
		return fmt.Errorf("oci manifest %q %q %s appears twice", m.Repo, m.Name, m.Digest)
	}
	for _, r := range m.Refs {
		if r.Kind == meta.OCIRefManifest && !s.seen[r.Digest] {
			return fmt.Errorf("oci manifest %q %q %s comes before manifest %s, which it lists", m.Repo, m.Name, m.Digest, r.Digest)
		}
	}
	s.seen[m.Digest] = true
	return nil
}

// osvState checks that each ecosystem's osv_feed parts are complete and
// consistent.
type osvState struct {
	f     *record.OSVFeed
	count int
}

func (s *osvState) add(f *record.OSVFeed) error {
	if s.f != nil && s.f.Ecosystem == f.Ecosystem {
		if f.Part != s.f.Part+1 || f.Parts != s.f.Parts || f.Total != s.f.Total {
			return fmt.Errorf("osv %q part %d of %d does not follow part %d of %d", f.Ecosystem, f.Part, f.Parts, s.f.Part, s.f.Parts)
		}
		s.f, s.count = f, s.count+len(f.Records)
		return nil
	}
	if err := s.end(); err != nil {
		return err
	}
	if f.Part != 1 {
		return fmt.Errorf("osv %q starts at part %d", f.Ecosystem, f.Part)
	}
	s.f, s.count = f, len(f.Records)
	return nil
}

// end checks that the current ecosystem is complete.
func (s *osvState) end() error {
	if s.f == nil {
		return nil
	}
	if s.f.Part != s.f.Parts || s.count != s.f.Total {
		return fmt.Errorf("%w: osv %q ends at part %d of %d with %d of %d records", ErrInvalid, s.f.Ecosystem, s.f.Part, s.f.Parts, s.count, s.f.Total)
	}
	s.f = nil
	return nil
}

// blob checks one blob entry against its name.
func (v *verifier) blob(ctx context.Context, h *tar.Header) error {
	d, err := blob.ParseHex(strings.TrimPrefix(h.Name, blobsDir))
	if err != nil {
		return refuse("blob entry %q is not blobs/sha256/<64 lowercase hex digits>", h.Name)
	}
	if !v.lastBlob.IsZero() && bytes.Compare(v.lastBlob[:], d[:]) >= 0 {
		return refuse("blob %s is out of order or repeated (blobs ascend by digest)", d)
	}
	v.lastBlob = d
	if _, ok := v.refs[d]; !ok {
		return refuse("blob %s is not referenced by any record", d)
	}
	// archive/tar reads a header's blocks and nothing more, so the input
	// is now at the entry's first content byte.
	offset := v.pos.n
	hs := sha256.New()
	n, err := io.Copy(hs, ctxReader{ctx: ctx, r: v.tr})
	if err != nil {
		return refuse("reading blob %s: %v", d, err)
	}
	var got blob.Digest
	hs.Sum(got[:0])
	if n != h.Size || got != d {
		return refuse("blob entry %s holds content hashing to %s", d, got)
	}
	v.refs[d] = true
	v.list.add(d, n)
	if v.onBlob != nil {
		return v.onBlob(d, offset, n)
	}
	return nil
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// ctxReader fails reads once ctx is done.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// readManifest parses bundle.json and checks it describes the parts and
// blobs read.
func (v *verifier) readManifest(h *tar.Header) error {
	b, err := v.readAll(h, MaxManifest)
	if err != nil {
		return err
	}
	m, err := ParseManifest(b)
	if err != nil {
		return err
	}
	switch {
	case !m.CreatedAt.Equal(v.mtime):
		return refuse("manifest created_at %s is not the entries' modification time %s", m.CreatedAt, v.mtime)
	case !slices.Equal(m.Records, v.parts):
		return refuse("manifest's record parts do not match the bundle's (a part was changed, added, removed or reordered)")
	case m.Blobs != v.list.blobs():
		return refuse("manifest's blob list does not match the bundle's blobs")
	}
	v.manifest, v.manifestBytes = m, b
	return nil
}

func (v *verifier) readSignatures(h *tar.Header) error {
	b, err := v.readAll(h, MaxSignatures)
	if err != nil {
		return err
	}
	s, err := ParseSignatures(b)
	if err != nil {
		return err
	}
	v.sigs, v.sigBytes = s, b
	return nil
}

// checkComplete refuses a record that references a blob the bundle does
// not carry, unless the manifest of an incremental bundle declares it
// expected in the target (ADR 0039, amendment of #167). The declaration
// must be exact: every expected blob is referenced and not carried.
func (v *verifier) checkComplete() error {
	var expected map[blob.Digest]bool
	if inc := v.manifest.Incremental; inc != nil {
		expected = make(map[blob.Digest]bool, len(inc.ExpectedBlobs))
		for _, d := range inc.ExpectedBlobs {
			seen, ok := v.refs[d]
			switch {
			case !ok:
				return refuse("incremental bundle expects blob %s, which no record references", d)
			case seen:
				return refuse("incremental bundle expects blob %s, which it also carries", d)
			}
			expected[d] = true
		}
	}
	var missing []blob.Digest
	for d, seen := range v.refs {
		if !seen && !expected[d] {
			missing = append(missing, d)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	slices.SortFunc(missing, func(a, b blob.Digest) int { return bytes.Compare(a[:], b[:]) })
	return refuse("%d referenced blobs are missing from the bundle, the first %s", len(missing), missing[0])
}
