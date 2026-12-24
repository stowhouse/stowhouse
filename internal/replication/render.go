package replication

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// maxManifestDepth bounds the child manifests a manifest's dependencies
// follow: an index of indexes nests a few levels, never this many.
const maxManifestDepth = 8

// Page is one rendered page of a repository's change feed.
type Page struct {
	InstallID string
	// Next is the cursor to ask for next and Head the repository's
	// highest sequence number.
	Next, Head int64
	// Body holds the page's record lines.
	Body []byte
	// Puts and Deletes count the lines by operation.
	Puts, Deletes int
}

// Render renders changes, read from snap, as record lines (ADR 0045
// section 2): a key whose row exists is a put, preceded by the current
// state of what it depends on; a key with none is a delete. A record is
// written at most once per page. The page's deletes come first,
// dependants before what they depend on (a dist-tag before its version,
// a tag before its manifest, a manifest before its blob links), then its
// puts in sequence order. Facts of hosted versions are those of
// ecosystem, the repository's. Once the body is past maxBytes no further
// change is taken, so Next is the last change rendered.
//
// A page never exceeds maxPageBody bytes or maxPageLines lines, the
// bounds the target reads (decodePage): a change whose lines, with what
// they depend on, would take the page past them ends the page before it;
// the first change of a page past them is refused with
// ErrPageTooLarge, since no page can carry it.
//
// With WithPromotions, a version or manifest is also preceded by the
// promotions log rows that name it (ADR 0045 section 3 as amended).
func Render(ctx context.Context, snap meta.FeedSnapshot, ecosystem string, head meta.FeedHead, after int64, changes []meta.Change, maxBytes int,
	opts ...RenderOption,
) (*Page, error) {
	r := &renderer{snap: snap, ecosystem: ecosystem, installID: head.InstallID, sent: map[string]bool{}}
	for _, o := range opts {
		o(r)
	}
	p := &Page{InstallID: head.InstallID, Head: head.Head, Next: after}
	if pf, ok := snap.(meta.FeedPrefetcher); ok {
		if err := pf.Prefetch(ctx, changes); err != nil {
			return nil, fmt.Errorf("replication: %w", err)
		}
	}
	for _, c := range changes {
		if p.Next > after && r.size() >= maxBytes {
			break
		}
		mark := r.mark()
		if err := r.change(ctx, c); err != nil {
			return nil, fmt.Errorf("replication: change %d (%s %q): %w", c.Seq, c.Kind, c.Key, err)
		}
		if int64(r.size()) > maxPageBody || r.puts+r.deletes > maxPageLines {
			if p.Next == after {
				return nil, fmt.Errorf("%w: change %d (%s %q) needs %d bytes in %d lines with what it depends on, over the bound of %d bytes and %d lines",
					ErrPageTooLarge, c.Seq, c.Kind, c.Key, r.size(), r.puts+r.deletes, maxPageBody, maxPageLines)
			}
			r.reset(mark)
			break
		}
		p.Next = c.Seq
	}
	slices.SortStableFunc(r.dels, func(a, b deleteLine) int { return cmp.Compare(deleteRank[a.kind], deleteRank[b.kind]) })
	var body bytes.Buffer
	for _, d := range r.dels {
		body.Write(d.line)
	}
	body.Write(r.buf.Bytes())
	p.Body, p.Puts, p.Deletes = body.Bytes(), r.puts, r.deletes
	return p, nil
}

// deleteRank orders a page's deletes: dependants first, as the source
// removed them.
var deleteRank = map[string]int{
	record.KindHostedDistTag: 0, record.KindOCITag: 0,
	record.KindHostedVersion: 1, record.KindHostedFile: 1,
	record.KindOCIManifest: 2,
	record.KindOCIBlobLink: 3, record.KindHostedName: 3,
}

// deleteLine is a rendered delete line.
type deleteLine struct {
	kind string
	line []byte
}

// RenderOption changes what Render writes.
type RenderOption func(*renderer)

// WithPromotions makes Render write the promotions log rows of each
// version and manifest it writes: what a target that asked for them
// (?promotions=1) gets. A target that did not would refuse the kind.
func WithPromotions() RenderOption { return func(r *renderer) { r.promotions = true } }

// WithProperties makes Render say of each hosted version and file which
// custom properties it has, {} for none (ADR 0098): what a target that
// asked for them (?properties=1) gets. Without it a record says nothing of
// them, which a target of an earlier release would refuse to read.
func WithProperties() RenderOption { return func(r *renderer) { r.properties = true } }

type renderer struct {
	snap      meta.FeedSnapshot
	ecosystem string
	// installID is the source installation's id: the origin of the
	// promotions it wrote itself.
	installID string
	// promotions is whether promotions log rows are written.
	promotions bool
	// properties is whether custom properties are written.
	properties    bool
	buf           bytes.Buffer
	dels          []deleteLine
	delBytes      int
	sent          map[string]bool
	sentOrder     []string
	puts, deletes int
	// unclaimed are the image names looked up and found without a claim
	// (ociClaim), by the id of the claim record they would have.
	unclaimed map[string]bool
}

// ErrPageTooLarge is wrapped by Render's error when a single change, with
// what it depends on, does not fit in a page.
var ErrPageTooLarge = errors.New("replication: a change does not fit in a page")

// renderMark is a renderer's state to return to.
type renderMark struct {
	buf, dels, delBytes, sent, puts, deletes int
}

func (r *renderer) size() int { return r.buf.Len() + r.delBytes }

func (r *renderer) mark() renderMark {
	return renderMark{r.buf.Len(), len(r.dels), r.delBytes, len(r.sentOrder), r.puts, r.deletes}
}

// reset forgets everything rendered since m.
func (r *renderer) reset(m renderMark) {
	r.buf.Truncate(m.buf)
	r.dels, r.delBytes = r.dels[:m.dels], m.delBytes
	for _, k := range r.sentOrder[m.sent:] {
		delete(r.sent, k)
	}
	r.sentOrder = r.sentOrder[:m.sent]
	r.puts, r.deletes = m.puts, m.deletes
}

// id names a record in sent.
func id(kind string, key []string) string { return kind + "\x00" + strings.Join(key, "\x00") }

// put writes rec's line unless the page has it already.
func (r *renderer) put(rec record.Record) error {
	k := id(rec.Kind(), rec.Key())
	if r.sent[k] {
		return nil
	}
	line, err := record.Encode(rec)
	if err != nil {
		return err
	}
	r.sent[k] = true
	r.sentOrder = append(r.sentOrder, k)
	r.buf.Write(line)
	r.puts++
	return nil
}

// del writes the delete line of kind's key.
func (r *renderer) del(kind string, key []string) error {
	k := id(kind, key)
	if r.sent[k] {
		return nil
	}
	d, err := record.NewDeleted(kind, key)
	if err != nil {
		return err
	}
	line, err := record.EncodeDelete(d)
	if err != nil {
		return err
	}
	r.sent[k] = true
	r.sentOrder = append(r.sentOrder, k)
	r.dels = append(r.dels, deleteLine{kind: kind, line: line})
	r.delBytes += len(line)
	r.deletes++
	return nil
}

// arity returns an error unless key has n fields.
func arity(key []string, n int) error {
	if len(key) != n {
		return fmt.Errorf("%w: key has %d fields, want %d", meta.ErrInvalid, len(key), n)
	}
	return nil
}

// change renders one change.
func (r *renderer) change(ctx context.Context, c meta.Change) error {
	k := c.Key
	var found bool
	var err error
	switch c.Kind {
	case meta.ChangeHostedName:
		if err := arity(k, 2); err != nil {
			return err
		}
		found, err = r.claim(ctx, k[0], k[1])
	case meta.ChangeHostedVersion:
		if err := arity(k, 3); err != nil {
			return err
		}
		found, err = r.version(ctx, k[0], k[1], k[2])
	case meta.ChangeHostedFile:
		if err := arity(k, 2); err != nil {
			return err
		}
		found, err = r.file(ctx, k[0], k[1])
	case meta.ChangeHostedDistTag:
		if err := arity(k, 3); err != nil {
			return err
		}
		found, err = r.distTag(ctx, k[0], k[1], k[2])
	case meta.ChangeOCIBlobLink, meta.ChangeOCIManifest:
		if err := arity(k, 3); err != nil {
			return err
		}
		d, perr := blob.ParseDigest(k[2])
		if perr != nil {
			return fmt.Errorf("%w: %w", meta.ErrInvalid, perr)
		}
		if c.Kind == meta.ChangeOCIBlobLink {
			found, err = r.link(ctx, k[0], k[1], d)
		} else {
			found, err = r.manifest(ctx, k[0], k[1], d, 0)
		}
	case meta.ChangeOCITag:
		if err := arity(k, 3); err != nil {
			return err
		}
		found, err = r.tag(ctx, k[0], k[1], k[2])
	default:
		return fmt.Errorf("%w: unknown change kind %q", meta.ErrInvalid, c.Kind)
	}
	if err != nil || found {
		return err
	}
	return r.del(c.Kind, k)
}

func (r *renderer) claim(ctx context.Context, repo, name string) (bool, error) {
	if r.sent[id(record.KindHostedName, []string{repo, name})] {
		return true, nil
	}
	c, ok, err := r.snap.HostedClaim(ctx, repo, name)
	if err != nil || !ok {
		return false, err
	}
	return true, r.put(record.FromHostedClaim(c))
}

// facts writes the attestations and SBOMs of a version or manifest.
func (r *renderer) facts(ctx context.Context, oci bool, name, version string) error {
	atts, sboms, err := r.snap.Facts(ctx, oci, name, version)
	if err != nil {
		return err
	}
	// Facts of a hosted version are those of the repository's ecosystem:
	// the target accepts no others (puller.checkFacts).
	want := r.ecosystem
	if oci {
		want = config.FormatOCI
	}
	for _, a := range atts {
		if a.Coordinates.Ecosystem != want {
			continue
		}
		if err := r.put(record.FromAttestation(a)); err != nil {
			return err
		}
	}
	// An SBOM an upstream sent along stays here: a release that does not know
	// the source would take it for the operator's.
	for _, s := range sboms {
		if s.SBOM.Coordinates.Ecosystem != want || !s.SBOM.Trusted() {
			continue
		}
		if err := r.put(record.FromSBOM(s.SBOM, s.Components)); err != nil {
			return err
		}
	}
	return nil
}

// log writes the promotions log rows from or to repo that name a version
// or manifest, when the target asked for them. A row an import wrote
// here keeps the origin it came with, so it is one row everywhere.
func (r *renderer) log(ctx context.Context, repo string, oci bool, name, version string) error {
	if !r.promotions {
		return nil
	}
	ps, err := r.snap.Promotions(ctx, repo, oci, name, version)
	if err != nil {
		return err
	}
	for _, p := range ps {
		rec := record.FromPromotion(r.installID, p)
		if p.Origin != "" {
			rec.Origin = p.Origin
		}
		if err := r.put(rec); err != nil {
			return err
		}
	}
	return nil
}

// version writes a hosted version after its claim and facts.
func (r *renderer) version(ctx context.Context, repo, name, version string) (bool, error) {
	if r.sent[id(record.KindHostedVersion, []string{repo, name, version})] {
		return true, nil
	}
	v, files, ok, err := r.snap.HostedVersion(ctx, repo, name, version)
	if err != nil || !ok {
		return false, err
	}
	if _, err := r.claim(ctx, repo, name); err != nil {
		return false, err
	}
	if err := r.facts(ctx, false, name, version); err != nil {
		return false, err
	}
	if err := r.log(ctx, repo, false, name, version); err != nil {
		return false, err
	}
	rec := record.FromHostedVersion(v, files)
	rec.Properties = r.said(v.Properties)
	return true, r.put(rec)
}

func (r *renderer) file(ctx context.Context, repo, path string) (bool, error) {
	f, ok, err := r.snap.HostedFile(ctx, repo, path)
	if err != nil || !ok {
		return false, err
	}
	// Its claim first, as a version's: the target would otherwise claim
	// the path from the file, for the file's writer and time.
	if _, err := r.claim(ctx, repo, f.Name); err != nil {
		return false, err
	}
	rec := record.FromHostedFile(f)
	rec.Properties = r.said(f.Properties)
	return true, r.put(rec)
}

// said is p as a record of the page has it: nil says nothing.
func (r *renderer) said(p meta.Properties) meta.Properties {
	switch {
	case !r.properties:
		return nil
	case p == nil:
		return meta.Properties{}
	}
	return p
}

// distTag writes a dist-tag after the version it names.
func (r *renderer) distTag(ctx context.Context, repo, name, tag string) (bool, error) {
	t, ok, err := r.snap.HostedDistTag(ctx, repo, name, tag)
	if err != nil || !ok {
		return false, err
	}
	if _, err := r.version(ctx, repo, name, t.Version); err != nil {
		return false, err
	}
	return true, r.put(record.FromHostedDistTag(t))
}

// ociClaim writes the claim of image name before the first record of
// its content in the page (ADR 0045, as amended): the target's store
// claims a name with the first content it writes under it, for that
// content's writer and time, unless the source's claim is there already.
// A source of the release before image names were claimed, running
// beside this one in a rolling upgrade, wrote content without a claim;
// that the name has none is then remembered for the page.
func (r *renderer) ociClaim(ctx context.Context, repo, name string) error {
	k := id(record.KindHostedName, []string{repo, name})
	if r.sent[k] || r.unclaimed[k] {
		return nil
	}
	found, err := r.claim(ctx, repo, name)
	if err == nil && !found {
		if r.unclaimed == nil {
			r.unclaimed = map[string]bool{}
		}
		r.unclaimed[k] = true
	}
	return err
}

// link writes a blob link after the claim of its image name.
func (r *renderer) link(ctx context.Context, repo, name string, d blob.Digest) (bool, error) {
	l, ok, err := r.snap.OCIBlobLink(ctx, repo, name, d)
	if err != nil || !ok {
		return false, err
	}
	if err := r.ociClaim(ctx, repo, name); err != nil {
		return false, err
	}
	return true, r.put(record.FromOCIBlobLink(l))
}

// manifest writes a manifest after the claim of its image name, the links
// of its blobs, its child manifests (children first) and its facts.
func (r *renderer) manifest(ctx context.Context, repo, name string, d blob.Digest, depth int) (bool, error) {
	if r.sent[id(record.KindOCIManifest, []string{repo, name, d.String()})] {
		return true, nil
	}
	if depth > maxManifestDepth {
		return false, fmt.Errorf("%w: manifest %s nests more than %d levels", meta.ErrInvalid, d, maxManifestDepth)
	}
	m, refs, ok, err := r.snap.OCIManifest(ctx, repo, name, d)
	if err != nil || !ok {
		return false, err
	}
	if err := r.ociClaim(ctx, repo, name); err != nil {
		return false, err
	}
	for _, ref := range refs {
		var err error
		if ref.Kind == meta.OCIRefManifest {
			_, err = r.manifest(ctx, repo, name, ref.Digest, depth+1)
		} else {
			_, err = r.link(ctx, repo, name, ref.Digest)
		}
		if err != nil {
			return false, err
		}
	}
	if err := r.facts(ctx, true, name, d.String()); err != nil {
		return false, err
	}
	if err := r.log(ctx, repo, true, name, d.String()); err != nil {
		return false, err
	}
	return true, r.put(record.FromOCIManifest(m, refs))
}

// tag writes a tag after its manifest.
func (r *renderer) tag(ctx context.Context, repo, name, tag string) (bool, error) {
	t, ok, err := r.snap.OCITag(ctx, repo, name, tag)
	if err != nil || !ok {
		return false, err
	}
	if _, err := r.manifest(ctx, repo, name, t.Digest, 0); err != nil {
		return false, err
	}
	return true, r.put(record.FromOCITag(t))
}
