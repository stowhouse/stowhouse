package migrate

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/oci"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// maxImageManifests bounds the manifests one tag brings, its index's
// children among them.
const maxImageManifests = 512

// imageRef is a tag or a digest the source lists for an image.
type imageRef struct {
	// ref is the tag, or the digest in its "sha256:<hex>" form.
	ref string
	// digest is that of ref when it is one.
	digest blob.Digest
}

// ociLayout reads images through the source's registry API. Its listing
// only says which tags and manifests there are: layers are found from the
// manifests, so what no manifest refers to stays behind.
type ociLayout struct{ product string }

// digestDir matches the directory Artifactory keeps an untagged manifest
// in.
var digestDir = regexp.MustCompile(`^sha256(?::|__)([0-9a-f]{64})$`)

func (l ociLayout) place(f SourceFile) placement {
	var image, ref string
	switch l.product {
	case "nexus":
		// v2/<image>/manifests/<ref>, and v2/-/blobs/<digest>.
		p := strings.TrimPrefix(f.Path, "v2/")
		i := strings.LastIndex(p, "/manifests/")
		if i < 0 {
			return placement{generated: true}
		}
		image, ref = p[:i], p[i+len("/manifests/"):]
	default:
		// <image>/<ref>/manifest.json, or list.manifest.json for an
		// index, with the layers beside it.
		dir, file, ok := cutLast(f.Path, '/')
		if !ok || file != "manifest.json" && file != "list.manifest.json" {
			return placement{generated: true}
		}
		if image, ref, ok = cutLast(dir, '/'); !ok {
			return placement{unsupported: "it is a manifest without an image name and a tag"}
		}
	}
	im := &imageRef{ref: ref}
	if m := digestDir.FindStringSubmatch(ref); m != nil {
		d, err := blob.ParseDigest("sha256:" + m[1])
		if err != nil {
			return placement{unsupported: oneLine(err)}
		}
		im.ref, im.digest = d.String(), d
	}
	switch {
	case !oci.ValidName(image):
		return placement{unsupported: "it is not an image name of the distribution specification"}
	case im.digest.IsZero() && !oci.ValidTag(ref):
		return placement{unsupported: "it is not a tag of the distribution specification"}
	}
	return placement{key: image + "\x00" + im.ref, name: image, image: im}
}

func cutLast(s string, sep byte) (before, after string, found bool) {
	i := strings.LastIndexByte(s, sep)
	if i < 0 {
		return "", s, false
	}
	return s[:i], s[i+1:], true
}

// heldImage reports whether the target has the image u already, its tag
// included. conflict is set when the tag points elsewhere there.
func (r *repoRun) heldImage(ctx context.Context, u *unit) (held bool, conflict string, err error) {
	want := u.image.digest
	if s := u.files[0].Sums.SHA256; want.IsZero() && s != nil {
		copy(want[:], s)
	}
	if want.IsZero() {
		return false, "", nil // The listing does not say; the manifest will.
	}
	if u.image.digest.IsZero() {
		have, err := r.o.Store.GetOCITag(ctx, r.target.Name, u.name, u.image.ref)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			return false, "", nil
		case err != nil:
			return false, "", inStore("reading a tag", err)
		case have != want:
			return false, fmt.Sprintf("the target's tag points at %s, the source's at %s", have, want), nil
		}
	}
	_, err = r.o.Store.GetOCIManifest(ctx, r.target.Name, u.name, want)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return false, "", nil
	case err != nil:
		return false, "", inStore("reading a manifest", err)
	}
	return true, "", nil
}

// build reads the image's manifests and stores what they refer to.
func (l ociLayout) build(ctx context.Context, r *repoRun, u *unit) ([]record.Record, format.Description, error) {
	b := &imageBuild{r: r, u: u, at: r.when(u.files[0].Modified), by: r.actor(u.files[0].By), seen: map[blob.Digest]bool{}}
	want := u.files[0].Sums
	if !u.image.digest.IsZero() {
		want.SHA256 = u.image.digest[:]
	}
	d, err := b.manifest(ctx, u.image.ref, want, u.files[0].Size)
	if err != nil {
		return nil, format.Description{}, err
	}
	desc := format.Description{Name: u.name}
	if u.image.digest.IsZero() {
		b.out = append(b.out, record.FromOCITag(meta.OCITag{Repo: r.target.Name, Name: u.name, Tag: u.image.ref, Digest: d, UpdatedAt: b.at}))
		desc.Version = u.image.ref
	}
	u.bytes = b.bytes
	return b.out, desc, nil
}

type imageBuild struct {
	r     *repoRun
	u     *unit
	at    time.Time
	by    string
	seen  map[blob.Digest]bool
	out   []record.Record
	bytes int64
}

var manifestAccept = strings.Join([]string{oci.MediaTypeImageIndex, oci.MediaTypeDockerManifestList, oci.MediaTypeImageManifest, oci.MediaTypeDockerManifest}, ", ")

// manifest reads the manifest ref names, stores it after everything it
// refers to, and returns its digest.
func (b *imageBuild) manifest(ctx context.Context, ref string, want Checksums, size int64) (blob.Digest, error) {
	r := b.r
	if len(b.seen) >= maxImageManifests {
		return blob.Digest{}, fmt.Errorf("%w: the image has more than %d manifests", errUnsupported, maxImageManifests)
	}
	req := r.src.Registry(r.source, b.u.name+"/manifests/"+ref)
	req.header = http.Header{"Accept": {manifestAccept}}
	body, h, err := r.client.getBytes(ctx, req, oci.MaxManifestBytes)
	if err != nil {
		return blob.Digest{}, err
	}
	d := blob.Sum(body)
	stated := h.Get("Docker-Content-Digest")
	cr := newCheckedReader(strings.NewReader(string(body)), want, size, oci.MaxManifestBytes)
	switch {
	case want.SHA256 != nil && string(want.SHA256) != string(d[:]):
		return blob.Digest{}, fmt.Errorf("%w: manifest %s has the digest %s, not sha256:%x", errContent, ref, d, want.SHA256)
	case !want.strong() && stated == "":
		return blob.Digest{}, fmt.Errorf("the source states no checksum of manifest %s", ref)
	case stated != "" && stated != d.String():
		return blob.Digest{}, fmt.Errorf("%w: manifest %s has the digest %s, not %.100q", errContent, ref, d, stated)
	}
	// The registry API serves the manifest itself: its listed size and
	// other checksums are checked where the listing is of the same bytes.
	if want.SHA256 == nil && want.strong() {
		buf := make([]byte, 32<<10)
		for {
			if _, err := cr.Read(buf); err != nil {
				if cr.err != nil {
					return blob.Digest{}, fmt.Errorf("manifest %s: %w", ref, cr.err)
				}
				break
			}
		}
	}
	if b.seen[d] {
		return d, nil
	}
	b.seen[d] = true
	ct := h.Get("Content-Type")
	parsed, err := oci.ParseManifest(ct, body)
	if err != nil {
		return blob.Digest{}, fmt.Errorf("manifest %s: %w", ref, err)
	}
	for _, c := range parsed.Manifests {
		if b.seen[c.Digest] {
			continue
		}
		_, err := r.o.Store.GetOCIManifest(ctx, r.target.Name, b.u.name, c.Digest)
		switch {
		case err == nil:
			b.seen[c.Digest] = true
			continue
		case !errors.Is(err, meta.ErrNotFound):
			return blob.Digest{}, inStore("reading a manifest", err)
		}
		if _, err := b.manifest(ctx, c.Digest.String(), Checksums{SHA256: c.Digest[:]}, c.Size); err != nil {
			if hasStatus(err, http.StatusNotFound) {
				return blob.Digest{}, fmt.Errorf("the source does not hold all of the index: %w", err)
			}
			return blob.Digest{}, err
		}
	}
	layers := parsed.Layers
	if parsed.Config != nil {
		layers = append([]oci.Descriptor{*parsed.Config}, layers...)
	}
	for _, l := range layers {
		if err := b.layer(ctx, l); err != nil {
			return blob.Digest{}, err
		}
	}
	info, err := r.o.Blobs.Put(ctx, strings.NewReader(string(body)), d)
	if err != nil {
		return blob.Digest{}, inStore("storing a manifest", err)
	}
	r.pin(d, info.Pin)
	b.bytes += int64(len(body))
	m, refs, err := oci.ReplayedManifest(r.target.Name, b.u.name, ct, body)
	if err != nil {
		return blob.Digest{}, err
	}
	m.CreatedAt, m.CreatedBy = b.at, b.by
	b.out = append(b.out, record.FromOCIManifest(m, refs))
	return d, nil
}

func (b *imageBuild) layer(ctx context.Context, l oci.Descriptor) error {
	r := b.r
	if b.seen[l.Digest] {
		return nil
	}
	b.seen[l.Digest] = true
	_, err := r.o.Store.GetOCIBlobLink(ctx, r.target.Name, b.u.name, l.Digest)
	switch {
	case err == nil:
		return nil // The target's own link keeps the blob.
	case !errors.Is(err, meta.ErrNotFound):
		return inStore("reading a blob link", err)
	}
	// Images share layers: one worker fetches each, the others find it.
	unlock := r.layers.lock(l.Digest)
	defer unlock()
	pin, held, err := r.hold(ctx, l.Digest)
	if err != nil {
		return err
	}
	if held {
		r.pin(l.Digest, pin)
		b.link(l.Digest)
		return nil
	}
	st, err := r.fetch(ctx, r.src.Registry(r.source, b.u.name+"/blobs/"+l.Digest.String()), Checksums{SHA256: l.Digest[:]}, l.Size, l.Size)
	if err != nil {
		if fatal(err) {
			return err
		}
		return fmt.Errorf("layer %s (%s): %w", l.Digest, cmp.Or(l.MediaType, "no media type"), err)
	}
	r.pin(l.Digest, st.pin)
	b.bytes += st.size
	b.link(l.Digest)
	return nil
}

func (b *imageBuild) link(d blob.Digest) {
	b.out = append(b.out, record.FromOCIBlobLink(meta.OCIBlobLink{Repo: b.r.target.Name, Name: b.u.name, Digest: d, CreatedAt: b.at, CreatedBy: b.by}))
}
