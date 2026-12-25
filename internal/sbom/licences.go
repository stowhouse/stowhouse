package sbom

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format/apk"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// maxCachedLicences bounds the SBOMs whose licences a LicenceFacts keeps.
const maxCachedLicences = 1024

// LicenceFacts gives the licence rule what the stored SBOMs say about
// licences (policy.SBOMLicences, ADR 0090). It is safe for concurrent use.
type LicenceFacts struct {
	store meta.SBOMs
	blobs blob.Store

	// cache keeps the facts of each SBOM read, by its row ID: a stored
	// document never changes, so an entry never goes stale.
	mu    sync.Mutex
	cache map[int64]policy.SBOMLicenceFacts
}

var _ policy.SBOMLicences = (*LicenceFacts)(nil)

// NewLicenceFacts returns LicenceFacts over store and blobs.
func NewLicenceFacts(store meta.SBOMs, blobs blob.Store) *LicenceFacts {
	return &LicenceFacts{store: store, blobs: blobs}
}

// SBOMLicences implements policy.SBOMLicences. A digest that is not a
// SHA-256 has no SBOM: they are recorded under it (ADR 0036).
func (f *LicenceFacts) SBOMLicences(ctx context.Context, c coord.Coordinates, digest string) ([]policy.SBOMLicenceFacts, error) {
	d, err := blob.ParseDigest(digest)
	if err != nil || c.Version == "" {
		return nil, nil //nolint:nilerr // See the comment.
	}
	rows, err := f.store.ListSBOMs(ctx, meta.SBOMFilter{Coordinates: c, ArtifactDigest: d, Limit: meta.MaxStoredSBOMsPerVersion})
	if err != nil {
		return nil, fmt.Errorf("sbom: licences of %s: %w", c, err)
	}
	out := make([]policy.SBOMLicenceFacts, 0, len(rows))
	for _, r := range rows {
		s, err := f.facts(ctx, r)
		if errors.Is(err, meta.ErrNotFound) {
			// Deleted since it was listed.
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("sbom: licences of %s: %w", c, err)
		}
		// Not cached with the rest: it may change (meta.SBOMs.PutSBOM).
		s.Upstream = !r.Trusted()
		out = append(out, s)
	}
	return out, nil
}

func (f *LicenceFacts) facts(ctx context.Context, r meta.SBOM) (policy.SBOMLicenceFacts, error) {
	f.mu.Lock()
	s, ok := f.cache[r.ID]
	f.mu.Unlock()
	if ok {
		return s, nil
	}
	comps, err := f.store.ListSBOMComponents(ctx, r.ID)
	if err != nil {
		return policy.SBOMLicenceFacts{}, err
	}
	noPackage, err := f.noPackages(ctx, r, comps)
	if err != nil {
		return policy.SBOMLicenceFacts{}, err
	}
	s, found := licenceFacts(r.Coordinates, comps, noPackage)
	if !found && r.Format == meta.SBOMFormatCycloneDX {
		// CycloneDX describes the artifact itself in metadata.component,
		// which is not among the components indexed.
		if s.Own, err = f.subjectLicences(ctx, r); err != nil {
			return policy.SBOMLicenceFacts{}, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cache == nil || len(f.cache) >= maxCachedLicences {
		f.cache = map[int64]policy.SBOMLicenceFacts{}
	}
	f.cache[r.ID] = s
	return s, nil
}

// licenceFacts sorts comps, the components of an SBOM of version c, into
// the version itself and what it is made of. found reports a component
// that is the version itself.
//
// A component without a licence is left out when it is not a package: an
// image, by its package URL, or one that has none and is in noPackage, the
// indexes of those the document says are an image, an operating system or a
// file. Any other counts, so that a package nobody could judge leaves the
// version's licence unknown.
func licenceFacts(c coord.Coordinates, comps []meta.SBOMComponent, noPackage map[int]bool) (s policy.SBOMLicenceFacts, found bool) {
	index := map[string]int{}
	for n, comp := range comps {
		if describes(comp, c) {
			found = true
			s.Own = appendNew(s.Own, comp.Licences)
			continue
		}
		if len(comp.Licences) == 0 && (isImagePURL(comp.PURL) || comp.PURL == "" && noPackage[n]) {
			continue
		}
		key := strings.Join(comp.Licences, "\x00")
		i, ok := index[key]
		if !ok {
			i = len(s.Components)
			index[key] = i
			s.Components = append(s.Components, policy.ComponentLicences{Licences: comp.Licences, Example: strings.TrimSpace(comp.Name + " " + comp.Version)})
		}
		s.Components[i].Count++
	}
	return s, found
}

func isImagePURL(purl string) bool {
	return strings.HasPrefix(purl, "pkg:oci/") || strings.HasPrefix(purl, "pkg:docker/")
}

// noPackages returns the indexes of those of comps, the components of r,
// that its document says are no packages. That is not indexed, so the
// document is read again, but only when it matters: for a component with
// neither a package URL nor a licence. None are returned for a document
// that no longer reads as it did when it was stored.
func (f *LicenceFacts) noPackages(ctx context.Context, r meta.SBOM, comps []meta.SBOMComponent) (map[int]bool, error) {
	if !slices.ContainsFunc(comps, func(c meta.SBOMComponent) bool { return c.PURL == "" && len(c.Licences) == 0 }) {
		return nil, nil
	}
	rc, _, err := f.blobs.Get(ctx, r.DocumentDigest)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	d, err := ParseKind(Kind{Format: r.Format, Encoding: r.Encoding}, rc)
	switch {
	case errors.Is(err, ErrInvalid) || errors.Is(err, ErrUnsupported):
		return nil, nil
	case err != nil:
		return nil, err
	case len(d.Components) != len(comps):
		return nil, nil
	}
	return d.noPackage, nil
}

func appendNew(to, from []string) []string {
	for _, l := range from {
		if !slices.Contains(to, l) {
			to = append(to, l)
		}
	}
	return to
}

// purlTypes are the package URL types of the ecosystems whose package URLs
// have the package's name and nothing else. A deb's, an rpm's and an apk's name a
// distribution too, which coordinates do not.
var purlTypes = map[string]string{
	config.FormatNPM: "npm", config.FormatPyPI: "pypi", config.FormatMaven: "maven", config.FormatCargo: "cargo", config.FormatGo: "golang",
	config.FormatRubyGems: "gem",
	config.FormatComposer: "composer",
	config.FormatConan:    "conan",
	config.FormatPub:      "pub",
	config.FormatCRAN:     "cran",
	config.FormatHex:      "hex",
}

// describes reports whether comp is the version c itself: its package URL
// names c's package and version, or, without a package URL, its name and
// version are c's.
func describes(comp meta.SBOMComponent, c coord.Coordinates) bool {
	vers := c.Version
	if c.Ecosystem == config.FormatRubyGems {
		// The platform, which a package URL has in a qualifier.
		vers, _, _ = strings.Cut(vers, "-")
	}
	if c.Ecosystem == config.FormatConan {
		// The recipe revision, likewise.
		vers, _, _ = strings.Cut(vers, "#")
	}
	if c.Ecosystem == config.FormatAPK {
		// The architecture, likewise.
		if v, _, ok := apk.SplitVersion(vers); ok {
			vers = v
		}
	}
	if comp.PURL == "" {
		return comp.Name == c.Name && (comp.Version == c.Version || comp.Version == vers)
	}
	typ := purlTypes[c.Ecosystem]
	if typ == "" {
		return false
	}
	name := c.Name
	if c.Ecosystem == config.FormatMaven {
		name = strings.Replace(name, ":", "/", 1)
	}
	return meta.SamePURL(comp.PURL, "pkg:"+typ+"/"+name+"@"+vers)
}

// subjectLicences returns the licences of the metadata.component of the
// stored CycloneDX document r when it is the version r is about. The
// document was read when it was stored, but not this part of it: one that
// cannot be read says nothing.
func (f *LicenceFacts) subjectLicences(ctx context.Context, r meta.SBOM) ([]string, error) {
	rc, _, err := f.blobs.Get(ctx, r.DocumentDigest)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	comp, err := parseSubject(Kind{Format: r.Format, Encoding: r.Encoding}, rc)
	switch {
	case errors.Is(err, ErrInvalid):
		return nil, nil
	case err != nil:
		return nil, err
	case !describes(comp, r.Coordinates):
		return nil, nil
	}
	return comp.Licences, nil
}

// errSubjectRead stops parseSubject once it has what it wants.
var errSubjectRead = errors.New("sbom: subject read")

// parseSubject returns the metadata.component of the CycloneDX document r
// of kind k, which ParseKind accepted; a zero component when it has none
// or it is a file. A document it cannot read is an error wrapping
// ErrInvalid.
func parseSubject(k Kind, r io.Reader) (meta.SBOMComponent, error) {
	d := &Document{}
	lr := &limitReader{r: r, n: maxDocumentBytes}
	var err error
	if k.Encoding == meta.SBOMEncodingXML {
		err = subjectXML(lr, d)
	} else {
		w := newWalker(lr)
		err = w.object(func(key string) error {
			if key != "metadata" {
				return w.skip()
			}
			err := w.object(func(key string) error {
				if key != "component" {
					return w.skip()
				}
				return cdxComponent(w, d)
			})
			return cmpErr(err, errSubjectRead)
		})
	}
	switch {
	case lr.err != nil:
		return meta.SBOMComponent{}, lr.err
	case err != nil && !errors.Is(err, errSubjectRead):
		return meta.SBOMComponent{}, fmt.Errorf("%w: metadata.component: %w", ErrInvalid, err)
	case len(d.Components) == 0:
		return meta.SBOMComponent{}, nil
	}
	// The components nested in it come first.
	return d.Components[len(d.Components)-1], nil
}

func subjectXML(r io.Reader, d *Document) error {
	x := &xwalker{dec: xml.NewDecoder(&tagGuard{r: r})}
	root, err := x.root()
	if err != nil {
		return err
	}
	p := &cdxXML{x: x, d: d, ns: root.Name.Space}
	return p.fields(func(name string) (bool, error) {
		if name != "metadata" {
			return false, nil
		}
		return true, cmpErr(p.list("component", p.component), errSubjectRead)
	})
}
