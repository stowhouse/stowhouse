package rpm

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
)

// Bounds of prestodelta parsing.
const (
	// maxDeltas bounds the delta rpms one prestodelta may list. Fedora's
	// listed a few thousand.
	maxDeltas = 1 << 20
	// deltaCacheSize is how many parsed prestodeltas a site keeps.
	deltaCacheSize = 2
)

// delta is one <delta> of prestodelta metadata: a delta rpm, which with
// an installed older version rebuilds the new version its <newpackage>
// names.
type delta struct {
	// The new version, as a primary entry names it.
	name, epoch, ver, rel, arch string
	href                        string
	digest                      blob.Digest
	sha1                        string
	size                        int64
}

// coords are the coordinates of the version the delta rebuilds, spelled
// as entry.coords spells them.
func (d delta) coords() coord.Coordinates {
	e := entry{name: d.name, epoch: d.epoch, ver: d.ver, rel: d.rel, arch: d.arch}
	e.normalizeEpoch()
	return e.coords()
}

// deltaIndex is parsed prestodelta metadata: each delta rpm by its
// location. A location listed twice with different content is in
// neither.
type deltaIndex struct {
	byHref map[string]delta
}

// parsePrestodelta reads decompressed prestodelta metadata. A delta
// without a safe relative .drpm location, a size or a SHA-256 (or with
// allowSHA1 a SHA-1) is left out. A document that is not well-formed XML
// with a <prestodelta> root, or lists more than maxDeltas deltas, wraps
// errMalformed.
func parsePrestodelta(r io.Reader, allowSHA1 bool) (*deltaIndex, error) {
	// Tokenised, never unmarshalled into types; r is bounded by the
	// listed open-size (checkedReader).
	dec := xml.NewDecoder(r) //nolint:gosec // G709: see above.
	idx := &deltaIndex{byHref: map[string]delta{}}
	bad := map[string]bool{}
	malformed := func(format string, a ...any) error {
		return fmt.Errorf("%w: prestodelta: "+format, append([]any{errMalformed}, a...)...)
	}
	var cur, pkg delta
	var sumType string
	var text strings.Builder
	depth, n := 0, 0
	root := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, malformed("%w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			text.Reset()
			switch {
			case depth == 1:
				if root || t.Name.Local != "prestodelta" {
					return nil, malformed("root is <%s>", t.Name.Local)
				}
				root = true
			case depth == 2:
				pkg = delta{}
				if t.Name.Local == "newpackage" {
					pkg = delta{name: attr(t, "name"), epoch: attr(t, "epoch"), ver: attr(t, "version"), rel: attr(t, "release"), arch: attr(t, "arch")}
				}
			case depth == 3 && t.Name.Local == "delta":
				cur = pkg
				cur.size = -1
			case depth == 4 && t.Name.Local == "checksum":
				sumType = attr(t, "type")
			}
		case xml.CharData:
			if depth == 4 && text.Len() <= maxFieldBytes {
				text.Write(t)
			}
		case xml.EndElement:
			v := strings.TrimSpace(text.String())
			switch {
			case depth == 4 && text.Len() > maxFieldBytes:
			case depth == 4 && t.Name.Local == "filename":
				cur.href = v
			case depth == 4 && t.Name.Local == "size":
				if s, err := strconv.ParseInt(v, 10, 64); err == nil && s >= 0 {
					cur.size = s
				}
			case depth == 4 && t.Name.Local == "checksum":
				if sumType == "sha256" {
					cur.digest = decodeDigest(v)
				} else if allowSHA1 {
					cur.sha1, _ = sha1Hex(sumType, v)
				}
			case depth == 3 && t.Name.Local == "delta":
				if n++; n > maxDeltas {
					return nil, malformed("more than %d deltas", maxDeltas)
				}
				if !cur.digest.IsZero() {
					cur.sha1 = ""
				}
				idx.add(cur, bad)
			}
			text.Reset()
			depth--
		}
	}
	if depth != 0 || !root {
		return nil, malformed("incomplete document")
	}
	return idx, nil
}

// add records d when it can be verified and served.
func (idx *deltaIndex) add(d delta, bad map[string]bool) {
	if d.name == "" || d.ver == "" || d.rel == "" || d.arch == "" || d.size < 0 || d.digest.IsZero() && d.sha1 == "" ||
		!validRelPath(d.href) || !strings.HasSuffix(d.href, ".drpm") || bad[d.href] {
		return
	}
	if o, dup := idx.byHref[d.href]; dup && o != d {
		delete(idx.byHref, d.href)
		bad[d.href] = true
		return
	}
	idx.byHref[d.href] = d
}

// deltaIndex returns vm's parsed prestodelta metadata, or nil when
// repomd.xml lists none that can be verified.
func (h *site) deltaIndex(ctx context.Context, vm *verifiedRepomd) (*deltaIndex, error) {
	ref, ok := vm.byType("prestodelta")
	if !ok || !ref.usable || !ref.verifiable(h.sha1) {
		return nil, nil //nolint:nilnil // No prestodelta is not an error.
	}
	return h.deltas.get(ctx, ref.sumID(), func() (*deltaIndex, error) {
		body, closer, err := h.openPrimary(ctx, ref)
		if err != nil {
			return nil, err
		}
		defer closer.Close()
		return parsePrestodelta(body, h.sha1)
	})
}

// serveDelta answers a delta rpm the verified prestodelta lists, for a
// version the verified primary lists. The delta rebuilds that version on
// the client, so policy judges that version, exactly as for its .rpm:
// a refused version's deltas are refused. The bytes are verified against
// the checksum prestodelta lists.
func (h *site) serveDelta(w http.ResponseWriter, r *http.Request, vm *verifiedRepomd, p string) {
	ctx := r.Context()
	deltas, err := h.deltaIndex(ctx, vm)
	if err != nil {
		h.failed(ctx, w, "prestodelta metadata", err)
		return
	}
	var d delta
	ok := false
	if deltas != nil {
		d, ok = deltas.byHref[p]
	}
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found: "+p+" is not listed in verified prestodelta metadata")
		return
	}
	idx, _, err := h.index(ctx, vm)
	if err != nil {
		h.failed(ctx, w, "primary metadata", err)
		return
	}
	e, ok := idx.lookupCoords(d.coords())
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found: "+p+" rebuilds "+d.name+" "+d.coords().Version+", which the verified primary metadata does not list")
		return
	}
	h.servePackageFile(w, r, e, packageFile{href: d.href, digest: d.digest, sha1: d.sha1, size: d.size, contentType: "application/x-rpm", delta: true})
}
