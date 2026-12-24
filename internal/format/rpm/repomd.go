package rpm

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // The checksum EL5-era repositories list; used only with rpm.allow_sha1.
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// The signed repository index and its detached signature.
const (
	repomdFile    = "repodata/repomd.xml"
	signatureFile = "repodata/repomd.xml.asc"
)

// Size limits of repomd.xml (Fedora's is a few KiB) and its signature.
const (
	maxRepomdBytes    = 4 << 20
	maxSignatureBytes = 1 << 20
)

// dataRef is one <data> entry of repomd.xml: a metadata file.
type dataRef struct {
	typ  string
	href string
	// digest is the file's SHA-256; zero when repomd.xml lists another
	// checksum type only. The file is then served only when that type is
	// SHA-1 and the repository allows it (rpm.allow_sha1).
	digest blob.Digest
	// sha1 is the file's SHA-1 in hex when repomd.xml lists that and no
	// SHA-256; openSHA1 likewise for the decompressed content.
	sha1, openSHA1 string
	// size is the file's size, -1 when not listed.
	size int64
	// openDigest and openSize describe the decompressed content (zero
	// and -1 when not listed).
	openDigest blob.Digest
	openSize   int64
	// timestamp is the entry's <timestamp>, 0 when absent or unparseable.
	timestamp int64
	// usable reports a safe, local href (no xml:base elsewhere).
	usable bool
	// start and end are the entry's byte offsets in repomd.xml.
	start, end int64
}

// repomd is a parsed repomd.xml.
type repomd struct {
	data []dataRef
	// newest is the largest data timestamp, the replay guard's order.
	newest int64
}

// parseRepomd parses repomd.xml. A document that is not well-formed XML
// with a <repomd> root, or that lists two primary entries or one href
// with two digests, wraps errMalformed.
func parseRepomd(b []byte) (*repomd, error) {
	// Tokenised, never unmarshalled into types; b is at most
	// maxRepomdBytes.
	dec := xml.NewDecoder(bytes.NewReader(b)) //nolint:gosec // G709: see above.
	m := &repomd{}
	var stack []string
	var cur *dataRef
	var text strings.Builder
	var sumType string
	seen := map[string]string{}
	primaries, roots := 0, 0
	for {
		off := dec.InputOffset()
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: repomd.xml: %w", errMalformed, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			text.Reset()
			switch len(stack) {
			case 1:
				roots++
				if roots > 1 || t.Name.Local != "repomd" {
					return nil, fmt.Errorf("%w: repomd.xml root is <%s>", errMalformed, t.Name.Local)
				}
			case 2:
				if t.Name.Local == "data" {
					cur = &dataRef{typ: attr(t, "type"), size: -1, openSize: -1, start: off}
				}
			case 3:
				if cur == nil {
					break
				}
				switch t.Name.Local {
				case "checksum", "open-checksum":
					sumType = attr(t, "type")
				case "location":
					cur.href = attr(t, "href")
					cur.usable = attr(t, "base") == "" && validRelPath(cur.href)
				}
			}
		case xml.CharData:
			if len(stack) == 3 && text.Len() < 1024 {
				text.Write(t)
			}
		case xml.EndElement:
			v := strings.TrimSpace(text.String())
			switch {
			case len(stack) == 3 && cur != nil:
				cur.setField(t.Name.Local, sumType, v)
			case len(stack) == 2 && cur != nil:
				cur.end = dec.InputOffset()
				if cur.typ == "primary" {
					primaries++
				}
				if !cur.digest.IsZero() {
					cur.sha1 = ""
				}
				if !cur.openDigest.IsZero() {
					cur.openSHA1 = ""
				}
				if d, dup := seen[cur.href]; dup && d != cur.sumID() {
					return nil, fmt.Errorf("%w: repomd.xml lists %s twice with different checksums", errMalformed, cur.href)
				}
				seen[cur.href] = cur.sumID()
				m.newest = max(m.newest, cur.timestamp)
				m.data = append(m.data, *cur)
				cur = nil
			}
			stack = stack[:len(stack)-1]
		}
	}
	if len(stack) != 0 || roots != 1 || primaries > 1 {
		return nil, fmt.Errorf("%w: repomd.xml is incomplete or lists %d primary entries", errMalformed, primaries)
	}
	return m, nil
}

// setField sets the field a <data> child element named name carries: v
// is its text, sumType its checksum type attribute.
func (d *dataRef) setField(name, sumType, v string) {
	switch name {
	case "checksum", "open-checksum":
		if s, ok := sha1Hex(sumType, v); ok {
			if name == "checksum" {
				d.sha1 = s
			} else {
				d.openSHA1 = s
			}
			return
		}
		sum, err := hex.DecodeString(v)
		if sumType != "sha256" || err != nil || len(sum) != len(blob.Digest{}) {
			return
		}
		if name == "checksum" {
			copy(d.digest[:], sum)
		} else {
			copy(d.openDigest[:], sum)
		}
	case "size", "open-size":
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return
		}
		if name == "size" {
			d.size = n
		} else {
			d.openSize = n
		}
	case "timestamp":
		whole, _, _ := strings.Cut(v, ".")
		if n, err := strconv.ParseInt(whole, 10, 64); err == nil {
			d.timestamp = n
		}
	}
}

// sha1Hex returns v in lower case when typ names SHA-1 ("sha1", or "sha"
// as createrepo wrote it for EL5) and v is a SHA-1 in hex.
func sha1Hex(typ, v string) (string, bool) {
	if typ != "sha1" && typ != "sha" {
		return "", false
	}
	b, err := hex.DecodeString(v)
	if err != nil || len(b) != sha1.Size {
		return "", false
	}
	return hex.EncodeToString(b), true
}

// sumID names a file's listed checksum, "sha256:<hex>" or "sha1:<hex>":
// the version its cached artifact is stored as. It is "" when neither is
// listed.
func sumID(digest blob.Digest, sha1 string) string {
	switch {
	case !digest.IsZero():
		return "sha256:" + digest.Hex()
	case sha1 != "":
		return "sha1:" + sha1
	}
	return ""
}

// integrity is the upstream.Integrity of a file listed with the SHA-1
// sha1 only, nil when its SHA-256 is known.
func integrity(digest blob.Digest, sha1Sum string) *upstream.Integrity {
	if !digest.IsZero() || sha1Sum == "" {
		return nil
	}
	sum, _ := hex.DecodeString(sha1Sum)
	return &upstream.Integrity{Algorithm: "sha1", New: sha1.New, Sum: sum}
}

func (d dataRef) sumID() string { return sumID(d.digest, d.sha1) }

// verifiable reports whether d lists a checksum its bytes can be held
// to: a SHA-256, or with allowSHA1 a SHA-1.
func (d dataRef) verifiable(allowSHA1 bool) bool {
	return !d.digest.IsZero() || allowSHA1 && d.sha1 != ""
}

// attr returns the value of t's attribute with local name local.
func attr(t xml.StartElement, local string) string {
	for _, a := range t.Attr {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

// lookup returns the entry whose href is p, when it can be served.
func (m *repomd) lookup(p string) (dataRef, bool) {
	for _, d := range m.data {
		if d.href == p && d.usable {
			return d, true
		}
	}
	return dataRef{}, false
}

// primary returns the primary entry, verified and readable.
func (m *repomd) primary() (dataRef, error) { return m.primaryRef(false) }

// primaryRef returns the primary entry when it has a local location and
// a SHA-256, or with allowSHA1 a SHA-1.
func (m *repomd) primaryRef(allowSHA1 bool) (dataRef, error) {
	d, ok := m.byType("primary")
	switch {
	case !ok:
		return dataRef{}, fmt.Errorf("%w: repomd.xml lists no primary metadata", errMalformed)
	case !d.usable || !d.verifiable(true):
		return dataRef{}, fmt.Errorf("%w: repomd.xml lists primary metadata without a local location and a SHA-256", errUnsupported)
	case !d.verifiable(allowSHA1):
		return dataRef{}, fmt.Errorf("%w: repomd.xml lists primary metadata with a SHA-1 checksum only, which this repository does not accept (rpm.allow_sha1)", errUnsupported)
	}
	return d, nil
}

// byType returns the first entry of type typ.
func (m *repomd) byType(typ string) (dataRef, bool) {
	for _, d := range m.data {
		if d.typ == typ {
			return d, true
		}
	}
	return dataRef{}, false
}

// droppedWhenFiltered reports whether a filtered repomd.xml leaves out
// entries of type typ: the sqlite and zchunk variants, which would list
// the versions the filtered primary leaves out.
func droppedWhenFiltered(typ string) bool {
	return strings.HasSuffix(typ, "_db") || strings.HasSuffix(typ, "_zck")
}

// rewrite returns body (the repomd.xml m was parsed from) with the primary
// entry replaced by f's and the entries droppedWhenFiltered left out.
func (m *repomd) rewrite(body []byte, f *filtered) []byte {
	var b bytes.Buffer
	var at int64
	for _, d := range m.data {
		b.Write(body[at:d.start])
		at = d.end
		switch {
		case d.typ == "primary":
			fmt.Fprintf(&b, "<data type=\"primary\">\n    <checksum type=\"sha256\">%s</checksum>\n"+
				"    <open-checksum type=\"sha256\">%s</open-checksum>\n    <location href=\"%s\"/>\n"+
				"    <timestamp>%d</timestamp>\n    <size>%d</size>\n    <open-size>%d</open-size>\n  </data>",
				f.digest.Hex(), f.openDigest.Hex(), f.href(), d.timestamp, f.size, f.openSize)
		case droppedWhenFiltered(d.typ):
		default:
			b.Write(body[d.start:d.end])
		}
	}
	b.Write(body[at:])
	return b.Bytes()
}

// verifiedRepomd is a repomd.xml that passed verification, with the
// documents it came from.
type verifiedRepomd struct {
	*repomd
	body   []byte
	doc    *upstream.Document
	sig    []byte // nil without a keyring
	signer string
}

// docCache remembers values derived from upstream documents by their
// digests, so a busy repository does not verify and parse the same
// repomd.xml on every request. It is cleared when full.
type docCache[V any] struct {
	mu sync.Mutex
	m  map[string]V
}

// maxCachedDocs bounds a docCache.
const maxCachedDocs = 16

func (c *docCache[V]) get(key string) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[key]
	return v, ok
}

func (c *docCache[V]) put(key string, v V) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil || len(c.m) >= maxCachedDocs {
		c.m = map[string]V{}
	}
	c.m[key] = v
}

// replayGuard remembers the newest repomd.xml data timestamp the handler
// has accepted, so an older (replayed or rolled-back) repomd.xml is
// refused, as dnf refuses metadata older than what it has. It is per
// process: a restarted replica accepts the first repomd.xml it sees.
type replayGuard struct {
	mu     sync.Mutex
	newest int64
}

// maxClockSkew is how far in the future a repomd.xml timestamp may be.
const maxClockSkew = 24 * time.Hour

// errFuture is wrapped by observe's refusal of a timestamp past
// now+maxClockSkew.
var errFuture = errors.New("dated in the future")

// observe records ts and reports nil when it is not older than the newest
// accepted so far. A timestamp more than maxClockSkew after now is refused
// (errFuture) and not recorded, so one far-future repomd.xml cannot lock
// every later one out. A repomd.xml without timestamps (0) is not ordered
// and always passes.
func (g *replayGuard) observe(ts int64, now time.Time) error {
	if ts == 0 {
		return nil
	}
	if limit := now.Add(maxClockSkew).Unix(); ts > limit {
		return fmt.Errorf("%w: its newest timestamp %s is %w, past %s",
			errUnverified, stamp(ts), errFuture, stamp(limit))
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if ts < g.newest {
		return fmt.Errorf("%w: its newest timestamp %s is older than the %s of a repomd.xml already accepted: a replayed or rolled-back repository",
			errUnverified, stamp(ts), stamp(g.newest))
	}
	g.newest = ts
	return nil
}

func stamp(ts int64) string { return time.Unix(ts, 0).UTC().Format(time.RFC3339) }

// fetchDoc returns the upstream document at p, read whole.
func (h *site) fetchDoc(ctx context.Context, p string, maxBytes int64) ([]byte, *upstream.Document, error) {
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: h.at(p), URL: h.at(p), MaxBytes: maxBytes})
	if err != nil {
		return nil, nil, err
	}
	defer doc.Body.Close()
	b, err := io.ReadAll(doc.Body)
	if err != nil {
		return nil, nil, fmt.Errorf("rpm: read cached %s: %w", p, err)
	}
	return b, doc, nil
}

// repomd returns the verified repomd.xml: signature-checked against the
// keyring when there is one, parsed, and not older than the newest one
// accepted.
func (h *site) repomd(ctx context.Context) (*verifiedRepomd, error) {
	body, doc, err := h.fetchDoc(ctx, repomdFile, maxRepomdBytes)
	if err != nil {
		return nil, err
	}
	key := doc.Digest.String()
	var sig []byte
	if h.keyring != nil {
		var sigDoc *upstream.Document
		sig, sigDoc, err = h.fetchDoc(ctx, signatureFile, maxSignatureBytes)
		if errors.Is(err, upstream.ErrNotFound) {
			return nil, fmt.Errorf("%w: %s has no %s: %w", errUnverified, repomdFile, signatureFile, pgp.ErrUnsigned)
		}
		if err != nil {
			return nil, err
		}
		key += "\x00" + sigDoc.Digest.String()
	}
	vm, ok := h.repomds.get(key)
	if !ok {
		vm = &verifiedRepomd{body: body, doc: doc, sig: sig}
		if h.keyring != nil {
			s, err := h.keyring.VerifyDetached(body, sig, h.now())
			if err != nil {
				return nil, fmt.Errorf("%w: %s: %w", errUnverified, signatureFile, err)
			}
			vm.signer = s.Fingerprint
		}
		if vm.repomd, err = parseRepomd(body); err != nil {
			return nil, err
		}
		h.repomds.put(key, vm)
	}
	if err := h.guard.observe(vm.newest, h.now()); err != nil {
		return nil, err
	}
	if err := h.confirm(); err != nil {
		return nil, err
	}
	return vm, nil
}
