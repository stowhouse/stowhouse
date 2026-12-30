package apt

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Size limits of the signed release documents.
const (
	maxReleaseBytes   = 32 << 20
	maxSignatureBytes = 1 << 20
)

// Release file names below a suite's root.
const (
	inReleaseFile  = "InRelease"
	releaseFile    = "Release"
	releaseSigFile = "Release.gpg"
)

// errUnverified is wrapped by errors for a release document whose
// signature did not verify against the keyring (or that has none).
var errUnverified = errors.New("apt: release signature not verified")

// errExpired is wrapped by errors for a verified Release past its
// Valid-Until.
var errExpired = errors.New("apt: release expired")

// fileRef is one entry of a Release file's SHA256 list: an index file's
// digest and size.
type fileRef struct {
	path   string // relative to the suite's root
	digest blob.Digest
	size   int64
}

// release is the part of a verified Release file stowhouse uses.
type release struct {
	suite, codename string
	// date is the Date field, zero when the file has none.
	date time.Time
	// validUntil is the Valid-Until time, zero when the file has none.
	validUntil time.Time
	// byHash is Acquire-By-Hash: yes, the archive serving every listed
	// file under <dir>/by-hash/SHA256/<hex> too.
	byHash bool
	// files are the SHA256 list by path.
	files map[string]fileRef
	// sha512 maps "<dir>/<sha512 hex>" to a path of files, for apt's
	// by-hash requests in an archive that also lists SHA512 (apt then
	// asks by its strongest hash).
	sha512 map[string]string
}

// releaseFields are the Release fields parseRelease reads.
var releaseFields = map[string]bool{
	"suite": true, "codename": true, "date": true, "valid-until": true, "acquire-by-hash": true, "sha256": true, "sha512": true,
}

// parseRelease parses the signed text of a Release file. It needs a
// SHA256 list: a Release listing only MD5Sum or SHA1 is refused, as apt
// refuses it. Entries whose path is not a safe relative path are skipped
// (no request can name them); an entry that does not parse, or a path
// listed twice with different digests, wraps errMalformed.
func parseRelease(text []byte) (*release, error) {
	var got map[string]string
	n := 0
	err := paragraphs(bytes.NewReader(text), func(k string) bool { return releaseFields[k] }, func(f map[string]string) error {
		n++
		got = f
		return nil
	})
	if err != nil {
		return nil, err
	}
	if n != 1 {
		return nil, fmt.Errorf("%w: Release has %d paragraphs, want 1", errMalformed, n)
	}
	rel := &release{
		suite:    got["suite"],
		codename: got["codename"],
		byHash:   strings.EqualFold(got["acquire-by-hash"], "yes"),
		files:    map[string]fileRef{},
		sha512:   map[string]string{},
	}
	if v := got["date"]; v != "" {
		t, err := parseDate(v)
		if err != nil {
			return nil, fmt.Errorf("%w: Date %q: %w", errMalformed, v, err)
		}
		rel.date = t
	}
	if v := got["valid-until"]; v != "" {
		t, err := parseDate(v)
		if err != nil {
			return nil, fmt.Errorf("%w: Valid-Until %q: %w", errMalformed, v, err)
		}
		rel.validUntil = t
	}
	list, ok := got["sha256"]
	if !ok {
		return nil, fmt.Errorf("%w: Release has no SHA256 file list", errMalformed)
	}
	err = eachEntry(list, 64, func(sum []byte, size int64, p string) error {
		ref := fileRef{path: p, size: size}
		copy(ref.digest[:], sum)
		if old, dup := rel.files[p]; dup && old != ref {
			return fmt.Errorf("%w: Release lists %s twice with different digests", errMalformed, p)
		}
		rel.files[p] = ref
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = eachEntry(got["sha512"], 128, func(sum []byte, _ int64, p string) error {
		if _, ok := rel.files[p]; ok {
			rel.sha512[path.Dir(p)+"/"+hex.EncodeToString(sum)] = p
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return rel, nil
}

// eachEntry calls fn for each "<hex digest> <size> <path>" line of a
// Release checksum list whose digest has hexLen hex digits. Lines with
// an unsafe path are skipped.
func eachEntry(list string, hexLen int, fn func(sum []byte, size int64, path string) error) error {
	for line := range strings.SplitSeq(list, "\n") {
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			return fmt.Errorf("%w: Release checksum line %q", errMalformed, line)
		}
		sum, err := hex.DecodeString(f[0])
		if err != nil || len(f[0]) != hexLen {
			return fmt.Errorf("%w: Release checksum %q", errMalformed, f[0])
		}
		size, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil || size < 0 {
			return fmt.Errorf("%w: Release file size %q", errMalformed, f[1])
		}
		if !validRelPath(f[2]) {
			continue
		}
		if err := fn(sum, size, f[2]); err != nil {
			return err
		}
	}
	return nil
}

// validRelPath reports whether p is a relative path of safe segments.
func validRelPath(p string) bool {
	if p == "" || len(p) > maxPathBytes {
		return false
	}
	for seg := range strings.SplitSeq(p, "/") {
		if !config.ValidAptSegment(seg) {
			return false
		}
	}
	return true
}

// dateLayouts are the RFC 2822 date forms Release files use ("Sat, 16 Nov
// 2024 08:31:45 UTC").
var dateLayouts = []string{
	time.RFC1123, time.RFC1123Z,
	"Mon, 2 Jan 2006 15:04:05 MST", "Mon, 2 Jan 2006 15:04:05 -0700",
}

func parseDate(s string) (time.Time, error) {
	var err error
	for _, l := range dateLayouts {
		var t time.Time
		if t, err = time.Parse(l, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, err
}

// lookup returns the listed file a request below dists/<dist>/ names:
// the path itself, or "<dir>/by-hash/SHA256/<hex>" (or SHA512) naming a
// file listed under <dir> by that digest. byHash reports the latter,
// whose content can never change.
func (r *release) lookup(p string) (ref fileRef, byHash, ok bool) {
	if ref, ok := r.files[p]; ok {
		return ref, false, true
	}
	dir, rest, found := strings.Cut(p, "/by-hash/")
	if !found {
		// A file beside the Release (a flat directory's Packages) has its
		// by-hash copies in by-hash/ beside it.
		dir = "."
		if rest, found = strings.CutPrefix(p, "by-hash/"); !found {
			return fileRef{}, false, false
		}
	}
	algo, sum, found := strings.Cut(rest, "/")
	if !found {
		return fileRef{}, false, false
	}
	switch algo {
	case "SHA256":
		want, err := hex.DecodeString(sum)
		if err != nil || !isSHA256Hex(sum) {
			return fileRef{}, false, false
		}
		for _, ref := range r.files {
			if bytes.Equal(ref.digest[:], want) && path.Dir(ref.path) == dir {
				return ref, true, true
			}
		}
	case "SHA512":
		if p, ok := r.sha512[dir+"/"+sum]; ok {
			return r.files[p], true, true
		}
	}
	return fileRef{}, false, false
}

// names reports whether the Release is the one of distribution dist, by
// the rule apt applies (it warns "Conflicting distribution" otherwise):
// dist, or for a nested distribution such as "bookworm/updates" its
// first segment, equals the Release's Suite or Codename. So
// "bookworm-updates" needs Suite or Codename "bookworm-updates", and the
// old "buster/updates" security layout, whose Release says Codename
// "buster", is accepted. A validly signed Release of another (an older,
// say) distribution served under dists/<dist>/ is refused.
func (r *release) names(dist string) bool {
	first, _, _ := strings.Cut(dist, "/")
	for _, d := range []string{dist, first} {
		if r.suite == d || r.codename == d {
			return true
		}
	}
	return false
}

// releaseDates remembers, per suite (by its root), the newest Release Date the
// handler has accepted, so an older (replayed or rolled-back) Release is
// refused, as apt refuses one older than the Release it already has. It
// is per process: a restarted replica accepts the first Release it sees.
type releaseDates struct {
	mu     sync.Mutex
	newest map[string]time.Time
}

// observe records d for dist and reports whether it is not older than
// the newest accepted so far, which it returns when it is. A Release
// without a Date is not ordered and always passes.
func (r *releaseDates) observe(dist string, d time.Time) (time.Time, bool) {
	if d.IsZero() {
		return time.Time{}, true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.newest == nil {
		r.newest = map[string]time.Time{}
	}
	if n := r.newest[dist]; d.Before(n) {
		return n, false
	}
	r.newest[dist] = d
	return d, true
}

// expired reports whether the release's Valid-Until is before now.
func (r *release) expired(now time.Time) bool {
	return !r.validUntil.IsZero() && now.After(r.validUntil)
}

// signedDoc is one release document as upstream sent it.
type signedDoc struct {
	body []byte
	doc  *upstream.Document
}

// verifiedRelease is a release whose signature verified, with the
// documents it came from.
type verifiedRelease struct {
	*release
	// docs are the documents verified: InRelease alone, or Release and
	// Release.gpg.
	docs []signedDoc
	// signer is the verifying key's fingerprint.
	signer string
}

// releaseCache remembers parsed, verified releases by the digests of the
// documents they came from, so a busy repository does not verify and
// parse the same InRelease on every request. Valid-Until is checked on
// every use, not here.
type releaseCache struct {
	mu sync.Mutex
	m  map[string]*verifiedRelease
}

// maxCachedReleases bounds releaseCache; it is cleared when full.
const maxCachedReleases = 64

func (c *releaseCache) get(key string) *verifiedRelease {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[key]
}

func (c *releaseCache) put(key string, r *verifiedRelease) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil || len(c.m) >= maxCachedReleases {
		c.m = map[string]*verifiedRelease{}
	}
	c.m[key] = r
}

// fetchSigned returns upstream document <suite root><name>, read whole.
func (h *Handler) fetchSigned(ctx context.Context, s suite, name string, maxBytes int64) (signedDoc, error) {
	p := s.root + name
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{Key: p, URL: p, MaxBytes: maxBytes})
	if err != nil {
		return signedDoc{}, err
	}
	defer doc.Body.Close()
	b, err := io.ReadAll(doc.Body)
	if err != nil {
		return signedDoc{}, fmt.Errorf("apt: read cached %s: %w", p, err)
	}
	return signedDoc{body: b, doc: doc}, nil
}

// release returns s's verified release: from InRelease when upstream
// has one, else from Release and Release.gpg. It is refused (errExpired)
// when check_valid_until is on and its Valid-Until has passed.
func (h *Handler) release(ctx context.Context, s suite) (*verifiedRelease, error) {
	in, err := h.fetchSigned(ctx, s, inReleaseFile, maxReleaseBytes)
	switch {
	case err == nil:
		return h.verify(s, inReleaseFile, in)
	case errors.Is(err, upstream.ErrNotFound):
		return h.detachedRelease(ctx, s)
	default:
		return nil, err
	}
}

// detachedRelease returns s's release verified from Release and its
// detached signature Release.gpg. A Release without a Release.gpg is
// unsigned, and refused.
func (h *Handler) detachedRelease(ctx context.Context, s suite) (*verifiedRelease, error) {
	rel, err := h.fetchSigned(ctx, s, releaseFile, maxReleaseBytes)
	if err != nil {
		return nil, err
	}
	sig, err := h.fetchSigned(ctx, s, releaseSigFile, maxSignatureBytes)
	if errors.Is(err, upstream.ErrNotFound) {
		return nil, fmt.Errorf("%w: %s has neither InRelease nor Release.gpg: %w", errUnverified, s.label(), pgp.ErrUnsigned)
	}
	if err != nil {
		return nil, err
	}
	return h.verify(s, releaseFile, rel, sig)
}

// verify verifies and parses docs: an InRelease, or a Release and its
// Release.gpg, of the suite s.
//
// The Release of a distribution must name it (release.names). A flat
// directory names no distribution, and its Release commonly has neither
// Suite nor Codename, so nothing is compared there, as apt compares
// nothing for a sources.list entry ending in "./": the signature, the
// Date (no older than the newest accepted for the directory) and
// Valid-Until are what bind it.
func (h *Handler) verify(s suite, name string, docs ...signedDoc) (*verifiedRelease, error) {
	key := s.root
	for _, d := range docs {
		key += "\x00" + d.doc.Digest.String()
	}
	what := s.root + name
	vr := h.releases.get(key)
	if vr == nil {
		now := h.now()
		var text []byte
		var sig pgp.Signature
		var err error
		if len(docs) == 1 {
			text, sig, err = h.keyring.VerifyClearsigned(docs[0].body, now)
		} else {
			text = docs[0].body
			sig, err = h.keyring.VerifyDetached(docs[0].body, docs[1].body, now)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", errUnverified, what, err)
		}
		rel, err := parseRelease(text)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", what, err)
		}
		if !s.flat && !rel.names(s.name) {
			return nil, fmt.Errorf("%w: %s is the signed Release of Suite %q, Codename %q, not of %s",
				errUnverified, what, rel.suite, rel.codename, s.name)
		}
		vr = &verifiedRelease{release: rel, signer: sig.Fingerprint}
		h.releases.put(key, vr)
	}
	if h.checkValidUntil && vr.expired(h.now()) {
		return nil, fmt.Errorf("%w: %s was valid until %s", errExpired, what, vr.validUntil.UTC().Format(time.RFC1123))
	}
	if newest, ok := h.dates.observe(s.root, vr.date); !ok {
		return nil, fmt.Errorf("%w: %s is dated %s, older than the %s Release already accepted: a replayed or rolled-back release",
			errUnverified, what, vr.date.UTC().Format(time.RFC1123), newest.UTC().Format(time.RFC1123))
	}
	out := *vr
	out.docs = docs
	return &out, nil
}
