package oci

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// A proxy with oci.index_upstream_sboms looks for the SBOMs that BuildKit
// attached to the images it serves (ADR 0131).
//
// The look-up starts when a platform's manifest is served, runs in the
// background, and begins at the image index that manifest was found through,
// which is in the cache by then: it names the attestation manifest, so an
// image without one costs the upstream nothing, and one with an SBOM a GET of
// that manifest and one of each SBOM in it. The referrers API and cosign's
// tags would cost every image a request or more to learn that there is
// nothing, and are not asked.
//
// Whoever made the image wrote the SBOM, and nothing says it is true. It is
// stored as meta.SBOMSourceUpstream, which rules hold against an image and
// never count in its favour. The attestation manifest is fetched as a
// document: as an artifact it would count as seen from now on (published), and
// an upstream could let any manifest age by calling it an attestation.

const (
	// annotationPredicateType is the annotation of a layer of a BuildKit
	// attestation manifest that names its statement's predicate type.
	annotationPredicateType = "in-toto.io/predicate-type"

	// lookupTTL is how long an image that was looked at is left alone. What
	// was read stays cached, so looking again costs the upstream nothing
	// while the cache keeps it.
	lookupTTL = 24 * time.Hour
	// lookupRetry is how long after a first failure a pull looks again. It
	// doubles with each, and maxLookupAttempts end it for lookupTTL.
	lookupRetry       = 5 * time.Minute
	maxLookupAttempts = 5
	// lookupHold is how long an image is left alone when nothing was asked:
	// no index is known to list it, or the upstream is not to be bothered. It
	// is also how long a failure keeps the repository from looking at all.
	lookupHold = time.Minute
	// maxLookups bounds the images remembered.
	maxLookups = 4096
)

// Results of a look-up, as the metric names them.
const (
	lookupIndexed = "indexed"
	lookupNone    = "none"
	lookupPresent = "present"
	lookupFailed  = "failed"
	lookupDropped = "dropped"
)

var (
	// errNoIndex: the cache has no index that lists the manifest.
	errNoIndex = errors.New("oci: no cached index lists the manifest")
	// errPaused: the upstream failed a moment ago.
	errPaused = errors.New("oci: looking for SBOMs is paused after a failure")
)

// sbomLookups remembers which images of a proxy were looked at.
type sbomLookups struct {
	mu     sync.Mutex
	seen   map[string]sbomLookup // by image name and digest
	paused time.Time             // no look-up before then
}

// sbomLookup is what is remembered of one image.
type sbomLookup struct {
	running  bool
	attempts int       // failures so far
	until    time.Time // not looked at again before then
}

// start reports whether the image key is due, and marks it as being looked at.
func (l *sbomLookups) start(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.seen[key]
	if e.running || now.Before(e.until) || now.Before(l.paused) {
		return false
	}
	if !ok && len(l.seen) >= maxLookups && !l.evict(now) {
		return false
	}
	e.running = true
	l.seen[key] = e
	return true
}

// evict makes room for one more image: expired ones go, else an arbitrary
// one that is not being looked at. l.mu is held.
func (l *sbomLookups) evict(now time.Time) bool {
	for k, e := range l.seen {
		if !e.running && !now.Before(e.until) {
			delete(l.seen, k)
		}
	}
	if len(l.seen) < maxLookups {
		return true
	}
	for k, e := range l.seen {
		if !e.running {
			delete(l.seen, k)
			return true
		}
	}
	return false
}

// end records that the look-up of key ended with err, nil when it is settled.
func (l *sbomLookups) end(key string, now time.Time, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.seen[key]
	e.running = false
	switch {
	case err == nil:
		e.attempts, e.until = 0, now.Add(lookupTTL)
	case notAsked(err):
		e.until = now.Add(lookupHold)
	default:
		if errors.Is(err, upstream.ErrUnavailable) || errors.Is(err, context.DeadlineExceeded) {
			l.paused = now.Add(lookupHold)
		}
		if e.attempts++; e.attempts >= maxLookupAttempts {
			e.attempts, e.until = 0, now.Add(lookupTTL)
		} else {
			e.until = now.Add(lookupRetry << (e.attempts - 1))
		}
	}
	l.seen[key] = e
}

// notAsked reports whether err, of a look-up, is not the upstream's failure:
// there was nothing to ask it, or it was left alone.
func notAsked(err error) bool {
	return errors.Is(err, errNoIndex) || errors.Is(err, errPaused) || errors.Is(err, upstream.ErrBreakerOpen)
}

// forget makes key due again: its look-up did not run.
func (l *sbomLookups) forget(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.seen, key)
}

// state returns the failures so far of key, and whether look-ups are paused.
func (l *sbomLookups) state(key string, now time.Time) (attempts int, paused bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seen[key].attempts, now.Before(l.paused)
}

// lookUpSBOM has the SBOM of manifest d of image name (upstream), which is
// neither an index nor attached to anything, looked for in the background,
// unless the repository does not do that or did it lately. It never waits.
func (h *ProxyHandler) lookUpSBOM(name string, d blob.Digest) {
	if h.lookups == nil {
		return
	}
	key := name + "@" + d.String()
	if !h.lookups.start(key, h.now()) {
		return
	}
	if !h.deps.Background.Go(func(ctx context.Context) { h.runLookup(ctx, key, name, d) }) {
		h.lookups.forget(key)
		h.lookedUp(lookupDropped)
	}
}

func (h *ProxyHandler) lookedUp(result string) {
	if h.deps.Metrics != nil {
		h.deps.Metrics.UpstreamSBOMLookup(h.repo, result)
	}
}

// runLookup looks for the SBOM of manifest d of image name and settles key.
func (h *ProxyHandler) runLookup(ctx context.Context, key, name string, d blob.Digest) {
	result, err := h.findSBOM(upstream.Background(ctx), key, name, d)
	if errors.Is(ctx.Err(), context.Canceled) {
		h.lookups.forget(key) // The server is closing.
		return
	}
	switch {
	case err == nil:
	case errors.Is(err, errNoIndex):
		result = lookupNone
	case notAsked(err):
		result = lookupFailed
	default:
		h.log.WarnContext(ctx, "oci: looking for an image's SBOM at the upstream failed", "repo", h.repo, "coords", coords(name, d).String(), "err", err)
		result = lookupFailed
		if refusedForGood(err) {
			// Another attempt would be answered the same.
			result, err = lookupNone, nil
		}
	}
	h.lookups.end(key, h.now(), err)
	h.lookedUp(result)
}

// refusedForGood reports whether err, of a look-up, is an answer rather than
// an outage: what the index names is not there, is not what it should be, is
// too large, or is refused.
func refusedForGood(err error) bool {
	var se *upstream.StatusError
	return errors.Is(err, upstream.ErrNotFound) || errors.Is(err, upstream.ErrIntegrity) || errors.Is(err, upstream.ErrTooLarge) ||
		errors.Is(err, upstream.ErrURLRefused) || errors.As(err, &se) && !errors.Is(err, upstream.ErrUnavailable)
}

// findSBOM indexes the SBOMs that the cached index of manifest d of image
// name leads to.
func (h *ProxyHandler) findSBOM(ctx context.Context, key, name string, d blob.Digest) (result string, err error) {
	defer func() {
		// Nobody is above this goroutine to answer for a panic.
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	attempts, paused := h.lookups.state(key, h.now())
	if paused {
		return "", errPaused
	}
	c := coords(name, d)
	trusted, sent, err := h.deps.UpstreamSBOMs.Attached(ctx, c, d)
	switch {
	case err != nil:
		return "", err
	case trusted || sent && attempts == 0:
		// After a failure what is there may be a part of it.
		return lookupPresent, nil
	}
	att, ok, err := h.attestationOf(ctx, name, d)
	if err != nil || !ok {
		return lookupNone, err
	}
	body, err := h.attestationManifest(ctx, name, att)
	if err != nil {
		return "", err
	}
	layers := sbomStatements(body)
	want, err := sigstore.ParseDigest(d.String())
	if err != nil {
		return "", err
	}
	result = lookupNone
	for _, l := range layers {
		if l.Size > maxStatementBytes {
			h.log.WarnContext(ctx, "oci: an upstream's attestation is too large to read for an SBOM", "repo", h.repo, "coords", c.String(), "bytes", l.Size)
			continue
		}
		data, err := proxyEvidence{h}.layer(ctx, name, l.Digest, l.Size)
		if refusedForGood(err) {
			h.log.WarnContext(ctx, "oci: an upstream's attestation cannot be read for an SBOM", "repo", h.repo, "coords", c.String(), "err", err)
			continue
		}
		if err != nil {
			return "", err
		}
		st, err := sigstore.ParseStatement(data)
		if err != nil || !st.HasSubject(want) {
			continue
		}
		stored, err := h.deps.UpstreamSBOMs.AttachUpstream(ctx, c, d, st)
		if err != nil {
			return "", err
		}
		if stored {
			result = lookupIndexed
		}
	}
	return result, nil
}

// attestationOf returns the attestation manifest that the first index seen
// listing manifest d of image name has for it. It reads the cache only.
func (h *ProxyHandler) attestationOf(ctx context.Context, name string, d blob.Digest) (blob.Digest, bool, error) {
	index, ok, err := h.up.Linked(ctx, viaKey(name, d))
	switch {
	case err != nil:
		return blob.Digest{}, false, err
	case !ok:
		return blob.Digest{}, false, errNoIndex
	}
	f, err := h.manifestByDigest(upstream.CachedOnly(ctx), name, index)
	if errors.Is(err, upstream.ErrNotCached) {
		return blob.Digest{}, false, errNoIndex
	}
	if err != nil {
		return blob.Digest{}, false, err
	}
	m, err := parseUpstreamManifest(f.body)
	if err != nil {
		return blob.Digest{}, false, nil //nolint:nilerr // It was served as an index, so it parses; if not, it leads nowhere.
	}
	for _, e := range attestationEntries(m, f.body) {
		if e.subject == d {
			return e.Digest, true, nil
		}
	}
	return blob.Digest{}, false, nil
}

// attestationManifest returns the bytes of the attestation manifest d of
// image name: those a client pulled, or a document fetched now, which leaves
// d unseen as an image (see the top of the file).
func (h *ProxyHandler) attestationManifest(ctx context.Context, name string, d blob.Digest) ([]byte, error) {
	f, err := h.manifestByDigest(upstream.CachedOnly(ctx), name, d)
	if !errors.Is(err, upstream.ErrNotCached) {
		return f.body, err
	}
	doc, err := h.up.Document(ctx, upstream.DocumentRequest{
		Key:       "sboms/" + name + "@" + d.String(),
		URL:       apiPath(name, "manifests", d.String()),
		Header:    http.Header{"Accept": {manifestAccept}},
		Immutable: true,
		MaxBytes:  MaxManifestBytes,
		Scope:     scope(name),
		Expect:    d,
	})
	if err != nil {
		return nil, err
	}
	defer doc.Body.Close()
	return io.ReadAll(doc.Body)
}

// sbomStatements returns the layers of body, a BuildKit attestation manifest,
// that may carry an SBOM: those that say so, or do not say what they carry. No
// more are read than a version may have SBOMs from upstream.
func sbomStatements(body []byte) []Descriptor {
	m, err := parseUpstreamManifest(body)
	if err != nil || m.IsIndex() {
		return nil
	}
	var raw struct {
		Layers []struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"layers"`
	}
	if json.Unmarshal(body, &raw) != nil || len(raw.Layers) != len(m.Layers) {
		return nil
	}
	var out []Descriptor
	for i, l := range m.Layers[:min(len(m.Layers), maxEvidenceLayers)] {
		if l.MediaType != mediaTypeInToto {
			continue
		}
		if t := raw.Layers[i].Annotations[annotationPredicateType]; t != "" {
			if _, ok := sbom.FormatForPredicateType(t); !ok {
				continue
			}
		}
		if out = append(out, l); len(out) == meta.MaxUpstreamSBOMsPerVersion {
			break
		}
	}
	return out
}
