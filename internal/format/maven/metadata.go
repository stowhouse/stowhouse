package maven

import (
	"context"
	"crypto/md5"  //nolint:gosec // Maven's .md5 checksum files are MD5 by definition.
	"crypto/sha1" //nolint:gosec // Maven's .sha1 checksum files are SHA-1 by definition.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
	"github.com/stowhouse/stowhouse/internal/version"
)

const (
	// maxMetadataBytes bounds one upstream maven-metadata.xml. The largest
	// on Maven Central (artifacts with thousands of versions) are well
	// under 1 MiB.
	maxMetadataBytes = 16 << 20
	// maxRefusalExamples is how many refused versions the 403 for an
	// artifact whose every version is refused lists by name and reason.
	maxRefusalExamples = 3
	// maxTimedVersions is how many versions of one listing, the newest in
	// Maven's order, get a publish time from their POM; older ones are
	// judged with an unknown publish time (min-age's on_error), so a cold
	// listing costs at most this many POM fetches.
	maxTimedVersions = 500
	// listingTTL is how long a rendered listing is reused (listingCache).
	listingTTL = 30 * time.Second
	// maxCachedListings bounds the listing cache.
	maxCachedListings = 4096
	// metadataContentType is the Content-Type of a maven-metadata.xml, as
	// Maven Central sends it.
	metadataContentType = "text/xml"
	// checksumContentType is the Content-Type of a checksum file.
	checksumContentType = "text/plain"
)

// newHash returns the hash for a checksum extension (one of checksums).
func newHash(algo string) hash.Hash {
	switch algo {
	case "sha1":
		return sha1.New() //nolint:gosec // See the import.
	case "md5":
		return md5.New() //nolint:gosec // See the import.
	case "sha256":
		return sha256.New()
	default:
		return sha512.New()
	}
}

// listing is an artifact's metadata with the versions policy can judge.
type listing struct {
	meta *metadata
	// versions are the listed versions stowhouse serves, in document
	// order, each once: valid (validVersion) and of the kind the
	// repository's version policy serves.
	versions []string
	// skipped counts the listed versions left out.
	skipped int
}

// loadMetadata fetches and parses the upstream maven-metadata.xml of rt's
// artifact. A document naming another groupId or artifactId than the path
// is an error wrapping errMalformed: an upstream answering with another
// artifact's versions must not reach policy or a client. The exception is
// a version's own metadata (<g>/<a>/<v>/maven-metadata.xml, which
// parsePath reads as artifact <v> of group <g>.<a>): it is not an
// artifact's version list, so the error wraps upstream.ErrNotFound (404).
func (h *Handler) loadMetadata(ctx context.Context, rt route) (*upstream.Document, *listing, error) {
	p := rt.filePath(metadataFile)
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key:      "metadata/" + p,
		URL:      p,
		MaxBytes: maxMetadataBytes,
	})
	if err != nil {
		return nil, nil, err
	}
	if doc.Stale {
		h.log.InfoContext(ctx, "maven: serving stale maven-metadata.xml", "repo", h.repo, "path", p, "err", doc.UpstreamErr)
	}
	m, err := parseMetadata(doc.Body)
	_ = doc.Body.Close()
	if err != nil {
		return nil, nil, err
	}
	if m.groupID != "" && m.groupID != rt.group || m.artifactID != "" && m.artifactID != rt.artifact {
		if m.version != "" && m.version == rt.artifact && m.groupID+"."+m.artifactID == rt.group {
			return nil, nil, fmt.Errorf("%w: %s is the metadata of version %s, not an artifact's version list",
				upstream.ErrNotFound, p, m.version)
		}
		return nil, nil, fmt.Errorf("%w: %s names %s:%s", errMalformed, p, m.groupID, m.artifactID)
	}
	if group, ok := pluginGroupOf(rt); ok {
		// A plugin group's document names its plugins' artifacts: the ones
		// this repository refuses are not offered.
		m.plugins = slices.DeleteFunc(m.plugins, func(p plugin) bool {
			_, refused := h.patterns.Refusal(group + ":" + p.artifactID)
			return refused
		})
	}
	l := &listing{meta: m}
	seen := map[string]bool{}
	for _, v := range m.versions {
		if !validVersion(v) || !h.servesVersion(v) || seen[v] {
			l.skipped++
			continue
		}
		seen[v] = true
		l.versions = append(l.versions, v)
	}
	if l.skipped > 0 {
		h.log.InfoContext(ctx, "maven: listed versions stowhouse does not serve (invalid, repeated or left out by maven.version_policy); left out",
			"repo", h.repo, "path", p, "skipped", l.skipped)
	}
	return doc, l, nil
}

// verdicts is the outcome of evaluating every version of a listing.
type verdicts struct {
	// refused maps each refused version to its result.
	refused map[string]policy.Result
	// would holds the versions with a dry-run finding, in a repository in
	// policy dry-run (nil otherwise).
	would map[string]bool
}

// evaluate judges every version of l with one policy.EvaluateMany
// (evaluateVersions). Only the newest maxTimedVersions versions
// (newestSet) get a publish time from their POM (for a SNAPSHOT version
// from that of its newest build); the older ones are judged
// with an unknown publish time, so min-age applies its on_error outcome to
// them without a POM fetch each. A POM that cannot be fetched fails only
// its own version's min-age rule, which on_error then decides.
func (h *Handler) evaluate(ctx context.Context, r *http.Request, rt route, l *listing) (verdicts, error) {
	timed := newestSet(l.versions, h.timedVersions)
	times := h.publishTimes(rt)
	provider := policy.ProviderFunc(func(ctx context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		if !timed[c.Version] {
			return policy.VersionInfo{Coordinates: c}, nil
		}
		return times.VersionInfo(ctx, c)
	})
	return evaluateVersions(ctx, h.deps, r, h.repo, h.log, rt, l.versions, provider)
}

// evaluateVersions judges versions of rt's artifact with one
// policy.EvaluateMany over provider, auditing refusals and dry-run
// findings. A proxy and a hosted listing judge alike. A group's probe
// (format.GroupProbe) is judged the same and audits nothing: it asks only
// whether the member has the artifact, for a file request whose own
// refusal, if any, is audited where it is served.
func evaluateVersions(ctx context.Context, deps format.Deps, r *http.Request, repo string, log *slog.Logger,
	rt route, versions []string, provider policy.Provider,
) (verdicts, error) {
	v := verdicts{refused: map[string]policy.Result{}}
	cs := make([]coord.Coordinates, 0, len(versions))
	for _, ver := range versions {
		cs = append(cs, coords(rt.group, rt.artifact, ver))
	}
	results, err := deps.Policy.EvaluateMany(ctx, cs, provider)
	if err != nil {
		return verdicts{}, err
	}
	req := format.AuditRequest(r, repo, deps.TrustedProxies)
	dryRun := deps.Policy.DryRun()
	probe := format.GroupProbe(r, repo)
	for _, res := range results {
		if !probe && (res.Refused() || format.DryRunWouldRefuse(res)) {
			if err := deps.Audit.Decision(ctx, req, res); err != nil {
				log.ErrorContext(ctx, "maven: audit decision", "repo", repo, "coords", res.Coordinates.String(), "err", err)
			}
		}
		if dryRun && res.WouldRefuse() {
			if v.would == nil {
				v.would = map[string]bool{}
			}
			v.would[res.Coordinates.Version] = true
		}
		if res.Refused() {
			v.refused[res.Coordinates.Version] = res
		}
	}
	return v, nil
}

// newestSet returns the n highest of versions in Maven's order, as a set.
// Every version passed validVersion, so each parses.
func newestSet(versions []string, n int) map[string]bool {
	set := make(map[string]bool, min(n, len(versions)))
	if len(versions) <= n {
		for _, v := range versions {
			set[v] = true
		}
		return set
	}
	type parsed struct {
		s string
		v version.Maven
	}
	ps := make([]parsed, 0, len(versions))
	for _, s := range versions {
		if v, err := version.ParseMaven(s); err == nil {
			ps = append(ps, parsed{s, v})
		}
	}
	slices.SortStableFunc(ps, func(a, b parsed) int { return b.v.Compare(a.v) })
	for _, p := range ps[:min(n, len(ps))] {
		set[p.s] = true
	}
	return set
}

// rendering is a rendered maven-metadata.xml, or the refusal of the whole
// listing, as served for one upstream document under one rule set.
type rendering struct {
	// body is the rendered document; nil when every version is refused.
	body []byte
	// refusal is the 403 message when every version is refused.
	refusal string
	// would counts the versions with a dry-run finding.
	would int
	// refused are the versions policy left out, sorted, which a group's
	// read is told (format.HeaderRefusedVersions).
	refused []string
	expires time.Time
}

// listingCache keeps renderings for listingTTL, so that a client's
// request for maven-metadata.xml and its checksum right after get bytes
// that match, and the checksum costs no second policy evaluation. Entries
// are keyed by the upstream document's digest and fetch time (which the
// rendering's <lastUpdated> may carry, so a document revalidated upstream
// renders anew, on every replica alike) and the policy rule set hash; a
// verdict that changes with time alone (a version passing its minimum age)
// shows within listingTTL. A checksum request takes an entry up to
// checksumGrace past its expiry rather than rendering again, so a
// checksum fetched just after its document expired still matches the
// document the client holds. Refusals found while rendering are audited
// once per rendering, not per cached answer.
type listingCache struct {
	mu      sync.Mutex
	entries map[string]rendering
}

func newListingCache() *listingCache { return &listingCache{entries: map[string]rendering{}} }

// listingKey is the listingCache key of the rendering of doc, the
// upstream metadata at path p, under the rule set ruleSet (the rule set
// hash and the state of the approvals covering the artifact): everything
// the rendered bytes depend on besides the time.
func listingKey(doc *upstream.Document, ruleSet, p string) string {
	return doc.Digest.String() + "\x00" + strconv.FormatInt(doc.FetchedAt.UnixNano(), 10) + "\x00" + ruleSet + "\x00" + p
}

// checksumGrace is how long past its expiry a rendering still answers a
// checksum request.
const checksumGrace = listingTTL

// get returns the rendering under key unless it expired more than grace
// ago. An entry past its expiry plus checksumGrace is dropped.
func (c *listingCache) get(key string, now time.Time, grace time.Duration) (rendering, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.entries[key]
	switch {
	case !ok:
		return rendering{}, false
	case now.After(r.expires.Add(checksumGrace)):
		delete(c.entries, key)
		return rendering{}, false
	case now.After(r.expires.Add(grace)):
		return rendering{}, false
	}
	return r, true
}

func (c *listingCache) put(key string, r rendering, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= maxCachedListings {
		for k, e := range c.entries {
			if now.After(e.expires.Add(checksumGrace)) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxCachedListings {
			clear(c.entries)
		}
	}
	c.entries[key] = r
}

// render produces the rendering of rt's listing: evaluate every version,
// then the document without the refused ones (filtered).
func (h *Handler) render(ctx context.Context, r *http.Request, rt route, doc *upstream.Document, l *listing) (rendering, error) {
	v, err := h.evaluate(ctx, r, rt, l)
	if err != nil {
		return rendering{}, err
	}
	out := rendering{would: len(v.would), refused: slices.Sorted(maps.Keys(v.refused))}
	if len(l.versions) > 0 && len(v.refused) == len(l.versions) {
		out.refusal = allRefusedMessage(rt.group+":"+rt.artifact, l.versions, v.refused)
		return out, nil
	}
	out.body = filtered(l, v.refused, doc.FetchedAt).render()
	return out, nil
}

// serveMetadata answers an artifact's maven-metadata.xml, or one of its
// checksums: the upstream document rendered with the refused versions
// left out, the checksums computed over the same rendered bytes, with an
// ETag over those bytes.
func (h *Handler) serveMetadata(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	what := rt.group + ":" + rt.artifact
	doc, l, err := h.loadMetadata(ctx, rt)
	if err != nil {
		h.failed(ctx, w, what, err)
		return
	}
	h.serveRendering(w, r, rt, doc, func() (rendering, error) { return h.render(ctx, r, rt, doc, l) })
}

// writeMetadata answers a rendered maven-metadata.xml, body, or its
// checksum in algo ("" for the document), with an ETag over the bytes
// sent and the dry-run count would. Proxy, hosted and group documents are
// answered alike.
func writeMetadata(w http.ResponseWriter, r *http.Request, algo string, body []byte, would int) {
	contentType := metadataContentType
	if algo != "" {
		sum := newHash(algo)
		sum.Write(body)
		body = []byte(hex.EncodeToString(sum.Sum(nil)))
		contentType = checksumContentType
	}
	tag := etag("maven-metadata-v2", string(body), strconv.Itoa(would))
	hdr := w.Header()
	format.SetDryRunCount(hdr, would)
	// The body depends on policy as well as on upstream, so a cache must
	// revalidate it; no Last-Modified is sent, because a verdict can
	// change while the upstream document does not.
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("ETag", tag)
	hdr.Set("Content-Type", contentType)
	format.Sandbox(hdr)
	if format.ETagMatches(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeSmall(w, r, body)
}

// lastUpdatedLayout is the timestamp layout of <lastUpdated> (UTC).
const lastUpdatedLayout = "20060102150405"

// filtered returns l's metadata with only its served, allowed versions;
// <latest> the newest of them and <release> the newest without a
// pre-release qualifier (the newest when every one has one), in Maven's
// order. When that changes the document, <lastUpdated> becomes fetched
// (when stowhouse last had the upstream document confirmed) if that is
// later than upstream's: the time the listing as served was last known
// to be current. fetched is stored with the document, so every replica
// renders the same bytes for the same document and verdicts, and a
// checksum served by one replica matches a document served by another.
func filtered(l *listing, refused map[string]policy.Result, fetched time.Time) *metadata {
	m := *l.meta
	m.versions = make([]string, 0, len(l.versions))
	for _, ver := range l.versions {
		if _, ok := refused[ver]; !ok {
			m.versions = append(m.versions, ver)
		}
	}
	// An artifact's document has no snapshot elements: they belong in a
	// SNAPSHOT version's own.
	m.hasSnapshot, m.snapshotTimestamp, m.snapshotBuild, m.snapshotVersions = false, "", "", nil
	if m.hasVersioning {
		m.latest, m.release = latestRelease(m.versions)
	}
	changed := !slices.Equal(m.versions, l.meta.versions) || m.latest != l.meta.latest || m.release != l.meta.release
	if stamp := fetched.UTC().Format(lastUpdatedLayout); changed && m.hasVersioning && !fetched.IsZero() && stamp > m.lastUpdated {
		m.lastUpdated = stamp
	}
	return &m
}

// latestRelease returns what <latest> and <release> name for versions:
// the newest version, and the newest that is not a SNAPSHOT (passing over
// pre-releases unless every one is one, as newest does), or "" when every
// version is a SNAPSHOT. Proxy, hosted and group documents compute them
// alike.
func latestRelease(versions []string) (latest, release string) {
	var released []string
	for _, v := range versions {
		if !isSnapshot(v) {
			released = append(released, v)
		}
	}
	return newest(versions, false), newest(released, true)
}

// sortVersions sorts versions in Maven's order, oldest first; one that
// does not parse sorts before every one that does, by bytes.
func sortVersions(versions []string) {
	slices.SortStableFunc(versions, func(a, b string) int {
		va, ea := version.ParseMaven(a)
		vb, eb := version.ParseMaven(b)
		switch {
		case ea != nil && eb != nil:
			return strings.Compare(a, b)
		case ea != nil:
			return -1
		case eb != nil:
			return 1
		}
		if c := va.Compare(vb); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
}

// newest returns the highest of versions in Maven's order, or "" for
// none. With release, versions with a pre-release qualifier are passed
// over unless every version has one. Every version passed validVersion,
// so each parses.
func newest(versions []string, release bool) string {
	best, bestRelease := "", ""
	var bestV, bestReleaseV version.Maven
	for _, s := range versions {
		v, err := version.ParseMaven(s)
		if err != nil {
			continue
		}
		if best == "" || v.Compare(bestV) > 0 {
			best, bestV = s, v
		}
		if !v.PreRelease() && (bestRelease == "" || v.Compare(bestReleaseV) > 0) {
			bestRelease, bestReleaseV = s, v
		}
	}
	if release && bestRelease != "" {
		return bestRelease
	}
	return best
}

// allRefusedMessage explains a 403 for an artifact with no allowed
// version, listing the first few refusals in document order.
func allRefusedMessage(what string, versions []string, refused map[string]policy.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "every version of %s is refused by stowhouse policy", what)
	n := 0
	for _, ver := range versions {
		if n == maxRefusalExamples {
			break
		}
		fmt.Fprintf(&b, "; %s:%s refused by %s", what, ver, format.RefusalText(refused[ver]))
		n++
	}
	if more := len(versions) - n; more > 0 {
		fmt.Fprintf(&b, "; and %d more", more)
	}
	return b.String()
}
