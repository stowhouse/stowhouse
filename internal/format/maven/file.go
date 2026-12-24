package maven

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"path"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

const (
	// maxPOMBytes bounds a POM fetched for its Last-Modified. POMs are a
	// few KiB; the largest on Maven Central are well under 1 MiB.
	maxPOMBytes = 16 << 20
	// maxChecksumBytes bounds an upstream .sha1 file: 40 hex digits,
	// sometimes followed by the file name.
	maxChecksumBytes = 4 << 10
	// immutableCaching is the Cache-Control of a release file and its
	// checksums, whose content never changes once published. It is not
	// "public": responses to authenticated requests stay out of shared
	// caches.
	immutableCaching = "max-age=31536000, immutable"
)

// contentTypes are the Content-Types of the file extensions build tools
// fetch; anything else is application/octet-stream.
var contentTypes = map[string]string{
	".pom":    "text/xml",
	".xml":    "text/xml",
	".jar":    "application/java-archive",
	".war":    "application/java-archive",
	".ear":    "application/java-archive",
	".aar":    "application/java-archive",
	".module": "application/json",
	".json":   "application/json",
	".asc":    "text/plain",
}

// publishTimes is the policy.Provider for the versions of rt's artifact, or
// the builds of rt's SNAPSHOT version: each one's POM Last-Modified
// (publishTime), and for a SNAPSHOT version its newest build's.
func (h *Handler) publishTimes(rt route) policy.Provider {
	return policy.ProviderFunc(func(ctx context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		if isSnapshot(c.Version) {
			t, err := h.newestBuildTime(ctx, rt, c.Version)
			return policy.VersionInfo{Coordinates: c, Published: t}, err
		}
		t, _, err := h.publishTime(ctx, rt, c.Version)
		return policy.VersionInfo{Coordinates: c, Published: t}, err
	})
}

// publishTime returns the Last-Modified of version v's POM: the time Maven
// Central (or the upstream) stored it, which is when the version was
// published, since a release is never deployed again. found is false when
// upstream has no POM for v. The time is zero, and policy's min-age
// applies its on_error outcome, when there is no POM or its Last-Modified
// does not parse. An upstream failure is returned; for a metadata listing
// the rule's on_error then decides, without the verdict being cached. The
// POM is a cached, immutable document, so each version costs one upstream
// request, once. v may be a timestamped build of rt's SNAPSHOT version,
// whose POM is as immutable, in that version's directory.
func (h *Handler) publishTime(ctx context.Context, rt route, v string) (t time.Time, found bool, err error) {
	p := versionPOM(rt, v)
	doc, err := h.deps.Upstream.Document(ctx, pomRequest(p))
	if errors.Is(err, upstream.ErrNotFound) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	_ = doc.Body.Close()
	if t, perr := http.ParseTime(doc.LastModified); perr == nil {
		return t, true, nil
	}
	return time.Time{}, true, nil
}

// versionPOM is the path of version (or build) v's POM.
func versionPOM(rt route, v string) string {
	dir := v
	if isSnapshot(rt.version) {
		dir = rt.version
	}
	return rt.dir() + "/" + dir + "/" + rt.artifact + "-" + v + ".pom"
}

func pomRequest(p string) upstream.DocumentRequest {
	return upstream.DocumentRequest{Key: "pom/" + p, URL: p, Immutable: true, MaxBytes: maxPOMBytes}
}

// isPOMOnly reports whether version (or build) v, whose POM publishTime has
// read, says that it is that POM and nothing else. One that cannot be read
// does not say so.
func (h *Handler) isPOMOnly(ctx context.Context, rt route, v string) bool {
	doc, err := h.deps.Upstream.Document(ctx, pomRequest(versionPOM(rt, v)))
	if err != nil {
		return false
	}
	defer doc.Body.Close()
	packaging, err := PackagingOf(io.LimitReader(doc.Body, MaxPackagingPOMBytes))
	return err == nil && packaging == "pom"
}

// serveFile answers a file of a version, or one of its checksums. A
// version is served only when upstream has its POM, which every release
// on Maven Central has and which supplies the publish time; for any other
// version every file is 404. Policy judges the version, then the file
// comes from the cache or from upstream, verified against its upstream
// .sha1 before it is indexed. Every request that reaches policy gets at
// most one audit event: Decision for a refusal (by a rule, or by
// IntegrityRule for a file that does not match its .sha1), Serve for a
// completed download of the file itself (a checksum or a HEAD request gets
// none).
//
// A file of a SNAPSHOT version is judged, indexed and audited as its
// timestamped build; the plain SNAPSHOT file name is answered with the
// build's file it stands for at the moment (resolvePlain).
func (h *Handler) serveFile(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	rt, moving, err := h.resolvePlain(ctx, rt)
	if err != nil {
		h.failed(ctx, w, packageName(rt)+":"+rt.version+" "+rt.file, err)
		return
	}
	caching := immutableCaching
	if moving {
		caching = revalidate
	}
	c := coords(rt.group, rt.artifact, rt.buildVersion())
	what := c.Name + ":" + c.Version + " " + rt.file
	published, found, err := h.publishTime(ctx, rt, c.Version)
	if err != nil {
		h.failed(ctx, w, c.Name+":"+c.Version+" POM", err)
		return
	}
	if !found {
		format.WriteTextError(w, http.StatusNotFound, "not found: "+c.Name+":"+c.Version+" has no POM upstream")
		return
	}
	if inquiry.Active(ctx) && rt.file == rt.artifact+"-"+c.Version+".jar" && h.isPOMOnly(ctx, rt, c.Version) {
		// A question about the version (ADR 0091), whose install asks for
		// the POM alone. Upstream would tell that there is no jar only
		// after policy has judged it.
		format.WriteTextError(w, http.StatusNotFound, "not found: "+what+": the version's packaging is pom")
		return
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	info := policy.VersionInfo{Coordinates: c, Published: published, LicenceDocument: h.licenceOf(rt), IsLicenceDocument: isPOMFile(rt.file, rt.artifact, c.Version)}
	// A rule that judges the file's content is asked again once the file is
	// here. The first answer, without it, keeps a version that another rule
	// refuses from being fetched at all.
	content := h.deps.Policy.NeedsContent(config.FormatMaven)
	if content {
		info.ArtifactName = rt.file
		content = !provenance.IsSignatureFile(rt.file)
		info.ContentPending = content
	}
	res, ok := h.judged(ctx, w, req, info)
	if !ok {
		return
	}
	if content && inquiry.Active(ctx) {
		// Nor is a question answered by the first answer. What follows it is
		// not read for one, so the file is judged here.
		content = false
		if !h.inquireContent(ctx, w, req, rt, info) {
			return
		}
	}
	areq, algo, err := h.verifyRequest(ctx, rt, c)
	if err != nil {
		h.failed(ctx, w, what+" checksum", err)
		return
	}
	art, err := h.deps.Upstream.Artifact(ctx, areq)
	if err != nil {
		h.artifactFailed(ctx, w, req, c, what, algo, err)
		return
	}
	defer art.Body.Close()
	if art.Result == upstream.CacheMiss {
		h.logFetched(ctx, c, rt.file, algo)
	}
	if content {
		info.ContentPending = false
		info.ArtifactDigest = art.Digest.String()
		if res, ok = h.judged(h.withSignature(ctx, rt, info), w, req, info); !ok {
			return
		}
	}
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	if rt.checksum != "" {
		h.serveChecksum(ctx, w, r, req, c, what, rt.checksum, caching, art)
		return
	}
	ct, ok := contentTypes[path.Ext(rt.file)]
	if !ok {
		ct = "application/octet-stream"
	}
	hdr.Set("Content-Type", ct)
	hdr.Set("Content-Length", strconv.FormatInt(art.Size, 10))
	hdr.Set("ETag", `"`+art.Digest.String()+`"`)
	hdr.Set("Cache-Control", caching)
	format.Sandbox(hdr)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	n, err := format.CopyHoldingLast(w, art.Body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "maven: file stream failed", "repo", h.repo, "coords", c.String(), "file", rt.file, "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, c, rt.file)
	err = h.deps.Audit.Serve(ctx, req, audit.Serve{
		Coordinates: c,
		Policy:      &res,
		Size:        n,
		Digest:      art.Digest.String(),
		Cache:       string(art.Result),
	})
	if err != nil {
		h.log.ErrorContext(ctx, "maven: audit serve", "repo", h.repo, "coords", c.String(), "err", err)
	}
}

// judged judges the version, or the file of it, that info describes. It
// answers the request itself and returns false when the evaluation fails or
// refuses (403, audited).
func (h *Handler) judged(ctx context.Context, w http.ResponseWriter, req audit.Request, info policy.VersionInfo) (policy.Result, bool) {
	res, err := h.deps.Policy.Evaluate(ctx, info.Coordinates, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		return info, nil
	}))
	if err != nil {
		h.internalError(ctx, w, "policy evaluation failed", err)
		return res, false
	}
	if fe := refusedForPOM(res); fe != nil {
		// Upstream's failure, not a judgement of the version.
		h.artifactFailed(ctx, w, req, fe.c, fe.what, fe.algo, fe.err)
		return res, false
	}
	if res.Refused() {
		h.auditDecision(ctx, req, res)
		format.WriteTextError(w, http.StatusForbidden, refusedMessage(info.Coordinates, res))
		return res, false
	}
	return res, true
}

// withSignature is ctx in which a rule finds the signature beside rt's file,
// which info describes.
func (h *Handler) withSignature(ctx context.Context, rt route, info policy.VersionInfo) context.Context {
	return provenance.WithPGPSignature(ctx, info.Coordinates, info.ArtifactDigest, func(ctx context.Context) (provenance.PGPSignature, error) {
		sig, err := h.signatureOf(ctx, rt, info.Coordinates)
		return provenance.PGPSignature{Signature: sig, Subject: info.ArtifactDigest}, err
	})
}

// inquireContent judges rt's file, which info describes, for a question
// about it (ADR 0091): as its download would be when it is in the cache, and
// otherwise by saying that a rule needs the file, which is not fetched to
// answer. It is judged's answer whether the request goes on.
func (h *Handler) inquireContent(ctx context.Context, w http.ResponseWriter, req audit.Request, rt route, info policy.VersionInfo) bool {
	info.ContentPending = false
	d, err := h.deps.Upstream.CachedDigest(ctx, meta.ArtifactKey{Coordinates: info.Coordinates, Filename: rt.file})
	switch {
	case err != nil:
		h.internalError(ctx, w, "reading the artifact index failed", err)
		return false
	case d == blob.Digest{}:
		ctx = provenance.WithPGPSignature(ctx, info.Coordinates, "", func(context.Context) (provenance.PGPSignature, error) {
			return provenance.PGPSignature{}, &inquiry.NotAskedError{What: info.Coordinates.String() + " " + rt.file}
		})
	default:
		info.ArtifactDigest = d.String()
		ctx = h.withSignature(ctx, rt, info)
	}
	_, ok := h.judged(ctx, w, req, info)
	return ok
}

// signatureOf returns the digest of the detached OpenPGP signature upstream
// has beside rt's file, "" when it has none. It is fetched and cached as a
// file of the version, as when a client asks for it, so it stays with the
// file (a promotion out of the cache takes both) and is there when upstream
// is not.
func (h *Handler) signatureOf(ctx context.Context, rt route, c coord.Coordinates) (string, error) {
	rt.file, rt.checksum = rt.file+provenance.PGPSuffix, ""
	areq, _, err := h.verifyRequest(ctx, rt, c)
	var art *upstream.Artifact
	if err == nil {
		areq.MaxBytes, areq.Metadata = provenance.MaxPGPSignatureBytes, true
		art, err = h.deps.Upstream.Artifact(ctx, areq)
	}
	switch {
	case errors.Is(err, upstream.ErrNotFound):
		return "", nil
	case errors.Is(err, upstream.ErrIntegrity), errors.Is(err, upstream.ErrTooLarge), errors.Is(err, errMalformed):
		return "", fmt.Errorf("%w: %s: %w", provenance.ErrEvidenceUnreadable, rt.file, err)
	case err != nil:
		return "", fmt.Errorf("maven: signature %s: %w", rt.file, err)
	}
	_ = art.Body.Close()
	return art.Digest.String(), nil
}

// refusedForPOM returns the failure to fetch a POM (licenceOf) that made
// the deciding rule of res refuse, by on_error: fail-closed; nil when it
// refused for another reason, or did not.
func refusedForPOM(res policy.Result) *pomFetchError {
	if !res.Refused() {
		return nil
	}
	for _, r := range res.Rules {
		var fe *pomFetchError
		if r.Rule == res.Rule && errors.As(r.Err, &fe) {
			return fe
		}
	}
	return nil
}

// errNoChecksum is wrapped by the verification error of a file whose
// upstream publishes no checksum beside it.
var errNoChecksum = errors.New("upstream publishes no checksum (.sha512, .sha256 or .sha1) for it")

// verifyAlgorithms are the upstream checksum files a file is verified
// against, strongest first: the first one upstream publishes is used.
// Maven Central has a .sha1 beside every file and .sha256 and .sha512
// beside recent uploads.
var verifyAlgorithms = []string{"sha512", "sha256", "sha1"}

// verifyRequest builds the upstream.ArtifactRequest for rt's file, with
// the strongest checksum its upstream publishes beside it (.sha512, then
// .sha256, then .sha1) as what the bytes must match: the SHA-256 as the
// request's Expect, the others as its Integrity. It returns the algorithm
// used ("" when none). stowhouse then serves and indexes the file by its
// SHA-256.
//
// When upstream publishes none, the request carries a Verify that refuses
// the file, so a file that exists without a checksum is refused as an
// integrity failure while a file that does not exist is still a plain
// 404; unless the repository sets maven.require_checksums false, or the
// file is a detached signature (.asc): those are fetched unverified.
//
// Checksum files are cached as immutable documents. One that does not
// parse (parseChecksum) is dropped from the cache again, so a later
// request asks upstream anew, and the error wraps errMalformed.
func (h *Handler) verifyRequest(ctx context.Context, rt route, c coord.Coordinates) (upstream.ArtifactRequest, string, error) {
	p := rt.filePath(rt.file)
	areq := upstream.ArtifactRequest{Key: meta.ArtifactKey{Coordinates: c, Filename: rt.file}, URL: p}
	for _, algo := range verifyAlgorithms {
		key := algo + "/" + p
		doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
			Key:       key,
			URL:       p + "." + algo,
			Immutable: true,
			MaxBytes:  maxChecksumBytes,
		})
		if errors.Is(err, upstream.ErrNotFound) {
			continue
		}
		if err != nil {
			return areq, "", err
		}
		b, err := io.ReadAll(doc.Body)
		_ = doc.Body.Close()
		if err != nil {
			return areq, "", fmt.Errorf("maven: read cached %s.%s: %w", p, algo, err)
		}
		sum, ok := parseChecksum(b, newHash(algo).Size())
		if !ok {
			if ferr := h.deps.Upstream.Forget(ctx, key); ferr != nil {
				h.log.ErrorContext(ctx, "maven: drop a malformed checksum from the cache", "repo", h.repo, "path", p+"."+algo, "err", ferr)
			}
			return areq, "", fmt.Errorf("%w: %s.%s is not a %s checksum", errMalformed, p, algo, algo)
		}
		if algo == "sha256" {
			areq.Expect = blob.Digest(sum[:sha256.Size])
		} else {
			areq.Integrity = &upstream.Integrity{Algorithm: algo, New: hashFunc(algo), Sum: sum}
		}
		return areq, algo, nil
	}
	if h.requireChecksums && path.Ext(rt.file) != ".asc" {
		areq.Verify = func(context.Context, io.ReaderAt, int64) error {
			return fmt.Errorf("%w: %w", upstream.ErrIntegrity, errNoChecksum)
		}
	}
	return areq, "", nil
}

// hashFunc returns the constructor of a checksum algorithm's hash.
func hashFunc(algo string) func() hash.Hash {
	return func() hash.Hash { return newHash(algo) }
}

// parseChecksum reads a checksum file holding a digest of size bytes, in
// the forms repositories write: the hex digest alone, the digest followed
// by whitespace and a file name (sha1sum's "<hex>  <file>"), or BSD's
// "SHA1 (<file>) = <hex>" (with or without spaces around '='). Hex is
// accepted in either case; surrounding whitespace is ignored.
func parseChecksum(b []byte, size int) ([]byte, bool) {
	s := bytes.TrimSpace(b)
	if i := bytes.LastIndexByte(s, '='); i >= 0 && bytes.IndexByte(s, '(') > 0 {
		s = bytes.TrimSpace(s[i+1:])
	}
	fields := bytes.Fields(s)
	if len(fields) == 0 || len(fields[0]) != 2*size {
		return nil, false
	}
	sum := make([]byte, size)
	if _, err := hex.Decode(sum, fields[0]); err != nil {
		return nil, false
	}
	return sum, true
}

// serveChecksum answers a checksum of a file: the hex digest of the
// verified, cached bytes in algo. The SHA-256 is the blob digest; the
// others are computed by reading the file, which also checks it against
// its .sha1 once more.
func (h *Handler) serveChecksum(ctx context.Context, w http.ResponseWriter, r *http.Request, req audit.Request,
	c coord.Coordinates, what, algo, caching string, art *upstream.Artifact,
) {
	var sum string
	if algo == "sha256" {
		sum = art.Digest.Hex()
	} else {
		hh := newHash(algo)
		if _, err := io.Copy(hh, art.Body); err != nil {
			h.artifactFailed(ctx, w, req, c, what, "", err)
			return
		}
		sum = hex.EncodeToString(hh.Sum(nil))
	}
	hdr := w.Header()
	hdr.Set("Content-Type", checksumContentType)
	hdr.Set("ETag", `"`+art.Digest.String()+"-"+algo+`"`)
	hdr.Set("Cache-Control", caching)
	format.Sandbox(hdr)
	writeSmall(w, r, []byte(sum))
}

// logFetched records how a file just fetched from upstream was verified:
// at debug level with the algorithm, and as a warning when it was stored
// unverified (maven.require_checksums false, or a signature).
func (h *Handler) logFetched(ctx context.Context, c coord.Coordinates, file, algo string) {
	if algo == "" {
		h.log.WarnContext(ctx, "maven: stored a file its upstream publishes no checksum for, unverified",
			"repo", h.repo, "coords", c.String(), "file", file)
		return
	}
	h.log.DebugContext(ctx, "maven: fetched and verified a file", "repo", h.repo, "coords", c.String(), "file", file, "verified_by", algo)
}

// artifactFailed answers a failed file fetch. Bytes that did not match the
// upstream checksum (algo), or a file without one, are audited as a
// refusal by IntegrityRule, counted and logged as an error: upstream is
// serving something it should not. Stored bytes that no longer match
// their own SHA-256 (blob.ErrDigestMismatch not wrapped in
// upstream.ErrIntegrity) are a storage fault, not upstream's: an internal
// error, neither audited as a refusal nor counted as an integrity failure.
func (h *Handler) artifactFailed(ctx context.Context, w http.ResponseWriter, req audit.Request, c coord.Coordinates, what, algo string, err error) {
	if ctx.Err() != nil {
		return
	}
	if !errors.Is(err, upstream.ErrIntegrity) {
		if errors.Is(err, blob.ErrDigestMismatch) {
			h.internalError(ctx, w, "stored content of "+what+" does not match its digest", err)
			return
		}
		h.failed(ctx, w, what, err)
		return
	}
	h.log.ErrorContext(ctx, "maven: file does not match its upstream checksum", "repo", h.repo, "coords", c.String(), "algorithm", algo, "err", err)
	if h.deps.Metrics != nil {
		h.deps.Metrics.IntegrityFailure(h.repo)
	}
	reason := what + " does not match the checksum its upstream publishes"
	if algo != "" {
		reason = what + " does not match the ." + algo + " its upstream publishes"
	}
	msg := what + " does not match the checksum its upstream publishes; refusing to serve it"
	if errors.Is(err, errNoChecksum) {
		reason = what + ": " + errNoChecksum.Error()
		msg = what + " has no checksum upstream; refusing to serve it unverified"
	}
	h.auditDecision(ctx, req, policy.Result{
		Coordinates: c,
		Verdict:     policy.Deny,
		Rule:        IntegrityRule,
		Reason:      fmt.Sprintf("%s: %v", reason, err),
	})
	format.WriteTextError(w, http.StatusBadGateway, msg)
}
