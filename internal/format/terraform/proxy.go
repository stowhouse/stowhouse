package terraform

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Handler serves a proxy of the providers of one registry. It is safe for
// concurrent use.
//
// The registry says which versions there are and, for each platform, where
// the zip is, with which SHA-256, and where the list of checksums of the
// version and its signature are. The list must be signed by a key the
// registry names, and the zip must have the checksum that both state. The
// signed list is passed on as it is, so that a client checks it again with
// the keys it knows. Files may be on other hosts than the registry, those in
// upstream.artifact_hosts.
type Handler struct {
	repo     string
	mount    string
	hostname string
	services services
	deps     format.Deps
	log      *slog.Logger
	patterns format.UpstreamFilter
	now      func() time.Time
}

// New returns the handler for repo, a terraform proxy repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatTerraform {
		return nil, formatError(repo)
	}
	h := &Handler{
		repo: repo.Name, mount: format.MountPath(repo.Name), hostname: repo.TerraformHostname(), services: servicesOf(repo, ownBase), deps: deps,
		log: deps.Logger, patterns: format.NewUpstreamFilter(repo), now: time.Now,
	}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

func formatError(repo config.Repository) error {
	return errors.New("terraform: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatTerraform)
}

const noProxiedModules = "not found: a proxy repository serves providers, not modules; " +
	"let clients ask the registry for modules directly, or keep them in a hosted repository"

// ServeHTTP routes GET and HEAD requests below the mount path.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed: this is a read-only proxy repository")
		return
	}
	f := parsePath(p)
	switch f.kind {
	case kindNone:
		format.WriteTextError(w, http.StatusNotFound, notFoundMessage)
		return
	case kindDiscovery:
		writeDocument(w, r, h.services, "")
		return
	case kindModuleVersions, kindModuleDownload, kindModuleFile:
		format.WriteTextError(w, http.StatusNotFound, noProxiedModules)
		return
	}
	if f.host != "" && f.host != h.hostname {
		format.WriteTextError(w, http.StatusNotFound, "not found: this repository mirrors "+h.hostname+", not "+f.host)
		return
	}
	if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, f.coords()); refused {
		format.WriteTextError(w, http.StatusForbidden, msg)
		return
	}
	var err error
	switch f.kind {
	case kindProviderVersions, kindMirrorIndex:
		err = h.serveVersions(w, r, f)
	case kindMirrorVersion:
		err = h.serveMirrorVersion(w, r, f)
	case kindProviderDownload:
		err = h.serveDownload(w, r, p, f)
	default:
		err = h.serveFile(w, r, f)
	}
	if err != nil {
		h.failed(w, r, f, err)
	}
}

const notFoundMessage = "not found: this repository serves the provider registry protocol below " + providersDir +
	" and the network mirror protocol below <hostname>/<namespace>/<type>/"

// providersURL returns the URL of the upstream's provider registry
// protocol, which its discovery document gives.
func (h *Handler) providersURL(ctx context.Context) (string, error) {
	abs, err := h.deps.Upstream.ResolveURL(DiscoveryPath)
	if err != nil {
		return "", err
	}
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key: DiscoveryPath, URL: DiscoveryPath, MaxBytes: maxDiscoveryBytes, Header: acceptJSON(),
	})
	if errors.Is(err, upstream.ErrNotFound) && !errors.Is(err, upstream.ErrUnavailable) {
		return "", fmt.Errorf("%w: it has no %s, so it is no registry", errMalformed, DiscoveryPath)
	}
	if err != nil {
		return "", err
	}
	defer doc.Body.Close()
	u, err := parseServices(doc.Body, abs)
	if err != nil {
		return "", err
	}
	a, err1 := url.Parse(abs)
	b, err2 := url.Parse(u)
	if err1 != nil || err2 != nil || a.Scheme != b.Scheme || !strings.EqualFold(a.Host, b.Host) {
		return "", fmt.Errorf("%w: its providers are at %s, on another host than upstream.url; set upstream.url to that one", errMalformed, u)
	}
	return u, nil
}

func acceptJSON() http.Header { return http.Header{"Accept": {"application/json"}} }

// versionsKey and downloadKey are the cache keys of the upstream's
// documents.
func versionsKey(provider string) string { return "providers/" + provider + "/versions" }

func downloadKey(provider, vers string, p platform) string {
	return "providers/" + provider + "/" + vers + "/" + p.String()
}

// versions returns the versions of a provider that the upstream lists.
func (h *Handler) versions(ctx context.Context, provider string) ([]providerVersion, error) {
	base, err := h.providersURL(ctx)
	if err != nil {
		return nil, err
	}
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key: versionsKey(provider), URL: base + provider + "/versions", MaxBytes: maxVersionsBytes, Header: acceptJSON(),
	})
	if err != nil {
		return nil, err
	}
	defer doc.Body.Close()
	vs, dropped, err := parseVersions(doc.Body)
	if dropped > 0 {
		h.log.WarnContext(ctx, "terraform: versions or platforms left out", "repo", h.repo, "provider", provider, "count", dropped)
	}
	return vs, err
}

// release is what the upstream vouches for of a version.
type release struct {
	providerDownload
	// sums are the checksums of the version's files, by name, of the list
	// that list and sig hold.
	sums      map[string]string
	list, sig []byte
}

// sha256 is the digest of the zip.
func (rel *release) sha256() blob.Digest {
	d, _ := blob.ParseHex(rel.SHASum) // parseDownload checked it.
	return d
}

// release returns what the upstream vouches for of a version, by what it
// says of its zip for p. listed, if any, are the platforms whose checksums
// the caller needs too.
func (h *Handler) release(ctx context.Context, provider, vers string, p platform, listed ...platform) (*release, error) {
	base, err := h.providersURL(ctx)
	if err != nil {
		return nil, err
	}
	docURL := base + provider + "/" + url.PathEscape(vers) + "/download/" + p.OS + "/" + p.Arch
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key: downloadKey(provider, vers, p), URL: docURL, MaxBytes: maxDownloadBytes, Header: acceptJSON(),
	})
	if err != nil {
		return nil, err
	}
	defer doc.Body.Close()
	rel := &release{}
	if rel.providerDownload, err = parseDownload(doc.Body, docURL, provider, vers, p); err != nil {
		return nil, err
	}
	// The list and its signature are kept for what this answer says of
	// them, and for what it lists: a registry that signs a version again,
	// with another key or with a platform more, changes one of the two.
	id := sha256.New()
	fmt.Fprintf(id, "%s\x00%s\x00%s", withoutQuery(rel.SumsURL), withoutQuery(rel.SignatureURL), rel.SHASum)
	for _, k := range rel.SigningKeys.GPG {
		fmt.Fprintf(id, "\x00%s", k.ASCIIArmor)
	}
	names := make([]string, len(listed))
	for i, l := range listed {
		names[i] = l.String()
	}
	slices.Sort(names)
	fmt.Fprintf(id, "\x00%s", strings.Join(names, " "))
	suffix := "#" + hex.EncodeToString(id.Sum(nil)[:16])
	co := coords(provider, vers)
	// vouched returns what list says and its signature, if they are what
	// the registry's answer says they should be. It runs before the list is
	// kept as well: what is kept is not fetched again, so a wrong answer
	// would stay.
	vouched := func(ctx context.Context, list []byte) (sums map[string]string, sig []byte, err error) {
		if len(rel.SigningKeys.GPG) > 0 {
			verify := func(_ context.Context, sig []byte) error { return verifySums(list, sig, rel.SigningKeys.GPG, h.now()) }
			sum := sha256.Sum256(list) // A signature is of one list.
			name := fileName(provider, vers, p, partSig) + suffix + "-" + hex.EncodeToString(sum[:16])
			if sig, err = h.small(ctx, co, name, rel.SignatureURL, maxSigBytes, verify); err != nil {
				return nil, nil, err
			}
			if err := verify(ctx, sig); err != nil {
				return nil, nil, err
			}
		}
		if sums, err = parseSums(list); err != nil {
			return nil, nil, err
		}
		if got := cmp.Or(sums[rel.Filename], "none"); got != rel.SHASum {
			return nil, nil, fmt.Errorf("%w: the registry says %s has SHA-256 %s, and its list of checksums %s", errDigest, rel.Filename, rel.SHASum, got)
		}
		return sums, sig, nil
	}
	rel.list, err = h.small(ctx, co, fileName(provider, vers, p, partSums)+suffix, rel.SumsURL, maxSumsBytes, func(ctx context.Context, list []byte) error {
		_, _, err := vouched(ctx, list)
		return err
	})
	if err != nil {
		return nil, err
	}
	if rel.sums, rel.sig, err = vouched(ctx, rel.list); err != nil {
		return nil, err
	}
	return rel, nil
}

// withoutQuery is u without what may be another signature for each answer.
func withoutQuery(u string) string {
	u, _, _ = strings.Cut(u, "?")
	return u
}

// checkError is why small's caller refused what the upstream answered.
type checkError struct{ err error }

func (e *checkError) Error() string { return e.err.Error() }
func (e *checkError) Unwrap() error { return e.err }

// small returns a file that comes with a version, from the cache or the
// upstream. What the upstream answers is kept only if check takes it.
func (h *Handler) small(ctx context.Context, co coord.Coordinates, name, u string, limit int64, check func(context.Context, []byte) error) ([]byte, error) {
	if err := h.checkHost(name, u); err != nil {
		return nil, err
	}
	art, err := h.deps.Upstream.Artifact(ctx, upstream.ArtifactRequest{
		Key: meta.ArtifactKey{Coordinates: co, Filename: name}, URL: u, MaxBytes: limit, Metadata: true,
		Verify: func(ctx context.Context, r io.ReaderAt, size int64) error {
			b, err := io.ReadAll(io.NewSectionReader(r, 0, size))
			if err != nil {
				return err
			}
			if err := check(ctx, b); err != nil {
				return &checkError{err}
			}
			return nil
		},
	})
	if ce := (*checkError)(nil); errors.As(err, &ce) {
		return nil, ce.err
	}
	if errors.Is(err, upstream.ErrNotFound) && !errors.Is(err, upstream.ErrUnavailable) {
		// Not the answer for the provider, which the upstream lists.
		return nil, fmt.Errorf("%w: it has no %s, which it names", errMalformed, withoutKey(name))
	}
	if err != nil {
		return nil, err
	}
	defer art.Body.Close()
	b, err := io.ReadAll(io.LimitReader(art.Body, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("%w: %s is larger than %d bytes", errMalformed, withoutKey(name), limit)
	}
	return b, err
}

// withoutKey is a file's name without what small's caller added to it.
func withoutKey(name string) string {
	name, _, _ = strings.Cut(name, "#")
	return name
}

// hostError is the error of a file the upstream keeps where the repository
// may not fetch from.
type hostError struct{ file, host string }

func (e *hostError) Error() string {
	return "the upstream registry keeps " + e.file + " on " + e.host +
		", which is neither its own host nor an https host in upstream.artifact_hosts"
}

func (h *Handler) checkHost(file, u string) error {
	if h.deps.Upstream.ArtifactURLAllowed(u) {
		return nil
	}
	e := &hostError{file: withoutKey(file), host: "another host"}
	if p, err := url.Parse(u); err == nil {
		e.host = p.Scheme + "://" + p.Host
	}
	return e
}

// versionInfo is what policy judges a version by. The protocol has no
// publish time, so min-age counts from the first time this repository saw
// the version (ADR 0011 as amended).
func versionInfo(co coord.Coordinates) policy.VersionInfo {
	return policy.VersionInfo{Coordinates: co, CountFromFirstSeen: true}
}

// judge evaluates vs as a list of versions is judged, and returns why those
// that may not be served are refused, by version. listed is false when the
// client asked for the one version, which the audit log tells apart.
func (h *Handler) judge(w http.ResponseWriter, r *http.Request, provider string, listed bool, vs ...providerVersion) (map[string]policy.Result, error) {
	cs := make([]coord.Coordinates, len(vs))
	for i, v := range vs {
		cs[i] = coords(provider, v.Version)
	}
	results, err := h.deps.Policy.EvaluateMany(r.Context(), cs, policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return versionInfo(c), nil
	}))
	if err != nil {
		return nil, err
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	refused, would := map[string]policy.Result{}, 0
	for _, res := range results {
		res.Listed = listed
		if (res.Refused() || format.DryRunWouldRefuse(res)) && !format.GroupProbe(r, h.repo) {
			h.auditDecision(r.Context(), req, res)
		}
		if res.WouldRefuse() {
			would++
		}
		if res.Refused() {
			refused[res.Coordinates.Version] = res
		}
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), would)
	}
	return refused, nil
}

// serveVersions answers the list of versions of either protocol.
func (h *Handler) serveVersions(w http.ResponseWriter, r *http.Request, f ref) error {
	vs, err := h.versions(r.Context(), f.name)
	if err != nil {
		return err
	}
	refused, err := h.judge(w, r, f.name, true, vs...)
	if err != nil {
		return err
	}
	writeVersions(w, r, f, slices.DeleteFunc(vs, func(v providerVersion) bool {
		_, no := refused[v.Version]
		return no
	}))
	return nil
}

// writeVersions answers f, a request for the versions of a provider.
func writeVersions(w http.ResponseWriter, r *http.Request, f ref, vs []providerVersion) {
	if f.kind == kindProviderVersions {
		writeDocument(w, r, providerVersions{Versions: vs}, "")
		return
	}
	idx := mirrorIndex{Versions: make(map[string]struct{}, len(vs))}
	for _, v := range vs {
		idx.Versions[v.Version] = struct{}{}
	}
	writeDocument(w, r, idx, "")
}

// describedBy is the platform whose answer stands for the version: the
// signed list has the checksums of all of them.
func describedBy(ps []platform) platform {
	for _, p := range ps {
		if p == (platform{"linux", "amd64"}) {
			return p
		}
	}
	return ps[0]
}

// serveMirrorVersion answers the files of a version, as a network mirror
// lists them. The checksums are those the registry signed.
func (h *Handler) serveMirrorVersion(w http.ResponseWriter, r *http.Request, f ref) error {
	ctx := r.Context()
	vs, err := h.versions(ctx, f.name)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(vs, func(v providerVersion) bool { return v.Version == f.version })
	if i < 0 {
		return fmt.Errorf("%w: %s has no version %s", upstream.ErrNotFound, f.name, f.version)
	}
	v := vs[i]
	// Judged as the list of versions is: this names every platform's zip,
	// each of which is judged when it is asked for.
	refused, err := h.judge(w, r, f.name, false, v)
	if err != nil {
		return err
	}
	if res, no := refused[v.Version]; no {
		format.WriteTextError(w, http.StatusForbidden, refusedMessage(f.coords(), res))
		return nil
	}
	rel, err := h.release(ctx, f.name, f.version, describedBy(v.Platforms), v.Platforms...)
	if err != nil {
		return err
	}
	sums := map[platform]string{}
	for _, p := range v.Platforms {
		if sum := rel.sums[fileName(f.name, f.version, p, partZip)]; sum != "" {
			sums[p] = sum
		}
	}
	writeArchives(w, r, h.deps, h.repo, f, sums)
	return nil
}

// writeArchives answers f, a request for a version of a mirror, with the
// SHA-256 of each platform's zip. Zips are linked to below the version, not
// in providersDir: in a group with proxies of two registries both may have
// a provider of this name, and the host name tells whose it is.
func writeArchives(w http.ResponseWriter, r *http.Request, deps format.Deps, repo string, f ref, sums map[platform]string) {
	out := mirrorVersion{Archives: make(map[string]mirrorArchive, len(sums))}
	dir := f.host + "/" + f.name + "/"
	link := ""
	for p, sum := range sums {
		link = linkTo(r, deps, repo, dir+f.version+".json", dir+f.version+"/"+fileName(f.name, f.version, p, partZip))
		out.Archives[p.String()] = mirrorArchive{URL: link, Hashes: []string{"zh:" + sum}}
	}
	writeDocument(w, r, out, link)
}

func (h *Handler) evaluate(ctx context.Context, info policy.VersionInfo) (policy.Result, error) {
	return h.deps.Policy.Evaluate(ctx, info.Coordinates, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		return info, nil
	}))
}

// zipInfo is what policy judges a zip by.
func zipInfo(info policy.VersionInfo, name string, digest blob.Digest) policy.VersionInfo {
	info.ArtifactName, info.ArtifactDigest = name, digest.String()
	return info
}

// refused answers the request when res refuses it.
func (h *Handler) refused(w http.ResponseWriter, r *http.Request, res policy.Result) bool {
	if !res.Refused() {
		return false
	}
	h.auditDecision(r.Context(), format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res)
	format.WriteTextError(w, http.StatusForbidden, refusedMessage(res.Coordinates, res))
	return true
}

// serveDownload answers where a provider's zip for a platform is, as the
// registry protocol describes it: here, with the registry's own list of
// checksums, signature and keys. from is the request's path.
func (h *Handler) serveDownload(w http.ResponseWriter, r *http.Request, from string, f ref) error {
	rel, err := h.release(r.Context(), f.name, f.version, f.platform)
	if err != nil {
		return err
	}
	res, err := h.evaluate(r.Context(), zipInfo(versionInfo(f.coords()), rel.Filename, rel.sha256()))
	if err != nil || h.refused(w, r, res) {
		return err
	}
	writeDownload(w, r, h.deps, h.repo, from, f, rel.providerDownload)
	return nil
}

// writeDownload answers f, a request for from, with d and links to the
// repository in place of d's.
func writeDownload(w http.ResponseWriter, r *http.Request, deps format.Deps, repo, from string, f ref, d providerDownload) {
	link := func(what part) string {
		return linkTo(r, deps, repo, from, providerPath(f.name, f.version, f.platform, what))
	}
	d.URL, d.SumsURL, d.SignatureURL = link(partZip), link(partSums), link(partSig)
	if d.SigningKeys.GPG == nil {
		d.SigningKeys.GPG = []gpgKey{}
	}
	writeDocument(w, r, d, d.URL)
}

// serveFile answers a provider's zip, or its list of checksums or that
// one's signature. Policy judges the zip before it is fetched.
func (h *Handler) serveFile(w http.ResponseWriter, r *http.Request, f ref) error {
	ctx := r.Context()
	rel, err := h.release(ctx, f.name, f.version, f.platform)
	if err != nil {
		return err
	}
	switch f.part {
	case partSums:
		writeSmall(w, r, "text/plain; charset=utf-8", rel.list)
		return nil
	case partSig:
		if rel.sig == nil {
			return fmt.Errorf("%w: the registry signs %s with no key", upstream.ErrNotFound, f.name)
		}
		writeSmall(w, r, "application/octet-stream", rel.sig)
		return nil
	}
	co := f.coords()
	res, err := h.evaluate(ctx, zipInfo(versionInfo(co), rel.Filename, rel.sha256()))
	if err != nil || h.refused(w, r, res) {
		return err
	}
	if err := h.checkHost(rel.Filename, rel.URL); err != nil {
		return err
	}
	art, err := h.deps.Upstream.Artifact(ctx, upstream.ArtifactRequest{
		Key: meta.ArtifactKey{Coordinates: co, Filename: rel.Filename}, URL: rel.URL, Expect: rel.sha256(),
	})
	if err != nil {
		return err
	}
	defer art.Body.Close()
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	format.Sandbox(hdr)
	hdr.Set("ETag", `"`+art.Digest.Hex()+`"`)
	hdr.Set("Cache-Control", "no-cache") // A link may be in the URL.
	hdr.Set("Content-Type", ZipContentType)
	hdr.Set("Content-Length", strconv.FormatInt(art.Size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return nil
	}
	n, err := format.CopyHoldingLast(w, art.Body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "terraform: provider stream failed", "repo", h.repo, "coords", co.String(), "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, co, rel.Filename)
	err = h.deps.Audit.Serve(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
		audit.Serve{Coordinates: co, Policy: &res, Size: n, Digest: art.Digest.String(), Cache: string(art.Result)})
	if err != nil {
		h.log.ErrorContext(ctx, "terraform: audit serve", "repo", h.repo, "coords", co.String(), "err", err)
	}
	return nil
}

func writeSmall(w http.ResponseWriter, r *http.Request, contentType string, b []byte) {
	hdr := w.Header()
	format.Sandbox(hdr)
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Content-Type", contentType)
	hdr.Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b)
	}
}

// query matches the query of a URL in an error.
var query = regexp.MustCompile(`\?[^\s"]+`)

// logged is err for the log. The registry's links may carry a permission in
// their query, as this server's own do.
func logged(err error) string { return query.ReplaceAllString(err.Error(), "?...") }

// failed answers err by its kind.
func (h *Handler) failed(w http.ResponseWriter, r *http.Request, f ref, err error) {
	ctx := r.Context()
	if ctx.Err() != nil {
		return
	}
	var he *hostError
	switch {
	case errors.Is(err, errSignature):
		h.unverified(w, r, f, config.RuleTerraformSignature, err)
		return
	case errors.Is(err, errDigest), errors.Is(err, upstream.ErrIntegrity):
		h.unverified(w, r, f, config.RuleTerraformDigest, err)
		return
	case errors.As(err, &he):
		h.log.WarnContext(ctx, "terraform: provider on a host that is not allowed", "repo", h.repo, "coords", f.coords().String(), "host", he.host)
		format.WriteTextError(w, http.StatusBadGateway, he.Error())
		return
	case errors.Is(err, errMalformed):
		h.log.WarnContext(ctx, "terraform: unusable upstream answer", "repo", h.repo, "coords", f.coords().String(), "err", logged(err))
		format.WriteTextError(w, http.StatusBadGateway, logged(err))
		return
	}
	status, msg := format.UpstreamStatus(err)
	switch status {
	case http.StatusInternalServerError:
		h.log.ErrorContext(ctx, "terraform: request failed", "repo", h.repo, "coords", f.coords().String(), "err", logged(err))
		format.WriteTextError(w, status, msg)
		return
	case http.StatusNotFound:
	default:
		h.log.WarnContext(ctx, "terraform: upstream request failed", "repo", h.repo, "coords", f.coords().String(), "err", logged(err))
	}
	format.SetRetryAfter(w, err)
	what := f.name
	if f.version != "" {
		what += " " + f.version
	}
	format.WriteTextError(w, status, msg+": "+what)
}

// unverified answers a request for a provider that is not what its registry
// vouches for: audited as a refusal by rule, counted, and logged as an
// error, as somebody may have changed it.
func (h *Handler) unverified(w http.ResponseWriter, r *http.Request, f ref, rule string, err error) {
	ctx, co := r.Context(), f.coords()
	h.log.ErrorContext(ctx, "terraform: provider cannot be verified", "repo", h.repo, "coords", co.String(), "rule", rule, "err", logged(err))
	if h.deps.Metrics != nil && !inquiry.Active(ctx) {
		h.deps.Metrics.IntegrityFailure(h.repo)
	}
	h.auditDecision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
		policy.Result{Coordinates: co, Verdict: policy.Deny, Rule: rule, Reason: logged(err)})
	format.WriteTextError(w, http.StatusBadGateway, f.name+" "+f.version+" cannot be verified; refusing to serve it: "+logged(err))
}

func (h *Handler) auditDecision(ctx context.Context, req audit.Request, res policy.Result) {
	if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
		h.log.ErrorContext(ctx, "terraform: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
}
