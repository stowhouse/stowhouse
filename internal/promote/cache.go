package promote

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha1" //nolint:gosec // The legacy digest hosted files carry beside their SHA-256 (npm's dist.shasum).
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	formatpkg "github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/ansible"
	"github.com/stowhouse/stowhouse/internal/format/apk"
	"github.com/stowhouse/stowhouse/internal/format/apt"
	"github.com/stowhouse/stowhouse/internal/format/composer"
	"github.com/stowhouse/stowhouse/internal/format/conan"
	"github.com/stowhouse/stowhouse/internal/format/conda"
	"github.com/stowhouse/stowhouse/internal/format/cran"
	"github.com/stowhouse/stowhouse/internal/format/helm"
	"github.com/stowhouse/stowhouse/internal/format/hex"
	"github.com/stowhouse/stowhouse/internal/format/maven"
	"github.com/stowhouse/stowhouse/internal/format/npm"
	"github.com/stowhouse/stowhouse/internal/format/nuget"
	"github.com/stowhouse/stowhouse/internal/format/oci"
	"github.com/stowhouse/stowhouse/internal/format/pub"
	"github.com/stowhouse/stowhouse/internal/format/pypi"
	"github.com/stowhouse/stowhouse/internal/format/rpm"
	"github.com/stowhouse/stowhouse/internal/format/rubygems"
	"github.com/stowhouse/stowhouse/internal/format/swift"
	"github.com/stowhouse/stowhouse/internal/format/terraform"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
	"github.com/stowhouse/stowhouse/internal/version"
)

// Promotion out of a proxy's cache (ADR 0035, amended).
//
// A proxy's cache holds bytes it verified against what its upstream
// publishes, and serves them only to a request its rules allow at that
// moment: a version a rule has come to refuse since it was cached (a new
// advisory, a malware report, a rule added) stays in the cache and is
// answered 403. A promotion must not be a way around that, so it does not
// read the cache's rows on its own authority. It asks the proxy: every
// file it copies is one the proxy's own handler served, in process, to a
// GET made for the promotion's caller, exactly as it serves a client's
// pull (the metadata the proxy judges by is revalidated with the upstream
// as for a pull), with one difference: the request reads the cache only
// (upstream.CachedOnly), so a file the proxy has not cached is not
// fetched, and is a 404. The proxy's refusal is the promotion's (a
// *RefusedError naming the proxy and its rule, at StageArtifact).
//
// The bytes the proxy sent are hashed as they pass and must be those of
// the artifact index entry the file is copied from; the hosted rows are
// built from them as the format's publish builds them, judged by the
// target's rules at the promote and publish stages as any promotion, and
// written by the store in one transaction that locks the artifact index
// entries and checks they still hold those bytes.

// StageArtifact is the stage of a RefusedError by the rules of a proxy a
// promotion copies out of: the stage its pulls are judged at.
const StageArtifact = string(policy.StageArtifact)

// maxCachedDocument bounds a metadata document a cache promotion holds in
// memory (a PyPI project page).
const maxCachedDocument = 64 << 20

// pulled is what a repository's handler answered an in-process GET.
type pulled struct {
	status int
	header http.Header
	// message is the start of a body that was not a 200's.
	message string
	// judged are the artifact-stage evaluations the handler made.
	judged []policy.Captured
}

// inprocess is the http.ResponseWriter of an in-process GET: a 200's body
// goes to sink, the start of any other is kept.
type inprocess struct {
	header http.Header
	status int
	sink   io.Writer
	msg    bytes.Buffer
}

func (w *inprocess) Header() http.Header { return w.header }

func (w *inprocess) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *inprocess) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.status == http.StatusOK {
		if w.sink == nil {
			return len(p), nil
		}
		return w.sink.Write(p)
	}
	if room := 512 - w.msg.Len(); room > 0 {
		w.msg.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// cacheRead reads one proxy for one promotion.
type cacheRead struct {
	s        *Service
	c        Caller
	src, dst Repository
}

// pull makes a GET of rel, a path below src's mount (escaped), to src's
// own handler, for the promotion's caller: the handler judges and audits
// it as a client's pull. With cachedOnly an artifact that is not cached
// is not fetched. A 200's body is written to sink.
func (r *cacheRead) pull(ctx context.Context, rel string, hdr http.Header, cachedOnly bool, sink io.Writer) (out pulled, err error) {
	mount := formatpkg.MountPath(r.src.Config.Name)
	if r.src.Config.Format == config.FormatOCI {
		mount = oci.MountPath(r.src.Config.Name)
	}
	ctx, capture := policy.WithCapture(auth.WithPrincipal(ctx, r.c.Principal))
	if cachedOnly {
		ctx = upstream.CachedOnly(ctx)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://stowhouse.invalid"+mount+rel, http.NoBody)
	if err != nil {
		return pulled{}, fmt.Errorf("promote: %s: request for %s: %w", r.src.Config.Name, rel, err)
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	// The caller's address, for the proxy's audit events. A handler
	// believes forwarding headers only from a trusted peer, and this
	// request carries none.
	req.RemoteAddr = "127.0.0.1:0"
	if ip, perr := netip.ParseAddr(r.c.ClientIP); perr == nil {
		req.RemoteAddr = net.JoinHostPort(ip.String(), "0")
	}
	w := &inprocess{header: http.Header{}, sink: sink}
	func() {
		defer func() {
			// A handler aborts a response whose stream failed.
			if p := recover(); p != nil {
				if p != http.ErrAbortHandler { //nolint:errorlint // The sentinel net/http documents for the panic.
					panic(p)
				}
				err = fmt.Errorf("promote: %s: the response for %s was cut short", r.src.Config.Name, rel)
			}
		}()
		r.src.Handler.ServeHTTP(w, req)
	}()
	if err != nil {
		return pulled{}, err
	}
	if cerr := ctx.Err(); cerr != nil {
		return pulled{}, cerr
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return pulled{status: w.status, header: w.header, message: strings.TrimSpace(w.msg.String()), judged: capture.Results()}, nil
}

// refusal returns the *RefusedError of a pull src's rules refused, or nil
// when none of them did.
func (r *cacheRead) refusal(p pulled) error {
	for _, j := range p.judged {
		if j.Repo == r.src.Config.Name && j.Result.Refused() {
			return &RefusedError{Repo: r.src.Config.Name, Coordinates: j.Result.Coordinates, Stage: StageArtifact,
				Rule: j.Result.Rule, Reason: j.Result.Reason}
		}
	}
	return nil
}

// failed is the error of a pull of what (for messages) that was not
// answered 200.
func (r *cacheRead) failed(p pulled, what string) error {
	name := r.src.Config.Name
	switch p.status {
	case http.StatusForbidden:
		if err := r.refusal(p); err != nil {
			return err
		}
		return fmt.Errorf("%w: proxy repository %s refuses %s: %s", ErrConflict, name, what, p.message)
	case http.StatusNotFound:
		return fmt.Errorf("%w: proxy repository %s does not serve %s from its cache: only what was pulled through it can be promoted (%s)",
			ErrNotFound, name, what, p.message)
	}
	return fmt.Errorf("%w: proxy repository %s could not serve %s (HTTP %d: %s); retry", ErrConflict, name, what, p.status, p.message)
}

// document returns the body of rel, a metadata document src serves, at
// most maxCachedDocument bytes of it.
func (r *cacheRead) document(ctx context.Context, rel string, hdr http.Header, what string) ([]byte, error) {
	var b bytes.Buffer
	p, err := r.pull(ctx, rel, hdr, false, &limitedWriter{w: &b, n: maxCachedDocument})
	switch {
	case err != nil:
		return nil, err
	case p.status != http.StatusOK:
		return nil, r.failed(p, what)
	}
	return b.Bytes(), nil
}

// stream hands the body of rel, a metadata document src serves, to read
// as the handler writes it, so a document of any size is never held.
func (r *cacheRead) stream(ctx context.Context, rel, what string, read func(io.Reader) error) error {
	pr, pw := io.Pipe()
	type result struct {
		p   pulled
		err error
	}
	done := make(chan result, 1)
	go func() {
		p, err := r.pull(ctx, rel, nil, false, pw)
		_ = pw.Close()
		done <- result{p, err}
	}()
	rerr := read(pr)
	// A reader that stopped early must not leave the handler writing.
	_ = pr.CloseWithError(io.ErrClosedPipe)
	res := <-done
	switch {
	case res.err != nil && rerr == nil:
		return res.err
	case res.err == nil && res.p.status != http.StatusOK:
		return r.failed(res.p, what)
	}
	return rerr
}

type limitedWriter struct {
	w io.Writer
	n int64
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.n {
		return 0, fmt.Errorf("%w: a metadata document is larger than %d MiB", ErrConflict, maxCachedDocument>>20)
	}
	l.n -= int64(len(p))
	return l.w.Write(p)
}

// served is a cached artifact as src served it.
type served struct {
	// row is the artifact index entry the bytes are those of.
	row meta.Artifact
	// sha1 and sha512 are the bytes' other digests.
	sha1, sha512 []byte
	// info are the version facts src's rules judged the artifact by.
	info policy.VersionInfo
}

// file returns the hosted file row of s at path.
func (s served) file(path, contentType string) meta.HostedFile {
	return meta.HostedFile{Path: path, Digest: s.row.Digest, Size: s.row.Size, ContentType: contentType, SHA1: s.sha1, SHA512: s.sha512}
}

// errNotServed is wrapped by artifact's error for a file src answers 404
// for: not cached, or no longer listed by its upstream.
var errNotServed = errors.New("not served from the cache")

// artifact pulls rel, a cached artifact of src, and returns it with the
// entry among rows (the artifact index entries rel may be stored under)
// that holds the bytes src sent. It fails with a *RefusedError when src's
// rules refuse the artifact, with an error wrapping errNotServed and
// ErrNotFound when src does not serve it from its cache, and with
// ErrConflict when src served bytes no entry holds (the cache changed).
func (r *cacheRead) artifact(ctx context.Context, rel, what string, rows ...meta.Artifact) (served, error) {
	hs := []hash.Hash{sha256.New(), sha1.New(), sha512.New()} //nolint:gosec // See the import.
	var n countWriter
	p, err := r.pull(ctx, rel, nil, true, io.MultiWriter(hs[0], hs[1], hs[2], &n))
	name := r.src.Config.Name
	switch {
	case err != nil:
		return served{}, err
	case p.status == http.StatusNotFound:
		return served{}, fmt.Errorf("%w: %w", errNotServed, r.failed(p, what))
	case p.status != http.StatusOK:
		return served{}, r.failed(p, what)
	}
	// What a proxy serves it has judged: a 200 without an allowing
	// evaluation by its engine is not one this promotion may rest on.
	var info *policy.VersionInfo
	for _, j := range p.judged {
		switch {
		case j.Repo != name:
		case j.Result.Refused():
			return served{}, r.refusal(p)
		case j.Version && info == nil:
			// Facts the proxy could not read leave the publish time and
			// the licence unknown, as its own rules saw them.
			info = &j.Info
		}
	}
	if info == nil {
		return served{}, fmt.Errorf("promote: proxy repository %s served %s without judging it", name, what)
	}
	d := blob.Digest(hs[0].Sum(nil))
	for _, row := range rows {
		if row.Digest == d && row.Size == int64(n) {
			return served{row: row, sha1: hs[1].Sum(nil), sha512: hs[2].Sum(nil), info: *info}, nil
		}
	}
	return served{}, fmt.Errorf("%w: the cache of proxy repository %s changed while %s was read; retry", ErrConflict, name, what)
}

type countWriter int64

func (c *countWriter) Write(p []byte) (int, error) {
	*c += countWriter(len(p))
	return len(p), nil
}

// rows returns the artifact index entries of c in src.
func (r *cacheRead) rows(ctx context.Context, c coord.Coordinates) ([]meta.Artifact, error) {
	rows, err := r.s.store.ListVersionArtifacts(ctx, r.src.Config.Name, c)
	if err != nil {
		return nil, fmt.Errorf("promote: %s: cached files of %s: %w", r.src.Config.Name, c, err)
	}
	return rows, nil
}

// row returns the artifact index entry k of src, if it has one.
func (r *cacheRead) row(ctx context.Context, c coord.Coordinates, filename string) (meta.Artifact, bool, error) {
	a, err := r.s.store.GetArtifact(ctx, meta.ArtifactKey{Repo: r.src.Config.Name, Coordinates: c, Filename: filename})
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return meta.Artifact{}, false, nil
	case err != nil:
		return meta.Artifact{}, false, fmt.Errorf("promote: %s: cached %s of %s: %w", r.src.Config.Name, filename, c, err)
	}
	return a, true, nil
}

// cachedVersion is a version as a promotion copies it out of a cache.
type cachedVersion struct {
	// name and version are the hosted version's key in the target.
	name, version string
	// metadata and deprecated are the hosted version's.
	metadata   []byte
	deprecated string
	// files are the file rows with the artifacts they copy.
	files []meta.CachedFile
	// got are the artifacts as the proxy served them, in files' order.
	got []served
	// tags are the dist-tags naming the version in the source.
	tags []string
}

func (v *cachedVersion) add(s served, f meta.HostedFile) {
	v.files = append(v.files, meta.CachedFile{Key: s.row.ArtifactKey, File: f})
	v.got = append(v.got, s)
}

// published is when the version was published, as the target's rules
// and reads will judge its age: the publish time the proxy's own rules
// judged it by when its upstream states one (npm's "time", PyPI's
// upload-time, a Maven POM's Last-Modified, an rpm's time in primary),
// else the first time the proxy cached a file of it, which is what a
// proxy counts a min-age from when its upstream states none (apt). Never
// before neither: a proxy that counts from the first time it saw the
// version (CountFromFirstSeen) hands on the later of the two.
func (v *cachedVersion) published() time.Time {
	var cached, stated time.Time
	fromFirstSeen := false
	for _, s := range v.got {
		if cached.IsZero() || s.row.CreatedAt.Before(cached) {
			cached = s.row.CreatedAt
		}
		if t := s.info.Published; !t.IsZero() && (stated.IsZero() || t.Before(stated)) {
			stated = t
		}
		fromFirstSeen = fromFirstSeen || s.info.CountFromFirstSeen
	}
	if stated.IsZero() || fromFirstSeen && cached.After(stated) {
		return cached
	}
	return stated
}

// cacheReaders read a version of a format out of a proxy's cache.
var cacheReaders = map[string]func(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error){
	config.FormatNPM:       cachedNPM,
	config.FormatPyPI:      cachedPyPI,
	config.FormatMaven:     cachedMaven,
	config.FormatApt:       cachedApt,
	config.FormatRPM:       cachedRPM,
	config.FormatHelm:      cachedHelm,
	config.FormatConda:     cachedConda,
	config.FormatRubyGems:  cachedGem,
	config.FormatTerraform: cachedTerraform,
	config.FormatComposer:  cachedComposer,
	config.FormatAnsible:   cachedAnsible,
	config.FormatCRAN:      cachedCRAN,
	config.FormatHex:       cachedHex,
	config.FormatConan:     cachedConan,
	config.FormatAPK:       cachedAPK,
	config.FormatNuGet:     cachedNuGet,
	config.FormatPub:       cachedPub,
	config.FormatSwift:     cachedSwift,
}

// CacheSupported reports whether a proxy repository of format can be the
// source of a promotion.
func CacheSupported(format string) bool {
	return format == config.FormatOCI || cacheReaders[format] != nil
}

// notCached is the 404 of a version src has cached no file of.
func (r *cacheRead) notCached(name, ver string) error {
	return fmt.Errorf("%w: proxy repository %s has cached no file of version %s of %s: only what was pulled through it can be promoted",
		ErrNotFound, r.src.Config.Name, ver, name)
}

// cachedNPM reads an npm version: its tarball from the cache, and its
// manifest, publish time and dist-tags from the packument the proxy
// serves (with the versions its rules refuse left out).
func cachedNPM(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	c := coord.Coordinates{Ecosystem: config.FormatNPM, Name: name, Version: ver}
	if c.Validate() != nil {
		return nil, fmt.Errorf("%w: %s@%s is not an npm package version", ErrInvalid, name, ver)
	}
	packument, tarball, file, stored := npm.CachedPaths(name, ver)
	row, ok, err := r.row(ctx, c, file)
	switch {
	case err != nil:
		return nil, err
	case !ok:
		return nil, r.notCached(name, ver)
	}
	got, err := r.artifact(ctx, tarball, name+"@"+ver, row)
	if err != nil {
		return nil, err
	}
	var cv npm.CachedVersion
	err = r.stream(ctx, packument, "the packument of "+name, func(body io.Reader) error {
		var err error
		cv, err = npm.ReadCachedVersion(body, name, ver)
		return err
	})
	switch {
	case errors.Is(err, npm.ErrCachedManifest):
		return nil, fmt.Errorf("%w: %s@%s as proxy repository %s serves it cannot be stored in a hosted repository: %s",
			ErrInvalid, name, ver, r.src.Config.Name, err.Error())
	case err != nil:
		return nil, err
	case !cv.Found:
		return nil, fmt.Errorf("%w: the packument proxy repository %s serves for %s does not list %s", ErrNotFound, r.src.Config.Name, name, ver)
	}
	md, err := cv.Manifest(name, ver, got.sha1, got.sha512)
	if err != nil {
		return nil, fmt.Errorf("%w: %s@%s: %s", ErrInvalid, name, ver, err.Error())
	}
	if !cv.Published.IsZero() {
		got.info.Published = cv.Published
	}
	v := &cachedVersion{name: name, version: ver, metadata: md, deprecated: cv.Deprecated, tags: cv.DistTags}
	v.add(got, got.file(stored, "application/octet-stream"))
	return v, nil
}

// cachedPyPI reads a PyPI release: the files of it the proxy's project
// page lists and its cache holds.
func cachedPyPI(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	if (coord.Coordinates{Ecosystem: config.FormatPyPI, Name: name, Version: ver}).Validate() != nil {
		return nil, fmt.Errorf("%w: %s %s is not a PyPI release", ErrInvalid, name, ver)
	}
	page, err := r.document(ctx, pypi.CachedProjectPath(name), http.Header{"Accept": {pypi.SimpleJSON}}, "the project page of "+name)
	if err != nil {
		return nil, err
	}
	files, err := pypi.CachedFiles(page, name, ver)
	if err != nil {
		return nil, fmt.Errorf("%w: the project page proxy repository %s serves for %s is not a JSON project page: %s",
			ErrConflict, r.src.Config.Name, name, err.Error())
	}
	v := &cachedVersion{name: name, version: ver}
	var requires string
	for _, f := range files {
		row, ok, err := r.row(ctx, coord.Coordinates{Ecosystem: config.FormatPyPI, Name: name, Version: f.CoordVersion}, f.Filename)
		switch {
		case err != nil:
			return nil, err
		case !ok:
			continue
		}
		got, err := r.artifact(ctx, f.Proxy, f.Filename, row)
		if err != nil {
			return nil, err
		}
		if requires == "" {
			requires = f.RequiresPython
		}
		v.add(got, got.file(f.Stored, "application/octet-stream"))
	}
	if len(v.files) == 0 {
		return nil, r.unlistedPyPI(ctx, name, ver)
	}
	v.metadata = pypi.CachedMetadata(name, ver, requires, v.got[0].info.Licences)
	return v, nil
}

// unlistedPyPI is the error of a release the proxy's page lists no cached
// file of. The page leaves out what the proxy's rules refuse, so a cached
// file of the release is asked for all the same: the proxy's answer says
// which rule refuses it. A file it does serve is one the page will list
// again (the page was read before a rule's state changed).
func (r *cacheRead) unlistedPyPI(ctx context.Context, name, ver string) error {
	rows, err := r.s.store.ListPackageArtifacts(ctx, r.src.Config.Name, name, 0)
	if err != nil {
		return fmt.Errorf("promote: %s: cached files of %s: %w", r.src.Config.Name, name, err)
	}
	for _, row := range rows {
		f, ok := pypi.CachedFileOf(name, ver, row.Filename)
		if !ok || row.Coordinates.Ecosystem != config.FormatPyPI || row.Coordinates.Version != f.CoordVersion {
			continue
		}
		if _, err := r.artifact(ctx, f.Proxy, f.Filename, row); err != nil {
			return err
		}
		return fmt.Errorf("%w: the project page of proxy repository %s changed while %s %s was read; retry", ErrConflict, r.src.Config.Name, name, ver)
	}
	return r.notCached(name, ver)
}

// cachedMaven reads a Maven release: every file of it the cache holds.
func cachedMaven(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	// Only a proxy that serves SNAPSHOTs reads a version of that form as a
	// build (ADR 0078); to another it is a release of an odd name.
	if s, ok := version.MavenSnapshotVersion(ver); ok && r.src.Config.MavenVersionPolicy() != config.MavenRelease {
		return nil, fmt.Errorf("%w: %s is a build of the SNAPSHOT version %s; only a release is promoted", ErrInvalid, ver, s)
	}
	c := coord.Coordinates{Ecosystem: config.FormatMaven, Name: name, Version: ver}
	rows, err := r.rows(ctx, c)
	if err != nil {
		return nil, err
	}
	v := &cachedVersion{name: name, version: ver}
	for _, row := range rows {
		path, ct, ok := maven.CachedFilePath(name, ver, row.Filename)
		if !ok {
			continue
		}
		got, err := r.artifact(ctx, path, c.String()+" "+row.Filename, row)
		if errors.Is(err, errNotServed) && len(rows) > 1 {
			continue
		}
		if err != nil {
			return nil, err
		}
		v.add(got, got.file(path, ct))
	}
	if len(v.files) == 0 {
		return nil, r.notCached(name, ver)
	}
	return v, nil
}

// cachedApt reads an apt package version: every .deb of it the cache
// holds, the proxy still lists and the target indexes the architecture
// of, stored where an upload to the target is.
func cachedApt(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	c := coord.Coordinates{Ecosystem: config.FormatApt, Name: name, Version: ver}
	rows, err := r.rows(ctx, c)
	if err != nil {
		return nil, err
	}
	v := &cachedVersion{name: name, version: ver}
	var skipped []string
	var notServed error
	for path, rows := range byPath(rows, func(filename string) (string, bool) {
		p, _, ok := apt.CachedPoolPath(filename)
		return p, ok
	}) {
		got, err := r.artifact(ctx, path, path, rows...)
		if errors.Is(err, errNotServed) {
			notServed = err
			continue
		}
		if err != nil {
			return nil, err
		}
		deb, err := apt.ReadCachedDeb(ctx, r.s.blobs, got.row.Digest, r.dst.Config)
		switch {
		case err != nil:
			return nil, fmt.Errorf("%w: %s as proxy repository %s cached it cannot be stored in a hosted repository: %s", ErrInvalid, path, r.src.Config.Name, err.Error())
		case deb.Package != name || deb.Version != ver:
			return nil, fmt.Errorf("%w: %s holds %s %s, not %s %s as its index lists it", ErrConflict, path, deb.Package, deb.Version, name, ver)
		case !deb.Served:
			skipped = append(skipped, deb.Architecture)
			continue
		}
		if err := v.addOnce(got, got.file(deb.Path, apt.DebContentType)); err != nil {
			return nil, err
		}
		v.metadata = deb.Metadata
	}
	switch {
	case len(v.files) > 0:
		return v, nil
	case len(skipped) > 0:
		slices.Sort(skipped)
		return nil, fmt.Errorf("%w: repository %s does not index the architectures proxy repository %s has cached %s %s for (%s); see apt.architectures",
			ErrInvalid, r.dst.Config.Name, r.src.Config.Name, name, ver, strings.Join(slices.Compact(skipped), ", "))
	case notServed != nil:
		return nil, notServed
	}
	return nil, r.notCached(name, ver)
}

// cachedHelm reads a chart: its archive, and its provenance file when the
// cache holds that too, stored where an upload of them is.
func cachedHelm(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	rows, err := r.rows(ctx, coord.Coordinates{Ecosystem: config.FormatHelm, Name: name, Version: ver})
	if err != nil {
		return nil, err
	}
	var charts, provs []meta.Artifact
	for _, row := range rows {
		if helm.CachedProv(row.Filename) {
			provs = append(provs, row)
		} else {
			charts = append(charts, row)
		}
	}
	if len(charts) == 0 {
		return nil, r.notCached(name, ver)
	}
	path := helm.HostedChartPath(name, ver)
	got, err := r.artifact(ctx, path, path, charts...)
	if err != nil {
		return nil, err
	}
	md, err := helm.ReadCachedChart(ctx, r.s.blobs, got.row.Digest, name, ver)
	if err != nil {
		return nil, fmt.Errorf("%w: %s as proxy repository %s cached it cannot be stored in a hosted repository: %s", ErrInvalid, path, r.src.Config.Name, err.Error())
	}
	v := &cachedVersion{name: name, version: ver, metadata: md}
	v.add(got, got.file(path, helm.ContentType))
	if len(provs) == 0 {
		return v, nil
	}
	prov, err := r.artifact(ctx, path+helm.ProvSuffix, path+helm.ProvSuffix, provs...)
	switch {
	case errors.Is(err, errNotServed): // of a chart replaced since
		return v, nil
	case err != nil:
		return nil, err
	}
	v.add(prov, prov.file(path+helm.ProvSuffix, helm.ProvContentType))
	return v, nil
}

// cachedConda reads a build of a conda package: the files of it the cache
// holds, a .conda and a .tar.bz2 at most, stored where an upload of them is.
// Only the .conda is taken when the two do not say the same of the package,
// as a hosted repository stores no such two.
func cachedConda(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	rows, err := r.rows(ctx, coord.Coordinates{Ecosystem: config.FormatConda, Name: name, Version: ver})
	if err != nil {
		return nil, err
	}
	// The .conda sorts first.
	slices.SortFunc(rows, func(a, b meta.Artifact) int { return strings.Compare(a.Filename, b.Filename) })
	v := &cachedVersion{name: name, version: ver}
	var notServed error
	for _, row := range rows {
		path, contentType, ok := conda.FileOf(name, ver, row.Filename)
		if !ok {
			continue
		}
		got, err := r.artifact(ctx, path, path, row)
		if errors.Is(err, errNotServed) {
			notServed = err
			continue
		}
		if err != nil {
			return nil, err
		}
		p, err := conda.ReadStored(ctx, r.s.blobs, got.row.Digest, got.row.Size, path)
		switch {
		case errors.Is(err, conda.ErrPackage):
			return nil, fmt.Errorf("%w: %s as proxy repository %s cached it cannot be stored in a hosted repository: %s", ErrInvalid, path, r.src.Config.Name, err.Error())
		case err != nil:
			return nil, fmt.Errorf("promote: %w", err)
		case v.metadata != nil && !bytes.Equal(v.metadata, p.Metadata):
			continue
		}
		v.metadata = p.Metadata
		v.add(got, got.file(path, contentType))
	}
	switch {
	case len(v.files) > 0:
		return v, nil
	case notServed != nil:
		return nil, notServed
	}
	return nil, r.notCached(name, ver)
}

// cachedGem reads a gem, stored where an upload of it is.
func cachedGem(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	path, contentType, ok := rubygems.FileOf(name, ver)
	if !ok {
		return nil, r.notCached(name, ver)
	}
	rows, err := r.rows(ctx, coord.Coordinates{Ecosystem: config.FormatRubyGems, Name: name, Version: ver})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, r.notCached(name, ver)
	}
	got, err := r.artifact(ctx, path, path, rows...)
	if err != nil {
		return nil, err
	}
	g, err := rubygems.ReadStored(ctx, r.s.blobs, got.row.Digest, path)
	switch {
	case errors.Is(err, rubygems.ErrGem) || err == nil && (g.Name != name || g.Version != ver):
		if err == nil {
			err = fmt.Errorf("it is of %s %s", g.Name, g.Version)
		}
		return nil, fmt.Errorf("%w: %s as proxy repository %s cached it cannot be stored in a hosted repository: %s", ErrInvalid, path, r.src.Config.Name, err.Error())
	case err != nil:
		return nil, fmt.Errorf("promote: %w", err)
	}
	v := &cachedVersion{name: name, version: ver, metadata: g.Metadata}
	v.add(got, got.file(path, contentType))
	return v, nil
}

// cachedTerraform reads a version of a provider: its zips for the platforms
// that were pulled, stored where an upload of them is.
func cachedTerraform(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	rows, err := r.rows(ctx, coord.Coordinates{Ecosystem: config.FormatTerraform, Name: name, Version: ver})
	if err != nil {
		return nil, err
	}
	v := &cachedVersion{name: name, version: ver, metadata: []byte("{}")}
	var notServed error
	for _, row := range rows {
		path, ok := terraform.CachedZip(name, ver, row.Filename)
		if !ok {
			continue
		}
		got, err := r.artifact(ctx, path, path, row)
		if errors.Is(err, errNotServed) {
			notServed = err
			continue
		}
		if err != nil {
			return nil, err
		}
		switch err := terraform.CheckStored(ctx, r.s.blobs, got.row.Digest, path); {
		case errors.Is(err, terraform.ErrArchive):
			return nil, fmt.Errorf("%w: %s as proxy repository %s cached it cannot be stored in a hosted repository: %s", ErrInvalid, path, r.src.Config.Name, err.Error())
		case err != nil:
			return nil, fmt.Errorf("promote: %w", err)
		}
		v.add(got, got.file(path, terraform.ZipContentType))
	}
	switch {
	case len(v.files) > 0:
		return v, nil
	case notServed != nil:
		return nil, notServed
	}
	return nil, r.notCached(name, ver)
}

// cachedHex reads a release of a Hex package: its tarball, with what its
// metadata.config says. A retirement the upstream's registry states is
// not the tarball's and is not taken.
func cachedHex(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	path, ok := hex.TarballPath(name, ver)
	if !ok {
		return nil, r.notCached(name, ver)
	}
	rows, err := r.rows(ctx, coord.Coordinates{Ecosystem: config.FormatHex, Name: name, Version: ver})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, r.notCached(name, ver)
	}
	got, err := r.artifact(ctx, path, path, rows...)
	if err != nil {
		return nil, err
	}
	v := &cachedVersion{name: name, version: ver}
	gotName, gotVer, md, err := hex.ReadStored(ctx, r.s.blobs, got.row.Digest)
	switch {
	case errors.Is(err, hex.ErrTarball):
		return nil, fmt.Errorf("%w: %s %s as proxy repository %s cached it cannot be stored in a hosted repository: %s", ErrInvalid, name, ver, r.src.Config.Name, err.Error())
	case err != nil:
		return nil, fmt.Errorf("promote: %w", err)
	case gotName != name || gotVer != ver:
		return nil, fmt.Errorf("%w: the tarball proxy repository %s cached for %s %s says it is %s %s", ErrInvalid, r.src.Config.Name, name, ver, gotName, gotVer)
	}
	v.metadata = md
	v.add(got, got.file(path, hex.TarContentType))
	return v, nil
}

// cachedCRAN reads a version of an R package: its source package, as the
// proxy's index lists it or from the upstream's Archive. A binary is not
// promoted from a cache: CRAN builds it again under its version.
func cachedCRAN(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	path, ok := cran.SourcePath(name, ver)
	if !ok {
		return nil, r.notCached(name, ver)
	}
	rows, err := r.rows(ctx, coord.Coordinates{Ecosystem: config.FormatCRAN, Name: name, Version: ver})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, r.notCached(name, ver)
	}
	got, err := r.artifact(ctx, path, path, rows...)
	if errors.Is(err, errNotServed) {
		got, err = r.artifact(ctx, cran.ArchivePath(name, ver), path, rows...)
	}
	if err != nil {
		return nil, err
	}
	v := &cachedVersion{name: name, version: ver}
	switch _, _, v.metadata, err = cran.ReadStored(ctx, r.s.blobs, got.row.Digest, path); {
	case errors.Is(err, cran.ErrPackage):
		return nil, fmt.Errorf("%w: %s %s as proxy repository %s cached it cannot be stored in a hosted repository: %s", ErrInvalid, name, ver, r.src.Config.Name, err.Error())
	case err != nil:
		return nil, fmt.Errorf("promote: %w", err)
	}
	v.add(got, got.file(path, cran.SourceContentType))
	return v, nil
}

// cachedAnsible reads a version of a collection: its tarball, stored where
// a publish of it is, with what its MANIFEST.json says.
func cachedAnsible(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	path, ok := ansible.UploadPath(name, ver)
	if !ok {
		return nil, r.notCached(name, ver)
	}
	rows, err := r.rows(ctx, coord.Coordinates{Ecosystem: config.FormatAnsible, Name: name, Version: ver})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, r.notCached(name, ver)
	}
	got, err := r.artifact(ctx, path, path, rows...)
	if err != nil {
		return nil, err
	}
	v := &cachedVersion{name: name, version: ver}
	switch v.metadata, err = ansible.ReadStored(ctx, r.s.blobs, got.row.Digest, name, ver); {
	case errors.Is(err, ansible.ErrArchive):
		return nil, fmt.Errorf("%w: %s %s as proxy repository %s cached it cannot be stored in a hosted repository: %s", ErrInvalid, name, ver, r.src.Config.Name, err.Error())
	case err != nil:
		return nil, fmt.Errorf("promote: %w", err)
	}
	v.add(got, got.file(path, ansible.TarContentType))
	return v, nil
}

// cachedComposer reads a release of a Composer package: its zip, stored where
// an upload of it is, with the composer.json in it. A branch's commit has no
// place in a hosted repository, which keeps one zip of a branch.
func cachedComposer(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	if version.ComposerBranch(ver) {
		return nil, fmt.Errorf("%w: %s is a branch; only a release is promoted", ErrInvalid, ver)
	}
	path, ok := composer.UploadPath(name, ver)
	if !ok {
		return nil, fmt.Errorf("%w: a hosted repository cannot keep version %s of %s", ErrInvalid, ver, name)
	}
	rows, err := r.rows(ctx, coord.Coordinates{Ecosystem: config.FormatComposer, Name: name, Version: ver})
	if err != nil {
		return nil, err
	}
	// More than one is of the one commit, packed again: the last is taken.
	slices.SortFunc(rows, func(a, b meta.Artifact) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), strings.Compare(a.Filename, b.Filename))
	})
	var notServed error
	for _, row := range rows {
		from, ok := composer.CachedPath(name, ver, row.Filename)
		if !ok {
			continue
		}
		got, err := r.artifact(ctx, from, path, row)
		if errors.Is(err, errNotServed) {
			notServed = err
			continue
		}
		if err != nil {
			return nil, err
		}
		v := &cachedVersion{name: name, version: ver}
		switch v.metadata, err = composer.ReadStored(ctx, r.s.blobs, got.row.Digest, name, ver); {
		case errors.Is(err, composer.ErrArchive):
			return nil, fmt.Errorf("%w: %s %s as proxy repository %s cached it cannot be stored in a hosted repository: %s", ErrInvalid, name, ver, r.src.Config.Name, err.Error())
		case err != nil:
			return nil, fmt.Errorf("promote: %w", err)
		}
		v.add(got, got.file(path, composer.ZipContentType))
		return v, nil
	}
	if notServed != nil {
		return nil, notServed
	}
	return nil, r.notCached(name, ver)
}

// cachedPub reads a version of a pub package: its archive, stored where an
// upload of it is, with the pubspec in it.
func cachedPub(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	path, ok := pub.UploadPath(name, ver)
	if !ok {
		return nil, fmt.Errorf("%w: a hosted repository cannot keep version %s of %s", ErrInvalid, ver, name)
	}
	rows, err := r.rows(ctx, coord.Coordinates{Ecosystem: config.FormatPub, Name: name, Version: ver})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, r.notCached(name, ver)
	}
	got, err := r.artifact(ctx, path, path, rows...)
	if err != nil {
		return nil, err
	}
	v := &cachedVersion{name: name, version: ver}
	switch v.metadata, err = pub.ReadStored(ctx, r.s.blobs, got.row.Digest, name, ver); {
	case errors.Is(err, pub.ErrArchive):
		return nil, fmt.Errorf("%w: %s %s as proxy repository %s cached it cannot be stored in a hosted repository: %s", ErrInvalid, name, ver, r.src.Config.Name, err.Error())
	case err != nil:
		return nil, fmt.Errorf("promote: %w", err)
	}
	v.add(got, got.file(path, pub.ArchiveContentType))
	return v, nil
}

// cachedSwift reads a release of a Swift package: its source archive, stored
// where an upload of it is, with the manifests in it. The metadata and the
// signature its upstream states are not kept with a proxy's archive, so the
// promoted release has neither.
func cachedSwift(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	name = strings.ToLower(name)
	path, ok := swift.UploadPath(name, ver)
	if !ok {
		return nil, fmt.Errorf("%w: a hosted repository cannot keep version %s of %s", ErrInvalid, ver, name)
	}
	rows, err := r.rows(ctx, coord.Coordinates{Ecosystem: config.FormatSwift, Name: name, Version: ver})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, r.notCached(name, ver)
	}
	got, err := r.artifact(ctx, path, path, rows...)
	if err != nil {
		return nil, err
	}
	v := &cachedVersion{name: name, version: ver}
	switch v.metadata, err = swift.ReadStored(ctx, r.s.blobs, got.row.Digest); {
	case errors.Is(err, swift.ErrArchive):
		return nil, fmt.Errorf("%w: %s %s as proxy repository %s cached it cannot be stored in a hosted repository: %s", ErrInvalid, name, ver, r.src.Config.Name, err.Error())
	case err != nil:
		return nil, fmt.Errorf("promote: %w", err)
	}
	v.add(got, got.file(path, swift.ZipContentType))
	return v, nil
}

// cachedConan reads a recipe revision, with those of its binaries that were
// pulled whole. The recipe has to be: a client asks for the sources it
// exports only when it builds.
func cachedConan(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	rows, err := r.rows(ctx, coord.Coordinates{Ecosystem: config.FormatConan, Name: name, Version: ver})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(rows, func(a, b meta.Artifact) int { return strings.Compare(a.Filename, b.Filename) })
	v := &cachedVersion{name: name, version: ver}
	var notServed error
	var all []meta.HostedFile
	got := map[string]served{}
	for _, row := range rows {
		path, ok := conan.CachedPath(name, ver, row.Filename)
		if !ok {
			continue
		}
		f, err := r.artifact(ctx, path, path, row)
		if errors.Is(err, errNotServed) {
			notServed = err
			continue
		}
		if err != nil {
			return nil, err
		}
		got[path] = f
		all = append(all, f.file(path, conan.ContentType(path)))
	}
	if len(all) == 0 {
		if notServed != nil {
			return nil, notServed
		}
		return nil, r.notCached(name, ver)
	}
	files := conan.WithoutPartial(all)
	switch v.metadata, err = conan.CheckStored(ctx, r.s.blobs, name, ver, files); {
	case errors.Is(err, conan.ErrContent):
		return nil, fmt.Errorf("%w: %s %s as proxy repository %s cached it cannot be stored in a hosted repository: %s; "+
			"a build of it through the proxy (conan install --build) fetches all of the recipe", ErrInvalid, name, ver, r.src.Config.Name, err.Error())
	case err != nil:
		return nil, fmt.Errorf("promote: %w", err)
	}
	for _, f := range files {
		v.add(got[f.Path], f)
	}
	return v, nil
}

// cachedNuGet reads a NuGet version: its .nupkg, with what a push reads of
// the .nuspec in it, and whether upstream has unlisted it.
func cachedNuGet(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	rows, err := r.rows(ctx, coord.Coordinates{Ecosystem: config.FormatNuGet, Name: name, Version: ver})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, r.notCached(name, ver)
	}
	path := nuget.HostedPackagePath(name, ver)
	got, err := r.artifact(ctx, path, path, rows...)
	if err != nil {
		return nil, err
	}
	md, err := nuget.ReadCached(ctx, r.s.blobs, got.row.Digest, got.row.Size, name, ver)
	if err != nil {
		return nil, fmt.Errorf("%w: %s as proxy repository %s cached it cannot be stored in a hosted repository: %s", ErrInvalid, path, r.src.Config.Name, err.Error())
	}
	doc, err := r.document(ctx, nuget.VersionPath(name, ver), nil, "the metadata of "+name+" "+ver)
	if err != nil {
		return nil, err
	}
	v := &cachedVersion{name: name, version: ver, metadata: md, deprecated: nuget.ListingMark(doc)}
	v.add(got, got.file(path, nuget.ContentType))
	return v, nil
}

// cachedRPM reads an rpm: the package file the cache holds for the
// name and [epoch:]version-release.arch, stored where an upload is.
func cachedRPM(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	c := coord.Coordinates{Ecosystem: config.FormatRPM, Name: name, Version: ver}
	rows, err := r.rows(ctx, c)
	if err != nil {
		return nil, err
	}
	v := &cachedVersion{name: name, version: ver}
	var notServed error
	for path, rows := range byPath(rows, func(filename string) (string, bool) {
		p, _, ok := rpm.CachedFilePath(filename)
		return p, ok
	}) {
		got, err := r.artifact(ctx, path, path, rows...)
		if errors.Is(err, errNotServed) {
			notServed = err
			continue
		}
		if err != nil {
			return nil, err
		}
		pkg, err := rpm.ReadCachedRPM(ctx, r.s.blobs, got.row.Digest)
		switch {
		case err != nil:
			return nil, fmt.Errorf("%w: %s as proxy repository %s cached it cannot be stored in a hosted repository: %s", ErrInvalid, path, r.src.Config.Name, err.Error())
		case pkg.Name != name || pkg.Version != ver:
			return nil, fmt.Errorf("%w: %s holds %s %s, not %s %s as its metadata lists it", ErrConflict, path, pkg.Name, pkg.Version, name, ver)
		}
		if err := v.addOnce(got, got.file(pkg.Path, rpm.ContentType)); err != nil {
			return nil, err
		}
		v.metadata = pkg.Metadata
	}
	switch {
	case len(v.files) > 0:
		return v, nil
	case notServed != nil:
		return nil, notServed
	}
	return nil, r.notCached(name, ver)
}

// cachedAPK reads an apk package, stored where an upload of it is.
func cachedAPK(ctx context.Context, r *cacheRead, name, ver string) (*cachedVersion, error) {
	rows, err := r.rows(ctx, coord.Coordinates{Ecosystem: config.FormatAPK, Name: name, Version: ver})
	if err != nil {
		return nil, err
	}
	v := &cachedVersion{name: name, version: ver}
	target, ok := apk.VersionPath(name, ver)
	if !ok {
		return nil, r.notCached(name, ver)
	}
	var notServed error
	for path, rows := range byPath(rows, apk.CachedPath) {
		got, err := r.artifact(ctx, path, path, rows...)
		if errors.Is(err, errNotServed) {
			notServed = err
			continue
		}
		if err != nil {
			return nil, err
		}
		pkg, err := apk.ReadStored(ctx, r.s.blobs, got.row.Digest, target)
		switch {
		case errors.Is(err, apk.ErrPackage):
			return nil, fmt.Errorf("%w: %s as proxy repository %s cached it cannot be stored in a hosted repository: %s", ErrInvalid, path, r.src.Config.Name, err.Error())
		case err != nil:
			return nil, fmt.Errorf("promote: %w", err)
		}
		// Two branches may have different builds of one version.
		if err := v.addOnce(got, got.file(target, apk.ContentType)); err != nil {
			return nil, err
		}
		v.metadata = pkg.Metadata
	}
	switch {
	case len(v.files) > 0:
		return v, nil
	case notServed != nil:
		return nil, notServed
	}
	return nil, r.notCached(name, ver)
}

// byPath groups rows by the path below the mount their file name gives
// (pathOf), in path order: one pool or package path may be cached with
// several contents, of which the proxy serves the one its upstream lists
// now.
func byPath(rows []meta.Artifact, pathOf func(filename string) (string, bool)) func(yield func(string, []meta.Artifact) bool) {
	groups := map[string][]meta.Artifact{}
	var paths []string
	for _, row := range rows {
		p, ok := pathOf(row.Filename)
		if !ok {
			continue
		}
		if _, seen := groups[p]; !seen {
			paths = append(paths, p)
		}
		groups[p] = append(groups[p], row)
	}
	slices.Sort(paths)
	return func(yield func(string, []meta.Artifact) bool) {
		for _, p := range paths {
			if !yield(p, groups[p]) {
				return
			}
		}
	}
}

// addOnce adds f, unless a file with the same bytes is at its path
// already (one package cached from two places of the upstream); other
// bytes at the path are an error: the target holds one file there.
func (v *cachedVersion) addOnce(s served, f meta.HostedFile) error {
	for _, have := range v.files {
		if have.File.Path != f.Path {
			continue
		}
		if have.File.Digest == f.Digest {
			return nil
		}
		return fmt.Errorf("%w: the cache holds two different files that a hosted repository stores as %s; it can take one", ErrConflict, f.Path)
	}
	v.add(s, f)
	return nil
}

// promoteCached is steps 4 to 6 of Promote for a version of a proxy's
// cache.
func (s *Service) promoteCached(ctx context.Context, c Caller, req Request, src, dst Repository, f format, name, ver string) (Result, error) {
	r := &cacheRead{s: s, c: c, src: src, dst: dst}
	cv, err := cacheReaders[dst.Config.Format](ctx, r, name, ver)
	if err != nil {
		return Result{}, err
	}
	v := meta.HostedVersion{Repo: req.To, Name: cv.name, Version: cv.version, Metadata: cv.metadata, Deprecated: cv.deprecated,
		CreatedAt: cv.published(), CreatedBy: c.Principal}
	cache := &meta.CachedSource{Version: v, Files: cv.files, DistTags: cv.tags}
	infos, err := s.infos().versionInfos(ctx, dst.Config, f, v, cache.HostedFiles())
	if err != nil {
		return Result{}, err
	}
	findings, reason, err := judge(ctx, dst, infos)
	if err != nil {
		return Result{}, err
	}
	return s.commit(ctx, c, req, dst, name, ver, findings, reason, meta.HostedPromotion{
		From: req.From, To: req.To, Name: name, Version: ver, Cache: cache, Forget: forget(infos), Claim: !f.noClaim,
	})
}
