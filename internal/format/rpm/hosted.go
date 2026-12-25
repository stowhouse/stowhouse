package rpm

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/policy"
)

var _ format.HostedFormat = Format{}

// NewHostedHandler implements format.HostedFormat.
func (Format) NewHostedHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewHosted(repo, deps)
}

// rpmContentType is the media type a stored .rpm is served with.
const rpmContentType = "application/x-rpm"

// PublicKeyFile is the path below a hosted repository's mount serving the
// armored public key repomd.xml is signed with, for clients' gpgkey.
const PublicKeyFile = "repodata/repomd.xml.key"

// packagesDir is the directory below a hosted repository holding its
// packages, as Packages/<first letter>/<file>.
const packagesDir = "Packages/"

// metadataListPage is the page size of the file listing a metadata build
// reads. A variable so that tests can shrink it.
var metadataListPage = 1000

// metadataBuildTimeout bounds a metadata build, which runs detached from
// the request that started it.
const metadataBuildTimeout = 2 * time.Minute

// HostedHandler serves one hosted rpm repository (ADR 0050), whose
// repodata/ stowhouse generates from the stored packages and signs.
//
// Under /repository/<name>/:
//
//   - PUT <any path>/<name>-<version>-<release>.<arch>.rpm uploads a
//     binary or source package (arch src or nosrc), whose header must
//     name the same name, version, release and architecture. It is stored at Packages/<l>/<file> (l
//     the name's first character, lower-cased) and answered 201 (200 when
//     it replaced a file under allow_redeploy).
//   - GET or HEAD Packages/<l>/<file>.rpm serves it; DELETE removes it
//     (204).
//   - GET or HEAD repodata/repomd.xml, its signature repomd.xml.asc and
//     the metadata files it lists serve the generated metadata, rebuilt
//     when the stored packages change.
//   - GET or HEAD repodata/repomd.xml.key serves the signing key's public
//     half.
//   - PUT repodata/updateinfo.xml, repodata/comps.xml or
//     repodata/modules.yaml uploads the repository's advisories,
//     package groups or module streams (uncompressed XML or YAML),
//     replacing the one before; GET or HEAD serves it back and DELETE
//     removes it. repomd.xml lists what is stored as updateinfo, group,
//     group_gz and modules.
type HostedHandler struct {
	repo    string
	mount   string
	deps    format.Deps
	hosted  *hosted.Repo
	log     *slog.Logger
	signers *pgp.Signers
	now     func() time.Time

	mu   sync.Mutex // serializes metadata builds and guards snap
	snap *snapshot
	// outage remembers a key management service that could not sign
	// (ADR 0155); mu guards it.
	outage format.SignOutage
}

// snapshot is a hosted repository's generated metadata for one set of
// stored packages.
type snapshot struct {
	// key identifies the set: SHA-256 over every package's path, digest
	// and creation time, in path order, and the revision marker.
	key [sha256.Size]byte
	// pkgs are the parsed headers by blob, which the next build reuses
	// for the packages it still has.
	pkgs map[blob.Digest]*rpmPackage
	// files are the served files by path below the repository; previous
	// are the metadata files of the snapshot before, still served to a
	// client that read the older repomd.xml just before the rebuild.
	files, previous map[string][]byte
}

// NewHosted returns the handler for repo, a hosted rpm repository that
// passed config validation. It reads the signing keys from the
// environment variables its settings name (format.Deps.Signers), so a
// missing or unusable key fails here, at startup. A key is never logged;
// its fingerprint is.
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatRPM || repo.RPM == nil {
		return nil, errors.New("rpm: repository " + repo.Name + " is not a hosted rpm repository with an rpm block")
	}
	signers, err := deps.Signers(repo)
	if err != nil {
		return nil, err
	}
	hr, err := hosted.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	h := &HostedHandler{
		repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, hosted: hr,
		log: deps.Logger, signers: signers, now: time.Now,
	}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

// ServeHTTP implements http.Handler.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, h.mount)
	if !ok || strings.Contains(strings.ToLower(r.URL.EscapedPath()), "%2f") || !validRelPath(rest) {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	switch r.Method {
	case http.MethodPut:
		if d, ok := uploadedDocOf(rest); ok {
			h.uploadDoc(w, r, d)
			return
		}
		h.upload(w, r, rest[strings.LastIndexByte(rest, '/')+1:])
		return
	case http.MethodGet, http.MethodHead, http.MethodDelete:
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	pkg, isPackage := packageOfPath(rest)
	doc, isDoc := uploadedDocOf(rest)
	if !isPackage {
		// Everything below repodata/ may be, or hold, a document an
		// uploader wrote: a browser must not run it on this origin
		// (as hosted generic files, ADR 0019).
		format.Sandbox(w.Header())
	}
	switch {
	case r.Method == http.MethodDelete && isDoc:
		h.hosted.DeleteFile(w, r, rest, coords(rest, ""))
	case isDoc:
		// The upload itself, for whoever may read the repository's
		// metadata; dnf reads the copies repomd.xml lists.
		h.hosted.ServeFile(w, r, rest, doc.mime, coord.Coordinates{Ecosystem: ecosystem})
	case r.Method == http.MethodDelete && isPackage:
		h.hosted.DeleteFile(w, r, rest, coords(pkg, ""))
	case r.Method == http.MethodDelete:
		format.WriteTextError(w, http.StatusNotFound, "not found: only "+packagesDir+" packages, "+UpdateinfoFile+", "+CompsFile+" and "+ModulesFile+" can be deleted")
	case isPackage:
		h.hosted.ServeFile(w, r, rest, rpmContentType, coords(pkg, ""))
	case rest == PublicKeyFile:
		if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
			h.hosted.Fail(w, r, coord.Coordinates{}, err)
			return
		}
		hosted.WriteGenerated(w, r, "application/pgp-keys", h.signers.PublicKeyBlocks(h.now()))
	case strings.HasPrefix(rest, "repodata/"):
		h.serveMetadata(w, r, rest)
	default:
		format.WriteTextError(w, http.StatusNotFound, "not found: this repository serves repodata/ and "+packagesDir)
	}
}

// coords are a package's coordinates, without a version when version is
// "".
func coords(name, version string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: version}
}

// parseRPMFileName splits a binary package's file name,
// <name>-<version>-<release>.<arch>.rpm; the name may hold '-', the
// version and release may not. A source package's arch is src or nosrc.
func parseRPMFileName(file string) (name, ver, rel, arch string, ok bool) {
	base, ok := strings.CutSuffix(file, ".rpm")
	if !ok || !validRelPath(file) || strings.Contains(file, "/") {
		return "", "", "", "", false
	}
	i := strings.LastIndexByte(base, '.')
	if i < 0 {
		return "", "", "", "", false
	}
	base, arch = base[:i], base[i+1:]
	j := strings.LastIndexByte(base, '-')
	if j < 0 {
		return "", "", "", "", false
	}
	base, rel = base[:j], base[j+1:]
	k := strings.LastIndexByte(base, '-')
	if k < 0 {
		return "", "", "", "", false
	}
	name, ver = base[:k], base[k+1:]
	if name == "" || ver == "" || rel == "" || arch == "" {
		return "", "", "", "", false
	}
	return name, ver, rel, arch, true
}

// packagePath is where a package file is stored and served.
func packagePath(name, file string) string {
	return packagesDir + strings.ToLower(name[:1]) + "/" + file
}

// packageOfPath returns the package name of path when it is a package
// path, Packages/<l>/<file>.rpm.
func packageOfPath(path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, packagesDir)
	if !ok {
		return "", false
	}
	_, file, ok := strings.Cut(rest, "/")
	if !ok {
		return "", false
	}
	name, _, _, _, ok := parseRPMFileName(file)
	if !ok || path != packagePath(name, file) {
		return "", false
	}
	return name, true
}

// HostedFilePath reports whether path, below the repository root, is
// where a hosted repository keeps a file of version of name. A package
// ("[<epoch>:]<version>-<release>.<arch>" of name) has one file, at
// packagePath, named for exactly that package: the handler authorizes a
// file under Packages/ as the package its file name names and the
// metadata lists every such file. An uploaded document (updateinfo,
// comps; config.IsRPMMetadataVersion) has one file, at the path that is
// its name. Bundle import and replication check a record's files with
// it.
func HostedFilePath(name, version, path string) bool {
	if config.IsRPMMetadataVersion(config.FormatRPM, name, version) {
		return path == name
	}
	if n, ok := packageOfPath(path); !ok || n != name {
		return false
	}
	_, ver, rel, arch, _ := parseRPMFileName(path[strings.LastIndexByte(path, '/')+1:])
	if _, rest, ok := strings.Cut(version, ":"); ok {
		version = rest
	}
	return version == ver+"-"+rel+"."+arch
}

// upload answers a PUT of an .rpm named file.
func (h *HostedHandler) upload(w http.ResponseWriter, r *http.Request, file string) {
	ctx := r.Context()
	name, ver, rel, arch, ok := parseRPMFileName(file)
	if !ok {
		format.WriteTextError(w, http.StatusBadRequest, "upload an .rpm as <name>-<version>-<release>.<arch>.rpm, got "+strconv.Quote(file))
		return
	}
	c := coords(name, "")
	fail := func(err error) { h.hosted.FailUpload(w, r, c, err) }
	if err := h.hosted.Authorize(r, auth.ActionWrite, name); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckSize(r); err != nil {
		fail(err)
		return
	}
	if !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuota(ctx, r.ContentLength); err != nil {
			fail(err)
			return
		}
	}
	path := packagePath(name, file)
	if err := h.hosted.CheckAbsent(ctx, path); err != nil {
		fail(err)
		return
	}
	stored, err := h.hosted.Upload(ctx, r.Body, hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	p, err := h.header(ctx, stored.Digest)
	if errors.Is(err, errRPM) {
		err = hosted.Invalid("%v", err)
	}
	if err != nil {
		fail(err)
		return
	}
	if p.name != name || p.ver != ver || p.rel != rel || p.arch != arch {
		fail(hosted.Invalid("the file name %s does not match the package's header (%s-%s-%s.%s.rpm)", file, p.name, p.ver, p.rel, p.arch))
		return
	}
	e := entry{name: p.name, epoch: p.epoch, ver: p.ver, rel: p.rel, arch: p.arch, href: path, digest: stored.Digest, size: stored.Size}
	// The file name's checks make these coordinates valid; the proxy's
	// own rule (one spelling per EVR) is checked all the same.
	if !e.valid() {
		fail(hosted.Invalid("the package's name, version, release or architecture cannot be served as coordinates"))
		return
	}
	c = e.coords()
	info := policy.VersionInfo{Coordinates: c, ArtifactDigest: stored.Digest.String(), ArtifactName: file}
	if p.license != "" {
		info.Licences = []string{p.license}
	}
	check, err := h.hosted.CheckPublish(ctx, info)
	if err != nil {
		fail(err)
		return
	}
	// A redeploy may move the file to a version with another epoch (one
	// file name); the version it leaves is removed once empty.
	var prev meta.HostedFile
	if h.hosted.Redeploy() {
		if prev, err = h.deps.Hosted.GetHostedFile(ctx, h.repo, path); err != nil && !errors.Is(err, meta.ErrNotFound) {
			fail(err)
			return
		}
	}
	md, _ := json.Marshal(map[string]string{"summary": p.summary, "license": p.license, "sourcerpm": p.srcRPM})
	replaced, err := h.hosted.Publish(ctx, r, c, meta.HostedPublish{
		Name:    name,
		Version: &meta.HostedVersion{Version: c.Version, Metadata: md},
		Claim:   true,
		Files:   []meta.HostedFile{stored.File(path, rpmContentType)},
	}, check)
	if err != nil {
		fail(err)
		return
	}
	if replaced && prev.Version != "" && prev.Version != c.Version {
		h.hosted.DropEmptyVersion(r, coords(name, prev.Version))
	}
	h.hosted.Index(ctx, format.Description{Name: name, Version: c.Version, Description: p.summary})
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		w.Header().Set("Location", h.mount+path)
	}
	b, _ := json.Marshal(map[string]string{"path": path, "name": name, "version": c.Version, "sha256": stored.Digest.Hex()})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// StoredLicences returns the licence in a hosted version's stored
// metadata (meta.HostedVersion.Metadata: the header's License tag, which
// upload records), or nil: what its upload was judged by, and so what its
// promotion (internal/promote) is judged by.
func StoredLicences(metadata []byte) []string {
	var md struct {
		License string `json:"license"`
	}
	if json.Unmarshal(metadata, &md) != nil || md.License == "" {
		return nil
	}
	return []string{md.License}
}

// header reads the headers of the stored blob d.
func (h *HostedHandler) header(ctx context.Context, d blob.Digest) (*rpmPackage, error) {
	rc, _, err := h.deps.Blobs.Get(ctx, d)
	if err != nil {
		return nil, fmt.Errorf("rpm: reading %s: %w", d, err)
	}
	defer rc.Close()
	return readRPM(rc)
}

// serveMetadata serves path, a file below repodata/.
func (h *HostedHandler) serveMetadata(w http.ResponseWriter, r *http.Request, path string) {
	if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
		h.hosted.Fail(w, r, coord.Coordinates{}, err)
		return
	}
	// A build serves every request waiting on it: one client going away
	// must not cancel it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), metadataBuildTimeout)
	defer cancel()
	s, err := h.metadata(ctx)
	if err != nil {
		h.hosted.Fail(w, r, coord.Coordinates{}, err)
		return
	}
	b, ok := s.files[path]
	if !ok {
		b, ok = s.previous[path]
	}
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found: "+path)
		return
	}
	ct := "application/gzip"
	switch {
	case path == signatureFile:
		ct = "application/pgp-signature"
	case strings.HasSuffix(path, ".xml"):
		ct = "application/xml"
	}
	hosted.WriteGenerated(w, r, ct, b)
}

// metadata returns the snapshot of the packages stored now, building it
// when they changed since the last one. Builds are serialized:
// concurrent requests after a publish wait for one build.
func (h *HostedHandler) metadata(ctx context.Context) (*snapshot, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var files []meta.HostedFile
	after := ""
	for {
		page, err := h.deps.Hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.repo, Prefix: packagesDir, After: after, Limit: metadataListPage})
		if err != nil {
			return nil, fmt.Errorf("rpm: listing packages: %w", err)
		}
		for _, f := range page {
			if _, ok := packageOfPath(f.Path); ok {
				files = append(files, f)
			}
		}
		if len(page) < metadataListPage {
			break
		}
		after = page[len(page)-1].Path
	}
	docs, err := h.storedDocs(ctx)
	if err != nil {
		return nil, err
	}
	// Read after the files: the marker is at least as late as any change
	// they show.
	changed, err := h.hosted.Revision(ctx)
	if err != nil {
		return nil, err
	}
	kh := sha256.New()
	for _, f := range docs {
		fmt.Fprintf(kh, "%s\x00%s\x00%d\x00", f.Path, f.Digest, f.CreatedAt.Unix())
	}
	fmt.Fprint(kh, "packages\x00")
	for _, f := range files {
		fmt.Fprintf(kh, "%s\x00%s\x00%d\x00", f.Path, f.Digest, f.CreatedAt.Unix())
	}
	fmt.Fprintf(kh, "changed\x00%d", changed.Unix())
	var key [sha256.Size]byte
	kh.Sum(key[:0])
	if h.snap != nil && h.snap.key == key {
		h.outage.Signed(ctx, h.deps, h.repo)
		return h.snap, nil
	}
	if h.snap != nil && h.outage.Hold(h.now()) {
		return h.snap, nil
	}
	s, err := h.build(ctx, key, files, docs, changed)
	if err != nil {
		// A key management service that is down leaves the metadata
		// signed last, never unsigned metadata (ADR 0155).
		if h.outage.Failed(ctx, h.deps, h.repo, err, h.snap != nil, h.now()) {
			return h.snap, nil
		}
		return nil, err
	}
	h.outage.Signed(ctx, h.deps, h.repo)
	h.snap = s
	return s, nil
}

// build generates the metadata of files and signs repomd.xml. Its
// revision and timestamps are changed, the repository's revision marker
// (hosted.Repo.Revision), in Unix seconds, so that they never go back:
// dnf, and stowhouse's own rpm proxy (ADR 0047), refuse an older
// repomd.xml as a replay. The marker is never earlier than a file; the
// newest file's creation (a package's or an uploaded document's, docs)
// is still counted, for a store that kept no marker. Everything but the
// signature is a function of files, docs and changed alone, so every
// replica serves the same bytes. A stored file
// that is not a usable rpm is left out and logged, and so is a stored
// document over the size a build reads (one written before imports
// checked documents, CheckStoredDocument); any other failure to read a
// header or a document (a blob store error) fails the build, so that no
// snapshot missing a package is cached. The snapshot keeps each package
// without its full file list; filelists metadata rereads the headers of
// the packages not parsed by this build.
func (h *HostedHandler) build(ctx context.Context, key [sha256.Size]byte, files, docs []meta.HostedFile, changed time.Time) (*snapshot, error) {
	s := &snapshot{key: key, pkgs: make(map[blob.Digest]*rpmPackage, len(files)), files: map[string][]byte{}}
	var prev map[blob.Digest]*rpmPackage
	if h.snap != nil {
		prev, s.previous = h.snap.pkgs, h.snap.files
	}
	entries := make([]hostedEntry, 0, len(files))
	date := changed
	for _, f := range files {
		if f.CreatedAt.After(date) {
			date = f.CreatedAt
		}
		p, ok := prev[f.Digest]
		if !ok {
			var err error
			p, err = h.header(ctx, f.Digest)
			switch {
			case errors.Is(err, errRPM):
				h.log.ErrorContext(ctx, "rpm: invalid package left out of the metadata", "repo", h.repo, "path", f.Path, "err", err)
				continue
			case err != nil:
				return nil, fmt.Errorf("rpm: indexing %s: %w", f.Path, err)
			}
		}
		if p.files != nil {
			s.pkgs[f.Digest] = p.cached()
		} else {
			s.pkgs[f.Digest] = p
		}
		entries = append(entries, hostedEntry{file: f, pkg: p})
	}
	var extras []extraDoc
	for _, f := range docs {
		if f.CreatedAt.After(date) {
			date = f.CreatedAt
		}
		d, _ := uploadedDocOf(f.Path)
		raw, err := readStoredDoc(ctx, h.deps.Blobs, f.Path, f.Digest)
		switch {
		case errors.Is(err, ErrDocument):
			// Stored before imports checked documents: left out like an
			// invalid package, so the packages stay served.
			h.log.ErrorContext(ctx, "rpm: metadata document left out of the metadata", "repo", h.repo, "path", f.Path, "err", err)
			continue
		case err != nil:
			return nil, err
		}
		extras = append(extras, extraDoc{doc: d, raw: raw})
	}
	revision := max(date.Unix(), 0)
	g, err := generate(entries, revision, extras, func(e hostedEntry) ([]rpmFile, error) {
		if e.pkg.files != nil {
			return e.pkg.files, nil
		}
		p, err := h.header(ctx, e.file.Digest)
		if err != nil {
			return nil, fmt.Errorf("rpm: rereading the file list of %s: %w", e.file.Path, err)
		}
		return p.files, nil
	})
	if err != nil {
		return nil, err
	}
	sig, err := h.signers.DetachSignEach(g.repomd, h.now())
	if err != nil {
		return nil, fmt.Errorf("rpm: signing repomd.xml: %w", err)
	}
	s.files = g.files
	s.files[repomdFile], s.files[signatureFile] = g.repomd, sig
	return s, nil
}
