package maven

// Hosted Maven repositories (ADR 0049) store what `mvn deploy` and
// Gradle's maven-publish upload, and serve it in the same layout as a
// proxy. Under /repository/<name>/:
//
//   - PUT <g>/<a>/<v>/<file>: stores a file of version v (the POM, jars,
//     signatures, Gradle module metadata): 201 when new, 200 when it
//     replaced a file, 409 when a release file exists and the repository
//     does not redeploy (hosted.deployment), 405 in a read_only
//     repository, 413 over hosted.max_upload_bytes, 403 when a publish
//     rule or the quota refuses it. Each file is added to its version, so
//     a deploy's several requests make one version. 400 for a version
//     maven.version_policy keeps out (ADR 0078), whose files and metadata
//     are 404 when read. Files of a SNAPSHOT
//     version are always replaceable, whatever the deployment policy:
//     timestamped builds rarely collide, and a non-unique SNAPSHOT file
//     is meant to be overwritten.
//   - PUT of a file's checksum (.sha1, .md5, .sha256, .sha512): checked
//     against the stored file, which the client uploads first, and
//     discarded (201): 400 when it does not match or is not a checksum,
//     409 when the file is not stored. Checksums are computed from the
//     stored bytes when served, never stored.
//   - PUT of maven-metadata.xml (an artifact's, a SNAPSHOT version's or a
//     plugin group's) or its checksums: read and discarded (201). The
//     metadata is generated from what is stored, so a client's view of it
//     never overrides the server's, and concurrent deploys cannot lose
//     each other's versions.
//   - GET or HEAD <g>/<a>/maven-metadata.xml: the stored versions in
//     Maven's order, with policy applied as a proxy applies it (refused
//     versions left out, 403 when every one is refused); <latest> the
//     newest, <release> the newest that is not a SNAPSHOT, <lastUpdated>
//     when the artifact's newest file was stored.
//   - GET or HEAD <group path>/maven-metadata.xml: the plugins stored
//     under the groupId (plugin.go), each with the goal prefix and name
//     of its newest version's jar. The path is also that of an artifact's
//     metadata (the groupId's last part read as an artifactId); one
//     document carries both when both are stored.
//   - GET or HEAD <g>/<a>/<v>-SNAPSHOT/maven-metadata.xml: the SNAPSHOT
//     version's timestamped builds (snapshotMetadata).
//   - GET or HEAD of a file, or of one of its checksums, judged by policy
//     with the version's first deploy as its publish time.
//   - DELETE <g>/<a>/<v>/<file>: removes the file (delete scope); the
//     version goes with its last file.
//
// The package name, used for authorization paths, claims (ADR 0019), the
// group's exclusive patterns and audit coordinates, is
// "<groupId>:<artifactId>", as in a policy coordinate: a token scoped to
// "com.acme:*" may deploy every artifact of groupId com.acme, and the group
// patterns "com.acme:*" and "com.acme.*" keep every artifact of com.acme
// and its subgroups off the group's proxies. A pattern's '*' does not stop
// at a dot: "com.acme*" would also match com.acmecorp's artifacts.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
)

// Listing bounds: the files read per store query, and the most one
// document reads. Variables so that tests can shrink them.
var (
	listPage    = 1000
	maxListScan = 100_000
)

// HostedHandler serves one hosted Maven repository. It is safe for
// concurrent use.
type HostedHandler struct {
	repo   string
	mount  string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger
	// versions is the effective maven.version_policy.
	versions versionPolicy
	// descriptors and pluginGroups serve the plugin-group documents
	// (plugin.go).
	descriptors  descriptorCache
	poms         pomCache
	pluginGroups pluginGroupCache
}

// NewHosted returns the handler for repo, a hosted maven repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatMaven {
		return nil, errors.New("maven: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatMaven)
	}
	hr, err := hosted.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	log := deps.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &HostedHandler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, hosted: hr, log: log,
		versions: versionPolicy(repo.MavenVersionPolicy())}, nil
}

// packageName is the hosted package name of rt's artifact.
func packageName(rt route) string { return rt.group + ":" + rt.artifact }

// ServeHTTP routes requests below the mount path.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), strings.TrimSuffix(h.mount, "/"))
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	rt, err := parseRoute(rest)
	if err != nil {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		switch rt.kind {
		case routeMetadata:
			h.serveMetadata(w, r, rt)
		case routeSnapshotMetadata:
			h.serveSnapshotMetadata(w, r, rt)
		case routeFile:
			h.serveFile(w, r, rt)
		}
	case http.MethodPut:
		switch {
		case rt.kind != routeFile:
			h.discardMetadata(w, r, rt)
		case rt.checksum != "":
			h.putChecksum(w, r, rt)
		default:
			h.put(w, r, rt)
		}
	case http.MethodDelete:
		if rt.kind != routeFile || rt.checksum != "" {
			w.Header().Set("Allow", "GET, HEAD, PUT")
			format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed: only a stored file can be deleted")
			return
		}
		h.delete(w, r, rt)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// put stores a file of a version.
func (h *HostedHandler) put(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	name := packageName(rt)
	c := coords(rt.group, rt.artifact, rt.version)
	fail := func(err error) { h.hosted.FailUpload(w, r, c, err) }
	if err := h.hosted.Authorize(r, auth.ActionWrite, name); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	if err := h.checkVersion(rt); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckSize(r); err != nil {
		fail(err)
		return
	}
	p := rt.filePath(rt.file)
	snapshot := isSnapshot(rt.version)
	// A file that may replace another may free its bytes, so only the
	// publish's transaction can judge the quota.
	if !snapshot && !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuotaIn(ctx, meta.HostedNamespace(name), r.ContentLength); err != nil {
			fail(err)
			return
		}
		if err := h.hosted.CheckAbsent(ctx, p); err != nil {
			fail(err)
			return
		}
	}
	stored, err := h.hosted.Upload(ctx, r.Body, hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	f := stored.File(p, contentType(rt.file))
	checkCtx, err := h.withSignedFile(ctx, c, f)
	if err != nil {
		fail(err)
		return
	}
	info := h.hostedPOMs(f).describe(policy.VersionInfo{Coordinates: c, ArtifactDigest: f.Digest.String(), ArtifactName: rt.file}, rt)
	check, err := h.hosted.CheckPublish(checkCtx, info)
	if err != nil {
		fail(err)
		return
	}
	pub := meta.HostedPublish{
		Name:         name,
		Version:      &meta.HostedVersion{Version: rt.version},
		AddToVersion: true,
		Files:        []meta.HostedFile{f},
		Claim:        true,
		Redeploy:     snapshot,
	}
	if info.IsLicenceDocument {
		// The version's other files may have been judged without it.
		pub.ForgetAdded = true
	}
	if snapshot || h.hosted.Redeploy() || (provenance.IsSignatureFile(rt.file) && h.deps.Policy.NeedsContent(config.FormatMaven)) {
		// A new signature is new evidence about the file it signs.
		pub.Forget = []coord.Coordinates{c}
	}
	replaced, err := h.hosted.Publish(ctx, r, c, pub, check)
	if err != nil {
		fail(err)
		return
	}
	h.hosted.Index(ctx, format.Description{Name: name, Version: rt.version})
	h.pluginGroups.drop(rt.group)
	if replaced {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.Header().Set("Location", h.mount+p)
	w.WriteHeader(http.StatusCreated)
}

// checkVersion refuses (400) a write of a version that
// maven.version_policy keeps out of the repository.
func (h *HostedHandler) checkVersion(rt route) error {
	if h.versions.servesRoute(rt) {
		return nil
	}
	return hosted.Invalid("%s: repository %s takes %s versions only (maven.version_policy); deploy it to another repository",
		rt.version, h.repo, h.versions)
}

// notServed answers a read of a version that maven.version_policy leaves
// out as one that is not stored, so that a group asks its next member.
func (h *HostedHandler) notServed(w http.ResponseWriter, rt route) {
	format.WriteTextError(w, http.StatusNotFound, fmt.Sprintf("not found: %s:%s (the repository serves %s versions only)", packageName(rt), rt.version, h.versions))
}

// putChecksum checks a client's checksum of a stored file and discards
// it.
func (h *HostedHandler) putChecksum(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	c := coords(rt.group, rt.artifact, rt.version)
	if err := h.writable(r, rt); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxChecksumBytes+1))
	if err != nil {
		h.hosted.Fail(w, r, c, hosted.Invalid("reading the checksum: %v", err))
		return
	}
	want, ok := parseChecksum(body, newHash(rt.checksum).Size())
	if len(body) > maxChecksumBytes || !ok {
		h.hosted.Fail(w, r, c, hosted.Invalid("%s.%s is not a %s checksum", rt.file, rt.checksum, rt.checksum))
		return
	}
	p := rt.filePath(rt.file)
	f, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, p)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		h.hosted.Fail(w, r, c, &hosted.Error{Status: http.StatusConflict, Result: hosted.ResultConflict,
			Msg: fmt.Sprintf("%s is not stored: upload the file before its checksum", rt.file)})
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	got, err := h.fileChecksum(ctx, f, rt.checksum)
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if !bytes.Equal(got, want) {
		h.hosted.Fail(w, r, c, hosted.Invalid("%s.%s does not match the stored %s", rt.file, rt.checksum, rt.file))
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// discardMetadata accepts and discards a client's maven-metadata.xml or
// its checksum: the server generates its own.
func (h *HostedHandler) discardMetadata(w http.ResponseWriter, r *http.Request, rt route) {
	c := coords(rt.group, rt.artifact, rt.version)
	if err := h.writable(r, rt); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	n, err := io.Copy(io.Discard, io.LimitReader(r.Body, maxMetadataBytes+1))
	switch {
	case err != nil:
		h.hosted.Fail(w, r, c, hosted.Invalid("reading the metadata: %v", err))
		return
	case n > maxMetadataBytes:
		h.hosted.Fail(w, r, c, &hosted.Error{Status: http.StatusRequestEntityTooLarge, Result: hosted.ResultTooLarge,
			Msg: fmt.Sprintf("maven-metadata.xml is larger than %d bytes", maxMetadataBytes)})
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// writable authorizes a write of rt's artifact in a repository that takes
// writes. The metadata mvn deploy uploads for a plugin's groupId has the
// path of an artifact's (pluginGroupOf), which a token scoped to the
// groupId's artifacts may not write: it is accepted, to be discarded like
// any, from a principal that may write a plugin stored under that groupId,
// as the one that has just deployed it may.
func (h *HostedHandler) writable(r *http.Request, rt route) error {
	if err := h.hosted.Authorize(r, auth.ActionWrite, packageName(rt)); err != nil {
		var de *auth.DeniedError
		group, ok := pluginGroupOf(rt)
		if !ok || errors.As(err, &de) && de.Status() == http.StatusUnauthorized || !h.writesPluginOf(r, group) {
			return err
		}
	}
	if err := h.hosted.CheckWrite(); err != nil {
		return err
	}
	return h.checkVersion(rt)
}

// writesPluginOf reports whether the principal may write one of the
// plugins stored under groupId group. A failure to list them is "no": the
// refusal it would have lifted stands.
func (h *HostedHandler) writesPluginOf(r *http.Request, group string) bool {
	plugins, err := h.groupPlugins(r.Context(), group)
	if err != nil {
		h.log.WarnContext(r.Context(), "maven: listing the plugins of a groupId", "repo", h.repo, "group", group, "err", err)
		return false
	}
	for _, p := range plugins {
		if h.hosted.Authorize(r, auth.ActionWrite, group+":"+p.artifactID) == nil {
			return true
		}
	}
	return false
}

// fileChecksum returns f's digest in algo: stored for SHA-256, SHA-1 and
// SHA-512, computed from the stored bytes otherwise (MD5, or a file
// stored without its SHA-512).
func (h *HostedHandler) fileChecksum(ctx context.Context, f meta.HostedFile, algo string) ([]byte, error) {
	switch {
	case algo == "sha256":
		return f.Digest[:], nil
	case algo == "sha1" && len(f.SHA1) > 0:
		return f.SHA1, nil
	case algo == "sha512" && len(f.SHA512) > 0:
		return f.SHA512, nil
	}
	body, _, err := h.deps.Blobs.Get(ctx, f.Digest)
	if err != nil {
		return nil, fmt.Errorf("maven: reading the content of %s: %w", f.Path, err)
	}
	defer body.Close()
	hh := newHash(algo)
	if _, err := io.Copy(hh, body); err != nil {
		return nil, fmt.Errorf("maven: reading the content of %s: %w", f.Path, err)
	}
	return hh.Sum(nil), nil
}

// contentType is the Content-Type a file is stored and served with.
func contentType(file string) string {
	if ct, ok := contentTypes[path.Ext(file)]; ok {
		return ct
	}
	return "application/octet-stream"
}

// listFiles returns the files f selects, in path order, at most
// maxListScan of them.
func (h *HostedHandler) listFiles(ctx context.Context, f meta.HostedFileFilter) ([]meta.HostedFile, error) {
	f.Repo, f.Limit = h.repo, listPage
	var files []meta.HostedFile
	for len(files) < maxListScan {
		page, err := h.deps.Hosted.ListHostedFiles(ctx, f)
		if err != nil {
			return nil, err
		}
		files = append(files, page...)
		if len(page) < listPage {
			break
		}
		f.After = page[len(page)-1].Path
	}
	return files, nil
}

// serveMetadata answers <g>/<a>/maven-metadata.xml, or one of its
// checksums, generated from what is stored. The path names two things
// (pluginGroupOf): the version list of artifact a of group g, with policy
// applied, and the plugins of the groupId "g.a". The document carries
// whichever is stored, both in one when both are, as a Maven repository's
// file at that path would. A principal that may not read the artifact
// still gets the plugins it may read.
func (h *HostedHandler) serveMetadata(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	name := packageName(rt)
	c := coords(rt.group, rt.artifact, "")
	denied := h.hosted.Authorize(r, auth.ActionRead, name)
	var stored []meta.HostedVersion
	if denied == nil {
		var err error
		if stored, err = h.deps.Hosted.ListHostedVersions(ctx, h.repo, name); err != nil {
			h.hosted.Fail(w, r, c, err)
			return
		}
		stored = h.served(stored)
	}
	plugins, err := h.readablePlugins(r, rt, denied)
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if len(stored) == 0 {
		h.servePluginGroup(w, r, rt, plugins, denied)
		return
	}
	files, err := h.listFiles(ctx, meta.HostedFileFilter{Name: name})
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	published := make(map[string]time.Time, len(stored))
	versions := make([]string, 0, len(stored))
	for _, v := range stored {
		published[v.Version] = v.CreatedAt
		versions = append(versions, v.Version)
	}
	sortVersions(versions)
	provider := policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, Published: published[c.Version]}, nil
	})
	v, err := evaluateVersions(ctx, h.deps, r, h.repo, h.log, rt, versions, provider)
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if len(v.refused) == len(versions) {
		format.WriteTextError(w, http.StatusForbidden, allRefusedMessage(name, versions, v.refused))
		return
	}
	m := &metadata{groupID: rt.group, artifactID: rt.artifact, hasVersioning: true, plugins: plugins}
	refused := make([]string, 0, len(v.refused))
	for _, ver := range versions {
		if _, ok := v.refused[ver]; ok {
			refused = append(refused, ver)
			continue
		}
		m.versions = append(m.versions, ver)
	}
	m.latest, m.release = latestRelease(m.versions)
	for _, f := range files {
		if stamp := f.CreatedAt.UTC().Format(lastUpdatedLayout); h.versions.serves(f.Version) && stamp > m.lastUpdated {
			m.lastUpdated = stamp
		}
	}
	if format.GroupRead(r, h.repo) {
		format.SetList(w.Header(), format.HeaderRefusedVersions, refused)
	}
	writeMetadata(w, r, rt.checksum, m.render(), len(v.would))
}

// served returns the versions of stored that maven.version_policy serves.
// Others can be stored: from before the policy was set, or by a bundle
// import or replication.
func (h *HostedHandler) served(stored []meta.HostedVersion) []meta.HostedVersion {
	return slices.DeleteFunc(stored, func(v meta.HostedVersion) bool { return !h.versions.serves(v.Version) })
}

// readablePlugins returns the plugins of the groupId rt's path names that
// the principal may read, each by its own package name. denied is the
// refusal of a read of rt's artifact, if any. None are returned for a
// request without credentials (the 401 is the answer) or a group's probe,
// which asks about the artifact alone: a plugin group must not make the
// artifact of the same path an internal name.
func (h *HostedHandler) readablePlugins(r *http.Request, rt route, denied error) ([]plugin, error) {
	group, ok := pluginGroupOf(rt)
	var de *auth.DeniedError
	if !ok || format.GroupProbe(r, h.repo) || errors.As(denied, &de) && de.Status() == http.StatusUnauthorized {
		return nil, nil
	}
	all, err := h.groupPlugins(r.Context(), group)
	if err != nil {
		return nil, err
	}
	var out []plugin
	for _, p := range all {
		if h.hosted.CanRead(r, group+":"+p.artifactID) {
			out = append(out, p)
		}
	}
	return out, nil
}

// servePluginGroup answers <g>/<a>/maven-metadata.xml when artifact a of
// group g has no version the principal may read: the plugin-group document
// of "g.a" when it lists a plugin, without groupId and artifactId, as
// Maven writes one; else the refusal denied, or 404. To a group's read
// the document is marked format.HeaderMavenPluginGroup, unless the
// artifact's name is claimed, so that the group still asks its proxies;
// and a refusal is a 404, since the group asked for the plugins of a path
// it had refused as an artifact's itself.
func (h *HostedHandler) servePluginGroup(w http.ResponseWriter, r *http.Request, rt route, plugins []plugin, denied error) {
	name := packageName(rt)
	c := coords(rt.group, rt.artifact, "")
	groupRead := format.GroupRead(r, h.repo)
	switch {
	case len(plugins) > 0:
	case denied != nil && !groupRead:
		h.hosted.Fail(w, r, c, denied)
		return
	case denied != nil:
		format.WriteTextError(w, http.StatusNotFound, "not found: "+name)
		return
	default:
		h.hosted.PackageNotFound(w, r, c, name)
		return
	}
	if groupRead {
		_, err := h.deps.Hosted.GetHostedClaim(r.Context(), h.repo, name)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			w.Header().Set(format.HeaderMavenPluginGroup, "1")
		case err != nil:
			h.hosted.Fail(w, r, c, fmt.Errorf("maven: claim of %q: %w", name, err))
			return
		}
	}
	writeMetadata(w, r, rt.checksum, (&metadata{plugins: plugins}).render(), 0)
}

// serveSnapshotMetadata answers a SNAPSHOT version's own
// maven-metadata.xml, or one of its checksums.
func (h *HostedHandler) serveSnapshotMetadata(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	name := packageName(rt)
	c := coords(rt.group, rt.artifact, rt.version)
	if err := h.hosted.Authorize(r, auth.ActionRead, name); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if !h.versions.servesRoute(rt) {
		h.notServed(w, rt)
		return
	}
	ver, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, name, rt.version)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+name+":"+rt.version)
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	res, ok := h.judged(w, r, c, ver.CreatedAt, nil)
	if !ok {
		return
	}
	files, err := h.listFiles(ctx, meta.HostedFileFilter{Prefix: rt.dir() + "/" + rt.version + "/"})
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	would := 0
	if format.DryRunWouldRefuse(res) {
		would = 1
	}
	writeMetadata(w, r, rt.checksum, snapshotMetadata(rt, files).render(), would)
}

// judged judges version c, first deployed at published (and file f, when
// not nil: its digest and name are what provenance rules bind to). It
// answers the request itself and returns false when the evaluation fails
// or refuses (403, audited).
func (h *HostedHandler) judged(w http.ResponseWriter, r *http.Request, c coord.Coordinates, published time.Time, f *meta.HostedFile) (policy.Result, bool) {
	ctx := r.Context()
	info := policy.VersionInfo{Coordinates: c, Published: published}
	content := h.deps.Policy.NeedsContent(config.FormatMaven)
	switch {
	case f != nil:
		info.ArtifactDigest, info.ArtifactName = f.Digest.String(), f.Path[strings.LastIndexByte(f.Path, '/')+1:]
		info = h.hostedPOMs().Describe(info, f.Path)
		if content {
			ctx = h.withSignature(ctx, c, *f)
		}
	default:
		// Only through a SNAPSHOT version's metadata is its POM found, so
		// a licence rule leaves both to its other files. Those are judged
		// when read, by a rule that reads their content too.
		info.IsLicenceDocument, info.ContentPending = true, content
	}
	res, err := h.deps.Policy.Evaluate(ctx, c, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		return info, nil
	}))
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return res, false
	}
	if res.Refused() {
		if err := h.deps.Audit.Decision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res); err != nil {
			h.log.ErrorContext(ctx, "maven: audit decision", "repo", h.repo, "coords", c.String(), "err", err)
		}
		format.WriteTextError(w, http.StatusForbidden, refusedMessage(c, res))
		return res, false
	}
	return res, true
}

// withSignature returns ctx with where to find the OpenPGP signature stored
// beside f, a file of version c, for a rule that checks it.
func (h *HostedHandler) withSignature(ctx context.Context, c coord.Coordinates, f meta.HostedFile) context.Context {
	return provenance.WithPGPSignature(ctx, c, f.Digest.String(), func(ctx context.Context) (provenance.PGPSignature, error) {
		sig := provenance.PGPSignature{Subject: f.Digest.String(), Hosted: true}
		asc, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, f.Path+provenance.PGPSuffix)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			return sig, nil
		case err != nil:
			return sig, fmt.Errorf("maven: signature of %s: %w", f.Path, err)
		}
		sig.Signature = asc.Digest.String()
		return sig, nil
	})
}

// withSignedFile returns ctx with what f, a file being deployed, signs, when
// f is an OpenPGP signature, a rule checks those, and the file it signs is
// stored: mvn deploy uploads it first. A signature that arrives before its
// file is checked when the file is read.
func (h *HostedHandler) withSignedFile(ctx context.Context, c coord.Coordinates, f meta.HostedFile) (context.Context, error) {
	p, ok := strings.CutSuffix(f.Path, provenance.PGPSuffix)
	if !ok || !h.deps.Policy.NeedsContent(config.FormatMaven) {
		return ctx, nil
	}
	signed, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, p)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return ctx, nil
	case err != nil:
		return ctx, err
	}
	return provenance.WithPGPSignature(ctx, c, f.Digest.String(), func(context.Context) (provenance.PGPSignature, error) {
		return provenance.PGPSignature{Signature: f.Digest.String(), Subject: signed.Digest.String(), Hosted: true}, nil
	}), nil
}

// hostedPOMs finds the POMs of h's repository, extra files first.
func (h *HostedHandler) hostedPOMs(extra ...meta.HostedFile) HostedPOMs {
	return HostedPOMs{Repo: h.repo, Files: h.deps.Hosted, Blobs: h.deps.Blobs, Extra: extra, cache: &h.poms}
}

// serveFile answers a stored file, or one of its checksums.
func (h *HostedHandler) serveFile(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	c := coords(rt.group, rt.artifact, rt.version)
	if err := h.hosted.Authorize(r, auth.ActionRead, packageName(rt)); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if !h.versions.servesRoute(rt) {
		h.notServed(w, rt)
		return
	}
	p := rt.filePath(rt.file)
	f, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, p)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+p)
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	published := f.CreatedAt
	if v, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, f.Name, f.Version); err == nil {
		published = v.CreatedAt
	} else if !errors.Is(err, meta.ErrNotFound) {
		h.hosted.Fail(w, r, c, err)
		return
	}
	res, ok := h.judged(w, r, c, published, &f)
	if !ok {
		return
	}
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	format.Sandbox(hdr)
	hdr.Set("Last-Modified", f.CreatedAt.UTC().Format(http.TimeFormat))
	if rt.checksum != "" {
		sum, err := h.fileChecksum(ctx, f, rt.checksum)
		if err != nil {
			h.hosted.Fail(w, r, c, err)
			return
		}
		hdr.Set("Content-Type", checksumContentType)
		hdr.Set("ETag", `"`+f.Digest.Hex()+"-"+rt.checksum+`"`)
		writeSmall(w, r, []byte(hex.EncodeToString(sum)))
		return
	}
	tag := `"` + f.Digest.Hex() + `"`
	hdr.Set("ETag", tag)
	if format.ETagMatches(r.Header.Get("If-None-Match"), tag) {
		h.deps.Touch(h.repo, c)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	var body io.ReadCloser
	if r.Method == http.MethodHead {
		// HEAD sends no bytes; the blob must still be there.
		_, err = h.deps.Blobs.Stat(ctx, f.Digest)
	} else {
		body, _, err = h.deps.Blobs.Get(ctx, f.Digest)
	}
	if err != nil {
		h.hosted.Fail(w, r, c, fmt.Errorf("maven: reading the content of %s: %w", p, err))
		return
	}
	hdr.Set("Content-Type", f.ContentType)
	hdr.Set("Content-Length", strconv.FormatInt(f.Size, 10))
	w.WriteHeader(http.StatusOK)
	if body == nil {
		return
	}
	defer body.Close()
	n, err := format.CopyHoldingLast(w, body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "maven: file stream failed", "repo", h.repo, "path", p, "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, c, rt.file)
	err = h.deps.Audit.Serve(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), audit.Serve{
		Coordinates: c, Policy: &res, Size: n, Digest: f.Digest.String(), Cache: "hosted",
	})
	if err != nil {
		h.log.ErrorContext(ctx, "maven: audit serve", "repo", h.repo, "path", p, "err", err)
	}
}

// delete removes a stored file, and its version with its last file.
func (h *HostedHandler) delete(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	c := coords(rt.group, rt.artifact, rt.version)
	if err := h.hosted.Authorize(r, auth.ActionDelete, packageName(rt)); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	p := rt.filePath(rt.file)
	f, err := h.deps.Hosted.DeleteHostedFile(ctx, h.repo, p)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+p)
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	h.hosted.Deleted(ctx, r, c, []meta.HostedFile{f})
	h.pluginGroups.drop(rt.group)
	w.WriteHeader(http.StatusNoContent)
}
