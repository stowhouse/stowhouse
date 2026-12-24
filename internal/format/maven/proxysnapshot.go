package maven

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/upstream"
	"github.com/stowhouse/stowhouse/internal/version"
)

// SNAPSHOT versions through a proxy (ADR 0078), served when the
// repository's version policy is snapshot or mixed. Three kinds of path
// lie in the directory of a SNAPSHOT version:
//
//   - maven-metadata.xml changes with every deploy. It is cached for
//     snapshotMetadataTTL at most, parsed and rendered again with the
//     builds policy refuses left out.
//   - a timestamped build's file ("lib-1.0-20261127.120000-3.jar") never
//     changes, so it is fetched, verified and cached as a release's file
//     is. The build is the unit of policy, of the decision cache and of
//     the artifact index: its coordinates have the version the file name
//     spells, so its publish time does not move, a decision about one
//     build never answers for the next, and retention evicts old builds
//     one by one.
//   - "lib-1.0-SNAPSHOT.jar" is a name for whatever build is newest. The
//     proxy answers it with the file of the build the version's metadata
//     names, and never caches content under that name.

const (
	// snapshotMetadataTTL is the longest a SNAPSHOT version's own metadata
	// is used without asking upstream; upstream.metadata_ttl applies when it
	// is shorter.
	snapshotMetadataTTL = time.Minute
	// maxSnapshotBuilds bounds the distinct builds one SNAPSHOT version's
	// metadata may name, each of which costs a POM fetch to judge. A real
	// document names a handful: one build for most file kinds, an older
	// one for a kind no longer published.
	maxSnapshotBuilds = 200
	// revalidate is the Cache-Control of an answer that may change.
	revalidate = "no-cache"
)

// versionPolicy is a repository's effective maven.version_policy.
type versionPolicy string

// serves reports whether a repository under p serves and takes version v.
func (p versionPolicy) serves(v string) bool {
	switch p {
	case config.MavenRelease:
		return !isSnapshot(v)
	case config.MavenSnapshot:
		return isSnapshot(v)
	}
	return true
}

// servesRoute is serves for the version of rt; a path without one (an
// artifact's metadata) passes.
func (p versionPolicy) servesRoute(rt route) bool { return rt.version == "" || p.serves(rt.version) }

// parse parses rest for the proxy: parsePath under the policy release,
// else parseRoute without the versions the policy leaves out. A version
// directory named as a timestamped build is no version of a repository
// with SNAPSHOTs: its coordinates would be those of the build of that
// name in the SNAPSHOT version's directory.
func (h *Handler) parse(rest string) (route, error) {
	if h.versions == config.MavenRelease {
		return parsePath(rest)
	}
	rt, err := parseRoute(rest)
	if err != nil || !h.servesVersion(rt.version) {
		return route{}, errNoRoute
	}
	return rt, nil
}

// servesVersion reports whether the proxy serves the version directory v
// ("" for none).
func (h *Handler) servesVersion(v string) bool {
	if v == "" || h.versions == config.MavenRelease {
		return v == "" || !isSnapshot(v)
	}
	_, build := version.MavenSnapshotVersion(v)
	return !build && h.versions.serves(v)
}

// buildVersion is the version rt's file is judged and indexed as: for a
// timestamped build's file the version it spells, else rt's.
func (rt route) buildVersion() string {
	if sf, ok := parseSnapshotFile(rt.file, rt.artifact, rt.version); ok {
		return sf.value(rt.version)
	}
	return rt.version
}

// namedBuild is the build that rt's SNAPSHOT version has under the version
// value with classifier and extension, as a <snapshotVersion> or a
// <snapshot> of its metadata names it. ok is false for a value that is not
// a timestamped build of the version, or parts that spell no file name.
func (rt route) namedBuild(value, classifier, extension string) (snapshotFile, bool) {
	name := rt.artifact + "-" + value
	if classifier != "" {
		name += "-" + classifier
	}
	sf, ok := parseSnapshotFile(name+"."+extension, rt.artifact, rt.version)
	return sf, ok && sf.classifier == classifier && sf.extension == extension && sf.value(rt.version) == value
}

// snapshotListing is a SNAPSHOT version's metadata as the proxy uses it.
type snapshotListing struct {
	// meta is the document with nothing but its snapshot elements, every
	// one naming a valid build of the version.
	meta *metadata
	// newest is the version of the build <snapshot> names; builds are the
	// distinct builds the document names, newest among them.
	newest string
	builds []string
}

// loadSnapshot fetches and parses the upstream maven-metadata.xml of rt's
// SNAPSHOT version. A document naming another artifact or version is an
// error wrapping errMalformed, as for an artifact's (loadMetadata). An
// entry that names no timestamped build of the version is left out. A
// document that names none at all, as an upstream writes that keeps one
// file "lib-1.0-SNAPSHOT.jar" and overwrites it, wraps
// upstream.ErrNotFound: nothing in it can be told from what replaces it.
func (h *Handler) loadSnapshot(ctx context.Context, rt route) (*upstream.Document, *snapshotListing, error) {
	p := rt.filePath(metadataFile)
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key:      "metadata/" + p,
		URL:      p,
		TTL:      h.snapshotTTL,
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
	if m.groupID != "" && m.groupID != rt.group || m.artifactID != "" && m.artifactID != rt.artifact || m.version != "" && m.version != rt.version {
		return nil, nil, fmt.Errorf("%w: %s names %s:%s:%s", errMalformed, p, m.groupID, m.artifactID, m.version)
	}
	l, err := listSnapshot(rt, m)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %s", err, p)
	}
	return doc, l, nil
}

// listSnapshot reads the builds of rt's SNAPSHOT version from m.
func listSnapshot(rt route, m *metadata) (*snapshotListing, error) {
	out := &metadata{groupID: rt.group, artifactID: rt.artifact, version: rt.version, hasVersioning: true, lastUpdated: m.lastUpdated}
	l := &snapshotListing{meta: out}
	var newest snapshotFile
	name := func(sf snapshotFile) {
		if v := sf.value(rt.version); !slices.Contains(l.builds, v) {
			l.builds = append(l.builds, v)
		}
		if l.newest == "" || sf.newer(newest) {
			newest, l.newest = sf, sf.value(rt.version)
		}
	}
	base := strings.TrimSuffix(rt.version, snapshotSuffix)
	if sf, ok := rt.namedBuild(base+"-"+m.snapshotTimestamp+"-"+m.snapshotBuild, "", "pom"); ok && m.hasSnapshot {
		name(sf)
	}
	for _, sv := range m.snapshotVersions {
		sf, ok := rt.namedBuild(sv.value, sv.classifier, sv.extension)
		if !ok {
			continue
		}
		out.snapshotVersions = append(out.snapshotVersions, sv)
		if name(sf); len(l.builds) > maxSnapshotBuilds {
			return nil, fmt.Errorf("%w: names more than %d builds", errMalformed, maxSnapshotBuilds)
		}
	}
	if len(l.builds) == 0 {
		return nil, fmt.Errorf("%w: no timestamped build is named", upstream.ErrNotFound)
	}
	out.hasSnapshot, out.snapshotTimestamp, out.snapshotBuild = true, newest.timestamp, fmt.Sprint(newest.build)
	return l, nil
}

// fileOf returns the name of the file that the plain SNAPSHOT file name of
// rt stands for: that of the build l names for its classifier and
// extension.
func (l *snapshotListing) fileOf(rt route) (string, bool) {
	tail := strings.TrimPrefix(rt.file, rt.artifact+"-"+rt.version)
	classifier, extension, ok := splitClassifier(tail)
	if !ok {
		return "", false
	}
	value := ""
	if len(l.meta.snapshotVersions) == 0 {
		// Written by a client before Maven 3: the newest build has every
		// file.
		value = l.newest
	}
	for _, sv := range l.meta.snapshotVersions {
		if sv.classifier == classifier && sv.extension == extension {
			value = sv.value
			break
		}
	}
	return rt.artifact + "-" + value + tail, value != ""
}

// resolvePlain replaces the plain SNAPSHOT file name of rt by the build's
// file it stands for now. Any other route is returned as it is, with
// moving false.
func (h *Handler) resolvePlain(ctx context.Context, rt route) (resolved route, moving bool, err error) {
	if !isSnapshot(rt.version) || rt.buildVersion() != rt.version {
		return rt, false, nil
	}
	_, l, err := h.loadSnapshot(ctx, rt)
	if err != nil {
		return rt, true, err
	}
	file, ok := l.fileOf(rt)
	if !ok {
		return rt, true, fmt.Errorf("%w: the metadata of %s names no build of it", upstream.ErrNotFound, rt.file)
	}
	rt.file = file
	return rt, true, nil
}

// newestBuildTime is the publish time a listing judges a SNAPSHOT version
// by: that of the newest build of it. It is zero (unknown) when the
// version's metadata names none.
func (h *Handler) newestBuildTime(ctx context.Context, rt route, v string) (time.Time, error) {
	rt.kind, rt.version, rt.file, rt.checksum = routeSnapshotMetadata, v, metadataFile, ""
	_, l, err := h.loadSnapshot(ctx, rt)
	if errors.Is(err, upstream.ErrNotFound) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	t, _, err := h.publishTime(ctx, rt, l.newest)
	return t, err
}

// serveSnapshotMetadata answers a SNAPSHOT version's own
// maven-metadata.xml, or one of its checksums.
func (h *Handler) serveSnapshotMetadata(w http.ResponseWriter, r *http.Request, rt route) {
	what := packageName(rt) + ":" + rt.version
	doc, l, err := h.loadSnapshot(r.Context(), rt)
	if err != nil {
		h.failed(r.Context(), w, what, err)
		return
	}
	h.serveRendering(w, r, rt, doc, func() (rendering, error) { return h.renderSnapshot(r, rt, l) })
}

// renderSnapshot judges the builds l names and renders the metadata
// without the refused ones. When the newest build is refused the whole
// document is: a client that asks for a SNAPSHOT gets its newest build or
// the reason it does not, never an older build passed off as the newest.
func (h *Handler) renderSnapshot(r *http.Request, rt route, l *snapshotListing) (rendering, error) {
	v, err := evaluateVersions(r.Context(), h.deps, r, h.repo, h.log, rt, l.builds, h.publishTimes(rt))
	if err != nil {
		return rendering{}, err
	}
	if res, ok := v.refused[l.newest]; ok {
		return rendering{refusal: refusedMessage(coords(rt.group, rt.artifact, l.newest), res)}, nil
	}
	m := *l.meta
	m.snapshotVersions = slices.DeleteFunc(slices.Clone(m.snapshotVersions), func(sv snapshotVersion) bool {
		_, refused := v.refused[sv.value]
		return refused
	})
	return rendering{body: m.render(), would: len(v.would)}, nil
}

// serveRendering answers the document at rt's path, or one of its
// checksums, from the rendering of doc that is still good (listingCache),
// else from render.
func (h *Handler) serveRendering(w http.ResponseWriter, r *http.Request, rt route, doc *upstream.Document, render func() (rendering, error)) {
	// The approvals that cover the artifact are part of the key, so the
	// listing follows one added, changed, revoked or expired as the
	// decisions under it do (ADR 0052 decision 5) and not listingTTL later.
	key := listingKey(doc, h.deps.Policy.RuleSetHash()+"\x00"+h.deps.Policy.ApprovalState(config.FormatMaven, packageName(rt)),
		rt.filePath(metadataFile))
	now := time.Now()
	var grace time.Duration
	if rt.checksum != "" {
		grace = checksumGrace
	}
	rd, ok := h.listings.get(key, now, grace)
	if !ok {
		var err error
		if rd, err = render(); err != nil {
			h.internalError(r.Context(), w, "policy evaluation failed", err)
			return
		}
		rd.expires = now.Add(listingTTL)
		h.listings.put(key, rd, now)
	}
	if rd.body == nil {
		format.WriteTextError(w, http.StatusForbidden, rd.refusal)
		return
	}
	if format.GroupRead(r, h.repo) {
		format.SetList(w.Header(), format.HeaderRefusedVersions, rd.refused)
	}
	writeMetadata(w, r, rt.checksum, rd.body, rd.would)
}
