package maven

// Maven group repositories (ADR 0049) serve their members, hosted and
// proxy, from one URL (internal/group has the member rules). Under
// /repository/<name>/:
//
//   - GET or HEAD <g>/<a>/maven-metadata.xml (and its checksums): the
//     members' documents merged (mergeMetadata): the union of their
//     versions in Maven's order, <latest> and <release> computed again,
//     the latest <lastUpdated>. A version an earlier member's policy
//     refused is left out of every later member's contribution. If a
//     hosted member has the artifact (or has claimed it), or it matches
//     the group's exclusive patterns, the proxies are not asked
//     (dependency confusion), so a public artifact that takes an internal
//     name never shows. The checksums are computed over the merged bytes.
//     The same path is a plugin group's (the groupId "g.a"): the members'
//     <plugins> are merged, one per prefix, an earlier member's winning.
//     A hosted member that has plugins of that groupId but not the
//     artifact does not keep the proxies from being asked; a proxy's
//     plugin whose artifact matches the group's exclusive patterns is
//     left out.
//   - GET or HEAD of a file, or of a SNAPSHOT version's own metadata: the
//     first member that has it, hosted members first; the proxies only
//     when no hosted member has the artifact.
//   - maven.version_policy, when it is release or snapshot, leaves the
//     other versions out of the merge and answers 404 for their files and
//     metadata, and 400 for a PUT of one (ADR 0078). Each member's own
//     policy has already left out what that member does not serve.
//   - PUT and DELETE go to writable_member, which authorizes them against
//     itself; without one, 405.

import (
	"bytes"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	groups "github.com/stowhouse/stowhouse/internal/group"
)

var (
	_ format.HostedFormat = Format{}
	_ format.GroupFormat  = Format{}
)

// NewHostedHandler implements format.HostedFormat.
func (Format) NewHostedHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewHosted(repo, deps)
}

// NewGroupHandler implements format.GroupFormat.
func (Format) NewGroupHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewGroup(repo, deps)
}

// GroupHandler serves one Maven group repository. It is safe for
// concurrent use.
type GroupHandler struct {
	g *groups.Group
	// versions is the effective maven.version_policy.
	versions versionPolicy
}

// NewGroup returns the handler for repo, a maven group repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatMaven {
		return nil, &formatError{repo: repo.Name, got: repo.Format}
	}
	g, err := groups.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{g: g, versions: versionPolicy(repo.MavenVersionPolicy())}, nil
}

type formatError struct{ repo, got string }

func (e *formatError) Error() string {
	return "maven: repository " + e.repo + " has format " + e.got + ", not " + config.FormatMaven
}

// ServeHTTP implements http.Handler.
func (h *GroupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), strings.TrimSuffix(h.g.Mount(), "/"))
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if rt, err := parseRoute(rest); err == nil && r.Method == http.MethodPut && h.g.HasWritable() && !h.versions.servesRoute(rt) {
			if h.g.Authenticated(w, r) {
				format.WriteTextError(w, http.StatusBadRequest, fmt.Sprintf(
					"%s: group %s takes %s versions only (maven.version_policy)", rt.version, h.g.Name(), h.versions))
			}
			return
		}
		h.g.Forward(w, r, rest)
		return
	}
	rt, err := parseRoute(rest)
	if err != nil {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	name := packageName(rt)
	artifactMetadata := "/" + rt.dir() + "/" + metadataFile
	if rt.kind == routeMetadata {
		// The path is also a plugin group's (pluginGroupOf): a principal
		// that may not read the artifact still gets the plugins it may.
		_, pluginGroup := pluginGroupOf(rt)
		pluginsOnly := pluginGroup && !h.g.CanRead(r, name)
		if !pluginsOnly && !h.g.AuthorizeRead(w, r, name) {
			return
		}
		h.serveMetadata(w, r, rt, artifactMetadata, pluginsOnly)
		return
	}
	if !h.g.AuthorizeRead(w, r, name) {
		return
	}
	if !h.versions.servesRoute(rt) {
		h.g.NotFound(w, strings.TrimPrefix(rest, "/"))
		return
	}
	h.g.Serve(w, r, rest, &groups.Probe{Name: name, Sub: artifactMetadata})
}

// serveMetadata answers the merged maven-metadata.xml of rt's path, sub
// below each member, or one of its checksums: the version list of rt's
// artifact and the plugins of the groupId the path also names
// (pluginGroupOf). A hosted member's plugin-group document
// (format.HeaderMavenPluginGroup) does not keep the proxies from being
// asked. A proxy's plugin is left out when its artifact matches the
// group's exclusive patterns: only hosted members serve it. With
// pluginsOnly the principal may not read the artifact: the answer is the
// plugins it may read alone, or the refusal of the artifact.
func (h *GroupHandler) serveMetadata(w http.ResponseWriter, r *http.Request, rt route, sub string, pluginsOnly bool) {
	name := packageName(rt)
	buf := h.g.Buffers()
	defer buf.Release()
	hits, fail := h.g.CollectOpen(r, buf, name, http.MethodGet, sub, nil, func(resp *groups.Response) bool {
		return resp.Header.Get(format.HeaderMavenPluginGroup) == "1"
	})
	if len(hits) == 0 {
		switch {
		case fail != nil && (!pluginsOnly || fail.Result() == groups.ResultError):
			h.g.Relay(w, r, fail)
		case pluginsOnly:
			h.g.AuthorizeRead(w, r, name)
		default:
			h.g.NotFound(w, strings.TrimPrefix(sub, "/"))
		}
		return
	}
	pluginGroup, _ := pluginGroupOf(rt)
	docs := make([]memberMetadata, 0, len(hits))
	left := false
	for _, resp := range hits {
		m, err := parseMetadata(bytes.NewReader(resp.Body))
		resp.Body = nil
		if err == nil && (m.groupID != "" && m.groupID != rt.group || m.artifactID != "" && m.artifactID != rt.artifact) {
			err = errMalformed
		}
		if err != nil {
			h.g.Log().WarnContext(r.Context(), "maven: group: member metadata does not parse or names another artifact; left out",
				"repo", h.g.Name(), "member", resp.Member.Name, "path", sub, "err", err)
			continue
		}
		proxy := resp.Member.Type == config.TypeProxy
		m.plugins = slices.DeleteFunc(m.plugins, func(p plugin) bool {
			pluginName := pluginGroup + ":" + p.artifactID
			return proxy && h.g.Exclusive(pluginName) || pluginsOnly && !h.g.CanRead(r, pluginName)
		})
		if pluginsOnly {
			m = &metadata{plugins: m.plugins}
		}
		listed := len(m.versions)
		m.versions = slices.DeleteFunc(m.versions, func(v string) bool { return !h.versions.serves(v) })
		left = left || len(m.versions) < listed
		docs = append(docs, memberMetadata{meta: m, refused: format.List(resp.Header, format.HeaderRefusedVersions)})
	}
	out := mergeMetadata(rt, docs)
	if pluginsOnly && len(out.plugins) == 0 {
		h.g.AuthorizeRead(w, r, name)
		return
	}
	if left && len(out.versions) == 0 {
		// Every version is of the kind the group does not serve: the
		// artifact is not in it.
		if len(out.plugins) == 0 {
			h.g.NotFound(w, strings.TrimPrefix(sub, "/"))
			return
		}
		out.hasVersioning = false
	}
	if !out.hasVersioning && len(out.plugins) > 0 {
		// A plugin group's document alone: it names no artifact.
		out.groupID, out.artifactID = "", ""
	}
	writeMetadata(w, r, rt.checksum, out.render(), 0)
}

// memberMetadata is one member's maven-metadata.xml as a group merges it:
// the document and the versions the member's policy refused.
type memberMetadata struct {
	meta    *metadata
	refused map[string]bool
}

// mergeMetadata merges the members' documents of rt's artifact, in member
// order, into one: every version once, unless a member before the one
// listing it refused it, sorted in Maven's order; <latest> and <release>
// computed from the result (latestRelease); <lastUpdated> the latest of
// the members'; the plugins of a plugin-group document once per prefix,
// an earlier member's winning. The result depends on the members'
// documents alone, not on which replica merges them. Snapshot elements
// are not merged: an artifact's document has none.
func mergeMetadata(rt route, docs []memberMetadata) *metadata {
	out := &metadata{groupID: rt.group, artifactID: rt.artifact}
	seen, refused, prefixes := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, d := range docs {
		m := d.meta
		if m.hasVersioning {
			out.hasVersioning = true
			if m.lastUpdated > out.lastUpdated {
				out.lastUpdated = m.lastUpdated
			}
		}
		for _, v := range m.versions {
			if v != "" && !seen[v] && !refused[v] {
				seen[v] = true
				out.versions = append(out.versions, v)
			}
		}
		for _, p := range m.plugins {
			if !prefixes[p.prefix] {
				prefixes[p.prefix] = true
				out.plugins = append(out.plugins, p)
			}
		}
		maps.Copy(refused, d.refused)
	}
	sortVersions(out.versions)
	if out.hasVersioning {
		out.latest, out.release = latestRelease(out.versions)
	}
	return out
}
