package cargo

// Hosted Cargo repositories (ADR 0053) are registries `cargo publish`
// uploads to: the sparse index protocol of a proxy, generated from what
// is stored, and the part of the registry web API
// (https://doc.rust-lang.org/cargo/reference/registry-web-api.html) that
// publishing needs. Under /repository/<name>/:
//
//   - GET config.json: "dl" and "api" point at this repository, and
//     "auth-required" is true when it needs a token.
//   - PUT api/v1/crates/new: `cargo publish`. The body is the web API's:
//     a little-endian 32-bit length and the JSON metadata, then a length
//     and the .crate file. 200 with an empty warnings object, as cargo
//     expects; 400 for a body, name or version that is not valid or a
//     .crate without its Cargo.toml, 409 when the version exists and the
//     repository does not redeploy (hosted.deployment) or the crate exists
//     under another spelling, 405 in a read_only repository, 413 over
//     hosted.max_upload_bytes, 403 when a publish rule or the quota
//     refuses it. Errors are the web API's JSON, which cargo prints.
//   - DELETE api/v1/crates/<crate>/<version>/yank and PUT .../unyank:
//     `cargo yank`. A yanked version stays downloadable and its index
//     line says "yanked": true, so only lock files that already name it
//     resolve to it.
//   - DELETE api/v1/crates/<crate>/<version>: removes the version and its
//     file (delete scope). Not part of the web API: cargo has no command
//     for it.
//   - GET or HEAD of an index file: one line per stored version policy
//     allows, built from the metadata of its publish, its "cksum" the
//     stored file's SHA-256 and its "pubtime" when it was published here;
//     403 with the reasons when every version is refused.
//   - GET or HEAD api/v1/crates/<crate>/<version>/download: the .crate
//     file, judged by policy.
//   - GET or HEAD api/v1/crates?q=&per_page=: `cargo search` (search.go).
//
// Owners and `cargo login`'s token page are not served (404): a token's
// scopes and paths say who may publish what.
//
// The package name, for authorization paths, name claims and audit
// coordinates, is the crate name as first published. Crate names are
// compared as crates.io compares them: "Foo_Bar" and "foo-bar" are one
// crate, and a publish under a second spelling is refused.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

var _ format.HostedFormat = Format{}

// NewHostedHandler implements format.HostedFormat.
func (Format) NewHostedHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewHosted(repo, deps)
}

const (
	// crateContentType is the Content-Type of a stored .crate file.
	crateContentType = "application/gzip"
	// yankedMark is what a yanked version's meta.HostedVersion.Deprecated
	// holds; "" is not yanked.
	yankedMark = "yanked"
	// apiPrefix starts every web API path.
	apiPrefix = "/api/v1/crates"
)

// HostedHandler serves one hosted Cargo repository. It is safe for
// concurrent use.
type HostedHandler struct {
	repo   string
	mount  string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger
}

// NewHosted returns the handler for repo, a hosted cargo repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatCargo {
		return nil, errors.New("cargo: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatCargo)
	}
	hr, err := hosted.New(repo, deps, writeHostedError)
	if err != nil {
		return nil, err
	}
	log := deps.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &HostedHandler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, hosted: hr, log: log}, nil
}

// apiWriter marks the response of a web API request, whose errors cargo
// reads as JSON.
type apiWriter struct{ http.ResponseWriter }

// Unwrap lets http.ResponseController reach the underlying writer.
func (w apiWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// writeHostedError writes an error as the request's client reads it: the
// web API's {"errors":[{"detail":...}]} for an API request, plain text
// for the index and downloads.
func writeHostedError(w http.ResponseWriter, status int, msg string) {
	if _, ok := w.(apiWriter); !ok {
		format.WriteTextError(w, status, msg)
		return
	}
	type detail struct {
		Detail string `json:"detail"`
	}
	b, _ := json.Marshal(struct {
		Errors []detail `json:"errors"`
	}{[]detail{{msg}}})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

func writeJSON(w http.ResponseWriter, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(b, '\n'))
}

// crateDir is the directory a crate's files are stored under, the same
// for every spelling crates.io treats as one crate: lowercase, with '-'
// for '_'.
func crateDir(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), "_", "-")
}

// StoredPrefix starts the stored paths of the crate name in a hosted
// repository, whatever spelling of crates.io's it is asked for by.
func StoredPrefix(name string) string { return crateDir(name) + "/" }

// cratePath is the stored path of version vers of crate name.
func cratePath(name, vers string) string { return crateDir(name) + "/" + vers + ".crate" }

// storedName returns the name the crate spelled name is stored under, or
// "" when nothing of it is stored.
func (h *HostedHandler) storedName(r *http.Request, name string) (string, error) {
	files, err := h.deps.Hosted.ListHostedFiles(r.Context(), meta.HostedFileFilter{Repo: h.repo, Prefix: crateDir(name) + "/", Limit: 1})
	if err != nil || len(files) == 0 {
		return "", err
	}
	return files[0].Name, nil
}

// resolve returns the stored name of the crate a request spells name,
// once the request may do action on it. It answers the request itself and
// returns false when the request may not, the crate is not stored or is
// stored under a spelling that is not name's but for case (404), or the
// store fails.
func (h *HostedHandler) resolve(w http.ResponseWriter, r *http.Request, action auth.Action, name, vers string) (string, bool) {
	stored, err := h.storedName(r, name)
	if err != nil {
		h.hosted.Fail(w, r, coords(name, vers), err)
		return "", false
	}
	if !strings.EqualFold(stored, name) {
		// Nothing is known to authorize but the name as asked.
		if err := h.hosted.Authorize(r, action, name); err != nil {
			h.hosted.Fail(w, r, coords(name, vers), err)
			return "", false
		}
		if stored == "" && format.GroupRead(r, h.repo) {
			// A name published here once stays internal to a group
			// (ADR 0154); the claim is under the name as published.
			h.hosted.PackageNotFound(w, r, coords(name, vers), name)
			return "", false
		}
		h.hosted.WriteError(w, http.StatusNotFound, "not found: "+name)
		return "", false
	}
	if err := h.hosted.Authorize(r, action, stored); err != nil {
		h.hosted.Fail(w, r, coords(stored, vers), err)
		return "", false
	}
	return stored, true
}

// ServeHTTP routes requests below the mount path.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), strings.TrimSuffix(h.mount, "/"))
	if !ok || strings.ContainsRune(rest, '%') {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	if rt, err := parsePath(rest); err == nil {
		if !read {
			w.Header().Set("Allow", "GET, HEAD")
			format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		switch rt.kind {
		case routeConfig:
			h.serveConfig(w, r)
		case routeIndex:
			h.serveIndex(w, r, rt.name)
		case routeDownload:
			h.serveDownload(w, r, rt)
		}
		return
	}
	api, ok := strings.CutPrefix(rest, apiPrefix)
	if !ok || (api != "" && api[0] != '/') {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	aw := apiWriter{w}
	segs := strings.Split(strings.TrimPrefix(api, "/"), "/")
	switch {
	case api == "":
		if !read {
			h.apiNotAllowed(aw, "GET, HEAD")
			return
		}
		h.serveSearch(aw, r)
	case api == "/new":
		if r.Method != http.MethodPut {
			h.apiNotAllowed(aw, "PUT")
			return
		}
		h.publish(aw, r)
	case len(segs) == 3 && validName(segs[0]) && validVersion(segs[1]) && (segs[2] == "yank" || segs[2] == "unyank"):
		// The web API yanks with DELETE and unyanks with PUT.
		want := map[string]string{"yank": http.MethodDelete, "unyank": http.MethodPut}[segs[2]]
		if r.Method != want {
			h.apiNotAllowed(aw, want)
			return
		}
		h.yank(aw, r, segs[0], segs[1], segs[2] == "yank")
	case len(segs) == 2 && validName(segs[0]) && validVersion(segs[1]):
		if r.Method != http.MethodDelete {
			h.apiNotAllowed(aw, "DELETE")
			return
		}
		h.delete(aw, r, segs[0], segs[1])
	case len(segs) == 2 && segs[1] == "owners":
		writeHostedError(aw, http.StatusNotFound,
			"this registry serves no owners: a token's scopes and paths say who may publish a crate")
	default:
		writeHostedError(aw, http.StatusNotFound, "not found")
	}
}

func (h *HostedHandler) apiNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeHostedError(w, http.StatusMethodNotAllowed, "method not allowed")
}

// hostedConfig is the config.json of a hosted repository.
type hostedConfig struct {
	DL           string `json:"dl"`
	API          string `json:"api"`
	AuthRequired bool   `json:"auth-required"`
}

// serveConfig answers /config.json: downloads and the web API are this
// repository's. It names no crate, so any token that may read the
// repository reads it, whatever its paths.
func (h *HostedHandler) serveConfig(w http.ResponseWriter, r *http.Request) {
	base := format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo)
	b, _ := json.Marshal(hostedConfig{DL: base + "/" + dlTemplate, API: base, AuthRequired: h.deps.Auth.Required(h.repo)})
	w.Header().Set("X-Content-Type-Options", "nosniff")
	hosted.WriteGenerated(w, r, "application/json", append(b, '\n'))
}

// versionInfo is what policy judges a stored version by.
func versionInfo(v meta.HostedVersion) policy.VersionInfo {
	return policy.VersionInfo{Coordinates: coords(v.Name, v.Version), Published: v.CreatedAt, Licences: StoredLicences(v.Metadata)}
}

// serveIndex answers the index file of crate (lowercase, as cargo asks
// for it): the stored versions policy allows, oldest first.
func (h *HostedHandler) serveIndex(w http.ResponseWriter, r *http.Request, crate string) {
	ctx := r.Context()
	name, ok := h.resolve(w, r, auth.ActionRead, crate, "")
	if !ok {
		return
	}
	c := coords(name, "")
	versions, err := h.deps.Hosted.ListHostedVersions(ctx, h.repo, name)
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if len(versions) == 0 {
		h.hosted.PackageNotFound(w, r, c, name)
		return
	}
	infos := make([]policy.VersionInfo, 0, len(versions))
	for _, v := range versions {
		infos = append(infos, versionInfo(v))
	}
	refused, would, err := h.hosted.JudgeMany(r, infos)
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if format.GroupRead(r, h.repo) {
		format.SetList(w.Header(), format.HeaderRefusedVersions, sortedKeys(refused))
	}
	if len(refused) == len(versions) {
		format.WriteTextError(w, http.StatusForbidden, hostedAllRefused(name, versions, refused))
		return
	}
	var body []byte
	for _, v := range versions {
		if _, no := refused[v.Version]; no {
			continue
		}
		line, err := renderLine(v)
		if err != nil {
			h.hosted.Fail(w, r, c, fmt.Errorf("cargo: stored metadata of %s@%s: %w", name, v.Version, err))
			return
		}
		body = append(append(body, line...), '\n')
	}
	format.SetDryRunCount(w.Header(), would)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	hosted.WriteGenerated(w, r, indexContentType, body)
}

// hostedAllRefused is the 403 body for a crate whose every stored version
// is refused: how many, and the first few with their reasons.
func hostedAllRefused(name string, versions []meta.HostedVersion, refused map[string]policy.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "every version of %s is refused by stowhouse policy (%d versions)", name, len(versions))
	for i, v := range versions {
		if i == maxRefusalExamples {
			break
		}
		fmt.Fprintf(&b, "; %s: %s", v.Version, format.RefusalText(refused[v.Version]))
	}
	return b.String()
}

// serveDownload answers a .crate file.
func (h *HostedHandler) serveDownload(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	name, ok := h.resolve(w, r, auth.ActionRead, rt.name, rt.version)
	if !ok {
		return
	}
	c := coords(name, rt.version)
	notFound := func() { format.WriteTextError(w, http.StatusNotFound, "not found: "+name+"@"+rt.version) }
	v, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, name, rt.version)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		notFound()
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	f, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, cratePath(name, rt.version))
	switch {
	case errors.Is(err, meta.ErrNotFound):
		notFound()
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	info := versionInfo(v)
	info.ArtifactDigest = f.Digest.String()
	res, ok := h.hosted.Judge(w, r, info, func(res policy.Result) string { return refusedMessage(name, rt.version, res) })
	if !ok {
		return
	}
	h.hosted.ServeJudged(w, r, f, c, res)
}

// yank marks a version yanked, or not.
func (h *HostedHandler) yank(w http.ResponseWriter, r *http.Request, crate, vers string, yanked bool) {
	ctx := r.Context()
	name, ok := h.resolve(w, r, auth.ActionWrite, crate, vers)
	if !ok {
		return
	}
	c := coords(name, vers)
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	mark, verb := "", "unyanked "
	if yanked {
		mark, verb = yankedMark, "yanked "
	}
	err := h.deps.Hosted.SetHostedDeprecated(ctx, h.repo, name, vers, mark)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		h.hosted.WriteError(w, http.StatusNotFound, "not found: "+name+"@"+vers)
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	err = h.deps.Audit.Activity(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
		audit.Activity{Action: meta.ActionHostedDeprecate, Coordinates: c, Reason: verb + name + "@" + vers})
	if err != nil {
		h.log.ErrorContext(ctx, "cargo: audit", "repo", h.repo, "coords", c.String(), "err", err)
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// delete removes a version with its file.
func (h *HostedHandler) delete(w http.ResponseWriter, r *http.Request, crate, vers string) {
	ctx := r.Context()
	name, ok := h.resolve(w, r, auth.ActionDelete, crate, vers)
	if !ok {
		return
	}
	c := coords(name, vers)
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	files, err := h.deps.Hosted.DeleteHostedVersion(ctx, h.repo, name, vers)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		h.hosted.WriteError(w, http.StatusNotFound, "not found: "+name+"@"+vers)
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	h.hosted.Deleted(ctx, r, c, files)
	writeJSON(w, map[string]bool{"ok": true})
}

// renderLine is the index line of stored version v: the line its publish
// built, with what the store knows since.
func renderLine(v meta.HostedVersion) ([]byte, error) {
	var s storedCrate
	if err := json.Unmarshal(v.Metadata, &s); err != nil {
		return nil, err
	}
	if s.Index.Name == "" || s.Index.Vers != v.Version {
		return nil, errors.New("not a crate's stored index line")
	}
	s.Index.Yanked = v.Deprecated != ""
	s.Index.Pubtime = v.CreatedAt.UTC().Format(time.RFC3339)
	return json.Marshal(s.Index)
}

// StoredLicences returns the declared licence a hosted version's publish
// read from its crate's Cargo.toml and stored (meta.HostedVersion.Metadata),
// or nil: what the publish was judged by, and so what its promotion
// (internal/promote) is judged by.
func StoredLicences(metadata []byte) []string {
	var s struct {
		Licences []string `json:"licences"`
	}
	if json.Unmarshal(metadata, &s) != nil || len(s.Licences) == 0 {
		return nil
	}
	return s.Licences
}
