package latest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/cargo"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/provenance"
)

// Path is the endpoint that names the newest version; DownloadPath is the
// one that sends the client to its file. A name with a '/' has it as %2F.
const (
	Path         = "/api/v1/hosted/{repo}/packages/{name}/latest"
	DownloadPath = Path + "/download"
)

// toRoot leads from DownloadPath to the server's root, as a relative
// reference: one step up for every segment before the last.
const toRoot = "../../../../../../../"

// maxParam bounds a parameter's value.
const maxParam = 1024

// HandlerOptions configure a Handler.
type HandlerOptions struct {
	Store Store
	// Repository returns the configuration of the repository served under
	// a name, or false.
	Repository func(name string) (config.Repository, bool)
	Auth       *auth.Authenticator
	// BaseURL and TrustedProxies are the server's, for the files' URLs.
	BaseURL        string
	TrustedProxies []netip.Prefix
	Logger         *slog.Logger
}

// Handler serves Path and DownloadPath. Its credentials are those of the
// repositories, and it tells nothing a download would not: who may not
// read the repository, or the package, is answered alike whether it
// exists or not. Errors are {"error": "...", "code": "..."}, but for a
// refusal, which is the Authenticator's as a repository's is.
type Handler struct{ o HandlerOptions }

// NewHandler returns a Handler.
func NewHandler(o HandlerOptions) *Handler {
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	return &Handler{o: o}
}

// Mount registers the routes through mount (pattern, handler).
func (h *Handler) Mount(mount func(pattern string, h http.Handler)) {
	mount("GET "+Path, http.HandlerFunc(h.latest))
	mount("GET "+DownloadPath, http.HandlerFunc(h.download))
}

// versionJSON is the body of a 200 of Path.
type versionJSON struct {
	Repository string     `json:"repository"`
	Format     string     `json:"format"`
	Name       string     `json:"name"`
	Version    string     `json:"version"`
	Prerelease bool       `json:"prerelease"`
	Deprecated string     `json:"deprecated,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	Files      []fileJSON `json:"files"`
}

type fileJSON struct {
	Name         string `json:"name"`
	Path         string `json:"path"`
	URL          string `json:"url"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
	Architecture string `json:"architecture,omitempty"`
	Distribution string `json:"distribution,omitempty"`
	Component    string `json:"component,omitempty"`
	Classifier   string `json:"classifier,omitempty"`
	Extension    string `json:"extension,omitempty"`
}

func (h *Handler) latest(w http.ResponseWriter, r *http.Request) {
	repo, v, ok := h.find(w, r)
	if !ok {
		return
	}
	base := format.RepoURL(r, h.o.BaseURL, h.o.TrustedProxies, repo.Name) + "/"
	out := versionJSON{Repository: repo.Name, Format: repo.Format, Name: v.Name, Version: v.Version, Prerelease: v.Prerelease,
		CreatedAt: v.CreatedAt, Files: []fileJSON{}}
	if repo.Format == config.FormatNPM {
		out.Deprecated = v.Deprecated
	}
	for _, f := range v.Files {
		out.Files = append(out.Files, fileJSON{Name: f.FileName(), Path: f.Path, URL: base + EscapePath(f.Rel), Size: f.Size, SHA256: f.Digest.Hex(),
			Architecture: f.Arch, Distribution: f.Distribution, Component: f.Component, Classifier: f.Classifier, Extension: f.Extension})
	}
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(out); err != nil {
		h.fail(w, r, err)
		return
	}
	sum := sha256.Sum256(body.Bytes())
	tag := `"` + hex.EncodeToString(sum[:]) + `"`
	setCaching(w.Header())
	w.Header().Set("ETag", tag)
	if hosted.ETagMatches(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(body.Bytes())
}

func (h *Handler) download(w http.ResponseWriter, r *http.Request) {
	repo, v, ok := h.find(w, r)
	if !ok {
		return
	}
	f, err := v.Pick(repo)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	setCaching(w.Header())
	// Relative, so that the client stays on the host and below the path it
	// reached the server by, and keeps its credentials; http.Redirect would
	// make it absolute.
	w.Header().Set("Location", toRoot+strings.TrimPrefix(format.MountPath(repo.Name), "/")+EscapePath(f.Rel))
	w.WriteHeader(http.StatusFound)
}

// setCaching: the answer changes with the next publish and depends on who
// asks.
func setCaching(h http.Header) { h.Set("Cache-Control", "private, no-cache") }

// find authorizes r and finds what it asks for. It answers r itself and
// returns false when it may not or there is none.
func (h *Handler) find(w http.ResponseWriter, r *http.Request) (config.Repository, Version, bool) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	none := func(err error) (config.Repository, Version, bool) {
		h.fail(w, r, err)
		return config.Repository{}, Version{}, false
	}
	id, err := h.identify(r)
	if err != nil {
		return none(err)
	}
	repoName, asked := r.PathValue("repo"), r.PathValue("name")
	// Before the repository is looked up.
	if err := h.o.Auth.Authorize(id, repoName, auth.ActionRead, ""); err != nil {
		return none(err)
	}
	if id.IsAnonymous() {
		if err := h.o.Auth.CountAnonymous(r); err != nil {
			return none(err)
		}
	}
	repo, ok := h.o.Repository(repoName)
	switch {
	case !ok:
		return none(notFound("no repository %s", repoName))
	case repo.Type != config.TypeHosted:
		return none(notFound("%s is a %s repository; the latest version is told of hosted ones", repoName, repo.Type))
	}
	name, err := AuthorizePackage(r.Context(), h.o.Store, h.o.Auth, id, repo, auth.ActionRead, asked)
	if err != nil {
		return none(err)
	}
	q, err := parseQuery(r.URL.RawQuery)
	if err != nil {
		return none(err)
	}
	v, err := Find(r.Context(), h.o.Store, repo, name, q)
	if err != nil {
		return none(err)
	}
	return repo, v, true
}

// identify returns who asks; without credentials that is the anonymous
// Identity.
func (h *Handler) identify(r *http.Request) (auth.Identity, error) {
	if _, err := auth.Extract(r.Header); errors.Is(err, auth.ErrNoCredentials) {
		return auth.Identity{}, nil
	}
	return h.o.Auth.Authenticate(r)
}

// FileLister is what AuthorizePackage reads a crate's stored spelling with.
type FileLister interface {
	ListHostedFiles(ctx context.Context, f meta.HostedFileFilter) ([]meta.HostedFile, error)
}

// AuthorizePackage returns the name the package asked for is stored under in
// the hosted repository repo, once id may do action to it. A crate is stored
// under one spelling of its name, which is what a token's paths are matched
// with; a token they keep from it is not told that there is one. The error
// is a's, or wraps ErrNotFound for a crate that is not there.
func AuthorizePackage(ctx context.Context, store FileLister, a *auth.Authenticator, id auth.Identity, repo config.Repository, action auth.Action, asked string) (string, error) {
	return StoredName(ctx, store, repo, asked, func(name string) error { return a.Authorize(id, repo.Name, action, name) })
}

// StoredName is AuthorizePackage for a caller that authorize decides about,
// given a name as the store may spell it.
func StoredName(ctx context.Context, store FileLister, repo config.Repository, asked string, authorize func(name string) error) (string, error) {
	name := provenance.PackageName(repo.Format, asked)
	denied := authorize(name)
	if repo.Format != config.FormatCargo || name == "" {
		return name, denied
	}
	files, err := store.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: repo.Name, Prefix: cargo.StoredPrefix(name), Limit: 1})
	if err != nil {
		return "", err
	}
	if len(files) > 0 && authorize(files[0].Name) == nil {
		return files[0].Name, nil
	}
	if denied != nil {
		return "", denied
	}
	return "", notFound("no package %s in repository %s", name, repo.Name)
}

// parseQuery reads the parameters. One that is not known is an error: a
// misspelt one would choose another file.
func parseQuery(raw string) (Query, error) {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return Query{}, invalid("the query cannot be read: %v", err)
	}
	var q Query
	for name, vs := range values {
		if len(vs) != 1 {
			return Query{}, invalid("%s is given %d times", name, len(vs))
		}
		v := vs[0]
		if v == "" || len(v) > maxParam {
			return Query{}, invalid("%s must have 1 to %d bytes", name, maxParam)
		}
		switch name {
		case "prerelease":
			if v != "true" && v != "false" {
				return Query{}, invalid("prerelease must be true or false")
			}
			q.Prerelease = v == "true"
		case "prefix":
			q.Prefix = v
		case "file":
			if _, err := path.Match(v, ""); err != nil {
				return Query{}, invalid("file %q is not a pattern: %v", v, err)
			}
			q.File = v
		case "classifier":
			q.Classifier = v
		case "extension":
			q.Extension = strings.TrimPrefix(v, ".")
		case "arch":
			q.Arch = v
		case "distribution":
			q.Distribution = v
		default:
			return Query{}, invalid("unknown parameter %q: there are prerelease, prefix, file, arch, distribution, classifier and extension", name)
		}
	}
	return q, nil
}

// EscapePath escapes a path below a repository. '!' stays as it is: it is how
// a Go module path spells a capital, and nothing needs it escaped.
func EscapePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = strings.ReplaceAll(url.PathEscape(s), "%21", "!")
	}
	return strings.Join(segs, "/")
}

// fail answers r with err.
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	var limited *auth.RateLimitedError
	if denied, ok := errors.AsType[*auth.DeniedError](err); ok {
		// Logged and counted as a repository's refusal is. The repository
		// may not exist; the answer does not say.
		_, served := h.o.Repository(denied.Repo)
		h.o.Auth.DenyRepository(w, r, denied, served)
		return
	}
	status, msg := http.StatusInternalServerError, "internal error"
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", limited.RetryAfter())
		status, msg = http.StatusTooManyRequests, limited.Message("too many failed attempts; retry later")
	case errors.Is(err, auth.ErrInvalidToken): // Authenticate counted it.
		w.Header().Set("WWW-Authenticate", `Basic realm="`+auth.Realm+`"`)
		status, msg = http.StatusUnauthorized, "send a token that may read the repository"
	case errors.Is(err, ErrInvalid):
		status, msg = http.StatusBadRequest, err.Error()
	case errors.Is(err, ErrNotFound):
		status, msg = http.StatusNotFound, err.Error()
	case r.Context().Err() != nil:
		return
	default:
		h.o.Logger.LogAttrs(r.Context(), slog.LevelError, "latest version", slog.String("repo", r.PathValue("repo")),
			slog.String("package", r.PathValue("name")), slog.String("error", err.Error()))
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}{msg, format.ErrorCode(status)})
}
