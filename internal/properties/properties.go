// Package properties reads and writes the custom properties of hosted
// versions and files over HTTP (ADR 0098), for pipelines: with the
// credentials of the repository and none of the admin API's.
package properties

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"strings"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/nuget"
	"github.com/stowhouse/stowhouse/internal/latest"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/session"
)

const (
	// VersionPath are the properties of a version; a name with a '/' has
	// it as %2F.
	VersionPath = "/api/v1/hosted/{repo}/packages/{name}/versions/{version}/properties"
	// FilePath are those of a generic repository's file.
	FilePath = "/api/v1/hosted/{repo}/properties/{path...}"
	// MaxBodyBytes bounds a PATCH: MaxPropertiesTotalSize with every
	// character escaped, and as much again of keys to remove.
	MaxBodyBytes = 64 << 10
)

// Store reads what is stored.
type Store interface {
	latest.FileLister
	GetHostedVersion(ctx context.Context, repo, name, version string) (meta.HostedVersion, error)
	GetHostedFile(ctx context.Context, repo, path string) (meta.HostedFile, error)
}

// Changer writes properties; an *admin.Service is one.
type Changer interface {
	ChangeHostedProperties(ctx context.Context, by audit.Request, name, version string, c meta.PropertyChange) (meta.Properties, error)
}

// HandlerOptions configure a Handler.
type HandlerOptions struct {
	Store   Store
	Changer Changer
	// Repository returns the configuration of the repository served under
	// a name, or false.
	Repository     func(name string) (config.Repository, bool)
	Auth           *auth.Authenticator
	TrustedProxies []netip.Prefix
	Logger         *slog.Logger
}

// Handler serves VersionPath and FilePath. Who may read a package reads its
// properties, without credentials where the repository is read so, and who
// may publish it writes them. Everybody else is answered alike whether
// there is such a repository or not. A session is no credential here, so no
// other site can write with one. Errors are {"error": "...", "code": "..."}.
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
	for _, p := range []string{VersionPath, FilePath} {
		mount("GET "+p, http.HandlerFunc(h.get))
		mount("PATCH "+p, http.HandlerFunc(h.patch))
	}
}

// errNotFound and errMediaType are answered 404 and 415, errTooLarge 413.
var (
	errNotFound  = errors.New("no such package, version or file in the repository")
	errMediaType = errors.New("the body must be application/merge-patch+json or application/json")
	errTooLarge  = fmt.Errorf("the body is larger than %d bytes", MaxBodyBytes)
)

// unit is what a request names: a version, or with Version "" a file.
type unit struct {
	id            auth.Identity
	repo          config.Repository
	name, version string
}

type unitJSON struct {
	Repository string `json:"repository"`
	Name       string `json:"name"`
	Version    string `json:"version,omitempty"`
	// Properties is left out of the answer to a write by a token that may
	// not read the package: it holds what others wrote.
	Properties meta.Properties `json:"properties,omitzero"`
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	u, err := h.unit(r, auth.ActionRead)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var p meta.Properties
	if u.version != "" {
		var v meta.HostedVersion
		v, err = h.o.Store.GetHostedVersion(r.Context(), u.repo.Name, u.name, u.version)
		p = v.Properties
	} else {
		var f meta.HostedFile
		f, err = h.o.Store.GetHostedFile(r.Context(), u.repo.Name, u.name)
		p = f.Properties
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if p == nil {
		p = meta.Properties{}
	}
	writeJSON(w, http.StatusOK, unitJSON{u.repo.Name, u.name, u.version, p})
}

func (h *Handler) patch(w http.ResponseWriter, r *http.Request) {
	session.LimitBodyTime(w, r)
	u, err := h.unit(r, auth.ActionWrite)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	c, err := readPatch(w, r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	by := audit.Request{Repo: u.repo.Name, ClientIP: audit.ClientIP(r, h.o.TrustedProxies), Principal: u.id.Name()}
	ctx := audit.WithOwner(r.Context(), by.Principal, u.id.OwnerUserID())
	p, err := h.o.Changer.ChangeHostedProperties(ctx, by, u.name, u.version, c)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if h.o.Auth.Authorize(u.id, u.repo.Name, auth.ActionRead, u.name) != nil {
		p = nil
	}
	writeJSON(w, http.StatusOK, unitJSON{u.repo.Name, u.name, u.version, p})
}

// unit authorizes r to do action to what it names, before saying anything
// of the repository.
func (h *Handler) unit(r *http.Request, action auth.Action) (unit, error) {
	var u unit
	if _, err := auth.Extract(r.Header); !errors.Is(err, auth.ErrNoCredentials) {
		if u.id, err = h.o.Auth.Authenticate(r); err != nil {
			return unit{}, err
		}
	}
	repo, asked := r.PathValue("repo"), r.PathValue("path")
	if asked == "" {
		asked = r.PathValue("name")
	}
	var ok bool
	if u.repo, ok = h.o.Repository(repo); !ok || u.repo.Type != config.TypeHosted {
		if err := h.o.Auth.Authorize(u.id, repo, action, asked); err != nil {
			return unit{}, err
		}
		return unit{}, fmt.Errorf("%w: no hosted repository %s", errNotFound, repo)
	}
	var err error
	if u.name, err = latest.AuthorizePackage(r.Context(), h.o.Store, h.o.Auth, u.id, u.repo, action, asked); err != nil {
		return unit{}, err
	}
	// As a hosted repository keys the version: a PyPI release "1.0.0" is
	// "1".
	u.version = provenance.ReleaseCoordinates(coord.Coordinates{Ecosystem: u.repo.Format, Name: u.name, Version: r.PathValue("version")}).Version
	if u.repo.Format == config.FormatNuGet {
		u.version = nuget.NormalizeVersion(u.version) // "1.0" is "1.0.0".
	}
	return u, admin.PropertyUnit(u.repo, u.version)
}

// readPatch reads a JSON merge patch (RFC 7396) of an object of strings: a
// string sets a property, null removes it, and one the patch does not name
// stays.
func readPatch(w http.ResponseWriter, r *http.Request) (meta.PropertyChange, error) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/merge-patch+json" && mt != "application/json" {
		return meta.PropertyChange{}, errMediaType
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return meta.PropertyChange{}, errTooLarge
	case err != nil:
		return meta.PropertyChange{}, fmt.Errorf("%w: the body could not be read", meta.ErrInvalid)
	}
	return decodePatch(b)
}

// decodePatch reads the tokens one by one: a map would take the last of two
// values of a key without a word. Its errors repeat no value.
func decodePatch(b []byte) (meta.PropertyChange, error) {
	bad := func(format string, args ...any) (meta.PropertyChange, error) {
		return meta.PropertyChange{}, fmt.Errorf("%w: "+format, append([]any{meta.ErrInvalid}, args...)...)
	}
	const shape = `the body must be one JSON object, {"key": "value", "key to remove": null}`
	if !utf8.Valid(b) {
		return bad("the body is not UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return bad(shape)
	}
	c := meta.PropertyChange{Set: meta.Properties{}}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		key, ok := t.(string)
		if err != nil || !ok {
			return bad(shape)
		}
		if err := meta.CheckPropertyKey(key); err != nil {
			return meta.PropertyChange{}, err
		}
		if seen[key] {
			return bad("property %s is given twice", key)
		}
		seen[key] = true
		switch v, err := dec.Token(); v := v.(type) {
		case string:
			c.Set[key] = v
		case nil:
			if err != nil {
				return bad(shape)
			}
			c.Remove = append(c.Remove, key)
		default:
			return bad("property %s: the value must be a string, or null to remove it", key)
		}
	}
	if _, err := dec.Token(); err != nil {
		return bad(shape)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return bad(shape)
	}
	return c, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// fail answers r with err.
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	var limited *auth.RateLimitedError
	status, msg := http.StatusInternalServerError, "internal error; the server log has the details"
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", limited.RetryAfter())
		status, msg = http.StatusTooManyRequests, limited.Message("too many failed attempts; retry later")
	case errors.Is(err, auth.ErrForbidden):
		// Not err's text: it has the name as the repository spells it, and
		// so would tell that there is one, and its format.
		status, msg = http.StatusForbidden, "forbidden: the token may not do this to the package"
	case errors.Is(err, auth.ErrUnauthenticated), errors.Is(err, auth.ErrInvalidToken):
		w.Header().Set("WWW-Authenticate", `Basic realm="`+auth.Realm+`"`)
		status, msg = http.StatusUnauthorized, "send a token that may read the package, or publish it to change its properties"
	case errors.Is(err, meta.ErrInvalid):
		status, msg = http.StatusBadRequest, strings.TrimPrefix(err.Error(), meta.ErrInvalid.Error()+": ")
	case errors.Is(err, errMediaType):
		status, msg = http.StatusUnsupportedMediaType, err.Error()
	case errors.Is(err, errTooLarge):
		status, msg = http.StatusRequestEntityTooLarge, err.Error()
	case errors.Is(err, admin.ErrContentReadOnly):
		// As a publish to it is answered.
		w.Header().Set("Allow", "GET, HEAD")
		status, msg = http.StatusMethodNotAllowed, admin.ErrContentReadOnly.Error()
	case errors.Is(err, errNotFound), errors.Is(err, meta.ErrNotFound), errors.Is(err, latest.ErrNotFound), errors.Is(err, admin.ErrNotFound):
		status, msg = http.StatusNotFound, errNotFound.Error()
	case r.Context().Err() != nil:
		return
	default:
		h.o.Logger.LogAttrs(r.Context(), slog.LevelError, "properties", slog.String("repo", r.PathValue("repo")), slog.String("error", err.Error()))
	}
	writeJSON(w, status, struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}{msg, format.ErrorCode(status)})
}
