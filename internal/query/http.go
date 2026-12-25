package query

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"strings"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

const (
	// Path takes a query.
	Path = "/api/v1/query"
	// FieldsPath lists what a query can name.
	FieldsPath = Path + "/fields"
	// PropertiesPath changes the properties of what a query selects.
	PropertiesPath = Path + "/properties"
	// MaxBodyBytes bounds a request: a condition, and the properties of a
	// version with every character escaped.
	MaxBodyBytes = 96 << 10
)

// HandlerOptions configure a Handler.
type HandlerOptions struct {
	Service        *Service
	Auth           *auth.Authenticator
	TrustedProxies []netip.Prefix
	Logger         *slog.Logger
}

// Handler serves Path and what is below it with the credentials
// repositories take, or none: a caller is answered from the repositories it
// may read, which without credentials are those read anonymously. A session
// is no credential here, so no other site can write with one. Errors are
// {"error": "...", "code": "..."}.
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
	mount("POST "+Path, http.HandlerFunc(h.run))
	mount("GET "+FieldsPath, http.HandlerFunc(h.fields))
	mount("POST "+PropertiesPath, http.HandlerFunc(h.annotate))
}

// errMediaType is answered 415 and errTooLarge 413.
var (
	errMediaType = errors.New("the body must be application/json")
	errTooLarge  = errors.New("the body is too large")
)

// caller authenticates r. Without credentials it is whoever reads
// anonymously.
func (h *Handler) caller(r *http.Request) (Caller, error) {
	var id auth.Identity
	if _, err := auth.Extract(r.Header); !errors.Is(err, auth.ErrNoCredentials) {
		if id, err = h.o.Auth.Authenticate(r); err != nil {
			return Caller{}, err
		}
	}
	return Caller{Principal: id.Name(), OwnerUserID: id.OwnerUserID(), ClientIP: audit.ClientIP(r, h.o.TrustedProxies),
		Authorize: func(repo string, a auth.Action, path string) error { return h.o.Auth.Authorize(id, repo, a, path) },
		Whole:     func(repo string) bool { return h.o.Auth.ReadsWhole(id, repo) }}, nil
}

// read reads the JSON object of a request into v.
func read(w http.ResponseWriter, r *http.Request, v any) error {
	session.LimitBodyTime(w, r)
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return errMediaType
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return errTooLarge
	case err != nil:
		return invalid("the body could not be read")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return invalid("the body: %v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return invalid("the body has data after the object")
	}
	return nil
}

func (h *Handler) run(w http.ResponseWriter, r *http.Request) {
	var req Request
	c, err := h.caller(r)
	if err == nil {
		err = read(w, r, &req)
	}
	var res Result
	if err == nil {
		res, err = h.o.Service.Run(r.Context(), c, req)
	}
	if err == nil && len(res.Rows) == 0 && c.Principal == "" && len(h.o.Service.repos(c)) == 0 {
		// Nothing is read anonymously: say that a token is wanted rather
		// than that nothing matches.
		err = auth.ErrUnauthenticated
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) annotate(w http.ResponseWriter, r *http.Request) {
	var req BulkRequest
	c, err := h.caller(r)
	if err == nil && c.Principal == "" {
		err = auth.ErrUnauthenticated
	}
	if err == nil {
		err = read(w, r, &req)
	}
	var res BulkResult
	if err == nil {
		res, err = h.o.Service.Annotate(r.Context(), c, req)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type fieldJSON struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Sortable bool     `json:"sortable,omitempty"`
	About    string   `json:"about,omitempty"`
	Fields   []string `json:"fields,omitempty"`
}

type entityJSON struct {
	Name      string      `json:"name"`
	Fields    []fieldJSON `json:"fields"`
	Relations []fieldJSON `json:"relations"`
	Select    []string    `json:"select"`
}

var typeNames = map[meta.QueryType]string{meta.QueryText: "text", meta.QueryInt: "number", meta.QueryTime: "time", meta.QueryDigest: "sha256"}

// Describe lists the entities with their fields and relations: what the
// documentation of the language is generated from, and what a client shows.
func Describe() any {
	var out []entityJSON
	for _, entity := range meta.QueryEntities {
		e := entityJSON{Name: entity, Select: Selectable(entity)}
		for _, f := range meta.QueryFields(entity) {
			name := f.Name
			if f.Keyed {
				name += ".<key>"
			}
			e.Fields = append(e.Fields, fieldJSON{Name: name, Type: typeNames[f.Type], Sortable: f.Sortable, About: f.Doc})
		}
		for _, rel := range meta.QueryRelations(entity) {
			scope, _ := meta.QueryRelation(entity, rel)
			r := fieldJSON{Name: rel, Type: "relation"}
			for _, f := range meta.QueryFields(scope) {
				r.Fields = append(r.Fields, f.Name)
			}
			e.Relations = append(e.Relations, r)
		}
		out = append(out, e)
	}
	return struct {
		Entities []entityJSON `json:"entities"`
	}{out}
}

// fields answers FieldsPath. It tells nothing of what is stored.
func (h *Handler) fields(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, Describe())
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
	var syntax *SyntaxError
	status, msg := http.StatusInternalServerError, "internal error; the server log has the details"
	var offset *int
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", limited.RetryAfter())
		status, msg = http.StatusTooManyRequests, limited.Message("too many failed attempts; retry later")
	case errors.Is(err, auth.ErrForbidden):
		status, msg = http.StatusForbidden, "forbidden"
	case errors.Is(err, auth.ErrUnauthenticated), errors.Is(err, auth.ErrInvalidToken):
		w.Header().Set("WWW-Authenticate", `Basic realm="`+auth.Realm+`"`)
		status, msg = http.StatusUnauthorized, "send a token that may read a repository"
	case errors.As(err, &syntax):
		status, msg, offset = http.StatusBadRequest, "where: "+syntax.Error(), &syntax.Offset
	case errors.Is(err, meta.ErrInvalid):
		status, msg = http.StatusBadRequest, strings.TrimPrefix(strings.TrimPrefix(err.Error(), meta.ErrInvalid.Error()+": "), "query: ")
	case errors.Is(err, ErrHidden):
		status, msg = http.StatusBadRequest, strings.TrimPrefix(ErrHidden.Error(), "query: ")
	case errors.Is(err, meta.ErrQueryTimeout):
		status, msg = http.StatusBadRequest, "the query took too long and was given up; add a condition on the repository, the package, the sha256 or a property"
	case errors.Is(err, ErrBusy):
		w.Header().Set("Retry-After", "1")
		status, msg = http.StatusTooManyRequests, strings.TrimPrefix(ErrBusy.Error(), "query: ")
	case errors.Is(err, errMediaType):
		status, msg = http.StatusUnsupportedMediaType, err.Error()
	case errors.Is(err, errTooLarge):
		status, msg = http.StatusRequestEntityTooLarge, err.Error()
	case r.Context().Err() != nil:
		return
	default:
		h.o.Logger.LogAttrs(r.Context(), slog.LevelError, "query", slog.String("error", err.Error()))
	}
	writeJSON(w, status, struct {
		Error string `json:"error"`
		Code  string `json:"code"`
		// Offset is the byte of where the trouble starts at.
		Offset *int `json:"offset,omitempty"`
	}{msg, format.ErrorCode(status), offset})
}
