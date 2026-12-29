package agentrun

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
)

const (
	// Path makes and lists agent runs.
	Path = "/api/v1/agent-runs"
	// RunPath is one of them.
	RunPath = Path + "/{id}"
	// maxBody bounds the request for a run.
	maxBody = 64 << 10
)

// HandlerOptions configure a Handler.
type HandlerOptions struct {
	Service *Service
	Auth    *auth.Authenticator
	// Sessions, when the web UI is on, lets a signed-in user list and revoke.
	Sessions *session.Manager
	// RepositoryRoles is auth.repository_roles.enabled.
	RepositoryRoles bool
	TrustedProxies  []netip.Prefix
	Logger          *slog.Logger
}

// Handler serves Path and RunPath. A run is made with a token repositories
// take, never with a session: a run needs a parent that can be found again
// and checked at each use. Runs are listed and revoked with either.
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
	for pattern, serve := range map[string]func(http.ResponseWriter, *http.Request) error{
		"POST " + Path:      h.create,
		"GET " + Path:       h.list,
		"GET " + RunPath:    h.get,
		"DELETE " + RunPath: h.revoke,
	} {
		mount(pattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := serve(w, r); err != nil {
				h.fail(w, r, err)
			}
		}))
	}
}

// runJSON is a run as the API shows it: never its digests.
type runJSON struct {
	ID           int64     `json:"id"`
	AgentName    string    `json:"agent_name"`
	RunID        string    `json:"run_id"`
	Principal    string    `json:"principal"`
	Owner        int64     `json:"owner,omitempty"`
	Repositories []string  `json:"repositories"`
	Scopes       []string  `json:"scopes"`
	Paths        []string  `json:"paths"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	RevokedAt    time.Time `json:"revoked_at,omitzero"`
	RevokedBy    string    `json:"revoked_by,omitempty"`
	// Active is whether it is neither revoked nor expired. What made it may
	// have ended all the same.
	Active bool `json:"active"`
}

func (h *Handler) json(r meta.AgentRun) runJSON {
	return runJSON{ID: r.ID, AgentName: r.AgentName, RunID: r.RunID, Principal: r.Principal, Owner: r.OwnerUserID,
		Repositories: r.Repositories, Scopes: r.Scopes, Paths: append([]string{}, r.Paths...), CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt,
		RevokedAt: r.RevokedAt, RevokedBy: r.RevokedBy, Active: r.Active(h.o.Service.o.Now())}
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) error {
	session.LimitBodyTime(w, r)
	id, err := h.o.Auth.Authenticate(r)
	if err != nil {
		return err
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return &Error{Status: http.StatusUnsupportedMediaType, Msg: "the body must be application/json"}
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
		return &Error{Status: http.StatusRequestEntityTooLarge, Msg: "the body is larger than 64 KiB"}
	} else if err != nil {
		return invalid("", "the body could not be read")
	}
	var req Request
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return invalid("", "the body is not a request for an agent run: %v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return invalid("", "the body has data after the object")
	}
	run, token, err := h.o.Service.Create(r.Context(), id, audit.ClientIP(r, h.o.TrustedProxies), req)
	if err != nil {
		return err
	}
	w.Header().Set("Location", Path+"/"+strconv.FormatInt(run.ID, 10))
	writeJSON(w, http.StatusCreated, struct {
		runJSON
		Token string `json:"token"`
	}{h.json(run), token})
	return nil
}

// caller authenticates a request that lists or revokes: by its Authorization
// header, else by its session. Who sees whose runs is who sees whose tokens
// (ADR 0063), and a token also has the runs made with it.
func (h *Handler) caller(w http.ResponseWriter, r *http.Request) (Caller, error) {
	c := Caller{ClientIP: audit.ClientIP(r, h.o.TrustedProxies)}
	if r.Header.Get("Authorization") == "" && h.o.Sessions != nil {
		id, err := h.o.Sessions.Check(w, r)
		if err != nil {
			return Caller{}, err
		}
		c.Principal = id.Principal
		if c.SeesAll, c.SeesOwner, err = api.SeesTokens(h.o.RepositoryRoles, id); err != nil {
			return Caller{}, forbidden("your role may not see agent runs")
		}
		c.RevokesAll = id.Role == oidc.RoleAdmin
		if !c.RevokesAll && api.OwnTokensOnly(h.o.RepositoryRoles, id) {
			c.RevokesOwner = id.UserID
		}
		return c, nil
	}
	id, err := h.o.Auth.Authenticate(r)
	if err != nil {
		return Caller{}, err
	}
	if id.AgentRun().ID != 0 {
		return Caller{}, forbidden("the token of an agent run may not list or revoke agent runs")
	}
	t := id.Token()
	c.Principal, c.Token, c.OwnerUserID = t.Name, true, t.OwnerUserID
	as := session.Identity{Principal: t.Name, Via: session.ViaToken, OwnerUserID: t.OwnerUserID}
	switch {
	case t.Admin:
		as.Role, c.RevokesAll = oidc.RoleAdmin, true
	case t.Viewer:
		as.Role = oidc.RoleViewer
	default:
		return c, nil
	}
	if c.SeesAll, c.SeesOwner, err = api.SeesTokens(h.o.RepositoryRoles, as); err != nil {
		return Caller{}, forbidden("your token may not see agent runs")
	}
	return c, nil
}

// parseList reads the query of a list.
func parseList(q url.Values, now time.Time) (meta.AgentRunFilter, error) {
	f := meta.AgentRunFilter{Limit: DefaultListLimit}
	for _, k := range slices.Sorted(maps.Keys(q)) {
		v := q[k][0]
		if len(q[k]) != 1 {
			return f, invalid(k, "is given more than once")
		}
		switch k {
		case "agent_name", "run_id":
			limit, to := meta.MaxAgentName, &f.AgentName
			if k == "run_id" {
				limit, to = meta.MaxAgentRunID, &f.RunID
			}
			if v != "" && !meta.ValidAgentLabel(v, limit) {
				return f, invalid(k, "is not a label an agent run can have")
			}
			*to = v
		case "active":
			on, err := strconv.ParseBool(v)
			if err != nil {
				return f, invalid(k, "must be true or false")
			}
			if on {
				f.ActiveAt = now
			}
		case "before":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 1 {
				return f, invalid(k, "must be a number from 1 to %d", int64(1<<63-1))
			}
			f.BeforeID = n
		case "limit":
			n, err := strconv.ParseInt(v, 10, 32)
			if err != nil || n < 1 || n > MaxListLimit {
				return f, invalid(k, "must be a number from 1 to %d", MaxListLimit)
			}
			f.Limit = int(n)
		default:
			return f, invalid("", "the parameters are agent_name, run_id, active, before and limit")
		}
	}
	return f, nil
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) error {
	c, err := h.caller(w, r)
	if err != nil {
		return err
	}
	f, err := parseList(r.URL.Query(), h.o.Service.o.Now())
	if err != nil {
		return err
	}
	p, err := h.o.Service.List(r.Context(), c, f)
	if err != nil {
		return err
	}
	out := struct {
		AgentRuns  []runJSON `json:"agent_runs"`
		NextBefore int64     `json:"next_before,omitempty"`
	}{make([]runJSON, len(p.Runs)), p.Next}
	for i, run := range p.Runs {
		out.AgentRuns[i] = h.json(run)
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request) error {
	return h.one(w, r, h.o.Service.Get)
}

func (h *Handler) revoke(w http.ResponseWriter, r *http.Request) error {
	return h.one(w, r, h.o.Service.Revoke)
}

func (h *Handler) one(w http.ResponseWriter, r *http.Request, do func(context.Context, Caller, int64) (meta.AgentRun, error)) error {
	c, err := h.caller(w, r)
	if err != nil {
		return err
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		return errNotFound
	}
	run, err := do(r.Context(), c, id)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, h.json(run))
	return nil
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
	var known *Error
	var limited *auth.RateLimitedError
	out := struct {
		Error string `json:"error"`
		Field string `json:"field,omitempty"`
		Code  string `json:"code"`
	}{}
	var status int
	switch {
	case errors.As(err, &known):
		status, out.Error, out.Field = known.Status, known.Msg, known.Field
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "60")
		}
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", limited.RetryAfter())
		status, out.Error = http.StatusTooManyRequests, limited.Message("too many failed attempts; retry later")
	case errors.Is(err, auth.ErrInvalidToken), errors.Is(err, auth.ErrNoCredentials), errors.Is(err, session.ErrUnauthenticated):
		w.Header().Set("WWW-Authenticate", `Basic realm="`+auth.Realm+`"`)
		status, out.Error = http.StatusUnauthorized, "send a token that repositories take; to list and revoke, a web UI session does too"
	case r.Context().Err() != nil:
		return
	default:
		if status, _ = session.Status(err); status != http.StatusInternalServerError {
			out.Error = err.Error()
			break
		}
		out.Error = "internal error; the server log has the details"
		h.o.Logger.LogAttrs(r.Context(), slog.LevelError, "agentrun: request failed", slog.String("method", r.Method), slog.String("error", err.Error()))
	}
	out.Code = format.ErrorCode(status)
	writeJSON(w, status, out)
}
