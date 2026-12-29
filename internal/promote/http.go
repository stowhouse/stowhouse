package promote

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	formatpkg "github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
)

// CodeRefused is the code of a policy refusal (422), whose body also names
// the rule, the reason and the stage.
const CodeRefused = "refused"

// Path is the promotions endpoint: POST promotes, GET lists the log.
const Path = "/api/v1/promotions"

// FilesPath promotes generic files by path: POST a FilesRequest.
const FilesPath = Path + "/files"

// MaxBodyBytes bounds a promotion request body; a request is a few dozen
// bytes.
const MaxBodyBytes = 64 << 10

// MaxListLimit is the largest page of the log a caller may ask for.
const MaxListLimit = 500

// HandlerOptions configure a Handler.
type HandlerOptions struct {
	Service *Service
	// Auth authenticates requests with an Authorization header: any
	// credential a repository accepts, authorized per repository.
	Auth *auth.Authenticator
	// Sessions, when the web UI is on, authenticates requests without one
	// by their session cookie: an admin may promote, anyone else by their
	// roles on single repositories, and a viewer lists all. Nil without
	// the web UI.
	Sessions *session.Manager
	// TrustedProxies are the peers whose forwarding headers are believed,
	// for the audit events' client address.
	TrustedProxies []netip.Prefix
	// Logger receives failures (never a secret). Nil discards.
	Logger *slog.Logger
}

// Handler serves Path and FilesPath. Unlike the rest of /api/v1 (the admin API), it
// takes the credentials repositories take, so a CI job can promote with
// a token or workload identity that may read the source and write the
// target, without the admin scope. Responses are JSON with Cache-Control:
// no-store; errors are {"error": "..."}, and a policy refusal adds "rule",
// "reason" and "stage".
type Handler struct {
	svc      *Service
	auth     *auth.Authenticator
	sessions *session.Manager
	trusted  []netip.Prefix
	log      *slog.Logger
}

// NewHandler returns a Handler; it panics without a Service.
func NewHandler(o HandlerOptions) *Handler {
	if o.Service == nil {
		panic("promote: NewHandler needs a Service")
	}
	h := &Handler{svc: o.Service, auth: o.Auth, sessions: o.Sessions, trusted: o.TrustedProxies, log: o.Logger}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h
}

// Mount registers the routes through mount (pattern, handler).
func (h *Handler) Mount(mount func(pattern string, h http.Handler)) {
	mount("POST "+Path, http.HandlerFunc(h.promote))
	mount("GET "+Path, http.HandlerFunc(h.list))
	mount("POST "+FilesPath, http.HandlerFunc(h.promoteFiles))
}

// errUnauthenticated and errForbidden are the caller failures, answered
// 401 and 403.
var (
	errUnauthenticated = errors.New("not signed in: send a token or workload identity token, or a session cookie")
	errForbidden       = errors.New("forbidden: your role may not promote")
)

// caller authenticates r: by its Authorization header with Auth, or by
// its session cookie when the web UI is on. write is whether the request
// promotes (a session with no role to promote by may only list). It
// answers a refusal itself.
func (h *Handler) caller(w http.ResponseWriter, r *http.Request, write bool) (Caller, bool) {
	ip := audit.ClientIP(r, h.trusted)
	if r.Header.Get("Authorization") != "" || h.sessions == nil {
		if write {
			session.LimitBodyTime(w, r)
		}
		id, err := h.auth.Authenticate(r)
		var rl *auth.RateLimitedError
		switch {
		case errors.As(err, &rl):
			w.Header().Set("Retry-After", rl.RetryAfter())
			h.writeError(w, http.StatusTooManyRequests, rl.Message("too many failed attempts; retry later"))
			return Caller{}, false
		case err != nil:
			h.unauthenticated(w)
			return Caller{}, false
		}
		return Caller{Principal: id.Name(), OwnerUserID: id.OwnerUserID(), ClientIP: ip, Readable: h.auth.ReadableRepositories(id), Authorize: func(repo string, a auth.Action, path string) error {
			return h.auth.Authorize(id, repo, a, path)
		}}, true
	}
	id, err := h.sessions.Check(w, r)
	switch status, retry := session.Status(err); {
	case err == nil:
	case status == http.StatusUnauthorized:
		h.unauthenticated(w)
		return Caller{}, false
	default:
		if retry != "" {
			w.Header().Set("Retry-After", retry)
		}
		msg := err.Error()
		if status == http.StatusInternalServerError {
			h.log.LogAttrs(r.Context(), slog.LevelError, "promote: session", slog.String("error", msg))
			msg = "internal error; the server log has the details"
		}
		h.writeError(w, status, msg)
		return Caller{}, false
	}
	c, ok := SessionCaller(id, ip)
	if !ok || write && !api.MayPromote(id) {
		h.writeError(w, http.StatusForbidden, errForbidden.Error())
		return Caller{}, false
	}
	return c, true
}

// SessionCaller is the Caller of a signed-in user, for this Handler and the
// web UI: an admin may do everything; anyone else lists what they may read
// and promotes by their roles on the two repositories (ADR 0063, section
// 6). ok is false for a session that may read nothing at all.
func SessionCaller(id session.Identity, clientIP string) (c Caller, ok bool) {
	c = Caller{Principal: id.Principal, ClientIP: clientIP}
	if api.Authorize(id, api.ActionPromote) == nil {
		return c, true
	}
	c.Authorize = api.PromoteAuthorize(id)
	c.Readable = api.ReadableRepositories(id)
	if c.Readable != nil {
		c.Redact = func(reason string) string { return api.RedactReason(id, reason) }
	}
	return c, id.Principal != "" && (c.Readable == nil || id.Role == oidc.RoleNone && id.RepositoryRoles != nil)
}

func (h *Handler) unauthenticated(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="`+auth.Realm+`"`)
	h.writeError(w, http.StatusUnauthorized, errUnauthenticated.Error())
}

// promotionJSON is a promotion as the API shows it.
type promotionJSON struct {
	ID         int64      `json:"id"`
	From       string     `json:"from"`
	To         string     `json:"to"`
	Package    string     `json:"package"`
	Version    string     `json:"version"`
	Move       bool       `json:"move"`
	Replaced   bool       `json:"replaced"`
	Files      []fileJSON `json:"files"`
	PromotedAt time.Time  `json:"promoted_at"`
	PromotedBy string     `json:"promoted_by"`
}

type fileJSON struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	// SourcePath is a generic file's path in From, where it is another one.
	SourcePath string `json:"source_path,omitempty"`
}

func toPromotionJSON(p meta.Promotion) promotionJSON {
	out := promotionJSON{ID: p.ID, From: p.From, To: p.To, Package: p.Name, Version: p.Version, Move: p.Move,
		Replaced: p.Replaced, Files: make([]fileJSON, len(p.Files)), PromotedAt: p.Time, PromotedBy: p.Actor}
	for i, f := range p.Files {
		out.Files[i] = fileJSON{Path: f.Path, SHA256: f.Digest.Hex(), Size: f.Size, SourcePath: f.SourcePath}
	}
	return out
}

func filePaths(fs []meta.HostedFile) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Path
	}
	return out
}

// promote answers POST Path: 201 with the promotion, or the error.
func (h *Handler) promote(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	c, ok := h.caller(w, r, true)
	if !ok {
		return
	}
	req, status, err := readRequest(w, r, DecodeRequest)
	if err != nil {
		h.writeError(w, status, err.Error())
		return
	}
	res, err := h.svc.Promote(r.Context(), c, req)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		promotionJSON
		Superseded     []string `json:"superseded,omitempty"`
		Removed        []string `json:"removed,omitempty"`
		DistTags       []string `json:"dist_tags,omitempty"`
		DryRunFindings []string `json:"dry_run_findings,omitempty"`
		PolicyReason   string   `json:"policy_reason,omitempty"`
	}{toPromotionJSON(res.Promotion), filePaths(res.Superseded), filePaths(res.Removed), res.DistTags, res.DryRunFindings, res.PolicyReason})
}

// fileOutcomeJSON is what became of one file of a FilesRequest.
type fileOutcomeJSON struct {
	Path        string   `json:"path"`
	ToPath      string   `json:"to_path"`
	SHA256      string   `json:"sha256,omitempty"`
	Size        *int64   `json:"size,omitempty"`
	Status      string   `json:"status"`
	Replaced    bool     `json:"replaced,omitempty"`
	PromotionID int64    `json:"promotion_id,omitempty"`
	Error       string   `json:"error,omitempty"`
	Code        string   `json:"code,omitempty"`
	Rule        string   `json:"rule,omitempty"`
	Reason      string   `json:"reason,omitempty"`
	Stage       string   `json:"stage,omitempty"`
	DryRun      []string `json:"dry_run_findings,omitempty"`
}

// promoteFiles answers POST FilesPath: 200 when every file is in the target,
// otherwise the status of the first failure, with what became of each.
func (h *Handler) promoteFiles(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	c, ok := h.caller(w, r, true)
	if !ok {
		return
	}
	req, status, err := readRequest(w, r, DecodeFilesRequest)
	if err != nil {
		h.writeError(w, status, err.Error())
		return
	}
	answer := LongRequest(w)
	fs, err := h.svc.PromoteFiles(r.Context(), c, req)
	answer()
	if fs == nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		From      string            `json:"from"`
		To        string            `json:"to"`
		Move      bool              `json:"move"`
		Promoted  int               `json:"promoted"`
		Unchanged int               `json:"unchanged"`
		Error     string            `json:"error,omitempty"`
		Code      string            `json:"code,omitempty"`
		Files     []fileOutcomeJSON `json:"files"`
	}{From: req.From, To: req.To, Move: req.Move, Files: make([]fileOutcomeJSON, len(fs))}
	for i, f := range fs {
		j := fileOutcomeJSON{Path: f.Path, ToPath: f.ToPath, Status: f.Status, Replaced: f.Result.Promotion.Replaced,
			PromotionID: f.Result.Promotion.ID, DryRun: f.Result.DryRunFindings}
		if !f.File.Digest.IsZero() {
			j.SHA256, j.Size = f.File.Digest.Hex(), &f.File.Size
		}
		switch f.Status {
		case BuildPromoted:
			out.Promoted++
		case BuildUnchanged:
			out.Unchanged++
		case BuildFailed:
			var status int
			status, j.Error = Status(f.Err)
			j.Code = formatpkg.ErrorCode(status)
			if re, ok := errors.AsType[*RefusedError](f.Err); ok {
				j.Code, j.Rule, j.Reason, j.Stage = CodeRefused, re.Rule, re.Reason, re.Stage
			}
			h.logInternal(r, status, f.Err)
		}
		out.Files[i] = j
	}
	status = http.StatusOK
	if err != nil {
		status, out.Error = Status(err)
		out.Code = formatpkg.ErrorCode(status)
		if status == http.StatusUnprocessableEntity {
			out.Code = CodeRefused
		}
		out.Error = FilesError(fs, err)
	}
	writeJSON(w, status, out)
}

// filesAnswer is how long the answer of PromoteFiles may take to write.
const filesAnswer = time.Minute

// LongRequest lifts the server's write deadline, which is for quick
// endpoints, for as long as PromoteFiles may take. The function returned sets
// the one for writing the answer.
func LongRequest(w http.ResponseWriter) (answer func()) {
	c := http.NewResponseController(w)
	// Without an error to handle: a test's recorder has no deadline. The last
	// file started may take its own time.
	_ = c.SetWriteDeadline(time.Now().Add(maxFilesTime + fileTimeout + filesAnswer))
	return func() { _ = c.SetWriteDeadline(time.Now().Add(filesAnswer)) }
}

// FilesError says what the error of PromoteFiles means for the outcomes fs
// it came with, safe to show.
func FilesError(fs []FileOutcome, err error) string {
	_, why := Status(err)
	done := 0
	for _, f := range fs {
		if f.Status == BuildPromoted {
			done++
		}
	}
	switch {
	case done > 0:
		return "promoted in part, " + strconv.Itoa(done) + " of " + strconv.Itoa(len(fs)) +
			" files: " + why + "; what was promoted stays, and repeating the request promotes the rest once the cause is gone"
	case errors.Is(err, ErrStopped):
		return "nothing was promoted: " + why + "; name the folder's subfolders one by one"
	case len(fs) == 1:
		return why
	}
	return "nothing was promoted, files says what stands in the way; the first: " + why
}

// list answers GET Path: the log, newest first, filtered by repo (either
// side), package, before (an ID cursor) and limit.
func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	c, ok := h.caller(w, r, false)
	if !ok {
		return
	}
	q := r.URL.Query()
	f := meta.PromotionFilter{Repo: q.Get("repo"), Name: q.Get("package"), Limit: 50}
	for _, p := range []struct {
		name     string
		dst      *int64
		min, max int64
	}{{"before", &f.BeforeID, 1, 1<<63 - 1}, {"limit", nil, 1, MaxListLimit}} {
		if !q.Has(p.name) {
			continue
		}
		n, err := strconv.ParseInt(q.Get(p.name), 10, 64)
		if err != nil || n < p.min || n > p.max {
			h.writeError(w, http.StatusBadRequest, p.name+": must be an integer from "+strconv.FormatInt(p.min, 10)+" to "+strconv.FormatInt(p.max, 10))
			return
		}
		if p.dst != nil {
			*p.dst = n
		} else {
			f.Limit = int(n)
		}
	}
	ps, next, err := h.svc.List(r.Context(), c, f)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Promotions []promotionJSON `json:"promotions"`
		NextBefore int64           `json:"next_before,omitempty"`
	}{Promotions: make([]promotionJSON, len(ps)), NextBefore: next}
	for i, p := range ps {
		out.Promotions[i] = toPromotionJSON(p)
	}
	writeJSON(w, http.StatusOK, out)
}

// readRequest reads a request from an application/json body of at most
// MaxBodyBytes with decode. It returns the status of a refusal.
func readRequest[T any](w http.ResponseWriter, r *http.Request, decode func([]byte) (T, error)) (req T, status int, err error) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		return req, http.StatusUnsupportedMediaType, errors.New("the body must be application/json")
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return req, http.StatusRequestEntityTooLarge, errors.New("the body is larger than 64 KiB")
		}
		return req, http.StatusBadRequest, errors.New("the body could not be read")
	}
	if req, err = decode(b); err != nil {
		return req, http.StatusBadRequest, err
	}
	return req, 0, nil
}

// DecodeRequest parses a promotion request: one JSON object with only
// the fields of Request, each of its type, and nothing after it.
func DecodeRequest(b []byte) (Request, error) { return decodeObject[Request](b) }

// DecodeFilesRequest is DecodeRequest for a FilesRequest.
func DecodeFilesRequest(b []byte) (FilesRequest, error) { return decodeObject[FilesRequest](b) }

func decodeObject[T any](b []byte) (T, error) {
	var req, none T
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return none, errors.New("the body is not a promotion request: " + err.Error())
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return none, errors.New("the body is not a promotion request: data after the object")
	}
	return req, nil
}

// Status maps an error from Promote or List to the HTTP status a front end
// answers and a message safe to show: 403 for a denial (the caller
// authenticated, so never 401), 422 for a policy refusal, 400, 404 and
// 409 for ErrInvalid, ErrNotFound and ErrConflict, 503 for ErrStopped, and 500 with a generic
// message for anything else, whose error the caller should log.
func Status(err error) (int, string) {
	var de *auth.DeniedError
	var re *RefusedError
	switch {
	case errors.As(err, &de):
		return http.StatusForbidden, "forbidden: " + de.Error()
	case errors.As(err, &re):
		return http.StatusUnprocessableEntity, "refused by policy rule " + re.Rule + " of repository " + re.Repo + ": " + re.Reason
	case errors.Is(err, ErrInvalid):
		return http.StatusBadRequest, strings.TrimPrefix(err.Error(), "promote: ")
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, strings.TrimPrefix(err.Error(), "promote: ")
	case errors.Is(err, ErrConflict):
		return http.StatusConflict, strings.TrimPrefix(err.Error(), "promote: ")
	case errors.Is(err, ErrStopped):
		return http.StatusServiceUnavailable, strings.TrimPrefix(err.Error(), "promote: ")
	}
	return http.StatusInternalServerError, "internal error; the server log has the details"
}

// fail answers an error from Service.
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	status, msg := Status(err)
	if re, ok := errors.AsType[*RefusedError](err); ok {
		writeJSON(w, status, struct {
			Error  string `json:"error"`
			Code   string `json:"code"`
			Rule   string `json:"rule"`
			Reason string `json:"reason"`
			Stage  string `json:"stage"`
		}{msg, CodeRefused, re.Rule, re.Reason, re.Stage})
		return
	}
	h.logInternal(r, status, err)
	h.writeError(w, status, msg)
}

// logInternal logs err when Status hides it.
func (h *Handler) logInternal(r *http.Request, status int, err error) {
	if status == http.StatusInternalServerError && r.Context().Err() == nil {
		h.log.LogAttrs(r.Context(), slog.LevelError, "promote: request failed",
			slog.String("method", r.Method), slog.String("error", err.Error()))
	}
}

func (h *Handler) writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}{msg, formatpkg.ErrorCode(status)})
}

// writeJSON writes v. encoding/json escapes <, > and &, so a response a
// browser were tricked into rendering carries no markup.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
