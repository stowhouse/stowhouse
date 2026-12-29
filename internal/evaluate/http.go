package evaluate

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
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Path is the evaluation endpoint, NearestPath that of the search for the
// nearest allowed version (ADR 0133).
const (
	Path        = "/api/v1/policy/evaluate"
	NearestPath = "/api/v1/policy/nearest"
)

// MaxBodyBytes bounds a request body: MaxItems coordinates of the longest
// names in use fit several times.
const MaxBodyBytes = 1 << 20

// Chunks splits the coordinates cs into requests: few enough versions for the server to
// answer within its time, and well under its limit of bytes.
func Chunks(cs []string, fetch bool) func(func([]string) bool) {
	most := MaxItems / 2
	if fetch {
		most = MaxFetchItems / 2
	}
	return func(yield func([]string) bool) {
		start, size := 0, 0
		for i, c := range cs {
			// Six bytes a byte, as JSON escapes a control character.
			n := 6*len(c) + 3
			if i > start && (i-start == most || size+n > MaxBodyBytes/2) {
				if !yield(cs[start:i]) {
					return
				}
				start, size = i, 0
			}
			size += n
		}
		if start < len(cs) {
			yield(cs[start:])
		}
	}
}

// retryAfter is the Retry-After of a 503, in seconds.
const retryAfter = "5"

// writeTimeout is what the response may take after the slowest evaluation.
const writeTimeout = slotWait + Timeout + 30*time.Second

// HandlerOptions configure a Handler.
type HandlerOptions struct {
	Service *Service
	// Auth authenticates every request: any credential a repository
	// accepts, which must be able to read the repository asked about.
	Auth *auth.Authenticator
	// TrustedProxies are the peers whose forwarding headers are believed.
	TrustedProxies []netip.Prefix
	// Logger receives one line per evaluation. Nil discards.
	Logger *slog.Logger
}

// Handler serves Path and NearestPath. Like promotion's, and unlike the admin API's, its
// credentials are those of repositories, so that a CI job asks with the
// token it installs with. It takes no session cookie: nothing in the web
// UI asks. Errors are {"error": "...", "code": "..."}.
type Handler struct {
	o HandlerOptions
}

// NewHandler returns a Handler; it panics without a Service.
func NewHandler(o HandlerOptions) *Handler {
	if o.Service == nil {
		panic("evaluate: NewHandler needs a Service")
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	return &Handler{o: o}
}

// Mount registers the routes through mount (pattern, handler).
func (h *Handler) Mount(mount func(pattern string, h http.Handler)) {
	mount("POST "+Path, http.HandlerFunc(h.evaluate))
	mount("POST "+NearestPath, http.HandlerFunc(h.nearest))
}

// requestJSON is the request body.
type requestJSON struct {
	Repo string `json:"repo"`
	// Coordinates are what ParseItem reads.
	Coordinates []string `json:"coordinates"`
	Fetch       bool     `json:"fetch"`
}

// Response is the response body.
type Response struct {
	Repo string `json:"repo"`
	// Fetch is whether the upstream was asked for metadata.
	Fetch bool `json:"fetch"`
	// Results are in the order of the request's coordinates.
	Results []Result `json:"results"`
}

// NearestRequest is the request body of NearestPath.
type NearestRequest struct {
	Repo string `json:"repo"`
	// Coordinates are those of the version to replace.
	Coordinates string `json:"coordinates"`
	Fetch       bool   `json:"fetch"`
}

// NearestResponse is the response body of NearestPath.
type NearestResponse struct {
	Repo  string `json:"repo"`
	Fetch bool   `json:"fetch"`
	Neighbours
}

// begin authenticates r and reads its body into body; repo is what the body
// says of the repository, which the caller must be able to read. ok is
// false when r has been answered.
func (h *Handler) begin(w http.ResponseWriter, r *http.Request, body any, repo func() string) (c Caller, ip string, ok bool) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(writeTimeout))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	session.LimitBodyTime(w, r)
	id, err := h.o.Auth.Authenticate(r)
	var rl *auth.RateLimitedError
	switch {
	case errors.As(err, &rl):
		w.Header().Set("Retry-After", rl.RetryAfter())
		writeError(w, http.StatusTooManyRequests, rl.Message("too many failed attempts; retry later"))
		return c, "", false
	case err != nil:
		// Also where anonymous read is on: an evaluation costs more than
		// the read it asks about.
		w.Header().Set("WWW-Authenticate", `Basic realm="`+auth.Realm+`"`)
		writeError(w, http.StatusUnauthorized, "send a token that may read the repository")
		return c, "", false
	}
	if status, err := readRequest(w, r, body); err != nil {
		writeError(w, status, err.Error())
		return c, "", false
	}
	// Before the repository is looked up: a token is told the same of one
	// it may not read and of one that does not exist.
	if err := h.o.Auth.Authorize(id, repo(), auth.ActionRead, ""); err != nil {
		writeError(w, http.StatusForbidden, "forbidden: "+err.Error())
		return c, "", false
	}
	ip = audit.ClientIP(r, h.o.TrustedProxies)
	return Caller{Identity: id, RemoteAddr: remoteAddr(ip, r.RemoteAddr), Host: r.Host,
		Limited: h.o.Auth.ReadableRepositories(id) != nil}, ip, true
}

// failed answers an error of the Service, if err is one, and reports
// whether the request is over.
func failed(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case r.Context().Err() != nil:
	case err == nil:
		return false
	case errors.Is(err, ErrBusy):
		w.Header().Set("Retry-After", retryAfter)
		writeError(w, http.StatusServiceUnavailable, err.Error())
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	default:
		writeError(w, http.StatusBadRequest, err.Error())
	}
	return true
}

func (h *Handler) nearest(w http.ResponseWriter, r *http.Request) {
	var body NearestRequest
	c, ip, ok := h.begin(w, r, &body, func() string { return body.Repo })
	if !ok {
		return
	}
	i, err := ParseItem(body.Coordinates)
	if err != nil {
		writeError(w, http.StatusBadRequest, "coordinates: "+err.Error())
		return
	}
	start := time.Now()
	res, err := h.o.Service.Nearest(r.Context(), c, body.Repo, i, body.Fetch)
	if failed(w, r, err) {
		return
	}
	h.o.Logger.LogAttrs(r.Context(), slog.LevelInfo, "nearest allowed version searched",
		slog.String("repo", body.Repo), slog.String("principal", c.Identity.Name()), slog.String("client_ip", ip),
		slog.Bool("fetch", body.Fetch), slog.String("coordinates", i.String()), slog.String("outcome", string(res.Asked.Outcome)),
		slog.String("nearest", res.Nearest), slog.Int("judged", len(res.Judged)), slog.Duration("took", time.Since(start)))
	writeJSON(w, http.StatusOK, NearestResponse{Repo: body.Repo, Fetch: body.Fetch, Neighbours: res})
}

func (h *Handler) evaluate(w http.ResponseWriter, r *http.Request) {
	var body requestJSON
	c, ip, ok := h.begin(w, r, &body, func() string { return body.Repo })
	if !ok {
		return
	}
	req := Request{Repo: body.Repo, Fetch: body.Fetch}
	if len(body.Coordinates) <= MaxItems {
		for n, s := range body.Coordinates {
			i, err := ParseItem(s)
			if err != nil {
				writeError(w, http.StatusBadRequest, "coordinates["+strconv.Itoa(n)+"]: "+err.Error())
				return
			}
			req.Items = append(req.Items, i)
		}
	} else {
		req.Items = make([]Item, len(body.Coordinates)) // Evaluate says how many there may be.
	}
	start := time.Now()
	res, err := h.o.Service.Evaluate(r.Context(), c, req)
	if failed(w, r, err) {
		return
	}
	counts := map[Outcome]int{}
	for _, x := range res {
		counts[x.Outcome]++
	}
	h.o.Logger.LogAttrs(r.Context(), slog.LevelInfo, "policy evaluated on request",
		slog.String("repo", req.Repo), slog.String("principal", c.Identity.Name()), slog.String("client_ip", ip),
		slog.Bool("fetch", req.Fetch), slog.Int("coordinates", len(res)), slog.Int("allowed", counts[Allowed]),
		slog.Int("refused", counts[Refused]), slog.Int("unknown", counts[Unknown]), slog.Duration("took", time.Since(start)))
	writeJSON(w, http.StatusOK, Response{Repo: req.Repo, Fetch: req.Fetch, Results: res})
}

// remoteAddr is the peer address of the in-process requests: the client's,
// since they carry none of the forwarding headers that named it.
func remoteAddr(ip, peer string) string {
	if a, err := netip.ParseAddr(ip); err == nil {
		return netip.AddrPortFrom(a, 0).String()
	}
	return peer
}

// readRequest reads the body into req: one JSON object with only its
// fields. It returns the status of a refusal.
func readRequest(w http.ResponseWriter, r *http.Request, req any) (status int, err error) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		return http.StatusUnsupportedMediaType, errors.New("the body must be application/json")
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return http.StatusRequestEntityTooLarge, errors.New("the body is larger than 1 MiB")
		}
		return http.StatusBadRequest, errors.New("the body could not be read")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(req); err != nil {
		return http.StatusBadRequest, errors.New("the body is not an evaluation request: " + err.Error())
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return http.StatusBadRequest, errors.New("the body is not an evaluation request: data after the object")
	}
	return 0, nil
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}{msg, format.ErrorCode(status)})
}

// writeJSON writes v; encoding/json escapes <, > and &.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
