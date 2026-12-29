package mcp

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Path is where a server is asked over HTTP.
const Path = "/mcp"

const (
	// maxBodyBytes bounds a request: a lockfile of maxLockfile bytes, as
	// JSON escapes it.
	maxBodyBytes = 2 << 20
	// writeTimeout is what an answer may take from the request on.
	writeTimeout = ToolTimeout + 30*time.Second
)

// Headers of the transport.
const (
	headerVersion = "Mcp-Protocol-Version"
	headerMethod  = "Mcp-Method"
	headerName    = "Mcp-Name"
)

// HTTPOptions configure an HTTPHandler.
type HTTPOptions struct {
	Server *Server
	// API is the server's own handler, which the tools ask in process.
	API http.Handler
	// Auth authenticates every request, by any credential a repository
	// takes.
	Auth *auth.Authenticator
	// BaseURL is server.base_url: a browser's request is taken from its
	// origin alone, and from none when it is "".
	BaseURL string
	// TrustedProxies are the peers whose forwarding headers are believed.
	TrustedProxies []netip.Prefix
	// Logger receives one line per call of a tool. Nil discards.
	Logger *slog.Logger
}

// HTTPHandler serves the streamable HTTP transport at Path, without
// sessions: every POST is answered on its own, with one JSON document.
type HTTPHandler struct {
	o      HTTPOptions
	origin string
}

// NewHTTPHandler returns an HTTPHandler.
func NewHTTPHandler(o HTTPOptions) *HTTPHandler {
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	h := &HTTPHandler{o: o}
	if o.BaseURL != "" {
		h.origin = originOf(o.BaseURL)
	}
	return h
}

// Mount registers the route through mount (pattern, handler). The mux
// answers another method with 405, as the transport asks for a server
// without streams and sessions.
func (h *HTTPHandler) Mount(mount func(pattern string, h http.Handler)) { mount("POST "+Path, h) }

// originOf is the origin of the URL s as a browser writes it, or "".
func originOf(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	switch {
	case port != "" && port != map[string]string{"http": "80", "https": "443"}[scheme]:
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	return scheme + "://" + host
}

// ServeHTTP answers one message.
func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(writeTimeout))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	session.LimitBodyTime(w, r)
	// Against DNS rebinding: a page of another site whose name leads here.
	for _, o := range r.Header.Values("Origin") {
		if h.origin == "" || originOf(o) != h.origin {
			refuse(w, http.StatusForbidden, "requests from this origin are not taken")
			return
		}
	}
	// What the tools ask with is what is authenticated here: the
	// Authorization header, and never the web UI's cookie.
	as := asCaller{h: h.o.API, r: r}
	id, err := h.o.Auth.Authenticate(as.request(r.Context(), http.MethodPost, Path, nil, http.NoBody))
	var rl *auth.RateLimitedError
	switch {
	case errors.As(err, &rl):
		w.Header().Set("Retry-After", rl.RetryAfter())
		refuse(w, http.StatusTooManyRequests, rl.Message("too many failed attempts; retry later"))
		return
	case err != nil:
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+auth.Realm+`"`)
		refuse(w, http.StatusUnauthorized, "send a token of this registry as a bearer token")
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		refuse(w, http.StatusUnsupportedMediaType, "the body must be application/json")
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			refuse(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the body is larger than %d MiB", maxBodyBytes>>20))
			return
		}
		refuse(w, http.StatusBadRequest, "the body could not be read")
		return
	}
	m, k, bad := parse(b)
	if bad != nil {
		write(w, http.StatusBadRequest, answer(m.ID, nil, bad))
		return
	}
	version, bad := httpVersion(r.Header, m, k)
	if bad != nil {
		write(w, http.StatusBadRequest, answer(m.ID, nil, bad))
		return
	}
	if k != kindRequest {
		// Nothing a client says without asking changes anything here. What
		// it wants cancelled it ends by closing the request.
		w.WriteHeader(http.StatusAccepted)
		return
	}
	start := time.Now()
	c := &call{message: m, version: version, api: as, done: func(tool string, failed bool) {
		h.o.Logger.LogAttrs(r.Context(), slog.LevelInfo, "mcp tool called", slog.String("tool", tool), slog.String("principal", id.Name()),
			slog.String("client_ip", audit.ClientIP(r, h.o.TrustedProxies)), slog.Bool("failed", failed), slog.Duration("took", time.Since(start)))
	}}
	res, bad := h.o.Server.answer(r.Context(), c)
	if r.Context().Err() != nil {
		return
	}
	status := http.StatusOK
	if bad != nil && c.modern() {
		status = http.StatusBadRequest
		if bad.Code == codeMethodNotFound {
			status = http.StatusNotFound
		}
	}
	write(w, status, answer(m.ID, res, bad))
}

// httpVersion returns the protocol version m is of, whose headers must say
// what its body does.
func httpVersion(hdr http.Header, m message, k kind) (string, *rpcError) {
	named := hdr.Values(headerVersion)
	if len(named) > 1 {
		return "", failf(codeHeaderMismatch, "there is more than one %s header", headerVersion)
	}
	header := strings.Join(named, "")
	if k != kindRequest {
		if header != "" && !slices.Contains(Versions, header) {
			return "", unsupported(header)
		}
		return header, nil
	}
	meta, bad := metaOf(m.Params)
	if bad != nil {
		return "", bad
	}
	if !meta.present {
		switch {
		case m.Method == "initialize":
			return handshakeVersions[0], nil
		case slices.Contains(handshakeVersions, header):
			return header, nil
		case header == "" && m.Method != "server/discover":
			return "", failf(codeInvalidRequest, "the request names no protocol version: send %s, or _meta %q; %s are supported", headerVersion, metaVersion, strings.Join(Versions, ", "))
		case header != "" && header != Version20260728:
			return "", unsupported(header)
		}
		return "", failf(codeInvalidParams, "_meta %q is missing", metaVersion)
	}
	if header != meta.version {
		return "", failf(codeHeaderMismatch, "the %s header does not have the protocol version of the request", headerVersion)
	}
	if bad := checkModern(meta, m.Params); bad != nil {
		return "", bad
	}
	if v := hdr.Values(headerMethod); len(v) != 1 || v[0] != m.Method {
		return "", failf(codeHeaderMismatch, "the %s header does not have the method of the request", headerMethod)
	}
	if m.Method == "tools/call" {
		var p struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(m.Params, &p) // As answer finds.
		if v := hdr.Values(headerName); len(v) != 1 || headerText(v[0]) != p.Name {
			return "", failf(codeHeaderMismatch, "the %s header does not have the name in the request", headerName)
		}
	}
	return meta.version, nil
}

// headerText is the text of a header's value, which is encoded when a header
// could not hold it otherwise.
func headerText(v string) string {
	enc, ok := strings.CutPrefix(v, "=?base64?")
	if !ok {
		return v
	}
	if enc, ok = strings.CutSuffix(enc, "?="); !ok {
		return v
	}
	b, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return v
	}
	return string(b)
}

// refuse answers a request whose message was not looked at.
func refuse(w http.ResponseWriter, status int, msg string) {
	write(w, status, answer(nil, nil, failf(codeInvalidRequest, "%s", msg)))
}

func write(w http.ResponseWriter, status int, r *response) {
	b, err := json.Marshal(r)
	if err != nil {
		status, b = http.StatusInternalServerError, []byte(`{"jsonrpc":"2.0","error":{"code":-32603,"message":"internal error"}}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// asCaller makes requests to h with the credentials and the address of r.
type asCaller struct {
	h http.Handler
	r *http.Request
}

// request is a request to path as r's sender would make it. Its context is
// that of a request already counted against the rate limits, which count a
// client's request once.
func (a asCaller) request(ctx context.Context, method, path string, q url.Values, body io.Reader) *http.Request {
	req, err := http.NewRequestWithContext(ctx, method, "http://stowhouse.invalid"+path, body)
	if err != nil {
		// A path of this package's own, whose variable parts are escaped.
		panic(fmt.Sprintf("mcp: %v", err))
	}
	req.URL.RawQuery = q.Encode()
	req.RequestURI = req.URL.RequestURI()
	req.Host, req.RemoteAddr, req.TLS = a.r.Host, a.r.RemoteAddr, a.r.TLS
	for _, k := range []string{"Authorization", "User-Agent", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		if v := a.r.Header.Values(k); len(v) > 0 {
			req.Header[k] = v
		}
	}
	return req
}

// Do implements API.
func (a asCaller) Do(ctx context.Context, r Request) ([]byte, error) {
	var body io.Reader = http.NoBody
	if r.Body != nil {
		b, err := json.Marshal(r.Body)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	req := a.request(ctx, r.Method, r.Path, r.Query, body)
	req.Header.Set("Accept", "application/json")
	if r.Body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	w := &recorder{header: http.Header{}}
	a.h.ServeHTTP(w, req)
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case w.over:
		return nil, errors.New("the registry's answer is too large; ask for less at once")
	case cmp.Or(w.status, http.StatusOK)/100 != 2:
		return nil, apiError(w.status, w.body.Bytes())
	}
	return w.body.Bytes(), nil
}

// apiError reads the error answer b of the API.
func apiError(status int, b []byte) error {
	var e struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	if json.Unmarshal(b, &e) != nil || e.Error == "" {
		e.Error = strings.ToLower(http.StatusText(status))
	}
	return &APIError{Status: status, Code: e.Code, Message: e.Error}
}

// recorder keeps an answer of up to MaxAnswerBytes.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
	over   bool
}

func (w *recorder) Header() http.Header { return w.header }

func (w *recorder) WriteHeader(status int) {
	if w.status == 0 && status >= 200 {
		w.status = status
	}
}

func (w *recorder) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	if w.over = w.over || w.body.Len()+len(p) > MaxAnswerBytes; w.over {
		return 0, errors.New("mcp: answer too large")
	}
	return w.body.Write(p)
}
