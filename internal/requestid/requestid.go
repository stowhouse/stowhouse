// Package requestid gives every HTTP request an identity that the log lines
// about it share (ADR 0117): an ID of stowhouse's own or the client's, and
// the W3C trace a traceparent header says it belongs to.
//
// Both reach the operational log from a client that need not have
// authenticated, so neither is taken as it comes: an ID is short and of a
// safe character set or is replaced, and a traceparent is the exact W3C
// format or is ignored. There is no tracing SDK (ADR 0006, ADR 0010):
// stowhouse records no spans.
package requestid

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
)

const (
	// Header carries the request ID, in requests and responses.
	Header = "X-Request-Id"
	// TraceparentHeader is the W3C Trace Context header. Its companion
	// tracestate, and W3C baggage, are neither read nor passed on.
	TraceparentHeader = "Traceparent"
	// MaxLength is the longest client ID accepted, in bytes.
	MaxLength = 64

	// The log attributes Handler adds.
	logRequestID = "request_id"
	logTraceID   = "trace_id"
)

// Identity is what is known of a request.
type Identity struct {
	// RequestID is the client's ID if Valid, else a generated one.
	RequestID string
	// Trace is the request's trace; zero without a valid traceparent.
	Trace Trace
}

// Trace is a parsed traceparent.
type Trace struct {
	// ID is the trace ID, 32 lowercase hexadecimal digits.
	ID string
	// Parent is the header to pass on: the client's, or for a version
	// later than 00 its version 00 form.
	Parent string
}

type contextKey struct{}

// FromContext returns the identity of the request ctx belongs to, or the
// zero Identity outside one. It survives context.WithoutCancel, so work a
// request started and others share keeps the identity of the first.
func FromContext(ctx context.Context) Identity {
	id, _ := ctx.Value(contextKey{}).(Identity)
	return id
}

// NewContext returns ctx carrying id.
func NewContext(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, contextKey{}, id)
}

// Middleware identifies each request: it sets the response's Header and
// puts the Identity in the context of the request next gets.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var id Identity
		// One header: with several, which one a proxy in front logged is a guess.
		if v := r.Header.Values(Header); len(v) == 1 && Valid(v[0]) {
			id.RequestID = v[0]
		} else {
			id.RequestID = generate()
		}
		if v := r.Header.Values(TraceparentHeader); len(v) == 1 {
			id.Trace, _ = ParseTraceparent(v[0])
		}
		w.Header().Set(Header, id.RequestID)
		next.ServeHTTP(w, r.WithContext(NewContext(r.Context(), id)))
	})
}

// Valid reports whether a client's request ID is used as it is: 1 to
// MaxLength letters, digits, '-', '_' and '.'.
func Valid(s string) bool {
	if s == "" || len(s) > MaxLength {
		return false
	}
	for i := range len(s) {
		switch c := s[i]; {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

func generate() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // Never fails (crypto/rand).
	return hex.EncodeToString(b[:])
}

// ParseTraceparent parses a traceparent header as W3C Trace Context says:
// version "-" trace-id "-" parent-id "-" trace-flags, in lowercase
// hexadecimal, neither ID all zeros, version ff invalid. A later version
// may have more fields after another "-"; it is read as version 00, and
// only the sampled flag, which is all version 00 defines, is kept.
func ParseTraceparent(s string) (Trace, bool) {
	const length = 2 + 1 + 32 + 1 + 16 + 1 + 2
	if len(s) < length || s[2] != '-' || s[35] != '-' || s[52] != '-' {
		return Trace{}, false
	}
	version, id, parent, flags := s[:2], s[3:35], s[36:52], s[53:55]
	if !lowerHex(version) || !lowerHex(id) || !lowerHex(parent) || !lowerHex(flags) ||
		version == "ff" || strings.Trim(id, "0") == "" || strings.Trim(parent, "0") == "" {
		return Trace{}, false
	}
	if len(s) > length && (version == "00" || s[length] != '-') {
		return Trace{}, false
	}
	if version == "00" {
		return Trace{ID: id, Parent: s}, true
	}
	f, _ := strconv.ParseUint(flags, 16, 8)
	return Trace{ID: id, Parent: "00-" + id + "-" + parent + "-0" + strconv.FormatUint(f&1, 16)}, true
}

func lowerHex(s string) bool {
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Handler returns h with the request's ID, and its trace ID if it has one,
// added to every record logged with the context of a request.
func Handler(h slog.Handler) slog.Handler { return handler{h} }

type handler struct{ slog.Handler }

func (h handler) Handle(ctx context.Context, r slog.Record) error {
	if id := FromContext(ctx); id.RequestID != "" {
		r = r.Clone()
		r.AddAttrs(slog.String(logRequestID, id.RequestID))
		if id.Trace.ID != "" {
			r.AddAttrs(slog.String(logTraceID, id.Trace.ID))
		}
	}
	return h.Handler.Handle(ctx, r)
}

func (h handler) WithAttrs(as []slog.Attr) slog.Handler { return handler{h.Handler.WithAttrs(as)} }
func (h handler) WithGroup(name string) slog.Handler    { return handler{h.Handler.WithGroup(name)} }
