package requestid

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	spanID  = "00f067aa0ba902b7"
)

func TestParseTraceparent(t *testing.T) {
	valid := "00-" + traceID + "-" + spanID + "-01"
	for in, want := range map[string]string{ // "": refused
		valid:                                  valid,
		"00-" + traceID + "-" + spanID + "-00": "00-" + traceID + "-" + spanID + "-00",
		"cc-" + traceID + "-" + spanID + "-01": valid,
		"cc-" + traceID + "-" + spanID + "-ff-what-the-future-holds": valid,
		"cc-" + traceID + "-" + spanID + "-02":                       "00-" + traceID + "-" + spanID + "-00",

		"":                                      "",
		valid + "-more":                         "",
		valid + " ":                             "",
		" " + valid:                             "",
		"cc-" + traceID + "-" + spanID + "-01.": "",
		"ff-" + traceID + "-" + spanID + "-01":  "",
		"0g-" + traceID + "-" + spanID + "-01":  "",
		"00-" + strings.ToUpper(traceID) + "-" + spanID + "-01": "",
		"00-" + strings.Repeat("0", 32) + "-" + spanID + "-01":  "",
		"00-" + traceID + "-" + strings.Repeat("0", 16) + "-01": "",
		"00-" + traceID[1:] + "-" + spanID + "-01":              "",
		"00-" + traceID + "-" + spanID + "-1":                   "",
		"00-" + traceID + "-" + spanID + "-0x":                  "",
		"00_" + traceID + "_" + spanID + "_01":                  "",
		"00-" + traceID[:30] + "\r\n-" + spanID + "-01":         "",
		"00-" + traceID[:30] + "\"}-" + spanID + "-01":          "",
	} {
		got, ok := ParseTraceparent(in)
		if ok != (want != "") || got.Parent != want || (ok && got.ID != traceID) || (!ok && got != Trace{}) {
			t.Errorf("ParseTraceparent(%q) = %+v, %v; want %q", in, got, ok, want)
		}
	}
}

func FuzzParseTraceparent(f *testing.F) {
	f.Add("00-" + traceID + "-" + spanID + "-01")
	f.Add("cc-" + traceID + "-" + spanID + "-ff-x")
	f.Fuzz(func(t *testing.T, s string) {
		tr, ok := ParseTraceparent(s)
		if !ok {
			return
		}
		if len(tr.Parent) != 55 || len(tr.ID) != 32 || !lowerHex(strings.ReplaceAll(tr.Parent, "-", "")) {
			t.Errorf("%q gives %+v", s, tr)
		}
		if again, ok := ParseTraceparent(tr.Parent); !ok || again != tr {
			t.Errorf("%q does not parse to itself: %+v", tr.Parent, again)
		}
	})
}

// serve sends one request through Middleware and returns the response's ID
// and the log line of the handler.
func serve(t *testing.T, h http.Header) (id string, line map[string]any) {
	t.Helper()
	var logs bytes.Buffer
	log := slog.New(Handler(slog.NewJSONHandler(&logs, nil))).With("fixed", 1)
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.Header = h
	w := httptest.NewRecorder()
	Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		// Detached work keeps the identity.
		log.InfoContext(context.WithoutCancel(r.Context()), "x")
	})).ServeHTTP(w, r)
	if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
		t.Fatal(err)
	}
	return w.Header().Get(Header), line
}

func TestMiddleware(t *testing.T) {
	for name, tt := range map[string]struct {
		sent []string
		kept bool
	}{
		"a UUID":           {[]string{"0c5bd7f1-7b1f-4b0e-9d0b-0d6f1c1c0b52"}, true},
		"the longest":      {[]string{strings.Repeat("a", MaxLength)}, true},
		"none":             {nil, false},
		"empty":            {[]string{""}, false},
		"too long":         {[]string{strings.Repeat("a", MaxLength+1)}, false},
		"a space":          {[]string{"a b"}, false},
		"a line break":     {[]string{"a\nb"}, false},
		"JSON":             {[]string{`","level":"ERROR`}, false},
		"markup":           {[]string{"<script>"}, false},
		"other characters": {[]string{"é"}, false},
		"two headers":      {[]string{"a", "b"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			id, line := serve(t, http.Header{Header: tt.sent})
			switch {
			case tt.kept && id != tt.sent[0]:
				t.Errorf("the ID %q became %q", tt.sent[0], id)
			case !tt.kept && (len(id) != 32 || !lowerHex(id)):
				t.Errorf("generated ID %q", id)
			}
			if line[logRequestID] != id {
				t.Errorf("logged %v, answered %q", line, id)
			}
			if _, ok := line[logTraceID]; ok {
				t.Errorf("a trace ID without a traceparent: %v", line)
			}
		})
	}
	a, _ := serve(t, http.Header{})
	if b, _ := serve(t, http.Header{}); a == b {
		t.Error("two requests got the same ID")
	}

	valid := "00-" + traceID + "-" + spanID + "-01"
	if _, line := serve(t, http.Header{TraceparentHeader: {valid}}); line[logTraceID] != traceID {
		t.Errorf("the trace ID is not logged: %v", line)
	}
	for _, bad := range [][]string{{"nonsense"}, {valid, valid}} {
		if _, line := serve(t, http.Header{TraceparentHeader: bad}); line[logTraceID] != nil {
			t.Errorf("traceparent %q is logged: %v", bad, line)
		}
	}
}

func TestHandlerOutsideARequest(t *testing.T) {
	var logs bytes.Buffer
	slog.New(Handler(slog.NewJSONHandler(&logs, nil))).InfoContext(t.Context(), "x")
	if strings.Contains(logs.String(), logRequestID) {
		t.Error(logs.String())
	}
}
