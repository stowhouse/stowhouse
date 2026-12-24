package session

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
)

const uploadBoundary = "BOUNDARY"

// uploadHeadOf is the form's fields and the start of its first file.
func uploadHeadOf(csrf string) string {
	return "--" + uploadBoundary + "\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n" + csrf +
		"\r\n--" + uploadBoundary + "\r\nContent-Disposition: form-data; name=\"files\"; filename=\"a\"\r\n\r\n"
}

// An upload form's fields and file each fail once the body stalls, an
// upload that keeps coming outlasts every limit, and none of the limits
// ends the request while the handler works.
func TestUploadStalls(t *testing.T) {
	const limit = 300 * time.Millisecond
	oldHead, oldIdle := uploadHead, uploadIdle
	uploadHead, uploadIdle = limit, limit
	t.Cleanup(func() { uploadHead, uploadIdle = oldHead, oldIdle })
	h := newHarness(t, "http://127.0.0.1:1")
	sc := h.signIn(t, map[string]any{"groups": "admins"})
	id, err := h.identify(t, 0, sc)
	if err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		body   string
		err    error
		ctxErr error
		denied bool
	}
	got := make(chan outcome, 1)
	srv := httptest.NewServer(h.replicas[0].UploadMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var o outcome
		defer func() { got <- o }()
		u, ok := UploadFrom(r.Context())
		if !ok || auth.Principal(r.Context()) != id.Principal {
			t.Error("no upload, or no principal, in the context")
			return
		}
		p, err := u.NextPart()
		if err != nil {
			o.err = err
			return
		}
		u.Files()
		b, err := io.ReadAll(p)
		o.body, o.err = string(b), err
		if err == nil {
			time.Sleep(2 * limit)
			o.ctxErr = r.Context().Err()
		}
	}), func(w http.ResponseWriter, _ *http.Request, status int, _ error) {
		w.WriteHeader(status)
		got <- outcome{denied: true}
	}))
	defer srv.Close()
	send := func(pieces ...string) net.Conn {
		t.Helper()
		conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_, err = fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: x\r\nOrigin: http://127.0.0.1:1\r\nCookie: %s=%s\r\nContent-Type: multipart/form-data; boundary=%s\r\nContent-Length: 100000\r\n\r\n",
			sc.Name, sc.Value, uploadBoundary)
		if err != nil {
			t.Fatal(err)
		}
		for i, p := range pieces {
			if i > 0 {
				time.Sleep(limit / 2)
			}
			if _, err := io.WriteString(conn, p); err != nil {
				t.Fatal(err)
			}
		}
		return conn
	}
	wait := func(what string) outcome {
		t.Helper()
		select {
		case o := <-got:
			return o
		case <-time.After(20 * time.Second):
			t.Fatalf("%s holds the request open", what)
			return outcome{}
		}
	}
	answered := func(what string, conn net.Conn) {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("%s: no answer: %v", what, err)
		}
		_ = res.Body.Close()
	}
	conn := send("--" + uploadBoundary + "\r\nContent-Dispo")
	if o := wait("a stalled token"); !o.denied {
		t.Errorf("a stalled token = %+v", o)
	}
	answered("a stalled token", conn)
	conn = send(uploadHeadOf("wrong"))
	if o := wait("a wrong token"); !o.denied {
		t.Errorf("a wrong token = %+v", o)
	}
	answered("a wrong token before a stalled file", conn)
	conn = send(uploadHeadOf(id.CSRFToken) + "abc")
	if o := wait("a stalled file"); o.err == nil {
		t.Errorf("a stalled file = %+v", o)
	}
	answered("a stalled file", conn)
	send(append([]string{uploadHeadOf(id.CSRFToken)}, "a", "b", "c", "d", "e", "f", "\r\n--"+uploadBoundary+"--\r\n")...)
	if o := wait("a slow file"); o.err != nil || o.body != "abcdef" || o.ctxErr != nil {
		t.Errorf("a slow file that keeps coming = %+v", o)
	}
}

// The fields before the first file are bounded; the file is not.
func TestUploadFieldsBounded(t *testing.T) {
	h := newHarness(t, "http://127.0.0.1:1")
	sc := h.signIn(t, map[string]any{"groups": "admins"})
	id, _ := h.identify(t, 0, sc)
	big := strings.Repeat("x", 2*maxFormBody)
	for _, files := range []bool{false, true} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(uploadHeadOf(id.CSRFToken)+big+"\r\n--"+uploadBoundary+"--\r\n"))
		req.Header.Set("Content-Type", "multipart/form-data; boundary="+uploadBoundary)
		req.Header.Set("Origin", "http://127.0.0.1:1")
		req.AddCookie(sc)
		ran := false
		h.replicas[0].UploadMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			ran = true
			u, _ := UploadFrom(r.Context())
			p, err := u.NextPart()
			if err != nil {
				t.Fatal(err)
			}
			if files {
				u.Files()
			}
			b, err := io.ReadAll(p)
			if files && (err != nil || len(b) != len(big)) || !files && err != ErrUploadFields { //nolint:errorlint // As Read returns it.
				t.Errorf("files %t: read %d bytes, %v", files, len(b), err)
			}
		}), func(_ http.ResponseWriter, _ *http.Request, status int, err error) {
			t.Errorf("denied: %d, %v", status, err)
		}).
			ServeHTTP(httptest.NewRecorder(), req)
		if !ran {
			t.Error("the handler did not run")
		}
	}
}
