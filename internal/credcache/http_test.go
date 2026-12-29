package credcache

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/netguard"
)

func TestReadTokenFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, tc := range []struct {
		name, content string
		want          string
		// err is a part of the error, "" for none.
		err string
	}{
		{"a token", "eyJhbGciOi.payload.sig", "eyJhbGciOi.payload.sig", ""},
		{"a newline at the end", "token\n", "token", ""},
		{"white space around it", " \t token \r\n\n", "token", ""},
		{"a space inside is the token's", "to ken\n", "to ken", ""},
		{"the largest", strings.Repeat("a", maxResponse), strings.Repeat("a", maxResponse), ""},
		{"empty", "", "", "is empty"},
		{"only white space", " \n\t\r\n", "", "is empty"},
		{"two lines", "s3cr3t-one\ns3cr3t-two\n", "", "more than one line"},
		{"a carriage return inside", "s3cr3t-one\rs3cr3t-two", "", "more than one line"},
		{"too large", "s3cr3t" + strings.Repeat("a", maxResponse), "", "larger than"},
		// The bound is on the file, not on the token in it.
		{"too large by white space", "s3cr3t" + strings.Repeat("\n", maxResponse), "", "larger than"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-"))
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := ReadTokenFile(path)
			if tc.err == "" {
				if err != nil || got != tc.want {
					t.Errorf("ReadTokenFile = %q, %v; want %q", got, err, tc.want)
				}
				return
			}
			if err == nil || got != "" || !strings.Contains(err.Error(), tc.err) || !strings.Contains(err.Error(), path) {
				t.Errorf("ReadTokenFile = %q, %v; want an error with %q and the path", got, err, tc.err)
			}
			if strings.Contains(err.Error(), "s3cr3t") {
				t.Errorf("error %q repeats the file", err)
			}
		})
	}
	t.Run("no such file", func(t *testing.T) {
		t.Parallel()
		if got, err := ReadTokenFile(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) || got != "" {
			t.Errorf("ReadTokenFile = %q, %v; want os.ErrNotExist", got, err)
		}
	})
	t.Run("read again when it is rotated", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(dir, "rotated")
		for _, tok := range []string{"first", "second"} {
			if err := os.WriteFile(path, []byte(tok+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := ReadTokenFile(path); got != tok || err != nil {
				t.Errorf("ReadTokenFile = %q, %v; want %q", got, err, tok)
			}
		}
	})
}

// secret stands for what a credential endpoint may send that no error may
// repeat.
const secret = "s3cr3t-from-the-peer"

func get(ctx context.Context, t *testing.T, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestDo(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "stowhouse" || r.Header.Get("Authorization") != "Bearer x" {
			http.Error(w, "not the request Do was given, as stowhouse", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("credential"))
	})
	mux.HandleFunc("/denied", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "no", http.StatusForbidden)
	})
	mux.HandleFunc("/size/{n}", func(w http.ResponseWriter, r *http.Request) {
		var n int
		_, _ = fmt.Sscan(r.PathValue("n"), &n)
		_, _ = w.Write([]byte(strings.Repeat("a", n)))
	})
	followed := false
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/target?token="+secret, http.StatusFound)
	})
	mux.HandleFunc("/target", func(http.ResponseWriter, *http.Request) { followed = true })
	mux.HandleFunc("/cut", func(w http.ResponseWriter, _ *http.Request) {
		// More is promised than is sent: the body ends early.
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte(secret))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	client := HTTPClient(srv.Client().Transport)

	t.Run("status and body", func(t *testing.T) {
		req := get(t.Context(), t, srv.URL+"/ok")
		req.Header.Set("Authorization", "Bearer x")
		req.Header.Set("User-Agent", "something else")
		status, body, err := Do(client, req)
		if err != nil || status != http.StatusOK || string(body) != "credential" {
			t.Errorf("Do = %d, %q, %v", status, body, err)
		}
	})
	t.Run("a refusal is the caller's to read", func(t *testing.T) {
		status, body, err := Do(client, get(t.Context(), t, srv.URL+"/denied"))
		if err != nil || status != http.StatusForbidden || string(body) != "no\n" {
			t.Errorf("Do = %d, %q, %v", status, body, err)
		}
	})
	t.Run("the largest body", func(t *testing.T) {
		status, body, err := Do(client, get(t.Context(), t, fmt.Sprintf("%s/size/%d", srv.URL, maxResponse)))
		if err != nil || status != http.StatusOK || len(body) != maxResponse {
			t.Errorf("Do = %d, %d bytes, %v", status, len(body), err)
		}
	})
	t.Run("a body past the bound", func(t *testing.T) {
		status, body, err := Do(client, get(t.Context(), t, fmt.Sprintf("%s/size/%d", srv.URL, maxResponse+1)))
		if err == nil || status != 0 || body != nil || !strings.Contains(err.Error(), "larger than") {
			t.Errorf("Do = %d, %d bytes, %v; want an error", status, len(body), err)
		}
	})
	t.Run("a redirect is not followed", func(t *testing.T) {
		status, _, err := Do(client, get(t.Context(), t, srv.URL+"/redirect"))
		if err != nil || status != http.StatusFound || followed {
			t.Errorf("Do = %d, %v, followed: %t; want the 302 itself", status, err, followed)
		}
	})
	t.Run("a body that ends early", func(t *testing.T) {
		status, body, err := Do(client, get(t.Context(), t, srv.URL+"/cut"))
		if err == nil || status != 0 || body != nil {
			t.Fatalf("Do = %d, %q, %v; want an error and nothing of the body", status, body, err)
		}
		if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "details withheld") {
			t.Errorf("error %q, want fixed text", err)
		}
	})
	t.Run("a caller that gave up", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, _, err := Do(client, get(ctx, t, srv.URL+"/ok"))
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Do: %v, want context.Canceled", err)
		}
	})
}

// TestDoWithholdsWhatThePeerSent: net/http quotes a malformed answer in
// its error, which on these endpoints may be a credential.
func TestDoWithholdsWhatThePeerSent(t *testing.T) {
	t.Parallel()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// Answer once the request is there.
			_, _ = conn.Read(make([]byte, 4096))
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\n" + secret + " is no header\r\n\r\n"))
			_ = conn.Close()
		}
	}()
	url := "http://" + ln.Addr().String() + "/"

	// The premise: without Do the error has the peer's bytes.
	resp, err := HTTPClient(&http.Transport{}).Do(get(t.Context(), t, url))
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("net/http took the malformed answer")
	}
	if !strings.Contains(err.Error(), secret) {
		t.Skipf("net/http no longer quotes a malformed header: %v", err)
	}

	status, body, err := Do(HTTPClient(&http.Transport{}), get(t.Context(), t, url))
	if err == nil || status != 0 || body != nil {
		t.Fatalf("Do = %d, %q, %v; want an error", status, body, err)
	}
	if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "details withheld") {
		t.Errorf("error %q repeats what the peer sent", err)
	}
}

type timeoutError struct{}

func (timeoutError) Error() string { return "i/o timeout reading " + secret }
func (timeoutError) Timeout() bool { return true }

// failing is a transport whose every request fails with err.
type failing struct{ err error }

func (f failing) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// TestDoKeepsWhatThisProcessDecided: of a transport's error only the
// context ending, a timeout and the metadata guard's refusal are told.
func TestDoKeepsWhatThisProcessDecided(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"the metadata guard", fmt.Errorf("dial %s: %w", secret, netguard.ErrMetadataBlocked), netguard.ErrMetadataBlocked},
		{"a deadline", fmt.Errorf("%s: %w", secret, context.DeadlineExceeded), context.DeadlineExceeded},
		{"a timeout of the network", timeoutError{}, context.DeadlineExceeded},
		{"anything else", errors.New("malformed header " + secret), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			status, body, err := Do(HTTPClient(failing{tc.err}), get(t.Context(), t, "http://credentials.invalid/"))
			if err == nil || status != 0 || body != nil {
				t.Fatalf("Do = %d, %q, %v; want an error", status, body, err)
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error %q repeats the transport's", err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("error %v, want it to wrap %v", err, tc.want)
			}
			if tc.want == nil && (errors.Is(err, tc.err) || errors.Unwrap(err) != nil) {
				t.Errorf("error %v wraps the transport's", err)
			}
		})
	}
}

func TestHTTPClientTimeout(t *testing.T) {
	t.Parallel()
	if got := HTTPClient(http.DefaultTransport).Timeout; got != FetchTimeout || got <= 0 || got > time.Minute {
		t.Errorf("Timeout = %s, want FetchTimeout", got)
	}
}
