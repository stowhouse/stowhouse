package blob

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakecloud"
)

// tokensOf is a cloudtoken.Source that has a fake issue its tokens.
type tokensOf struct {
	t *fakecloud.Tokens
	// ttl is the lifetime of the tokens, an hour when zero.
	ttl time.Duration
	err error
	// wait delays every answer.
	wait time.Duration
}

func (s *tokensOf) Fetch(context.Context) (string, time.Time, error) {
	time.Sleep(s.wait)
	if s.err != nil {
		return "", time.Time{}, s.err
	}
	ttl := s.ttl
	if ttl == 0 {
		ttl = time.Hour
	}
	return s.t.Issue(), time.Now().Add(ttl), nil
}

func testCloudOptions(t *testing.T) CloudOptions {
	return CloudOptions{TempDir: t.TempDir(), PartSize: 1 << 20,
		// Retries go straight on; tests of the waits replace this.
		sleep: func(context.Context, time.Duration) error { return nil }}
}

// newTestAzure returns a store that uses tokens, on a fake.
func newTestAzure(t *testing.T, tweak func(*AzureOptions)) (*Azure, *fakecloud.Azure) {
	t.Helper()
	f := fakecloud.NewAzure(t)
	f.Tokens = &fakecloud.Tokens{}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	o := AzureOptions{CloudOptions: testCloudOptions(t), Endpoint: srv.URL, Account: f.Account, Container: f.Container,
		Tokens: &tokensOf{t: f.Tokens}, TokenName: "test-identity"}
	if tweak != nil {
		tweak(&o)
	}
	f.PathStyle = o.PathStyle
	s, err := NewAzure(o)
	if err != nil {
		t.Fatalf("NewAzure: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, f
}

func newTestGCS(t *testing.T, tweak func(*GCSOptions)) (*GCS, *fakecloud.GCS) {
	t.Helper()
	f := fakecloud.NewGCS(t)
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	o := GCSOptions{CloudOptions: testCloudOptions(t), Endpoint: srv.URL, Bucket: f.Bucket, Tokens: &tokensOf{t: f.Tokens}, TokenName: "test-identity"}
	if tweak != nil {
		tweak(&o)
	}
	s, err := NewGCS(o)
	if err != nil {
		t.Fatalf("NewGCS: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, f
}

// cloudFake is what both fakes offer.
type cloudFake interface {
	Object(key string) ([]byte, bool)
	SetObject(key string, b []byte)
	SetModTime(key string, t time.Time)
	Vanish(key string)
	SetIntercept(f fakecloud.Intercept) fakecloud.Intercept
	SetPageCap(n int)
	Requests() []string
	Count(prefix string, parts ...string) int
}

type cloudCase struct {
	name string
	new  func(t *testing.T, tweak func(*CloudOptions)) (*cloudStore, Store, cloudFake)
	// fail answers with an error of the service.
	fail func(w http.ResponseWriter, status int, code string)
	// put, stat and commit recognize the request that uploads a small
	// blob, that asks for its metadata, and that completes a large one.
	put, stat, commit func(*http.Request) bool
	tokens            func(cloudFake) *fakecloud.Tokens
}

func cloudCases() []cloudCase {
	comp := func(m, comp string) func(*http.Request) bool {
		return func(r *http.Request) bool { return r.Method == m && r.URL.Query().Get("comp") == comp }
	}
	return []cloudCase{{
		name: "azure",
		new: func(t *testing.T, tweak func(*CloudOptions)) (*cloudStore, Store, cloudFake) {
			s, f := newTestAzure(t, func(o *AzureOptions) {
				if tweak != nil {
					tweak(&o.CloudOptions)
				}
			})
			return s.cloudStore, s, f
		},
		fail:   fakecloud.AzureError,
		put:    comp(http.MethodPut, ""),
		stat:   comp(http.MethodHead, ""),
		commit: comp(http.MethodPut, "blocklist"),
		tokens: func(f cloudFake) *fakecloud.Tokens { return f.(*fakecloud.Azure).Tokens },
	}, {
		name: "gcs",
		new: func(t *testing.T, tweak func(*CloudOptions)) (*cloudStore, Store, cloudFake) {
			s, f := newTestGCS(t, func(o *GCSOptions) {
				if tweak != nil {
					tweak(&o.CloudOptions)
				}
			})
			return s.cloudStore, s, f
		},
		fail: func(w http.ResponseWriter, status int, code string) {
			fakecloud.GCSError(w, status, code, "The "+code+" message.")
		},
		put: func(r *http.Request) bool { return r.URL.Query().Get("uploadType") == "multipart" },
		stat: func(r *http.Request) bool {
			return r.Method == http.MethodGet && r.URL.Query().Get("fields") == "size,updated"
		},
		commit: func(r *http.Request) bool {
			var first, last, size int
			_, err := fmt.Sscanf(r.Header.Get("Content-Range"), "bytes %d-%d/%d", &first, &last, &size)
			return err == nil && last == size-1
		},
		tokens: func(f cloudFake) *fakecloud.Tokens { return f.(*fakecloud.GCS).Tokens },
	}}
}

// eachCloud runs f as a subtest for both services.
func eachCloud(t *testing.T, f func(t *testing.T, c cloudCase)) {
	for _, c := range cloudCases() {
		t.Run(c.name, func(t *testing.T) { f(t, c) })
	}
}

func TestCloudStore(t *testing.T) {
	eachCloud(t, func(t *testing.T, c cloudCase) {
		testStore(t, func(t *testing.T) Store { _, s, _ := c.new(t, nil); return s })
	})
	t.Run("azure shared key", func(t *testing.T) {
		testStore(t, func(t *testing.T) Store {
			s, _ := newTestAzure(t, func(o *AzureOptions) {
				o.AccountKey, o.Tokens, o.PathStyle, o.Prefix = fakecloud.NewAzure(t).KeyText(), nil, true, "prod env/$x+y:é/"
			})
			return s
		})
	})
}

func TestCloudListOrderAndPaging(t *testing.T) {
	eachCloud(t, func(t *testing.T, c cloudCase) { testListOrderAndPaging(t, listBackends()[c.name]) })
}

func TestCloudListAfterAndLimit(t *testing.T) {
	eachCloud(t, func(t *testing.T, c cloudCase) { testListAfterAndLimit(t, listBackends()[c.name]) })
}

func TestCloudMarker(t *testing.T) {
	eachCloud(t, func(t *testing.T, c cloudCase) {
		s, st, f := c.new(t, func(o *CloudOptions) { o.Prefix = "prod/" })
		testMarker(t, st, s)
		if b, ok := f.Object("prod/stowhouse-gc-owner"); !ok || len(b) != 0 {
			t.Errorf("marker object = %q, %v", b, ok)
		}
		// A body cut short is a transient failure.
		f.SetIntercept(failFirst(2, func(r *http.Request) bool { return r.Method == http.MethodGet }, func(w http.ResponseWriter) {
			w.Header().Set("Content-Length", "100")
			_, _ = io.WriteString(w, "short")
		}))
		if err := s.WriteMarker(t.Context(), []byte("retried")); err != nil {
			t.Fatal(err)
		}
		if got, err := s.ReadMarker(t.Context()); err != nil || string(got) != "retried" {
			t.Errorf("ReadMarker after retries = %q, %v", got, err)
		}
		f.SetIntercept(nil)
		big := bytes.Repeat([]byte("m"), MaxMarkerSize+1)
		if err := s.WriteMarker(t.Context(), big); err == nil {
			t.Error("WriteMarker of an oversized marker succeeded")
		}
		f.SetObject("prod/stowhouse-gc-owner", big)
		if _, err := s.ReadMarker(t.Context()); err == nil {
			t.Error("ReadMarker of an oversized marker succeeded")
		}
	})
}

func TestCloudKeyLayoutAndPrefix(t *testing.T) {
	eachCloud(t, func(t *testing.T, c cloudCase) {
		const prefix = "prod env/$x+y:%2F/"
		_, s, f := c.new(t, func(o *CloudOptions) { o.Prefix = prefix })
		for _, content := range [][]byte{[]byte("small"), bytes.Repeat([]byte("large"), 300<<10)} {
			info, err := s.Put(t.Context(), bytes.NewReader(content), Digest{})
			if err != nil {
				t.Fatal(err)
			}
			h := Sum(content).Hex()
			if got, ok := f.Object(prefix + "sha256/" + h[:2] + "/" + h); !ok || !bytes.Equal(got, content) {
				t.Errorf("%s is not stored under its key", info.Digest)
			}
		}
	})
}

// TestCloudPins checks the pin protocol of Put as TestS3PutPins and
// TestS3PutForceSkipsExists do.
func TestCloudPins(t *testing.T) {
	eachCloud(t, func(t *testing.T, c cloudCase) {
		s, _, f := c.new(t, nil)
		d := Sum([]byte("pinned"))
		p := &recordingPinner{visible: func(Digest) bool { return len(f.Requests()) > 0 }}
		s.SetPinner(p)
		uploads := func() int { return f.Count("PUT ") + f.Count("POST ") }
		for i := range 2 {
			info, err := s.Put(t.Context(), strings.NewReader("pinned"), d)
			if err != nil || info.Pin != PinID(101+i) {
				t.Fatalf("Put = %+v, %v", info, err)
			}
			if n := uploads(); n != 1 {
				t.Errorf("%d uploads after Put %d, want 1", n, i+1)
			}
		}
		if p.sawBlob[0] {
			t.Error("a request was sent before the pin")
		}

		// A metadata answer that is wrong makes Put skip the upload, but
		// not a forced one.
		f.Vanish(s.key(d))
		if _, err := s.Put(t.Context(), strings.NewReader("pinned"), d); err != nil {
			t.Fatal(err)
		}
		if _, ok := f.Object(s.key(d)); ok {
			t.Fatal("the fake did not report the missing object")
		}
		p.force = true
		before := len(f.Requests())
		if _, err := s.Put(t.Context(), strings.NewReader("pinned"), d); err != nil {
			t.Fatal(err)
		}
		if _, ok := f.Object(s.key(d)); !ok || len(f.Requests()) != before+1 {
			t.Errorf("forced Put: stored = %v, requests %q", ok, f.Requests()[before:])
		}

		s.SetPinner(&recordingPinner{err: errors.New("pin refused")})
		before = len(f.Requests())
		if _, err := s.Put(t.Context(), strings.NewReader("refused"), Digest{}); err == nil || !strings.Contains(err.Error(), "pin refused") {
			t.Errorf("Put error = %v, want the pin error", err)
		}
		if len(f.Requests()) != before {
			t.Error("requests sent after a refused pin")
		}
		assertEmptyDir(t, s.tempDir)
	})
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Errorf("spool files left: %v, %v", entries, err)
	}
}

// TestCloudRepair checks that a damaged object is replaced: one of another
// size by any Put, one of the same size by a rewrite.
func TestCloudRepair(t *testing.T) {
	eachCloud(t, func(t *testing.T, c cloudCase) {
		s, _, f := c.new(t, nil)
		content := []byte("content")
		key := s.key(Sum(content))
		f.SetObject(key, []byte("cont"))
		if _, err := s.Put(t.Context(), bytes.NewReader(content), Digest{}); err != nil {
			t.Fatal(err)
		}
		if got, _ := f.Object(key); !bytes.Equal(got, content) {
			t.Errorf("truncated object not replaced: %q", got)
		}
		f.SetObject(key, []byte("c0ntent"))
		rc, _, err := s.Get(t.Context(), Sum(content))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadAll(rc); !errors.Is(err, ErrDigestMismatch) {
			t.Errorf("reading a corrupt object = %v, want ErrDigestMismatch", err)
		}
		_ = rc.Close()
		if _, err := s.Put(WithRewrite(t.Context()), bytes.NewReader(content), Digest{}); err != nil {
			t.Fatal(err)
		}
		if got, _ := f.Object(key); !bytes.Equal(got, content) {
			t.Errorf("corrupt object not replaced: %q", got)
		}
	})
}

// anyRequest matches every request.
func anyRequest(*http.Request) bool { return true }

// TestCloudRetriesTransientFailures checks that every operation, large
// uploads included, succeeds through transient failures of each kind.
func TestCloudRetriesTransientFailures(t *testing.T) {
	small, large := []byte("retried content"), make([]byte, 3<<20+5)
	if _, err := rand.Read(large); err != nil {
		t.Fatal(err)
	}
	eachCloud(t, func(t *testing.T, c cloudCase) {
		for _, fault := range []struct {
			name string
			fail func(http.ResponseWriter)
		}{
			{"503", func(w http.ResponseWriter) { c.fail(w, 503, "ServerBusy") }},
			{"500", func(w http.ResponseWriter) { c.fail(w, 500, "InternalError") }},
			{"429", func(w http.ResponseWriter) { c.fail(w, 429, "rateLimitExceeded") }},
			{"408", func(w http.ResponseWriter) { c.fail(w, 408, "") }},
			{"proxy 502", func(w http.ResponseWriter) { http.Error(w, "<html>bad gateway</html>", http.StatusBadGateway) }},
			{"dropped connection", hangUp},
		} {
			t.Run(fault.name, func(t *testing.T) {
				var w waits
				retried := 0
				s, _, f := c.new(t, func(o *CloudOptions) { o.sleep = w.sleep })
				s.SetRetryHook(func() { retried++ })
				// Every distinct request fails at first.
				var mu sync.Mutex
				seen := map[string]int{}
				f.SetIntercept(func(w http.ResponseWriter, r *http.Request, key string) bool {
					q := r.URL.Query()
					q.Del("upload_id")
					id := r.Method + key + q.Encode() + r.Header.Get("Content-Range")
					mu.Lock()
					seen[id]++
					n := seen[id]
					mu.Unlock()
					limit := 2
					if r.Header.Get("Content-Range") != "" {
						// A chunk and the question what arrived of it
						// share the retries of one request.
						limit = 1
					}
					if n <= limit {
						fault.fail(w)
						return true
					}
					return false
				})
				for _, content := range [][]byte{small, large} {
					info, err := s.Put(t.Context(), bytes.NewReader(content), Digest{})
					if err != nil {
						t.Fatalf("Put: %v; requests %q", err, f.Requests())
					}
					if got, ok := f.Object(s.key(info.Digest)); !ok || !bytes.Equal(got, content) {
						t.Fatal("object missing or wrong")
					}
				}
				rc, _, err := s.Get(t.Context(), Sum(small))
				if err != nil {
					t.Fatalf("Get: %v", err)
				}
				got, err := io.ReadAll(rc)
				_ = rc.Close()
				if err != nil || !bytes.Equal(got, small) {
					t.Fatalf("Get = %q, %v", got, err)
				}
				if rc, _, err = s.GetRange(t.Context(), Sum(small), 2, 3); err != nil {
					t.Fatalf("GetRange: %v", err)
				}
				_ = rc.Close()
				if err := s.Delete(t.Context(), Sum(small)); err != nil {
					t.Fatalf("Delete: %v", err)
				}
				if n := len(w.all()); n < 8 || n != retried {
					t.Errorf("waited %d times, hook called %d times", n, retried)
				}
			})
		}
	})
}

// TestCloudRetryLimits checks what is not retried, and that retrying stops.
func TestCloudRetryLimits(t *testing.T) {
	d := Sum([]byte("x"))
	eachCloud(t, func(t *testing.T, c cloudCase) {
		var w waits
		s, _, f := c.new(t, func(o *CloudOptions) { o.sleep = w.sleep })
		always := func(status int, code string) {
			f.SetIntercept(func(w http.ResponseWriter, _ *http.Request, _ string) bool { c.fail(w, status, code); return true })
		}
		always(http.StatusForbidden, "Denied")
		var ce *CloudError
		if _, _, err := s.Get(t.Context(), d); !errors.As(err, &ce) || ce.StatusCode != http.StatusForbidden || ce.Code != "Denied" || errors.Is(err, ErrNotFound) {
			t.Errorf("Get with 403 = %v", err)
		}
		if n := len(f.Requests()); n != 1 {
			t.Errorf("403 sent %d times, want 1", n)
		}
		always(http.StatusServiceUnavailable, "Busy")
		if err := s.Delete(t.Context(), d); !errors.As(err, &ce) || ce.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("Delete with a persistent 503 = %v", err)
		}
		if n := f.Count("DELETE"); n != 1+DefaultS3MaxRetries {
			t.Errorf("persistent 503 sent %d times, want %d", n, 1+DefaultS3MaxRetries)
		}

		// Retry-After sets the wait, up to a bound.
		w = waits{}
		for _, after := range []string{"2", "3600"} {
			f.SetIntercept(failFirst(1, anyRequest, func(w http.ResponseWriter) {
				w.Header().Set("Retry-After", after)
				c.fail(w, 429, "rateLimitExceeded")
			}))
			if _, err := s.Exists(t.Context(), d); err != nil {
				t.Fatal(err)
			}
		}
		if got := w.all(); !slices.Equal(got, []time.Duration{2 * time.Second, maxRetryAfter}) {
			t.Errorf("waits = %v, want 2s and %v", got, maxRetryAfter)
		}

		// A caller that gives up ends the retries.
		ctx, cancel := context.WithCancel(t.Context())
		before := len(f.Requests())
		f.SetIntercept(func(w http.ResponseWriter, _ *http.Request, _ string) bool {
			cancel()
			c.fail(w, 503, "Busy")
			return true
		})
		if _, err := s.Put(ctx, strings.NewReader("canceled"), Digest{}); err == nil {
			t.Error("Put with a canceled context succeeded")
		}
		if n := len(f.Requests()) - before; n != 1 {
			t.Errorf("%d requests after the context ended, want 1", n)
		}
		assertEmptyDir(t, s.tempDir)
	})
}

// TestCloudMissingStore checks that a missing container or bucket is not
// taken for a missing blob: garbage collection and proxies act on that.
func TestCloudMissingStore(t *testing.T) {
	check := func(t *testing.T, s Store) {
		d := Sum([]byte("x"))
		if _, _, err := s.Get(t.Context(), d); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("Get = %v", err)
		}
		if ok, err := s.Exists(t.Context(), d); ok || err == nil {
			t.Errorf("Exists = %v, %v", ok, err)
		}
		if err := s.Delete(t.Context(), d); err == nil {
			t.Error("Delete succeeded")
		}
		if _, err := s.Put(t.Context(), strings.NewReader("x"), Digest{}); err == nil {
			t.Error("Put succeeded")
		}
		if _, err := s.(Lister).List(t.Context(), Digest{}, 5); err == nil {
			t.Error("List succeeded")
		}
		if _, err := s.(MarkerStore).ReadMarker(t.Context()); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("ReadMarker = %v", err)
		}
	}
	t.Run("azure", func(t *testing.T) {
		s, _ := newTestAzure(t, func(o *AzureOptions) { o.Container = "elsewhere" })
		check(t, s)
	})
	t.Run("gcs", func(t *testing.T) {
		s, _ := newTestGCS(t, func(o *GCSOptions) { o.Bucket = "elsewhere" })
		check(t, s)
	})
}

// TestCloudTokens checks the life of an access token: kept while it is
// good, replaced once when the service refuses it, not asked for in a loop.
func TestCloudTokens(t *testing.T) {
	eachCloud(t, func(t *testing.T, c cloudCase) {
		clk := &fakeClock{t: time.Now()}
		s, _, f := c.new(t, func(o *CloudOptions) { o.now = clk.now })
		tok := c.tokens(f)
		content := bytes.Repeat([]byte("token"), 1<<20)
		if _, err := s.Put(t.Context(), bytes.NewReader(content), Digest{}); err != nil {
			t.Fatal(err)
		}
		if n := tok.Issued(); n != 1 {
			t.Errorf("%d tokens issued for one upload, want 1", n)
		}

		// Refused right after it was issued: no other is asked for.
		tok.Revoke()
		var ce *CloudError
		if _, err := s.Stat(t.Context(), Sum(content)); !errors.As(err, &ce) || ce.StatusCode != http.StatusUnauthorized {
			t.Errorf("Stat with a new token refused = %v", err)
		}
		if n := tok.Issued(); n != 1 {
			t.Errorf("%d tokens issued, want 1", n)
		}

		// Refused later, as when the identity was changed: replaced, and
		// the request sent again; also in the middle of a large upload.
		clk.advance(2 * time.Minute)
		if _, err := s.Stat(t.Context(), Sum(content)); err != nil {
			t.Errorf("Stat with an old token refused = %v", err)
		}
		if n := tok.Issued(); n != 2 {
			t.Errorf("%d tokens issued, want 2", n)
		}
		clk.advance(2 * time.Minute)
		var once sync.Once
		f.SetIntercept(func(w http.ResponseWriter, r *http.Request, _ string) bool {
			refused := false
			if c.commit(r) {
				once.Do(func() { tok.Revoke(); c.fail(w, http.StatusUnauthorized, "expired"); refused = true })
			}
			return refused
		})
		other := bytes.Repeat([]byte("other"), 1<<20)
		if _, err := s.Put(t.Context(), bytes.NewReader(other), Digest{}); err != nil {
			t.Fatalf("Put across a refused token: %v", err)
		}
		if got, _ := f.Object(s.key(Sum(other))); !bytes.Equal(got, other) {
			t.Error("object missing or wrong")
		}
		if n := tok.Issued(); n != 3 {
			t.Errorf("%d tokens issued, want 3", n)
		}
	})
	t.Run("no token", func(t *testing.T) {
		src := &tokensOf{err: errors.New("the identity is not known")}
		s, f := newTestGCS(t, func(o *GCSOptions) { o.Tokens = src })
		var cred *CredentialsError
		_, err := s.Put(t.Context(), strings.NewReader("x"), Digest{})
		if !errors.As(err, &cred) || cred.Service != "gcs" || cred.Source != "test-identity" {
			t.Errorf("Put = %v, want a CredentialsError", err)
		}
		if len(f.Requests()) != 0 {
			t.Error("requests sent without a token")
		}
	})
}

// TestCloudRedirects checks that no redirect is followed, for any request,
// so no token goes to another host.
func TestCloudRedirects(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("%s %s reached another host, Authorization %q", r.Method, r.URL, r.Header.Get("Authorization"))
	}))
	defer other.Close()
	eachCloud(t, func(t *testing.T, c cloudCase) {
		for _, status := range []int{301, 302, 303, 307} {
			s, st, f := c.new(t, nil)
			f.SetIntercept(func(w http.ResponseWriter, _ *http.Request, _ string) bool {
				w.Header().Set("Location", other.URL+"/elsewhere")
				w.WriteHeader(status)
				return true
			})
			d := Sum([]byte("x"))
			_, _, getErr := s.Get(t.Context(), d)
			_, _, rangeErr := s.GetRange(t.Context(), d, 0, 1)
			_, statErr := s.Stat(t.Context(), d)
			_, putErr := s.Put(WithRewrite(t.Context()), strings.NewReader("x"), Digest{})
			_, largeErr := s.Put(WithRewrite(t.Context()), bytes.NewReader(make([]byte, 2<<20)), Digest{})
			_, listErr := st.(Lister).List(t.Context(), Digest{}, 1)
			for i, err := range []error{getErr, rangeErr, statErr, putErr, largeErr, listErr, s.Delete(t.Context(), d)} {
				if !isCloudStatus(err, status) {
					t.Errorf("status %d, operation %d: error = %v", status, i, err)
				}
			}
		}
	})
}

// TestCloudErrorsHoldNoSecret has the service repeat what authorized a
// request, and connections fail in the middle of an upload.
func TestCloudErrorsHoldNoSecret(t *testing.T) {
	check := func(t *testing.T, err error) {
		t.Helper()
		if err == nil {
			t.Error("no error")
			return
		}
		for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
			if strings.Contains(text, "do-not-print") {
				t.Errorf("error leaks a secret: %s", text)
			}
		}
	}
	large := make([]byte, 2<<20)
	eachCloud(t, func(t *testing.T, c cloudCase) {
		for name, fail := range map[string]func(http.ResponseWriter, *http.Request){
			"echo": func(w http.ResponseWriter, r *http.Request) {
				secret := r.Header.Get("Authorization") + r.URL.Query().Get("upload_id")
				w.Header().Set("X-Ms-Error-Code", secret)
				w.Header().Set("X-Ms-Request-Id", secret)
				w.Header().Set("X-Guploader-Uploadid", secret)
				c.fail(w, http.StatusBadRequest, secret)
			},
			"hang up": func(w http.ResponseWriter, _ *http.Request) { hangUp(w) },
			"malformed": func(w http.ResponseWriter, r *http.Request) {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 "+r.Header.Get("Authorization")+r.URL.Query().Get("upload_id")+"\r\n\r\n")
				_ = conn.Close()
			},
		} {
			t.Run(name, func(t *testing.T) {
				s, _, f := c.new(t, nil)
				f.SetIntercept(func(w http.ResponseWriter, r *http.Request, _ string) bool { fail(w, r); return true })
				_, err := s.Stat(t.Context(), Sum(nil))
				check(t, err)
				f.SetIntercept(func(w http.ResponseWriter, r *http.Request, _ string) bool {
					if !c.commit(r) && !strings.Contains(r.Header.Get("Content-Range"), "*") && r.Method != http.MethodDelete {
						return false
					}
					fail(w, r)
					return true
				})
				_, err = s.Put(t.Context(), bytes.NewReader(large), Digest{})
				check(t, err)
			})
		}
	})
}

// TestCloudCommitAnswerLost checks a large upload that completed although
// the answer never came.
func TestCloudCommitAnswerLost(t *testing.T) {
	content := bytes.Repeat([]byte("lost"), 1<<20)
	eachCloud(t, func(t *testing.T, c cloudCase) {
		s, _, f := c.new(t, nil)
		h := f.(http.Handler)
		var once sync.Once
		f.SetIntercept(func(w http.ResponseWriter, r *http.Request, _ string) bool {
			lost := false
			if c.commit(r) {
				once.Do(func() {
					lost = true
					f.SetIntercept(nil)
					h.ServeHTTP(httptest.NewRecorder(), r)
					hangUp(w)
				})
			}
			return lost
		})
		info, err := s.Put(t.Context(), bytes.NewReader(content), Digest{})
		if err != nil {
			t.Fatalf("Put: %v; requests %q", err, f.Requests())
		}
		if got, ok := f.Object(s.key(info.Digest)); !ok || !bytes.Equal(got, content) {
			t.Error("object missing or wrong")
		}
	})
}

// TestCloudUploadDamaged checks that content damaged between the hashing
// and the service, on disk or on the wire, does not become a blob.
func TestCloudUploadDamaged(t *testing.T) {
	eachCloud(t, func(t *testing.T, c cloudCase) {
		for _, size := range []int{100, 2<<20 + 100} {
			s, _, f := c.new(t, nil)
			content := bytes.Repeat([]byte{1}, size)
			// The pin is taken between the hashing and the upload.
			s.SetPinner(PinnerFunc(func(context.Context, Digest) (PinID, bool, error) {
				files, err := filepath.Glob(filepath.Join(s.tempDir, "*.tmp"))
				if err != nil || len(files) != 1 {
					return 0, false, fmt.Errorf("spool files %q: %w", files, err)
				}
				spool, err := os.OpenFile(files[0], os.O_WRONLY, 0)
				if err != nil {
					return 0, false, err
				}
				_, err = spool.WriteAt([]byte{2}, int64(size-1))
				return 1, false, errors.Join(err, spool.Close())
			}))
			if _, err := s.Put(t.Context(), bytes.NewReader(content), Digest{}); err == nil {
				t.Errorf("%d bytes: Put of damaged content succeeded", size)
			}
			if _, ok := f.Object(s.key(Sum(content))); ok {
				t.Errorf("%d bytes: damaged content became a blob", size)
			}
			assertEmptyDir(t, s.tempDir)
		}
	})
}

// TestCloudDeleteDeadline checks the deadline fence of garbage collection
// (ADR 0038, P-1): no DELETE is sent that might take effect after it, not
// by a retry and not after waiting for a token.
func TestCloudDeleteDeadline(t *testing.T) {
	const pause = 600 * time.Millisecond
	eachCloud(t, func(t *testing.T, c cloudCase) {
		for _, tt := range []struct {
			name  string
			slack time.Duration
			want  int
		}{{"no attempt fits", -time.Second, 0}, {"one attempt fits", pause * 2 / 3, 1}, {"two attempts fit", pause * 5 / 3, 2}} {
			t.Run(tt.name, func(t *testing.T) {
				s, _, f := c.new(t, func(o *CloudOptions) {
					o.ResponseHeaderTimeout, o.MaxRetries = 100*time.Millisecond, 10
					o.sleep = func(ctx context.Context, _ time.Duration) error { return sleepContext(ctx, pause) }
				})
				f.SetIntercept(func(w http.ResponseWriter, _ *http.Request, _ string) bool { c.fail(w, 503, "Busy"); return true })
				ctx, cancel := context.WithTimeout(t.Context(), s.deleteBound+tt.slack)
				defer cancel()
				if err := s.Delete(ctx, Sum([]byte("x"))); !errors.Is(err, ErrDeleteDeadline) {
					t.Errorf("Delete = %v, want ErrDeleteDeadline", err)
				}
				if n := f.Count("DELETE"); n != tt.want {
					t.Errorf("DELETE sent %d times, want %d", n, tt.want)
				}
			})
		}
	})
	t.Run("after the token", func(t *testing.T) {
		s, f := newTestGCS(t, func(o *GCSOptions) {
			o.ResponseHeaderTimeout = 250 * time.Millisecond
			o.Tokens.(*tokensOf).wait = 300 * time.Millisecond
		})
		ctx, cancel := context.WithTimeout(t.Context(), s.deleteBound+150*time.Millisecond)
		defer cancel()
		if err := s.Delete(ctx, Sum([]byte("x"))); !errors.Is(err, ErrDeleteDeadline) {
			t.Errorf("Delete = %v, want ErrDeleteDeadline", err)
		}
		if got := f.Requests(); len(got) != 0 {
			t.Errorf("requests sent = %q, want none", got)
		}
	})
}

func TestCloudModTime(t *testing.T) {
	when := time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC)
	eachCloud(t, func(t *testing.T, c cloudCase) {
		s, st, f := c.new(t, nil)
		d := putBlobs(t, st, 1)[0]
		f.SetModTime(s.key(d), when)
		if info, err := s.Stat(t.Context(), d); err != nil || !info.ModTime.Equal(when) {
			t.Errorf("Stat = %+v, %v, want ModTime %v", info, err, when)
		}
		infos, err := st.(Lister).List(t.Context(), Digest{}, 1)
		if err != nil || len(infos) != 1 || !infos[0].ModTime.Equal(when) {
			t.Errorf("List = %+v, %v", infos, err)
		}
	})
}

// TestCloudListIsComplete checks that a listing over pages that hold no
// blob, or fewer than asked for, misses none and lists nothing else.
func TestCloudListIsComplete(t *testing.T) {
	eachCloud(t, func(t *testing.T, c cloudCase) {
		s, st, f := c.new(t, func(o *CloudOptions) { o.Prefix = "prod/" })
		want := putBlobs(t, st, 11)
		h := Sum([]byte("not stored")).Hex()
		for i := range 7 {
			f.SetObject(fmt.Sprintf("prod/sha256/00/junk%d", i), []byte("junk"))
		}
		for _, k := range junkKeys("prod/", h) {
			f.SetObject(k, []byte("junk"))
		}
		f.SetObject("sha256/"+h[:2]+"/"+h, []byte("other"))
		f.SetObject("prod2/sha256/"+h[:2]+"/"+h, []byte("other"))
		if err := s.WriteMarker(t.Context(), []byte("owner")); err != nil {
			t.Fatal(err)
		}
		for _, pageCap := range []int{1, 3, 1000} {
			f.SetPageCap(pageCap)
			for _, limit := range []int{1, 2, 5, MaxListLimit} {
				if got := listAll(t, st.(Lister), limit); !slices.Equal(got, want) {
					t.Errorf("pages of %d, limit %d: listed %v, want %v", pageCap, limit, got, want)
				}
			}
		}
		// A page that fails for good fails the listing: a part of it is
		// never returned as the whole.
		f.SetPageCap(3)
		n := 0
		f.SetIntercept(func(w http.ResponseWriter, _ *http.Request, _ string) bool {
			if n++; n > 2 {
				c.fail(w, http.StatusForbidden, "Denied")
				return true
			}
			return false
		})
		if infos, err := st.(Lister).List(t.Context(), Digest{}, MaxListLimit); err == nil {
			t.Errorf("List with a failing page returned %d blobs", len(infos))
		}
	})
}

// TestCloudListBadAnswers checks answers that must not pass for the end of
// the listing.
func TestCloudListBadAnswers(t *testing.T) {
	bodies := map[string][]string{
		"azure": {"", "{}", "<html>login</html>", "<Error><Code>X</Code></Error>", "<EnumerationResults><Blobs>",
			`<EnumerationResults><Blobs/><NextMarker>same</NextMarker></EnumerationResults>`},
		"gcs": {"", "{}", "null", "<html>login</html>", `{"kind":"storage#object"}`, `{"kind":"storage#objects","items":[`,
			`{"kind":"storage#objects","nextPageToken":"same"}`,
			`{"kind":"storage#objects","items":[{"name":"sha256/` + strings.Repeat("a", 2) + `/` + strings.Repeat("a", 64) + `"}]}`},
	}
	eachCloud(t, func(t *testing.T, c cloudCase) {
		_, st, f := c.new(t, nil)
		for _, body := range bodies[c.name] {
			f.SetIntercept(func(w http.ResponseWriter, _ *http.Request, _ string) bool {
				_, _ = io.WriteString(w, body)
				return true
			})
			if infos, err := st.(Lister).List(t.Context(), Digest{}, 10); err == nil {
				t.Errorf("answer %q listed %d blobs without an error", body, len(infos))
			}
		}
	})
}

func TestCloudSweepsStaleSpool(t *testing.T) {
	eachCloud(t, func(t *testing.T, c cloudCase) {
		dir := t.TempDir()
		old := time.Now().Add(-48 * time.Hour)
		stale, recent, foreign := "stowhouse-"+c.name+"-1.tmp", "stowhouse-"+c.name+"-2.tmp", "other-1.tmp"
		for name, mtime := range map[string]time.Time{stale: old, recent: time.Now(), foreign: old} {
			p := filepath.Join(dir, name)
			if err := errors.Join(os.WriteFile(p, []byte("x"), 0o600), os.Chtimes(p, mtime, mtime)); err != nil {
				t.Fatal(err)
			}
		}
		c.new(t, func(o *CloudOptions) { o.TempDir = dir })
		for name, want := range map[string]bool{stale: false, recent: true, foreign: true} {
			if _, err := os.Stat(filepath.Join(dir, name)); (err == nil) != want {
				t.Errorf("%s kept = %v, want %v", name, err == nil, want)
			}
		}
	})
}

// TestCloudResponseHeaderTimeout checks that a stalled endpoint fails the
// attempt, and that completing a large upload may take longer.
func TestCloudResponseHeaderTimeout(t *testing.T) {
	eachCloud(t, func(t *testing.T, c cloudCase) {
		s, _, f := c.new(t, func(o *CloudOptions) { o.ResponseHeaderTimeout = 400 * time.Millisecond })
		f.SetIntercept(failFirst(1, c.stat, func(http.ResponseWriter) { time.Sleep(time.Second) }))
		if _, err := s.Put(t.Context(), strings.NewReader("stalled"), Digest{}); err != nil {
			t.Fatalf("Put through a stalled request: %v", err)
		}
		commits := 0
		f.SetIntercept(func(_ http.ResponseWriter, r *http.Request, _ string) bool {
			if c.commit(r) {
				commits++
				time.Sleep(800 * time.Millisecond)
			}
			return false
		})
		if _, err := s.Put(t.Context(), bytes.NewReader(make([]byte, 2<<20)), Digest{}); err != nil {
			t.Fatalf("Put with a slow commit: %v", err)
		}
		if commits != 1 {
			t.Errorf("the slow commit was sent %d times, want 1", commits)
		}
	})
}

func TestNewCloudValidation(t *testing.T) {
	src := &tokensOf{t: &fakecloud.Tokens{}}
	azure := func(f func(*AzureOptions)) func() error {
		o := AzureOptions{Endpoint: "https://a.blob.core.windows.net", Account: "a", Container: "c", Tokens: src}
		f(&o)
		return func() error { _, err := NewAzure(o); return err }
	}
	gcs := func(f func(*GCSOptions)) func() error {
		o := GCSOptions{Endpoint: "https://storage.googleapis.com", Bucket: "b", Tokens: src}
		f(&o)
		return func() error { _, err := NewGCS(o); return err }
	}
	for _, tt := range []struct {
		name string
		new  func() error
		want string
	}{
		{"azure", azure(func(*AzureOptions) {}), ""},
		{"azure key over http", azure(func(o *AzureOptions) { o.Endpoint, o.Tokens, o.AccountKey = "http://azurite:10000", nil, "a2V5" }), ""},
		{"azure no container", azure(func(o *AzureOptions) { o.Container = "" }), "required"},
		{"azure no credentials", azure(func(o *AzureOptions) { o.Tokens = nil }), "account key or"},
		{"azure two credentials", azure(func(o *AzureOptions) { o.AccountKey = "a2V5" }), "account key or"},
		{"azure bad key", azure(func(o *AzureOptions) { o.Tokens, o.AccountKey = nil, "do-not-print!" }), "not base64"},
		{"azure token over http", azure(func(o *AzureOptions) { o.Endpoint = "http://azurite:10000" }), "must be https"},
		{"azure endpoint with a path", azure(func(o *AzureOptions) { o.Endpoint = "https://h/x" }), "only a scheme and host"},
		{"azure endpoint with a user", azure(func(o *AzureOptions) { o.Endpoint = "https://u:do-not-print@h" }), "only a scheme and host"},
		{"azure prefix", azure(func(o *AzureOptions) { o.Prefix = "/x" }), "prefix"},
		{"azure temp dir", azure(func(o *AzureOptions) { o.TempDir = "/does/not/exist" }), "spool"},
		{"gcs", gcs(func(*GCSOptions) {}), ""},
		{"gcs no bucket", gcs(func(o *GCSOptions) { o.Bucket = "" }), "required"},
		{"gcs no tokens", gcs(func(o *GCSOptions) { o.Tokens = nil }), "source of tokens"},
		{"gcs token over http", gcs(func(o *GCSOptions) { o.Endpoint = "http://storage.example.com" }), "must be https"},
		{"gcs endpoint", gcs(func(o *GCSOptions) { o.Endpoint = "ftp://h" }), "http or https"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.new()
			if tt.want == "" {
				if err != nil {
					t.Error(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "do-not-print") {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

// allocated is how many bytes the process has allocated so far.
func allocated() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.TotalAlloc
}

// Large blobs are streamed: an upload does not hold one in memory.
func TestCloudUploadMemory(t *testing.T) {
	const size = 256 << 20
	run := func(t *testing.T, name string, put func(o CloudOptions, endpoint string) (Store, error), h http.Handler) {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				h.ServeHTTP(w, r)
			}))
			defer srv.Close()
			o := testCloudOptions(t)
			o.PartSize = 64 << 20
			s, err := put(o, srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			before := allocated()
			if _, err := s.Put(t.Context(), io.LimitReader(zeros{}, size), Digest{}); err != nil {
				t.Fatal(err)
			}
			if got := allocated() - before; got > 32<<20 {
				t.Errorf("the upload of %d MiB allocated %d MiB", size>>20, got>>20)
			}
		})
	}
	src := &tokensOf{t: &fakecloud.Tokens{}}
	run(t, "azure", func(o CloudOptions, endpoint string) (Store, error) {
		return NewAzure(AzureOptions{CloudOptions: o, Endpoint: endpoint, Account: "a", Container: "c", Tokens: src})
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set("X-Ms-Error-Code", "BlobNotFound")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	run(t, "gcs", func(o CloudOptions, endpoint string) (Store, error) {
		return NewGCS(GCSOptions{CloudOptions: o, Endpoint: endpoint, Bucket: "b", Tokens: src})
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var first, last, total int
		switch r.Method {
		case http.MethodGet:
			fakecloud.GCSError(w, http.StatusNotFound, "notFound", "No such object")
		case http.MethodPost:
			w.Header().Set("Location", "/upload/session?upload_id=1")
		default:
			if _, err := fmt.Sscanf(r.Header.Get("Content-Range"), "bytes %d-%d/%d", &first, &last, &total); err == nil && last < total-1 {
				w.Header().Set("Range", fmt.Sprintf("bytes=0-%d", last))
				w.WriteHeader(http.StatusPermanentRedirect)
			}
		}
	}))
}

// zeros reads as zero bytes without end.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestCloudDefaults(t *testing.T) {
	s, _ := newTestAzure(t, nil)
	if got := s.azure.now(); time.Since(got).Abs() > time.Minute {
		t.Errorf("clock = %v", got)
	}
	if s.client.CheckRedirect == nil || s.slow.CheckRedirect == nil {
		t.Error("a client follows redirects")
	}
	tr, slow := s.client.Transport.(*http.Transport), s.slow.Transport.(*http.Transport)
	if tr.ResponseHeaderTimeout != DefaultS3ResponseHeaderTimeout || slow.ResponseHeaderTimeout != slowRequestFactor*DefaultS3ResponseHeaderTimeout {
		t.Errorf("header timeouts = %v and %v", tr.ResponseHeaderTimeout, slow.ResponseHeaderTimeout)
	}
}
