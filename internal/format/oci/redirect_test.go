package oci

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// signingBlobs is a blob store that signs URLs of host for blobs of min
// bytes and more.
type signingBlobs struct {
	*brokenBlobs
	host string
	min  int64

	mu     sync.Mutex
	err    error
	signed int
}

func (s *signingBlobs) SignURL(_ context.Context, d blob.Digest, size int64) (*url.URL, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	if size < s.min {
		return nil, nil
	}
	s.signed++
	return &url.URL{Scheme: "https", Host: s.host, Path: "/" + d.Hex(), RawQuery: "sig=SECRETSIG"}, nil
}

func (s *signingBlobs) set(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
}

func location(d blob.Digest) string { return "https://store.example.net/" + d.Hex() + "?sig=SECRETSIG" }

// client marks the requests to h as the server's router does.
func client(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(WithRedirects(r.Context())))
	})
}

// redirecting has repoImages of e redirect to a store at store.example.net.
func (e *env) redirecting() *signingBlobs {
	e.t.Helper()
	s := &signingBlobs{brokenBlobs: e.blobs, host: "store.example.net", min: 5}
	r, _ := e.cfg.Repository(repoImages)
	r.OCI = &config.OCISettings{RedirectDownloads: true}
	eng, err := policy.New(policy.Options{Repo: repoImages, Store: e.store})
	if err != nil {
		e.t.Fatal(err)
	}
	deps := e.deps
	deps.Blobs, deps.Policy = s, eng
	h, err := Format{}.NewHostedHandler(r, deps)
	if err != nil {
		e.t.Fatal(err)
	}
	e.handlers[repoImages] = client(TranslateErrors(deps.Auth.WritableMiddleware(repoImages, h)))
	return s
}

func wantRedirect(t *testing.T, what string, rec *httptest.ResponseRecorder, d blob.Digest) {
	t.Helper()
	want(t, what, rec, http.StatusTemporaryRedirect)
	h := rec.Header()
	if h.Get("Location") != location(d) || h.Get("Cache-Control") != "no-store" || h.Get("Referrer-Policy") != "no-referrer" || h.Get("Docker-Content-Digest") != d.String() {
		t.Errorf("%s: headers %v", what, h)
	}
	if rec.Body.Len() != 0 || h.Get("Content-Length") != "0" || h.Get("ETag") != "" || h.Get("Accept-Ranges") != "" || h.Get("Content-Type") != "" {
		t.Errorf("%s: body %q, headers %v", what, rec.Body.String(), h)
	}
}

func wantServed(t *testing.T, what string, rec *httptest.ResponseRecorder, code int, body string) {
	t.Helper()
	want(t, what, rec, code)
	if rec.Header().Get("Location") != "" || rec.Body.String() != body {
		t.Errorf("%s: Location %q, body %q, want %q", what, rec.Header().Get("Location"), rec.Body.String(), body)
	}
}

func TestRedirectHosted(t *testing.T) {
	e := newEnv(t, false)
	s := e.redirecting()
	const content = "a layer of an image"
	d := e.putBlob(repoImages, "acme/app", content)
	path := "acme/app/blobs/" + d.String()

	wantRedirect(t, "GET", e.get(repoImages, path, tokReader), d)
	wantRedirect(t, "GET of a range", e.get(repoImages, path, tokReader, "Range", "bytes=2-4"), d)
	if n := e.blobs.gets.Load() + e.blobs.ranges.Load(); n != 0 {
		t.Errorf("the blob was read %d times for a redirect", n)
	}

	// Access is decided first, and no URL is signed for who has none.
	n := s.signed
	wantError(t, "anonymous", e.get(repoImages, path, ""), http.StatusUnauthorized, CodeUnauthorized)
	wantError(t, "wrong token", e.get(repoImages, path, "nope"), http.StatusUnauthorized, CodeUnauthorized)
	if rec := e.get(repoImages, "other/app/blobs/"+d.String(), tokScoped); rec.Code < 400 {
		t.Errorf("outside the token's paths = %d", rec.Code)
	}
	wantError(t, "a blob of another image", e.get(repoImages, "acme/other/blobs/"+d.String(), tokReader), http.StatusNotFound, CodeBlobUnknown)
	want(t, "a range outside the blob", e.get(repoImages, path, tokReader, "Range", "bytes=100-"), http.StatusRequestedRangeNotSatisfiable)
	if s.signed != n {
		t.Errorf("%d URLs were signed for refused requests", s.signed-n)
	}

	// What stowhouse answers itself.
	wantServed(t, "HEAD", e.do(http.MethodHead, repoImages, path, tokReader), http.StatusOK, "")
	wantServed(t, "If-None-Match", e.get(repoImages, path, tokReader, "If-None-Match", `"`+d.String()+`"`), http.StatusNotModified, "")
	for _, h := range []string{"If-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range"} {
		if rec := e.get(repoImages, path, tokReader, h, "x"); rec.Code == http.StatusTemporaryRedirect {
			t.Errorf("%s was redirected", h)
		}
	}
	small := e.putBlob(repoImages, "acme/app", "tiny")
	wantServed(t, "a small blob", e.get(repoImages, "acme/app/blobs/"+small.String(), tokReader), http.StatusOK, "tiny")
	unmeasured := e.linkBlob(repoImages, "acme/app", "not measured yet", 0)
	wantServed(t, "a link without a size", e.get(repoImages, "acme/app/blobs/"+unmeasured.String(), tokReader), http.StatusOK, "not measured yet")
	_, body := e.pushImage(repoImages, "acme/app", "1.0", time.Now())
	wantServed(t, "a manifest", e.get(repoImages, "acme/app/manifests/1.0", tokReader), http.StatusOK, body)

	// A client that would keep its token on the way there.
	s.host = "cdn.example.com" // httptest's Host is example.com.
	wantServed(t, "a store below the registry's host", e.get(repoImages, path, tokReader), http.StatusOK, content)
	s.host = "store.example.net"

	// A failure to sign is no failure to pull.
	s.set(errors.New("no credentials"))
	wantServed(t, "signing fails", e.get(repoImages, path, tokReader), http.StatusOK, content)

	m := e.metrics()
	for _, line := range []string{
		`stowhouse_blob_redirects_total{repo="images",result="redirected"} 2`,
		`stowhouse_blob_redirects_total{repo="images",result="failed"} 1`,
	} {
		if !strings.Contains(m, line) {
			t.Errorf("metrics lack %s", line)
		}
	}
	log := e.audit.String()
	if !strings.Contains(log, `"redirected":true`) {
		t.Errorf("the audit log does not say so:\n%s", log)
	}
	if strings.Contains(log+m, "SECRETSIG") {
		t.Error("the signature is in the audit log or the metrics")
	}
}

// TestRedirectAddressBound: a signed URL works from everywhere, so a token that
// does not is served by stowhouse, also where it need not have been sent.
func TestRedirectAddressBound(t *testing.T) {
	for _, anonymous := range []bool{false, true} {
		e := newEnv(t, anonymous)
		const content, bound = "a layer of an image", "stw_oci_bound-to-addresses"
		e.cfg.Auth.Tokens = append(e.cfg.Auth.Tokens, config.Token{Name: "bound", SHA256: auth.Hash(bound), Repositories: []string{"*"},
			Scopes: []string{config.ScopeRead}, AllowedCIDRs: []string{"192.0.2.0/24"}}) // The address httptest has.
		var err error
		if e.deps.Auth, err = auth.New(auth.Options{Config: e.cfg}); err != nil {
			t.Fatal(err)
		}
		s := e.redirecting()
		d := e.putBlob(repoImages, "acme/app", content)
		path := "acme/app/blobs/" + d.String()
		wantRedirect(t, "a token without ranges", e.get(repoImages, path, tokReader), d)
		wantServed(t, "a token with ranges", e.get(repoImages, path, bound), http.StatusOK, content)
		if s.signed != 1 {
			t.Errorf("%d URLs were signed, want the other token's alone", s.signed)
		}
	}
}

// TestRedirectNotAsked: neither a repository without the option, nor code
// that calls a handler itself, gets a redirect.
func TestRedirectNotAsked(t *testing.T) {
	e := newEnv(t, false)
	const content = "a layer of an image"
	d := e.putBlob(repoImages, "acme/app", content)
	path := "acme/app/blobs/" + d.String()

	s := &signingBlobs{brokenBlobs: e.blobs, host: "store.example.net"}
	e.deps.Blobs = s
	e.mount(repoImages, nil, false)
	e.handlers[repoImages] = client(e.handlers[repoImages])
	wantServed(t, "without the option", e.get(repoImages, path, tokReader), http.StatusOK, content)

	e.redirecting()
	marked := e.handlers[repoImages]
	e.handlers[repoImages] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, _ := inquiry.With(r.Context(), inquiry.Options{})
		marked.ServeHTTP(w, r.WithContext(ctx))
	})
	if rec := e.get(repoImages, path, tokReader); rec.Code == http.StatusTemporaryRedirect {
		t.Error("an inquiry was redirected")
	}

	r, _ := e.cfg.Repository(repoImages)
	r.OCI = &config.OCISettings{RedirectDownloads: true}
	eng, err := policy.New(policy.Options{Repo: repoImages, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	e.deps.Policy = eng
	h, err := Format{}.NewHostedHandler(r, e.deps)
	if err != nil {
		t.Fatal(err)
	}
	e.handlers[repoImages] = TranslateErrors(e.deps.Auth.WritableMiddleware(repoImages, h))
	wantServed(t, "called in process", e.get(repoImages, path, tokReader), http.StatusOK, content)
	if s.signed != 0 {
		t.Errorf("%d URLs were signed", s.signed)
	}
}

func TestRedirectProxy(t *testing.T) {
	e := newProxyEnv(t)
	s := &signingBlobs{brokenBlobs: e.blobs, host: "store.example.net", min: 5}
	h := e.proxies[repoHub]
	h.redirect.signer = s
	e.handlers[repoHub] = client(e.handlers[repoHub])
	img := e.reg.AddImage(t, "acme/app", "1.0", "linux/amd64")
	layer, err := blob.ParseDigest(img.Blobs[1])
	if err != nil {
		t.Fatal(err)
	}
	path := "acme/app/blobs/" + layer.String()

	// The first download is fetched, checked and stored before the client is
	// sent to the store.
	wantRedirect(t, "first GET", e.get(repoHub, path), layer)
	info, err := e.blobs.Stat(t.Context(), layer)
	if err != nil {
		t.Fatalf("the blob is not stored: %v", err)
	}
	fetched := e.upstreamRequests("GET /v2/" + path) // With the one that was told to get a token.
	wantRedirect(t, "second GET", e.get(repoHub, path), layer)
	wantRedirect(t, "a range", e.get(repoHub, path, "Range", "bytes=1-"), layer)
	if n := e.upstreamRequests("GET /v2/" + path); n != fetched {
		t.Errorf("%d upstream downloads, want %d", n, fetched)
	}
	if n := e.blobs.gets.Load() + e.blobs.ranges.Load(); n != 0 {
		t.Errorf("the blob was read %d times for redirects", n)
	}
	want(t, "a range outside the blob", e.get(repoHub, path, "Range", "bytes=99999-"), http.StatusRequestedRangeNotSatisfiable)
	wantServed(t, "HEAD", e.do(http.MethodHead, repoHub, path), http.StatusOK, "")

	s.set(errors.New("no credentials"))
	if rec := e.get(repoHub, path); rec.Code != http.StatusOK || int64(rec.Body.Len()) != info.Size {
		t.Errorf("signing fails: %d, %d bytes", rec.Code, rec.Body.Len())
	}
	s.set(nil)

	// A blob the store lost is fetched again, not redirected to.
	if err := e.blobs.Delete(t.Context(), layer); err != nil {
		t.Fatal(err)
	}
	wantRedirect(t, "after the store lost it", e.get(repoHub, path), layer)
	if _, err := e.blobs.Stat(t.Context(), layer); err != nil {
		t.Errorf("redirected to a blob that is not there: %v", err)
	}
	if strings.Contains(e.audit.String()+e.metrics(), "SECRETSIG") {
		t.Error("the signature is in the audit log or the metrics")
	}
}

// TestRedirectGroup: a group answers with its member's redirect, for hosted
// members as for proxies.
func TestRedirectGroup(t *testing.T) {
	g := newGroupEnv(t)
	g.redirecting()
	g.group("all", "", nil, repoImages, "hub")
	g.handlers["all"] = client(g.handlers["all"])
	d := g.putBlob(repoImages, "acme/app", "a layer of an image")
	wantRedirect(t, "hosted member", g.get("all", "acme/app/blobs/"+d.String(), tokReader), d)

	p := blob.Sum([]byte("a layer from the proxy"))
	g.hub("hub").set("acme/web/blobs/"+p.String(), http.StatusTemporaryRedirect, "", "Location", location(p), "Cache-Control", "no-store",
		"Referrer-Policy", "no-referrer", "Docker-Content-Digest", p.String(), "Content-Length", "0")
	wantRedirect(t, "proxy member", g.get("all", "acme/web/blobs/"+p.String(), tokReader), p)
}

func TestNewRedirector(t *testing.T) {
	signer := &signingBlobs{}
	on := &config.OCISettings{RedirectDownloads: true}
	for _, tt := range []struct {
		name  string
		oci   *config.OCISettings
		blobs blob.Store
		want  bool
	}{
		{"no oci block", nil, signer, false},
		{"off", &config.OCISettings{}, signer, false},
		{"on", on, signer, true},
		{"a store that cannot sign", on, &brokenBlobs{}, false},
	} {
		if x := newRedirector(config.Repository{OCI: tt.oci}, format.Deps{Blobs: tt.blobs}, nil); (x.signer != nil) != tt.want {
			t.Errorf("%s: redirects %t", tt.name, x.signer != nil)
		}
	}
}
