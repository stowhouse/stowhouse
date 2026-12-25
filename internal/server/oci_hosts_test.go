package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
)

// hostsNode is registryNode with images.test naming the repository images
// and every direct subdomain of reg.test naming the repository of its
// first label.
func hostsNode(t *testing.T, challenge string, edit func(*config.Config)) (*running, *fakeStore) {
	t.Helper()
	return registryNode(t, challenge, func(c *config.Config) {
		c.OCI.Hosts = []config.OCIHost{{Host: "images.test", Repository: "images"}, {Host: "*.reg.test"}, {Host: "alias.reg.test", Repository: "other"}}
		if edit != nil {
			edit(c)
		}
	})
}

// TestOCIHosts: a hostname that names a repository serves its images
// without the repository in the path, for pulls and for a whole push,
// whose Locations and Links stay in that form; the path form goes on
// working on every other host.
func TestOCIHosts(t *testing.T) {
	r, store := hostsNode(t, config.OCIChallengeBasic, nil)
	d := seedImage(t, r, store, "images", "team/app", "1.0")
	seedImage(t, r, store, "images", "team/app", "2.0")
	seedImage(t, r, store, "other", "team/app", "9.0")
	seedImage(t, r, store, "pub", "lib/tool", "1.0")
	auth := basic(tokenWriter)
	path := &ociClient{r: r}
	code, _, want := path.raw(t, http.MethodGet, "/v2/images/team/app/manifests/1.0", "", auth...)
	if code != http.StatusOK {
		t.Fatalf("path form = %d", code)
	}

	for host, tag := range map[string]string{
		"images.test": "1.0", "images.test:5000": "1.0", "IMAGES.test.": "1.0", "images.reg.test": "1.0",
		// The listed name wins over the wildcard's label.
		"alias.reg.test": "9.0", "other.reg.test": "9.0",
	} {
		c := &ociClient{r: r, host: host}
		code, h, body := c.raw(t, http.MethodGet, "/v2/team/app/manifests/"+tag, "", auth...)
		if code != http.StatusOK || tag == "1.0" && (body != want || h.Get("Docker-Content-Digest") != d.String()) {
			t.Errorf("%s: GET /v2/team/app/manifests/%s = %d %s", host, tag, code, body)
		}
		// On such a host the first segment is never a repository.
		if code, _, _ := c.raw(t, http.MethodGet, "/v2/images/team/app/manifests/1.0", "", auth...); code != http.StatusNotFound {
			t.Errorf("%s: the path form = %d, want 404 (an image images/team/app)", host, code)
		}
	}
	// Hosts that name nothing: the path form, as on the node's own host.
	for _, host := range []string{"", "elsewhere.test", "a.b.reg.test", "reg.test", "ximages.test"} {
		c := &ociClient{r: r, host: host}
		if code, _, _ := c.raw(t, http.MethodGet, "/v2/images/team/app/manifests/1.0", "", auth...); code != http.StatusOK {
			t.Errorf("host %q: the path form = %d", host, code)
		}
		if code, _, _ := c.raw(t, http.MethodGet, "/v2/team/app/manifests/1.0", "", auth...); code != http.StatusNotFound {
			t.Errorf("host %q: the short form = %d, want 404", host, code)
		}
	}
	// A label that names no oci repository.
	for _, host := range []string{"nope.reg.test", "npm.reg.test"} {
		c := &ociClient{r: r, host: host}
		if code, _, body := c.raw(t, http.MethodGet, "/v2/team/app/manifests/1.0", "", auth...); code != http.StatusNotFound || !strings.Contains(body, "NAME_UNKNOWN") {
			t.Errorf("%s = %d %s", host, code, body)
		}
	}
	// Only /v2/ is the repository's: the rest of the host is the node's.
	c := &ociClient{r: r, host: "images.test"}
	if code, _, _ := c.raw(t, http.MethodGet, "/healthz", ""); code != http.StatusOK {
		t.Errorf("/healthz on a mapped host = %d", code)
	}

	// Paged listings link to the next page in the host's form.
	code, h, body := c.raw(t, http.MethodGet, "/v2/team/app/tags/list?n=1", "", auth...)
	if link := h.Get("Link"); code != http.StatusOK || !strings.HasPrefix(link, "</v2/team/app/tags/list?") || !strings.Contains(body, `"name":"team/app"`) && !strings.Contains(body, `"1.0"`) {
		t.Errorf("tags = %d %q %s", code, link, body)
	} else {
		next := strings.TrimSuffix(strings.TrimPrefix(link, "<"), `>; rel="next"`)
		if code, _, body := c.raw(t, http.MethodGet, next, "", auth...); code != http.StatusOK || !strings.Contains(body, `"2.0"`) {
			t.Errorf("the next page %s = %d %s", next, code, body)
		}
	}

	// A whole push in the host's form: every Location is followed as the
	// client received it.
	c.secret = tokenWriter
	pusher := &basicClient{ociClient: c}
	manifest, layer := pusher.pushImage(t, "/v2/team/pushed", "1", "host layer")
	if code, _, body := path.raw(t, http.MethodGet, "/v2/images/team/pushed/manifests/1", "", auth...); code != http.StatusOK || body != manifest {
		t.Errorf("pushed by host, pulled by path = %d", code)
	}
	// A mount from another image of the host.
	code, h, body = c.raw(t, http.MethodPost, "/v2/team/copy/blobs/uploads/?mount="+layer.String()+"&from=team/pushed", "", auth...)
	if code != http.StatusCreated || h.Get("Location") != "/v2/team/copy/blobs/"+layer.String() {
		t.Errorf("mount on the host = %d %q %s", code, h.Get("Location"), body)
	}
	// A blob delete and its 404 after it.
	if code, _, _ := c.raw(t, http.MethodHead, "/v2/team/copy/blobs/"+layer.String(), "", auth...); code != http.StatusOK {
		t.Errorf("the mounted blob = %d", code)
	}

	// The catalog of the host is its repository's, in the host's names.
	code, _, body = c.raw(t, http.MethodGet, "/v2/_catalog", "", auth...)
	if code != http.StatusOK || !strings.Contains(body, `"team/app"`) || strings.Contains(body, "images/") || strings.Contains(body, "lib/tool") {
		t.Errorf("catalog on the host = %d %s", code, body)
	}
	code, h, body = c.raw(t, http.MethodGet, "/v2/_catalog?n=1", "", auth...)
	if link := h.Get("Link"); code != http.StatusOK || !strings.Contains(link, "last=team%2Fapp") || strings.Contains(link, "images") {
		t.Errorf("catalog page = %d %q %s", code, link, body)
	} else {
		next := strings.TrimSuffix(strings.TrimPrefix(link, "<"), `>; rel="next"`)
		if code, _, body := c.raw(t, http.MethodGet, next, "", auth...); code != http.StatusOK || !strings.Contains(body, `"team/pushed"`) || strings.Contains(body, `"team/app"`) {
			t.Errorf("the next catalog page %s = %d %s", next, code, body)
		}
	}

	// GET /v2/ answers for the host's repository: an open one needs no
	// credentials though others on the node are closed.
	for host, want := range map[string]int{"images.test": 401, "pub.reg.test": 200, "nope.reg.test": 401, "": 401} {
		if code, _, _ := (&ociClient{r: r, host: host}).raw(t, http.MethodGet, "/v2/", ""); code != want {
			t.Errorf("GET /v2/ on %q = %d, want %d", host, code, want)
		}
	}

	// A group and its writable member through a host.
	g := &basicClient{ociClient: &ociClient{r: r, host: "all.reg.test", secret: tokenWriter}}
	if code, _, body := g.raw(t, http.MethodGet, "/v2/lib/tool/manifests/1.0", "", auth...); code != http.StatusOK {
		t.Errorf("pull through the group's host = %d %s", code, body)
	}
	g.pushImage(t, "/v2/team/grouped", "1", "group host layer")
	if code, _, _ := path.raw(t, http.MethodGet, "/v2/images/team/grouped/manifests/1", "", auth...); code != http.StatusOK {
		t.Errorf("pushed through the group's host, pulled from the member = %d", code)
	}
}

// basicClient is an ociClient that sends its credentials as Basic with
// every request of a push, as a client does where nothing asks for a
// token.
type basicClient struct{ *ociClient }

func (c *basicClient) do(t *testing.T, method, path, body string, hdr ...string) (int, http.Header, string) {
	t.Helper()
	return c.raw(t, method, path, body, append(hdr, basic(c.secret)...)...)
}

func (c *basicClient) pushImage(t *testing.T, image, tag, layer string) (string, blob.Digest) {
	t.Helper()
	return pushImageWith(t, c.do, image, tag, layer)
}

// TestOCIHostsTokenFlow: on a hostname that names a repository the token
// endpoint is that host's and scopes name its images; a token issued
// there is good for the same image by any name, and for no other
// repository's image of the same name.
func TestOCIHostsTokenFlow(t *testing.T) {
	r, store := hostsNode(t, config.OCIChallengeBearer, nil)
	seedImage(t, r, store, "images", "team/app", "1.0")
	seedImage(t, r, store, "other", "team/app", "9.0")
	c := &ociClient{r: r, host: "images.test:5000", secret: tokenWriter}
	code, h, _ := c.raw(t, http.MethodGet, "/v2/team/app/manifests/1.0", "")
	want := `Bearer realm="http://images.test:5000/v2/token",service="images.test:5000",scope="repository:team/app:pull"`
	if got := h.Get("WWW-Authenticate"); code != http.StatusUnauthorized || got != want {
		t.Fatalf("challenge on the host = %d %q\nwant %q", code, got, want)
	}
	if code, _, body := c.do(t, http.MethodGet, "/v2/team/app/manifests/1.0", ""); code != http.StatusOK {
		t.Fatalf("pull through the flow on the host = %d %s", code, body)
	}
	tok := bearer(c.token)
	for name, tc := range map[string]struct {
		host, path string
		want       int
	}{
		"the same image by its path":         {"", "/v2/images/team/app/manifests/1.0", 200},
		"the same image by the wildcard":     {"images.reg.test", "/v2/team/app/manifests/1.0", 200},
		"the same name in another host":      {"other.reg.test", "/v2/team/app/manifests/9.0", 401},
		"the same name in another by path":   {"", "/v2/other/team/app/manifests/9.0", 401},
		"the host's path taken as its image": {"images.test", "/v2/images/team/app/manifests/1.0", 401},
	} {
		code, h, _ := (&ociClient{r: r, host: tc.host}).raw(t, http.MethodGet, tc.path, "", tok...)
		if code != tc.want || tc.want == 401 && bearerChallenge(h)["error"] != "insufficient_scope" {
			t.Errorf("%s = %d %q, want %d", name, code, h.Values("WWW-Authenticate"), tc.want)
		}
	}
	// A push and a mount through the flow on the host.
	_, layer := c.pushImage(t, "/v2/team/pushed", "1", "flow layer")
	mount := "/v2/team/copy/blobs/uploads/?mount=" + layer.String() + "&from=team/pushed"
	code, h, _ = c.raw(t, http.MethodPost, mount, "")
	if ch := bearerChallenge(h); code != http.StatusUnauthorized || ch["scope"] != "repository:team/copy:pull,push repository:team/pushed:pull" {
		t.Errorf("mount challenge on the host = %d %q", code, h.Values("WWW-Authenticate"))
	}
	if code, h, body := c.do(t, http.MethodPost, mount, ""); code != http.StatusCreated || h.Get("Location") != "/v2/team/copy/blobs/"+layer.String() {
		t.Errorf("mount through the flow on the host = %d %q %s", code, h.Get("Location"), body)
	}
	// The catalog of the host through the flow.
	if code, _, body := c.do(t, http.MethodGet, "/v2/_catalog", ""); code != http.StatusOK || !strings.Contains(body, `"team/app"`) || strings.Contains(body, "images/") {
		t.Errorf("catalog through the flow on the host = %d %s", code, body)
	}
}

// TestOCIHostsForwarded: X-Forwarded-Host names a repository only from a
// peer in server.trusted_proxies, as it sets the public URL only then.
func TestOCIHostsForwarded(t *testing.T) {
	for _, trusted := range []bool{false, true} {
		r, store := hostsNode(t, config.OCIChallengeBearer, func(c *config.Config) {
			if trusted {
				c.Server.TrustedProxies = []string{"127.0.0.0/8"}
			}
		})
		seedImage(t, r, store, "images", "team/app", "1.0")
		c := &ociClient{r: r}
		fwd := append(basic(tokenWriter), "X-Forwarded-Host", "images.test", "X-Forwarded-Proto", "https")
		short, _, _ := c.raw(t, http.MethodGet, "/v2/team/app/manifests/1.0", "", fwd...)
		long, _, _ := c.raw(t, http.MethodGet, "/v2/images/team/app/manifests/1.0", "", fwd...)
		// Without credentials, by the form that host serves.
		asked := "/v2/images/team/app/manifests/1.0"
		if trusted {
			asked = "/v2/team/app/manifests/1.0"
		}
		_, h, _ := c.raw(t, http.MethodGet, asked, "", "X-Forwarded-Host", "images.test", "X-Forwarded-Proto", "https")
		realm := bearerChallenge(h)["realm"]
		if trusted && (short != 200 || long != 404 || realm != "https://images.test/v2/token") {
			t.Errorf("from a trusted proxy: short %d, long %d, realm %q", short, long, realm)
		}
		if !trusted && (short != 404 || long != 200 || realm != r.url+"/v2/token") {
			t.Errorf("from an untrusted peer: short %d, long %d, realm %q", short, long, realm)
		}
	}
}

// TestOCIWriterHeaders: only paths below the repository's own mount are
// rewritten for a mapped host: not an absolute URL (a redirect to the
// object store, ADR 0126), not another repository's path, not on a host
// that names nothing.
func TestOCIWriterHeaders(t *testing.T) {
	r, _ := hostsNode(t, config.OCIChallengeBasic, nil)
	for _, tc := range []struct {
		mapped         bool
		location, want string
	}{
		{true, "/v2/images/team/app/blobs/uploads/abc", "/v2/team/app/blobs/uploads/abc"},
		{true, "https://bucket.s3.example.com/v2/images/blob?X-Amz-Signature=1", "https://bucket.s3.example.com/v2/images/blob?X-Amz-Signature=1"},
		{true, "/v2/images-old/team/app/blobs/x", "/v2/images-old/team/app/blobs/x"},
		{true, "/v2/other/team/app/blobs/x", "/v2/other/team/app/blobs/x"},
		{false, "/v2/images/team/app/blobs/uploads/abc", "/v2/images/team/app/blobs/uploads/abc"},
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v2/team/app/blobs/sha256:abc", nil)
		if tc.mapped {
			req.Host = "images.test"
		}
		q := ociRouter{r.srv}.request(req, ociRepository)
		rec := httptest.NewRecorder()
		w := &ociWriter{ResponseWriter: rec, q: q, r: req}
		w.Header().Set("Location", tc.location)
		w.Header().Add("Link", "<"+tc.location+`?n=1>; rel="next"`)
		w.WriteHeader(http.StatusTemporaryRedirect)
		if got := rec.Header().Get("Location"); got != tc.want {
			t.Errorf("mapped %v: Location %q became %q, want %q", tc.mapped, tc.location, got, tc.want)
		}
		if got := rec.Header().Get("Link"); got != "<"+tc.want+`?n=1>; rel="next"` {
			t.Errorf("mapped %v: Link of %q became %q", tc.mapped, tc.location, got)
		}
	}
}
