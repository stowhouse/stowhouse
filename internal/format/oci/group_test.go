package oci

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// fakeProxy is a proxy member answering paths below its mount from
// answers (404 NAME_UNKNOWN otherwise), recording what it was asked.
type fakeProxy struct {
	name    string
	mu      sync.Mutex
	answers map[string]fakeAnswer
	asked   []string
	// filters makes it apply an artifactType query to referrers listings,
	// as the oci proxy does.
	filters bool
}

type fakeAnswer struct {
	status int
	body   string
	hdr    map[string]string
}

func (p *fakeProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.EscapedPath(), MountPath(p.name))
	p.mu.Lock()
	p.asked = append(p.asked, r.Method+" "+rest+"?"+r.URL.RawQuery)
	// An answer set for the path with its query wins (a page after last).
	a, ok := p.answers[rest+"?"+r.URL.RawQuery]
	if !ok {
		a, ok = p.answers[rest]
	}
	p.mu.Unlock()
	if !ok {
		WriteError(w, http.StatusNotFound, CodeNameUnknown, "unknown to "+p.name)
		return
	}
	for k, v := range a.hdr {
		w.Header().Set(k, v)
	}
	body := a.body
	if at := r.URL.Query().Get("artifactType"); p.filters && at != "" && strings.Contains(rest, "/referrers/") {
		if b, err := filterReferrers([]byte(body), at); err == nil {
			body = string(b)
		}
	}
	w.WriteHeader(a.status)
	_, _ = io.WriteString(w, body)
}

func (p *fakeProxy) set(path string, status int, body string, hdr ...string) {
	a := fakeAnswer{status: status, body: body, hdr: map[string]string{}}
	for i := 0; i+1 < len(hdr); i += 2 {
		a.hdr[hdr[i]] = hdr[i+1]
	}
	p.mu.Lock()
	p.answers[path] = a
	p.mu.Unlock()
}

func (p *fakeProxy) requests() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.asked)
}

// groupMembers resolves the env's hosted handlers as hosted members and
// the fake proxies as proxy members; a name in neither is not served.
type groupMembers struct {
	e       *env
	proxies map[string]*fakeProxy
}

func (m groupMembers) Member(name string) (format.Member, bool) {
	if p, ok := m.proxies[name]; ok {
		return format.Member{Name: name, Type: config.TypeProxy, Format: config.FormatOCI, Handler: p}, true
	}
	if _, ok := m.e.cfg.Repository(name); !ok {
		return format.Member{}, false
	}
	return members{m.e}.Member(name)
}

// groupEnv is the hosted env plus fake proxies "hub" and "hub2" and the
// groups the test mounts.
type groupEnv struct {
	*env
	gm groupMembers
}

func newGroupEnv(t *testing.T) *groupEnv {
	t.Helper()
	e := newEnv(t, false)
	gm := groupMembers{e: e, proxies: map[string]*fakeProxy{}}
	for _, n := range []string{"hub", "hub2"} {
		gm.proxies[n] = &fakeProxy{name: n, answers: map[string]fakeAnswer{}}
	}
	return &groupEnv{env: e, gm: gm}
}

// group mounts group name over members, behind the guard the server
// mounts groups with and the /v2/ error translation.
func (g *groupEnv) group(name, writable string, exclusive []string, members ...string) {
	g.t.Helper()
	repo := config.Repository{Name: name, Format: config.FormatOCI, Type: config.TypeGroup,
		Group: &config.Group{Members: members, WritableMember: writable, Exclusive: exclusive}}
	h, err := Format{}.NewGroupHandler(repo, format.Deps{Members: g.gm, Auth: g.deps.Auth, Metrics: g.deps.Metrics})
	if err != nil {
		g.t.Fatal(err)
	}
	g.handlers[name] = TranslateErrors(g.deps.Auth.GroupMiddleware(name, h))
}

func (g *groupEnv) hub(name string) *fakeProxy { return g.gm.proxies[name] }

func TestNewGroup(t *testing.T) {
	e := newEnv(t, false)
	repo := config.Repository{Name: "all", Format: config.FormatOCI, Type: config.TypeGroup, Group: &config.Group{Members: []string{repoImages}}}
	deps := format.Deps{Members: members{e}, Auth: e.deps.Auth}
	if _, err := NewGroup(repo, deps); err != nil {
		t.Fatalf("NewGroup = %v", err)
	}
	npm := repo
	npm.Format = config.FormatNPM
	if _, err := NewGroup(npm, deps); err == nil || !strings.Contains(err.Error(), "not oci") {
		t.Errorf("npm group: %v", err)
	}
	if _, err := NewGroup(repo, format.Deps{Members: members{e}}); err == nil || !strings.Contains(err.Error(), "Auth") {
		t.Errorf("no Auth: %v", err)
	}
	if _, err := NewGroup(repo, format.Deps{Auth: e.deps.Auth}); err == nil || !strings.Contains(err.Error(), "Members") {
		t.Errorf("no Members: %v", err)
	}
}

func TestGroupRoutes(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoImages)
	rec := httptest.NewRecorder()
	h, _ := Format{}.NewGroupHandler(config.Repository{Name: "all", Format: config.FormatOCI, Type: config.TypeGroup,
		Group: &config.Group{Members: []string{repoImages}}}, format.Deps{Members: g.gm, Auth: g.deps.Auth})
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v2/other/app/tags/list", nil))
	wantError(t, "outside the mount", rec, http.StatusNotFound, CodeNameUnknown)
	if rec.Header().Get(APIVersionHeader) != APIVersion {
		t.Error("no API version header")
	}
	wantError(t, "no route", g.get("all", "app/nothing", tokReader), http.StatusNotFound, CodeNameUnknown)
	wantError(t, "bad name", g.get("all", "App/tags/list", tokReader), http.StatusBadRequest, CodeNameInvalid)
	wantError(t, "anonymous", g.get("all", "app/tags/list", ""), http.StatusUnauthorized, CodeUnauthorized)
}

// TestGroupManifestFromFirstMember: a manifest by tag or digest, and a
// blob, come from the first member that has them, hosted first, with the
// member's digest; later members are not asked.
func TestGroupManifestFromFirstMember(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, "hub", repoImages)
	d, body := g.pushImage(repoImages, "acme/app", "1.0", time.Now())
	rec := g.get("all", "acme/app/manifests/1.0", tokReader)
	want(t, "manifest by tag", rec, http.StatusOK)
	if rec.Body.String() != body || rec.Header().Get("Docker-Content-Digest") != d.String() {
		t.Errorf("manifest = %q, digest %q", rec.Body.String(), rec.Header().Get("Docker-Content-Digest"))
	}
	want(t, "manifest by digest", g.get("all", "acme/app/manifests/"+d.String(), tokReader), http.StatusOK)
	head := g.do(http.MethodHead, "all", "acme/app/manifests/1.0", tokReader)
	want(t, "HEAD manifest", head, http.StatusOK)
	if head.Body.Len() != 0 || head.Header().Get("Docker-Content-Digest") != d.String() {
		t.Errorf("HEAD = %q, digest %q", head.Body.String(), head.Header().Get("Docker-Content-Digest"))
	}
	layer := blob.Sum([]byte("layer of acme/app"))
	if rec := g.get("all", "acme/app/blobs/"+layer.String(), tokReader); rec.Code != http.StatusOK || rec.Body.String() != "layer of acme/app" {
		t.Errorf("blob = %d %q", rec.Code, rec.Body.String())
	}
	if got := g.hub("hub").requests(); len(got) != 0 {
		t.Errorf("the proxy was asked for a hosted image: %q", got)
	}
}

// TestGroupFallsThroughToProxy: an image no hosted member holds comes
// from the proxies, in order, after the hosted members are asked for the
// name.
func TestGroupFallsThroughToProxy(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoImages, "hub", "hub2")
	g.hub("hub2").set("library/alpine/manifests/3", http.StatusOK, "{manifest}", "Docker-Content-Digest", "sha256:abc")
	rec := g.get("all", "library/alpine/manifests/3", tokReader)
	want(t, "proxied manifest", rec, http.StatusOK)
	if rec.Body.String() != "{manifest}" || rec.Header().Get("Docker-Content-Digest") != "sha256:abc" {
		t.Errorf("manifest = %q %v", rec.Body.String(), rec.Header())
	}
	if got := g.hub("hub").requests(); !slices.Equal(got, []string{"GET library/alpine/manifests/3?"}) {
		t.Errorf("hub asked %q", got)
	}
	wantError(t, "nowhere", g.get("all", "library/alpine/manifests/4", tokReader), http.StatusNotFound, CodeManifestUnknown)
	wantError(t, "blob nowhere", g.get("all", "library/alpine/blobs/"+blob.Sum([]byte("x")).String(), tokReader), http.StatusNotFound, CodeBlobUnknown)
}

// TestGroupHostedNameNotTakenFromProxy: once a hosted member holds an
// image name, the proxies are never asked about it, so a public image
// cannot add a tag, manifest or blob to an internal name.
func TestGroupHostedNameNotTakenFromProxy(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, "hub", repoImages)
	g.pushImage(repoImages, "acme/app", "1.0", time.Now())
	g.hub("hub").set("acme/app/manifests/2.0", http.StatusOK, "{evil}")
	evil := blob.Sum([]byte("evil"))
	g.hub("hub").set("acme/app/blobs/"+evil.String(), http.StatusOK, "evil")
	wantError(t, "public tag of an internal name", g.get("all", "acme/app/manifests/2.0", tokReader), http.StatusNotFound, CodeManifestUnknown)
	wantError(t, "public blob of an internal name", g.get("all", "acme/app/blobs/"+evil.String(), tokReader), http.StatusNotFound, CodeBlobUnknown)
	if got := g.hub("hub").requests(); len(got) != 0 {
		t.Errorf("the proxy was asked about an internal name: %q", got)
	}
	// An image name holding only blobs is held as well.
	g.putBlob(repoImages, "acme/base", "base layer")
	g.hub("hub").set("acme/base/manifests/1", http.StatusOK, "{evil}")
	wantError(t, "public tag of a name with blobs", g.get("all", "acme/base/manifests/1", tokReader), http.StatusNotFound, CodeManifestUnknown)
	if got := g.hub("hub").requests(); len(got) != 0 {
		t.Errorf("the proxy was asked about a name holding blobs: %q", got)
	}
}

// TestGroupExclusiveName: a name matching group.exclusive is never asked
// of a proxy, even when no hosted member has it.
func TestGroupExclusiveName(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", []string{"internal/**"}, repoImages, "hub")
	g.hub("hub").set("internal/app/manifests/1", http.StatusOK, "{evil}")
	g.hub("hub").set("internal/app/tags/list", http.StatusOK, `{"name":"hub/internal/app","tags":["1"]}`)
	wantError(t, "exclusive manifest", g.get("all", "internal/app/manifests/1", tokReader), http.StatusNotFound, CodeManifestUnknown)
	wantError(t, "exclusive tags", g.get("all", "internal/app/tags/list", tokReader), http.StatusNotFound, CodeNameUnknown)
	if got := g.hub("hub").requests(); len(got) != 0 {
		t.Errorf("the proxy was asked about an exclusive name: %q", got)
	}
	g.hub("hub").set("public/app/manifests/1", http.StatusOK, "{ok}")
	want(t, "a name outside the patterns", g.get("all", "public/app/manifests/1", tokReader), http.StatusOK)
}

// TestGroupRefusedDigestFinal: a member's policy refusal is final, so the
// digest is not served from a later member, hosted or proxy.
func TestGroupRefusedDigestFinal(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoAged, repoImages)
	d, _ := g.pushImage(repoAged, "acme/app", "1.0", time.Now())
	g.pushImage(repoImages, "acme/app", "1.0", time.Now())
	rec := g.get("all", "acme/app/manifests/1.0", tokReader)
	wantError(t, "refused by the first member", rec, http.StatusForbidden, CodeDenied)
	if !strings.Contains(rec.Body.String(), d.String()) || !strings.Contains(rec.Body.String(), "min-age") {
		t.Errorf("refusal does not name the digest and rule: %s", rec.Body.String())
	}
	wantError(t, "refused by digest", g.get("all", "acme/app/manifests/"+d.String(), tokReader), http.StatusForbidden, CodeDenied)

	g.group("pub", "", nil, "hub", "hub2")
	g.hub("hub").set("x/manifests/1", http.StatusForbidden, `{"errors":[{"code":"DENIED","message":"refused"}]}`, "Content-Type", "application/json")
	g.hub("hub2").set("x/manifests/1", http.StatusOK, "{ok}")
	wantError(t, "refused by the first proxy", g.get("pub", "x/manifests/1", tokReader), http.StatusForbidden, CodeDenied)
	if got := g.hub("hub2").requests(); len(got) != 0 {
		t.Errorf("a later proxy was asked after a refusal: %q", got)
	}
}

// TestGroupHostedFailureFinal: a failing hosted member, or one not served,
// ends the request; no proxy is asked and the answer is not cached.
func TestGroupHostedFailureFinal(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoImages, "hub")
	g.hub("hub").set("acme/app/manifests/1.0", http.StatusOK, "{public}")
	g.failing(errors.New("database down"), "GetOCITag")
	rec := g.get("all", "acme/app/manifests/1.0", tokReader)
	wantError(t, "failing hosted member", rec, http.StatusInternalServerError, CodeUnknown)
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	g.group("gone", "", nil, "missing", "hub")
	wantError(t, "member not served", g.get("gone", "acme/app/manifests/1.0", tokReader), http.StatusServiceUnavailable, CodeUnknown)
	if got := g.hub("hub").requests(); len(got) != 0 {
		t.Errorf("the proxy was asked after a hosted failure: %q", got)
	}
}

// TestGroupProxyErrorNextProxy: a proxy's failure asks the next proxy, and
// is the answer when none has the content.
func TestGroupProxyErrorNextProxy(t *testing.T) {
	g := newGroupEnv(t)
	g.group("pub", "", nil, "hub", "hub2")
	g.hub("hub").set("x/manifests/1", http.StatusBadGateway, `{"errors":[{"code":"UNKNOWN","message":"upstream down"}]}`, "Content-Type", "application/json")
	g.hub("hub2").set("x/manifests/1", http.StatusOK, "{ok}")
	want(t, "second proxy", g.get("pub", "x/manifests/1", tokReader), http.StatusOK)
	g.hub("hub").set("x/manifests/2", http.StatusBadGateway, "down")
	rec := g.get("pub", "x/manifests/2", tokReader)
	wantError(t, "every proxy failed or missed", rec, http.StatusBadGateway, CodeUnknown)
}

// TestGroupTagsMerged: tag listings are the union of the hosted members'
// when one holds the name, sorted and paged by the group.
func TestGroupTagsMerged(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoImages, repoRO, "hub")
	g.pushImage(repoImages, "acme/app", "1.0", time.Now())
	g.pushImage(repoImages, "acme/app", "latest", time.Now())
	g.pushImage(repoRO, "acme/app", "2.0", time.Now())
	g.pushImage(repoRO, "acme/app", "1.0", time.Now())
	g.hub("hub").set("acme/app/tags/list", http.StatusOK, `{"name":"hub/acme/app","tags":["9.9"]}`)
	list := func(query string) (tagList, *httptest.ResponseRecorder) {
		t.Helper()
		rec := g.get("all", "acme/app/tags/list"+query, tokReader)
		want(t, "tags"+query, rec, http.StatusOK)
		var l tagList
		if err := json.Unmarshal(rec.Body.Bytes(), &l); err != nil {
			t.Fatal(err)
		}
		return l, rec
	}
	l, rec := list("")
	if l.Name != "all/acme/app" || !slices.Equal(l.Tags, []string{"1.0", "2.0", "latest"}) || rec.Header().Get("Link") != "" {
		t.Errorf("tags = %+v, Link %q", l, rec.Header().Get("Link"))
	}
	if rec.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	l, rec = list("?n=2")
	if !slices.Equal(l.Tags, []string{"1.0", "2.0"}) || rec.Header().Get("Link") != `</v2/all/acme/app/tags/list?last=2.0&n=2>; rel="next"` {
		t.Errorf("first page = %+v, Link %q", l, rec.Header().Get("Link"))
	}
	if l, _ = list("?n=2&last=2.0"); !slices.Equal(l.Tags, []string{"latest"}) {
		t.Errorf("second page = %+v", l)
	}
	if l, _ = list("?last=1.5"); !slices.Equal(l.Tags, []string{"2.0", "latest"}) {
		t.Errorf("after a tag no member has = %+v", l)
	}
	if l, rec = list("?n=0"); len(l.Tags) != 0 || rec.Header().Get("Link") != "" {
		t.Errorf("n=0 = %+v, Link %q", l, rec.Header().Get("Link"))
	}
	if got := g.hub("hub").requests(); len(got) != 0 {
		t.Errorf("the proxy was asked for the tags of an internal name: %q", got)
	}
	wantError(t, "bad n", g.get("all", "acme/app/tags/list?n=x", tokReader), http.StatusBadRequest, CodeUnsupported)
	wantError(t, "negative n", g.get("all", "acme/app/tags/list?n=-1", tokReader), http.StatusBadRequest, CodeUnsupported)
}

// TestGroupTagsFromProxies: with no hosted member holding the name, the
// proxies' listings are merged, each asked for its whole listing.
func TestGroupTagsFromProxies(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoImages, "hub", "hub2")
	g.hub("hub").set("library/alpine/tags/list", http.StatusOK, `{"name":"hub/library/alpine","tags":["3.19","3.20","bad tag!"]}`)
	g.hub("hub2").set("library/alpine/tags/list", http.StatusOK, `{"name":"hub2/library/alpine","tags":["3.20","edge"]}`)
	rec := g.get("all", "library/alpine/tags/list?n=10&last=3.0", tokReader)
	want(t, "proxied tags", rec, http.StatusOK)
	var l tagList
	if err := json.Unmarshal(rec.Body.Bytes(), &l); err != nil || !slices.Equal(l.Tags, []string{"3.19", "3.20", "edge"}) {
		t.Errorf("tags = %+v, %v", l, err)
	}
	if got := g.hub("hub").requests(); !slices.Equal(got, []string{"GET library/alpine/tags/list?last=3.0"}) {
		t.Errorf("hub asked %q, want its listing after last", got)
	}
	// A listing that does not decode is left out.
	g.hub("hub2").set("library/alpine/tags/list", http.StatusOK, "not json")
	if err := json.Unmarshal(g.get("all", "library/alpine/tags/list", tokReader).Body.Bytes(), &l); err != nil || !slices.Equal(l.Tags, []string{"3.19", "3.20"}) {
		t.Errorf("tags without the broken listing = %+v, %v", l, err)
	}
	wantError(t, "unknown name", g.get("all", "nothing/tags/list", tokReader), http.StatusNotFound, CodeNameUnknown)
	g.hub("hub").set("down/tags/list", http.StatusBadGateway, "upstream down")
	wantError(t, "proxy failure", g.get("all", "down/tags/list", tokReader), http.StatusBadGateway, CodeUnknown)
}

// pushReferrer pushes a referrer of subject, of artifactType, under
// images/acme/app and returns its digest.
func (g *groupEnv) pushReferrer(subject blob.Digest, artifactType string) blob.Digest {
	g.t.Helper()
	empty := g.uploadBlob(repoImages, "acme/app", tokAdmin, "{}")
	body := `{"schemaVersion":2,"mediaType":"` + MediaTypeImageManifest + `","artifactType":"` + artifactType + `",` +
		`"config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":"` + empty.String() + `","size":2},"layers":[],` +
		`"subject":{"mediaType":"` + MediaTypeImageManifest + `","digest":"` + subject.String() + `","size":1}}`
	d := blob.Sum([]byte(body))
	want(g.t, "push referrer", g.pushManifest(repoImages, "acme/app", d.String(), tokAdmin, MediaTypeImageManifest, body), http.StatusCreated)
	return d
}

func referrersOf(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	want(t, "referrers", rec, http.StatusOK)
	if ct := rec.Header().Get("Content-Type"); ct != MediaTypeImageIndex {
		t.Errorf("Content-Type = %q", ct)
	}
	var idx referrerIndex
	if err := json.Unmarshal(rec.Body.Bytes(), &idx); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range idx.Manifests {
		out = append(out, m.Digest+" "+m.ArtifactType)
	}
	return out
}

// TestGroupReferrersHosted: a hosted member's referrers come through the
// group, filtered by artifactType, and the proxies are not asked.
func TestGroupReferrersHosted(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoImages, "hub")
	subject, _ := g.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
	sig := g.pushReferrer(subject, "application/vnd.example.sig")
	sbom := g.pushReferrer(subject, "application/vnd.example.sbom")
	got := referrersOf(t, g.get("all", "acme/app/referrers/"+subject.String(), tokReader))
	wantAll := []string{sig.String() + " application/vnd.example.sig", sbom.String() + " application/vnd.example.sbom"}
	slices.Sort(wantAll)
	if !slices.Equal(got, wantAll) {
		t.Errorf("referrers = %q, want %q", got, wantAll)
	}
	rec := g.get("all", "acme/app/referrers/"+subject.String()+"?artifactType=application/vnd.example.sig", tokReader)
	if got := referrersOf(t, rec); !slices.Equal(got, []string{sig.String() + " application/vnd.example.sig"}) || rec.Header().Get(filtersHeader) != "artifactType" {
		t.Errorf("filtered = %q, %s %q", got, filtersHeader, rec.Header().Get(filtersHeader))
	}
	// A subject without referrers in a held name lists none.
	if got := referrersOf(t, g.get("all", "acme/app/referrers/"+sig.String(), tokReader)); len(got) != 0 {
		t.Errorf("no referrers = %q", got)
	}
	if got := g.hub("hub").requests(); len(got) != 0 {
		t.Errorf("the proxy was asked for the referrers of an internal name: %q", got)
	}
	// A HEAD has no body.
	if head := g.do(http.MethodHead, "all", "acme/app/referrers/"+subject.String(), tokReader); head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Errorf("HEAD = %d %q", head.Code, head.Body.String())
	}
	// Read directly, an image name the repository does not hold still
	// lists none, as the spec allows; only a group's read is a 404.
	if got := referrersOf(t, g.get(repoImages, "other/referrers/"+subject.String(), tokReader)); len(got) != 0 {
		t.Errorf("direct referrers of an unknown name = %q", got)
	}
	wantError(t, "bad digest", g.get("all", "acme/app/referrers/sha256:nothex", tokReader), http.StatusBadRequest, CodeDigestInvalid)
	wantError(t, "bad last", g.get("all", "acme/app/referrers/"+subject.String()+"?last=x", tokReader), http.StatusBadRequest, CodeDigestInvalid)
	g.failing(errors.New("database down"), "HasOCIName")
	wantError(t, "failing name check", g.get("all", "acme/app/referrers/"+subject.String(), tokReader), http.StatusInternalServerError, CodeUnknown)
}

// TestGroupReferrersHostedOnly: a group of hosted members only lists no
// referrers (200, an empty index) for a name no member holds, as the spec
// requires of a registry with the referrers API; there is no proxy whose
// tag schema a 404 would send the client to.
func TestGroupReferrersHostedOnly(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoImages)
	subject := blob.Sum([]byte("subject"))
	if got := referrersOf(t, g.get("all", "nothing/referrers/"+subject.String(), tokReader)); len(got) != 0 {
		t.Errorf("referrers of an unknown name = %q", got)
	}
	g.failing(errors.New("database down"), "HasOCIName")
	wantError(t, "failing name check", g.get("all", "nothing/referrers/"+subject.String(), tokReader), http.StatusInternalServerError, CodeUnknown)
}

// TestGroupReferrersFromProxies: with no hosted member holding the name,
// the proxies' listings are merged by digest, an earlier proxy's
// descriptor winning, and paged by the group.
func TestGroupReferrersFromProxies(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoImages, "hub", "hub2")
	subject := blob.Sum([]byte("subject"))
	a, b, c := blob.Sum([]byte("a")), blob.Sum([]byte("b")), blob.Sum([]byte("c"))
	index := func(entries ...string) string {
		return `{"schemaVersion":2,"mediaType":"` + MediaTypeImageIndex + `","manifests":[` + strings.Join(entries, ",") + `]}`
	}
	desc := func(d blob.Digest, at string) string {
		return `{"mediaType":"` + MediaTypeImageManifest + `","digest":"` + d.String() + `","size":1,"artifactType":"` + at + `"}`
	}
	path := "library/alpine/referrers/" + subject.String()
	g.hub("hub").set(path, http.StatusOK, index(desc(a, "first"), desc(b, "first"), `{"digest":"bad"}`))
	g.hub("hub2").set(path, http.StatusOK, index(desc(b, "second"), desc(c, "second")))
	got := referrersOf(t, g.get("all", path, tokReader))
	wantAll := []string{a.String() + " first", b.String() + " first", c.String() + " second"}
	slices.Sort(wantAll)
	if !slices.Equal(got, wantAll) {
		t.Errorf("merged = %q, want %q", got, wantAll)
	}
	if got := g.hub("hub").requests(); !slices.Equal(got, []string{"GET " + path + "?"}) {
		t.Errorf("hub asked %q", got)
	}
	setVar(t, &maxReferrers, 2)
	rec := g.get("all", path+"?artifactType=first", tokReader)
	if got := referrersOf(t, rec); len(got) != 2 || rec.Header().Get("Link") != "" {
		t.Errorf("filtered page = %q, Link %q", got, rec.Header().Get("Link"))
	}
	rec = g.get("all", path, tokReader)
	page := referrersOf(t, rec)
	if len(page) != 2 || !strings.HasPrefix(rec.Header().Get("Link"), "</v2/all/"+path+"?last=") {
		t.Fatalf("first page = %q, Link %q", page, rec.Header().Get("Link"))
	}
	last, _, _ := strings.Cut(page[1], " ")
	if got := referrersOf(t, g.get("all", path+"?last="+last, tokReader)); len(got) != 1 || got[0] != wantAll[2] {
		t.Errorf("second page = %q", got)
	}
	// hub's descriptor of b wins, so only c is of type "second".
	if got := referrersOf(t, g.get("all", path+"?artifactType=second", tokReader)); !slices.Equal(got, []string{c.String() + " second"}) {
		t.Errorf("second-only page = %q", got)
	}
	// A listing that does not decode is left out; no listing at all is 404,
	// so clients fall back to the tag schema.
	g.hub("hub2").set(path, http.StatusOK, "not json")
	if got := referrersOf(t, g.get("all", path, tokReader)); len(got) != 2 {
		t.Errorf("without the broken listing = %q", got)
	}
	wantError(t, "no listing", g.get("all", "nothing/referrers/"+subject.String(), tokReader), http.StatusNotFound, CodeNameUnknown)
}

// TestGroupReferrersUnknownSubject: a proxy whose upstream has the
// referrers API lists none for a subject the upstream does not hold (ADR
// 0030) and says so. The group answers that empty index (200, never 404)
// only when every proxy gave it: a proxy with no listing may hold the
// subject on an upstream without the API, and the 404 that sends the
// client to its tag schema is not hidden by another member's empty index.
func TestGroupReferrersUnknownSubject(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoImages, "hub", "hub2")
	subject, a := blob.Sum([]byte("subject")), blob.Sum([]byte("a"))
	path := "library/alpine/referrers/" + subject.String()
	const empty = `{"schemaVersion":2,"mediaType":"` + MediaTypeImageIndex + `","manifests":[]}`
	unknown := []string{format.HeaderOCISubjectUnknown, "1"}

	// hub's upstream has the API and lacks the subject; hub2's has no API.
	g.hub("hub").set(path, http.StatusOK, empty, unknown...)
	wantError(t, "a proxy without a listing", g.get("all", path, tokReader), http.StatusNotFound, CodeNameUnknown)

	// Every proxy's upstream has the API and lacks the subject.
	g.hub("hub2").set(path, http.StatusOK, empty, unknown...)
	rec := g.get("all", path, tokReader)
	want(t, "unknown to every proxy", rec, http.StatusOK)
	if got := referrersOf(t, rec); len(got) != 0 || !strings.Contains(rec.Body.String(), `"manifests":[]`) {
		t.Errorf("unknown to every proxy = %s", rec.Body.String())
	}
	if got := rec.Header().Get(format.HeaderOCISubjectUnknown); got != "" {
		t.Errorf("the group's answer carries %s: %q", format.HeaderOCISubjectUnknown, got)
	}

	// hub2 holds the subject and lists its referrers: a real listing.
	g.hub("hub2").set(path, http.StatusOK, `{"schemaVersion":2,"mediaType":"`+MediaTypeImageIndex+`","manifests":[{"mediaType":"`+
		MediaTypeImageManifest+`","digest":"`+a.String()+`","size":1,"artifactType":"sig"}]}`)
	if got := referrersOf(t, g.get("all", path, tokReader)); !slices.Equal(got, []string{a.String() + " sig"}) {
		t.Errorf("a real listing beside an unknown subject = %q", got)
	}

	// A real empty listing (the subject is held and has no referrers) is
	// an answer whatever the other proxy says.
	g.hub("hub2").set(path, http.StatusNotFound, "")
	g.hub("hub").set(path, http.StatusOK, empty)
	want(t, "a real empty listing", g.get("all", path, tokReader), http.StatusOK)

	// A proxy's refusal of the subject is the answer beside an unknown
	// subject, in either member order: the empty index is no listing of
	// the subject, so it does not hide that policy refused it.
	const denied = `{"errors":[{"code":"DENIED","message":"refused"}]}`
	g.hub("hub").set(path, http.StatusOK, empty, unknown...)
	g.hub("hub2").set(path, http.StatusForbidden, denied, "Content-Type", "application/json")
	wantError(t, "refused after an unknown subject", g.get("all", path, tokReader), http.StatusForbidden, CodeDenied)
	g.hub("hub").set(path, http.StatusForbidden, denied, "Content-Type", "application/json")
	g.hub("hub2").set(path, http.StatusOK, empty, unknown...)
	wantError(t, "refused before an unknown subject", g.get("all", path, tokReader), http.StatusForbidden, CodeDenied)

	// So is a proxy's failure, in either order: without its listing the
	// group cannot say the subject has no referrers.
	g.hub("hub").set(path, http.StatusOK, empty, unknown...)
	g.hub("hub2").set(path, http.StatusBadGateway, `{"errors":[{"code":"UNKNOWN","message":"down"}]}`, "Content-Type", "application/json")
	wantError(t, "failure after an unknown subject", g.get("all", path, tokReader), http.StatusBadGateway, CodeUnknown)
	g.hub("hub").set(path, http.StatusBadGateway, `{"errors":[{"code":"UNKNOWN","message":"down"}]}`, "Content-Type", "application/json")
	g.hub("hub2").set(path, http.StatusOK, empty, unknown...)
	wantError(t, "failure before an unknown subject", g.get("all", path, tokReader), http.StatusBadGateway, CodeUnknown)

	// A real listing still wins over a later member's failure, as before.
	g.hub("hub").set(path, http.StatusOK, empty)
	g.hub("hub2").set(path, http.StatusBadGateway, `{"errors":[{"code":"UNKNOWN","message":"down"}]}`, "Content-Type", "application/json")
	want(t, "a real listing before a failure", g.get("all", path, tokReader), http.StatusOK)
}

// TestGroupReferrersPageBytes: a merged page stops at maxReferrersBytes,
// and the next page carries the artifactType filter on.
func TestGroupReferrersPageBytes(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, "hub")
	subject := blob.Sum([]byte("subject"))
	var entries []string
	for _, s := range []string{"a", "b", "c"} {
		entries = append(entries, `{"mediaType":"`+MediaTypeImageManifest+`","digest":"`+blob.Sum([]byte(s)).String()+`","size":1,"artifactType":"t"}`)
	}
	path := "x/referrers/" + subject.String()
	g.hub("hub").set(path, http.StatusOK, `{"schemaVersion":2,"mediaType":"`+MediaTypeImageIndex+`","manifests":[`+strings.Join(entries, ",")+`]}`)
	setVar(t, &maxReferrersBytes, 10)
	rec := g.get("all", path+"?artifactType=t", tokReader)
	if got := referrersOf(t, rec); len(got) != 1 || !strings.Contains(rec.Header().Get("Link"), "artifactType=t") {
		t.Errorf("byte-bounded page = %q, Link %q", got, rec.Header().Get("Link"))
	}
}

// TestGroupPushToWritableMember: an upload session, a blob and a manifest
// pushed to the group land in the writable member, with Locations below
// the group, and pull back through the group and the member.
func TestGroupPushToWritableMember(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", repoImages, nil, repoImages, "hub")
	rec := g.push(http.MethodPost, "all", "acme/app/blobs/uploads/", tokAdmin, "")
	want(t, "open session", rec, http.StatusAccepted)
	session := g.path("all", rec)
	want(t, "session status", g.get("all", session, tokAdmin), http.StatusNoContent)
	layer := "pushed layer"
	ld := blob.Sum([]byte(layer))
	rec = g.push(http.MethodPut, "all", session+"?digest="+ld.String(), tokAdmin, layer, "Content-Type", "application/octet-stream")
	want(t, "close session", rec, http.StatusCreated)
	if p := g.path("all", rec); p != "acme/app/blobs/"+ld.String() {
		t.Errorf("blob Location = %q", p)
	}
	d, body := g.pushImageHTTP("all", "acme/app", "1.0", tokAdmin, layer)
	if rec := g.get(repoImages, "acme/app/manifests/1.0", tokReader); rec.Code != http.StatusOK || rec.Body.String() != body {
		t.Errorf("not in the writable member: %d", rec.Code)
	}
	if rec := g.get("all", "acme/app/manifests/1.0", tokReader); rec.Code != http.StatusOK || rec.Header().Get("Docker-Content-Digest") != d.String() {
		t.Errorf("pull through the group = %d", rec.Code)
	}
	// The tag parameters of a push by digest reach the member, and its
	// OCI-Tag headers the client.
	rec = g.pushManifest("all", "acme/app", d.String()+"?tag=2.0&tag=stable", tokAdmin, MediaTypeImageManifest, body)
	want(t, "push by digest with tags", rec, http.StatusCreated)
	if got := rec.Header().Values(tagHeader); !slices.Equal(got, []string{"2.0", "stable"}) {
		t.Errorf("OCI-Tag through the group = %q", got)
	}
	want(t, "tag set through the group", g.get(repoImages, "acme/app/manifests/stable", tokReader), http.StatusOK)
	want(t, "delete through the group", g.do(http.MethodDelete, "all", "acme/app/manifests/"+d.String(), tokAdmin), http.StatusAccepted)
	wantError(t, "deleted", g.get(repoImages, "acme/app/manifests/1.0", tokReader), http.StatusNotFound, CodeManifestUnknown)
	// The member authorizes writes against itself.
	wantError(t, "reader push", g.push(http.MethodPost, "all", "acme/app/blobs/uploads/", tokReader, ""), http.StatusForbidden, CodeDenied)
	wantError(t, "anonymous push", g.push(http.MethodPost, "all", "acme/app/blobs/uploads/", "", ""), http.StatusUnauthorized, CodeUnauthorized)
	if got := g.hub("hub").requests(); len(got) != 0 {
		t.Errorf("the proxy was asked during a push: %q", got)
	}
}

// TestGroupCrossMount: a cross-repository mount from an image of the group
// mounts from that image of the writable member (201); one from another
// repository is passed on as sent, and a GET under uploads keeps its
// query.
func TestGroupCrossMount(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", repoImages, nil, repoImages, "hub")
	d := g.uploadBlob("all", "acme/one", tokAdmin, "shared layer")
	rec := g.push(http.MethodPost, "all", "acme/two/blobs/uploads/?mount="+d.String()+"&from=all/acme/one", tokAdmin, "")
	want(t, "mount from the group's image", rec, http.StatusCreated)
	if p := g.path("all", rec); p != "acme/two/blobs/"+d.String() {
		t.Errorf("mounted Location = %q", p)
	}
	want(t, "mounted blob in the member", g.do(http.MethodHead, repoImages, "acme/two/blobs/"+d.String(), tokAdmin), http.StatusOK)
	// From the member by its own name works as well; from a repository
	// that does not hold the blob opens a session instead.
	want(t, "mount from the member", g.push(http.MethodPost, "all", "acme/three/blobs/uploads/?mount="+d.String()+"&from=images/acme/one", tokAdmin, ""), http.StatusCreated)
	want(t, "mount from elsewhere", g.push(http.MethodPost, "all", "acme/four/blobs/uploads/?mount="+d.String()+"&from=ro/acme/one", tokAdmin, ""), http.StatusAccepted)

	// Without a writable member nothing is rewritten and the write is 405.
	g.group("ro-group", "", nil, repoImages)
	wantError(t, "mount without a writable member", g.push(http.MethodPost, "ro-group", "acme/two/blobs/uploads/?mount="+d.String()+"&from=ro-group/acme/one", tokAdmin, ""), http.StatusMethodNotAllowed, CodeUnsupported)
}

// TestGroupPushWithoutWritableMember: a group without a writable member
// refuses every write, upload sessions included, with 405 UNSUPPORTED.
func TestGroupPushWithoutWritableMember(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoImages)
	rec := g.push(http.MethodPost, "all", "acme/app/blobs/uploads/", tokAdmin, "")
	wantError(t, "upload", rec, http.StatusMethodNotAllowed, CodeUnsupported)
	if rec.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("Allow = %q", rec.Header().Get("Allow"))
	}
	wantError(t, "manifest put", g.pushManifest("all", "acme/app", "1", tokAdmin, MediaTypeImageManifest, "{}"), http.StatusMethodNotAllowed, CodeUnsupported)
	wantError(t, "session status", g.get("all", "acme/app/blobs/uploads/abc", tokAdmin), http.StatusMethodNotAllowed, CodeUnsupported)
}

// TestGroupReadAuthorizedOnGroup: reads are authorized on the group with
// the image name, so token path patterns scope images through members.
func TestGroupReadAuthorizedOnGroup(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoImages)
	g.pushImage(repoImages, "acme/app", "1.0", time.Now())
	g.pushImage(repoImages, "other/app", "1.0", time.Now())
	want(t, "scoped read in scope", g.get("all", "acme/app/manifests/1.0", tokScoped), http.StatusOK)
	wantError(t, "scoped read out of scope", g.get("all", "other/app/manifests/1.0", tokScoped), http.StatusForbidden, CodeDenied)
	wantError(t, "scoped tags out of scope", g.get("all", "other/app/tags/list", tokScoped), http.StatusForbidden, CodeDenied)
	// A token for images alone may not read the group.
	wantError(t, "token of the member only", g.get("all", "acme/app/manifests/1.0", tokImages), http.StatusForbidden, CodeDenied)
}

// TestGroupErrorCodes: the group's own 404s carry the code of what was
// not found; anything else the code of its status.
func TestGroupErrorCodes(t *testing.T) {
	for _, tc := range []struct {
		w      http.ResponseWriter
		status int
		code   string
	}{
		{&kindWriter{ResponseWriter: httptest.NewRecorder(), kind: KindManifest}, http.StatusNotFound, CodeManifestUnknown},
		{&kindWriter{ResponseWriter: httptest.NewRecorder(), kind: KindBlob}, http.StatusNotFound, CodeBlobUnknown},
		{&kindWriter{ResponseWriter: httptest.NewRecorder(), kind: KindBlob}, http.StatusServiceUnavailable, CodeUnknown},
		{httptest.NewRecorder(), http.StatusNotFound, CodeNameUnknown},
		{httptest.NewRecorder(), http.StatusMethodNotAllowed, CodeUnsupported},
	} {
		writeGroupError(tc.w, tc.status, "msg")
		rec, ok := tc.w.(*httptest.ResponseRecorder)
		if !ok {
			rec = tc.w.(*kindWriter).Unwrap().(*httptest.ResponseRecorder)
		}
		wantError(t, tc.code, rec, tc.status, tc.code)
	}
}

// TestGroupMetrics: member answers are counted per member and result.
func TestGroupMetrics(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoImages, "hub")
	g.hub("hub").set("x/manifests/1", http.StatusOK, "{}")
	want(t, "proxied", g.get("all", "x/manifests/1", tokReader), http.StatusOK)
	m := g.metrics()
	for _, s := range []string{
		`stowhouse_group_member_requests_total{group="all",member="images",result="miss"}`,
		`stowhouse_group_member_requests_total{group="all",member="hub",result="hit"}`,
	} {
		if !strings.Contains(m, s) {
			t.Errorf("metrics lack %s", s)
		}
	}
}

// TestGroupClaimedNameNotTakenFromProxy: an image name is claimed when
// its first upload session opens and stays claimed when everything under
// it is deleted, so neither a name with only an open upload nor a deleted
// one is asked of a proxy, until an admin releases the claim (ADR 0041,
// as amended).
func TestGroupClaimedNameNotTakenFromProxy(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", repoImages, nil, repoImages, "hub")
	subject := blob.Sum([]byte("subject"))
	for _, name := range []string{"acme/new", "acme/gone"} {
		g.hub("hub").set(name+"/manifests/1", http.StatusOK, "{evil}")
		g.hub("hub").set(name+"/tags/list", http.StatusOK, `{"name":"hub/`+name+`","tags":["1"]}`)
		g.hub("hub").set(name+"/referrers/"+subject.String(), http.StatusOK, `{"schemaVersion":2,"manifests":[]}`)
	}
	notAsked := func(what, name string) {
		t.Helper()
		wantError(t, what+": manifest", g.get("all", name+"/manifests/1", tokReader), http.StatusNotFound, CodeManifestUnknown)
		rec := g.get("all", name+"/tags/list", tokReader)
		want(t, what+": tags", rec, http.StatusOK)
		if strings.Contains(rec.Body.String(), `"1"`) {
			t.Errorf("%s: the public tag is listed: %s", what, rec.Body.String())
		}
		want(t, what+": referrers", g.get("all", name+"/referrers/"+subject.String(), tokReader), http.StatusOK)
		if got := g.hub("hub").requests(); len(got) != 0 {
			t.Errorf("%s: the proxy was asked: %q", what, got)
		}
	}

	// A first push is protected from its first request, before a blob
	// lands.
	rec := g.push(http.MethodPost, "all", "acme/new/blobs/uploads/", tokAdmin, "")
	want(t, "open session", rec, http.StatusAccepted)
	session := g.path("all", rec)
	notAsked("open upload", "acme/new")
	c, err := g.store.GetHostedClaim(t.Context(), repoImages, "acme/new")
	if err != nil || c.ClaimedBy == "" || c.ClaimedAt.IsZero() {
		t.Fatalf("claim of a name with an open upload = %+v, %v", c, err)
	}
	// The session holds the claim; cancelling it leaves the claim.
	if _, err := g.store.DeleteHostedClaim(t.Context(), repoImages, "acme/new"); !errors.Is(err, meta.ErrClaimInUse) {
		t.Errorf("release with an open upload = %v, want ErrClaimInUse", err)
	}
	want(t, "cancel", g.do(http.MethodDelete, "all", session, tokAdmin), http.StatusNoContent)
	notAsked("cancelled upload", "acme/new")

	// A deleted name stays internal.
	d, body := g.pushImageHTTP("all", "acme/gone", "1", tokAdmin, "layer of a deleted image")
	if _, err := g.store.DeleteHostedClaim(t.Context(), repoImages, "acme/gone"); !errors.Is(err, meta.ErrClaimInUse) {
		t.Errorf("release of a pushed name = %v, want ErrClaimInUse", err)
	}
	want(t, "delete manifest", g.do(http.MethodDelete, "all", "acme/gone/manifests/"+d.String(), tokAdmin), http.StatusAccepted)
	for _, b := range regexp.MustCompile(`sha256:[0-9a-f]{64}`).FindAllString(body, -1) {
		want(t, "delete blob "+b, g.do(http.MethodDelete, "all", "acme/gone/blobs/"+b, tokAdmin), http.StatusAccepted)
	}
	notAsked("deleted name", "acme/gone")
	// Read directly, the claimed name answers the empty listing the spec
	// allows.
	if rec := g.get(repoImages, "acme/gone/tags/list", tokReader); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"tags":[]`) {
		t.Errorf("tags of a deleted name, read directly = %d %s", rec.Code, rec.Body.String())
	}

	// Only an admin's release gives the names back to the proxies.
	for _, name := range []string{"acme/new", "acme/gone"} {
		if _, err := g.store.DeleteHostedClaim(t.Context(), repoImages, name); err != nil {
			t.Fatalf("release %s: %v", name, err)
		}
		if rec := g.get("all", name+"/manifests/1", tokReader); rec.Code != http.StatusOK || rec.Body.String() != "{evil}" {
			t.Errorf("released %s: %d %s, want the proxy's manifest", name, rec.Code, rec.Body.String())
		}
	}
	wantError(t, "released name, read directly", g.get(repoImages, "acme/gone/tags/list", tokReader), http.StatusNotFound, CodeNameUnknown)
}
