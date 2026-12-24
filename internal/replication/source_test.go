package replication

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func testLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// reply is an answer of the source.
type reply struct {
	StatusCode int
	Header     http.Header
}

// get sends a GET to the source with the token, if any.
func (s *source) get(t *testing.T, path, token string) (reply, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return reply{StatusCode: resp.StatusCode, Header: resp.Header}, body
}

// TestFeedAuthorization checks the feed and blob endpoints: the
// replicate scope on the repository is required, read does not imply
// it, credentials are required, and only hosted repositories have a
// feed.
func TestFeedAuthorization(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	d := blob.Sum([]byte("npmlib1.0.0"))
	for _, tc := range []struct {
		path, token string
		want        int
	}{
		{"/api/v1/replication/npm/feed", tokReplicate, http.StatusOK},
		{"/api/v1/replication/npm/feed", "", http.StatusUnauthorized},
		{"/api/v1/replication/npm/feed", "stw_wrong", http.StatusUnauthorized},
		{"/api/v1/replication/npm/feed", tokRead, http.StatusForbidden},
		{"/api/v1/replication/other/feed", tokReplicate, http.StatusForbidden},
		{"/api/v1/replication/proxy/feed", tokReplicate, http.StatusNotFound},
		{"/api/v1/replication/nowhere/feed", tokReplicate, http.StatusNotFound},
		// Unauthenticated clients learn nothing about which repositories
		// exist.
		{"/api/v1/replication/nowhere/feed", "", http.StatusUnauthorized},
		{"/api/v1/blobs/" + d.String() + "?repo=nowhere", "", http.StatusUnauthorized},
		{"/api/v1/replication/npm/feed?after=x", tokReplicate, http.StatusBadRequest},
		{"/api/v1/replication/npm/feed?after=-1", tokReplicate, http.StatusBadRequest},
		{"/api/v1/replication/npm/feed?limit=0", tokReplicate, http.StatusBadRequest},
		{"/api/v1/replication/npm/feed?limit=5001", tokReplicate, http.StatusBadRequest},
		{"/api/v1/blobs/" + d.String() + "?repo=npm", tokReplicate, http.StatusOK},
		{"/api/v1/blobs/" + d.String() + "?repo=npm", tokRead, http.StatusForbidden},
		{"/api/v1/blobs/" + d.String() + "?repo=npm", "", http.StatusUnauthorized},
		{"/api/v1/blobs/" + d.String(), tokReplicate, http.StatusNotFound},
	} {
		resp, body := s.get(t, tc.path, tc.token)
		if resp.StatusCode != tc.want {
			t.Errorf("GET %s with %q = %d %s, want %d", tc.path, tc.token, resp.StatusCode, body, tc.want)
		}
	}
}

// TestBlobEndpoint checks the blob endpoint serves a blob the repository
// references, with its length and digest, and 404s one it does not, one
// that is not stored, and a malformed digest with 400.
func TestBlobEndpoint(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	s.publish("other", "secret", "1.0.0", nil)
	d := blob.Sum([]byte("npmlib1.0.0"))
	resp, body := s.get(t, "/api/v1/blobs/"+d.String()+"?repo=npm", tokReplicate)
	if resp.StatusCode != http.StatusOK || string(body) != "npmlib1.0.0" || resp.Header.Get(HeaderDigest) != d.String() ||
		resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
		t.Fatalf("blob = %d %q %v", resp.StatusCode, body, resp.Header)
	}
	other := blob.Sum([]byte("othersecret1.0.0"))
	if resp, _ := s.get(t, "/api/v1/blobs/"+other.String()+"?repo=npm", tokReplicate); resp.StatusCode != http.StatusNotFound {
		t.Errorf("another repository's blob = %d", resp.StatusCode)
	}
	if resp, _ := s.get(t, "/api/v1/blobs/sha256:nothex?repo=npm", tokReplicate); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad digest = %d", resp.StatusCode)
	}
	// Referenced but not stored: deleted from the blob store under it.
	if err := s.blobs.Delete(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	if resp, _ := s.get(t, "/api/v1/blobs/"+d.String()+"?repo=npm", tokReplicate); resp.StatusCode != http.StatusNotFound {
		t.Errorf("missing blob = %d", resp.StatusCode)
	}
}

// failingStore fails the replication reads.
type failingStore struct{ Store }

var errStore = errors.New("store down")

func (failingStore) ReplicationFeed(context.Context, string, int64, int, func(meta.FeedHead, []meta.Change, meta.FeedSnapshot) error) error {
	return errStore
}

func (failingStore) RepoHoldsBlob(context.Context, string, blob.Digest) (bool, error) {
	return false, errStore
}

// failingBlobs fails every Get.
type failingBlobs struct{ blob.Store }

func (failingBlobs) Get(context.Context, blob.Digest) (io.ReadCloser, blob.Info, error) {
	return nil, blob.Info{}, errStore
}

// hostedRepos finds every name as a hosted npm repository.
func hostedRepos(name string) (config.Repository, bool) {
	return config.Repository{Name: name, Format: config.FormatNPM, Type: config.TypeHosted}, true
}

// TestSourceErrors checks a store or blob store failure is a 500, and a
// nil Auth allows the request.
func TestSourceErrors(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	d := blob.Sum([]byte("npmlib1.0.0"))
	for name, src := range map[string]*Source{
		"store": {Store: failingStore{s.store}, Blobs: s.blobs, Logger: testLogger(), Repository: hostedRepos},
		"blobs": {Store: s.store, Blobs: failingBlobs{s.blobs}, Logger: testLogger(), Repository: hostedRepos},
	} {
		mux := http.NewServeMux()
		src.Mount(func(p string, h http.Handler) { mux.Handle(p, h) })
		for _, path := range []string{"/api/v1/blobs/" + d.String() + "?repo=npm", "/api/v1/replication/npm/feed"} {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			want := http.StatusInternalServerError
			if name == "blobs" && strings.Contains(path, "feed") {
				want = http.StatusOK
			}
			if w.Code != want {
				t.Errorf("%s: GET %s = %d %s, want %d", name, path, w.Code, w.Body, want)
			}
		}
	}
}

// TestFeedPage checks a page's headers and lines: puts with their
// dependencies first, deletes, the cursor and the head, and the page
// after it.
func TestFeedPage(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", map[string]string{"latest": "1.0.0"})
	att := s.attest("npm:lib@1.0.0", "bundle bytes")
	resp, body := s.get(t, "/api/v1/replication/npm/feed", tokReplicate)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != ContentTypeFeed || resp.Header.Get(HeaderInstallID) == "" {
		t.Fatalf("feed = %d %v", resp.StatusCode, resp.Header)
	}
	got := names(lines(t, body))
	want := []string{"put hosted_name npm|lib", "put attestation npm|lib|1.0.0|sha512:" + strings.Repeat("ab", 64) + "|" + att.String(),
		"put hosted_version npm|lib|1.0.0", "put hosted_dist_tag npm|lib|latest"}
	if !slices.Equal(got, want) {
		t.Fatalf("lines\n%q\nwant\n%q", got, want)
	}
	next := resp.Header.Get(HeaderNext)
	if next != resp.Header.Get(HeaderHead) || next == "0" {
		t.Fatalf("next %s head %s", next, resp.Header.Get(HeaderHead))
	}
	if _, err := s.store.DeleteHostedVersion(t.Context(), "npm", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	resp, body = s.get(t, "/api/v1/replication/npm/feed?after="+next+"&limit=10", tokReplicate)
	got = names(lines(t, body))
	if !slices.Contains(got, "delete hosted_version npm|lib|1.0.0") || !slices.Contains(got, "delete hosted_dist_tag npm|lib|latest") ||
		slices.Contains(got, "put hosted_version npm|lib|1.0.0") {
		t.Fatalf("after the delete: %q", got)
	}
	if n, _ := strconv.ParseInt(resp.Header.Get(HeaderNext), 10, 64); strconv.FormatInt(n, 10) == next {
		t.Errorf("cursor did not move: %s", next)
	}
}

// TestFeedDependencies checks that a record follows what it depends on
// even when that changed later: a child manifest re-touched after its
// index, a tag before its manifest, a dist-tag before its version.
func TestFeedDependencies(t *testing.T) {
	s := newSource(t)
	cfg := s.link("app", "config")
	layer := s.link("app", "layer")
	child := s.manifest("app", "child manifest", "", meta.OCIRef{Kind: meta.OCIRefBlob, Digest: cfg}, meta.OCIRef{Kind: meta.OCIRefBlob, Digest: layer})
	index := s.manifest("app", "index manifest", "v1", meta.OCIRef{Kind: meta.OCIRefManifest, Digest: child})
	// Read once so the in-memory store records the push, then re-touch
	// the child with an SBOM-like fact: an attestation of oci:app@child.
	if resp, _ := s.get(t, "/api/v1/replication/oci/feed", tokReplicate); resp.StatusCode != http.StatusOK {
		t.Fatal(resp.StatusCode)
	}
	s.attest("oci:app@"+child.String(), "child attestation")
	resp, body := s.get(t, "/api/v1/replication/oci/feed", tokReplicate)
	if resp.StatusCode != http.StatusOK {
		t.Fatal(resp.StatusCode)
	}
	got := names(lines(t, body))
	pos := func(prefix string) int {
		for i, g := range got {
			if strings.HasPrefix(g, prefix) {
				return i
			}
		}
		t.Fatalf("no %s in %q", prefix, got)
		return -1
	}
	childAt, indexAt, tagAt := pos("put oci_manifest oci|app|"+child.String()), pos("put oci_manifest oci|app|"+index.String()), pos("put oci_tag oci|app|v1")
	attAt, cfgAt := pos("put attestation oci|app|"+child.String()), pos("put oci_blob_link oci|app|"+cfg.String())
	if cfgAt >= childAt || attAt >= childAt || childAt >= indexAt || indexAt >= tagAt {
		t.Fatalf("order %q", got)
	}
	seen := map[string]bool{}
	for _, g := range got {
		if seen[g] {
			t.Fatalf("%s written twice in one page: %q", g, got)
		}
		seen[g] = true
	}

	// A page starting at the tag change alone still carries its manifest
	// tree; a dist-tag carries its version.
	s.publish("npm", "lib", "1.0.0", nil)
	if err := s.store.SetHostedDistTag(t.Context(), "npm", "lib", "next", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	err := s.store.ReplicationFeed(t.Context(), "npm", 0, meta.MaxFeedPage, func(h meta.FeedHead, cs []meta.Change, snap meta.FeedSnapshot) error {
		var tag []meta.Change
		for _, c := range cs {
			if c.Kind == meta.ChangeHostedDistTag {
				tag = append(tag, c)
			}
		}
		p, err := Render(t.Context(), snap, "npm", h, 0, tag, maxPageBytes)
		if err != nil {
			return err
		}
		if got := names(lines(t, p.Body)); !slices.Equal(got, []string{"put hosted_name npm|lib", "put hosted_version npm|lib|1.0.0", "put hosted_dist_tag npm|lib|next"}) {
			t.Errorf("dist-tag page %q", got)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestRenderBounds checks a page stops taking changes past its byte
// budget, always takes one, and refuses a change it cannot read.
func TestRenderBounds(t *testing.T) {
	s := newSource(t)
	for _, n := range []string{"a", "b", "c"} {
		s.publish("npm", n, "1.0.0", nil)
	}
	err := s.store.ReplicationFeed(t.Context(), "npm", 0, 100, func(h meta.FeedHead, cs []meta.Change, snap meta.FeedSnapshot) error {
		p, err := Render(t.Context(), snap, "npm", h, 0, cs, 1)
		if err != nil || p.Next != cs[0].Seq || p.Puts != 1 || p.Deletes != 0 {
			t.Errorf("one-byte budget: %+v %v", p, err)
		}
		for _, bad := range []meta.Change{
			{Seq: 99, Kind: "robot_token", Key: []string{"x"}},
			{Seq: 99, Kind: meta.ChangeHostedName, Key: []string{"x"}},
			{Seq: 99, Kind: meta.ChangeHostedVersion, Key: []string{"x"}},
			{Seq: 99, Kind: meta.ChangeHostedFile, Key: []string{"x"}},
			{Seq: 99, Kind: meta.ChangeHostedDistTag, Key: []string{"x"}},
			{Seq: 99, Kind: meta.ChangeOCITag, Key: []string{"x"}},
			{Seq: 99, Kind: meta.ChangeOCIManifest, Key: []string{"x"}},
			{Seq: 99, Kind: meta.ChangeOCIBlobLink, Key: []string{"r", "n", "notadigest"}},
			{Seq: 99, Kind: meta.ChangeHostedFile, Key: []string{"r", "bad\x00"}},
		} {
			if _, err := Render(t.Context(), snap, "npm", h, 0, []meta.Change{bad}, maxPageBytes); err == nil {
				t.Errorf("Render(%+v) accepted", bad)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestRenderEveryKind checks a put and a delete of every kind the feed
// carries, through a snapshot that holds them.
func TestRenderEveryKind(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", map[string]string{"latest": "1.0.0"})
	f := s.file("dir/file.bin", "generic")
	if _, err := s.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "npm", Name: "dir/file.bin", Files: []meta.HostedFile{f}, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	cfg := s.link("app", "config")
	s.manifest("app", "image", "v1", meta.OCIRef{Kind: meta.OCIRefBlob, Digest: cfg})
	for repo, want := range map[string][]string{
		"npm": {"hosted_name", "hosted_version", "hosted_dist_tag", "hosted_file"},
		"oci": {"oci_blob_link", "oci_manifest", "oci_tag"},
	} {
		_, body := s.get(t, "/api/v1/replication/"+repo+"/feed", tokReplicate)
		var kinds []string
		for _, l := range lines(t, body) {
			kinds = append(kinds, l.Kind)
		}
		for _, k := range want {
			if !slices.Contains(kinds, k) {
				t.Errorf("%s: no %s put in %q", repo, k, kinds)
			}
		}
	}
	// Every kind's delete.
	gone := []meta.Change{
		{Seq: 1, Kind: meta.ChangeHostedName, Key: []string{"npm", "nope"}},
		{Seq: 2, Kind: meta.ChangeHostedVersion, Key: []string{"npm", "nope", "1"}},
		{Seq: 3, Kind: meta.ChangeHostedFile, Key: []string{"npm", "nope"}},
		{Seq: 4, Kind: meta.ChangeHostedDistTag, Key: []string{"npm", "nope", "t"}},
		{Seq: 5, Kind: meta.ChangeOCIBlobLink, Key: []string{"oci", "app", blob.Sum([]byte("x")).String()}},
		{Seq: 6, Kind: meta.ChangeOCIManifest, Key: []string{"oci", "app", blob.Sum([]byte("x")).String()}},
		{Seq: 7, Kind: meta.ChangeOCITag, Key: []string{"oci", "app", "nope"}},
	}
	err := s.store.ReplicationFeed(t.Context(), "npm", 0, 1, func(h meta.FeedHead, _ []meta.Change, snap meta.FeedSnapshot) error {
		p, err := Render(t.Context(), snap, "npm", h, 0, gone, maxPageBytes)
		if err != nil {
			return err
		}
		ls := lines(t, p.Body)
		if len(ls) != len(gone) || p.Deletes != len(gone) || p.Next != 7 {
			t.Errorf("deletes %q", names(ls))
		}
		for _, l := range ls {
			if l.Op != record.OpDelete {
				t.Errorf("%s is not a delete", l.Kind)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestFeedUpstreamSBOM: an SBOM that an upstream sent is not replicated, and
// the same document vouched for later is.
func TestFeedUpstreamSBOM(t *testing.T) {
	s := newSource(t)
	child := s.manifest("app", "image manifest", "v1")
	d, pin := s.put("document")
	row := meta.SBOM{Coordinates: coord.Coordinates{Ecosystem: "oci", Name: "app", Version: child.String()}, ArtifactDigest: child,
		Format: meta.SBOMFormatSPDX, SpecVersion: "2.3", DocumentDigest: d, DocumentSize: 8, Pin: pin,
		Source: meta.SBOMSourceUpstream, CreatedAt: t0, CreatedBy: "upstream"}
	sent := func() bool {
		resp, body := s.get(t, "/api/v1/replication/oci/feed", tokReplicate)
		if resp.StatusCode != http.StatusOK {
			t.Fatal(resp.StatusCode)
		}
		return slices.ContainsFunc(names(lines(t, body)), func(n string) bool { return strings.HasPrefix(n, "put sbom oci|app|") })
	}
	for _, source := range []string{meta.SBOMSourceUpstream, meta.SBOMSourceUpload} {
		row.Source = source
		if _, _, err := s.store.PutSBOM(t.Context(), row, nil); err != nil {
			t.Fatal(err)
		}
		if got, want := sent(), row.Trusted(); got != want {
			t.Errorf("source %s: in the feed: %v, want %v", source, got, want)
		}
	}
}
