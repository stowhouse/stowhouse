package fakeupstream

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// OCI media types the fake registry serves.
const (
	OCIIndex    = "application/vnd.oci.image.index.v1+json"
	OCIManifest = "application/vnd.oci.image.manifest.v1+json"
	ociConfig   = "application/vnd.oci.image.config.v1+json"
	ociLayer    = "application/vnd.oci.image.layer.v1.tar+gzip"
)

// OCI is a fake OCI distribution registry behind a bearer token realm,
// the way Docker Hub and ghcr.io are: every /v2/ request without a token
// for the image's pull scope is answered 401 with a challenge naming
// <URL>/token, which issues one anonymously. Blob requests are redirected
// to a /cdn/ path, as registries redirect to object storage.
//
// Images are synthetic and built in memory with correct digests: a
// multi-platform index over one image manifest per platform, each with a
// real gzipped tar layer and an image config whose diff_ids match, so
// crane and the other real clients accept them.
type OCI struct {
	requestLog
	// URL is the registry's base URL, without a trailing slash.
	URL string

	mu        sync.Mutex
	manifests map[string]ociObject      // by "<name>@<ref>" (tag or digest)
	blobs     map[string][]byte         // by digest
	tags      map[string][]string       // by name, sorted
	referrers map[string][]byte         // by "<name>@<digest>"
	tokens    map[string]string         // scope by token
	tampered  map[string][]byte         // by digest: bytes served instead
	down      int                       // status every request gets, or 0
	retry     string                    // Retry-After sent with down
	counts    map[string]int            // "token", "401"
	pageCap   int                       // most tags one listing returns, or 0
	auth      bool                      // tokens required
	refAPI    bool                      // referrers of any subject are listed
	refDown   int                       // status every referrers request gets, or 0
	blobHits  map[string]map[string]int // blob GETs by name and digest
}

type ociObject struct {
	mediaType string
	body      []byte
}

// OCIImage describes an image AddImage built.
type OCIImage struct {
	// Index is the digest of the index, Manifests the digests of its
	// platform manifests in platform order, and Blobs every config and
	// layer digest.
	Index     string
	Manifests []string
	Blobs     []string
}

// NewOCI starts a fake registry with no images.
func NewOCI(t testing.TB) *OCI {
	t.Helper()
	o := &OCI{
		manifests: map[string]ociObject{}, blobs: map[string][]byte{}, tags: map[string][]string{},
		referrers: map[string][]byte{}, tokens: map[string]string{}, tampered: map[string][]byte{},
		counts: map[string]int{}, auth: true, blobHits: map[string]map[string]int{},
	}
	srv := httptest.NewServer(http.HandlerFunc(o.serve))
	t.Cleanup(srv.Close)
	o.URL = srv.URL
	return o
}

func ociDigest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// AddImage builds an image of name with one layer per platform
// ("linux/amd64") and tags its index tag. It returns the digests.
func (o *OCI) AddImage(t testing.TB, name, tag string, platforms ...string) OCIImage {
	t.Helper()
	var img OCIImage
	type desc struct {
		MediaType string            `json:"mediaType"`
		Digest    string            `json:"digest"`
		Size      int               `json:"size"`
		Platform  map[string]string `json:"platform,omitempty"`
	}
	var children []desc
	for _, p := range platforms {
		osName, arch, _ := strings.Cut(p, "/")
		layerTar, err := plainTar(map[string][]byte{"etc/fake-release": fmt.Appendf(nil, "%s %s %s\n", name, tag, p)})
		if err != nil {
			t.Fatal(err)
		}
		layer, err := gzipBytes(layerTar)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := json.Marshal(map[string]any{
			"architecture": arch, "os": osName, "created": "1985-10-26T08:15:00Z",
			"config": map[string]any{"Cmd": []string{"/bin/true"}},
			"rootfs": map[string]any{"type": "layers", "diff_ids": []string{ociDigest(layerTar)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		man, err := json.Marshal(map[string]any{
			"schemaVersion": 2, "mediaType": OCIManifest,
			"config": desc{MediaType: ociConfig, Digest: ociDigest(cfg), Size: len(cfg)},
			"layers": []desc{{MediaType: ociLayer, Digest: ociDigest(layer), Size: len(layer)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		o.PutBlob(cfg)
		o.PutBlob(layer)
		img.Blobs = append(img.Blobs, ociDigest(cfg), ociDigest(layer))
		d := o.PutManifest(name, "", OCIManifest, man)
		img.Manifests = append(img.Manifests, d)
		children = append(children, desc{MediaType: OCIManifest, Digest: d, Size: len(man), Platform: map[string]string{"os": osName, "architecture": arch}})
	}
	idx, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": OCIIndex, "manifests": children})
	if err != nil {
		t.Fatal(err)
	}
	img.Index = o.PutManifest(name, tag, OCIIndex, idx)
	return img
}

// PutBlob stores a blob and returns its digest. Blobs are visible under
// every name.
func (o *OCI) PutBlob(b []byte) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	d := ociDigest(b)
	o.blobs[d] = b
	return d
}

// PutManifest stores body as a manifest of name with mediaType as its
// Content-Type, under its digest and under tag when tag is not "", and
// returns its digest. A manifest moved to a new tag replaces the old one.
func (o *OCI) PutManifest(name, tag, mediaType string, body []byte) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	d := ociDigest(body)
	obj := ociObject{mediaType: mediaType, body: body}
	o.manifests[name+"@"+d] = obj
	if tag != "" {
		if _, ok := o.manifests[name+"@"+tag]; !ok {
			o.tags[name] = append(o.tags[name], tag)
			sort.Strings(o.tags[name])
		}
		o.manifests[name+"@"+tag] = obj
	}
	return d
}

// Manifest returns the stored body of manifest ref (a tag or digest) of
// name.
func (o *OCI) Manifest(t testing.TB, name, ref string) []byte {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	obj, ok := o.manifests[name+"@"+ref]
	if !ok {
		t.Fatalf("fake registry has no manifest %s@%s", name, ref)
	}
	return obj.body
}

// SetReferrers sets the referrers response (an image index) for subject
// of name. Without one, the referrers API answers 404.
func (o *OCI) SetReferrers(name, subject string, index []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.referrers[name+"@"+subject] = index
}

// SetReferrersAPI makes the registry answer the referrers of a subject
// without a SetReferrers response with an empty image index, as a
// registry with the referrers API does, rather than 404.
func (o *OCI) SetReferrersAPI(on bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refAPI = on
}

// ReferrersDown makes every referrers request get status, while the rest
// of the registry answers, or restores the referrers API when status is 0.
func (o *OCI) ReferrersDown(status int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refDown = status
}

// Tamper makes the registry serve b in place of the manifest or blob of
// digest d, or the genuine content again when b is nil.
func (o *OCI) Tamper(d string, b []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if b == nil {
		delete(o.tampered, d)
		return
	}
	o.tampered[d] = b
}

// Down makes every request get status (with Retry-After retryAfter when
// it is not ""), or restores service when status is 0.
func (o *OCI) Down(status int, retryAfter string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.down, o.retry = status, retryAfter
}

// CapTagPages makes a tag listing return at most n tags whatever the
// client asks for, as registries cap their page size (0: no cap).
func (o *OCI) CapTagPages(n int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.pageCap = n
}

// RequireAuth turns the bearer challenge on (the default) or off.
func (o *OCI) RequireAuth(on bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.auth = on
}

// TokenRequests and Challenges count the tokens issued and the 401s
// answered so far.
func (o *OCI) TokenRequests() int { return o.count("token") }

// Challenges counts the 401s answered so far.
func (o *OCI) Challenges() int { return o.count("401") }

// BlobGets counts the GETs of blob d under name so far.
func (o *OCI) BlobGets(name, d string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.blobHits[name][d]
}

func (o *OCI) count(k string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.counts[k]
}

func (o *OCI) serve(w http.ResponseWriter, req *http.Request) {
	o.add(req.Method + " " + req.URL.RequestURI())
	o.mu.Lock()
	down, retry := o.down, o.retry
	o.mu.Unlock()
	if down != 0 {
		if retry != "" {
			w.Header().Set("Retry-After", retry)
		}
		ociError(w, down, "UNAVAILABLE", "registry is down")
		return
	}
	p := req.URL.Path
	switch {
	case p == "/token":
		o.token(w, req)
	case strings.HasPrefix(p, "/cdn/"):
		o.cdn(w, strings.TrimPrefix(p, "/cdn/"))
	case strings.HasPrefix(p, "/v2/"):
		o.api(w, req, strings.TrimPrefix(p, "/v2/"))
	default:
		http.NotFound(w, req)
	}
}

func (o *OCI) token(w http.ResponseWriter, req *http.Request) {
	scope := req.URL.Query().Get("scope")
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	tok := "fake-" + hex.EncodeToString(b)
	o.mu.Lock()
	o.tokens[tok] = scope
	o.counts["token"]++
	o.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"token": tok, "expires_in": 300})
}

func (o *OCI) cdn(w http.ResponseWriter, d string) {
	o.mu.Lock()
	b, ok := o.blobs[d]
	if t, tampered := o.tampered[d]; tampered && ok {
		b = t
	}
	o.mu.Unlock()
	if !ok {
		http.NotFound(w, nil)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	_, _ = w.Write(b) //nolint:gosec // Test fixture server; the bytes are fixtures.
}

// api serves rest, a path below /v2/: <name>/manifests/<ref>,
// <name>/blobs/<digest>, <name>/tags/list or <name>/referrers/<digest>.
func (o *OCI) api(w http.ResponseWriter, req *http.Request, rest string) {
	segs := strings.Split(rest, "/")
	n := len(segs)
	if n < 3 {
		ociError(w, http.StatusNotFound, "NAME_UNKNOWN", "no such route")
		return
	}
	name, kind, ref := strings.Join(segs[:n-2], "/"), segs[n-2], segs[n-1]
	scope := "repository:" + name + ":pull"
	if !o.authorized(req, scope) {
		o.mu.Lock()
		o.counts["401"]++
		o.mu.Unlock()
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm=%q,service="fake-registry",scope=%q`, o.URL+"/token", scope))
		ociError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	switch kind {
	case "manifests":
		obj, ok := o.manifests[name+"@"+ref]
		if !ok {
			ociError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
			return
		}
		body := obj.body
		if t, ok := o.tampered[ociDigest(obj.body)]; ok {
			body = t
		}
		w.Header().Set("Content-Type", obj.mediaType)
		w.Header().Set("Docker-Content-Digest", ociDigest(obj.body))
		w.Header().Set("ETag", `"`+ociDigest(obj.body)+`"`)
		_, _ = w.Write(body) //nolint:gosec // Test fixture server; the bytes are fixtures.
	case "blobs":
		if _, ok := o.blobs[ref]; !ok {
			ociError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob unknown")
			return
		}
		if o.blobHits[name] == nil {
			o.blobHits[name] = map[string]int{}
		}
		o.blobHits[name][ref]++
		http.Redirect(w, req, "/cdn/"+ref, http.StatusTemporaryRedirect) //nolint:gosec // Test fixture server; ref is a stored digest.
	case "tags":
		tags, ok := o.tags[name]
		if !ok {
			ociError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known to registry")
			return
		}
		q := req.URL.Query()
		var out []string
		for _, t := range tags {
			if t > q.Get("last") {
				out = append(out, t)
			}
		}
		if v := q.Get("n"); v != "" {
			if k, err := strconv.Atoi(v); err == nil && k < len(out) {
				out = out[:k]
			}
		}
		if o.pageCap > 0 && len(out) > o.pageCap {
			out = out[:o.pageCap]
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"name": name, "tags": out})
	case "referrers":
		if o.refDown != 0 {
			ociError(w, o.refDown, "UNKNOWN", "referrers API down")
			return
		}
		b, ok := o.referrers[name+"@"+ref]
		if !ok && o.refAPI {
			b, ok = []byte(`{"schemaVersion":2,"mediaType":"`+OCIIndex+`","manifests":[]}`), true
		}
		if !ok {
			ociError(w, http.StatusNotFound, "NAME_UNKNOWN", "no referrers API")
			return
		}
		w.Header().Set("Content-Type", OCIIndex)
		_, _ = w.Write(b) //nolint:gosec // Test fixture server; the bytes are fixtures.
	default:
		ociError(w, http.StatusNotFound, "NAME_UNKNOWN", "no such route")
	}
}

// authorized reports whether req carries a token issued for scope, or
// whether tokens are off.
func (o *OCI) authorized(req *http.Request, scope string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.auth {
		return true
	}
	tok, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return false
	}
	granted, ok := o.tokens[tok]
	return ok && granted == scope
}

func ociError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"code": code, "message": msg}}})
}

// plainTar is an uncompressed tar of files, with fixed metadata so the
// same files make the same bytes.
func plainTar(files map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	mtime := time.Date(1985, 10, 26, 8, 15, 0, 0, time.UTC)
	for _, n := range names {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), ModTime: mtime, Typeflag: tar.TypeReg}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(files[n]); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func gzipBytes(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(b); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// OCIReferrersIndex is an image index listing one referrer of each given
// artifact type, each an empty-config manifest of size 1 with a made-up
// digest, for SetReferrers.
func OCIReferrersIndex(artifactTypes ...string) []byte {
	var ds []map[string]any
	for i, at := range artifactTypes {
		ds = append(ds, map[string]any{
			"mediaType": OCIManifest, "digest": ociDigest([]byte(at + strconv.Itoa(i))), "size": 1, "artifactType": at,
			"annotations": map[string]string{"org.example.note": at},
		})
	}
	b, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": OCIIndex, "manifests": ds})
	return b
}

// OCIStatement is a layer of a BuildKit attestation manifest: an in-toto
// statement and the predicate type its annotation names.
type OCIStatement struct {
	PredicateType string
	Statement     []byte
}

// Attest tags tag of name with an index of img's platform manifests and of a
// new attestation manifest with statements for the manifest subject, as
// BuildKit writes it. It returns the digests of the two.
func (o *OCI) Attest(t testing.TB, name, tag string, img OCIImage, subject string, statements ...OCIStatement) (index, attestation string) {
	t.Helper()
	type desc struct {
		MediaType   string            `json:"mediaType"`
		Digest      string            `json:"digest"`
		Size        int               `json:"size"`
		Annotations map[string]string `json:"annotations,omitempty"`
		Platform    map[string]string `json:"platform,omitempty"`
	}
	cfg := []byte(`{"architecture":"unknown","os":"unknown","config":{},"rootfs":{"type":"layers","diff_ids":[]}}`)
	layers := []desc{}
	for _, s := range statements {
		layers = append(layers, desc{MediaType: "application/vnd.in-toto+json", Digest: o.PutBlob(s.Statement), Size: len(s.Statement),
			Annotations: map[string]string{"in-toto.io/predicate-type": s.PredicateType}})
	}
	man, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": OCIManifest,
		"config": desc{MediaType: ociConfig, Digest: o.PutBlob(cfg), Size: len(cfg)}, "layers": layers})
	if err != nil {
		t.Fatal(err)
	}
	attestation = o.PutManifest(name, "", OCIManifest, man)
	children := []desc{}
	for _, d := range img.Manifests {
		children = append(children, desc{MediaType: OCIManifest, Digest: d, Size: len(o.Manifest(t, name, d)), Platform: map[string]string{"os": "linux", "architecture": "amd64"}})
	}
	children = append(children, desc{MediaType: OCIManifest, Digest: attestation, Size: len(man), Platform: map[string]string{"os": "unknown", "architecture": "unknown"},
		Annotations: map[string]string{"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": subject}})
	idx, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": OCIIndex, "manifests": children})
	if err != nil {
		t.Fatal(err)
	}
	return o.PutManifest(name, tag, OCIIndex, idx), attestation
}
